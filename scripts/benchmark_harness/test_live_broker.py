#!/usr/bin/env python3
"""Offline tests for the locked live broker transport.

Run with: python3 -I -S scripts/benchmark_harness/test_live_broker.py

Every upstream is an HTTPS server on 127.0.0.1 inside this process. Its CA and certificates
are made by /usr/bin/openssl in a temporary directory. Keys are assembled at run time, so
nothing secret-shaped is stored in this file.
"""

import dataclasses
import json
import os
import pickle
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import allowlist_proxy as gateway  # noqa: E402
import common  # noqa: E402
import fixture_gen  # noqa: E402
import live_broker  # noqa: E402
import netbox  # noqa: E402
import preflight  # noqa: E402
from common import HarnessRefusal  # noqa: E402
from live_broker import BrokerSecret, BudgetCaps, LiveBroker  # noqa: E402

OPENSSL = "/usr/bin/openssl"
MODE = netbox.probe_capabilities()["mode"]
needs_box = unittest.skipIf(MODE == "none", "this host cannot build the worker box")

HOSTS = {"claude": "api.anthropic.com", "codex": "api.openai.com"}
PATHS = {"claude": "/v1/messages", "codex": "/v1/responses"}
CAPS = BudgetCaps(
    max_calls=50, max_input_tokens=10000, max_output_tokens=10000, max_total_tokens=20000,
    max_request_bytes=65536, max_response_bytes=65536, max_wall_seconds=120,
    request_timeout_seconds=10,
)
USAGE = {"input_tokens": 3, "output_tokens": 2}


def codes_of(call, *arguments, **options):
    try:
        call(*arguments, **options)
    except HarnessRefusal as refusal:
        return refusal.codes
    return []


def caps(**changes):
    return dataclasses.replace(CAPS, **changes)


class Authority:
    """A throwaway CA and the certificates it signed."""

    def __init__(self, folder, name):
        self.folder, self.name, self.serial = folder, name, 1
        self.ca = self.path("ca.pem")
        self._openssl("req", "-x509", *self._new_key("ca"), "-subj", "/CN=harness test CA",
                      "-days", "2", "-out", self.ca)

    def path(self, name):
        return os.path.join(self.folder, self.name + "-" + name)

    def _new_key(self, name):
        return ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                "-keyout", self.path(name + ".key"))

    @staticmethod
    def _openssl(*arguments):
        subprocess.run([OPENSSL, *arguments], check=True, capture_output=True, timeout=60,
                       stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})

    def issue(self, host, days=2):
        """Return (certificate, key) paths. The host is in the SAN, and days may be past."""
        self.serial += 1
        name = "leaf%d" % self.serial
        with open(self.path(name + ".ext"), "x", encoding="ascii") as handle:
            handle.write("subjectAltName=DNS:%s\n" % host)
        self._openssl("req", *self._new_key(name), "-subj", "/CN=" + host,
                      "-out", self.path(name + ".csr"))
        self._openssl("x509", "-req", "-in", self.path(name + ".csr"), "-CA", self.ca,
                      "-CAkey", self.path("ca.key"), "-set_serial", str(self.serial),
                      "-days", str(days), "-extfile", self.path(name + ".ext"),
                      "-out", self.path(name + ".pem"))
        return self.path(name + ".pem"), self.path(name + ".key")


def setUpModule():
    global FOLDER, TRUSTED, OTHER, CERTIFICATES
    FOLDER = tempfile.TemporaryDirectory(prefix="tlbroker-")
    unittest.addModuleCleanup(FOLDER.cleanup)
    TRUSTED = Authority(FOLDER.name, "trusted")
    OTHER = Authority(FOLDER.name, "other")
    CERTIFICATES = {vendor: TRUSTED.issue(host) for vendor, host in HOSTS.items()}


def server_context(certificate):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    return context


class Upstream:
    """An HTTPS server on 127.0.0.1 that counts connections and records requests.

    reply is a (status, headers, body) tuple, or a function that gets the handler.
    """

    def __init__(self, context, reply):
        self.reply, self.dials, self.requests, self.names = reply, 0, [], []
        self._lock = threading.Lock()
        upstream = self

        class Server(common._TcpServer):
            def handle_error(self, request, client_address):
                return

            def finish_request(self, request, client_address):
                with upstream._lock:
                    upstream.dials += 1
                if context is None:
                    super().finish_request(request, client_address)
                    return
                request.settimeout(10)
                with context.wrap_socket(request, server_side=True) as tls:
                    super().finish_request(tls, client_address)

        class Handler(common.QuietHandler):
            def do_POST(self):
                body = self.read_body()
                with upstream._lock:
                    upstream.requests.append((self.requestline, self.headers.items(), body))
                reply = upstream.reply
                if callable(reply):
                    reply(self)
                    return
                status, headers, data = reply
                self.send_response_only(status)
                for name, value in dict({"Content-Length": len(data)}, **headers).items():
                    self.send_header(name, str(value))
                self.end_headers()
                self.wfile.write(data)
                self.close_connection = True

        if context is not None:
            context.sni_callback = lambda _tls, name, _context: self.names.append(name)
        self._server = Server((live_broker.LOOPBACK, 0), Handler)
        self.address = self._server.server_address
        self._thread = threading.Thread(
            target=self._server.serve_forever, args=(0.02,), daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(5)


def ok(usage=USAGE, **fields):
    return 200, {}, json.dumps(dict(fields, usage=usage)).encode()


class BrokerCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="tlbroker-")
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.key = "tl-fake-only-" + secrets.token_hex(24)
        self.ledgers = 0

    def write(self, name, data, mode=0o600):
        path = os.path.join(self.folder, name)
        with open(path, "xb") as handle:
            handle.write(data)
            os.fchmod(handle.fileno(), mode)
        return path

    def new_ledger(self):
        self.ledgers += 1
        ledger = common.Ledger(os.path.join(self.folder, "broker-%d.ledger" % self.ledgers))
        self.addCleanup(ledger.close)
        return ledger

    def upstream(self, reply=None, vendor="claude", context=None, plain=False):
        if context is None and not plain:
            context = server_context(CERTIFICATES[vendor])
        server = Upstream(context, ok() if reply is None else reply)
        self.addCleanup(server.close)
        return server

    def broker(self, upstream=None, vendor="claude", limits=CAPS, **options):
        options.setdefault("local_tls_upstream", upstream.address if upstream else None)
        options.setdefault("environment", {})
        options.setdefault("ca_file", TRUSTED.ca)
        broker = LiveBroker(vendor, BrokerSecret(self.key.encode()), limits,
                            ledger=self.new_ledger(), **options)
        self.addCleanup(broker.close)
        return broker

    def call(self, broker, body=b"{}", method="POST", target=None, headers=None):
        """One worker request. Returns the status and the parsed reply."""
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        status, reply_headers, reply = common.http_call(
            broker.endpoint, method, target or PATHS[broker.vendor],
            {"Host": HOSTS[broker.vendor], **(headers or {})}, body)
        seen = json.dumps(reply_headers).encode() + reply
        self.assertNotIn(self.key.encode(), seen)
        self.assertNotIn("Location", reply_headers)
        return status, json.loads(reply) if reply else {}

    def refused(self, broker, status, kind, reason, **options):
        self.assertEqual(self.call(broker, **options),
                         (status, {"error": {"type": kind, "reason": reason}}))

    def assert_ledger_is_clean(self, broker, *texts):
        with open(broker.ledger.path, encoding="ascii") as handle:
            recorded = handle.read()
        for text in (self.key, common.LOCAL_PLACEHOLDER_KEY, *texts):
            self.assertNotIn(text, recorded)
        return broker.ledger.entries()


# --------------------------------------------------------------------------
# The lock
# --------------------------------------------------------------------------


class LockTests(BrokerCase):
    def start(self, target, **options):
        return codes_of(self.broker, local_tls_upstream=target, **options)

    def test_the_constant_is_false_in_the_source(self):
        self.assertIs(live_broker.LIVE_MODE_UNLOCKED, False)
        with open(live_broker.__file__, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle if line.startswith("LIVE_MODE_UNLOCKED =")]
        self.assertEqual(lines, ["LIVE_MODE_UNLOCKED = False"])

    def test_live_mode_is_refused_also_with_a_valid_authorization(self):
        with mock.patch.object(socket, "socket", side_effect=AssertionError), \
                mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError):
            for vendor in HOSTS:
                policy = gateway.LIVE_CEILINGS[vendor]
                for authorization in (None, "wrong", policy.sha256()):
                    self.assertEqual(
                        self.start(None, vendor=vendor, broker_authorization=authorization),
                        ["live_mode_locked"])
        self.assertEqual(
            codes_of(gateway.require_servable, policy, policy.sha256()),
            ["live_transport_not_shipped"])

    def test_only_the_literal_loopback_address_is_a_target(self):
        class Disguised(str):
            pass

        authorization = gateway.LIVE_CEILINGS["claude"].sha256()
        hosts = ("api.anthropic.com", "api.openai.com", "localhost", "192.0.2.1", "127.0.0.2",
                 "127.1", "0.0.0.0", "", "::1", "::ffff:127.0.0.1", "127.0.0.1 ", "2130706433",
                 b"127.0.0.1", None, Disguised("127.0.0.1"))
        with mock.patch.object(socket, "socket", side_effect=AssertionError), \
                mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError):
            for host in hosts:
                with self.subTest(host=host):
                    self.assertEqual(
                        self.start((host, 443), broker_authorization=authorization),
                        ["live_mode_locked"])
            for target in ("127.0.0.1:443", ["127.0.0.1", 443], ("127.0.0.1",), 443):
                self.assertEqual(self.start(target), ["live_mode_locked"])
            for port in (0, -1, 65536, "443", True, None):
                self.assertEqual(self.start(("127.0.0.1", port)),
                                 ["local_upstream_port_invalid"])

    def test_nothing_outside_the_source_unlocks_it(self):
        names = ("LIVE_MODE_UNLOCKED", "TL_LIVE_MODE_UNLOCKED")
        with mock.patch.dict(os.environ, {name: "True" for name in names}):
            code = ("import sys; sys.path.insert(0, sys.argv[1]); import live_broker; "
                    "print(live_broker.LIVE_MODE_UNLOCKED)")
            done = subprocess.run(
                [sys.executable, "-B", "-I", "-c", code, common.HARNESS_DIR,
                 "--live-mode-unlocked"], capture_output=True, check=True, timeout=30)
        self.assertEqual(done.stdout, b"False\n")

    def test_the_constant_alone_does_not_open_a_way_out(self):
        with mock.patch.object(live_broker, "LIVE_MODE_UNLOCKED", True):
            for target in (None, ("api.anthropic.com", 443), ("192.0.2.1", 443)):
                self.assertEqual(self.start(target), ["live_transport_not_shipped"])

    def test_a_target_changed_after_the_start_is_not_dialled(self):
        broker = self.broker(self.upstream())
        broker._upstream = ("192.0.2.1", 443)
        with mock.patch.object(socket, "create_connection", side_effect=AssertionError):
            self.refused(broker, 403, "policy", "live_mode_locked")
        self.assertEqual(broker.snapshot()["upstream_dials"], 0)

    def test_an_old_ca_is_refused_so_a_relay_to_a_provider_cannot_verify(self):
        later = time.time() + live_broker.TEST_CA_MAX_AGE + 60
        with mock.patch.object(live_broker.time, "time", return_value=later):
            self.assertEqual(codes_of(live_broker.tls_context, TRUSTED.ca),
                             ["ca_bundle_not_ephemeral"])
        system = "/etc/ssl/certs/ca-certificates.crt"
        if os.path.isfile(system):
            self.assertEqual(codes_of(live_broker.tls_context, os.path.realpath(system)),
                             ["ca_bundle_not_ephemeral"])

    def test_a_wrong_authorization_or_vendor_is_refused(self):
        target = ("127.0.0.1", 9)
        self.assertEqual(self.start(target, broker_authorization="wrong"),
                         ["broker_authorization_mismatch"])
        self.assertEqual(self.start(target, vendor="other"), ["unknown_vendor"])


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------


class TlsTests(BrokerCase):
    def test_a_valid_certificate_works_for_both_routes(self):
        resolved = []
        lookup = socket.getaddrinfo

        def record(host, *arguments, **options):
            resolved.append(host)
            return lookup(host, *arguments, **options)

        for vendor in HOSTS:
            with self.subTest(vendor=vendor):
                upstream = self.upstream(ok(text="hello"), vendor)
                broker = self.broker(
                    upstream, vendor,
                    broker_authorization=gateway.LIVE_CEILINGS[vendor].sha256())
                with mock.patch.object(socket, "getaddrinfo", record):
                    self.assertEqual(self.call(broker), (200, {"text": "hello", "usage": USAGE}))
                self.assertEqual(upstream.names, [HOSTS[vendor]])
                self.assertEqual(upstream.requests[0][0],
                                 "POST %s HTTP/1.1" % PATHS[vendor])
        # create_connection() parses the literal. No name is ever looked up.
        self.assertEqual(set(resolved), {"127.0.0.1"})

    def test_the_context_is_strict(self):
        context = live_broker.tls_context(TRUSTED.ca)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.options & ssl.OP_NO_SSLv3, ssl.OP_NO_SSLv3)
        self.assertEqual(context.cert_store_stats()["x509_ca"], 1)

    def refuses(self, reason, vendor="claude", **options):
        upstream = self.upstream(vendor=vendor, **options)
        broker = self.broker(upstream, vendor)
        self.refused(broker, 502, "upstream_error", reason)
        self.assertEqual((upstream.requests, broker.snapshot()["upstream_dials"]), ([], 1))
        self.assertEqual(upstream.dials, 1)
        self.assert_ledger_is_clean(broker)
        # Nothing was sent, so this costs a call but does not end the session.
        budget = broker.snapshot()["budget"]
        self.assertEqual((budget["calls"], budget["latched"]), (1, None))

    def test_bad_certificates_are_refused(self):
        for vendor, host in HOSTS.items():
            other = HOSTS["codex" if vendor == "claude" else "claude"]
            for name, reason, certificate in (
                ("untrusted CA", "tls_certificate_untrusted", OTHER.issue(host)),
                ("self-signed", "tls_certificate_untrusted",
                 (OTHER.ca, OTHER.path("ca.key"))),
                ("wrong name", "tls_hostname_mismatch", TRUSTED.issue("other.example")),
                ("other vendor", "tls_hostname_mismatch", TRUSTED.issue(other)),
                ("parent name", "tls_hostname_mismatch", TRUSTED.issue(host[4:])),
                ("expired", "tls_certificate_expired", TRUSTED.issue(host, days=-1)),
            ):
                with self.subTest(vendor=vendor, name=name):
                    self.refuses(reason, vendor, context=server_context(certificate))

    def test_a_plain_http_server_is_refused(self):
        self.refuses("tls_failure", plain=True)

    def test_old_protocol_versions_are_refused(self):
        def old(context):
            context.set_ciphers("ALL:@SECLEVEL=0")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                context.minimum_version = ssl.TLSVersion.TLSv1
                context.maximum_version = ssl.TLSVersion.TLSv1_1
            return context

        server = old(server_context(CERTIFICATES["claude"]))
        control = old(ssl.create_default_context(cafile=TRUSTED.ca))
        upstream = self.upstream(context=server)
        try:
            with socket.create_connection(upstream.address, 10) as raw, \
                    control.wrap_socket(raw, server_hostname=HOSTS["claude"]) as tls:
                self.assertEqual(tls.version(), "TLSv1.1")
        except ssl.SSLError:
            self.skipTest("this OpenSSL build has no TLS 1.1")
        # That server works for an old client, so the refusal is about the version.
        self.refuses("tls_failure", context=server)

    def test_no_common_cipher_is_refused(self):
        server = server_context(CERTIFICATES["claude"])
        server.maximum_version = ssl.TLSVersion.TLSv1_2
        # The certificate has an EC key, so no RSA suite can be used.
        server.set_ciphers("ECDHE-RSA-AES256-GCM-SHA384")
        self.refuses("tls_failure", context=server)

    def test_ca_bundle_must_be_a_good_regular_file(self):
        with open(TRUSTED.ca, "rb") as handle:
            good = handle.read()
        link = os.path.join(self.folder, "link.pem")
        os.symlink(TRUSTED.ca, link)
        fifo = os.path.join(self.folder, "fifo.pem")
        os.mkfifo(fifo, 0o600)
        with open(TRUSTED.issue("api.anthropic.com")[0], "rb") as handle:
            leaf = handle.read()
        for path, code in (
            (link, "ca_bundle_unreadable"),
            (os.path.join(self.folder, "missing.pem"), "ca_bundle_unreadable"),
            (None, "ca_bundle_unreadable"),
            (self.write("locked.pem", good, 0o000), "ca_bundle_unreadable"),
            (self.folder, "not_a_regular_file"),
            (fifo, "not_a_regular_file"),
            (self.write("empty.pem", b""), "ca_bundle_empty"),
            (self.write("blank.pem", b"\n \n"), "ca_bundle_empty"),
            (self.write("text.pem", b"no certificate"), "ca_bundle_invalid"),
            (self.write("binary.pem", b"\xff\x00"), "ca_bundle_invalid"),
            (self.write("leaf.pem", leaf), "ca_bundle_invalid"),
            (self.write("mixed.pem", good + leaf), "ca_bundle_invalid"),
            (self.write("shared.pem", good, 0o666), "ca_bundle_writable_by_others"),
        ):
            with self.subTest(path=path):
                if code == "ca_bundle_unreadable" and os.geteuid() == 0:
                    continue
                self.assertEqual(
                    codes_of(self.broker, local_tls_upstream=("127.0.0.1", 9), ca_file=path),
                    [code])


# --------------------------------------------------------------------------
# What a worker may ask for
# --------------------------------------------------------------------------


class RequestPolicyTests(BrokerCase):
    def denied_before_dial(self, vendor, cases):
        upstream = self.upstream(vendor=vendor)
        broker = self.broker(upstream, vendor)
        for reason, options in cases:
            with self.subTest(vendor=vendor, reason=reason, options=options):
                self.refused(broker, 403, "policy", reason, **options)
        snapshot = broker.snapshot()
        self.assertEqual((upstream.dials, snapshot["upstream_dials"]), (0, 0))
        self.assertEqual((snapshot["denied"], snapshot["allowed"]), (len(cases), 0))
        # A denied request takes nothing from the budget.
        self.assertEqual(snapshot["budget"]["calls"], 0)
        entries = self.assert_ledger_is_clean(broker, "worker-chosen", "blocked.invalid")
        self.assertEqual([e["fields"]["reason"] for e in entries[1:]],
                         [reason for reason, _ in cases])
        self.assertEqual(self.call(broker)[0], 200)

    def test_method_host_path_and_query(self):
        for vendor, host in HOSTS.items():
            path = PATHS[vendor]
            other = "codex" if vendor == "claude" else "claude"
            cases = [("method_not_allowed", dict(method=method)) for method in
                     ("GET", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "PROPFIND", "post")]
            cases += [("path_not_allowed", dict(target=target)) for target in (
                PATHS[other], "/", "/v1/models", path + "/count_tokens", "/v1/files", path + "/",
                "/v1/messages/../models", "/v1/../v1" + path[3:], "/" + path, "//v1//messages",
                path.replace("/v1/", "/v1%2f"), path.replace("/v1/", "/v1%2F"),
                path.upper(), path + ";a", path + "#a", "/worker-chosen")]
            cases += [
                ("query_not_allowed", dict(target=path + "?beta=true")),
                ("query_not_allowed", dict(target=path + "?worker-chosen=1")),
                ("connect_tunnel", dict(method="CONNECT", target=host + ":443")),
                ("connect_tunnel", dict(method="CONNECT", target="blocked.invalid:443")),
                ("bad_authority", dict(target="*")),
                ("host_not_allowed", dict(target="https://blocked.invalid" + path)),
                ("host_not_allowed", dict(target="https://%s%s" % (HOSTS[other], path))),
                ("host_not_allowed", dict(target="https://%s:8443%s" % (host, path))),
                ("host_not_allowed", dict(target="http://%s%s" % (host, path))),
                ("scheme_not_allowed", dict(target="http://%s:443%s" % (host, path))),
                ("bad_authority", dict(target="https://user@%s%s" % (host, path))),
                ("bad_authority", dict(target="https://%s%s#a" % (host, path))),
                ("bad_authority", dict(target="https://[%s" % path)),
                ("host_header_mismatch", dict(target="https://%s%s" % (host, path),
                                              headers={"Host": "blocked.invalid"})),
                ("host_not_allowed", dict(headers={"Host": "blocked.invalid"})),
                ("host_not_allowed", dict(headers={"Host": HOSTS[other]})),
                ("host_not_allowed", dict(headers={"Host": "127.0.0.1"})),
                ("host_not_allowed", dict(headers={"Host": host + ":80"})),
                ("bad_authority", dict(headers={"Host": ""})),
                ("blocked_host", dict(target="https://github.com" + path)),
            ]
            self.denied_before_dial(vendor, cases)

    def test_head_is_refused_without_a_body(self):
        broker = self.broker(self.upstream())
        self.assertEqual(self.call(broker, method="HEAD"), (403, {}))
        self.assertEqual(broker.snapshot()["reasons"], {"method_not_allowed": 1})

    def test_the_matching_absolute_form_is_accepted(self):
        broker = self.broker(self.upstream())
        for target in ("https://api.anthropic.com/v1/messages",
                       "https://api.anthropic.com:443/v1/messages"):
            self.assertEqual(self.call(broker, target=target)[0], 200)

    def test_headers(self):
        cases = [
            ("protocol_upgrade", {"Upgrade": "websocket", "Connection": "Upgrade"}),
            ("protocol_upgrade", {"Connection": "close, upgrade"}),
            ("credential_header", {"Cookie": "a=worker-chosen"}),
            ("credential_header", {"Proxy-Authorization": "Basic worker-chosen"}),
            ("credential_header", {"Authorization": "Bearer worker-chosen"}),
            ("credential_header", {"x-api-key": "worker-chosen"}),
            ("credential_header", {"api-key": "worker-chosen"}),
            ("credential_header", {"X-Auth-Token": "worker-chosen"}),
            ("proxy_header", {"Proxy-Connection": "keep-alive"}),
            ("encoded_body", {"Content-Encoding": "gzip"}),
            ("content_type_refused", {"Content-Type": "text/plain"}),
            ("header_value_refused", {"Accept": "a\r\n folded"}),
            ("header_value_refused", {"Accept": "a\tb"}),
            ("header_value_refused", {"Accept": "x" * 2000}),
            ("header_value_refused", {"Accept": "caf\xe9"}),
        ]
        for vendor in HOSTS:
            self.denied_before_dial(vendor, [(r, dict(headers=h)) for r, h in cases])

    def test_bodies(self):
        cases = [
            ("body_not_strict_json", body) for body in (
                b"", b"[]", b"1", b"{", b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}',
                b'{"a":-Infinity}', b"\xff", b'{"a":' + b"[" * 30000 + b"]" * 30000 + b"}")
        ] + [
            ("web_tool_declared", {"tools": [{"type": "web_search_20250305"}]}),
            ("web_tool_declared", {"tools": [{"type": "web_fetch_20250910"}]}),
            ("web_tool_declared", {"tools": [{"name": "WebSearch", "type": "function"}]}),
            ("server_tool_declared", {"tools": [{"type": "code_execution_20250825"}]}),
            ("remote_resource_declared", {"mcp_servers": [{"url": "https://x.invalid"}]}),
            ("remote_resource_declared", {"input": [{"file_id": "x"}]}),
            ("remote_resource_declared", {"container": "x"}),
            ("remote_state_declared", {"previous_response_id": "x"}),
            ("remote_state_declared", {"conversation": "x"}),
            ("remote_state_declared", {"background": True}),
            ("remote_state_declared", {"prompt": {"id": "x"}}),
            ("streaming_not_supported", {"stream": True}),
            ("streaming_not_supported", {"stream": 1}),
        ] + [("output_limit_invalid", {name: value}) for value in
             (0, -1, True, 1.5, "10", None, [1]) for name in live_broker.OUTPUT_LIMITS]
        for vendor in HOSTS:
            self.denied_before_dial(vendor, [(r, dict(body=b)) for r, b in cases])

    def raw(self, broker, data):
        with common.dial(broker.endpoint) as sock:
            sock.sendall(data)
            reply = b""
            while chunk := sock.recv(4096):
                reply += chunk
        return reply

    def test_ambiguous_framing_and_broken_headers(self):
        upstream = self.upstream()
        broker = self.broker(upstream)
        start = b"POST /v1/messages HTTP/1.1\r\n"
        host = b"Host: api.anthropic.com\r\n"
        for lines, reason in (
            (host + b"Content-Length: 2\r\nContent-Length: 2\r\n", b"bad_body_framing"),
            (host + b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n", b"bad_body_framing"),
            (host + b"Transfer-Encoding: gzip, chunked\r\n", b"bad_body_framing"),
            (host + b"Content-Length: +2\r\n", b"bad_body_framing"),
            (host + b"Content-Length: " + b"9" * 5000 + b"\r\n", b"bad_body_framing"),
            (host + b"Content-Length: 99999999999\r\n", b"bad_body_framing"),
            (host + host + b"Content-Length: 2\r\n", b"bad_authority"),
            (b"Content-Length: 2\r\n", b"bad_authority"),
            (host + b"Content-Length: 2\r\nno colon\r\n", b"malformed_headers"),
            (host + b"Content-Length: 2\r\nCookie : a=b\r\n", b"malformed_headers"),
            (host + b"Content-Length: 2\r\nAccept: a\r\nAccept: b\r\n", b"header_value_refused"),
        ):
            with self.subTest(lines=lines[:80]):
                reply = self.raw(broker, start + lines + b"\r\n{}")
                self.assertIn(b" 403 ", reply.split(b"\r\n")[0])
                self.assertIn(reason, reply)
        reply = self.raw(broker, b"POST worker chosen words HTTP/1.1\r\n\r\n")
        self.assertIn(b"malformed_request", reply)
        self.assertNotIn(b"worker", reply)
        self.assertEqual(upstream.dials, 0)

    def test_only_listed_headers_go_upstream(self):
        sent = {
            "Content-Type": "application/json", "Accept": "application/json",
            "anthropic-version": "2023-06-01", "anthropic-beta": "a-1",
            "Authorization": "Bearer " + common.LOCAL_PLACEHOLDER_KEY,
            "x-api-key": common.LOCAL_PLACEHOLDER_KEY,
            "X-Forwarded-For": "192.0.2.1", "Forwarded": "for=192.0.2.1", "Via": "x",
            "User-Agent": "worker", "X-Custom": "1", "Accept-Encoding": "gzip",
        }
        body = b'{ "max_tokens": 5 }'
        for vendor in HOSTS:
            upstream = self.upstream(vendor=vendor)
            self.assertEqual(self.call(self.broker(upstream, vendor), body, headers=sent)[0], 200)
            expected = {
                "Host": HOSTS[vendor], "Content-Length": str(len(body)),
                "Accept-Encoding": "identity", "Connection": "close",
                "content-type": "application/json", "accept": "application/json",
            }
            if vendor == "claude":
                expected.update({"anthropic-version": "2023-06-01", "anthropic-beta": "a-1",
                                 "x-api-key": self.key})
            else:
                expected["Authorization"] = "Bearer " + self.key
            [(_, headers, received)] = upstream.requests
            self.assertEqual(sorted(headers), sorted(expected.items()))
            self.assertEqual(received, body)


class ProxyEnvironmentTests(BrokerCase):
    NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
             "all_proxy", "no_proxy", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR")

    def test_every_variable_stops_the_start(self):
        target = ("127.0.0.1", 9)
        for name in (*self.NAMES, "Https_Proxy", "ftp_proxy"):
            with self.subTest(name=name):
                self.assertEqual(
                    codes_of(self.broker, local_tls_upstream=target, environment={name: "x"}),
                    ["proxy_env_refused"])
                with mock.patch.dict(os.environ, {name: "x"}):
                    self.assertEqual(
                        codes_of(self.broker, local_tls_upstream=target, environment=None),
                        ["proxy_env_refused"])

    def test_empty_variables_are_fine_and_later_ones_stop_the_dial(self):
        environment = dict.fromkeys(self.NAMES, "")
        upstream = self.upstream()
        broker = self.broker(upstream, environment=environment)
        self.assertEqual(self.call(broker)[0], 200)
        environment["https_proxy"] = "http://127.0.0.1:9"
        self.refused(broker, 403, "policy", "proxy_env_refused")
        self.assertEqual(upstream.dials, 1)
        self.assertIsNone(broker.snapshot()["budget"]["latched"])


# --------------------------------------------------------------------------
# The credential
# --------------------------------------------------------------------------


class SecretTests(BrokerCase):
    def load(self, data, mode=0o600, **options):
        path = self.write("key-" + secrets.token_hex(4), data, mode)
        return codes_of(BrokerSecret.load, path, **options)

    def test_a_private_file_is_loaded(self):
        key = self.key.encode()
        for data in (key, key + b"\n"):
            path = self.write("key-" + secrets.token_hex(4), data)
            secret = BrokerSecret.load(path, box_paths=("/usr", "/nonexistent"))
            self.assertEqual(secret.header("claude"), b"x-api-key: " + key + b"\r\n")
            self.assertEqual(secret.header("codex"), b"Authorization: Bearer " + key + b"\r\n")
            self.assertNotIn(self.key, "%r %s" % (secret, secret))
            self.assertEqual(codes_of(pickle.dumps, secret), ["broker_secret_not_serializable"])

    def test_malformed_keys_are_refused(self):
        key = self.key.encode()
        for data in (b"", b"\n", b" ", b"short", key + b"\r\n", key + b"\n\n", b"\n" + key,
                     key + b"\r\nX-Injected: 1", key + b"\nsecond", b" " + key, key + b" ",
                     key + b"\t", key + b"\0", key + b"\xff", key + b'"', key * 60):
            with self.subTest(size=len(data)):
                self.assertEqual(self.load(data), ["broker_secret_malformed"])

    def test_files_others_could_reach_are_refused(self):
        key = self.key.encode()
        for mode in (0o640, 0o604, 0o620, 0o601, 0o660, 0o777):
            self.assertEqual(self.load(key, mode), ["broker_secret_not_private"])
        path = self.write("key", key)
        link = os.path.join(self.folder, "link")
        os.symlink(path, link)
        inner = os.path.join(self.folder, "inner")
        os.mkdir(inner, 0o700)
        self.assertEqual(codes_of(BrokerSecret.load, link), ["broker_secret_unreadable"])
        self.assertEqual(codes_of(BrokerSecret.load, path + "-missing"),
                         ["broker_secret_unreadable"])
        self.assertEqual(codes_of(BrokerSecret.load, inner), ["not_a_regular_file"])
        for granted in (self.folder, path, os.path.dirname(self.folder), "/"):
            self.assertEqual(codes_of(BrokerSecret.load, path, box_paths=("/usr", granted)),
                             ["broker_secret_visible_in_box"])
        for mode in (0o750, 0o705, 0o755):
            os.chmod(self.folder, mode)
            self.assertEqual(codes_of(BrokerSecret.load, path), ["broker_secret_not_private"])
        os.chmod(self.folder, 0o700)
        folder_link = self.folder + "-link"
        os.symlink(self.folder, folder_link)
        self.addCleanup(os.unlink, folder_link)
        self.assertEqual(codes_of(BrokerSecret.load, folder_link + "/key"),
                         ["broker_secret_unreadable"])

    def test_the_broker_takes_only_a_loaded_secret(self):
        self.assertEqual(
            codes_of(LiveBroker, "claude", self.key, CAPS, TRUSTED.ca, self.new_ledger(),
                     local_tls_upstream=("127.0.0.1", 9), environment={}),
            ["broker_secret_missing"])

    def test_error_replies_are_replaced(self):
        def reply(status):
            return status, {"X-Echo": self.key}, b"echo " + self.key.encode()

        upstream = self.upstream()
        broker = self.broker(upstream)
        for status in (400, 401, 429, 500, 503, 529):
            upstream.reply = reply(status)
            self.assertEqual(
                self.call(broker, body={"messages": "worker-text"}),
                (status, {"error": {"type": "upstream_error", "status": status}}))
        self.assertEqual((upstream.dials, len(upstream.requests)), (6, 6))
        self.assert_ledger_is_clean(broker, "worker-text", "echo ")

    def test_an_echoed_key_is_never_delivered(self):
        escaped = "".join("\\u%04x" % ord(c) for c in self.key)
        for data in (
            ok(text="x " + self.key)[2],
            b'{"text":"%s","usage":{"input_tokens":1,"output_tokens":1}}' % escaped.encode(),
            json.dumps({self.key: 1, "usage": USAGE}).encode(),
            b"not json " + self.key.encode(),
        ):
            with self.subTest(size=len(data)):
                upstream = self.upstream((200, {}, data))
                broker = self.broker(upstream)
                self.refused(broker, 502, "upstream_error", "upstream_secret_echo")
                self.refused(broker, 403, "budget", "budget_latched")
                self.assertEqual(upstream.dials, 1)
                self.assert_ledger_is_clean(broker)

    def test_reply_headers_are_not_passed_on(self):
        status, headers, data = ok()
        broker = self.broker(self.upstream((status, {"X-Echo": self.key, "Set-Cookie": "a"}, data)))
        _, seen, _ = common.http_call(
            broker.endpoint, "POST", "/v1/messages", {"Host": HOSTS["claude"]}, b"{}")
        self.assertEqual(set(seen) - {"Server", "Date"},
                         {"Content-Type", "Content-Length", "Connection"})

    def test_nothing_is_printed_when_the_broker_fails_inside(self):
        code = '''
import sys
sys.path[:0] = [sys.argv[1]]
import common, live_broker as b
caps = b.BudgetCaps(5, 9, 9, 9, 99, 99, 9, 9)
ledger = common.Ledger(sys.argv[3])
broker = b.LiveBroker("claude", b.BrokerSecret(sys.argv[4].encode()), caps, sys.argv[2],
                      ledger, local_tls_upstream=("127.0.0.1", 9), environment={})
ledger.close()
for _ in range(2):
    print(common.http_call(broker.endpoint, "POST", "/v1/messages",
                           {"Host": "api.anthropic.com"}, b"{}")[::2])
print(broker.snapshot()["upstream_dials"], broker.snapshot()["budget"]["latched"])
'''
        done = subprocess.run(
            [sys.executable, "-B", "-I", "-c", code, common.HARNESS_DIR, TRUSTED.ca,
             os.path.join(self.folder, "x.ledger"), self.key],
            capture_output=True, timeout=30, check=True)
        lines = done.stdout.decode().splitlines()
        self.assertEqual(lines[:2], ["(500, b'{\"error\":{\"type\":\"broker_error\"}}')"] * 2)
        # A call that cannot be written down is not made.
        self.assertEqual(lines[2], "0 internal_error")
        self.assertEqual(done.stderr, b"")


# --------------------------------------------------------------------------
# Redirects and caps
# --------------------------------------------------------------------------


class RedirectTests(BrokerCase):
    def test_redirects_are_never_followed(self):
        target = self.upstream()
        for status in (300, 301, 302, 303, 304, 307, 308):
            with self.subTest(status=status):
                upstream = self.upstream((status, {
                    "Location": "https://127.0.0.1:%d/v1/messages" % target.address[1]}, b""))
                broker = self.broker(upstream)
                self.refused(broker, 403, "policy", "redirect")
                self.assertEqual((upstream.dials, broker.snapshot()["upstream_dials"]), (1, 1))
                last = broker.ledger.entries()[-1]
                self.assertEqual((last["kind"], last["fields"]["reason"]),
                                 ("broker_deny", "redirect"))
        self.assertEqual((target.dials, target.requests), (0, []))


class CapTests(BrokerCase):
    def test_caps_are_validated_and_frozen(self):
        for name in [f.name for f in dataclasses.fields(BudgetCaps)]:
            for value in (0, -1, True, None, "1", float("nan"), float("inf")):
                if (name, value) == ("max_retries", 0) and value is not False:
                    continue
                with self.subTest(name=name, value=value):
                    self.assertEqual(codes_of(caps, **{name: value}), ["cap_invalid:" + name])
        for name in ("max_calls", "max_total_tokens"):
            self.assertEqual(codes_of(caps, **{name: 1.5}), ["cap_invalid:" + name])
        self.assertEqual(codes_of(caps, max_retries=1), ["cap_invalid:max_retries"])
        with self.assertRaises(dataclasses.FrozenInstanceError):
            CAPS.max_calls = 1
        self.assertEqual(
            codes_of(self.broker, local_tls_upstream=("127.0.0.1", 9), limits={}),
            ["caps_missing"])

    def test_parallel_requests_never_exceed_the_call_cap(self):
        gate = threading.Event()

        def slow(handler):
            gate.wait(10)
            handler.reply(*ok()[::2])

        upstream = self.upstream(slow)
        broker = self.broker(upstream, limits=caps(max_calls=3))
        results = []
        threads = [threading.Thread(target=lambda: results.append(self.call(broker)))
                   for _ in range(16)]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 10
        # Thirteen refusals arrive while the three allowed calls are still open.
        while len(results) < 13 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(broker.snapshot()["budget"]["in_flight"], 3)
        gate.set()
        for thread in threads:
            thread.join(10)
        self.assertEqual(sorted(status for status, _ in results), [200] * 3 + [403] * 13)
        self.assertEqual((upstream.dials, len(upstream.requests)), (3, 3))
        self.refused(broker, 403, "budget", "max_calls_reached")
        self.assertEqual(broker.snapshot()["budget"], {
            "calls": 3, "in_flight": 0, "latched": None,
            "input_tokens": 9, "output_tokens": 6, "total_tokens": 15})

    def test_request_bytes(self):
        upstream = self.upstream()
        broker = self.broker(upstream, limits=caps(max_request_bytes=20))
        self.assertEqual(self.call(broker, b"{}" + b" " * 18)[0], 200)
        self.refused(broker, 403, "budget", "request_too_large", body=b"{}" + b" " * 19)
        self.assertEqual(upstream.dials, 1)

    def test_declared_output_must_fit_the_headroom(self):
        for name in live_broker.OUTPUT_LIMITS:
            for change in ({"max_output_tokens": 10}, {"max_total_tokens": 13}):
                with self.subTest(name=name, change=change):
                    upstream = self.upstream()
                    broker = self.broker(upstream, limits=caps(**change))
                    self.assertEqual(self.call(broker, {name: 8})[0], 200)
                    self.refused(broker, 403, "budget", "output_limit_over_headroom",
                                 body={name: 9})
                    self.assertEqual(self.call(broker, {name: 8})[0], 200)
                    self.assertEqual(upstream.dials, 2)

    def test_open_calls_hold_their_declared_output(self):
        budget = live_broker.Budget(caps(max_output_tokens=10))
        ticket = budget.reserve(1, 6)
        with self.assertRaises(live_broker._Refused) as refusal:
            budget.reserve(1, 5)
        self.assertEqual(refusal.exception.reason, "output_limit_over_headroom")
        budget.settle(ticket, {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2})
        budget.reserve(1, 9)

    def test_response_bytes(self):
        empty = len(ok(text="")[2])

        def chunked(size):
            def reply(handler):
                handler.send_response_only(200)
                handler.send_header("Transfer-Encoding", "chunked")
                handler.end_headers()
                data = ok(text="x" * size)[2]
                handler.wfile.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(data), data))
            return reply

        for name, make in (("length", lambda size: ok(text="x" * size)), ("chunked", chunked)):
            with self.subTest(name=name):
                upstream = self.upstream(make(500 - empty))
                broker = self.broker(upstream, limits=caps(max_response_bytes=500))
                self.assertEqual(self.call(broker)[0], 200)
                upstream.reply = make(501 - empty)
                self.refused(broker, 502, "upstream_error", "response_too_large")
                self.refused(broker, 403, "budget", "budget_latched")
                self.assertEqual(upstream.dials, 2)

    def test_endless_replies_are_cut_off(self):
        def endless_headers(handler):
            handler.wfile.write(b"HTTP/1.1 200 OK\r\n")
            while True:
                handler.wfile.write(b"X: " + b"x" * 60000 + b"\r\n")

        upstream = self.upstream(endless_headers)
        broker = self.broker(upstream, limits=caps(max_response_bytes=100))
        self.refused(broker, 502, "upstream_error", "response_too_large")

    def test_usage_must_be_complete_and_integral(self):
        broken = [
            None, [], "x", {}, {"input_tokens": 1}, {"output_tokens": 1},
            *({"input_tokens": 1, "output_tokens": 1, name: value}
              for name in ("input_tokens", "output_tokens")
              for value in (True, False, -1, 1.0, "1", None)),
        ]
        only = {
            "claude": [{**USAGE, name: value}
                       for name in ("cache_creation_input_tokens", "cache_read_input_tokens")
                       for value in (True, -1, 1.5, "1")],
            "codex": [{**USAGE, "total_tokens": value} for value in (4, None, True, "5", 5.0)],
        }
        bodies = [b"", b"{}", b"[]", b'"x"', b"not json", b"data: {}\n\n",
                  b'{"usage":{"input_tokens":9,"input_tokens":1,"output_tokens":1}}']
        for vendor in HOSTS:
            replies = [ok(usage) for usage in broken + only[vendor]]
            replies += [(200, {}, body) for body in bodies]
            for reply in replies:
                with self.subTest(vendor=vendor, body=reply[2]):
                    upstream = self.upstream(reply, vendor)
                    broker = self.broker(upstream, vendor)
                    self.refused(broker, 502, "upstream_error", "usage_missing_or_invalid")
                    self.assertEqual(broker.snapshot()["budget"]["latched"],
                                     "usage_missing_or_invalid")
                    upstream.reply = ok()
                    self.refused(broker, 403, "budget", "budget_latched")
                    self.assertEqual(upstream.dials, 1)

    def test_every_kind_of_token_is_counted(self):
        for vendor, usage, expected in (
            ("claude", {**USAGE, "cache_creation_input_tokens": 10,
                        "cache_read_input_tokens": 100}, (113, 2, 115)),
            ("claude", {**USAGE, "cache_creation_input_tokens": None}, (3, 2, 5)),
            ("codex", USAGE, (3, 2, 5)),
            ("codex", {**USAGE, "total_tokens": 5}, (3, 2, 5)),
            ("codex", {**USAGE, "total_tokens": 50}, (3, 2, 50)),
        ):
            with self.subTest(vendor=vendor, usage=usage):
                broker = self.broker(self.upstream(ok(usage), vendor), vendor)
                self.assertEqual(self.call(broker)[0], 200)
                budget = broker.snapshot()["budget"]
                self.assertEqual(expected, tuple(
                    budget[n] for n in ("input_tokens", "output_tokens", "total_tokens")))

    def test_a_reply_over_a_token_cap_is_recorded_and_withheld(self):
        for vendor, usage, change in (
            ("claude", {"input_tokens": 11, "output_tokens": 1}, {"max_input_tokens": 10}),
            ("claude", {"input_tokens": 1, "output_tokens": 1, "cache_read_input_tokens": 10},
             {"max_input_tokens": 10}),
            ("claude", {"input_tokens": 1, "output_tokens": 11}, {"max_output_tokens": 10}),
            ("codex", {"input_tokens": 6, "output_tokens": 5}, {"max_total_tokens": 10}),
            ("codex", {"input_tokens": 1, "output_tokens": 1, "total_tokens": 11},
             {"max_total_tokens": 10}),
        ):
            with self.subTest(vendor=vendor, usage=usage):
                upstream = self.upstream(ok(usage, text="withheld"), vendor)
                broker = self.broker(upstream, vendor, caps(**change))
                self.refused(broker, 403, "budget", "token_cap_exceeded")
                self.refused(broker, 403, "budget", "budget_latched")
                self.assertEqual(upstream.dials, 1)
                entries = self.assert_ledger_is_clean(broker, "withheld")
                [spent] = [e["fields"] for e in entries if e["kind"] == "broker_usage"]
                self.assertEqual(spent["usage"], live_broker.read_usage(vendor, {"usage": usage}))
                self.assertEqual((spent["totals"], spent["latched"]),
                                 (spent["usage"], "token_cap_exceeded"))

    def test_a_cap_that_is_reached_exactly_stops_the_next_call(self):
        for change in ({"max_input_tokens": 3}, {"max_output_tokens": 2}, {"max_total_tokens": 5}):
            upstream = self.upstream()
            broker = self.broker(upstream, limits=caps(**change))
            self.assertEqual(self.call(broker)[0], 200)
            self.refused(broker, 403, "budget", "token_cap_reached")
            self.assertEqual(upstream.dials, 1)

    def test_wall_clock(self):
        upstream = self.upstream(lambda handler: time.sleep(1))
        broker = self.broker(upstream, limits=caps(max_wall_seconds=0.4))
        started = time.monotonic()
        # The session end also cuts a call that is already open.
        self.refused(broker, 502, "upstream_error", "upstream_timeout")
        self.assertLess(time.monotonic() - started, 0.9)
        broker = self.broker(upstream, limits=caps(max_wall_seconds=0.05))
        time.sleep(0.1)
        self.refused(broker, 403, "budget", "wall_clock_exhausted")
        self.assertEqual(upstream.dials, 1)

    def test_a_slow_drip_does_not_extend_the_timeout(self):
        def drip(handler):
            for byte in b"HTTP/1.1 200 OK\r\nX: " + b"x" * 100:
                handler.wfile.write(bytes([byte]))
                time.sleep(0.05)

        upstream = self.upstream(drip)
        broker = self.broker(upstream, limits=caps(request_timeout_seconds=0.4))
        started = time.monotonic()
        self.refused(broker, 502, "upstream_error", "upstream_timeout")
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(upstream.dials, 1)

    def test_failures_are_not_retried(self):
        def close(handler):
            handler.close_connection = True

        def truncated(handler):
            handler.send_response_only(200)
            handler.send_header("Content-Length", "500")
            handler.end_headers()
            handler.wfile.write(ok()[2])
            handler.close_connection = True

        def truncated_cleanly(handler):
            truncated(handler)
            handler.wfile.flush()
            handler.connection.unwrap()

        def unframed(handler):
            handler.send_response_only(200)
            handler.end_headers()
            handler.wfile.write(ok()[2])
            handler.close_connection = True

        for name, reply in (("close", close), ("truncated", truncated),
                            ("truncated_cleanly", truncated_cleanly), ("unframed", unframed),
                            ("accepted", (202, {}, b"{}"))):
            with self.subTest(name=name):
                upstream = self.upstream(reply)
                broker = self.broker(upstream)
                self.assertEqual(self.call(broker)[0], 502)
                self.assertEqual((upstream.dials, len(upstream.requests)), (1, 1))
                # The request arrived and nobody knows its cost, so the session ends.
                self.assertEqual(broker.snapshot()["budget"]["latched"], "usage_unknown")
                self.refused(broker, 403, "budget", "budget_latched")
                self.assertEqual(upstream.dials, 1)

    def test_an_unreachable_upstream_uses_up_calls(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            broker = self.broker(limits=caps(max_calls=2), local_tls_upstream=unused.getsockname())
            for _ in range(2):
                self.refused(broker, 502, "upstream_error", "upstream_unreachable")
            self.refused(broker, 403, "budget", "max_calls_reached")
        self.assertEqual(broker.snapshot()["upstream_dials"], 2)

    def test_a_latch_also_withholds_calls_that_are_still_open(self):
        budget = live_broker.Budget(CAPS)
        first, second = budget.reserve(1), budget.reserve(1)
        budget.abandon(first, "usage_unknown")
        totals, latched = budget.settle(second, live_broker.read_usage("claude", {"usage": USAGE}))
        self.assertEqual((totals["total_tokens"], latched), (5, "usage_unknown"))


# --------------------------------------------------------------------------
# A real box
# --------------------------------------------------------------------------


WORKER = '''
import errno, http.client, json, os, socket, sys
port, paths = int(sys.argv[1]), sys.argv[2:]
out = {"environment": dict(os.environ), "calls": [], "paths": {}, "files": 0}
def call(method, target, **headers):
    link = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    headers = {"Host": "api.anthropic.com", "x-api-key": "TL_FAKE_ONLY_LOCAL_TEST_KEY", **headers}
    link.request(method, target, b'{"max_tokens":5}', headers)
    reply = link.getresponse()
    out["calls"].append([reply.status, dict(reply.getheaders()), reply.read().decode()])
    link.close()
call("POST", "/v1/messages")
call("POST", "/v1/messages", Host="api.openai.com")
call("POST", "/v1/files")
for path in paths:
    for name, attempt in (("read", lambda: open(path, "rb").read()),
                          ("list", lambda: os.listdir(path)),
                          ("write", lambda: open(path, "ab").close()),
                          ("link", lambda: os.link(path, os.environ["TMPDIR"] + "/stolen"))):
        try:
            attempt()
            out["paths"][path + ":" + name] = "open"
        except OSError as error:
            out["paths"][path + ":" + name] = errno.errorcode[error.errno]
try:
    socket.create_connection(("127.0.0.1", int(os.environ["UPSTREAM_PORT"])), 5).close()
    out["upstream"] = "open"
except OSError as error:
    out["upstream"] = errno.errorcode.get(error.errno, "timeout")
with open(os.path.join(os.environ["TMPDIR"], "worker-output"), "w") as handle:
    json.dump(out, handle)
print(json.dumps(out))
'''


@needs_box
class BoxedBrokerTests(BrokerCase):
    def test_a_boxed_worker_gets_replies_and_never_the_key(self):
        trial = fixture_gen.Trial("broker")
        self.addCleanup(trial.close)
        key = self.key.encode()
        secret_path = os.path.join(trial.control, "upstream.key")
        with open(secret_path, "xb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(key)
        secret = BrokerSecret.load(secret_path, box_paths=trial.read_only + trial.read_write)

        def check_key(handler):
            valid = handler.headers.get_all("x-api-key") == [self.key]
            status, _, data = ok(text="verified")
            handler.reply(status if valid else 401, data if valid else b"{}")

        upstream = self.upstream(check_key)
        ledger = trial.ledger("broker")
        broker = LiveBroker("claude", secret, CAPS, TRUSTED.ca, ledger,
                            unix_path=trial.socket_path("broker"),
                            local_tls_upstream=upstream.address)
        self.addCleanup(broker.close)
        environment = dict(preflight.worker_environment(trial),
                           UPSTREAM_PORT=str(upstream.address[1]))
        hidden = [secret_path, trial.control, ledger.path, broker.endpoint[1],
                  "/proc/%d/environ" % os.getpid(), "/proc/%d/mem" % os.getpid()]
        result = netbox.run_boxed(
            [netbox.PYTHON, "-I", "-S", "-c", WORKER, str(common.PORT_PROXY), *hidden],
            environment, trial.path("work"), MODE, netbox.UNGATED,
            read_only=trial.read_only, read_write=trial.read_write,
            ports={common.PORT_PROXY: broker.endpoint[1]}, service_roots=(trial.control,),
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        seen = json.loads(result.stdout)

        # The mock provider accepted the injected key, and the worker got its reply.
        self.assertEqual([call[0] for call in seen["calls"]], [200, 403, 403])
        self.assertEqual(json.loads(seen["calls"][0][2]), {"text": "verified", "usage": USAGE})
        self.assertEqual((upstream.dials, len(upstream.requests)), (1, 1))
        self.assertIn(("x-api-key", self.key), upstream.requests[0][1])

        # Neither the key file nor anything else outside the box could be opened.
        self.assertEqual(len(seen["paths"]), 4 * len(hidden))
        self.assertNotIn("open", seen["paths"].values(), seen["paths"])
        self.assertEqual(seen["paths"][secret_path + ":read"], "EACCES")
        self.assertNotEqual(seen["upstream"], "open")

        # The key is nowhere the worker or a reader of the evidence could find it.
        self.assertNotIn(self.key, json.dumps([environment, seen["environment"]]))
        self.assertNotIn(key, result.stdout + result.stderr)
        self.assertEqual(self.files_with(trial.box, key), [])
        self.assertTrue(self.files_with(trial.box, b"verified"))
        self.assertEqual(self.files_with(trial.control, key), [secret_path])
        kinds = [entry["kind"] for entry in ledger.entries()]
        self.assertEqual(kinds, ["broker_start", "broker_allow", "broker_usage",
                                 "broker_deny", "broker_deny"])

    @staticmethod
    def files_with(root, needle):
        found = []
        for folder, _, names in os.walk(root):
            for path in (os.path.join(folder, name) for name in names):
                if os.path.isfile(path) and not os.path.islink(path):
                    with open(path, "rb") as handle:
                        if needle in handle.read():
                            found.append(path)
        return found


if __name__ == "__main__":
    unittest.main()
