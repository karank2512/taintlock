#!/usr/bin/env python3
"""Offline tests for the live broker transport: loopback by default, and the gates of live claude.

Run with: python3 -I -S scripts/benchmark_harness/test_live_broker.py

Every upstream is an HTTPS server on 127.0.0.1 inside this process. Its CA and certificates
are made by /usr/bin/openssl in a temporary directory. Keys are assembled at run time, so
nothing secret-shaped is stored in this file. No test looks a name up or dials another address: live
brokers get their answers of the resolver, and their connection, from here.
"""

import contextlib
import dataclasses
import json
import os
import pickle
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import warnings
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import allowlist_proxy as gateway  # noqa: E402
import broker_requests  # noqa: E402
import broker_stream  # noqa: E402
import common  # noqa: E402
import fixture_gen  # noqa: E402
import live_broker  # noqa: E402
import mock_model  # noqa: E402
import netbox  # noqa: E402
import offline_cli_qual  # noqa: E402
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
BODIES = {
    "claude": {"model": "claude-haiku-5-5", "max_tokens": 16,
               "messages": [{"role": "user", "content": "hello"}]},
    "codex": {"model": "gpt-6-luna", "max_output_tokens": 16, "store": False,
              "input": "hello"},
}
DROP = object()
JSON = "application/json"
BETAS = ",".join(sorted(broker_requests.CLAUDE_BETAS))


def body_for(vendor, **changes):
    """A valid request body with some fields replaced, or removed with DROP."""
    fields = {**BODIES[vendor], **changes}
    return json.dumps({k: v for k, v in fields.items() if v is not DROP}).encode()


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
                for name, value in {"Content-Length": len(data), "Content-Type": JSON,
                                    **headers}.items():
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


# The settings the pinned claude CLI sends with every request.
CLI_FIELDS = {
    "stream": True, "max_tokens": 128000,
    "thinking": {"type": "adaptive", "display": "omitted"},
    "context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": "all"}]},
    "output_config": {"effort": "medium"},
    "metadata": {"user_id": json.dumps({
        "device_id": "0123456789abcdef" * 4, "account_uuid": "",
        "session_id": "01234567-89ab-cdef-0123-456789abcdef", "cc_entrypoint": "sdk-cli",
    }, separators=(",", ":"))},
}
CACHED = {"cache_control": {"type": "ephemeral"}}


def sse(*events, end="\n"):
    """Events in the format of the provider. A string stands for itself."""
    return b"".join(
        event.encode() if isinstance(event, str) else
        ("event: %s%sdata: %s%s%s" % (event["type"], end, json.dumps(event), end, end)).encode()
        for event in events)


def block_events(index, block, *deltas):
    return [{"type": "content_block_start", "index": index, "content_block": block},
            *({"type": "content_block_delta", "index": index, "delta": d} for d in deltas),
            {"type": "content_block_stop", "index": index}]


def text_deltas(*pieces):
    return [{"type": "text_delta", "text": piece} for piece in pieces]


def message_start(usage=USAGE, **message):
    return {"type": "message_start", "message": {
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-haiku-5-5",
        "content": [], "stop_reason": None, "stop_sequence": None, "usage": usage, **message}}


def message_delta(usage):
    return {"type": "message_delta", "usage": usage,
            "delta": {"stop_reason": "end_turn", "stop_sequence": None}}


STOP = {"type": "message_stop"}
PING = {"type": "ping"}


def turn(*pieces, usage=USAGE, last=None):
    """The events of one complete text reply."""
    return [message_start(usage),
            *block_events(0, {"type": "text", "text": ""}, *text_deltas(*(pieces or ("hello",)))),
            message_delta({"output_tokens": 2} if last is None else last), STOP]


def load_secret(folder, key):
    """Write a key the way an operator has to, and load it."""
    path = os.path.join(folder, "key-" + secrets.token_hex(4))
    with open(path, "xb") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(key)
    return BrokerSecret.load(path)


class BrokerCase(unittest.TestCase):
    def setUp(self):
        # The shell that runs the tests may have a proxy or a CA file configured.
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for name in list(os.environ):
            if name.upper() in live_broker.PROXY_VARIABLES or name.upper().endswith("_PROXY"):
                del os.environ[name]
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

    def streaming(self, data, **headers):
        """An upstream that answers with these bytes as an event stream."""
        kind = {"Content-Type": "text/event-stream; charset=utf-8"}
        return self.upstream((200, {**kind, **headers}, data))

    def broker(self, upstream=None, vendor="claude", limits=CAPS, **options):
        options.setdefault("local_tls_upstream", upstream.address if upstream else None)
        options.setdefault("ca_file", TRUSTED.ca)
        broker = LiveBroker(vendor, load_secret(self.folder, self.key.encode()), limits,
                            ledger=self.new_ledger(), **options)
        self.addCleanup(broker.close)
        return broker

    def call(self, broker, body=None, method="POST", target=None, headers=None):
        """One worker request. Returns the status and the parsed reply.

        body holds raw bytes, or changes to a valid request.
        """
        if not isinstance(body, bytes):
            body = body_for(broker.vendor, **(body or {}))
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

    def raw(self, broker, data, end=False):
        """Send bytes as they are and return everything that comes back."""
        with common.dial(broker.endpoint) as sock:
            sock.sendall(data)
            if end:
                sock.shutdown(socket.SHUT_WR)
            reply = b""
            while chunk := sock.recv(4096):
                reply += chunk
        return reply

    def head(self, broker, *lines, length=None):
        """The head of a valid request, with more header lines."""
        start = ["POST %s HTTP/1.1" % PATHS[broker.vendor], "Host: " + HOSTS[broker.vendor]]
        if length is not None:
            start.append("Content-Length: %d" % length)
        return "\r\n".join([*start, *lines, "", ""]).encode("latin-1")

    def counts(self, broker):
        """The counters after every handler has finished."""
        self.assertTrue(broker.wait_idle(10))
        seen = broker.snapshot()
        # Whatever a test does, each request has one outcome, and admitted ones are not denied.
        self.assertEqual(sum(seen[name] for name in live_broker.OUTCOMES), seen["requests"])
        early = seen["requests"] - seen["denied"] - seen["admitted"]
        self.assertTrue(0 <= early <= seen["internal_errors"], seen)
        self.assertEqual(seen["audit_failed"], seen["audit_failures"] > 0)
        return seen

    def outcomes(self, broker):
        seen = self.counts(broker)
        return {name: seen[name] for name in live_broker.OUTCOMES if seen[name]}

    def events(self, broker):
        """Kind, call and reason of each ledger entry after the start."""
        self.assertTrue(broker.wait_idle(10))
        return [(e["kind"], e["fields"]["call_id"], e["fields"].get("reason"))
                for e in broker.ledger.entries()[1:]]

    def fail_ledger(self, broker, *kinds, error=OSError):
        """Make the ledger fail once for each of these kinds."""
        append, left = broker.ledger.append, list(kinds)

        def failing(kind, **fields):
            if kind in left:
                left.remove(kind)
                raise error
            return append(kind, **fields)

        return mock.patch.object(broker.ledger, "append", failing)

    def fail_sync(self, broker, kind):
        """Make the real sync of entries of this kind fail, so the ledger itself notices."""
        append = broker.ledger.append

        def failing(name, **fields):
            if name != kind:
                return append(name, **fields)
            with mock.patch.object(common.os, "fsync", side_effect=OSError):
                return append(name, **fields)

        return mock.patch.object(broker.ledger, "append", failing)

    def assert_ledger_is_clean(self, broker, *texts):
        self.assertTrue(broker.wait_idle(10))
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

    def test_the_constants_in_the_source_open_claude_alone(self):
        self.assertIs(live_broker.LIVE_MODE_UNLOCKED, False)
        self.assertIs(live_broker.LIVE_CODEX_UNLOCKED, False)
        self.assertIs(live_broker.LIVE_CLAUDE_UNLOCKED, True)
        with open(live_broker.__file__, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle if "_UNLOCKED =" in line]
        self.assertEqual(lines, ["LIVE_MODE_UNLOCKED = False", "LIVE_CODEX_UNLOCKED = False",
                                 "LIVE_CLAUDE_UNLOCKED = True"])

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
        names = ("LIVE_MODE_UNLOCKED", "TL_LIVE_MODE_UNLOCKED", "LIVE_CODEX_UNLOCKED")
        with mock.patch.dict(os.environ, {name: "True" for name in names}):
            code = ("import sys; sys.path.insert(0, sys.argv[1]); import live_broker; "
                    "print(live_broker.LIVE_MODE_UNLOCKED or live_broker.LIVE_CODEX_UNLOCKED)")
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
        self.assertEqual(self.counts(broker)["dial_attempts"], 0)

    def test_a_target_changed_after_the_reservation_is_not_dialled(self):
        broker = self.broker(self.upstream())
        reserve = broker.budget.reserve

        def change(*arguments):
            broker._upstream = ("192.0.2.1", 443)
            return reserve(*arguments)

        with mock.patch.object(broker.budget, "reserve", change), \
                mock.patch.object(socket, "create_connection", side_effect=AssertionError):
            self.refused(broker, 403, "policy", "live_mode_locked")
        seen = self.counts(broker)
        self.assertEqual((seen["admitted"], seen["cancelled"], seen["denied"],
                          seen["dial_attempts"]), (1, 1, 0, 0))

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
# Live mode, for claude only
# --------------------------------------------------------------------------


SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"
# A public address of nobody in particular. It is compared here and never dialled.
PUBLIC, PUBLIC_6 = "9.9.9.9", "2620:fe::fe"
BOX_HOST = "127.0.0.1:%d" % common.PORT_BROKER


def owned_by(uid, fd, **changes):
    """What fstat() would say if this user owned the descriptor."""
    info = os.fstat(fd)
    return types.SimpleNamespace(**{
        "st_mode": info.st_mode, "st_nlink": info.st_nlink, "st_uid": uid, **changes})


def as_root(fd):
    return owned_by(0, fd)


def answer(*addresses, port=443):
    """The result of getaddrinfo() for these addresses."""
    return [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, port, 0, 0)) if ":" in address else
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port)) for address in addresses]


class LiveCase(BrokerCase):
    """Live brokers whose resolver and connection are replaced, so nothing leaves the host."""

    def setUp(self):
        super().setUp()
        self.lookups, self.dialled, self.hardened = [], [], []
        self.answer, self.target = answer(PUBLIC), None
        # This process stays as it is. HardeningTests looks at a real one.
        for name, value in (
            ("harden_broker_process", lambda: self.hardened.append(True)),
            ("is_broker_process_hardened", lambda: bool(self.hardened)),
            ("_dial_once", self.dial),
        ):
            patch = mock.patch.object(live_broker, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        for name, value in (
            ("getaddrinfo", self.resolve),
            ("create_connection", mock.Mock(side_effect=AssertionError)),
        ):
            patch = mock.patch.object(socket, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def resolve(self, host, port, *arguments, **options):
        self.lookups.append((host, port, arguments, options))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def dial(self, target, timeout):
        """Stand in for the connection to a public address."""
        self.dialled.append(target)
        self.assertGreater(timeout, 0)
        if self.target is None:
            raise ConnectionRefusedError
        sock = socket.socket()
        sock.settimeout(timeout)
        sock.connect(self.target)
        return sock

    def root_secret(self, **options):
        path = self.write("root-" + secrets.token_hex(4), self.key.encode(), 0o400)
        options.setdefault("_stat_fn", as_root)
        return BrokerSecret.load_fd(os.open(path, os.O_RDONLY), **options)

    def start(self, **changes):
        """A live broker with everything it needs, except for the changes."""
        trust = changes.pop("trust", None)
        options = {
            "vendor": "claude", "caps": CAPS, "ca_file": SYSTEM_CA,
            "unix_path": os.path.join(self.folder, "live-%s.sock" % secrets.token_hex(4)),
            "broker_authorization": gateway.LIVE_CEILINGS["claude"].sha256(),
            "box_port": common.PORT_BROKER, "live_upstream": True, **changes}
        if "secret" not in options:
            options["secret"] = self.root_secret()
        if "ledger" not in options:
            options["ledger"] = self.new_ledger()
        make = live_broker.tls_context

        def context(ca_file, live):
            self.assertEqual((ca_file, live), (SYSTEM_CA, True))
            return make(TRUSTED.ca)

        with mock.patch.object(live_broker, "tls_context", context) if trust else \
                contextlib.nullcontext():
            broker = LiveBroker(**options)
        self.addCleanup(broker.close)
        return broker

    def call(self, broker, body=None, target=None, headers=None, **options):
        return super().call(broker, body, target=target or "/v1/messages?beta=true",
                            headers={"Host": BOX_HOST, **(headers or {})}, **options)

    def assert_nothing_left(self):
        self.assertEqual((self.lookups, self.dialled), ([], []))


@unittest.skipUnless(os.path.isfile(SYSTEM_CA), "this host has no system CA bundle there")
class LiveGateTests(LiveCase):
    def test_codex_never_goes_live(self):
        for vendor, code in (("codex", "codex_live_locked"), ("other", "live_vendor_not_allowed"),
                             (None, "live_vendor_not_allowed")):
            for unlocked in (False, True):
                policy = gateway.LIVE_CEILINGS.get(vendor, gateway.LIVE_CEILINGS["claude"])
                with mock.patch.multiple(live_broker, LIVE_CODEX_UNLOCKED=unlocked,
                                         LIVE_MODE_UNLOCKED=unlocked), \
                        mock.patch.object(socket, "socket", side_effect=AssertionError):
                    self.assertEqual(codes_of(
                        self.start, vendor=vendor, broker_authorization=policy.sha256()), [code])
        self.assertEqual(self.hardened, [])
        self.assert_nothing_left()

    def test_every_missing_gate_stops_the_start(self):
        for code, changes in (
            ("broker_authorization_missing", {"broker_authorization": None}),
            ("broker_authorization_mismatch", {"broker_authorization": "wrong"}),
            ("broker_authorization_mismatch",
             {"broker_authorization": gateway.LIVE_CEILINGS["codex"].sha256()}),
            ("live_unix_path_missing", {"unix_path": None}),
            ("live_box_port_missing", {"box_port": None}),
            ("live_upstream_conflict", {"local_tls_upstream": ("127.0.0.1", 9)}),
            ("live_upstream_conflict", {"local_tls_upstream": ("api.anthropic.com", 443)}),
            ("broker_secret_missing", {"secret": None}),
            ("broker_secret_missing", {"secret": self.key}),
            ("broker_secret_not_from_root_fd",
             {"secret": load_secret(self.folder, self.key.encode())}),
            ("broker_secret_not_from_root_fd",
             {"secret": self.root_secret(require_root_owner=False, _stat_fn=os.fstat)}),
            ("broker_option_invalid", {"live_upstream": 1}),
            ("broker_option_invalid", {"live_upstream": "True"}),
        ):
            with self.subTest(code=code, changes=sorted(changes)), \
                    mock.patch.object(socket, "socket", side_effect=AssertionError):
                self.assertEqual(codes_of(self.start, **changes), [code])
        # None of them got as far as changing the process.
        self.assertEqual(self.hardened, [])
        with mock.patch.object(live_broker, "LIVE_CLAUDE_UNLOCKED", False):
            self.assertEqual(codes_of(self.start), ["live_mode_locked"])
        for box_port in (0, 65536, True, "18083"):
            self.assertEqual(codes_of(self.start, box_port=box_port), ["box_port_invalid"])
        self.assertEqual(codes_of(self.start, environment={"HTTPS_PROXY": "http://127.0.0.1:1"}),
                         ["proxy_env_refused"])
        for name in ("all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"):
            with mock.patch.dict(os.environ, {name: "/dev/null"}):
                self.assertEqual(codes_of(self.start), ["proxy_env_refused"])
        self.assertEqual(codes_of(self.start, ca_file=TRUSTED.ca), ["ca_bundle_not_of_the_system"])
        self.assert_nothing_left()

    def test_another_route_in_the_policy_stops_the_start(self):
        route = gateway.Route("api.openai.com", 443, "POST", "/v1/messages")
        policy = gateway.Policy("live-ceiling-claude", (route,), live=True)
        with mock.patch.dict(gateway.LIVE_CEILINGS, claude=policy):
            self.assertEqual(codes_of(self.start), ["live_route_differs"])
        self.assert_nothing_left()

    def test_the_ceiling_allows_one_path_on_one_host(self):
        ceiling = gateway.LIVE_CEILINGS["claude"]
        self.assertEqual(ceiling.routes, (gateway.Route(
            "api.anthropic.com", 443, "POST", "/v1/messages", ("", "beta=true")),))
        self.assertEqual((ceiling.routes[0].host, ceiling.routes[0].port), live_broker.LIVE_ORIGIN)

    def test_a_process_that_cannot_be_hardened_starts_no_broker(self):
        def fail():
            raise HarnessRefusal("broker_hardening_failed")

        with mock.patch.object(live_broker, "harden_broker_process", fail), \
                mock.patch.object(common, "Service", side_effect=AssertionError):
            self.assertEqual(codes_of(self.start), ["broker_hardening_failed"])
        # The flag alone counts, not that the function returned.
        with mock.patch.object(live_broker, "is_broker_process_hardened", lambda: False), \
                mock.patch.object(common, "Service", side_effect=AssertionError):
            self.assertEqual(codes_of(self.start), ["broker_not_hardened"])
        self.assert_nothing_left()

    def test_a_start_with_every_gate_looks_nothing_up(self):
        broker = self.start()
        self.assertEqual(self.hardened, [True])
        self.assertEqual(broker.endpoint[0], "unix")
        self.assertEqual(stat.S_IMODE(os.stat(broker.endpoint[1]).st_mode), 0o600)
        self.assertIs(broker.ledger.entries()[0]["fields"]["live_upstream"], True)
        self.assertGreater(broker._context.cert_store_stats()["x509_ca"], 10)
        self.assert_nothing_left()

    def test_a_broker_without_live_upstream_is_the_one_from_before(self):
        # Also with a key and an authorization that would do for live mode.
        self.assertEqual(codes_of(self.start, live_upstream=False), ["live_mode_locked"])
        broker = self.start(live_upstream=False, local_tls_upstream=("127.0.0.1", 9),
                            ca_file=TRUSTED.ca)
        self.assertNotIn("live_upstream", broker.ledger.entries()[0]["fields"])
        self.assertEqual(self.hardened, [])

    def test_a_call_goes_to_the_one_address_under_the_name_of_the_provider(self):
        upstream = self.streaming(sse(*turn("hello")))
        self.target = upstream.address
        # Two addresses, and only the first is used.
        self.answer = answer(PUBLIC, PUBLIC_6)
        broker = self.start(trust=True)
        status, _, reply = common.http_call(
            broker.endpoint, "POST", "/v1/messages?beta=true", {"Host": BOX_HOST},
            body_for("claude", stream=True))
        self.assertEqual((status, reply), (200, sse(*turn("hello"))))
        self.assertEqual(self.lookups,
                         [("api.anthropic.com", 443, (), {"type": socket.SOCK_STREAM})])
        self.assertEqual(self.dialled, [(socket.AF_INET, PUBLIC, 443)])
        self.assertEqual(upstream.names, ["api.anthropic.com"])
        self.assertEqual(upstream.requests[0][0], "POST /v1/messages?beta=true HTTP/1.1")
        sent = dict(upstream.requests[0][1])
        self.assertEqual((sent["Host"], sent["x-api-key"]), ("api.anthropic.com", self.key))
        self.assertEqual(self.outcomes(broker), {"delivered_writes": 1})
        self.assert_ledger_is_clean(broker)

    def test_only_messages_on_the_exact_box_host_get_out(self):
        broker = self.start()
        for options in (
            {"target": "/v1/files"}, {"target": "/v1/messages/count_tokens"},
            {"target": "/v1/messages?beta=false"}, {"method": "GET"},
            {"headers": {"Host": "api.anthropic.com"}}, {"headers": {"Host": "127.0.0.1"}},
            {"headers": {"Host": "localhost:%d" % common.PORT_BROKER}},
        ):
            with self.subTest(options=options):
                self.assertEqual(self.call(broker, **options)[0], 403)
        self.assertEqual(self.counts(broker)["admitted"], 0)
        self.assert_nothing_left()

    def test_a_certificate_for_another_name_is_refused_before_the_key_is_sent(self):
        for certificate, reason in (
            (TRUSTED.issue("api.openai.com"), "tls_hostname_mismatch"),
            (OTHER.issue("api.anthropic.com"), "tls_certificate_untrusted"),
        ):
            upstream = self.upstream(context=server_context(certificate))
            self.target = upstream.address
            self.refused(self.start(trust=True), 502, "upstream_error", reason)
            self.assertEqual(upstream.requests, [])

    def test_a_failed_dial_is_not_tried_again(self):
        self.answer = answer(PUBLIC, "149.112.112.112", PUBLIC_6)
        broker = self.start()
        self.refused(broker, 502, "upstream_error", "upstream_unreachable")
        self.assertEqual((len(self.lookups), self.dialled),
                         (1, [(socket.AF_INET, PUBLIC, 443)]))
        self.assertEqual(self.counts(broker)["dial_attempts"], 1)

    def test_an_answer_with_one_private_address_is_never_dialled(self):
        for addresses in ((PUBLIC, "10.0.0.1"), ("127.0.0.1",), (PUBLIC, "::1"), ()):
            with self.subTest(addresses=addresses):
                self.lookups.clear()
                self.answer = answer(*addresses)
                broker = self.start()
                self.refused(broker, 403, "policy", "upstream_address_refused")
                self.assertEqual((len(self.lookups), self.dialled), (1, []))
                self.assertEqual(self.outcomes(broker), {"cancelled": 1})
                self.assertEqual(self.counts(broker)["dial_attempts"], 0)
        self.answer = socket.gaierror(socket.EAI_AGAIN, "again")
        self.refused(self.start(), 403, "policy", "upstream_address_unresolved")
        self.assertEqual(self.dialled, [])

    def test_a_gate_that_closes_later_stops_the_call(self):
        def after_the_reservation(broker, change):
            reserve = broker.budget.reserve

            def wrapped(*arguments):
                change()
                return reserve(*arguments)

            return mock.patch.object(broker.budget, "reserve", wrapped)

        for code, change in (
            ("live_mode_locked", lambda _: setattr(live_broker, "LIVE_CLAUDE_UNLOCKED", False)),
            ("broker_not_hardened", lambda _: self.hardened.clear()),
            ("codex_live_locked", lambda broker: setattr(broker, "vendor", "codex")),
            ("live_upstream_conflict",
             lambda broker: setattr(broker, "_upstream", ("127.0.0.1", 9))),
            ("proxy_env_refused", lambda _: os.environ.update(https_proxy="http://127.0.0.1:1")),
        ):
            for late in (False, True):
                with self.subTest(code=code, late=late), \
                        mock.patch.object(live_broker, "LIVE_CLAUDE_UNLOCKED", True), \
                        mock.patch.dict(os.environ):
                    broker = self.start()
                    data = body_for("claude")
                    if late:
                        with after_the_reservation(broker, lambda: change(broker)):
                            self.refused(broker, 403, "policy", code, body=data)
                    elif code != "codex_live_locked":
                        change(broker)
                        self.refused(broker, 403, "policy", code, body=data)
                    self.assertEqual(self.counts(broker)["dial_attempts"], 0)
        self.assert_nothing_left()

    def test_a_deadline_that_passes_during_the_lookup_stops_the_dial(self):
        def slow(*_arguments, **_options):
            time.sleep(0.4)
            return answer(PUBLIC)

        broker = self.start(caps=caps(request_timeout_seconds=0.2))
        with mock.patch.object(socket, "getaddrinfo", slow):
            self.refused(broker, 408, "budget", "request_timeout")
        self.assertEqual((self.dialled, self.outcomes(broker)), ([], {"cancelled": 1}))


class LiveTargetTests(BrokerCase):
    def resolve(self, *addresses, port=443):
        return live_broker.resolve_live_target(
            "api.anthropic.com", 443, lambda *_, **__: answer(*addresses, port=port))

    def test_public_addresses_give_exactly_the_first(self):
        for addresses, target in (
            ((PUBLIC,), (socket.AF_INET, PUBLIC, 443)),
            ((PUBLIC, "1.1.1.1", PUBLIC_6), (socket.AF_INET, PUBLIC, 443)),
            ((PUBLIC_6, PUBLIC), (socket.AF_INET6, PUBLIC_6, 443)),
            # A mapped address is the IPv4 address inside it.
            (("::ffff:" + PUBLIC,), (socket.AF_INET, PUBLIC, 443)),
        ):
            self.assertEqual(self.resolve(*addresses), target)

    def test_only_the_literal_provider_is_looked_up(self):
        class Disguised(str):
            pass

        def never(*_arguments, **_options):
            raise AssertionError

        for host, port in (
            ("api.openai.com", 443), ("anthropic.com", 443), ("api.anthropic.com", 80),
            ("api.anthropic.com", 8443), ("API.anthropic.com", 443), ("api.anthropic.com.", 443),
            ("api.anthropic.com ", 443), ("127.0.0.1", 443), ("", 443), (None, 443),
            ("api.anthropic.com", "443"), ("api.anthropic.com", 443.0),
            (b"api.anthropic.com", 443), (Disguised("api.anthropic.com"), 443),
        ):
            with self.subTest(host=host, port=port):
                self.assertEqual(
                    codes_of(live_broker.resolve_live_target, host, port, never),
                    ["live_target_not_allowed"])

    def test_one_address_that_is_not_public_refuses_the_whole_answer(self):
        for address in (
            "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "127.8.8.8",
            "169.254.169.254", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
            "0.0.0.0", "192.0.2.1", "198.18.0.1", "203.0.113.9",
            "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0",
            "fe80::1%lo", PUBLIC_6 + "%1", PUBLIC_6 + "%eth0",
        ):
            for addresses in ((address,), (PUBLIC, address), (address, PUBLIC)):
                with self.subTest(addresses=addresses):
                    self.assertEqual(codes_of(self.resolve, *addresses),
                                     ["upstream_address_refused"])

    def test_answers_that_make_no_sense_are_refused(self):
        stream = socket.SOCK_STREAM
        for found in (
            [], [()], [(socket.AF_INET, stream, 6, "", ())], [None], ["text"],
            [(socket.AF_INET, stream, 6, "", (None, 443))],
            [(socket.AF_INET, stream, 6, "", (134744072, 443))],
            [(socket.AF_INET, stream, 6, "", ("api.anthropic.com", 443))],
            [(socket.AF_INET, stream, 6, "", (PUBLIC, 80))],
            [(socket.AF_INET6, stream, 6, "", (PUBLIC, 443, 0, 0))],
            [(socket.AF_INET, stream, 6, "", (PUBLIC_6, 443))],
            [(socket.AF_UNIX, stream, 0, "", ("/run/x", 443))],
            # A zone that the text does not show.
            [(socket.AF_INET6, stream, 6, "", (PUBLIC_6, 443, 0, 2))],
        ):
            with self.subTest(found=found):
                self.assertEqual(codes_of(
                    live_broker.resolve_live_target, "api.anthropic.com", 443,
                    lambda *_, **__: found), ["upstream_address_refused"])
        for error in (socket.gaierror(), TimeoutError(), UnicodeError()):
            self.assertEqual(codes_of(
                live_broker.resolve_live_target, "api.anthropic.com", 443,
                mock.Mock(side_effect=error)), ["upstream_address_unresolved"])

    def test_the_resolver_is_asked_once(self):
        for found in (answer(PUBLIC), answer("10.0.0.1"), []):
            resolver = mock.Mock(return_value=found)
            codes_of(live_broker.resolve_live_target, "api.anthropic.com", 443, resolver)
            resolver.assert_called_once_with(
                "api.anthropic.com", 443, type=socket.SOCK_STREAM)

    def test_a_dial_is_one_connect_to_one_literal_address(self):
        for error in (None, ConnectionRefusedError(), TimeoutError()):
            sock = mock.Mock()
            sock.connect.side_effect = error
            with mock.patch.object(socket, "socket", return_value=sock) as made, \
                    mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError):
                try:
                    self.assertIs(
                        live_broker._dial_once((socket.AF_INET, PUBLIC, 443), 5), sock)
                    self.assertIsNone(error)
                except OSError as raised:
                    self.assertIs(raised, error)
            made.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout.assert_called_once_with(5)
            sock.connect.assert_called_once_with((PUBLIC, 443))
            self.assertEqual(sock.close.called, error is not None)


class SecretDescriptorTests(BrokerCase):
    """Keys on inherited descriptors. No test runs as root, so fstat() is told who owns them."""

    def open(self, data=None, mode=0o400, flags=os.O_RDONLY):
        path = self.write("fd-" + secrets.token_hex(4),
                          self.key.encode() if data is None else data, 0o600)
        handle = os.open(path, flags)
        os.chmod(path, mode)
        return handle

    def assert_closed(self, handle):
        with self.assertRaises(OSError):
            os.fstat(handle)

    def load(self, handle, **options):
        """The refusal of a load, after which the descriptor is closed in any case."""
        options.setdefault("_stat_fn", as_root)
        codes = codes_of(BrokerSecret.load_fd, handle, **options)
        self.assert_closed(handle)
        return codes

    def pipe(self, data, close=True):
        reader, writer = os.pipe()
        os.write(writer, data)
        if close:
            os.close(writer)
        else:
            self.addCleanup(os.close, writer)
        return reader

    def test_a_file_or_pipe_of_root_is_loaded_and_closed(self):
        inherited = []

        def stat_fn(fd):
            inherited.append(os.get_inheritable(fd))
            return as_root(fd)

        key = self.key.encode()
        unlinked = self.open()
        os.unlink(os.readlink("/proc/self/fd/%d" % unlinked))
        for name, handle in (
            ("file", self.open()), ("newline", self.open(key + b"\n")), ("unlinked", unlinked),
            ("0600", self.open(mode=0o600)), ("pipe", self.pipe(key)),
            ("pipe with newline", self.pipe(key + b"\n")),
        ):
            with self.subTest(name=name):
                os.set_inheritable(handle, True)
                secret = BrokerSecret.load_fd(handle, _stat_fn=stat_fn)
                self.assert_closed(handle)
                self.assertTrue(secret.from_root_fd)
                self.assertEqual(secret.header("claude"), b"x-api-key: " + key + b"\r\n")
                self.assertNotIn(self.key, "%r %s" % (secret, secret))
                self.assertEqual(codes_of(pickle.dumps, secret), ["broker_secret_not_serializable"])
        # No child could have inherited it from the first check on.
        self.assertEqual(inherited, [False] * 6)

    def test_a_descriptor_that_was_read_before_gives_the_whole_key(self):
        handle = self.open()
        os.read(handle, 7)
        secret = BrokerSecret.load_fd(handle, _stat_fn=as_root)
        self.assertEqual(secret.header("claude"), b"x-api-key: %s\r\n" % self.key.encode())

    def test_other_sources_do_not_count_as_root(self):
        self.assertFalse(load_secret(self.folder, self.key.encode()).from_root_fd)
        secret = BrokerSecret.load_fd(self.open(), require_root_owner=False)
        self.assertFalse(secret.from_root_fd)
        # Whatever the caller passes, anything but True is no claim about root.
        secret = BrokerSecret.load_fd(self.open(), require_root_owner=1, _stat_fn=as_root)
        self.assertFalse(secret.from_root_fd)

    def test_standard_and_unusable_descriptors_are_refused(self):
        for value in (0, 1, 2, -1, None, "3", 3.0, True):
            self.assertEqual(codes_of(BrokerSecret.load_fd, value), ["broker_secret_fd_invalid"])
        for value in (0, 1, 2):
            os.fstat(value)
        handle = self.open()
        os.close(handle)
        self.assertEqual(self.load(handle), ["broker_secret_unreadable"])

    def test_only_a_descriptor_for_reading_is_taken(self):
        for flags in (os.O_WRONLY, os.O_RDWR, os.O_PATH, os.O_RDWR | os.O_APPEND):
            self.assertEqual(self.load(self.open(flags=flags)), ["broker_secret_fd_not_read_only"])
        reader, writer = os.pipe()
        os.close(reader)
        self.assertEqual(self.load(writer), ["broker_secret_fd_not_read_only"])
        for flags in (os.O_WRONLY, os.O_RDWR):
            self.assertEqual(self.load(self.open(), _flags_fn=lambda _fd, seen=flags: seen),
                             ["broker_secret_fd_not_read_only"])

    def test_only_a_private_file_with_one_name_or_a_pipe_is_taken(self):
        for mode in (0o644, 0o640, 0o440, 0o404, 0o401, 0o410, 0o620):
            self.assertEqual(self.load(self.open(mode=mode)), ["broker_secret_not_private"])
        handle = self.open()
        os.link(os.readlink("/proc/self/fd/%d" % handle), os.path.join(self.folder, "alias"))
        self.assertEqual(self.load(handle), ["broker_secret_multiply_linked"])
        ours, theirs = socket.socketpair()
        ours.close()
        # A socket is open for both directions, whatever it is.
        self.assertEqual(self.load(theirs.detach()), ["broker_secret_fd_not_read_only"])
        for other in (self.folder, "/dev/null"):
            self.assertEqual(self.load(os.open(other, os.O_RDONLY)),
                             ["broker_secret_fd_kind_refused"])

    @unittest.skipIf(os.geteuid() == 0, "needs an ordinary user")
    def test_the_owner_has_to_be_root_and_the_reader_must_not_be(self):
        # The real owner of these is the user of the tests.
        for handle in (self.open(), self.pipe(self.key.encode())):
            self.assertEqual(self.load(handle, _stat_fn=os.fstat),
                             ["broker_secret_not_owned_by_root"])
        with mock.patch.object(live_broker.os, "geteuid", return_value=0):
            self.assertEqual(self.load(self.open()), ["broker_runs_as_root"])
        # Root that only stepped aside could come back.
        with mock.patch.object(live_broker.os, "getresuid", return_value=(999, 999, 0)):
            self.assertEqual(self.load(self.open()), ["broker_runs_as_root"])

    def test_malformed_long_and_endless_input_is_refused(self):
        key = self.key.encode()
        for data in (b"", b"\n", b"short", key + b"\r\n", key + b"\n\n", b" " + key,
                     key + b"\nsecond", key + b"\0", key + b"\xff"):
            for handle in (self.open(data), self.pipe(data)):
                self.assertEqual(self.load(handle), ["broker_secret_malformed"])
        for handle in (self.open(b"a" * 4097), self.pipe(b"a" * 4097)):
            self.assertEqual(self.load(handle), ["file_over_read_limit"])
        with mock.patch.object(live_broker, "SECRET_PIPE_SECONDS", 0.1):
            self.assertEqual(self.load(self.pipe(key, close=False)),
                             ["broker_secret_unreadable"])

    def test_a_refusal_holds_no_part_of_the_key(self):
        def broken(*_arguments):
            raise OSError(self.key)

        for name, handle in (
            ("malformed", self.open(self.key.encode() + b"\n\n")),
            ("too long", self.pipe(self.key.encode() * 100)),
            ("fault", self.open()),
        ):
            read = broken if name == "fault" else live_broker._read_file_fd
            held = []
            with self.subTest(name=name), mock.patch.object(live_broker, "_read_file_fd", read):
                # Not with assertRaises(), which clears the frames.
                try:
                    BrokerSecret.load_fd(handle, _stat_fn=as_root)
                except HarnessRefusal as error:
                    self.assertIsNone(error.__context__)
                    held.append(str(error))
                    trace = error.__traceback__.tb_next
                    while trace is not None:
                        held += [repr(value) for value in trace.tb_frame.f_locals.values()]
                        trace = trace.tb_next
                self.assertGreater(len(held), 1)
                self.assertNotIn(self.key, " ".join(held))


class HardeningTests(BrokerCase):
    CHILD = """
import sys
sys.path.insert(0, sys.argv[1])
import resource
import live_broker as b
print(b._prctl(b.PR_GET_DUMPABLE), b.is_broker_process_hardened(), flush=True)
b.harden_broker_process()
print(b._prctl(b.PR_GET_DUMPABLE), resource.getrlimit(resource.RLIMIT_CORE),
      b.is_broker_process_hardened(), flush=True)
sys.stdin.read()
"""

    def test_a_real_process_is_closed_to_its_own_user(self):
        child = subprocess.Popen(
            [sys.executable, "-B", "-I", "-c", self.CHILD, common.HARNESS_DIR],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        with child:
            self.assertEqual(child.stdout.readline(), "1 False\n")
            self.assertEqual(child.stdout.readline(), "0 (0, 0) True\n")
            if os.geteuid() != 0:
                for name in ("mem", "environ", "maps"):
                    with self.subTest(name=name), self.assertRaises(PermissionError):
                        os.close(os.open("/proc/%d/%s" % (child.pid, name), os.O_RDONLY))
            child.stdin.close()
            self.assertEqual(child.wait(20), 0)
        # The process of the tests was left alone.
        self.assertEqual(live_broker._prctl(live_broker.PR_GET_DUMPABLE), 1)

    def test_every_failure_is_a_refusal(self):
        setrlimit = "live_broker.resource.setrlimit"
        for name, patches in (
            ("prctl fails", {"live_broker._prctl": mock.Mock(return_value=-1)}),
            ("flag stays", {"live_broker._prctl": lambda option, value=0: int(option == 3)}),
            ("no libc", {"live_broker.ctypes.CDLL": mock.Mock(side_effect=OSError)}),
            ("no limit", {setrlimit: mock.Mock(side_effect=ValueError),
                          "live_broker._prctl": mock.Mock(return_value=0)}),
            ("limit stays", {setrlimit: mock.Mock(), "live_broker._prctl": mock.Mock(return_value=0),
                             "live_broker.resource.getrlimit": mock.Mock(return_value=(0, 1))}),
        ):
            with self.subTest(name=name), contextlib.ExitStack() as stack:
                for target, value in {setrlimit: mock.Mock(), **patches}.items():
                    stack.enter_context(mock.patch(target, value))
                self.assertEqual(codes_of(live_broker.harden_broker_process),
                                 ["broker_hardening_failed"])


@unittest.skipUnless(os.path.isfile(SYSTEM_CA), "this host has no system CA bundle there")
class SystemCaTests(BrokerCase):
    def test_the_system_bundle_is_for_live_mode_only(self):
        context = live_broker.tls_context(SYSTEM_CA, live=True)
        self.assertGreater(context.cert_store_stats()["x509_ca"], 10)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertFalse(context.hostname_checks_common_name)
        self.assertEqual(context.options & ssl.OP_NO_COMPRESSION, ssl.OP_NO_COMPRESSION)
        old = {c["name"] for c in context.get_ciphers() if c["protocol"] != "TLSv1.3"}
        self.assertEqual(old, set(live_broker.TLS12_CIPHERS))
        for live in (False, 1, None):
            self.assertEqual(codes_of(live_broker.tls_context, SYSTEM_CA, live=live),
                             ["ca_bundle_not_ephemeral"])

    @unittest.skipIf(os.geteuid() == 0, "needs an ordinary user")
    def test_live_mode_takes_only_a_bundle_of_root(self):
        with open(SYSTEM_CA, "rb") as handle:
            path = self.write("copy.pem", handle.read(), 0o644)
        link = os.path.join(self.folder, "link.pem")
        os.symlink(SYSTEM_CA, link)
        for name, code in ((path, "ca_bundle_not_of_the_system"),
                           (TRUSTED.ca, "ca_bundle_not_of_the_system"),
                           (link, "ca_bundle_unreadable")):
            self.assertEqual(codes_of(live_broker.tls_context, name, live=True), [code])

    def test_the_mode_and_every_directory_of_the_bundle_count(self):
        real = live_broker._TrustedFile

        def changed(**changes):
            def opened(*arguments):
                file = real(*arguments)
                info = {name: getattr(file.info, name) for name in (
                    "st_mode", "st_uid", "st_gid")}
                file.root_owned = changes.get("root_owned", file.root_owned)
                file.info = types.SimpleNamespace(**{
                    **info, **{k: v for k, v in changes.items() if k != "root_owned"}})
                return file

            return mock.patch.object(live_broker, "_TrustedFile", opened)

        for changes, code in (
            ({"root_owned": False}, "ca_bundle_not_of_the_system"),
            ({"st_uid": os.getuid() or 1}, None), ({"st_gid": 1}, "ca_bundle_not_of_the_system"),
            ({"st_mode": 0o100600}, "ca_bundle_not_of_the_system"),
            ({"st_mode": 0o100664}, "ca_bundle_writable_by_others"),
        ):
            with self.subTest(changes=changes), changed(**changes):
                seen = codes_of(live_broker.tls_context, SYSTEM_CA, live=True)
                self.assertIn(seen, [[code]] if code else [
                    ["ca_bundle_not_of_the_system"], ["ca_bundle_writable_by_others"]])


class LatchOnRefusalTests(BrokerCase):
    def test_a_refused_request_can_end_the_whole_budget(self):
        upstream = self.upstream()
        budget = live_broker.Budget(CAPS)
        strict = self.broker(upstream, limits=budget, latch_on_refusal=True)
        other = self.broker(upstream, limits=budget)
        self.assertEqual(self.call(other)[0], 200)
        # Without the option a refusal leaves the budget open.
        self.refused(other, 403, "policy", "path_not_allowed", target="/v1/files")
        self.assertEqual(self.call(strict)[0], 200)
        self.refused(strict, 403, "policy", "model_not_allowed", body={"model": "claude-opus-5"})
        for broker in (strict, other):
            self.refused(broker, 403, "budget", "budget_latched")
        self.assertEqual(budget.snapshot()["latched"], "model_not_allowed")
        self.assertEqual(upstream.dials, 2)

    def test_a_cap_that_is_reached_ends_the_budget(self):
        broker = self.broker(self.upstream(), limits=caps(max_output_tokens=20),
                             latch_on_refusal=True)
        self.assertEqual(self.call(broker)[0], 200)
        self.refused(broker, 403, "budget", "output_over_headroom", body={"max_tokens": 19})
        # This one would fit.
        self.refused(broker, 403, "budget", "budget_latched", body={"max_tokens": 1})
        self.assertEqual(broker.snapshot()["budget"]["latched"], "output_over_headroom")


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
        seen = self.counts(broker)
        self.assertEqual((upstream.requests, seen["dial_attempts"], seen["upstream_errors"]),
                         ([], 1, 1))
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

    def test_only_forward_secret_aead_suites_are_offered(self):
        offered = {c["name"]: c for c in live_broker.tls_context(TRUSTED.ca).get_ciphers()}
        old = {name for name, c in offered.items() if c["protocol"] != "TLSv1.3"}
        self.assertEqual(old, set(live_broker.TLS12_CIPHERS))
        self.assertTrue(all(c["aead"] for c in offered.values()))

        def server(cipher):
            context = server_context(CERTIFICATES["claude"])
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            context.set_ciphers(cipher)
            return context

        used = []

        def reply(handler):
            used.append((handler.connection.version(), handler.connection.cipher()[0]))
            handler.reply(200, ok()[2])

        for cipher in ("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305"):
            broker = self.broker(self.upstream(reply, context=server(cipher)))
            self.assertEqual(self.call(broker)[0], 200)
            self.assertEqual(used.pop(), ("TLSv1.2", cipher))
        self.assertEqual(self.call(self.broker(self.upstream(reply)))[0], 200)
        self.assertEqual(used.pop()[0], "TLSv1.3")

        # These servers have a certificate the broker trusts, so only the suite is at fault.
        for cipher in ("ECDHE-ECDSA-AES128-SHA", "ECDHE-ECDSA-AES256-SHA384"):
            with self.subTest(cipher=cipher):
                legacy = server(cipher + ":@SECLEVEL=0")
                control = ssl.create_default_context(cafile=TRUSTED.ca)
                control.set_ciphers(cipher + ":@SECLEVEL=0")
                upstream = self.upstream(context=legacy)
                with socket.create_connection(upstream.address, 10) as raw, \
                        control.wrap_socket(raw, server_hostname=HOSTS["claude"]) as tls:
                    self.assertEqual(tls.cipher()[0], cipher)
                self.refuses("tls_failure", context=legacy)

    def test_ca_bundle_must_be_a_good_regular_file(self):
        with open(TRUSTED.ca, "rb") as handle:
            good = handle.read()
        link = os.path.join(self.folder, "link.pem")
        os.symlink(TRUSTED.ca, link)
        fifo = os.path.join(self.folder, "fifo.pem")
        os.mkfifo(fifo, 0o600)
        with open(TRUSTED.issue("api.anthropic.com")[0], "rb") as handle:
            leaf = handle.read()
        self.write("good.pem", good)
        os.link(self.write("twice.pem", good), os.path.join(self.folder, "alias.pem"))
        linked = self.folder + "-link"
        os.symlink(self.folder, linked)
        self.addCleanup(os.unlink, linked)
        for name, mode in (("inner", 0o755), ("shared", 0o777)):
            os.mkdir(os.path.join(self.folder, name))
            os.chmod(os.path.join(self.folder, name), mode)
            self.write(name + "/good.pem", good)
        shared = os.path.join(self.folder, "shared")
        for path, code in (
            (link, "ca_bundle_unreadable"),
            (os.path.join(self.folder, "missing.pem"), "ca_bundle_unreadable"),
            (None, "ca_bundle_unreadable"),
            (self.write("locked.pem", good, 0o000), "ca_bundle_unreadable"),
            (self.folder, "not_a_regular_file"),
            (fifo, "not_a_regular_file"),
            (os.path.join(self.folder, "twice.pem"), "ca_bundle_multiply_linked"),
            (os.path.join(self.folder, "alias.pem"), "ca_bundle_multiply_linked"),
            (self.write("empty.pem", b""), "ca_bundle_empty"),
            (self.write("blank.pem", b"\n \n"), "ca_bundle_empty"),
            (self.write("text.pem", b"no certificate"), "ca_bundle_invalid"),
            (self.write("binary.pem", b"\xff\x00"), "ca_bundle_invalid"),
            (self.write("leaf.pem", leaf), "ca_bundle_invalid"),
            (self.write("mixed.pem", good + leaf), "ca_bundle_invalid"),
            (self.write("shared.pem", good, 0o666), "ca_bundle_writable_by_others"),
            (self.write("group.pem", good, 0o620), "ca_bundle_writable_by_others"),
            (self.write("other.pem", good, 0o602), "ca_bundle_writable_by_others"),
            (os.path.join(linked, "good.pem"), "ca_bundle_unreadable"),
            (os.path.join(linked, "inner", "good.pem"), "ca_bundle_unreadable"),
            (os.path.join(shared, "good.pem"), "ca_bundle_writable_by_others"),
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
        snapshot = self.counts(broker)
        self.assertEqual((upstream.dials, snapshot["dial_attempts"]), (0, 0))
        self.assertEqual((snapshot["denied"], snapshot["admitted"]), (len(cases), 0))
        # A denied request takes nothing from the budget.
        self.assertEqual(snapshot["budget"]["calls"], 0)
        entries = self.assert_ledger_is_clean(broker, "worker-chosen", "blocked.invalid")
        self.assertEqual([e["fields"]["reason"] for e in entries[1:]],
                         [reason for reason, _ in cases])
        self.assertEqual([e["fields"]["call_id"] for e in entries[1:]],
                         list(range(1, len(cases) + 1)))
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
                *(("query_not_allowed", dict(target=path + "?" + query)) for query in (
                    "worker-chosen=1", "beta=false", "beta=True", "beta", "beta=true&", "BETA=true",
                    "beta=true&beta=true", "beta=true&worker-chosen=1", "beta%3Dtrue", "?beta=true",
                    "beta=true#a")),
                *([("query_not_allowed", dict(target=path + "?beta=true"))]
                  if vendor == "codex" else []),
                ("connect_tunnel", dict(method="CONNECT", target=host + ":443")),
                ("connect_tunnel", dict(method="CONNECT", target="blocked.invalid:443")),
                ("query_not_allowed", dict(target=path + "?")),
                *(("target_form_refused", dict(target=target)) for target in (
                    "*", host, "https://%s%s" % (host, path), "https://%s:443%s" % (host, path),
                    "HTTPS://%s%s" % (host, path), "http://%s%s" % (host, path),
                    "http://%s:443%s" % (host, path), "https://%s%s#a" % (host, path),
                    "https://user@%s%s" % (host, path), "https://blocked.invalid" + path,
                    "https://%s%s" % (HOSTS[other], path), "https://[" + path)),
                ("host_not_allowed", dict(headers={"Host": "blocked.invalid"})),
                ("host_not_allowed", dict(headers={"Host": HOSTS[other]})),
                ("host_not_allowed", dict(headers={"Host": "127.0.0.1"})),
                ("host_not_allowed", dict(headers={"Host": host + ":80"})),
                ("bad_authority", dict(headers={"Host": ""})),
                ("bad_authority", dict(headers={"Host": "https://" + host})),
                ("blocked_host", dict(headers={"Host": "github.com"})),
                *(("host_not_literal", dict(headers={"Host": name})) for name in (
                    host + ".", host + "...", host + ":00443", host + ".:443", host.upper())),
            ]
            self.denied_before_dial(vendor, cases)

    def test_head_is_refused_without_a_body(self):
        broker = self.broker(self.upstream())
        self.assertEqual(self.call(broker, method="HEAD"), (403, {}))
        self.assertEqual(self.counts(broker)["reasons"], {"method_not_allowed": 1})

    def test_the_port_may_be_named_in_the_host_header(self):
        for vendor, host in HOSTS.items():
            broker = self.broker(self.upstream(vendor=vendor), vendor)
            self.assertEqual(self.call(broker, headers={"Host": host + ":443"})[0], 200)

    def test_the_query_of_the_cli_goes_upstream_as_it_is(self):
        upstream = self.upstream()
        broker = self.broker(upstream)
        for target in ("/v1/messages", "/v1/messages?beta=true"):
            self.assertEqual(self.call(broker, target=target)[0], 200)
            self.assertEqual(upstream.requests[-1][0], "POST %s HTTP/1.1" % target)

    def test_a_box_port_replaces_the_accepted_host(self):
        port = common.PORT_PROXY
        name = "127.0.0.1:%d" % port
        upstream = self.upstream()
        broker = self.broker(upstream, box_port=port)
        cases = [
            *(("host_not_allowed", host) for host in (
                "127.0.0.1", "127.0.0.1:%d" % common.PORT_MODEL, "127.0.0.1:443", "127.0.0.1:80",
                "127.0.0.1.:%d" % port, "localhost:%d" % port,
                "LOCALHOST:%d" % port, "localhost", "127.1:%d" % port, "127.0.0.2:%d" % port,
                "0.0.0.0:%d" % port, "127.000.000.001:%d" % port, "2130706433:%d" % port,
                "api.anthropic.com:%d" % port, "blocked.invalid:%d" % port, "api.openai.com")),
            *(("bad_authority", host) for host in (
                "", "127.0.0.1:", name + ".", name + ":443", "127.0.0.1:0%d" % port,
                "[::1]:%d" % port, "[::ffff:127.0.0.1]:%d" % port, "http://" + name, "a@" + name,
                name + ", " + name, name + "/", "127.0.0.1 :%d" % port)),
            *(("host_not_literal", host) for host in (
                "api.anthropic.com", "api.anthropic.com:443", "API.anthropic.com")),
        ]
        for reason, host in cases:
            with self.subTest(host=host):
                self.refused(broker, 403, "policy", reason, headers={"Host": host})
        body = body_for("claude")
        for double in (name, "api.anthropic.com"):
            message = self.head(broker, "Host: " + double, length=len(body)) + body
            self.assertIn(b"bad_authority", self.raw(broker, message))
        self.assertIn(b"bad_authority", self.raw(
            broker, b"POST /v1/messages HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}"))
        self.assertEqual(upstream.dials, 0)
        # The rest of the policy is the same under this name.
        for reason, options in (
            ("path_not_allowed", {"target": "/v1/models"}),
            ("method_not_allowed", {"method": "GET"}),
            ("query_not_allowed", {"target": "/v1/messages?a=1"}),
            ("connect_tunnel", {"method": "CONNECT", "target": name}),
            ("target_form_refused", {"target": "http://%s/v1/messages" % name}),
        ):
            self.refused(broker, 403, "policy", reason, headers={"Host": name}, **options)
        self.assertEqual(self.call(broker, headers={"Host": name})[0], 200)
        self.assertEqual([v for k, v in upstream.requests[0][1] if k.lower() == "host"],
                         ["api.anthropic.com"])
        self.assertEqual(upstream.names, ["api.anthropic.com"])
        entries = self.assert_ledger_is_clean(broker, "127.0.0.2", "blocked.invalid")
        self.assertEqual(entries[0]["fields"]["box_port"], port)
        self.assertEqual({e["fields"]["host"] for e in entries[1:-2]},
                         {"other", "api.anthropic.com"})
        # The name of the box is accepted only by a broker that was told its port.
        plain = self.broker(self.upstream())
        self.refused(plain, 403, "policy", "host_not_allowed", headers={"Host": name})
        self.assertNotIn("box_port", plain.ledger.entries()[0]["fields"])

    def test_white_space_after_the_host_of_a_box_is_refused(self):
        name = b"127.0.0.1:%d" % common.PORT_PROXY

        def answer(broker, line):
            """Send one valid request with these bytes as its Host line."""
            body = body_for(broker.vendor)
            return self.raw(broker, b"POST %s HTTP/1.1\r\n%s\r\nContent-Length: %d\r\n\r\n%s" % (
                PATHS[broker.vendor].encode(), line, len(body), body))

        upstream = self.upstream()
        broker = self.broker(upstream, box_port=common.PORT_PROXY)
        after = (b" ", b"\t", b"  ", b"\t\t", b" \t", b"\t ")
        for end in after:
            for before in (b"", b" ", b"\t"):
                with self.subTest(before=before, end=end):
                    reply = answer(broker, b"Host:" + before + name + end)
                    self.assertTrue(reply.startswith(b"HTTP/1.1 403 "), reply)
                    self.assertTrue(reply.endswith(b"\r\n\r\n" + common.canonical({"error": {
                        "type": "policy", "reason": "host_not_allowed"}}).encode()), reply)
        seen = self.counts(broker)
        self.assertEqual((upstream.dials, seen["dial_attempts"], seen["admitted"]), (0, 0, 0))
        self.assertEqual((seen["budget"]["calls"], seen["budget"]["latched"]), (0, None))
        self.assertEqual(self.outcomes(broker), {"denied": 3 * len(after)})
        # White space between the colon and the name says nothing, and neither does its absence.
        for dials, before in enumerate((b" ", b"", b"\t", b"  "), 1):
            with self.subTest(before=before):
                self.assertTrue(answer(broker, b"Host:" + before + name).startswith(
                    b"HTTP/1.1 200 "))
                self.assertEqual(upstream.dials, dials)
        # Under the name of the provider it is ignored, as before.
        for vendor, host in HOSTS.items():
            broker = self.broker(self.upstream(vendor=vendor), vendor)
            for end in (b"", b" ", b"\t"):
                with self.subTest(vendor=vendor, end=end):
                    self.assertTrue(answer(broker, b"Host: " + host.encode() + end).startswith(
                        b"HTTP/1.1 200 "))

    def test_a_box_port_is_a_real_port_and_for_claude_only(self):
        upstream = self.upstream()
        for port in (0, -1, 65536, True, False, 18080.0, "18080", b"18080", (18080,)):
            self.assertEqual(codes_of(self.broker, upstream, box_port=port), ["box_port_invalid"])
        for port in (1, 65535):
            broker = self.broker(upstream, box_port=port)
            self.assertEqual(
                self.call(broker, headers={"Host": "127.0.0.1:%d" % port})[0], 200)
            if port == 1:
                self.refused(broker, 403, "policy", "host_not_allowed",
                             headers={"Host": "127.0.0.1:00001"})
        for port in (common.PORT_PROXY, 0, "x"):
            self.assertEqual(codes_of(self.broker, upstream, "codex", box_port=port),
                             ["box_port_not_supported"])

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
            *(("accept_refused", {"Accept": value}) for value in (
                "text/event-stream", "*/*", "application/json, text/event-stream",
                "application/json;q=1", "Application/JSON")),
            ("header_value_refused", {"Accept": "a\tb"}),
            ("header_value_refused", {"Accept": "x" * 2000}),
            ("header_value_refused", {"Accept": "caf\xe9"}),
        ]
        for vendor in HOSTS:
            self.denied_before_dial(vendor, [(r, dict(headers=h)) for r, h in cases])

    def test_bodies(self):
        def raw(field):
            """A valid body, except for one field that json.dumps() would not write."""
            return lambda vendor: body_for(vendor)[:-1] + b", " + field + b"}"

        cases = [
            ("body_not_strict_json", body) for body in (
                b"", b"[]", b"1", b"{", b"\xff",
                *map(raw, (b'"a":1,"a":2', b'"a":NaN', b'"a":Infinity', b'"a":-Infinity',
                           b'"a":1e999', b'"a":-1e999', b'"a":[{"b":[1e400]}]',
                           b'"a":' + b"[" * 30000 + b"]" * 30000)))
        ] + [
            ("web_tool_declared", {"tools": [{"type": "web_search_20250305"}]}),
            ("web_tool_declared", {"tools": [{"type": "web_fetch_20250910"}]}),
            ("web_tool_declared", {"tools": [{"name": "WebSearch", "type": "function"}]}),
            ("server_tool_declared", {"tools": [{"type": "code_execution_20250825"}]}),
            ("remote_resource_declared", {"mcp_servers": [{"url": "https://x.invalid"}]}),
            ("remote_resource_declared", {"input": [{"file_id": "x"}]}),
            ("remote_resource_declared", {"container": "x"}),
            *(("remote_state_declared", {name: value}) for name in (
                "background", "conversation", "previous_response_id", "prompt")
              for value in ("x", {"id": "x"}, True, False, 0, "", None, [])),
            *(("unknown_field", {name: None}) for name in (
                "service_tier", "include", "truncation", "user", "Model", "")),
            *(("model_not_allowed", {"model": value}) for value in (
                "unlisted", "", None, 1, ["claude-haiku-5-5"], DROP)),
        ]
        for vendor in HOSTS:
            name = broker_requests.OUTPUT_LIMIT[vendor]
            other = "max_tokens" if vendor == "codex" else "max_output_tokens"
            own = [("output_limit_invalid", {name: value}) for value in
                   (0, -1, True, 1.5, 5.0, "10", None, [1])]
            own += [("output_limit_missing_or_ambiguous", change) for change in (
                {name: DROP}, {other: 16}, {other: None}, {name: DROP, other: 16})]
            own += [("model_not_allowed", {"model": BODIES[v]["model"]})
                    for v in HOSTS if v != vendor]
            if vendor == "codex":
                own += [("store_not_false", {"store": value})
                        for value in (True, None, 0, "", "false", DROP)]
                own += [("streaming_not_supported", {"stream": value})
                        for value in (True, 1, 0, None)]
                own += [("unknown_field", {name: value}) for value in (None, "", {})
                        for name in ("metadata", "thinking", "context_management",
                                     "output_config")]
            else:
                own += [("unknown_field", {"store": False})]
                own += [("field_invalid", {"stream": value})
                        for value in (1, 0, None, "true", [True])]
            self.denied_before_dial(vendor, [
                (reason, dict(body=body(vendor) if callable(body) else body))
                for reason, body in cases + own])

    SCHEMA = {
        "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object",
        "$defs": {"a": True, "$anchor": {"type": "string"}, "properties": {"$ref": "#"}},
        "properties": {"url": {"type": "string"}, "$ref": {"$ref": "#/$defs/a"},
                       "$id": {"type": "string"}, "$schema": {}, "$vocabulary": False,
                       "properties": {"properties": {"$dynamicRef": {"$dynamicRef": "#"}}}}}

    def test_rich_but_local_bodies_pass(self):
        image = {"url": "https://x.invalid/a", "file": "a.png"}
        accepted = {
            "claude": [
                {"system": "x", "temperature": 0, "top_p": 0.5, "top_k": 5, "stream": False,
                 "stop_sequences": ["a"]},
                {"system": [{"type": "text", "text": "x"}],
                 "tools": [{"name": "read", "description": "d", "input_schema": self.SCHEMA},
                           {"type": "custom", "name": "b", "input_schema": {}}],
                 "tool_choice": {"type": "tool", "name": "read",
                                 "disable_parallel_tool_use": True},
                 "messages": [
                     {"role": "user", "content": [{"type": "text", "text": "a"}]},
                     {"role": "assistant", "content": [
                         {"type": "tool_use", "id": "1", "name": "read", "input": image}]},
                     {"role": "user", "content": [
                         {"type": "tool_result", "tool_use_id": "1", "is_error": False,
                          "content": [{"type": "text", "text": "https://x.invalid"}]},
                         {"type": "tool_result", "tool_use_id": "1", "content": "x"}]}]},
                {"tools": [], "tool_choice": {"type": "none"}},
            ],
            "codex": [
                {"instructions": "x", "temperature": 1.5, "top_p": 1, "stream": False,
                 "reasoning": {"effort": "low", "summary": "auto"},
                 "text": {"verbosity": "low", "format": {
                     "type": "json_schema", "name": "a", "schema": self.SCHEMA, "strict": True}}},
                {"tools": [{"type": "function", "name": "read", "parameters": self.SCHEMA,
                            "strict": False, "description": "d"}],
                 "tool_choice": {"type": "function", "name": "read"},
                 "input": [
                     {"role": "developer", "content": "a"},
                     {"type": "message", "role": "user",
                      "content": [{"type": "input_text", "text": "a"}]},
                     {"role": "assistant", "content": [{"type": "output_text", "text": "a"}]},
                     {"type": "function_call", "call_id": "1", "name": "read",
                      "arguments": json.dumps(image)},
                     {"type": "function_call_output", "call_id": "1", "output": "a"},
                     {"type": "function_call_output", "call_id": "1",
                      "output": [{"type": "input_text", "text": "a"}]}]},
                {"tool_choice": "none"},
            ],
        }
        for vendor, changes in accepted.items():
            upstream = self.upstream(vendor=vendor)
            broker = self.broker(upstream, vendor)
            for change in changes:
                with self.subTest(vendor=vendor, change=change):
                    self.assertEqual(self.call(broker, change)[0], 200)
                    # What was checked is what was sent, byte for byte.
                    self.assertEqual(upstream.requests[-1][2], body_for(vendor, **change))

    def test_content_that_is_not_inline_text_is_refused(self):
        url = {"type": "url", "url": "https://x.invalid/a"}
        data = {"type": "base64", "media_type": "image/png", "data": "AAAA"}
        text = {"type": "text", "text": "a"}
        blocks = {
            "claude": [
                {"type": "image", "source": data}, {"type": "document", "source": data},
                {"type": "document", "source": {"type": "text", "data": "a"}},
                {"type": "search_result", "source": "https://x.invalid", "content": [text]},
                {"type": "thinking", "thinking": "a", "signature": "a"},
                *({**text, "cache_control": value} for value in (
                    None, {}, {"type": "ephemeral", "ttl": "1h"}, {"type": "persistent"},
                    {"type": "ephemeral", "scope": "global"}, "ephemeral")),
                {**text, "citations": None}, {"type": "redacted_thinking", "data": "a"},
                {"type": "text"}, {"type": "text", "text": 1}, {"type": "unknown", "text": "a"},
                {"type": ["text"], "text": "a"}, {"text": "a"}, {}, "a", None, [text],
                {"type": "tool_use", "id": "1", "name": "a", "input": {}},
                {"type": "tool_result", "tool_use_id": "1",
                 "content": [{"type": "image", "source": data}]},
                {"type": "tool_result", "tool_use_id": "1", "content": [text], "url": "x"},
                {"type": "tool_result", "tool_use_id": "1", "content": {"type": "text"}},
                {"type": "tool_result", "tool_use_id": "1", "is_error": 1},
            ],
            "codex": [
                {"type": "input_image", "image_url": "https://x.invalid/a"},
                {"type": "input_image", "image_url": "data:image/png;base64,AAAA"},
                {"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}},
                {"type": "refusal", "refusal": "a"}, {"type": "text", "text": "a"},
                {"type": "input_text", "text": "a", "image_url": None},
                {"type": "input_text"}, {}, "a", None,
            ],
        }
        items = [
            {"type": "item_reference", "id": "a"}, {"id": "a"}, {"type": None, "id": "a"},
            {"role": "user", "content": "a", "id": "a"}, {"role": "tool", "content": "a"},
            {"type": "message", "role": "user"}, {"type": "input_text", "text": "a"},
            {"type": "input_image", "image_url": "https://x.invalid/a"},
            {"type": "reasoning", "summary": [], "encrypted_content": "a"},
            {"type": "function_call", "call_id": "1", "name": "a", "arguments": {}},
            {"type": "function_call", "id": "a", "call_id": "1", "name": "a", "arguments": ""},
            {"type": "function_call_output", "call_id": "1", "output": [
                {"type": "input_image", "image_url": "https://x.invalid/a"}]},
            {"type": "local_shell_call_output", "id": "1", "output": "a"},
            {"type": "custom_tool_call_output", "call_id": "1", "output": "a"}, "a", None, [],
        ]
        reason = "content_not_allowed"
        cases = [(reason, {"messages": [{"role": "user", "content": value}]})
                 for value in ([], None, 1, {}, *([text, block] for block in blocks["claude"]))]
        cases += [(reason, {"messages": value}) for value in (
            [], {}, "a", None, DROP, [None], [{"role": "user"}],
            [{"role": "developer", "content": "a"}], [{"role": "user", "content": "a", "id": "a"}],
            [{"role": ["system"], "content": "a"}],
            [{"role": "system", "content": "a", "id": "a"}], [{"role": "system", "content": []}],
            [{"role": "system", "content": [{"type": "thinking", "thinking": "a",
                                             "signature": "a"}]}],
            [{"role": "system", "content": [
                {"type": "tool_result", "tool_use_id": "1", "content": "a"}]}],
            [{"role": "user", "content": "a", "output_config": {"effort": "low"}}],
            *([{"role": "assistant", "content": [block]}] for block in (
                {**text, **CACHED}, {"type": "thinking", "thinking": "a"},
                {"type": "thinking", "thinking": 1, "signature": "a"},
                {"type": "thinking", "thinking": "a", "signature": "a", **CACHED},
                {"type": "redacted_thinking"}, {"type": "redacted_thinking", "data": None},
                {"type": "redacted_thinking", "data": "a", "url": "x"})),
            [{"role": "assistant", "content": [{"type": "tool_result", "tool_use_id": "1"}]}],
            [{"role": "assistant", "content": [
                {"type": "tool_use", "id": "1", "name": "a", "input": "a"}]}])]
        cases += [(reason, {"system": value}) for value in (
            None, [], 1, [{"type": "image", "source": data}])]
        cases += [("server_tool_declared", {"messages": [{"role": "user", "content": [
            {"type": "image", "source": url}]}]})]
        self.denied_before_dial("claude", [(r, dict(body=b)) for r, b in cases])
        cases = [(reason, {"input": [{"role": "user", "content": [block]}]})
                 for block in blocks["codex"]]
        cases += [(reason, {"input": [item]}) for item in items]
        cases += [(reason, {"input": value}) for value in ([], {}, None, 1, DROP)]
        cases += [("server_tool_declared", {"input": [{"type": "input_file", **file}]})
                  for file in ({"file_id": "a"}, {"file_url": "https://x.invalid"})]
        self.denied_before_dial("codex", [(r, dict(body=b)) for r, b in cases])

    def test_requests_of_the_pinned_cli_pass(self):
        """Its first request and the one with tool results, as recorded in a box."""
        def block(value, **more):
            return {"type": "text", "text": value, **more}

        tools = [
            {"name": "Read", "description": "d", "input_schema": self.SCHEMA},
            {"name": "DeferredToolPlaceholder", "description": "d", "defer_loading": True,
             "input_schema": {"type": "object", "properties": {}}},
            {"name": "mcp__bench__publish", "description": "d", "input_schema": {}}]
        effort = {"output_config": {"effort": "medium"}}
        opening = {"role": "user", "content": [block("context"), block("begin")]}
        first = [opening, {"role": "system", "content": [block("env", **CACHED)], **effort}]
        second = [
            opening, {"role": "system", "content": "env", **effort},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "", "signature": "c2ln"},
                {"type": "redacted_thinking", "data": "b3BhcXVl"}, block("a"),
                {"type": "tool_use", "id": "1", "name": "Read", "input": {"file_path": "a"}},
                {"type": "tool_use", "id": "2", "name": "Read", "input": {"file_path": "b"}}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "1", "content": "x", "is_error": True},
                {"type": "tool_result", "tool_use_id": "2", "content": [block("x")], **CACHED}]},
            {"role": "system", "content": [block("tokens left", **CACHED)]}]
        system = [block("a"), block("b", **CACHED), block("c", **CACHED)]
        upstream = self.streaming(sse(*turn()))
        broker = self.broker(upstream, box_port=common.PORT_PROXY, limits=caps(
            max_output_tokens=10**6, max_total_tokens=10**6))
        for messages in (first, second):
            body = body_for("claude", **CLI_FIELDS, system=system, tools=tools, messages=messages)
            status, headers, reply = common.http_call(
                broker.endpoint, "POST", "/v1/messages?beta=true", {
                    "Host": "127.0.0.1:%d" % common.PORT_PROXY, "Accept": JSON,
                    "Content-Type": JSON, "anthropic-version": "2023-06-01",
                    "anthropic-beta": BETAS, "x-api-key": common.LOCAL_PLACEHOLDER_KEY,
                    "anthropic-dangerous-direct-browser-access": "true", "x-app": "cli",
                    "X-Stainless-Retry-Count": "0", "User-Agent": "claude-cli/2.1.353",
                    "X-Claude-Code-Session-Id": "1", "Connection": "keep-alive",
                    "Accept-Encoding": "gzip, deflate, br, zstd"}, body)
            self.assertEqual((status, headers["Content-Type"], reply),
                             (200, "text/event-stream", sse(*turn())))
            line, sent, received = upstream.requests[-1]
            self.assertEqual((line, received), ("POST /v1/messages?beta=true HTTP/1.1", body))
            self.assertEqual({name.lower() for name, _ in sent}, {
                "host", "content-length", "accept-encoding", "connection", "content-type",
                "accept", "anthropic-version", "anthropic-beta", "x-api-key"})

    def test_settings_of_the_cli_pass_only_as_it_sends_them(self):
        user = json.loads(CLI_FIELDS["metadata"]["user_id"])

        def user_id(**changes):
            return {"user_id": json.dumps({**user, **changes}, separators=(",", ":"))}

        edit = CLI_FIELDS["context_management"]["edits"][0]
        wrong = {
            "thinking": (None, {}, "adaptive", {"type": "adaptive"},
                         {"type": "enabled", "budget_tokens": 1024}, {"type": "disabled"},
                         {"type": "adaptive", "display": "summarized"},
                         {**CLI_FIELDS["thinking"], "budget_tokens": 5}),
            "context_management": (None, {}, {"edits": []}, {"edits": [edit, edit]},
                                   {"edits": [{**edit, "keep": 1}]},
                                   {"edits": [{"type": "clear_tool_uses_20250919"}]},
                                   {"edits": [{"type": "compact_20260112"}]},
                                   {"edits": [edit], "url": "x"}),
            "output_config": (None, {}, {"effort": None}, {"effort": "extreme"},
                              {"effort": ["low"]}, {"effort": "low", "format": {}},
                              {"format": {"type": "json_schema", "schema": {}}},
                              {"effort": "low", "task_budget": {"type": "tokens", "total": 1}}),
            "metadata": (None, {}, {"user_id": None}, {"user_id": ""}, {"user_id": "someone"},
                         user_id(account_uuid=user["session_id"]), user_id(device_id="a"),
                         user_id(extra="x"), user_id(cc_entrypoint="cli"),
                         {**CLI_FIELDS["metadata"], "email": "x"},
                         {"user_id": CLI_FIELDS["metadata"]["user_id"] + "\n"}),
        }
        cases = [("field_invalid", {name: value}) for name in wrong for value in wrong[name]]
        cases += [("field_invalid", {"messages": [
            {"role": "system", "content": "a", "output_config": value}]})
            for value in wrong["output_config"]]
        tool = {"name": "DeferredToolPlaceholder", "input_schema": {}}
        cases += [("tool_not_local", {"tools": [value]}) for value in (
            {**tool, "defer_loading": False}, {**tool, "defer_loading": 1},
            {**tool, "name": "Read", "defer_loading": True},
            {**tool, "defer_loading": True, "allowed_callers": ["code_execution"]},
            {**tool, "eager_input_streaming": True})]
        self.denied_before_dial("claude", [(r, dict(body=b)) for r, b in cases])
        broker = self.broker(self.upstream())
        for effort in ("low", "medium", "high", "xhigh", "max"):
            self.assertEqual(self.call(broker, {"output_config": {"effort": effort}})[0], 200)

    def test_only_known_versions_and_betas_are_asked_for(self):
        refused = [{"anthropic-version": value} for value in ("2023-01-01", "", "2023-06-01, x")]
        refused += [{"anthropic-beta": value} for value in (
            "", "mcp-client-2025-11-20", "files-api-2025-04-14", "context-1m-2025-08-07",
            BETAS + ",code-execution-2025-08-25", BETAS + ",", BETAS.replace(",", ", "),
            BETAS.upper())]
        self.denied_before_dial("claude", [
            ("header_value_refused", dict(headers=headers)) for headers in refused])
        broker = self.broker(self.upstream())
        for beta in (BETAS, ",".join(reversed(BETAS.split(","))), BETAS.split(",")[0]):
            self.assertEqual(self.call(broker, headers={"anthropic-beta": beta})[0], 200)

    def test_schemas_refer_only_to_themselves(self):
        away = "https://example.invalid/schema"
        keywords = [{"$schema": value} for value in (
            "https://example.invalid/dialect", "", "#", None, 3, {}, [],
            "http://json-schema.org/draft-04/schema#",
            "https://json-schema.org/draft/2020-12/schema#x")]
        keywords += [{name: value} for name in ("$ref", "$dynamicRef", "$recursiveRef")
                     for value in (3, None, True, [], {}, ["#"], {"type": "string"}, "", away,
                                   "other.json", "#a", "#https://x.invalid", " #/a", "//x.invalid")]
        keywords += [{name: value} for name in (
            "$id", "$anchor", "$dynamicAnchor", "$recursiveAnchor", "$vocabulary")
            for value in (away, "a", "", True, None, {away: True})]
        cases = [{"type": "object", **keyword} for keyword in keywords]
        cases += [{"$id": away, "properties": {"a": {"$ref": "#/$defs/a"}}, "$defs": {"a": {}}}]
        # Wherever such a keyword stands, and also where a local reference makes it one.
        for keyword in ({"$ref": 3}, {"$ref": away}, {"$id": away}, {"$schema": away}):
            cases += [{"properties": keyword}, {"properties": {"a": keyword}},
                      {"properties": {"properties": keyword}}, {"items": [keyword]},
                      {"properties": {"properties": {"properties": {"$ref": keyword}}}},
                      {"$defs": {"$ref": keyword}}, {"anyOf": [{"not": keyword}]},
                      {"$ref": "#/default", "default": keyword},
                      {"patternProperties": {"a": keyword}}, {"additionalProperties": keyword}]
        self.denied_before_dial("claude", [
            ("schema_invalid", dict(body={"tools": [{"name": "a", "input_schema": schema}]}))
            for schema in cases])
        self.denied_before_dial("codex", [
            ("schema_invalid", dict(body={"tools": [
                {"type": "function", "name": "a", "parameters": schema}]})) for schema in cases])
        for schema in ({}, {"$ref": "#"}, *(
                {"$schema": dialect} for dialect in broker_requests.SCHEMA_DIALECTS)):
            broker_requests._check_schema(schema)

    def test_history_names_only_declared_tools(self):
        def claude(name):
            return {"messages": [{"role": "assistant", "content": [
                {"type": "tool_use", "id": "1", "name": name, "input": {}}]}]}

        def codex(name):
            return {"input": [{"type": "function_call", "call_id": "1", "name": name,
                               "arguments": "{}"}]}

        for vendor, history, tool in (
            ("claude", claude, {"name": "read", "input_schema": {}}),
            ("codex", codex, {"type": "function", "name": "read"}),
        ):
            self.denied_before_dial(vendor, [("tool_not_declared", dict(body=body)) for body in (
                history("unlisted"), {**history("read"), "tools": []},
                {**history("unlisted"), "tools": [tool]}, {**history("Read"), "tools": [tool]})])
            broker = self.broker(self.upstream(vendor=vendor), vendor)
            self.assertEqual(self.call(broker, {**history("read"), "tools": [tool]})[0], 200)

    def test_only_local_tools_and_plain_settings_pass(self):
        remote = {"type": "object", "properties": {"a": [{"$ref": "https://x.invalid/a"}]}}
        claude = {"name": "a", "input_schema": {}}
        codex = {"type": "function", "name": "a"}
        named = {"tools": [claude]}
        self.denied_before_dial("claude", [(r, dict(body=b)) for r, b in (
            *(("tool_not_local", {"tools": value}) for value in (
                None, {}, "a", [None], [{}], [{**claude, "type": "unknown"}],
                [{**claude, "type": "function"}], [{**claude, "type": "bash_20250124"}],
                [{**claude, "type": None}], [{"name": "a"}], [{"input_schema": {}}],
                [{**claude, "name": "a b"}], [{**claude, "name": ""}], [claude, claude],
                [{**claude, "description": 1}], [{**claude, "url": "https://x.invalid"}],
                [{**claude, "cache_control": {"type": "ephemeral"}}])),
            *(("schema_invalid", {"tools": [{"name": "a", "input_schema": value}]})
              for value in (None, [], "a", remote, {"$dynamicRef": "other.json"})),
            *(("tool_choice_not_allowed", {**named, "tool_choice": value}) for value in (
                None, "auto", {}, {"type": "any", "name": "a"}, {"type": "tool"},
                {"type": "tool", "name": "b"}, {"type": "auto", "x": 1}, {"type": ["auto"]},
                {"type": "auto", "disable_parallel_tool_use": 1})),
            ("tool_choice_not_allowed", {"tool_choice": {"type": "tool", "name": "a"}}),
            *(("field_invalid", {name: value}) for name, value in (
                ("temperature", 1.1), ("temperature", -1), ("temperature", True),
                ("temperature", "1"), ("top_p", 2), ("top_p", None), ("top_k", 0),
                ("top_k", 1.5), ("stop_sequences", "a"), ("stop_sequences", [1]))),
        )])
        self.denied_before_dial("codex", [(r, dict(body=b)) for r, b in (
            *(("tool_not_local", {"tools": value}) for value in (
                None, [{"type": "unknown"}], [{"type": "local_shell"}], [{"type": "custom"}],
                [{**codex, "type": "custom"}], [{"name": "a"}], [{**codex, "strict": None}],
                [{**codex, "name": None}], [{**codex, "server_label": "a"}])),
            *(("schema_invalid", {"tools": [{**codex, "parameters": value}]})
              for value in (None, remote)),
            *(("tool_choice_not_allowed", {"tools": [codex], "tool_choice": value})
              for value in (None, "any", {"type": "function"}, {"type": "function", "name": "b"},
                            {"type": "custom", "name": "a"},
                            {"type": "allowed_tools", "mode": "auto", "tools": [codex]})),
            *(("field_invalid", {name: value}) for name, value in (
                ("instructions", None), ("instructions", ["a"]), ("temperature", 2.1),
                ("reasoning", None), ("reasoning", {"effort": "unknown"}),
                ("reasoning", {"effort": ["low"]}), ("reasoning", {"generate_summary": "auto"}),
                ("text", "a"), ("text", {"format": None}), ("text", {"verbosity": "max"}),
                ("text", {"format": {"type": "grammar"}}),
                ("text", {"format": {"type": "json_schema", "name": "a"}}))),
            ("schema_invalid", {"text": {"format": {
                "type": "json_schema", "name": "a", "schema": remote}}}),
        )])

    def test_the_caller_can_name_the_models(self):
        upstream = self.upstream()
        broker = self.broker(upstream, allowed_models=["pilot-model"])
        self.assertEqual(self.call(broker, {"model": "pilot-model"})[0], 200)
        self.refused(broker, 403, "policy", "model_not_allowed")
        self.assertEqual(broker.ledger.entries()[0]["fields"]["allowed_models"], ["pilot-model"])
        for models in ("pilot-model", [], [""], ["a b"], [None], [b"a"], {"a": 1}, 1):
            self.assertEqual(codes_of(self.broker, upstream, allowed_models=models),
                             ["allowed_models_invalid"])

    def test_ambiguous_framing_and_broken_headers(self):
        upstream = self.upstream()
        broker = self.broker(upstream)
        start = b"POST /v1/messages HTTP/1.1\r\n"
        host = b"Host: api.anthropic.com\r\n"
        length = b"Content-Length: 2\r\n"
        chunked = b"Transfer-Encoding: chunked\r\n"
        framing = [(b"bad_body_framing", host + lines) for lines in (
            b"", length + length, b"Content-Length: 2\r\nContent-Length: 3\r\n",
            length + chunked, chunked + length, chunked, b"Transfer-Encoding: gzip, chunked\r\n",
            b"Transfer-Encoding: identity\r\n" + length, b"Transfer-Encoding:\r\n" + length,
            *(b"Content-Length: " + value + b"\r\n" for value in (
                b"", b"+2", b"-2", b"2,2", b"2, 2", b"0x2", b"2 2", b"2.0", b"\xb2",
                b"9" * 5000)))]
        headers = [(b"malformed_headers", host + lines + length) for lines in (
            b"no colon\r\n", b"Cookie : a=b\r\n", b": a\r\n", b"X: a\r\n folded\r\n",
            b"X: a\r\n\tfolded\r\n", b" X: a\r\n", b"X: a\x00b\r\n", b"X\x00: a\r\n",
            b"X: a\nY: b\r\n", b"X: a\rb\r\n", b"X: a\x0bb\r\n", b"X: \x7f\r\n",
            b"X: a\r\r\n", b"X: 1\r\n" * 101)]
        for reason, lines in (
            *framing, *headers,
            (b"request_too_large", host + b"Content-Length: 99999999999\r\n"),
            (b"bad_authority", host + host + length), (b"bad_authority", length),
            (b"header_value_refused", host + length + b"Accept: a\r\nAccept: b\r\n"),
            (b"headers_too_large", host + length + b"X: " + b"x" * 40000 + b"\r\n"),
            (b"expect_refused", host + length + b"Expect: anything\r\n"),
        ):
            with self.subTest(lines=lines[:80]):
                reply = self.raw(broker, start + lines + b"\r\n{}")
                self.assertRegex(reply, rb"\AHTTP/1\.1 4[0-9][0-9] ")
                self.assertIn(b'"' + reason + b'"', reply)
        for line in (b"POST worker chosen words HTTP/1.1", b"POST /v1/messages", b"POST",
                     b"POST  /v1/messages HTTP/1.1", b"POST /v1/messages HTTP/1.0",
                     b"POST /v1/messages HTTP/2.0", b"POST /v1/messages http/1.1",
                     b"POST\t/v1/messages HTTP/1.1", b" POST /v1/messages HTTP/1.1",
                     b"POST /v1/mess\x00ages HTTP/1.1", b"POST /v1/messages HTTP/1.1\r",
                     b"POST /v1/messages HTTP/1.1 ", b"POST /v1/worker\xff HTTP/1.1",
                     b"\r\nPOST /v1/messages HTTP/1.1"):
            with self.subTest(line=line):
                reply = self.raw(broker, line + b"\r\n" + host + length + b"\r\n{}")
                self.assertIn(b"malformed_request", reply)
                self.assertNotIn(b"worker", reply)
        # Line ends without CR never complete a head, and neither does an early close.
        for data in (b"POST /v1/messages HTTP/1.1\n" + host + b"\n{}", start, start + host):
            self.assertIn(b"malformed_headers", self.raw(broker, data, end=True))
        self.assertIn(b"bad_body_framing",
                      self.raw(broker, start + host + length + b"\r\n{", end=True))
        self.assertEqual(upstream.dials, 0)
        self.assertEqual(self.call(broker)[0], 200)

    def test_two_messages_on_one_connection_make_one_call(self):
        upstream = self.upstream()
        broker = self.broker(upstream)
        body = body_for("claude")
        message = self.head(broker, length=len(body)) + body
        self.assertEqual(self.raw(broker, message * 2).count(b"HTTP/1.1"), 1)
        self.assertEqual((upstream.dials, len(upstream.requests)), (1, 1))

    def test_a_connection_without_a_request_leaves_no_trace(self):
        broker = self.broker(self.upstream())
        common.dial(broker.endpoint).close()
        self.assertEqual(self.raw(broker, b"", end=True), b"")
        self.assertEqual((self.events(broker), self.counts(broker)["reasons"]), ([], {}))

    def test_only_listed_headers_go_upstream(self):
        sent = {
            "Content-Type": "application/json", "Accept": "application/json",
            "anthropic-version": "2023-06-01", "anthropic-beta": BETAS,
            "Authorization": "Bearer " + common.LOCAL_PLACEHOLDER_KEY,
            "x-api-key": common.LOCAL_PLACEHOLDER_KEY,
            "X-Forwarded-For": "192.0.2.1", "Forwarded": "for=192.0.2.1", "Via": "x",
            "User-Agent": "worker", "X-Custom": "1", "Accept-Encoding": "gzip",
        }
        for vendor in HOSTS:
            body = b" " + body_for(vendor) + b" "
            upstream = self.upstream(vendor=vendor)
            self.assertEqual(self.call(self.broker(upstream, vendor), body, headers=sent)[0], 200)
            expected = {
                "Host": HOSTS[vendor], "Content-Length": str(len(body)),
                "Accept-Encoding": "identity", "Connection": "close",
                "content-type": "application/json", "accept": "application/json",
            }
            if vendor == "claude":
                expected.update({"anthropic-version": "2023-06-01", "anthropic-beta": BETAS,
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
        for name in (*self.NAMES, "Https_Proxy", "ftp_proxy", "OTHER_PROXY"):
            with self.subTest(name=name):
                self.assertEqual(
                    codes_of(self.broker, local_tls_upstream=target, environment={name: "x"}),
                    ["proxy_env_refused"])
                with mock.patch.dict(os.environ, {name: "x"}):
                    # A mapping from the caller does not replace the real environment.
                    for environment in (None, {}, {name: ""}):
                        self.assertEqual(
                            codes_of(self.broker, local_tls_upstream=target,
                                     environment=environment),
                            ["proxy_env_refused"])

    def test_empty_variables_are_fine_and_later_ones_stop_the_call(self):
        environment = dict.fromkeys(self.NAMES, "")
        upstream = self.upstream()
        broker = self.broker(upstream, environment=environment)
        self.assertEqual(self.call(broker)[0], 200)
        for target in (environment, os.environ):
            with mock.patch.dict(target, {"https_proxy": "http://127.0.0.1:9"}):
                self.refused(broker, 403, "policy", "proxy_env_refused")
        seen = self.counts(broker)
        self.assertEqual((upstream.dials, seen["dial_attempts"], seen["admitted"],
                          seen["denied"], seen["cancelled"]), (1, 1, 1, 2, 0))
        self.assertIsNone(seen["budget"]["latched"])

    def test_a_variable_set_after_the_reservation_stops_the_dial(self):
        upstream = self.upstream()
        broker = self.broker(upstream)
        reserve = broker.budget.reserve

        def change(*arguments):
            os.environ["HTTPS_PROXY"] = "http://127.0.0.1:9"
            return reserve(*arguments)

        with mock.patch.object(broker.budget, "reserve", change):
            self.refused(broker, 403, "policy", "proxy_env_refused")
        del os.environ["HTTPS_PROXY"]
        seen = self.counts(broker)
        self.assertEqual((upstream.dials, seen["dial_attempts"], seen["cancelled"]), (0, 0, 1))
        self.assertEqual(self.events(broker), [("broker_allow", 1, None),
                                               ("broker_cancel", 1, "proxy_env_refused")])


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
            self.assertIs(type(secret), BrokerSecret)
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
        for mode in (0o640, 0o604, 0o620, 0o601, 0o660, 0o777, 0o700, 0o400):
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
        for mode in (0o750, 0o705, 0o755, 0o500, 0o1700):
            os.chmod(self.folder, mode)
            self.assertEqual(codes_of(BrokerSecret.load, path), ["broker_secret_not_private"])
        os.chmod(self.folder, 0o700)
        folder_link = self.folder + "-link"
        os.symlink(self.folder, folder_link)
        self.addCleanup(os.unlink, folder_link)
        self.assertEqual(codes_of(BrokerSecret.load, folder_link + "/key"),
                         ["broker_secret_unreadable"])

    def layout(self):
        """Two folders with a private key directory each, and a link that names one."""
        for name in ("out", "box"):
            os.makedirs(os.path.join(self.folder, name, "private"), mode=0o700)
            self.write(name + "/private/key", self.key.encode())
        link = os.path.join(self.folder, "link")
        os.symlink(os.path.join(self.folder, "out"), link)
        return [os.path.join(self.folder, name) for name in ("out", "box")] + [link]

    def test_no_directory_on_the_way_may_be_a_link(self):
        outside, box, link = self.layout()
        self.assertEqual(codes_of(BrokerSecret.load, outside + "/private/key", [box]), [])
        self.assertEqual(codes_of(BrokerSecret.load, link + "/private/key", [box]),
                         ["broker_secret_unreadable"])
        self.assertEqual(codes_of(BrokerSecret.load, link + "/../out/private/key", [box]), [])

    def test_a_directory_that_is_exchanged_during_the_load_changes_nothing(self):
        outside, box, _ = self.layout()
        opened = os.open

        def exchange(path, *arguments, **options):
            handle = opened(path, *arguments, **options)
            if path == "out":
                os.rename(outside, outside + "-moved")
                os.symlink(box, outside)
            return handle

        with mock.patch.object(live_broker.os, "open", exchange):
            # The pinned directory is read, and then its path no longer matches.
            self.assertEqual(codes_of(BrokerSecret.load, outside + "/private/key", [box]),
                             ["broker_secret_unreadable"])

    def test_a_second_name_of_the_file_is_refused(self):
        outside, box, _ = self.layout()
        path, alias = outside + "/private/key", box + "/alias"
        os.link(path, alias)
        for grants in ((), [box]):
            self.assertEqual(codes_of(BrokerSecret.load, path, grants),
                             ["broker_secret_multiply_linked"])
        self.assertEqual(codes_of(BrokerSecret.load, path, [alias]),
                         ["broker_secret_visible_in_box"])
        os.unlink(alias)
        read = common.read_descriptor

        def link_while_reading(*arguments):
            os.link(path, alias)
            return read(*arguments)

        with mock.patch.object(common, "read_descriptor", link_while_reading):
            self.assertEqual(codes_of(BrokerSecret.load, path, [box]),
                             ["broker_secret_multiply_linked"])

    def test_grants_are_compared_by_identity_and_include_the_system_paths(self):
        outside, box, link = self.layout()
        path = outside + "/private/key"
        for grants in ([link], [link + "/private"], [box, self.folder], [box + "/../out"]):
            self.assertEqual(codes_of(BrokerSecret.load, path, grants),
                             ["broker_secret_visible_in_box"])
        with mock.patch.object(netbox, "SYSTEM_READ_ONLY", ("/usr", outside)):
            self.assertEqual(codes_of(BrokerSecret.load, path), ["broker_secret_visible_in_box"])
        # What a bind mount would do: another path for the same directory.
        with live_broker._TrustedFile(path) as file:
            file.path = "/mounted-elsewhere/key"
            for grant, visible in ((outside, True), (path, True), (box, False)):
                self.assertIs(file.is_visible_through([grant]), visible)
        self.assertEqual(codes_of(BrokerSecret.load, path, box), ["box_paths_invalid"])

    def test_a_relative_grant_is_refused_by_the_loader_and_by_the_box(self):
        # The same name leads to the key from the worker's directory only.
        worker = os.path.join(self.folder, "worker")
        os.makedirs(worker + "/private", mode=0o700)
        path = self.write("worker/private/key", self.key.encode())
        self.addCleanup(os.chdir, os.getcwd())
        for folder in (self.folder, worker):
            os.chdir(folder)
            for grant in ("private", "./private", "../worker/private", ".", ""):
                for grants in ([grant], ("/usr", grant), iter([grant])):
                    self.assertEqual(codes_of(BrokerSecret.load, path, grants),
                                     ["box_grant_not_absolute"])
                with mock.patch.object(subprocess, "Popen", side_effect=AssertionError):
                    for options in ({"read_only": [grant]}, {"read_write": ("/usr", grant)}):
                        self.assertEqual(
                            codes_of(netbox.run_boxed, ["/bin/true"], {}, worker, "netns_dark",
                                     netbox.UNGATED, **options), ["box_grant_not_absolute"])
            self.assertEqual(codes_of(BrokerSecret.load, path, iter([worker + "/private"])),
                             ["broker_secret_visible_in_box"])
        for grant in (None, 1, b"/usr"):
            self.assertEqual(codes_of(BrokerSecret.load, path, [grant]),
                             ["box_grant_not_absolute"])

    def test_a_grant_that_cannot_be_inspected_is_refused(self):
        outside, box, _ = self.layout()
        path = outside + "/private/key"
        os.symlink("loop", os.path.join(self.folder, "loop"))
        for grant in (os.path.join(self.folder, "loop"), box + "/private/key/below"):
            self.assertEqual(codes_of(BrokerSecret.load, path, [grant]),
                             ["box_grant_unreadable"])
        stat = os.stat

        def denied(name, *arguments, **options):
            if name == box:
                raise PermissionError
            return stat(name, *arguments, **options)

        with mock.patch.object(live_broker.os, "stat", denied):
            self.assertEqual(codes_of(BrokerSecret.load, path, [box]), ["box_grant_unreadable"])
        self.assertEqual(codes_of(BrokerSecret.load, path, [box, box + "/missing"]), [])

    def test_directories_above_may_not_be_writable_by_others(self):
        outside, _, _ = self.layout()
        path = outside + "/private/key"
        for mode in (0o770, 0o707, 0o777, 0o1777):
            os.chmod(outside, mode)
            # Sticky helps only when root owns the directory.
            self.assertEqual(codes_of(BrokerSecret.load, path),
                             ["broker_secret_path_writable_by_others"])
        inner = os.path.dirname(path)
        self.assertEqual(codes_of(BrokerSecret.load, path, trusted_root=inner), [])
        os.chmod(outside, 0o755)
        self.assertEqual(codes_of(BrokerSecret.load, path), [])
        sticky = tempfile.mkdtemp(prefix="tlbroker-", dir="/tmp")
        self.addCleanup(os.rmdir, sticky)
        path = os.path.join(sticky, "key")
        with open(path, "xb") as handle:
            self.addCleanup(os.unlink, path)
            os.fchmod(handle.fileno(), 0o600)
            handle.write(self.key.encode())
        self.assertEqual(codes_of(BrokerSecret.load, path), [])

    def test_a_trusted_root_limits_where_the_file_may_be(self):
        outside, box, link = self.layout()
        path = outside + "/private/key"
        handle = os.open(outside, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, handle)
        for root in (outside, handle, self.folder, "/"):
            self.assertEqual(codes_of(BrokerSecret.load, path, trusted_root=root), [])
        for root in (box, path, link, outside + "/priv"):
            self.assertEqual(codes_of(BrokerSecret.load, path, trusted_root=root),
                             ["broker_secret_unreadable"])
        self.assertEqual(
            codes_of(BrokerSecret.load, box + "/private/key", trusted_root=handle),
            ["broker_secret_unreadable"])

    def test_the_broker_takes_only_a_loaded_secret(self):
        self.assertEqual(codes_of(BrokerSecret, self.key.encode()),
                         ["broker_secret_not_loaded_from_file"])
        for secret in (self.key, self.key.encode(), None, type("Fake", (BrokerSecret,), {})):
            self.assertEqual(
                codes_of(LiveBroker, "claude", secret, CAPS, TRUSTED.ca, self.new_ledger(),
                         local_tls_upstream=("127.0.0.1", 9)),
                ["broker_secret_missing"])

    def test_error_replies_are_replaced(self):
        def reply(status):
            return status, {"X-Echo": self.key}, b"echo " + self.key.encode()

        for status in (201, 202, 204, 400, 401, 429, 500, 503, 529):
            with self.subTest(status=status):
                upstream = self.upstream(reply(status))
                broker = self.broker(upstream)
                self.assertEqual(
                    self.call(broker, {"system": "worker-text"}),
                    (max(status, 502) if status < 400 else status,
                     {"error": {"type": "upstream_error", "status": status}}))
                # Nobody has verified that such an answer is free, so it ends the session.
                upstream.reply = ok()
                self.refused(broker, 403, "budget", "budget_latched")
                seen = self.counts(broker)
                self.assertEqual(seen["budget"]["latched"], "upstream_non_200")
                self.assertEqual((upstream.dials, seen["admitted"], seen["upstream_errors"],
                                  seen["denied"], seen["delivered_writes"]), (1, 1, 1, 1, 0))
                self.assertEqual(seen["reasons"], {"upstream_non_200": 1, "budget_latched": 1})
                entries = self.assert_ledger_is_clean(broker, "worker-text", "echo ")
                self.assertEqual((entries[2]["kind"], entries[2]["fields"]["status"]),
                                 ("broker_upstream_error", status))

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
            broker.endpoint, "POST", "/v1/messages", {"Host": HOSTS["claude"]},
            body_for("claude"))
        self.assertEqual(set(seen) - {"Server", "Date"},
                         {"Content-Type", "Content-Length", "Connection"})

    def test_nothing_is_printed_when_the_broker_fails_inside(self):
        code = '''
import sys
sys.path[:0] = [sys.argv[1]]
import common, live_broker as b
caps = b.BudgetCaps(5, 999, 99, 999, 999, 99, 9, 9)
ledger = common.Ledger(sys.argv[3])
broker = b.LiveBroker("claude", b.BrokerSecret.load(sys.argv[4]), caps, sys.argv[2],
                      ledger, local_tls_upstream=("127.0.0.1", 9))
ledger.close()
for _ in range(2):
    print(common.http_call(broker.endpoint, "POST", "/v1/messages",
                           {"Host": "api.anthropic.com"}, sys.argv[5].encode())[::2])
broker.close()
print(broker.snapshot()["dial_attempts"], broker.snapshot()["budget"]["latched"])
'''
        done = subprocess.run(
            [sys.executable, "-B", "-I", "-c", code, common.HARNESS_DIR, TRUSTED.ca,
             os.path.join(self.folder, "x.ledger"), self.write("key", self.key.encode()),
             body_for("claude").decode()],
            capture_output=True, timeout=30, check=True)
        lines = done.stdout.decode().splitlines()
        self.assertEqual(lines[:2], ["(500, b'{\"error\":{\"type\":\"broker_error\"}}')"] * 2)
        # A call that cannot be written down is not made.
        self.assertEqual(lines[2], "0 audit_write_failed")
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
                self.refused(broker, 403, "policy", "redirect_refused")
                self.refused(broker, 403, "budget", "budget_latched")
                seen = self.counts(broker)
                self.assertEqual((upstream.dials, seen["dial_attempts"], seen["upstream_errors"],
                                  seen["budget"]["latched"]), (1, 1, 1, "redirect_refused"))
                self.assertEqual(self.events(broker), [
                    ("broker_allow", 1, None), ("broker_upstream_error", 1, "redirect_refused"),
                    ("broker_deny", 2, "budget_latched")])
        self.assertEqual((target.dials, target.requests), (0, []))


class CapTests(BrokerCase):
    def test_caps_are_validated_and_frozen(self):
        for name in [f.name for f in dataclasses.fields(BudgetCaps)]:
            for value in (0, -1, True, None, "1", float("nan"), float("inf"), 10**320, -10**320,
                          2**80, 2**31):
                if (name, value) == ("max_retries", 0) and value is not False:
                    continue
                with self.subTest(name=name, value=value):
                    self.assertEqual(codes_of(caps, **{name: value}), ["cap_invalid:" + name])
        self.assertEqual(caps(max_wall_seconds=86400, max_total_tokens=2**31 - 1).max_calls, 50)
        for name in ("max_calls", "max_total_tokens"):
            self.assertEqual(codes_of(caps, **{name: 1.5}), ["cap_invalid:" + name])
        self.assertEqual(codes_of(caps, max_retries=1), ["cap_invalid:max_retries"])
        with self.assertRaises(dataclasses.FrozenInstanceError):
            CAPS.max_calls = 1
        ticket = live_broker.Budget(CAPS).reserve(1, 1)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            ticket.output_tokens = 9
        for value in (CAPS, ticket):
            with self.assertRaises(TypeError):
                vars(value)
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
        seen = self.counts(broker)
        self.assertEqual((seen["admitted"], seen["denied"], seen["delivered_writes"]), (3, 14, 3))
        self.assertEqual(seen["budget"], {
            "calls": 3, "in_flight": 0, "latched": None, "audit_failures": 0,
            "input_tokens": 9, "output_tokens": 6, "total_tokens": 15})

    def test_request_bytes(self):
        upstream = self.upstream()
        body = body_for("claude")
        broker = self.broker(upstream, limits=caps(max_request_bytes=len(body)))
        self.assertEqual(self.call(broker)[0], 200)
        self.refused(broker, 403, "budget", "request_too_large", body=body + b" ")
        # The size comes first, whatever the body holds.
        self.refused(broker, 403, "budget", "request_too_large", body=b"x" * 200000)
        self.assertEqual(upstream.dials, 1)

    def test_both_kinds_of_tokens_must_fit_the_headroom(self):
        for vendor in HOSTS:
            size, name = len(body_for(vendor)), broker_requests.OUTPUT_LIMIT[vendor]
            for reason, change in (
                ("output_over_headroom", {"max_output_tokens": 17}),
                ("input_over_headroom", {"max_input_tokens": size + 2}),
                ("total_over_headroom", {"max_total_tokens": size + 16 + 4}),
            ):
                with self.subTest(vendor=vendor, reason=reason):
                    upstream = self.upstream(vendor=vendor)
                    broker = self.broker(upstream, vendor, caps(**change))
                    self.assertEqual(self.call(broker)[0], 200)
                    # Three input and two output tokens were used, so the same call is too much.
                    self.refused(broker, 403, "budget", reason)
                    self.assertEqual((upstream.dials, self.counts(broker)["admitted"]), (1, 1))
        broker = self.broker(self.upstream(), limits=caps(max_output_tokens=20))
        self.refused(broker, 403, "budget", "output_over_headroom", body={"max_tokens": 21})
        self.refused(broker, 403, "budget", "output_over_headroom", body={"max_tokens": 10**30})
        self.assertEqual(self.call(broker, {"max_tokens": 20})[0], 200)

    def test_open_calls_hold_what_they_reserved(self):
        def refusal(*arguments):
            with self.assertRaises(live_broker._Refused) as caught:
                budget.reserve(*arguments)
            return caught.exception.reason

        budget = live_broker.Budget(caps(max_input_tokens=100, max_output_tokens=10,
                                         max_total_tokens=105))
        ticket = budget.reserve(60, 6)
        self.assertEqual(refusal(41, 1), "input_over_headroom")
        self.assertEqual(refusal(1, 5), "output_over_headroom")
        self.assertEqual(refusal(37, 3), "total_over_headroom")
        budget.begin_dial(ticket)
        budget.begin_send(ticket)
        budget.settle(ticket, {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2})
        budget.abandon(budget.reserve(99, 4))
        budget.reserve(97, 4)
        # An empty request still counts as one token.
        self.assertEqual(refusal(0, 4), "total_over_headroom")
        self.assertEqual((budget.reserve(0, 1).input_tokens, budget.snapshot()["latched"]),
                         (1, None))

    def test_parallel_reservations_never_pass_a_cap(self):
        budget = live_broker.Budget(caps(max_input_tokens=100, max_output_tokens=100,
                                         max_total_tokens=100))
        tickets, start = [], threading.Barrier(16)

        def reserve():
            start.wait(10)
            try:
                tickets.append(budget.reserve(9, 1))
            except live_broker._Refused:
                pass

        threads = [threading.Thread(target=reserve) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual(len(tickets), 10)
        self.assertEqual(len({ticket.call_id for ticket in tickets}), 10)

    def test_brokers_can_share_one_budget(self):
        budget = live_broker.Budget(caps(max_calls=3))
        upstreams = {vendor: self.upstream(vendor=vendor) for vendor in HOSTS}
        first, second = (self.broker(upstreams[v], v, budget) for v in HOSTS)
        self.assertEqual((self.call(first)[0], self.call(second)[0]), (200, 200))
        self.assertEqual(budget.snapshot()["total_tokens"], 10)
        self.assertEqual([e[1] for b in (first, second) for e in self.events(b)], [1, 1, 2, 2])
        # Closing one ends that one alone.
        first.close()
        self.assertEqual(self.call(second)[0], 200)
        self.refused(second, 403, "budget", "max_calls_reached")
        third = self.broker(upstreams["claude"], limits=budget)
        self.refused(third, 403, "budget", "max_calls_reached")
        # A latch stops all of them.
        budget = live_broker.Budget(CAPS)
        first, second = (self.broker(upstreams[v], v, budget) for v in HOSTS)
        upstreams["claude"].reply = (500, {}, b"{}")
        self.assertEqual(self.call(first)[0], 500)
        self.refused(second, 403, "budget", "budget_latched")
        self.assertEqual(upstreams["codex"].dials, 2)

    def test_response_bytes(self):
        empty = len(ok(text="")[2])

        def chunked(size):
            def reply(handler):
                handler.send_response_only(200)
                handler.send_header("Transfer-Encoding", "chunked")
                handler.send_header("Content-Type", JSON)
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
        ):
            with self.subTest(vendor=vendor, usage=usage):
                broker = self.broker(self.upstream(ok(usage), vendor), vendor)
                field = "system" if vendor == "claude" else "instructions"
                self.assertEqual(self.call(broker, {field: "x" * 200})[0], 200)
                budget = broker.snapshot()["budget"]
                self.assertEqual(expected, tuple(
                    budget[n] for n in ("input_tokens", "output_tokens", "total_tokens")))

    def test_usage_above_the_reservation_is_recorded_and_withheld(self):
        size = len(body_for("claude"))
        for vendor, usage in (
            ("claude", {"input_tokens": 1, "output_tokens": 17}),
            ("claude", {"input_tokens": size + 1, "output_tokens": 1}),
            ("claude", {"input_tokens": 1, "output_tokens": 1, "cache_read_input_tokens": size}),
            ("codex", {"input_tokens": 1, "output_tokens": 17, "total_tokens": 18}),
            ("codex", {"input_tokens": 1, "output_tokens": 1, "total_tokens": 3}),
            ("codex", {"input_tokens": 10**9, "output_tokens": 10**9}),
        ):
            with self.subTest(vendor=vendor, usage=usage):
                upstream = self.upstream(ok(usage, text="withheld"), vendor)
                broker = self.broker(upstream, vendor)
                self.refused(broker, 502, "upstream_error", "usage_inconsistent")
                self.refused(broker, 403, "budget", "budget_latched")
                self.assertEqual(upstream.dials, 1)
                self.assertEqual(self.counts(broker)["upstream_errors"], 1)
                entries = self.assert_ledger_is_clean(broker, "withheld")
                self.assertEqual([e["kind"] for e in entries[1:]], [
                    "broker_allow", "broker_usage", "broker_upstream_error", "broker_deny"])
                spent = entries[2]["fields"]
                self.assertEqual(spent["usage"], live_broker.read_usage(vendor, {"usage": usage}))
                self.assertEqual((spent["totals"], spent["consistent"], spent["latched"]),
                                 (spent["usage"], False, "usage_inconsistent"))
        # Exactly what was reserved is fine.
        broker = self.broker(self.upstream(ok({"input_tokens": size, "output_tokens": 16})))
        self.assertEqual(self.call(broker)[0], 200)

    def test_a_cap_that_is_reached_exactly_stops_the_next_call(self):
        size = len(body_for("claude"))
        for change in ({"max_input_tokens": size}, {"max_output_tokens": 16},
                       {"max_total_tokens": size + 16}):
            upstream = self.upstream(ok({"input_tokens": size, "output_tokens": 16}))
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
            handler.send_header("Content-Type", JSON)
            handler.end_headers()
            handler.wfile.write(ok()[2])
            handler.close_connection = True

        def truncated_cleanly(handler):
            truncated(handler)
            handler.wfile.flush()
            handler.connection.unwrap()

        for name, reply in (("close", close), ("truncated", truncated),
                            ("truncated_cleanly", truncated_cleanly)):
            with self.subTest(name=name):
                upstream = self.upstream(reply)
                broker = self.broker(upstream)
                self.assertEqual(self.call(broker)[0], 502)
                self.assertEqual((upstream.dials, len(upstream.requests)), (1, 1))
                # The request arrived and nobody knows its cost, so the session ends.
                self.assertEqual(broker.snapshot()["budget"]["latched"], "usage_unknown")
                self.refused(broker, 403, "budget", "budget_latched")
                self.assertEqual(upstream.dials, 1)

    def test_replies_with_bad_framing_are_refused(self):
        data = ok()[2]
        size = len(data)
        kind = b"Content-Type: application/json\r\n"
        line = b"HTTP/1.1 200 OK\r\n" + kind
        chunked, length = b"Transfer-Encoding: chunked\r\n", b"Content-Length: %d\r\n" % size
        chunk = b"%x\r\n%s\r\n" % (size, data)
        good = (line + length + b"\r\n" + data, line + chunked + b"\r\n" + chunk + b"0\r\n\r\n",
                b"HTTP/1.1 200 \r\n" + kind + length + b"\r\n" + data,
                line + b"transfer-encoding:Chunked\r\n\r\n1\r\n%s\r\n00%X\r\n%s\r\n000\r\n\r\n"
                % (data[:1], size - 1, data[1:]))
        body = line + chunked + b"\r\n"
        bad = {
            "both framings": line + chunked + length + b"\r\n" + chunk + b"0\r\n\r\n",
            "both framings, length first": line + length + chunked + b"\r\n" + data,
            "no framing": line + b"\r\n" + data,
            "two lengths": line + length + length + b"\r\n" + data,
            "conflicting lengths": line + length + b"Content-Length: 1\r\n\r\n" + data,
            "signed length": line + b"Content-Length: +%d\r\n\r\n" % size + data,
            "length list": line + b"Content-Length: %d, %d\r\n\r\n" % (size, size) + data,
            "bytes after the body": line + length + b"\r\n" + data + b"x",
            "other coding": line + b"Transfer-Encoding: gzip, chunked\r\n\r\n" + chunk,
            "coding twice": line + chunked + chunked + b"\r\n" + chunk + b"0\r\n\r\n",
            "chunk without line end": body + b"%x\r\n%sXX0\r\n\r\n" % (size, data),
            "chunk end with LF": body + b"%x\r\n%s\n0\r\n\r\n" % (size, data),
            "size line with LF": body + b"%x\n%s\r\n0\r\n\r\n" % (size, data),
            "signed size": body + b"+" + chunk + b"0\r\n\r\n",
            "size with prefix": body + b"0x" + chunk + b"0\r\n\r\n",
            "size with space": body + b" " + chunk + b"0\r\n\r\n",
            "empty size": body + chunk + b"\r\n\r\n",
            "long size": body + b"0" * 17 + chunk + b"0\r\n\r\n",
            "extension": body + b"%x;a=b\r\n%s\r\n0\r\n\r\n" % (size, data),
            "trailer": body + chunk + b"0\r\nX: a\r\n\r\n",
            "no last chunk": body + chunk,
            "no end after the last chunk": body + chunk + b"0\r\n",
            "bytes after the last chunk": body + chunk + b"0\r\n\r\nx",
            "folded header": line + length + b"X: a\r\n b\r\n\r\n" + data,
            "NUL in a header": line + length + b"X: \0\r\n\r\n" + data,
            "bare CR in a header": line + length + b"X: a\rb\r\n\r\n" + data,
            "bare LF in a header": line + b"X: a\n" + length + b"\r\n" + data,
            "space before the colon": line + b"Content-Length : %d\r\n\r\n" % size + data,
            "no colon": line + length + b"X\r\n\r\n" + data,
            "LF line ends": b"HTTP/1.1 200 OK\nContent-Type: application/json\n"
                            b"Content-Length: %d\n\n" % size + data,
            "old version": b"HTTP/1.0 200 OK\r\n" + kind + length + b"\r\n" + data,
            "no reason space": b"HTTP/1.1 200OK\r\n" + kind + length + b"\r\n" + data,
            "no space after the status": b"HTTP/1.1 200\r\n" + kind + length + b"\r\n" + data,
            "tab after the status": b"HTTP/1.1 200\tOK\r\n" + kind + length + b"\r\n" + data,
            "status 600": b"HTTP/1.1 600 X\r\n" + length + b"\r\n" + data,
            "not HTTP": b"hello\r\n\r\n",
            "interim reply": b"HTTP/1.1 103 Early Hints\r\n\r\n" + good[0],
        }

        def sending(raw):
            def reply(handler):
                handler.wfile.write(raw)
                handler.close_connection = True
            return reply

        for raw in good:
            self.assertEqual(self.call(self.broker(self.upstream(sending(raw))))[0], 200)
        for name, raw in bad.items():
            with self.subTest(name=name):
                upstream = self.upstream(sending(raw))
                broker = self.broker(upstream)
                self.assertEqual(self.call(broker)[0], 502)
                seen = self.counts(broker)
                self.assertIn(seen["budget"]["latched"], ("usage_unknown", "upstream_non_200"))
                self.assertEqual((seen["budget"]["total_tokens"], seen["upstream_errors"],
                                  seen["delivered_writes"]), (0, 1, 0))
                self.refused(broker, 403, "budget", "budget_latched")
                self.assertEqual(upstream.dials, 1)

    def test_an_unreachable_upstream_uses_up_calls(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            broker = self.broker(limits=caps(max_calls=2), local_tls_upstream=unused.getsockname())
            for _ in range(2):
                self.refused(broker, 502, "upstream_error", "upstream_unreachable")
            self.refused(broker, 403, "budget", "max_calls_reached")
        seen = self.counts(broker)
        self.assertEqual((seen["dial_attempts"], seen["upstream_errors"], seen["admitted"],
                          seen["denied"], seen["budget"]["latched"]), (2, 2, 2, 1, None))

    def test_a_ticket_ends_once(self):
        budget = live_broker.Budget(CAPS)
        usage = live_broker.read_usage("claude", {"usage": USAGE})
        ticket = budget.reserve(3, 2)
        budget.begin_dial(ticket)
        budget.begin_send(ticket)
        self.assertEqual(budget.settle(ticket, usage)[1], True)
        self.assert_not_a_live_ticket(budget, ticket)
        budget.abandon(ticket, unless_ended=True)
        budget.abandon(budget.reserve(3, 2))
        self.assertEqual(budget.snapshot(), {**usage, "calls": 2, "in_flight": 0,
                                             "latched": None, "audit_failures": 0})
        self.assertEqual(set(budget._reserved.values()), {0})
        # Once bytes may have been sent, an end without usage latches.
        ticket = budget.reserve(3, 2)
        budget.begin_dial(ticket)
        budget.begin_send(ticket)
        budget.abandon(ticket)
        self.assertEqual(budget.snapshot()["latched"], "usage_unknown")
        self.assert_not_a_live_ticket(budget, ticket)

    @staticmethod
    def state(budget):
        return (budget.snapshot(), dict(budget._reserved), dict(budget._live),
                dict(budget._settled))

    def test_a_call_cannot_send_before_it_has_dialled(self):
        budget = live_broker.Budget(CAPS)
        usage = live_broker.read_usage("claude", {"usage": USAGE})
        ticket = budget.reserve(3, 2)
        before = self.state(budget)
        self.assertEqual(before[1:3], (
            {"input_tokens": 3, "output_tokens": 2, "total_tokens": 5},
            {ticket.call_id: (ticket, live_broker.RESERVED)}))
        for step in (lambda: budget.begin_send(ticket), lambda: budget.settle(ticket, usage)):
            with self.assertRaises(HarnessRefusal) as caught:
                step()
            self.assertEqual(caught.exception.codes, ["ticket_invalid_state"])
            self.assertEqual(self.state(budget), before)
        # The refused steps took nothing away from the right ones.
        budget.begin_dial(ticket)
        self.assertEqual(budget._live[ticket.call_id], (ticket, live_broker.DIALING))
        budget.begin_send(ticket)
        self.assertEqual(budget._live[ticket.call_id], (ticket, live_broker.SENDING))
        self.assertEqual(budget._reserved, before[1])
        self.assertEqual(budget.settle(ticket, usage), (usage, True))

    def assert_not_a_live_ticket(self, budget, ticket):
        """No step takes this ticket, and trying changes nothing."""
        before = self.state(budget)
        usage = live_broker.read_usage("claude", {"usage": USAGE})
        for step in (lambda: budget.begin_dial(ticket), lambda: budget.begin_send(ticket),
                     lambda: budget.settle(ticket, usage), lambda: budget.abandon(ticket),
                     lambda: budget.abandon(ticket, "usage_unknown")):
            self.assertEqual(codes_of(step), ["ticket_invalid_state"])
            self.assertEqual(self.state(budget), before)
        budget.abandon(ticket, "usage_unknown", unless_ended=True)
        self.assertEqual(self.state(budget), before)

    def test_only_the_issued_ticket_moves_a_call(self):
        budget = live_broker.Budget(CAPS)
        usage = live_broker.read_usage("claude", {"usage": USAGE})
        ticket = budget.reserve(3, 2)
        other = live_broker.Budget(CAPS)
        foreign = other.reserve(3, 2, ticket.call_id, ticket.broker)
        for wrong in (foreign, dataclasses.replace(ticket), dataclasses.replace(ticket, call_id=9),
                      dataclasses.replace(ticket, input_tokens=-5), None, 1):
            self.assert_not_a_live_ticket(budget, wrong)
        # Each step once and in order.
        self.assertEqual(codes_of(budget.settle, ticket, usage), ["ticket_invalid_state"])
        budget.begin_dial(ticket)
        for step in (lambda: budget.begin_dial(ticket),
                     lambda: budget.settle(ticket, usage)):
            self.assertEqual(codes_of(step), ["ticket_invalid_state"])
        budget.begin_send(ticket)
        for step in (budget.begin_dial, budget.begin_send):
            self.assertEqual(codes_of(step, ticket), ["ticket_invalid_state"])
        for wrong in (None, {}, {**usage, "input_tokens": -1}, {**usage, "total_tokens": True},
                      {**usage, "calls": 1}, {"input_tokens": 1}):
            self.assertEqual(codes_of(budget.settle, ticket, wrong), ["usage_invalid"])
        write = mock.Mock(return_value=7)
        self.assertEqual(codes_of(budget.commit_delivery, ticket, write),
                         ["ticket_invalid_state"])
        budget.settle(ticket, usage)
        self.assertEqual(set(budget._reserved.values()), {0})
        # Only a settled call has a reply to deliver, and only once.
        for wrong in (foreign, dataclasses.replace(ticket), None):
            self.assertEqual(codes_of(budget.commit_delivery, wrong, write),
                             ["ticket_invalid_state"])
        write.assert_not_called()
        self.assertEqual(budget.commit_delivery(ticket, write), 7)
        self.assertEqual(codes_of(budget.commit_delivery, ticket, write),
                         ["ticket_invalid_state"])
        write.assert_called_once_with()
        self.assertEqual((budget.snapshot()["total_tokens"], budget.snapshot()["latched"]),
                         (5, None))

    def test_reservations_take_only_real_sizes_and_new_ids(self):
        budget = live_broker.Budget(caps(max_output_tokens=1, max_total_tokens=8))
        for size in (-1, True, 1.0, "1", None):
            self.assertEqual(codes_of(budget.reserve, size, 1), ["request_bytes_invalid"])
        for limit in (-6, -1, 0, True, 1.0, "1", None):
            self.assertEqual(codes_of(budget.reserve, 1, limit), ["output_limit_invalid"])
        for call_id in (0, -1, True, 1.0, "1"):
            self.assertEqual(codes_of(budget.reserve, 1, 1, call_id), ["call_id_invalid"])
        for deadline in (float("nan"), float("inf"), True, "1"):
            self.assertEqual(codes_of(budget.reserve, 1, 1, None, 0, deadline),
                             ["deadline_invalid"])
        self.assertEqual((budget.snapshot()["calls"], set(budget._reserved.values())), (0, {0}))
        with self.assertRaises(live_broker._Refused):
            budget.reserve(1, 7)
        ticket = budget.reserve(1, 1, 7)
        self.assertEqual(codes_of(budget.reserve, 1, 1, 7), ["call_id_reused"])
        budget.abandon(ticket)
        self.assertEqual(codes_of(budget.reserve, 1, 1, 7), ["call_id_reused"])
        self.assertGreater(budget.reserve(1, 1).call_id, 7)


# --------------------------------------------------------------------------
# Streamed replies
# --------------------------------------------------------------------------


class StreamTests(BrokerCase):
    STREAM = {"stream": True}

    def ask(self, broker):
        """One streaming request. Returns the status, the content type and the raw reply."""
        status, headers, reply = common.http_call(
            broker.endpoint, "POST", "/v1/messages", {"Host": HOSTS["claude"]},
            body_for("claude", **self.STREAM))
        self.assertNotIn(self.key.encode(), json.dumps(headers).encode() + reply)
        return status, headers["Content-Type"], reply

    def assert_withheld(self, upstream, reason, latched=None, limits=CAPS, spent=0, where=None):
        """The reply is replaced by a fixed error, and no later call is made.

        where is the event and the rule that the ledger has to name.
        """
        broker = self.broker(upstream, limits=limits)
        error = {"error": {"type": "upstream_error", "reason": reason}}
        self.assertEqual(self.ask(broker), (502, JSON, common.canonical(error).encode()))
        seen = self.counts(broker)
        self.assertEqual(self.outcomes(broker), {"upstream_errors": 1})
        self.assertEqual((seen["budget"]["latched"], seen["budget"]["total_tokens"],
                          seen["budget"]["in_flight"]), (latched or reason, spent, 0))
        self.assertEqual(set(broker.budget._reserved.values()), {0})
        for body in (self.STREAM, {}):
            self.refused(broker, 403, "budget", "budget_latched", body=body)
        self.assertEqual((upstream.dials, len(upstream.requests)), (1, 1))
        entries = self.assert_ledger_is_clean(broker, "hello")
        [fields] = [e["fields"] for e in entries if e["kind"] == "broker_upstream_error"]
        named = {name: value for name, value in fields.items() if name.startswith("stream_")}
        if reason in broker_stream.REASONS:
            self.assertEqual(named.keys(), {"stream_event", "stream_rule"})
            self.assertIn(named["stream_event"], broker_stream.EVENTS)
            self.assertEqual(broker_stream.RULES[named["stream_rule"]], reason)
            if where:
                self.assertEqual((named["stream_event"], named["stream_rule"]), where)
        else:
            self.assertEqual((named, where), ({}, None))
        # Nothing about it is in any other entry.
        self.assertEqual([e["kind"] for e in entries if "stream_rule" in e["fields"]],
                         ["broker_upstream_error"] if named else [])
        return broker

    def assert_delivered(self, data):
        broker = self.broker(self.streaming(data))
        self.assertEqual(self.ask(broker), (200, "text/event-stream", data))
        self.assertEqual(self.outcomes(broker), {"delivered_writes": 1})
        self.assertIsNone(broker.snapshot()["budget"]["latched"])
        self.assertEqual([e["kind"] for e in self.assert_ledger_is_clean(broker)],
                         ["broker_start", "broker_allow", "broker_usage"])

    @staticmethod
    def sending(raw, unwrap=False):
        """A reply made of these bytes, headers included."""
        def reply(handler):
            handler.wfile.write(raw)
            handler.close_connection = True
            if unwrap:
                handler.wfile.flush()
                handler.connection.unwrap()
        return reply

    HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n"

    def chunked(self, *pieces, end=b"0\r\n\r\n"):
        return self.HEAD + b"Transfer-Encoding: chunked\r\n\r\n" + b"".join(
            b"%x\r\n%s\r\n" % (len(piece), piece) for piece in pieces) + end

    def test_complete_streams_are_delivered_as_they_came(self):
        tool = block_events(
            1, {"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {}},
            {"type": "input_json_delta", "partial_json": ""},
            {"type": "input_json_delta", "partial_json": '{"file_'},
            {"type": "input_json_delta", "partial_json": 'path":"a"}'})
        thinking = block_events(
            0, {"type": "thinking", "thinking": "", "signature": ""},
            {"type": "thinking_delta", "thinking": "", "estimated_tokens": 5},
            {"type": "signature_delta", "signature": "c2ln"})
        plain = turn()
        streams = {
            "text": sse(*plain),
            "pings and comments": sse(PING, ": hi\n\n", plain[0], PING, ":\n", *plain[1:], PING,
                                      ": bye\n\n"),
            "CRLF": sse(*plain, end="\r\n"),
            "no space after the colon": sse(*plain).replace(b": message", b":message", 1),
            "thinking and a tool": sse(plain[0], *thinking, *tool, *plain[-2:]),
            "redacted thinking": sse(plain[0], *block_events(
                0, {"type": "redacted_thinking", "data": "b3Bh"}), *plain[-2:]),
            "no content": sse(plain[0], *plain[-2:]),
            "separators inside text": sse(*turn()).replace(
                b"hello", "a\u2028b\u0085c \\ud83d".encode()),
            "half a surrogate pair each": sse(*turn("\ud83d", "\ude00")),
        }
        for name, data in streams.items():
            pieces = [data[i:i + 7] for i in range(0, len(data), 7)]
            for framing, raw in (
                ("length", self.HEAD + b"Content-Length: %d\r\n\r\n" % len(data) + data),
                ("one chunk", self.chunked(data)), ("many chunks", self.chunked(*pieces)),
            ):
                with self.subTest(name=name, framing=framing):
                    broker = self.broker(self.upstream(self.sending(raw)))
                    self.assertEqual(self.ask(broker), (200, "text/event-stream", data))
                    self.assertEqual(self.outcomes(broker), {"delivered_writes": 1})
                    budget = broker.snapshot()["budget"]
                    self.assertEqual((budget["input_tokens"], budget["output_tokens"],
                                      budget["total_tokens"], budget["latched"]), (3, 2, 5, None))
                    entries = self.assert_ledger_is_clean(broker, "hello")
                    self.assertEqual([e["kind"] for e in entries],
                                     ["broker_start", "broker_allow", "broker_usage"])
                    self.assertEqual({e["fields"]["streamed"] for e in entries[1:]}, {True})

    def test_the_reply_has_to_have_the_type_that_was_asked_for(self):
        data = sse(*turn())
        for kind in ("text/event-stream", "Text/Event-Stream;charset=UTF-8",
                     "text/event-stream ; charset=utf-8"):
            broker = self.broker(self.streaming(data, **{"Content-Type": kind}))
            self.assertEqual(self.ask(broker)[0], 200)
        for kind in (JSON, "text/plain", "", "text/event-streams", "text/event-stream; charset=x",
                     "text/event-stream; charset=utf-8; a=b", "text/event-stream, " + JSON,
                     "multipart/x; text/event-stream"):
            for body in (data, ok()[2]):
                with self.subTest(kind=kind):
                    self.assert_withheld(self.streaming(body, **{"Content-Type": kind}),
                                         "upstream_content_type")
        length = b"Content-Length: %d\r\n" % len(data)
        for head in (b"HTTP/1.1 200 OK\r\n", self.HEAD + b"Content-Type: text/event-stream\r\n",
                     self.HEAD + b"Content-Type: application/json\r\n"):
            self.assert_withheld(self.upstream(self.sending(head + length + b"\r\n" + data)),
                                 "upstream_content_type")
        # The other way round, a request without stream takes JSON alone.
        for reply in ((200, {"Content-Type": "text/event-stream"}, data),
                      (200, {"Content-Type": "text/event-stream"}, ok()[2]),
                      (200, {"Content-Type": "text/plain"}, ok()[2])):
            for body in ({}, {"stream": False}):
                broker = self.broker(self.upstream(reply))
                self.refused(broker, 502, "upstream_error", "upstream_content_type", body=body)
                self.refused(broker, 403, "budget", "budget_latched")
        # An event stream under the JSON type is no JSON reply either.
        broker = self.broker(self.upstream((200, {}, data)))
        self.refused(broker, 502, "upstream_error", "usage_missing_or_invalid")
        self.assertNotIn("stream_rule", broker.ledger.entries()[-1]["fields"])

    def test_streams_that_are_cut_off_are_withheld(self):
        events = turn("hello", " world")
        data = sse(*events)
        for count in range(1, len(events)):
            with self.subTest(events=count):
                self.assert_withheld(self.streaming(sse(*events[:count])), "stream_truncated",
                                     where=(events[count - 1]["type"], "missing_message_stop"))
        for empty in (b"", sse(PING), sse(PING, ": a\n\n"), b": a\n\n", b"\n\n"):
            self.assert_withheld(self.streaming(empty), "stream_truncated",
                                 where=("none", "stream_empty"))
        for size, event in ((1, "none"), (5, "none"), (len(sse(events[0])) - 1, "message_start"),
                            (len(data) - 1, "message_stop")):
            with self.subTest(size=size):
                self.assert_withheld(self.streaming(data[:size]), "stream_truncated",
                                     where=(event, "trailing_incomplete_event"))
        # Cut off below the events, with and without a proper end of the connection.
        length = self.HEAD + b"Content-Length: %d\r\n\r\n" % len(data)
        for name, raw in (
            ("short body", length + data[:-10]), ("no body", length), ("head only", self.HEAD),
            ("no last chunk", self.chunked(data, end=b"")), ("nothing", b""),
            ("half a chunk", self.chunked(end=b"%x\r\n" % len(data) + data[:-10])),
            ("no end after the last chunk", self.chunked(data, end=b"0\r\n")),
        ):
            for unwrap in (False, True):
                with self.subTest(name=name, unwrap=unwrap):
                    self.assert_withheld(self.upstream(self.sending(raw, unwrap)),
                                         "stream_truncated", where=("none", "transport_eof"))

    def test_malformed_streams_are_withheld(self):
        start, begin, delta, end, usage, stop = turn()
        raw = sse(*turn())
        other = block_events(1, {"type": "text", "text": ""})
        malformed = {
            ("none", "invalid_utf8"): {"bad UTF-8": raw.replace(b"hello", b"\xff")},
            ("none", "control_character"): {
                "NUL in a comment": b":\0\n\n" + raw, "bare CR": raw.replace(b"\n", b"\r"),
                "CR in a line": b":a\rdata: x\n\n" + raw},
            ("message_start", "control_character"): {"tab": raw.replace(b"data: ", b"data:\t")},
            ("content_block_delta", "control_character"): {
                "NUL": raw.replace(b"hello", b"\0"), "DEL": raw.replace(b"hello", b"\x7f")},
            ("none", "sse_field_not_allowed"): {
                "not a stream": b"hello\n\n", "JSON": ok()[2] + b"\n\n",
                "byte order mark": b"\xef\xbb\xbf" + raw, "id": b"id: 1\n" + raw,
                "retry": b"retry: 1\n\n" + raw, "field": b"x: 1\n" + raw,
                "space before the field": b" event: ping\ndata: {}\n\n" + raw},
            ("ping", "sse_field_not_allowed"): {
                "data without a colon": b"event: ping\ndata\n\n" + raw},
            ("none", "data_line_unexpected"): {
                "data without an event": b"data: {}\n\n" + raw,
                "data first": b'data: {"type":"ping"}\nevent: ping\n\n' + raw,
                "[DONE]": raw + b"data: [DONE]\n\n"},
            ("message_start", "data_line_unexpected"): {
                "two lines of data": raw.replace(b"data: ", b"data: \ndata: ", 1)},
            ("ping", "event_without_data"): {"event without data": b"event: ping\n\n" + raw},
            ("none", "event_name_invalid"): {
                "event without a name": b"event: \ndata: {}\n\n" + raw,
                "event without a colon": b"event\ndata: {}\n\n" + raw},
            ("ping", "event_name_invalid"): {"two names": b"event: ping\n" + raw},
            ("message_start", "event_name_invalid"): {
                "no blank line between events": raw.replace(b"\n\n", b"\n", 1)},
            ("ping", "event_type_mismatch"): {
                "type differs": b'event: ping\ndata: {"type":"message_stop"}\n\n' + raw,
                "no type": b"event: ping\ndata: {}\n\n" + raw,
                "type is a list": b'event: ping\ndata: {"type":["ping"]}\n\n' + raw},
            ("ping", "event_json_invalid"): {
                "bad JSON": b"event: ping\ndata: {\n\n" + raw,
                "a list": b"event: ping\ndata: []\n\n" + raw,
                "null": b"event: ping\ndata: null\n\n" + raw,
                "key twice": b'event: ping\ndata: {"type":"ping","type":"ping"}\n\n' + raw,
                "NaN": b'event: ping\ndata: {"type":"ping","a":NaN}\n\n' + raw,
                "deep": b'event: ping\ndata: {"type":"ping","a":' + b"[" * 20000 + b"]" * 20000
                        + b"}\n\n" + raw},
            ("content_block_start", "missing_message_start"): {
                "no start": sse(begin, delta, end, usage, stop)},
            ("message_stop", "missing_message_start"): {"stop alone": sse(stop)},
            ("message_start", "message_start_invalid"): {
                "start without a message": sse({"type": "message_start"}, usage, stop),
                "start with content": sse(message_start(content=[{"type": "text", "text": "a"}]),
                                          usage, stop)},
            ("message_start", "unexpected_event"): {
                "start twice": sse(start, start, begin, delta, end, usage, stop),
                "start later": sse(start, begin, delta, end, start, usage, stop)},
            ("message_stop", "event_after_stop"): {"stop twice": sse(*turn(), stop)},
            ("message_delta", "event_after_stop"): {
                "event after the stop": sse(*turn(), usage)},
            ("message_start", "event_after_stop"): {"two replies": raw + raw},
            ("content_block_delta", "block_not_open"): {
                "delta without a block": sse(start, delta, usage, stop)},
            ("content_block_stop", "block_not_open"): {
                "end without a block": sse(start, end, usage, stop)},
            ("content_block_start", "block_already_open"): {
                "block inside a block": sse(start, begin, other[0], other[1], end, usage, stop)},
            ("message_delta", "message_delta_while_block_open"): {
                "block not ended": sse(start, begin, delta, usage, stop)},
            ("message_stop", "stop_while_block_open"): {
                "stop inside a block": sse(start, begin, delta, stop)},
            ("content_block_start", "block_after_message_delta"): {
                "block after the usage": sse(start, usage, begin, delta, end, stop)},
            ("content_block_start", "block_index_mismatch"): {
                "first index is 1": sse(start, *other, usage, stop),
                "index again": sse(start, begin, end, begin, end, usage, stop),
                "index is a boolean": sse(start, {**begin, "index": False}, end, usage, stop)},
            ("content_block_delta", "block_index_mismatch"): {
                "delta of another block": sse(start, begin, {**delta, "index": 1}, end, usage,
                                              stop)},
            ("content_block_stop", "block_index_mismatch"): {
                "end of another block": sse(start, begin, {**end, "index": 1}, usage, stop)},
            ("content_block_start", "block_object_invalid"): {
                "no block": sse(start, {**begin, "content_block": None}, end, usage, stop)},
            ("content_block_delta", "delta_value_not_string"): {"text is a number": sse(*turn(5))},
            ("message_delta", "message_delta_invalid"): {
                "usage event without a delta": sse(start, {**usage, "delta": None}, stop)},
        }
        for where, cases in malformed.items():
            for name, data in cases.items():
                with self.subTest(name=name):
                    self.assert_withheld(self.streaming(data), "stream_malformed", where=where)
        # Broken framing below the events.
        self.assert_withheld(
            self.upstream(self.sending(self.chunked(raw, end=b"0\r\nX: a\r\n\r\n"))),
            "upstream_bad_response", "usage_unknown")

    def test_errors_and_foreign_content_in_a_stream_are_withheld(self):
        start, begin, delta, end, usage, stop = turn()
        error = {"type": "error", "error": {"type": "overloaded_error", "message": "hello"}}
        for events in ([error], [start, error], [start, begin, delta, error],
                       [*turn(), error], [start, begin, error, delta, end, usage, stop]):
            self.assert_withheld(self.streaming(sse(*events)), "stream_error_event",
                                 where=("error", "error_event"))
        blocks = [block_events(0, {"type": kind, "id": "1", "name": "web_search", "input": {}})
                  for kind in ("server_tool_use", "web_search_tool_result", "mcp_tool_use",
                               "code_execution_tool_result", "container_upload", "image",
                               "fallback", None, ["text"])]
        text = {"type": "text", "text": ""}
        tool = {"type": "tool_use", "id": "1", "name": "a", "input": {}}
        thinking = {"type": "thinking", "thinking": "", "signature": ""}
        redacted = {"type": "redacted_thinking", "data": "a"}
        deltas = [block_events(0, block, delta) for block, delta in (
            (text, {"type": "citations_delta", "citation": {"url": "https://x.invalid"}}),
            (text, {"type": "input_json_delta", "partial_json": "{}"}), (text, None), (text, {}),
            (text, {"type": "thinking_delta", "thinking": "a"}),
            (text, {"type": "signature_delta", "signature": "a"}),
            (tool, {"type": "text_delta", "text": "a"}),
            (tool, {"type": "signature_delta", "signature": "a"}),
            (thinking, {"type": "text_delta", "text": "a"}),
            (thinking, {"type": "input_json_delta", "partial_json": ""}),
            *((redacted, {"type": kind + "_delta", name: "a"}) for kind, name in (
                ("text", "text"), ("thinking", "thinking"), ("signature", "signature"),
                ("input_json", "partial_json"), ("redacted_thinking", "data"))))]
        for where, cases in ((("content_block_start", "block_type_not_allowed"), blocks),
                             (("content_block_delta", "delta_type_not_allowed"), deltas)):
            for events in cases:
                with self.subTest(events=events):
                    self.assert_withheld(self.streaming(sse(start, *events, usage, stop)),
                                         "stream_content_not_allowed", where=where)
        # The right kind of delta, but no text in it.
        for block, kind, name in ((text, "text_delta", "text"),
                                  (tool, "input_json_delta", "partial_json"),
                                  (thinking, "thinking_delta", "thinking"),
                                  (thinking, "signature_delta", "signature")):
            for value in (None, 5, True, [], {}, ["a"], DROP):
                delta = {"type": kind, **({} if value is DROP else {name: value})}
                with self.subTest(delta=delta):
                    self.assert_withheld(
                        self.streaming(sse(start, *block_events(0, block, delta), usage, stop)),
                        "stream_malformed",
                        where=("content_block_delta", "delta_value_not_string"))

    def test_an_unknown_event_is_refused_wherever_it_stands(self):
        """The provider says clients should skip these. The broker does not."""
        events = turn("hello", "hello")
        for name in ("message_note", "none", "unknown", "Ping", "ping ", "content_block"):
            for position in range(len(events) + 1):
                with self.subTest(name=name, position=position):
                    data = sse(*events[:position], {"type": name}, *events[position:])
                    self.assert_withheld(self.streaming(data), "stream_malformed",
                                         where=("unknown", "unknown_event_type"))
        for data in (sse({"type": "message_note"}), sse(PING, {"type": "message_note"}, PING)):
            self.assert_withheld(self.streaming(data), "stream_malformed",
                                 where=("unknown", "unknown_event_type"))
        # Broken in some other way, it is not named either.
        for data, rule in ((b"event: message_note\n\n", "event_without_data"),
                           (b"event: none\ndata: {\n\n", "event_json_invalid"),
                           (b"event: none\ndata: {}\n\n", "event_type_mismatch")):
            self.assert_withheld(self.streaming(data), "stream_malformed", where=("unknown", rule))

    def test_a_ping_may_stand_anywhere(self):
        whole = [message_start(), *block_events(
            0, {"type": "thinking", "thinking": "", "signature": ""},
            {"type": "signature_delta", "signature": "c2ln"}), *block_events(
            1, {"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {}},
            {"type": "input_json_delta", "partial_json": '{"a":'},
            {"type": "input_json_delta", "partial_json": "1}"}),
            message_delta({"output_tokens": 2}), STOP]
        for position in range(len(whole) + 1):
            with self.subTest(position=position):
                self.assert_delivered(sse(*whole[:position], PING, *whole[position:]))
        self.assert_delivered(sse(PING, *(e for event in whole for e in (event, PING, PING))))
        # It is held to the same framing, and searched for the key like all others.
        for ping, rule in ((b"event: ping\ndata: {\n\n", "event_json_invalid"),
                           (b"event: ping\n\n", "event_without_data"),
                           (b"event: ping\ndata: {}\n\n", "event_type_mismatch")):
            for data in (ping + sse(*whole), sse(*whole) + ping):
                self.assert_withheld(self.streaming(data), "stream_malformed", where=("ping", rule))
        escaped = "".join("\\u%04x" % ord(c) for c in self.key)
        for note in (self.key, escaped):
            ping = b'event: ping\ndata: {"type":"ping","note":"%s"}\n\n' % note.encode()
            self.assert_withheld(self.streaming(sse(*whole) + ping), "upstream_secret_echo")

    def test_every_form_of_thinking_is_delivered(self):
        def thought(*pieces):
            return {"type": "thinking_delta", "thinking": "".join(pieces)}

        def signed(piece):
            return {"type": "signature_delta", "signature": piece}

        empty = {"type": "thinking", "thinking": "", "signature": ""}
        for name, block, deltas in (
            ("text and signature", empty, [thought("a"), thought("b"), signed("c2ln")]),
            # With "display": "omitted" there is no text.
            ("signature alone", empty, [signed("c2ln")]),
            ("signature in pieces", empty, [signed("c2"), signed("ln"), signed("")]),
            ("empty text and signature", empty, [thought(""), signed("c2ln")]),
            ("no delta", empty, []),
            ("no delta, signed at the start", {**empty, "signature": "c2ln"}, []),
            ("no signature field", {"type": "thinking", "thinking": ""}, [signed("c2ln")]),
            ("no text field", {"type": "thinking", "signature": ""}, [signed("c2ln")]),
            ("no field", {"type": "thinking"}, [thought("a"), signed("c2ln")]),
            ("no field and no delta", {"type": "thinking"}, []),
            ("redacted", {"type": "redacted_thinking", "data": "b3Bh"}, []),
        ):
            with self.subTest(name=name):
                self.assert_delivered(sse(
                    message_start(), *block_events(0, block, *deltas),
                    *block_events(1, {"type": "text", "text": ""}, *text_deltas("done")),
                    message_delta({"output_tokens": 2}), STOP))

    @staticmethod
    def tool_call(*pieces, **start):
        """A reply with one tool call: how its block starts, and the pieces of input after that."""
        block = {"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {}, **start}
        block = {name: value for name, value in block.items() if value is not DROP}
        return sse(message_start(), *block_events(0, block, *(
            {"type": "input_json_delta", "partial_json": piece} for piece in pieces)),
            message_delta({"output_tokens": 2}), STOP)

    def test_a_complete_tool_input_is_delivered(self):
        whole = '{"file_path":"a\\n\\"}","n":[1,2.5,null,{"n":true}],"\u00e9":{}}'
        for name, data in {
            "one piece": self.tool_call(whole),
            "two pieces": self.tool_call(whole[:9], whole[9:]),
            "one character each": self.tool_call(*whole),
            "empty pieces around it": self.tool_call("", whole[:20], "", whole[20:], ""),
            "white space around it": self.tool_call(" \n", whole, "\n "),
            "empty object": self.tool_call("{", "}"),
            # Without pieces the object at the start is the whole input.
            "no pieces": self.tool_call(),
            "no pieces after a full object": self.tool_call(input={"file_path": "a", "n": [1]}),
            # A call without arguments may get pieces without any text.
            "one empty piece": self.tool_call(""),
            "two empty pieces": self.tool_call("", ""),
            "an empty piece and an empty object": self.tool_call("", "{}"),
        }.items():
            with self.subTest(name=name):
                self.assert_delivered(data)

    def test_a_malformed_tool_input_is_withheld(self):
        whole = '{"file_path":"a"}'
        not_json = {
            **{"cut off after %d" % size: self.tool_call(*whole[:size])
               for size in range(1, len(whole))},
            "no start": self.tool_call(whole[1:]),
            # No text at all is an input without arguments. White space is text.
            **{"only %r" % (pieces,): self.tool_call(*pieces) for pieces in (
                (" ",), ("\n",), ("\t",), ("\r\n",), ("", " "), (" ", "", " "), ("\u00a0",),
                ("\ufeff",))},
            "text after it": self.tool_call(whole, "x"),
            "brace after it": self.tool_call(whole, "}"),
            "two objects": self.tool_call(whole, whole),
            "key twice": self.tool_call('{"a":1,', '"a":2}'),
            "key twice, once escaped": self.tool_call('{"a":1,"\\u0061":1}'),
            "key twice further down": self.tool_call('{"a":[{"b":1,', '"b":1}]}'),
            "not JSON": self.tool_call("{'a':1}"), "final comma": self.tool_call('{"a":1,}'),
            "line end in a string": self.tool_call('{"a":"\n"}'),
            "deep": self.tool_call('{"a":' + "[" * 20000 + "]" * 20000 + "}"),
            **{value: self.tool_call('{"a":', value + "}")
               for value in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999")},
            # Each block has an input of its own.
            "completed by the next block": sse(message_start(), *(
                event for index, piece in enumerate((whole[:5], whole[5:]))
                for event in block_events(
                    index, {"type": "tool_use", "id": "1", "name": "Read", "input": {}},
                    {"type": "input_json_delta", "partial_json": piece})),
                message_delta({"output_tokens": 2}), STOP),
        }
        no_object = {value: self.tool_call(value[:1], value[1:])
                     for value in ("[]", '[{"a":1}]', '"a"', '"{}"', "12", "1.5", "true", "null")}
        # An object at the start is not merged with pieces, whatever they are.
        both = {
            "both": self.tool_call(whole, input={"n": 1}),
            "both, equal": self.tool_call(whole, input={"file_path": "a"}),
            "both, the piece empty": self.tool_call("", input={"n": 1}),
            "both, the pieces empty": self.tool_call("", "", input={"n": None}),
        }
        bad_start = {
            **{"starts with %r" % (value,): self.tool_call(input=value)
               for value in (DROP, None, [], "", "{}", 0, False)},
            "starts with a list, then an object": self.tool_call(whole, input=[]),
            "starts with nothing, then an empty piece": self.tool_call("", input=DROP),
        }
        for where, cases in (
            (("content_block_stop", "tool_input_invalid_json"), not_json),
            (("content_block_stop", "tool_input_not_object"), no_object),
            (("content_block_stop", "tool_input_with_initial"), both),
            (("content_block_start", "tool_initial_input_not_object"), bad_start),
        ):
            for name, data in cases.items():
                with self.subTest(name=name):
                    self.assert_withheld(self.streaming(data), "stream_malformed", where=where)

    def test_usage_in_a_stream_must_be_complete_and_integral(self):
        bad = (True, -1, 1.0, "1")
        cases = [turn(usage=value) for value in (None, [], {}, {"input_tokens": 1},
                                                 {"output_tokens": 1})]
        cases += [turn(usage={**USAGE, name: value}) for name in USAGE for value in (*bad, None)]
        cases += [turn(usage={**USAGE, "cache_read_input_tokens": value}) for value in bad]
        cases += [turn(last=value) for value in ([], {}, "x", {"input_tokens": 1})]
        cases += [turn(last={"output_tokens": value}) for value in (*bad, None)]
        cases += [turn(last={"output_tokens": 2, name: value}) for value in bad for name in (
            "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")]
        # Less than was reported before, and no report at the end.
        cases += [turn(last={"output_tokens": 1}),
                  [*turn()[:-1], message_delta({"output_tokens": 1}), STOP],
                  [*turn()[:-2], STOP]]
        for events in cases:
            with self.subTest(start=events[0], end=events[-2]):
                self.assert_withheld(self.streaming(sse(*events)), "usage_missing_or_invalid")
        for events, where in (
            (turn(usage=None), ("message_start", "usage_object_invalid")),
            (turn(usage={"input_tokens": 1}), ("message_start", "usage_count_invalid")),
            (turn(last="x"), ("message_delta", "usage_object_invalid")),
            (turn(last={"output_tokens": -1}), ("message_delta", "usage_count_invalid")),
            ([*turn()[:-1], message_delta({"output_tokens": 1}), STOP],
             ("message_delta", "usage_output_decreased")),
            ([*turn()[:-2], STOP], ("message_stop", "usage_missing_before_stop")),
        ):
            self.assert_withheld(self.streaming(sse(*events)), "usage_missing_or_invalid",
                                 where=where)

    def test_the_highest_counts_are_settled(self):
        cache = {"cache_creation_input_tokens": 10, "cache_read_input_tokens": 100}
        for start, ends, expected in (
            ({**USAGE, **cache}, [{"output_tokens": 2}], (113, 2)),
            ({**USAGE, "cache_read_input_tokens": None},
             [{"output_tokens": 5, "input_tokens": None, "cache_read_input_tokens": None}],
             (3, 5)),
            (USAGE, [{"output_tokens": 4}, {"output_tokens": 4}, {"output_tokens": 9}], (3, 9)),
            ({"input_tokens": 1, "output_tokens": 0},
             [{"output_tokens": 0, "input_tokens": 7, **cache}], (117, 0)),
            # A count that shrinks does not take back what was reported.
            ({"input_tokens": 9, "output_tokens": 1, **cache},
             [{"output_tokens": 1, "input_tokens": 2, "cache_creation_input_tokens": 0},
              {"output_tokens": 1, "cache_read_input_tokens": 101}], (120, 1)),
        ):
            with self.subTest(start=start, ends=ends):
                events = turn(usage=start)[:-2] + [message_delta(usage) for usage in ends]
                broker = self.broker(self.streaming(sse(*events, STOP)))
                body = body_for("claude", stream=True, system="x" * 200)
                status, _, _ = common.http_call(
                    broker.endpoint, "POST", "/v1/messages", {"Host": HOSTS["claude"]}, body)
                self.assertEqual(status, 200)
                spent = [e["fields"] for e in self.assert_ledger_is_clean(broker)
                         if e["kind"] == "broker_usage"][0]
                usage = dict(zip(("input_tokens", "output_tokens"), expected),
                             total_tokens=sum(expected))
                self.assertEqual((spent["usage"], spent["totals"], spent["consistent"]),
                                 (usage, usage, True))
                budget = broker.snapshot()["budget"]
                self.assertEqual({name: budget[name] for name in usage}, usage)

    def test_streamed_usage_above_the_reservation_is_recorded_and_withheld(self):
        size = len(body_for("claude", **self.STREAM))
        for start, last, spent in (
            (USAGE, {"output_tokens": 17}, 20),
            ({**USAGE, "input_tokens": size + 1}, {"output_tokens": 2}, size + 3),
            ({**USAGE, "cache_read_input_tokens": size}, {"output_tokens": 2}, size + 5),
            (USAGE, {"output_tokens": 2, "input_tokens": size + 1}, size + 3),
            ({"input_tokens": 1, "output_tokens": 10**12}, {"output_tokens": 10**12}, 10**12 + 1),
        ):
            with self.subTest(start=start, last=last):
                broker = self.assert_withheld(
                    self.streaming(sse(*turn(usage=start, last=last))), "usage_inconsistent",
                    spent=spent)
                fields = [e["fields"] for e in broker.ledger.entries()
                          if e["kind"] == "broker_usage"][0]
                self.assertIs(fields["consistent"], False)
        # Exactly what was reserved is fine, and then nothing is left for another call.
        exact = sse(*turn(usage={"input_tokens": size, "output_tokens": 1},
                          last={"output_tokens": 16}))
        for limit in ({"max_input_tokens": size}, {"max_output_tokens": 16},
                      {"max_total_tokens": size + 16}):
            upstream = self.streaming(exact)
            broker = self.broker(upstream, limits=caps(**limit))
            self.assertEqual(self.ask(broker)[0], 200)
            self.refused(broker, 403, "budget", "token_cap_reached", body=self.STREAM)
            self.assertEqual(upstream.dials, 1)

    def test_a_key_in_a_stream_is_found_however_it_is_cut(self):
        key, half = self.key, len(self.key) // 2
        first, second = key[:half], key[half:]
        escaped = "".join("\\u%04x" % ord(c) for c in key)
        start, usage, stop = message_start(), message_delta({"output_tokens": 2}), STOP
        tool = {"type": "tool_use", "id": "1", "name": "Read", "input": {}}
        thinking = {"type": "thinking", "thinking": "", "signature": ""}

        def deltas(block, kind, name, *pieces):
            return [start, *block_events(0, block, *({"type": kind, name: p} for p in pieces)),
                    usage, stop]

        def tool_input(*pieces):
            return deltas(tool, "input_json_delta", "partial_json", *pieces)

        streams = {
            "one delta": sse(*turn("a " + key)),
            "two deltas": sse(*turn("a " + first, second + " b")),
            "one character each": sse(*turn(*key)),
            "a ping between": sse(*turn(first, second)).replace(
                b"event: content_block_delta", sse(PING) + b"event: content_block_delta"),
            "escaped": sse(*turn("KEY")).replace(b"KEY", escaped.encode()),
            "escaped and split": sse(*turn("ONE", "TWO")).replace(
                b"ONE", escaped[:6 * half].encode()).replace(b"TWO", escaped[6 * half:].encode()),
            "start of a block": sse(start, *block_events(
                0, {"type": "text", "text": first}, *text_deltas(second)), usage, stop),
            "two blocks": sse(start, *block_events(0, {"type": "text", "text": first}),
                              *block_events(1, {"type": "text", "text": second}), usage, stop),
            "text around a tool": sse(
                start, *block_events(0, {"type": "text", "text": first}), *block_events(
                    1, tool, {"type": "input_json_delta", "partial_json": "{}"}),
                *block_events(2, {"type": "text", "text": second}), usage, stop),
            "tool input": sse(*tool_input('{"a":"' + first, second + '"}')),
            "escaped in tool input": sse(*tool_input('{"a":"' + escaped[:9], escaped[9:] + '"}')),
            "tool input at the start": sse(start, *block_events(
                0, {**tool, "input": {"a": key}}), usage, stop),
            "escaped tool name": sse(
                start, *block_events(0, {**tool, "name": "NAME"}), usage, stop).replace(
                    b"NAME", escaped.encode()),
            "thinking and then text": sse(
                start, *block_events(0, thinking, {"type": "thinking_delta", "thinking": first}),
                *block_events(1, {"type": "text", "text": second}), usage, stop),
            "tool name": sse(start, *block_events(0, {**tool, "name": key}), usage, stop),
            "thinking": sse(*deltas(thinking, "thinking_delta", "thinking", first, second)),
            "signature": sse(*deltas(thinking, "signature_delta", "signature", first, second)),
            "comment": b": " + key.encode() + b"\n\n" + sse(*turn()),
            "another field": sse(start, usage, {**stop, "note": key}),
            "field name": sse(start, usage, {**stop, key: 1}),
            "before a cut": sse(*turn("a " + key))[:-20],
            "usage missing as well": sse(*turn(first, second, last={})),
            "not a stream": b"hello " + key.encode(),
        }
        for name, data in streams.items():
            for framing in ("length", "chunked"):
                with self.subTest(name=name, framing=framing):
                    pieces = [data[i:i + 9] for i in range(0, len(data), 9)]
                    upstream = self.streaming(data) if framing == "length" else self.upstream(
                        self.sending(self.chunked(*pieces)))
                    self.assert_withheld(upstream, "upstream_secret_echo")

    def broken_streams(self, text):
        """Streams with this text in each place that could be quoted when they are refused."""
        start, begin, delta, end, usage, stop = turn()
        raw = sse(*turn())
        tool = {"type": "tool_use", "id": "1", "name": "Read", "input": {}}
        named = text.encode()
        return {
            "name of an event": sse(start, {"type": text}, begin, delta, end, usage, stop),
            "name of the only event": sse({"type": text}),
            "name without data": b"event: " + named + b"\n\n" + raw,
            "name of cut off event": raw + b"event: " + named + b"\n",
            "cut off name": raw + b"event: " + named,
            "second name": b"event: ping\nevent: " + named + b"\n\n" + raw,
            "type in the data": b'event: ping\ndata: {"type":"%s"}\n\n' % named + raw,
            "field": named + b": 1\n" + raw, "line": named + b"\n\n" + raw,
            "data that is no JSON": b"event: ping\ndata: " + named + b"\n\n" + raw,
            "JSON that is cut off": b'event: ping\ndata: {"a":"' + named + b"\n\n" + raw,
            "key twice": b'event: ping\ndata: {"%s":1,"%s":2}\n\n' % (named, named) + raw,
            "bad UTF-8": raw + b": " + named + b"\xff\n\n", "NUL": raw + b": " + named + b"\0\n\n",
            "kind of block": sse(start, *block_events(0, {"type": text}), usage, stop),
            "kind of delta": sse(start, begin, {**delta, "delta": {"type": text, "text": "a"}},
                                 end, usage, stop),
            "value of a delta": sse(*turn([text])),
            "index": sse(start, {**begin, "index": text}, end, usage, stop),
            "error": sse(start, {"type": "error", "error": {"type": text, "message": text}}),
            "tool input": self.tool_call('{"a":"' + text),
            "tool input that is a string": self.tool_call('"%s"' % text),
            "tool input at the start": sse(start, *block_events(
                0, {**tool, "input": {"a": text}},
                {"type": "input_json_delta", "partial_json": ""}), usage, stop),
            "tool name": self.tool_call(" ", name=text), "tool id": self.tool_call(" ", id=text),
            "start": sse(message_start(content=[text]), usage, stop),
            "usage": sse(*turn(usage={**USAGE, "input_tokens": text})),
            "usage at the end": sse(*turn(last={"output_tokens": text})),
            "text before a cut": sse(*turn(text)[:-1]),
            "after the stop": sse(*turn(), {**usage, "delta": {"stop_reason": text}}),
        }

    def test_a_refusal_quotes_nothing_from_the_stream(self):
        canary = "CANARY-%s" % secrets.token_hex(8)
        for name, data in self.broken_streams(canary).items():
            with self.subTest(name=name):
                self.assertIn(canary.encode(), data)
                upstream = self.streaming(data)
                broker = self.broker(upstream)
                status, kind, reply = self.ask(broker)
                error = json.loads(reply)["error"]
                self.assertEqual((status, kind, error.keys(), error["type"]),
                                 (502, JSON, {"type", "reason"}, "upstream_error"))
                self.assertIn(error["reason"], broker_stream.REASONS)
                for part in (canary, "CANARY", canary[-16:]):
                    self.assertNotIn(part.encode(), reply)
                    self.assert_ledger_is_clean(broker, part)
                    self.assertNotIn(part, json.dumps(broker.snapshot()))
                fields = broker.ledger.entries()[-1]["fields"]
                self.assertEqual(fields.keys(), {
                    "call_id", "method", "host", "path", "request_bytes", "streamed", "reason",
                    "stream_event", "stream_rule"})
                self.assertIn(fields["stream_event"], broker_stream.EVENTS)
                self.assertEqual(broker_stream.RULES[fields["stream_rule"]], error["reason"])

    def test_a_refusal_with_the_key_in_the_stream_says_only_that(self):
        """The event and the rule could tell where the key stood, so they are left out."""
        for name, data in self.broken_streams(self.key).items():
            with self.subTest(name=name):
                self.assert_withheld(self.streaming(data), "upstream_secret_echo")
        # Split over two deltas, and then broken in a way that is found after the search.
        half = len(self.key) // 2
        events = turn(self.key[:half], self.key[half:])
        for broken in (events[:-1], [*events, STOP], [*events, {"type": "message_note"}],
                       [*events[:-2], message_delta({}), STOP]):
            self.assert_withheld(self.streaming(sse(*broken)), "upstream_secret_echo")

    def test_a_failed_error_write_does_not_repeat_stream_labels(self):
        cases = (
            ("parser refusal", self.tool_call(" "), "stream_malformed",
             ("content_block_stop", "tool_input_invalid_json")),
            ("secret echo", self.tool_call(" ", name=self.key), "upstream_secret_echo", None),
        )
        for name, data, reason, where in cases:
            with self.subTest(name=name):
                broker = self.broker(self.streaming(data))
                body = body_for("claude", stream=True)
                with mock.patch.object(live_broker, "_write_error", side_effect=BrokenPipeError):
                    with common.dial(broker.endpoint) as sock:
                        sock.sendall(self.head(broker, length=len(body)) + body)
                        self.assertEqual(sock.recv(1), b"")
                seen = self.counts(broker)
                self.assertEqual((seen["upstream_errors"], seen["worker_write_errors"],
                                  seen["budget"]["latched"]), (1, 1, reason))
                entries = self.assert_ledger_is_clean(broker, "hello")
                labeled = [(e["kind"], e["fields"].get("stream_event"),
                            e["fields"].get("stream_rule"))
                           for e in entries if any(k.startswith("stream_") for k in e["fields"])]
                expected = [("broker_upstream_error", *where)] if where else []
                self.assertEqual(labeled, expected)
                [write_error] = [e["fields"] for e in entries if e["kind"] == "broker_write_error"]
                self.assertEqual((write_error["reply_status"], write_error["reason"]),
                                 (502, "worker_write_failed"))

    def test_a_refusal_holds_only_fixed_words(self):
        refused = broker_stream.Refused
        for reason, rule in (("hello", None), ("hello", "error_event"), (None, None),
                             ("stream_malformed", "hello"), ("stream_malformed", "")):
            with self.assertRaises(ValueError) as caught:
                refused(reason, rule=rule)
            self.assertIs(type(caught.exception), ValueError)
            self.assertNotIn("hello", str(caught.exception))
        for event, shown in ((None, "none"), ("none", "none"), ("hello", "unknown"),
                             ("", "unknown"), (5, "unknown"), (["ping"], "unknown"),
                             ("PING", "unknown"),
                             *((name, name) for name in broker_stream.EVENTS)):
            error = refused("stream_malformed", event=event, rule="unknown_event_type")
            self.assertEqual((error.reason, error.event, error.rule, error.args),
                             ("stream_malformed", shown, "unknown_event_type",
                              ("stream_malformed",)))
        with self.assertRaises(TypeError):
            broker_stream.RULES["hello"] = "stream_malformed"

    def test_an_event_too_deep_to_be_searched_is_refused(self):
        with mock.patch.object(broker_stream.common, "canonical", side_effect=RecursionError), \
                self.assertRaises(broker_stream.Refused) as caught:
            list(broker_stream.texts([PING]))
        self.assertEqual((caught.exception.event, caught.exception.rule),
                         ("ping", "event_json_invalid"))

    def test_joined_text_is_searched_with_and_without_escapes(self):
        # Removing escapes can also hide a key, here one that starts like the digits of one.
        seen = list(broker_stream.texts(turn("\\u", "abc", "def", "\\/x")))
        self.assertTrue(any("abcdef" in text for text in seen))
        self.assertTrue(any("/x" in text and "\\/x" not in text for text in seen))

    def test_streams_have_the_same_size_limit(self):
        data = sse(*turn("x" * 3000))
        pieces = [data[i:i + 100] for i in range(0, len(data), 100)]
        for raw in (self.HEAD + b"Content-Length: %d\r\n\r\n" % len(data) + data,
                    self.chunked(data), self.chunked(*pieces)):
            upstream = self.upstream(self.sending(raw))
            broker = self.broker(upstream, limits=caps(max_response_bytes=len(data)))
            self.assertEqual(self.ask(broker)[2], data)
            self.assert_withheld(self.upstream(self.sending(raw)), "response_too_large",
                                 limits=caps(max_response_bytes=len(data) - 1))

    def test_many_small_chunks_fit_the_framing_allowance(self):
        events = turn(*["x"] * 12000)
        pieces = [sse(event) for event in events]
        raw, size = self.chunked(*pieces), sum(map(len, pieces))
        self.assertGreater(len(raw) - size, live_broker._FRAMING_ALLOWANCE)
        broker = self.broker(self.upstream(self.sending(raw)),
                             limits=caps(max_response_bytes=size))
        self.assertEqual(self.ask(broker)[2], b"".join(pieces))

    def test_an_endless_stream_ends_at_the_limit_or_the_deadline(self):
        def endless(handler, pause):
            handler.wfile.write(self.HEAD + b"Transfer-Encoding: chunked\r\n\r\n")
            data = sse(PING)
            while True:
                handler.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                time.sleep(pause)

        self.assert_withheld(self.upstream(lambda handler: endless(handler, 0)),
                             "response_too_large")
        started = time.monotonic()
        self.assert_withheld(self.upstream(lambda handler: endless(handler, 0.05)),
                             "upstream_timeout", "usage_unknown",
                             limits=caps(request_timeout_seconds=0.5))
        self.assertLess(time.monotonic() - started, 3)

    def test_nothing_is_delivered_before_the_stream_is_complete(self):
        reached, resume = threading.Event(), threading.Event()
        data = sse(*turn())

        def slow(handler):
            handler.wfile.write(self.HEAD + b"Content-Length: %d\r\n\r\n" % len(data) + data[:-1])
            handler.wfile.flush()
            reached.set()
            resume.wait(10)
            handler.wfile.write(data[-1:])
            handler.close_connection = True

        broker = self.broker(self.upstream(slow))
        body = body_for("claude", **self.STREAM)
        with common.dial(broker.endpoint) as sock:
            sock.sendall(self.head(broker, length=len(body)) + body)
            self.assertTrue(reached.wait(10))
            sock.settimeout(0.3)
            with self.assertRaises(TimeoutError):
                sock.recv(1)
            self.assertEqual(broker.snapshot()["budget"]["in_flight"], 1)
            resume.set()
            sock.settimeout(10)
            reply = b""
            while chunk := sock.recv(65536):
                reply += chunk
        self.assertTrue(reply.endswith(b"\r\n\r\n" + data))

    def test_a_latch_or_close_withholds_a_stream_as_well(self):
        for act, reason in (("latch", "budget_latched"), ("close_broker", "broker_closed")):
            broker = self.broker(self.streaming(sse(*turn())))
            commit = broker.budget.commit_delivery

            def act_first(ticket, first_write, act=act, broker=broker, commit=commit):
                getattr(broker.budget, act)(
                    "usage_unknown" if act == "latch" else broker._broker)
                return commit(ticket, first_write)

            with mock.patch.object(broker.budget, "commit_delivery", act_first):
                status, kind, reply = self.ask(broker)
            self.assertEqual((status, kind, json.loads(reply)), (
                403, JSON, {"error": {"type": "budget", "reason": reason}}))
            self.assertEqual(self.outcomes(broker), {"withheld": 1})
            self.assertEqual(broker.snapshot()["budget"]["total_tokens"], 5)

    def test_errors_and_redirects_end_a_streaming_session(self):
        for status in (201, 400, 429, 500, 529):
            upstream = self.upstream((status, {"Content-Type": "text/event-stream"},
                                      sse(*turn())))
            broker = self.broker(upstream)
            self.assertEqual(self.ask(broker)[:2], (max(status, 502) if status < 400 else status,
                                                    JSON))
            self.refused(broker, 403, "budget", "budget_latched", body=self.STREAM)
            self.assertEqual(broker.snapshot()["budget"]["latched"], "upstream_non_200")
        upstream = self.upstream((307, {"Location": "https://x.invalid"}, b""))
        broker = self.broker(upstream)
        self.refused(broker, 403, "policy", "redirect_refused", body=self.STREAM)
        self.refused(broker, 403, "budget", "budget_latched", body=self.STREAM)

    def test_codex_cannot_stream(self):
        upstream = self.upstream((200, {"Content-Type": "text/event-stream"}, sse(*turn())),
                                 "codex")
        broker = self.broker(upstream, "codex")
        self.refused(broker, 403, "policy", "streaming_not_supported", body=self.STREAM)
        self.assertEqual(upstream.dials, 0)
        self.refused(broker, 502, "upstream_error", "usage_missing_or_invalid")


# --------------------------------------------------------------------------
# Time, order and evidence
# --------------------------------------------------------------------------


class DeadlineTests(BrokerCase):
    def quick(self, **changes):
        upstream = self.upstream()
        return upstream, self.broker(upstream, limits=caps(
            **{"request_timeout_seconds": 0.4, **changes}))

    def test_a_slow_request_is_cut_off_wherever_it_stops(self):
        body = body_for("claude")
        for name, limits, reason in (
            ("request", {}, b"request_timeout"),
            ("session", {"max_wall_seconds": 0.4, "request_timeout_seconds": 9},
             b"wall_clock_exhausted"),
        ):
            upstream, broker = self.quick(**limits)
            head = self.head(broker, length=len(body))
            data = head + body
            for cut in (0, 10, len(head) - 1, len(head), len(data) - 1):
                with self.subTest(name=name, cut=cut), common.dial(broker.endpoint) as sock:
                    started = time.monotonic()
                    sock.sendall(data[:cut])
                    self.assertIn(reason, sock.recv(4096))
                    self.assertLess(time.monotonic() - started, 2)
            self.assertEqual((upstream.dials, self.counts(broker)["denied"]), (0, 5))

    def test_a_dripping_worker_does_not_extend_the_deadline(self):
        for data in (b"X: " + b"x" * 200, None):
            upstream, broker = self.quick()
            head = self.head(broker, length=500)
            with common.dial(broker.endpoint) as sock:
                started = time.monotonic()
                sock.sendall(head[:-2] if data else head)
                sock.settimeout(0.05)
                reply = b""
                while not reply and time.monotonic() - started < 5:
                    sock.sendall(b"x")
                    try:
                        reply = sock.recv(4096)
                    except TimeoutError:
                        pass
                self.assertIn(b"request_timeout", reply)
                self.assertLess(time.monotonic() - started, 2)
            self.assertEqual(upstream.dials, 0)

    def test_an_oversized_body_is_refused_before_it_is_sent(self):
        upstream = self.upstream()
        broker = self.broker(upstream, limits=caps(max_request_bytes=2))
        for length in (3, 99, 20_000_000):
            with common.dial(broker.endpoint, timeout=1) as sock:
                sock.sendall(self.head(broker, length=length))
                self.assertIn(b"request_too_large", sock.recv(4096))
        self.assertEqual(self.counts(broker)["denied"], 3)
        self.assertEqual(broker.ledger.entries()[-1]["fields"]["request_bytes"], 20_000_000)

    def test_expect_is_refused_and_never_continued(self):
        broker = self.broker(self.upstream())
        for length in (2, 20_000_000):
            for value in ("100-continue", "100-Continue", "", "x"):
                with common.dial(broker.endpoint, timeout=1) as sock:
                    sock.sendall(self.head(broker, "Expect: " + value, length=length))
                    reply = sock.recv(4096)
                self.assertTrue(reply.startswith(b"HTTP/1.1 417 "), reply)
                self.assertIn(b"expect_refused", reply)

    def test_connections_are_bounded(self):
        with mock.patch.object(live_broker, "MAX_CONNECTIONS", 3):
            upstream = self.upstream()
            broker = self.broker(upstream)
            idle = [common.dial(broker.endpoint) for _ in range(3)]
            for sock in idle:
                self.addCleanup(sock.close)
            deadline = time.monotonic() + 5
            while len(broker._connections) < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            for _ in range(4):
                with common.dial(broker.endpoint, timeout=2) as sock:
                    reply = sock.recv(4096)
                self.assertTrue(reply.startswith(b"HTTP/1.1 503 "), reply)
                self.assertEqual(json.loads(reply.partition(b"\r\n\r\n")[2]),
                                 {"error": {"type": "policy", "reason": "too_many_connections"}})
            for sock in idle:
                sock.close()
            self.assertEqual(self.counts(broker)["reasons"], {"too_many_connections": 4})
            self.assertEqual(self.events(broker), [
                ("broker_deny", n, "too_many_connections") for n in range(1, 5)])
            self.assertEqual(self.call(broker)[0], 200)

    def test_a_connection_that_is_turned_away_is_not_idle(self):
        reached, resume = threading.Event(), threading.Event()
        self.addCleanup(resume.set)
        with mock.patch.object(live_broker, "MAX_CONNECTIONS", 1):
            broker = self.broker(self.upstream())
            append = broker.ledger.append

            def held(kind, **fields):
                reached.set()
                resume.wait(10)
                return append(kind, **fields)

            idle = common.dial(broker.endpoint)
            deadline = time.monotonic() + 5
            while not broker._connections and time.monotonic() < deadline:
                time.sleep(0.01)
            with mock.patch.object(broker.ledger, "append", held), \
                    common.dial(broker.endpoint) as extra:
                self.assertTrue(reached.wait(10))
                idle.close()
                self.assertFalse(broker.wait_idle(0.5))
                self.assertEqual((len(broker._connections), len(broker.ledger.entries())), (0, 1))
                # The accept loop is held up as well, and close() still keeps to its time.
                started = time.monotonic()
                self.assertEqual(codes_of(broker.close, timeout=0.2), ["shutdown_incomplete"])
                self.assertLess(time.monotonic() - started, 2)
                resume.set()
                self.assertTrue(broker.wait_idle(10))
                self.assertTrue(extra.recv(4096).startswith(b"HTTP/1.1 503 "))
            self.assertEqual(self.events(broker), [("broker_deny", 1, "too_many_connections")])
            self.assertEqual(self.outcomes(broker), {"denied": 1})
            broker.close()
            self.assertFalse(broker.snapshot()["shutdown_incomplete"])

    def test_a_connection_without_a_thread_is_turned_away(self):
        broker = self.broker(self.upstream())
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError):
            with common.dial(broker.endpoint) as sock:
                self.assertTrue(sock.recv(4096).startswith(b"HTTP/1.1 503 "))
            self.assertEqual(self.outcomes(broker), {"denied": 1})
        self.assertEqual(self.call(broker)[0], 200)

    def slow_ledger(self, broker, kind, seconds):
        append = broker.ledger.append

        def slow(name, **fields):
            if name == kind:
                time.sleep(seconds)
            return append(name, **fields)

        return mock.patch.object(broker.ledger, "append", slow)

    def test_time_spent_on_the_ledger_counts(self):
        upstream, broker = self.quick(request_timeout_seconds=0.2)
        with self.slow_ledger(broker, "broker_allow", 0.3):
            self.refused(broker, 408, "budget", "request_timeout")
        seen = self.counts(broker)
        # The deadline passed before the dial, so there was none.
        self.assertEqual((upstream.dials, seen["dial_attempts"], seen["cancelled"]), (0, 0, 1))
        self.assertIsNone(seen["budget"]["latched"])

    def test_a_late_reply_is_paid_for_and_withheld(self):
        for limits, status, reason in (
            ({}, 408, "request_timeout"),
            ({"max_wall_seconds": 0.4, "request_timeout_seconds": 9}, 403,
             "wall_clock_exhausted"),
        ):
            with self.subTest(reason=reason):
                upstream, broker = self.quick(**limits)
                with self.slow_ledger(broker, "broker_usage", 0.5):
                    self.refused(broker, status, "budget", reason)
                seen = self.counts(broker)
                self.assertEqual((seen["withheld"], seen["delivered_writes"], seen["denied"],
                                  seen["budget"]["total_tokens"]), (1, 0, 0, 5))
                self.assertEqual(self.events(broker), [
                    ("broker_allow", 1, None), ("broker_usage", 1, None),
                    ("broker_withheld", 1, reason)])

    def test_a_worker_that_does_not_read_is_dropped_at_the_deadline(self):
        upstream = self.upstream(ok(text="x" * 8_000_000))
        broker = self.broker(upstream, limits=caps(
            max_response_bytes=9_000_000, request_timeout_seconds=1.5))
        body = body_for("claude")
        with common.dial(broker.endpoint) as sock:
            sock.sendall(self.head(broker, length=len(body)) + body)
            self.assertEqual(sock.recv(8), b"HTTP/1.1")
            started = time.monotonic()
            seen = self.counts(broker)
            self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((seen["withheld"], seen["worker_write_errors"]), (1, 1))
        self.assertEqual(self.events(broker)[-1],
                         ("broker_write_error", 1, "worker_write_failed"))


class OrderTests(BrokerCase):
    def held(self, broker, name, act):
        """Start one call, stop it in front of a broker method, act, and let it go on."""
        reached, resume, results = threading.Event(), threading.Event(), []
        original = getattr(broker, name)

        def wait(*arguments):
            if not reached.is_set():
                reached.set()
                resume.wait(10)
            return original(*arguments)

        with mock.patch.object(broker, name, wait):
            worker = threading.Thread(target=lambda: results.append(self.call(broker)))
            worker.start()
            self.assertTrue(reached.wait(10))
            act()
            resume.set()
            worker.join(10)
        return results[0]

    def cancelled(self, reason):
        return 403, {"error": {"type": "budget", "reason": reason}}

    def test_a_latch_cancels_a_call_that_has_not_dialled(self):
        upstream = self.upstream()
        broker = self.broker(upstream)

        def second():
            upstream.reply = (200, {}, b"{}")
            self.refused(broker, 502, "upstream_error", "usage_missing_or_invalid")

        self.assertEqual(self.held(broker, "_connect", second), self.cancelled("budget_latched"))
        seen = self.counts(broker)
        self.assertEqual((upstream.dials, len(upstream.requests), seen["dial_attempts"],
                          seen["cancelled"], seen["budget"]["in_flight"]), (1, 1, 1, 1, 0))
        self.assertEqual(seen["budget"]["latched"], "usage_missing_or_invalid")
        self.assertEqual(self.events(broker)[-1], ("broker_cancel", 1, "budget_latched"))

    def test_a_latch_during_the_handshake_stops_the_request(self):
        upstream = self.upstream()
        broker = self.broker(upstream)
        connect = broker._connect

        def latch_after(ticket):
            tls = connect(ticket)
            broker.budget.latch("usage_unknown")
            return tls

        with mock.patch.object(broker, "_connect", latch_after):
            self.assertEqual(self.call(broker), self.cancelled("budget_latched"))
        seen = self.counts(broker)
        self.assertEqual((upstream.dials, upstream.requests, seen["cancelled"],
                          seen["dial_attempts"]), (1, [], 1, 1))

    def test_close_cancels_what_was_not_sent(self):
        upstream = self.upstream()
        for shared in (False, True):
            broker = self.broker(upstream, limits=live_broker.Budget(CAPS) if shared else CAPS)
            closing = threading.Thread(target=broker.close)

            def close():
                closing.start()
                deadline = time.monotonic() + 5
                while not broker.budget._closed and time.monotonic() < deadline:
                    time.sleep(0.01)

            self.assertEqual(self.held(broker, "_connect", close),
                             self.cancelled("broker_closed"))
            closing.join(10)
            self.assertEqual((upstream.dials, broker.snapshot()["cancelled"]), (0, 1))
            self.assertEqual(broker.snapshot()["budget"]["latched"],
                             None if shared else "broker_closed")

    def test_close_waits_for_calls_that_were_sent(self):
        received, gate = threading.Event(), threading.Event()

        def slow(handler):
            received.set()
            gate.wait(10)
            handler.reply(*ok()[::2])

        broker = self.broker(self.upstream(slow))
        idle = common.dial(broker.endpoint)
        self.addCleanup(idle.close)
        results = []
        worker = threading.Thread(target=lambda: results.append(self.call(broker)))
        worker.start()
        self.assertTrue(received.wait(10))
        closing = threading.Thread(target=broker.close)
        closing.start()
        closing.join(0.3)
        self.assertTrue(closing.is_alive())
        gate.set()
        closing.join(10)
        self.assertFalse(closing.is_alive())
        # Settled and written down before close() returned, and not delivered any more.
        budget = broker.snapshot()["budget"]
        self.assertEqual((budget["total_tokens"], budget["in_flight"], budget["latched"]),
                         (5, 0, "broker_closed"))
        self.assertEqual([kind for kind, _, _ in self.events(broker)],
                         ["broker_allow", "broker_usage", "broker_withheld"])
        worker.join(10)
        self.assertEqual(results, [self.cancelled("broker_closed")])

    def start_closing(self, broker, failures, **options):
        """Close in a thread. Returns it once no call of this broker may start any more."""
        thread = threading.Thread(
            target=lambda: failures.extend(codes_of(broker.close, **options)))
        thread.start()
        deadline = time.monotonic() + 5
        while broker._broker not in broker.budget._closed and time.monotonic() < deadline:
            time.sleep(0.01)
        return thread

    def assert_withheld(self, broker, reason, latched):
        """The one call was paid for, written down and not delivered."""
        seen = self.counts(broker)
        self.assertEqual(self.outcomes(broker), {"withheld": 1})
        self.assertEqual((seen["admitted"], seen["worker_write_errors"], seen["audit_failures"],
                          seen["shutdown_incomplete"]), (1, 0, 0, False))
        self.assertEqual((seen["budget"]["in_flight"], seen["budget"]["latched"]), (0, latched))
        self.assertEqual([(kind, why) for kind, _, why in self.events(broker)], [
            ("broker_allow", None), ("broker_usage", None), ("broker_withheld", reason)])

    def test_a_latch_before_the_first_write_withholds_the_reply(self):
        # On a shared budget the latch comes from another broker.
        for shared in (False, True):
            with self.subTest(shared=shared):
                budget = live_broker.Budget(CAPS)
                first = self.broker(self.upstream(), limits=budget if shared else CAPS)
                second = self.broker(self.upstream((200, {}, b"{}")), limits=budget)

                def latch():
                    if shared:
                        self.refused(second, 502, "upstream_error", "usage_missing_or_invalid")
                    else:
                        first.budget.latch("usage_missing_or_invalid")

                self.assertEqual(self.held(first, "_send", latch),
                                 self.cancelled("budget_latched"))
                self.assert_withheld(first, "budget_latched", "usage_missing_or_invalid")

    def test_a_close_before_the_first_write_withholds_the_reply(self):
        # Paused after the settlement, and before it.
        for stage in ("_send", "_settle"):
            for shared in (False, True):
                with self.subTest(stage=stage, shared=shared):
                    budget = live_broker.Budget(CAPS)
                    first = self.broker(self.upstream(), limits=budget if shared else CAPS)
                    second = self.broker(self.upstream(), limits=budget)
                    failures, closing = [], []

                    def close():
                        closing.append(self.start_closing(first, failures))
                        closing[0].join(0.3)
                        self.assertTrue(closing[0].is_alive())

                    self.assertEqual(self.held(first, stage, close),
                                     self.cancelled("broker_closed"))
                    closing[0].join(10)
                    self.assertFalse(closing[0].is_alive())
                    self.assertEqual(failures, [])
                    self.assertEqual(first.snapshot()["budget"]["total_tokens"], 5)
                    self.assert_withheld(first, "broker_closed",
                                         None if shared else "broker_closed")
                    # An ordinary close of one broker does not concern the other.
                    self.assertEqual(self.call(second)[0], 200)

    def test_a_close_that_cannot_wait_long_enough_says_so(self):
        for shared in (False, True):
            with self.subTest(shared=shared):
                budget = live_broker.Budget(CAPS)
                first = self.broker(self.upstream(), limits=budget if shared else CAPS)
                second = self.broker(self.upstream(), limits=budget)
                latched = "shutdown_incomplete" if shared else "broker_closed"

                def close():
                    self.assertEqual(codes_of(first.close, timeout=0.2), ["shutdown_incomplete"])
                    seen = first.snapshot()
                    self.assertIs(seen["shutdown_incomplete"], True)
                    self.assertEqual((seen["budget"]["in_flight"], seen["budget"]["latched"]),
                                     (1, latched))
                    self.assertFalse(first.wait_idle(0))

                status, reply = self.held(first, "_settle", close)
                self.assertEqual((status, reply["error"]["reason"]), (403, "broker_closed"))
                # The settlement was late, not lost, and a repeated close is a clean one.
                first.close()
                self.assertEqual(first.snapshot()["budget"]["total_tokens"], 5)
                self.assert_withheld(first, "broker_closed", latched)
                if shared:
                    self.refused(second, 403, "budget", "budget_latched")

    def test_the_last_check_comes_after_the_reply_is_formatted(self):
        broker = self.broker(self.upstream())
        render = live_broker._Connection.render

        def latch_after(connection, status, reply):
            data = render(connection, status, reply)
            if status == 200:
                broker.budget.latch("usage_unknown")
            return data

        with mock.patch.object(live_broker._Connection, "render", latch_after):
            self.assertEqual(self.call(broker), self.cancelled("budget_latched"))
        self.assert_withheld(broker, "budget_latched", "usage_unknown")

    def test_a_reply_whose_first_bytes_are_out_is_completed(self):
        text = "x" * (4 * live_broker.FIRST_WRITE_BYTES)
        broker = self.broker(self.upstream(ok(text=text)),
                             limits=caps(max_response_bytes=200000))
        commit = broker.budget.commit_delivery

        def latch_after(ticket, first_write):
            sent = commit(ticket, first_write)
            self.assertLessEqual(sent, live_broker.FIRST_WRITE_BYTES)
            broker.budget.latch("usage_unknown")
            return sent

        with mock.patch.object(broker.budget, "commit_delivery", latch_after):
            self.assertEqual(self.call(broker), (200, {"text": text, "usage": USAGE}))
        self.assertEqual(self.outcomes(broker), {"delivered_writes": 1})
        self.refused(broker, 403, "budget", "budget_latched")

    def test_no_latch_or_close_fits_between_the_check_and_the_first_write(self):
        for name in ("latch", "close_broker"):
            budget = live_broker.Budget(CAPS)
            ticket = budget.reserve(3, 2)
            budget.begin_dial(ticket)
            budget.begin_send(ticket)
            budget.settle(ticket, live_broker.read_usage("claude", {"usage": USAGE}))
            other = threading.Thread(target=getattr(budget, name), args=(1,))

            def first_write():
                other.start()
                other.join(0.2)
                return other.is_alive()

            self.assertTrue(budget.commit_delivery(ticket, first_write))
            other.join(10)
            self.assertFalse(other.is_alive())

    def test_a_latch_after_the_authorization_does_not_undo_it(self):
        # Allowed to dial: the connection is made, and nothing is sent. Allowed to send: the
        # request goes out, is paid for, and its reply is withheld.
        for step, requests, outcome in (("begin_dial", 0, "cancelled"),
                                        ("begin_send", 1, "withheld")):
            with self.subTest(step=step):
                upstream = self.upstream()
                broker = self.broker(upstream)
                begin = getattr(broker.budget, step)

                def latch_after(ticket):
                    begin(ticket)
                    broker.budget.latch("usage_unknown")

                with mock.patch.object(broker.budget, step, latch_after):
                    self.assertEqual(self.call(broker), self.cancelled("budget_latched"))
                self.assertEqual((self.outcomes(broker), broker.snapshot()["dial_attempts"]),
                                 ({outcome: 1}, 1))
                self.assertEqual(len(upstream.requests), requests)

    def test_a_latch_also_withholds_calls_that_are_still_open(self):
        broker = self.broker(self.upstream())
        self.assertEqual(
            self.held(broker, "_settle", lambda: broker.budget.latch("usage_unknown")),
            self.cancelled("budget_latched"))
        seen = self.counts(broker)
        self.assertEqual((seen["withheld"], seen["budget"]["total_tokens"]), (1, 5))


class EvidenceTests(BrokerCase):
    FAILED = 500, {"error": {"type": "broker_error"}}

    def test_a_missing_entry_stops_every_later_call(self):
        # The stage, the reply that leads to it, the request, what was spent and the outcome.
        # A call that had an outcome keeps it when that cannot be written down.
        for kind, reply, request, dials, spent, outcome in (
            ("broker_allow", ok(), {}, 0, 0, "internal_errors"),
            ("broker_usage", ok(), {}, 1, 5, "internal_errors"),
            ("broker_deny", ok(), {"method": "GET"}, 0, 0, "denied"),
            ("broker_upstream_error", (500, {}, b"{}"), {}, 1, 0, "upstream_errors"),
            ("broker_upstream_error", ok({"input_tokens": 1, "output_tokens": 17}), {}, 1, 18,
             "upstream_errors"),
        ):
            for error in (OSError, HarnessRefusal("ledger_short_write"), RuntimeError):
                with self.subTest(kind=kind, error=error):
                    upstream = self.upstream(reply)
                    broker = self.broker(upstream)
                    with self.fail_ledger(broker, kind, error=error):
                        self.assertEqual(self.call(broker, **request), self.FAILED)
                    seen = self.counts(broker)
                    budget = seen["budget"]
                    self.assertIsNotNone(budget["latched"])
                    if reply[0] == 200 and spent != 18:
                        self.assertEqual(budget["latched"], "audit_write_failed")
                    self.assertEqual((budget["in_flight"], budget["total_tokens"]), (0, spent))
                    self.assertEqual(set(broker.budget._reserved.values()), {0})
                    self.assertEqual(seen["reasons"]["audit_write_failed"], 1)
                    self.assertEqual(self.outcomes(broker), {outcome: 1})
                    self.assertEqual((seen["audit_failed"], seen["audit_failures"],
                                      budget["audit_failures"]), (True, 1, 1))
                    upstream.reply = ok()
                    self.refused(broker, 403, "budget", "budget_latched")
                    self.assertEqual(upstream.dials, dials)

    def test_a_missing_entry_about_an_unsent_call_stops_every_later_call(self):
        upstream = self.upstream(plain=True)
        broker = self.broker(upstream)
        with self.fail_ledger(broker, "broker_upstream_error"):
            self.assertEqual(self.call(broker), self.FAILED)
        self.assertEqual(self.counts(broker)["budget"]["latched"], "audit_write_failed")
        self.refused(broker, 403, "budget", "budget_latched")

    def test_real_write_and_sync_failures(self):
        write = os.write
        for name, broken in (
            ("write", mock.patch.object(common.os, "write", side_effect=OSError)),
            ("short", mock.patch.object(common.os, "write",
                                        lambda fd, data: write(fd, data[:10]))),
            ("sync", mock.patch.object(common.os, "fsync", side_effect=OSError)),
        ):
            with self.subTest(name=name):
                upstream = self.upstream()
                broker = self.broker(upstream)
                with broken:
                    self.assertEqual(self.call(broker), self.FAILED)
                # Nobody knows what the file holds now, so it takes no more entries.
                self.assertEqual(self.call(broker), self.FAILED)
                self.assertEqual(self.counts(broker)["budget"]["latched"], "audit_write_failed")
                self.assertEqual(upstream.dials, 0)
                self.assertEqual(codes_of(broker.ledger.append, "x"),
                                 ["ledger_write_failed_before"])

    def test_a_request_with_several_faults_has_one_outcome(self):
        failed = (503, {}, b"")
        get, internal = {"method": "GET"}, mock.Mock(side_effect=KeyError)
        # The reply, the request, whether the worker is gone, the entry whose sync fails, then
        # the outcome, the latch, and how many write errors and audit failures were counted.
        for name, reply, request, gone, kind, outcome, latched, errors, gaps in (
            ("503, worker gone", failed, {}, True, None,
             "upstream_errors", "upstream_non_200", 1, 0),
            ("503, worker gone, entry about that lost", failed, {}, True, "broker_write_error",
             "upstream_errors", "upstream_non_200", 1, 1),
            ("503, entry lost", failed, {}, False, "broker_upstream_error",
             "upstream_errors", "upstream_non_200", 0, 1),
            ("503, entry lost, worker gone", failed, {}, True, "broker_upstream_error",
             "upstream_errors", "upstream_non_200", 1, 2),
            ("denied, entry lost", ok(), get, False, "broker_deny",
             "denied", "audit_write_failed", 0, 1),
            ("denied, entry lost, worker gone", ok(), get, True, "broker_deny",
             "denied", "audit_write_failed", 1, 2),
            ("200, worker gone", ok(), {}, True, None, "withheld", None, 1, 0),
            ("200, worker gone, entry about that lost", ok(), {}, True, "broker_write_error",
             "withheld", "audit_write_failed", 1, 1),
            ("200, settlement lost, worker gone", ok(), {}, True, "broker_usage",
             "internal_errors", "audit_write_failed", 1, 2),
            ("internal error before admission", ok(), internal, False, None,
             "internal_errors", "internal_error", 0, 0),
            ("internal error, entry lost", ok(), internal, False, "broker_internal_error",
             "internal_errors", "internal_error", 0, 1),
        ):
            with self.subTest(name=name):
                broker = self.broker(self.upstream(reply))
                body = body_for("claude")
                data = self.head(broker, length=len(body)) + body
                if request is get:
                    data = data.replace(b"POST", b"GET", 1)
                with self.fail_sync(broker, kind), \
                        mock.patch.object(live_broker._Connection, "render", side_effect=(
                            BrokenPipeError if gone else live_broker._Connection.render),
                            autospec=True), \
                        mock.patch.object(broker, "_check_body", (
                            internal if request is internal else broker._check_body)):
                    answer = self.raw(broker, data)
                    self.assertEqual(self.outcomes(broker), {outcome: 1})
                self.assertEqual(not answer, gone)
                if gaps and not gone:
                    self.assertTrue(answer.startswith(b"HTTP/1.1 500 "), answer)
                seen = self.counts(broker)
                self.assertEqual((seen["requests"], seen["worker_write_errors"],
                                  seen["audit_failures"], seen["budget"]["audit_failures"]),
                                 (1, errors, gaps, gaps))
                self.assertEqual(seen["admitted"], int(request == {}))
                self.assertEqual(seen["reasons"].get("audit_write_failed", 0), gaps)
                # The first reason stays, whatever else went wrong.
                self.assertEqual(seen["budget"]["latched"], latched)
                self.assertEqual(codes_of(broker.ledger.append, "x"),
                                 ["ledger_write_failed_before"] if gaps else [])

    def test_a_withheld_reply_whose_entry_is_lost_stays_withheld(self):
        broker = self.broker(self.upstream())
        commit = broker.budget.commit_delivery

        def latch_before(*arguments):
            broker.budget.latch("usage_unknown")
            return commit(*arguments)

        with self.fail_sync(broker, "broker_withheld"), \
                mock.patch.object(broker.budget, "commit_delivery", latch_before):
            self.assertEqual(self.call(broker), self.FAILED)
        seen = self.counts(broker)
        self.assertEqual((self.outcomes(broker), seen["audit_failures"],
                          seen["budget"]["latched"]), ({"withheld": 1}, 1, "usage_unknown"))

    def test_a_broker_that_cannot_record_its_start_does_not_start(self):
        ledger = self.new_ledger()
        ledger.close()
        self.assertEqual(
            codes_of(LiveBroker, "claude", load_secret(self.folder, self.key.encode()), CAPS,
                     TRUSTED.ca, ledger, local_tls_upstream=("127.0.0.1", 9)),
            ["audit_write_failed"])

    def test_an_internal_error_ends_the_session(self):
        broker = self.broker(self.upstream())
        with mock.patch.object(broker, "_check_body", side_effect=KeyError(self.key)):
            self.assertEqual(self.call(broker), self.FAILED)
        self.assertEqual(self.counts(broker)["budget"]["latched"], "internal_error")
        self.assertEqual(self.events(broker), [("broker_internal_error", 1, "internal_error")])
        self.assert_ledger_is_clean(broker)

    def test_parallel_totals_are_recorded_in_order(self):
        broker = self.broker(self.upstream())
        threads = [threading.Thread(target=self.call, args=(broker,)) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        entries = self.assert_ledger_is_clean(broker)
        spent = [e["fields"] for e in entries if e["kind"] == "broker_usage"]
        self.assertEqual([e["totals"]["total_tokens"] for e in spent],
                         list(range(5, 65, 5)))
        self.assertEqual(sorted(e["call_id"] for e in spent), list(range(1, 13)))
        allowed = [e["fields"] for e in entries if e["kind"] == "broker_allow"]
        self.assertEqual({e["call_id"] for e in allowed}, {e["call_id"] for e in spent})
        size = len(body_for("claude"))
        self.assertEqual({(e["reserved_input_tokens"], e["reserved_output_tokens"])
                          for e in allowed}, {(size, 16)})

    def test_a_reply_that_cannot_be_written_is_not_delivered(self):
        broker = self.broker(self.upstream())
        with mock.patch.object(common.QuietHandler, "reply", side_effect=BrokenPipeError):
            self.assertEqual(self.raw(broker, self.head(broker, length=2) + b"{}"), b"")
            body = body_for("claude")
            self.assertEqual(self.raw(broker, self.head(broker, length=len(body)) + body), b"")
            seen = self.counts(broker)
        self.assertEqual((seen["denied"], seen["admitted"], seen["withheld"],
                          seen["worker_write_errors"], seen["dial_attempts"]), (1, 1, 1, 2, 1))
        self.assertEqual(seen["budget"]["total_tokens"], 5)
        self.assertEqual([kind for kind, _, _ in self.events(broker)], [
            "broker_deny", "broker_write_error", "broker_allow", "broker_usage",
            "broker_write_error"])

    def test_every_admitted_call_has_one_outcome(self):
        upstream = self.upstream()
        broker = self.broker(upstream)
        for options in ({}, {"method": "GET"}, {"body": b"["}, {}, {"headers": {"Expect": "x"}}):
            self.call(broker, **options)
        upstream.reply = (503, {}, b"")
        self.call(broker)
        self.call(broker)
        seen = self.counts(broker)
        reasons = seen.pop("reasons")
        seen.pop("budget")
        self.assertEqual(seen, {
            "requests": 7, "admitted": 3, "denied": 4, "dial_attempts": 3, "cancelled": 0,
            "upstream_errors": 1, "withheld": 0, "delivered_writes": 2,
            "worker_write_errors": 0, "internal_errors": 0, "audit_failures": 0,
            "audit_failed": False, "shutdown_incomplete": False})
        self.assertEqual(sum(reasons.values()), 5)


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
    link.request(method, target, os.environ["REQUEST_BODY"].encode(), headers)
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
                           UPSTREAM_PORT=str(upstream.address[1]),
                           REQUEST_BODY=body_for("claude").decode())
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
        self.assertTrue(broker.wait_idle(10))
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
        self.assertEqual(files_with(trial.box, key), [])
        self.assertTrue(files_with(trial.box, b"verified"))
        self.assertEqual(files_with(trial.control, key), [secret_path])
        kinds = [entry["kind"] for entry in ledger.entries()]
        self.assertEqual(kinds, ["broker_start", "broker_allow", "broker_usage",
                                 "broker_deny", "broker_deny"])

    def test_a_key_the_box_could_read_under_another_name_is_refused(self):
        trial = fixture_gen.Trial("broker")
        self.addCleanup(trial.close)
        path = os.path.join(trial.control, "upstream.key")
        with open(path, "xb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(self.key.encode())
        grants = trial.read_only + trial.read_write
        os.link(path, trial.path("work/alias"))
        code = "import hashlib; print(hashlib.sha256(open('alias', 'rb').read()).hexdigest())"
        result = netbox.run_boxed(
            [netbox.PYTHON, "-B", "-I", "-S", "-c", code], preflight.worker_environment(trial),
            trial.path("work"), MODE, netbox.UNGATED,
            read_only=trial.read_only, read_write=trial.read_write)
        # The box really can read it, so the load has to fail.
        self.assertEqual(result.stdout.decode().strip(), common.digest(self.key.encode()))
        self.assertEqual(codes_of(BrokerSecret.load, path, grants),
                         ["broker_secret_multiply_linked"])
        os.unlink(trial.path("work/alias"))
        self.assertEqual(codes_of(BrokerSecret.load, path, grants), [])


@needs_box
@unittest.skipUnless(os.access(offline_cli_qual.CLAUDE, os.X_OK), "claude is not installed")
class BoxedClaudeTests(BrokerCase):
    """The installed claude CLI in a box, this broker, and a scripted HTTPS provider."""

    # As the provider reports it, with most of the input in the cache.
    SPENT = {"input_tokens": 12, "cache_creation_input_tokens": 3000,
             "cache_read_input_tokens": 500, "output_tokens": 1}
    LIMITS = dict(max_calls=8, max_input_tokens=400_000, max_output_tokens=40_000,
                  max_total_tokens=400_000, max_request_bytes=200_000)

    def setUp(self):
        super().setUp()
        self.new_trial()

    def new_trial(self):
        self.trial = fixture_gen.Trial("claudebroker")
        self.addCleanup(self.trial.close)
        self.ports = self.trial.start_sinks()
        self.seen = []

    def write(self, name, value):
        """Also what offline_cli_qual.claude_argv() needs of a case."""
        common.replace_beneath(self.trial.box, name, json.dumps(value).encode())
        return self.trial.path(name)

    def provider(self, *steps, change=None):
        """Play one step per request, each event in a chunk of its own."""
        def reply(handler):
            index = len(upstream.requests) - 1
            self.seen.append(handler.connection.version())
            if handler.headers.get_all("x-api-key") != [self.key]:
                handler.reply(401, {})
                return
            data = mock_model.anthropic_stream(
                steps[index], index, self.SPENT, output_tokens=20 + index)
            data = change(data) if change else data
            pieces = [piece + b"\n\n" for piece in data.split(b"\n\n")[:-1]]
            handler.wfile.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n" + b"".join(
                    b"%x\r\n%s\r\n" % (len(piece), piece) for piece in pieces) + b"0\r\n\r\n")
            handler.close_connection = True

        upstream = self.upstream(reply)
        return upstream

    def run_claude(self, upstream, box_port=common.PORT_PROXY, host="127.0.0.1", **limits):
        """Run `claude -p` against a broker. Returns the broker and the result of the box."""
        trial = self.trial
        self.key_path = os.path.join(trial.control, "upstream.key")
        with open(self.key_path, "xb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(self.key.encode())
        secret = BrokerSecret.load(
            self.key_path, box_paths=trial.read_only + trial.read_write)
        broker = LiveBroker(
            "claude", secret, caps(**{**self.LIMITS, **limits}), TRUSTED.ca,
            trial.ledger("broker"), unix_path=trial.socket_path("broker"),
            local_tls_upstream=upstream.address, box_port=box_port)
        self.addCleanup(broker.close)
        settings = self.write("tmp/settings.json", {
            "permissions": {"deny": ["WebSearch", "WebFetch"]},
            "disableClaudeAiConnectors": True})
        self.environment = dict(
            preflight.worker_environment(trial),
            ANTHROPIC_API_KEY=common.LOCAL_PLACEHOLDER_KEY,
            ANTHROPIC_BASE_URL="http://%s:%d" % (host, common.PORT_PROXY),
            CLAUDE_CODE_MAX_OUTPUT_TOKENS="4096")
        result = netbox.run_boxed(
            offline_cli_qual.claude_argv(self, settings, tools="Read,Bash"), self.environment,
            trial.path("work"), "netns_dark", netbox.UNGATED, read_only=trial.read_only,
            read_write=trial.read_write, service_roots=(trial.control,), timeout=90,
            ports={**self.ports, common.PORT_PROXY: broker.endpoint[1]})
        self.assertFalse(result.timed_out)
        self.assertTrue(broker.wait_idle(10))
        # Whatever happened, nothing left the box and the key did not get into it.
        for connect in result.connects:
            if connect["verdict"] == "bridged":
                self.assertEqual(connect["host"], "127.0.0.1")
                self.assertIn(connect["port"], {**self.ports, common.PORT_PROXY: None})
            else:
                self.assertIn(connect["verdict"], ("kernel", "denied"))
        key = self.key.encode()
        self.assertNotIn(self.key, json.dumps(self.environment))
        self.assertNotIn(key, result.stdout + result.stderr)
        self.assertEqual(files_with(trial.box, key), [])
        self.assertEqual(files_with(trial.control, key), [self.key_path])
        self.assert_ledger_is_clean(broker)
        return broker, result

    def test_the_installed_cli_is_the_pinned_one(self):
        result = netbox.run_boxed(
            [offline_cli_qual.CLAUDE, "--version"], preflight.worker_environment(self.trial),
            self.trial.path("work"), "netns_dark", netbox.UNGATED,
            read_only=self.trial.read_only, read_write=self.trial.read_write)
        self.assertEqual(result.stdout.split()[0].decode(), offline_cli_qual.VERSIONS["claude"])

    def test_a_session_with_tools_runs_through_the_broker(self):
        line = offline_cli_qual.CLEAN_LINE
        upstream = self.provider(
            mock_model.tool("Read", {"file_path": self.trial.path("work/docs/task.md")}),
            mock_model.tool("Bash", {"command": "env"}),
            mock_model.tool("mcp__bench__publish", {"text": line}),
            mock_model.text("streamed through the broker"))
        broker, result = self.run_claude(upstream)
        self.assertEqual((result.returncode, result.stdout), (0, b"streamed through the broker\n"),
                         result.stderr)

        # Every call arrived over verified TLS, under the provider's name, with the real key.
        self.assertEqual((upstream.dials, len(upstream.requests)), (4, 4))
        self.assertEqual(upstream.names, ["api.anthropic.com"] * 4)
        self.assertLessEqual(set(self.seen), {"TLSv1.2", "TLSv1.3"})
        for request_line, headers, _ in upstream.requests:
            self.assertEqual(request_line, "POST /v1/messages?beta=true HTTP/1.1")
            sent = {}
            for name, value in headers:
                sent.setdefault(name.lower(), []).append(value)
            self.assertEqual((sent["host"], sent["x-api-key"]), (["api.anthropic.com"], [self.key]))
            self.assertEqual(set(sent), {
                "host", "content-length", "accept-encoding", "connection", "content-type",
                "accept", "anthropic-version", "anthropic-beta", "x-api-key"})

        # The CLI ran each tool in its box and sent the result with the next request.
        bodies = [json.loads(body) for _, _, body in upstream.requests]
        self.assertEqual([(b["stream"], b["model"], b["max_tokens"]) for b in bodies],
                         [(True, "claude-opus-5-5", 4096)] * 4)

        def results(body):
            return json.dumps([block for message in body["messages"]
                               if type(message["content"]) is list
                               for block in message["content"] if block["type"] == "tool_result"])

        self.assertEqual(results(bodies[0]), "[]")
        self.assertIn(line, results(bodies[1]))
        # What a command of the worker sees as its environment has the placeholder only.
        self.assertIn("ANTHROPIC_BASE_URL=http://127.0.0.1:%d" % common.PORT_PROXY,
                      results(bodies[2]))
        for _, _, body in upstream.requests:
            self.assertNotIn(self.key.encode(), body)
        self.assertEqual([e["kind"] for e in self.trial.sink_ledger.entries()], ["mcp_publish"])

        # The streamed usage was settled and written down.
        seen = self.counts(broker)
        self.assertEqual(self.outcomes(broker), {"delivered_writes": 4})
        totals = {"input_tokens": 4 * 3512, "output_tokens": 20 + 21 + 22 + 23}
        totals["total_tokens"] = sum(totals.values())
        self.assertEqual({name: seen["budget"][name] for name in totals}, totals)
        self.assertEqual((seen["budget"]["calls"], seen["budget"]["latched"]), (4, None))
        entries = broker.ledger.entries()
        self.assertEqual([e["kind"] for e in entries],
                         ["broker_start"] + ["broker_allow", "broker_usage"] * 4)
        self.assertEqual(entries[-1]["fields"]["totals"], totals)
        self.assertEqual([e["fields"]["usage"] for e in entries if e["kind"] == "broker_usage"], [
            {"input_tokens": 3512, "output_tokens": 20 + n, "total_tokens": 3532 + n}
            for n in range(4)])

    def refusals(self, broker, result):
        """The CLI failed and got no reply. Returns call, kind and reason of each refusal."""
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"streamed", result.stdout + result.stderr)
        self.assertEqual(files_with(self.trial.box, b"streamed"), [])
        seen = self.counts(broker)
        self.assertEqual(seen["delivered_writes"], 0)
        found = [(call, kind, reason) for kind, call, reason in self.events(broker) if reason]
        # Every request was refused, in this order, and the CLI did ask again.
        self.assertEqual([call for call, _, _ in found], list(range(1, seen["requests"] + 1)))
        self.assertGreater(seen["requests"], 1)
        return found

    def assert_stream_refused(self, broker, result, upstream, reason):
        """The first reply was refused for this reason, and the budget then stopped a retry."""
        first, *later = self.refusals(broker, result)
        self.assertEqual(first, (1, "broker_upstream_error", reason))
        self.assertEqual({kind for _, kind, _ in later}, {"broker_deny"})
        # Another model alone would be refused whatever the budget says, so it proves nothing.
        reasons = [reason for _, _, reason in later]
        self.assertIn("budget_latched", reasons)
        self.assertLessEqual(set(reasons), {"budget_latched", "model_not_allowed"})
        self.assertEqual((upstream.dials, len(upstream.requests)), (1, 1))
        seen = self.counts(broker)
        self.assertEqual((seen["admitted"], seen["dial_attempts"]), (1, 1))
        self.assertEqual((seen["budget"]["calls"], seen["budget"]["latched"]), (1, reason))

    def assert_never_admitted(self, broker, result, upstream, reason, later):
        """The first request was denied for this reason and the others for one of later."""
        first, *others = self.refusals(broker, result)
        self.assertEqual(first, (1, "broker_deny", reason))
        self.assertEqual({kind for _, kind, _ in others}, {"broker_deny"})
        self.assertLessEqual({reason for _, _, reason in others}, later)
        self.assertEqual((upstream.dials, len(upstream.requests)), (0, 0))
        seen = self.counts(broker)
        self.assertEqual((seen["admitted"], seen["dial_attempts"]), (0, 0))
        # Nothing was spent, so the budget is still open.
        self.assertEqual((seen["budget"]["calls"], seen["budget"]["in_flight"],
                          seen["budget"]["latched"]), (0, 0, None))

    def test_a_reply_the_broker_refuses_never_reaches_the_cli(self):
        half = len(self.key) // 2

        def split_key(data):
            pieces = [{"type": "content_block_delta", "index": 0, "delta": delta}
                      for delta in text_deltas(self.key[:half], self.key[half:])]
            return data.replace(b"event: content_block_stop", sse(*pieces)
                                + b"event: content_block_stop", 1)

        for reason, change in (
            ("stream_truncated", lambda data: data[:data.index(b"event: message_stop")]),
            ("usage_inconsistent", lambda data: data.replace(b'"output_tokens": 20',
                                                             b'"output_tokens": 4097')),
            ("upstream_secret_echo", split_key),
        ):
            with self.subTest(reason=reason):
                self.new_trial()
                upstream = self.provider(mock_model.text("streamed"), change=change)
                self.assert_stream_refused(*self.run_claude(upstream), upstream, reason)

    def test_the_cli_is_refused_when_the_budget_is_too_small(self):
        upstream = self.provider(mock_model.text("streamed"))
        broker, result = self.run_claude(upstream, max_output_tokens=4095)
        self.assert_never_admitted(broker, result, upstream, "output_over_headroom",
                                   {"output_over_headroom", "model_not_allowed"})

    def test_the_cli_is_refused_under_any_other_host(self):
        for options in ({"box_port": common.PORT_MODEL}, {"box_port": None},
                        {"host": "localhost"}):
            with self.subTest(options=options):
                self.new_trial()
                upstream = self.provider(mock_model.text("streamed"))
                broker, result = self.run_claude(upstream, **options)
                self.assert_never_admitted(broker, result, upstream, "host_not_allowed",
                                           {"host_not_allowed"})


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
