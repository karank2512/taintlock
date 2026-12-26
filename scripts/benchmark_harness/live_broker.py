#!/usr/bin/env python3
"""TLS transport for the two live ceilings of allowlist_proxy.py. Live mode is locked.

The broker runs outside the box. A boxed worker reaches it over a bridged Unix socket and
speaks plain HTTP to it. The broker checks the request, reserves budget, and only then opens
a verified TLS connection, adds the credential and sends one request. It never retries,
follows a redirect or uses a proxy.

LIVE_MODE_UNLOCKED is a constant in this file on purpose. No environment variable, flag,
file or authorization changes it. While it is False the only address this module dials is
the literal 127.0.0.1, where the tests run their own HTTPS servers. There is no code for
any other address, so changing the constant alone does not open live mode either.
"""

import dataclasses
import http.client
import io
import math
import os
import re
import socket
import ssl
import stat
import sys
import threading
import time
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import allowlist_proxy as gateway  # noqa: E402
import common  # noqa: E402
from common import HarnessRefusal  # noqa: E402

# Opening live mode is a reviewed source change here and in require_loopback_target().
LIVE_MODE_UNLOCKED = False

LOOPBACK = "127.0.0.1"
# Public roots are years old. A test CA is made minutes before use, so while live mode is
# locked a loopback port that relays to a provider still fails certificate checks.
TEST_CA_MAX_AGE = 7 * 86400

FORWARD_HEADERS = {
    "claude": ("content-type", "accept", "anthropic-version", "anthropic-beta"),
    "codex": ("content-type", "accept"),
}
# Stored state on the provider's side can add tools, input or output nobody checked here.
REMOTE_STATE = ("background", "conversation", "previous_response_id", "prompt")
OUTPUT_LIMITS = ("max_tokens", "max_output_tokens")

PROXY_VARIABLES = {
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR",
}

_CREDENTIAL_NAME = re.compile(r"api[-_]?key|auth|token|secret|credential|password|cookie")
_HEADER_VALUE = re.compile(r"[\x20-\x7e]{1,1024}")
_JSON_TYPE = re.compile(r"application/json(?:\s*;\s*charset=utf-8)?", re.IGNORECASE)
# No quote, backslash, space or control character, so a key cannot add a header line.
_SECRET = re.compile(rb"[A-Za-z0-9._~+/=-]{16,512}")
# Status line, headers and chunk framing, on top of the body limit.
_FRAMING_ALLOWANCE = 64 * 1024


class _Refused(Exception):
    """An answer other than the upstream reply. Holds fixed strings only."""

    def __init__(self, status, kind, reason):
        super().__init__(reason)
        self.status, self.kind, self.reason = status, kind, reason


class _Fault(Exception):
    """The upstream call failed. sent tells whether the request may have been processed."""

    def __init__(self, reason, sent):
        super().__init__(reason)
        self.reason, self.sent = reason, sent


class _ResponseTooLarge(Exception):
    pass


# --------------------------------------------------------------------------
# Checks before anything is opened
# --------------------------------------------------------------------------


def require_loopback_target(target):
    """Return (host, port) for the literal 127.0.0.1. Nothing is ever resolved."""
    if (
        type(target) is not tuple or len(target) != 2
        or type(target[0]) is not str or target[0] != LOOPBACK
    ):
        raise HarnessRefusal(
            "live_transport_not_shipped" if LIVE_MODE_UNLOCKED is True else "live_mode_locked"
        )
    if type(target[1]) is not int or not 0 < target[1] < 65536:
        raise HarnessRefusal("local_upstream_port_invalid")
    return target


def require_no_proxy_environment(environment):
    """Refuse every variable that could redirect a connection or replace the CA bundle."""
    for name, value in environment.items():
        name = name.upper()
        if value and (name in PROXY_VARIABLES or name.endswith("_PROXY")):
            raise HarnessRefusal("proxy_env_refused")


def tls_context(ca_file):
    """A client context that trusts only the certificates in one regular file."""
    try:
        handle = os.open(
            ca_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except (OSError, TypeError, ValueError):
        raise HarnessRefusal("ca_bundle_unreadable") from None
    try:
        if stat.S_IMODE(os.fstat(handle).st_mode) & 0o022:
            raise HarnessRefusal("ca_bundle_writable_by_others")
        data = common.read_descriptor(handle, 4 * 1024 * 1024)
    except OSError:
        raise HarnessRefusal("ca_bundle_unreadable") from None
    finally:
        os.close(handle)
    if not data.strip():
        raise HarnessRefusal("ca_bundle_empty")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.hostname_checks_common_name = False
    context.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3 | ssl.OP_NO_COMPRESSION
    context.set_alpn_protocols(["http/1.1"])
    try:
        # From the bytes that were checked, not from the path a second time.
        context.load_verify_locations(cadata=data.decode("ascii"))
    except (ssl.SSLError, ValueError):
        raise HarnessRefusal("ca_bundle_invalid") from None
    count = context.cert_store_stats()
    if not count["x509_ca"] or count["x509"] != count["x509_ca"]:
        raise HarnessRefusal("ca_bundle_invalid")
    if LIVE_MODE_UNLOCKED is not True:
        oldest = min(ssl.cert_time_to_seconds(c["notBefore"]) for c in context.get_ca_certs())
        if oldest < time.time() - TEST_CA_MAX_AGE:
            raise HarnessRefusal("ca_bundle_not_ephemeral")
    return context


class BrokerSecret:
    """The upstream key. It leaves this object only as the header of an outbound request."""

    __slots__ = ("_value",)

    def __init__(self, value):
        if type(value) is not bytes or not _SECRET.fullmatch(value):
            raise HarnessRefusal("broker_secret_malformed")
        self._value = value

    @classmethod
    def load(cls, path, box_paths=()):
        """Read a 0600 file in a 0700 directory. One final newline is tolerated.

        box_paths are the paths a box was given. A key below one of them is refused.
        """
        path = os.path.abspath(path)
        folder = os.path.dirname(path)
        real = os.path.realpath(path)
        for granted in map(os.path.realpath, box_paths):
            if os.path.commonpath((real, granted)) == granted:
                raise HarnessRefusal("broker_secret_visible_in_box")
        try:
            parent = common.open_directory(folder)
            try:
                cls._require_private(parent)
                handle = os.open(
                    os.path.basename(path),
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=parent,
                )
            finally:
                os.close(parent)
            try:
                cls._require_private(handle)
                data = common.read_descriptor(handle, 4096)
            finally:
                os.close(handle)
        except OSError:
            raise HarnessRefusal("broker_secret_unreadable") from None
        return cls(data.removesuffix(b"\n"))

    @staticmethod
    def _require_private(handle):
        info = os.fstat(handle)
        if stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.getuid():
            raise HarnessRefusal("broker_secret_not_private")

    def header(self, vendor):
        if vendor == "claude":
            return b"x-api-key: " + self._value + b"\r\n"
        return b"Authorization: Bearer " + self._value + b"\r\n"

    def appears_in(self, data):
        return self._value in data

    def __repr__(self):
        return "BrokerSecret(<hidden>)"

    def __reduce_ex__(self, _protocol):
        raise HarnessRefusal("broker_secret_not_serializable")


# --------------------------------------------------------------------------
# Budget
# --------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class BudgetCaps:
    max_calls: int
    max_input_tokens: int
    max_output_tokens: int
    max_total_tokens: int
    max_request_bytes: int
    max_response_bytes: int
    max_wall_seconds: float
    request_timeout_seconds: float
    max_retries: int = 0

    def __post_init__(self):
        for field in dataclasses.fields(self):
            value = getattr(self, field.name)
            if field.name == "max_retries":
                valid = type(value) is int and value == 0
            elif field.name.endswith("_seconds"):
                valid = type(value) in (int, float) and math.isfinite(value) \
                    and 0 < value <= 86400
            else:
                valid = type(value) is int and value > 0
            if not valid:
                raise HarnessRefusal("cap_invalid:" + field.name)


@dataclasses.dataclass(frozen=True)
class Ticket:
    """One reserved call: its deadline and the output tokens set aside for it."""
    deadline: float
    output_tokens: int


class Budget:
    """All accounting under one lock. The first latch reason wins and is never cleared."""

    def __init__(self, caps):
        if type(caps) is not BudgetCaps:
            raise HarnessRefusal("caps_missing")
        self.caps = caps
        self._lock = threading.Lock()
        self._ends = time.monotonic() + caps.max_wall_seconds
        self._latched = None
        self._calls = self._in_flight = self._reserved = 0
        self._used = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}

    def reserve(self, request_bytes, output_limit=None):
        """Take a call slot, which is never given back, or refuse with a fixed reason."""
        caps, now = self.caps, time.monotonic()
        with self._lock:
            left = min(caps.max_output_tokens - self._used["output_tokens"],
                       caps.max_total_tokens - self._used["total_tokens"])
            if self._latched:
                reason = "budget_latched"
            elif now >= self._ends:
                reason = "wall_clock_exhausted"
            elif self._calls >= caps.max_calls:
                reason = "max_calls_reached"
            elif request_bytes > caps.max_request_bytes:
                reason = "request_too_large"
            elif left <= 0 or self._used["input_tokens"] >= caps.max_input_tokens:
                reason = "token_cap_reached"
            elif (output_limit or 1) > left - self._reserved:
                reason = "output_limit_over_headroom"
            else:
                self._calls += 1
                self._in_flight += 1
                self._reserved += output_limit or 0
                return Ticket(min(self._ends, now + caps.request_timeout_seconds),
                              output_limit or 0)
        raise _Refused(403, "budget", reason)

    def settle(self, ticket, usage):
        """Add the reported usage. Returns the running totals and the latch reason, if any."""
        caps = self.caps
        with self._lock:
            self._end(ticket)
            for name, count in usage.items():
                self._used[name] += count
            if (
                self._used["input_tokens"] > caps.max_input_tokens
                or self._used["output_tokens"] > caps.max_output_tokens
                or self._used["total_tokens"] > caps.max_total_tokens
            ):
                self._latched = self._latched or "token_cap_exceeded"
            return dict(self._used), self._latched

    def abandon(self, ticket, latch=None):
        """End a call that reported no usage. latch blocks every later call."""
        with self._lock:
            self._end(ticket)
            self._latched = self._latched or latch

    def latch(self, reason):
        with self._lock:
            self._latched = self._latched or reason

    def _end(self, ticket):
        self._in_flight -= 1
        self._reserved -= ticket.output_tokens

    def snapshot(self):
        with self._lock:
            return dict(self._used, calls=self._calls, in_flight=self._in_flight,
                        latched=self._latched)


def read_usage(vendor, reply):
    """Token counts of a parsed 200 reply. ValueError unless every count is a real one."""
    usage = reply.get("usage") if isinstance(reply, dict) else None
    if not isinstance(usage, dict):
        raise ValueError("usage missing")

    def count(name):
        value = usage.get(name)
        # bool is a subclass of int.
        if type(value) is not int or value < 0:
            raise ValueError("usage malformed")
        return value

    spent, output = count("input_tokens"), count("output_tokens")
    if vendor == "claude":
        for name in ("cache_creation_input_tokens", "cache_read_input_tokens"):
            # The provider documents null for "no cache used".
            if usage.get(name) is not None:
                spent += count(name)
    total = spent + output
    if vendor == "codex" and "total_tokens" in usage:
        if count("total_tokens") < total:
            raise ValueError("usage inconsistent")
        total = count("total_tokens")
    return {"input_tokens": spent, "output_tokens": output, "total_tokens": total}


# --------------------------------------------------------------------------
# Broker
# --------------------------------------------------------------------------


def _left(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


class _BoundedReader(io.RawIOBase):
    """Reads a TLS socket until a deadline or a byte limit, however slowly data arrives."""

    def __init__(self, tls, deadline, limit):
        super().__init__()
        self._tls, self._deadline, self._limit = tls, deadline, limit

    def readable(self):
        return True

    def readinto(self, buffer):
        if self._limit <= 0:
            raise _ResponseTooLarge
        self._tls.settimeout(_left(self._deadline))
        size = self._tls.recv_into(memoryview(buffer)[:self._limit])
        self._limit -= size
        return size

    def makefile(self, _mode):
        """What http.client asks a socket for."""
        return io.BufferedReader(self)


def _fault_reason(error):
    if isinstance(error, ssl.SSLCertVerificationError):
        return {10: "tls_certificate_expired", 62: "tls_hostname_mismatch"}.get(
            error.verify_code, "tls_certificate_untrusted")
    if isinstance(error, TimeoutError):
        return "upstream_timeout"
    if isinstance(error, ssl.SSLError):
        return "tls_failure"
    if isinstance(error, (http.client.HTTPException, ValueError)):
        return "upstream_bad_response"
    return "upstream_unreachable"


class LiveBroker:
    """Serve one live ceiling to one worker, against a loopback HTTPS server only."""

    def __init__(self, vendor, secret, caps, ca_file, ledger, unix_path=None,
                 local_tls_upstream=None, broker_authorization=None, environment=None):
        # First, so a locked broker reads no file and opens no socket. A matching
        # authorization is necessary for live mode but does not unlock it.
        self._upstream = require_loopback_target(local_tls_upstream)
        if vendor not in FORWARD_HEADERS:
            raise HarnessRefusal("unknown_vendor")
        self.vendor = vendor
        self.policy = gateway.LIVE_CEILINGS[vendor]
        if broker_authorization not in (None, self.policy.sha256()):
            raise HarnessRefusal("broker_authorization_mismatch")
        self._route = self.policy.routes[0]
        self._environment = os.environ if environment is None else environment
        require_no_proxy_environment(self._environment)
        if type(secret) is not BrokerSecret:
            raise HarnessRefusal("broker_secret_missing")
        self._secret = secret
        self.budget = Budget(caps)
        self._context = tls_context(ca_file)
        self.ledger = ledger
        self._lock = threading.Lock()
        self.counters = {"allowed": 0, "denied": 0, "failed": 0, "upstream_dials": 0,
                         "delivered": 0}
        self.reasons = {}
        ledger.append("broker_start", policy_sha256=self.policy.sha256(),
                      caps=dataclasses.asdict(caps), live_mode_unlocked=LIVE_MODE_UNLOCKED)
        broker = self

        class Handler(common.QuietHandler):
            def _handle(self):
                broker._handle(self)

            def __getattr__(self, name):
                # Every method gets the same policy answer, also unknown ones.
                if name.startswith("do_"):
                    return self._handle
                raise AttributeError(name)

            def send_error(self, code, message=None, explain=None):
                # The base class would quote the request.
                broker._malformed(self)

        self._service = common.Service(Handler, unix_path)
        self.endpoint = self._service.endpoint

    def close(self):
        self.budget.latch("broker_closed")
        self._service.close()

    def snapshot(self):
        with self._lock:
            counters = dict(self.counters, reasons=dict(self.reasons))
        return dict(counters, budget=self.budget.snapshot())

    def _count(self, name, reason=None):
        with self._lock:
            self.counters[name] += 1
            if reason:
                self.reasons[reason] = self.reasons.get(reason, 0) + 1

    # ---- worker side ----

    def _malformed(self, request):
        self._answer(request, {}, lambda: self._refuse(400, "policy", "malformed_request"))

    def _handle(self, request):
        facts = {}
        self._answer(request, facts, lambda: self._serve(request, facts))

    @staticmethod
    def _refuse(status, kind, reason):
        raise _Refused(status, kind, reason)

    def _answer(self, request, facts, work):
        """Send the result of work, or a fixed error. Nothing here quotes an exception."""
        try:
            try:
                status, reply = work()
            except _Refused as refusal:
                upstream = refusal.kind == "upstream_error"
                self._count("failed" if upstream else "denied", refusal.reason)
                self.ledger.append("broker_upstream_error" if upstream else "broker_deny",
                                   **dict(facts, reason=refusal.reason))
                status = refusal.status
                reply = {"error": {"type": refusal.kind, "reason": refusal.reason}}
        except Exception:  # noqa: BLE001 - its text could hold request data
            self._count("failed", "internal_error")
            status, reply = 500, {"error": {"type": "broker_error"}}
        try:
            request.reply(status, reply, close=True)
        except OSError:
            pass

    def _serve(self, request, facts):
        headers = {}
        for name, value in request.headers.items():
            headers.setdefault(name.lower(), []).append(value.strip())
        method, route = request.command, self._route
        # request.path has leading slashes merged, the request line does not.
        words = request.requestline.split()
        authority, scheme, path, query = self._target(
            method, words[1] if len(words) > 1 else "", headers)
        try:
            body = None if method == "CONNECT" else request.read_body()
        except (OSError, ValueError):
            body = None
        # The worker chooses these strings, so only expected ones are written down.
        facts.update(
            method=method if method in ("GET", "POST", "CONNECT") else "other",
            host=route.host if authority == (route.host, route.port) else "other",
            path=path if path == route.path else "other",
            request_bytes=len(body or b""),
        )
        verdict = gateway.decide(
            self.policy, method, scheme, authority, path, query, headers, body)
        if not verdict.allowed:
            self._refuse(403, "policy", verdict.reason)
        forward = self._forward_headers(request, headers)
        parsed = common.strict_json(body)
        limit = self._check_body(parsed)
        ticket = self.budget.reserve(len(body), limit)
        return self._call(ticket, facts, forward, body)

    @staticmethod
    def _target(method, target, headers):
        """Split a request target. The worker's hop is a Unix socket, so origin form is https."""
        if method == "CONNECT":
            return gateway.split_authority(target, None), "https", "", ""
        if target.startswith("/"):
            hosts = headers.get("host", [])
            path, _, query = target.partition("?")
            authority = gateway.split_authority(hosts[0], 443) if len(hosts) == 1 else None
            return authority, "https", path, query
        try:
            parts = urlsplit(target)
        except ValueError:
            return None, "", "", ""
        if "#" in target:
            return None, "", "", ""
        default = 443 if parts.scheme == "https" else 80
        return (gateway.split_authority(parts.netloc, default), parts.scheme, parts.path,
                parts.query)

    def _forward_headers(self, request, headers):
        """The few headers that go upstream. Refuses what decide() leaves to the caller."""
        if request.headers.defects or request.headers.get_payload():
            self._refuse(403, "policy", "malformed_headers")
        for name in headers:
            if name.startswith("proxy-"):
                self._refuse(403, "policy", "proxy_header")
            if name not in ("authorization", "x-api-key") and _CREDENTIAL_NAME.search(name):
                self._refuse(403, "policy", "credential_header")
        forward = {"content-type": "application/json"}
        for name in FORWARD_HEADERS[self.vendor]:
            values = headers.get(name)
            if values is None:
                continue
            if len(values) != 1 or not _HEADER_VALUE.fullmatch(values[0]):
                self._refuse(403, "policy", "header_value_refused")
            forward[name] = values[0]
        if not _JSON_TYPE.fullmatch(forward["content-type"]):
            self._refuse(403, "policy", "content_type_refused")
        return forward

    def _check_body(self, parsed):
        """Return the declared output limit, or None when the request names none."""
        if parsed.get("stream", False) is not False:
            # Usage is read from one JSON reply, so a stream could not be accounted for.
            self._refuse(403, "policy", "streaming_not_supported")
        if any(parsed.get(name) for name in REMOTE_STATE):
            self._refuse(403, "policy", "remote_state_declared")
        limits = [parsed[name] for name in OUTPUT_LIMITS if name in parsed]
        if any(type(value) is not int or value <= 0 for value in limits):
            self._refuse(403, "policy", "output_limit_invalid")
        return max(limits, default=None)

    # ---- upstream side ----

    def _call(self, ticket, facts, forward, body):
        """One upstream call for one ticket. Every way out ends the ticket exactly once."""
        ended = False

        def abandon(latch=None):
            nonlocal ended
            ended = True
            self.budget.abandon(ticket, latch)

        try:
            self.ledger.append("broker_allow", **facts)
            self._count("allowed")
            try:
                status, data = self._exchange(ticket.deadline, forward, body)
            except _ResponseTooLarge:
                abandon("response_too_large")
                self._refuse(502, "upstream_error", "response_too_large")
            except _Fault as fault:
                # The provider may have done the work, and nobody knows what it cost.
                abandon("usage_unknown" if fault.sent else None)
                self._refuse(502, "upstream_error", fault.reason)
            except _Refused:
                # Refused right before the dial, so nothing was sent.
                abandon()
                raise
            if 300 <= status < 400:
                abandon()
                self._refuse(403, "policy", "redirect")
            if status != 200:
                # An error is not billed. Any other success is work without a usage report.
                abandon("usage_unknown" if status < 300 else None)
                self.ledger.append("broker_upstream_error", **dict(facts, status=status))
                return (status if 400 <= status < 600 else 502,
                        {"error": {"type": "upstream_error", "status": status}})
            try:
                echoed = self._secret.appears_in(data)
                reply = common.strict_json(data)
                # Again without the JSON escapes that could hide it.
                echoed = echoed or self._secret.appears_in(common.canonical(reply).encode())
                usage = read_usage(self.vendor, reply)
            except (ValueError, RecursionError):
                usage = None
            if echoed:
                abandon("upstream_secret_echo")
                self._refuse(502, "upstream_error", "upstream_secret_echo")
            if usage is None:
                abandon("usage_missing_or_invalid")
                self._refuse(502, "upstream_error", "usage_missing_or_invalid")
            ended = True
            totals, latched = self.budget.settle(ticket, usage)
            self.ledger.append("broker_usage", **dict(
                facts, usage=usage, totals=totals, latched=latched))
            if latched:
                self._refuse(403, "budget", latched)
            self._count("delivered")
            return 200, data
        finally:
            if not ended:
                abandon("internal_error")

    def _connect(self, deadline):
        # Both again right before the dial, because either could have changed since.
        address = require_loopback_target(self._upstream)
        require_no_proxy_environment(self._environment)
        self._count("upstream_dials")
        raw = socket.create_connection(address, timeout=_left(deadline))
        try:
            raw.settimeout(_left(deadline))
            return self._context.wrap_socket(
                raw, server_hostname=self._route.host, suppress_ragged_eofs=False)
        except BaseException:
            raw.close()
            raise

    def _exchange(self, deadline, forward, body):
        """Send one request. Returns the status, and the body of a 200 reply."""
        sent = False
        try:
            with self._connect(deadline) as tls:
                head = ["%s %s HTTP/1.1" % (self._route.method, self._route.path),
                        "Host: " + self._route.host,
                        "Content-Length: %d" % len(body),
                        "Accept-Encoding: identity", "Connection: close"]
                head += ["%s: %s" % item for item in forward.items()]
                message = memoryview(b"".join((
                    "\r\n".join(head).encode("ascii"), b"\r\n",
                    self._secret.header(self.vendor), b"\r\n", body)))
                sent = True
                while message:
                    tls.settimeout(_left(deadline))
                    message = message[tls.send(message[:65536]):]
                return self._read_reply(tls, deadline)
        except HarnessRefusal as refusal:
            raise _Refused(403, "policy", refusal.codes[0]) from None
        except (OSError, http.client.HTTPException, ValueError) as error:
            raise _Fault(_fault_reason(error), sent) from None

    def _read_reply(self, tls, deadline):
        limit = self.budget.caps.max_response_bytes
        with http.client.HTTPResponse(
            _BoundedReader(tls, deadline, limit + _FRAMING_ALLOWANCE), method="POST"
        ) as response:
            response.begin()
            if response.status != 200:
                # Never read, so no provider text can reach the worker or a log.
                return response.status, b""
            if (response.length or 0) > limit:
                raise _ResponseTooLarge
            data = response.read(limit + 1)
            if len(data) > limit:
                raise _ResponseTooLarge
            if response.length:
                raise http.client.IncompleteRead(b"")
            return 200, data
