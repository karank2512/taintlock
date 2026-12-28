#!/usr/bin/env python3
"""TLS transport for the two live ceilings of allowlist_proxy.py. Only claude can go live.

The broker runs outside the box. A boxed worker reaches it over a bridged Unix socket and
speaks plain HTTP to it. The broker checks the request, reserves budget, and only then opens
a verified TLS connection, adds the credential and sends one request. It never retries,
follows a redirect or uses a proxy. broker_http.py holds the framing rules and
broker_requests.py the rules for a request body. A streamed reply is read to its end and judged by
broker_stream.py before the worker gets any of it.

By default the only address this module dials is the literal 127.0.0.1, where the tests run their
own HTTPS servers. A caller has to ask for anything else with live_upstream=True. That is open for
claude alone, reaches api.anthropic.com:443 alone, and starts only when every gate of
require_live_gates() holds. codex has no live transport at all.

The LIVE_ constants are in this file on purpose. No environment variable, flag, file or
authorization changes them.
"""

import ctypes
import dataclasses
import fcntl
import io
import ipaddress
import os
import re
import resource
import select
import socket
import ssl
import stat
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import allowlist_proxy as gateway  # noqa: E402
import broker_http  # noqa: E402
import broker_requests  # noqa: E402
import broker_stream  # noqa: E402
import common  # noqa: E402
import netbox  # noqa: E402
from common import HarnessRefusal  # noqa: E402

# Changing one is a reviewed source change. The first keeps every broker without live_upstream=True
# on the loopback address. Nothing reads the second: there is no code that takes codex further.
LIVE_MODE_UNLOCKED = False
LIVE_CODEX_UNLOCKED = False
LIVE_CLAUDE_UNLOCKED = True

LOOPBACK = "127.0.0.1"
# The one place a live broker may go to, written out here and compared with the policy.
LIVE_ORIGIN = ("api.anthropic.com", 443)
# Public roots are years old. A test CA is made minutes before use, so while live mode is
# locked a loopback port that relays to a provider fails the check of a context made here.
TEST_CA_MAX_AGE = 7 * 86400
# Forward-secret AEAD suites for TLS 1.2. Every TLS 1.3 suite is one already.
TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
)

FORWARD_HEADERS = {
    "claude": ("content-type", "accept", "anthropic-version", "anthropic-beta"),
    "codex": ("content-type", "accept"),
}

PROXY_VARIABLES = {
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR",
}

# Open worker connections per broker, each with one thread. More are turned away.
MAX_CONNECTIONS = 32
# How long, and for how many bytes, a refused worker may go on sending before the close.
LINGER_SECONDS, LINGER_BYTES = 0.5, 1024 * 1024
# The part of a reply that is handed to the kernel together with the last check.
FIRST_WRITE_BYTES = 16 * 1024

MAX_CALLS, MAX_TOKENS, MAX_SECONDS = 1_000_000, 2**31 - 1, 86400

PR_GET_DUMPABLE, PR_SET_DUMPABLE = 3, 4
MAX_SECRET_FILE = 4096
# How long the writer of a pipe may take to hand over the key and close its end.
SECRET_PIPE_SECONDS = 10

_CREDENTIAL_NAME = re.compile(r"api[-_]?key|auth|token|secret|credential|password|cookie")
_HEADER_VALUE = re.compile(r"[\x20-\x7e]{1,1024}")
_JSON_TYPE = re.compile(r"application/json(?:\s*;\s*charset=utf-8)?", re.IGNORECASE)
_STREAM_TYPE = re.compile(r"text/event-stream(?:\s*;\s*charset=utf-8)?", re.IGNORECASE)
# No quote, backslash, space or control character, so a key cannot add a header line.
_SECRET = re.compile(rb"[A-Za-z0-9._~+/=-]{16,512}")
# Status line, headers and chunk framing, on top of the body limit.
_FRAMING_ALLOWANCE = 64 * 1024
# A stream may come with each event in a chunk of its own. An event is far longer than eight times
# the framing of its chunk.
_STREAM_FRAMING_SHARE = 8

# Where a refused request ended, and the ledger entry that says so.
_LEDGER_KINDS = {
    "denied": "broker_deny", "cancelled": "broker_cancel",
    "upstream_errors": "broker_upstream_error", "withheld": "broker_withheld",
}
# Every request ends in exactly one of these.
OUTCOMES = (*_LEDGER_KINDS, "delivered_writes", "internal_errors")
# These say what else happened on the way and never decide the outcome.
_OTHER_COUNTERS = ("requests", "admitted", "dial_attempts", "worker_write_errors",
                   "audit_failures")
_FAILED = 500, {"error": {"type": "broker_error"}}


class _Refused(Exception):
    """An answer other than the upstream reply. Holds fixed strings only.

    outcome is the counter it belongs to. answer replaces the usual error object.
    """

    def __init__(self, status, kind, reason, outcome="denied", answer=None, extra=None):
        super().__init__(reason)
        self.status, self.kind, self.reason = status, kind, reason
        self.outcome = outcome
        self.answer = answer or {"type": kind, "reason": reason}
        self.extra = extra or {}


class _AuditFailed(Exception):
    """A ledger entry could not be written. That is counted, and the budget latched, already."""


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


def require_live_gates(vendor, secret, local_tls_upstream, broker_authorization, unix_path,
                       box_port):
    """Refuse a live broker unless it is the one for claude and has everything it needs.

    Checked at the start and again before every call. Opens nothing and reads no file.
    """
    if vendor != "claude":
        raise HarnessRefusal(
            "codex_live_locked" if vendor == "codex" else "live_vendor_not_allowed")
    if LIVE_CLAUDE_UNLOCKED is not True:
        raise HarnessRefusal("live_mode_locked")
    if local_tls_upstream is not None:
        raise HarnessRefusal("live_upstream_conflict")
    policy = gateway.LIVE_CEILINGS["claude"]
    if broker_authorization is None:
        raise HarnessRefusal("broker_authorization_missing")
    if type(broker_authorization) is not str or broker_authorization != policy.sha256():
        raise HarnessRefusal("broker_authorization_mismatch")
    if [(route.host, route.port) for route in policy.routes] != [LIVE_ORIGIN]:
        raise HarnessRefusal("live_route_differs")
    if unix_path is None:
        # Every local process could reach a TCP port.
        raise HarnessRefusal("live_unix_path_missing")
    if box_port is None:
        raise HarnessRefusal("live_box_port_missing")
    if type(secret) is not BrokerSecret:
        raise HarnessRefusal("broker_secret_missing")
    if not secret.from_root_fd:
        raise HarnessRefusal("broker_secret_not_from_root_fd")


def resolve_live_target(host, port, resolver=socket.getaddrinfo):
    """Look the provider up once and return the one (family, address, port) to dial.

    Every address in the answer has to be public, also the ones that are not used. One that is not
    means that something on the way answers for the provider, so nothing is dialled then. The first
    address is the only one that is ever tried.
    """
    if type(host) is not str or type(port) is not int or (host, port) != LIVE_ORIGIN:
        raise HarnessRefusal("live_target_not_allowed")
    try:
        answer = list(resolver(host, port, type=socket.SOCK_STREAM))
    except (OSError, UnicodeError):
        raise HarnessRefusal("upstream_address_unresolved") from None
    try:
        targets = [_public_target(family, address, port) for family, _, _, _, address in answer]
    except (TypeError, ValueError, IndexError):
        raise HarnessRefusal("upstream_address_refused") from None
    if not targets:
        raise HarnessRefusal("upstream_address_refused")
    return targets[0]


def _public_target(family, address, port):
    """One entry of an answer as (family, address, port). ValueError unless it is public."""
    text = address[0]
    if type(text) is not str or "%" in text or address[1] != port or any(address[3:]):
        # The last field of an IPv6 address is its zone.
        raise ValueError("not a plain address")
    ip = ipaddress.ip_address(text)
    if family != {4: socket.AF_INET, 6: socket.AF_INET6}[ip.version]:
        raise ValueError("another family")
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if not ip.is_global or (ip.is_private or ip.is_loopback or ip.is_link_local
                            or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
        raise ValueError("not public")
    return (socket.AF_INET if ip.version == 4 else socket.AF_INET6), str(ip), port


def _dial_once(target, timeout):
    """One TCP connection to one address that was checked. No name and no second attempt."""
    family, address, port = target
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((address, port))
    except BaseException:
        sock.close()
        raise
    return sock


def require_no_proxy_environment(environment):
    """Refuse every variable that could redirect a connection or replace the CA bundle."""
    for name, value in environment.items():
        name = name.upper()
        if value and (name in PROXY_VARIABLES or name.endswith("_PROXY")):
            raise HarnessRefusal("proxy_env_refused")


# --------------------------------------------------------------------------
# The process that holds a real key
# --------------------------------------------------------------------------


def _prctl(option, value=0):
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.prctl(option, *(ctypes.c_ulong(number) for number in (value, 0, 0, 0)))


def is_broker_process_hardened():
    return (_prctl(PR_GET_DUMPABLE) == 0
            and resource.getrlimit(resource.RLIMIT_CORE) == (0, 0))


def harden_broker_process():
    """Keep other processes of this user out of the memory of this one, and write no core file.

    Without the dumpable flag the kernel refuses ptrace and /proc/PID/mem to everybody but root. A
    program that is started from here has the flag again, but not this memory. Files, sockets and
    the source code that this process runs are not protected by it.
    """
    try:
        done = _prctl(PR_SET_DUMPABLE, 0) == 0
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        done = done and is_broker_process_hardened()
    except Exception:  # noqa: BLE001 - whatever it was, the process is not hardened
        done = False
    if not done:
        raise HarnessRefusal("broker_hardening_failed")


# --------------------------------------------------------------------------
# Trusted files
# --------------------------------------------------------------------------


class _TrustedFile:
    """A file opened one component at a time, so no link anywhere in its path is followed.

    trusted_root is a directory, as a path or an open descriptor. The path has to lie below
    it. From there down (from / without one) each directory must belong to root or this user,
    and nobody else may write to it. A sticky directory of root such as /tmp is fine.

    OSError, TypeError or ValueError mean that the path cannot be opened that way.
    """

    def __init__(self, path, trusted_root=None):
        self.path = "/" + os.path.abspath(path).lstrip("/")
        # O_PATH, because some directories can be searched but not listed.
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        root = "/"
        if type(trusted_root) is int:
            here = os.open(".", flags, dir_fd=trusted_root)
            root = base = _path_of(here)
        else:
            here, base = os.open("/", flags), "/"
            if trusted_root is not None:
                root = "/" + os.path.abspath(trusted_root).lstrip("/")
        # Device and inode of every directory on the way, and of the file.
        self.identities = set()
        self.exposed = False
        # Whether root owns every directory on the way.
        self.root_owned = True
        self.handle = None
        try:
            if self.path == root or not _is_within(self.path, root):
                raise ValueError("not below the trusted root")
            *folders, leaf = os.path.relpath(self.path, base).split("/")
            self._visit(here, base, root)
            for part in folders:
                inner = os.open(part, flags, dir_fd=here)
                os.close(here)
                here, base = inner, os.path.join(base, part)
                self._visit(here, base, root)
            self.folder = os.fstat(here)
            self.handle = os.open(
                leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=here)
        finally:
            os.close(here)
        self.info = os.fstat(self.handle)
        self.identities.add((self.info.st_dev, self.info.st_ino))

    def _visit(self, handle, path, root):
        info = os.fstat(handle)
        self.identities.add((info.st_dev, info.st_ino))
        self.root_owned &= info.st_uid == 0
        if _is_within(path, root):
            sticky = info.st_mode & stat.S_ISVTX and info.st_uid == 0
            writable = stat.S_IMODE(info.st_mode) & 0o022 and not sticky
            self.exposed |= bool(writable or info.st_uid not in (0, os.getuid()))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.handle)

    def is_visible_through(self, grants):
        """Whether one of these paths is the file or a directory above it, by any name."""
        for grant in grants:
            if _is_within(self.path, os.path.realpath(grant)):
                return True
            try:
                info = os.stat(grant)
            except FileNotFoundError:
                # The box leaves out a grant that does not exist.
                continue
            except OSError:
                raise HarnessRefusal("box_grant_unreadable") from None
            if (info.st_dev, info.st_ino) in self.identities:
                return True
        return False

    def read(self, limit):
        """The content, if the open file is a regular one and still has the path asked for."""
        data = common.read_descriptor(self.handle, limit)
        if _path_of(self.handle) != self.path:
            raise OSError("moved")
        return data


def _is_within(path, folder):
    return os.path.commonpath((path, folder)) == folder


def _path_of(handle):
    return os.readlink("/proc/self/fd/%d" % handle)


def tls_context(ca_file, trusted_root=None, live=False):
    """A client context that trusts only the certificates in one regular file.

    With live that is the CA bundle of the system, which only root can change. Otherwise it is a
    test CA that was made in the last days.
    """
    try:
        with _TrustedFile(ca_file, trusted_root) as file:
            if (
                stat.S_IMODE(file.info.st_mode) & 0o022 or file.exposed
                or file.info.st_uid not in (0, os.getuid())
            ):
                raise HarnessRefusal("ca_bundle_writable_by_others")
            if live and not (file.root_owned and stat.S_IMODE(file.info.st_mode) == 0o644
                             and (file.info.st_uid, file.info.st_gid) == (0, 0)):
                raise HarnessRefusal("ca_bundle_not_of_the_system")
            data = file.read(4 * 1024 * 1024)
            if os.fstat(file.handle).st_nlink != 1:
                raise HarnessRefusal("ca_bundle_multiply_linked")
    except (OSError, TypeError, ValueError):
        raise HarnessRefusal("ca_bundle_unreadable") from None
    if not data.strip():
        raise HarnessRefusal("ca_bundle_empty")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(":".join(TLS12_CIPHERS))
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
    if LIVE_MODE_UNLOCKED is not True and live is not True:
        oldest = min(ssl.cert_time_to_seconds(c["notBefore"]) for c in context.get_ca_certs())
        if oldest < time.time() - TEST_CA_MAX_AGE:
            raise HarnessRefusal("ca_bundle_not_ephemeral")
    return context


# Known to the loaders only, so that a key cannot skip their checks by accident. They say where a key
# came from: a file, a descriptor that root opened, or a descriptor that nobody asked root for.
_LOADED, _LOADED_FD, _LOADED_UNOWNED_FD = object(), object(), object()


class BrokerSecret:
    """The upstream key. It leaves this object only as the header of an outbound request."""

    __slots__ = ("_value", "_provenance")

    def __init__(self, value, provenance=None):
        if not any(provenance is known for known in (_LOADED, _LOADED_FD, _LOADED_UNOWNED_FD)):
            raise HarnessRefusal("broker_secret_not_loaded_from_file")
        if type(value) is not bytes or not _SECRET.fullmatch(value):
            raise HarnessRefusal("broker_secret_malformed")
        self._value, self._provenance = value, provenance

    @property
    def from_root_fd(self):
        """Whether root opened this key and handed over nothing but the descriptor."""
        return self._provenance is _LOADED_FD

    @classmethod
    def load(cls, path, box_paths=(), trusted_root=None):
        """Read a 0600 file in a 0700 directory. One final newline is tolerated.

        box_paths are all paths a box was or will be given, absolute as netbox.py requires. A
        key that is visible through one of them, or through what every box can read, is refused.
        So is a file with a second name, because that name could be in a box. For trusted_root
        see _TrustedFile.
        """
        if isinstance(box_paths, (str, bytes)):
            # It would be read as a list of one-letter paths.
            raise HarnessRefusal("box_paths_invalid")
        box_paths = (*box_paths, *netbox.SYSTEM_READ_ONLY)
        netbox.require_absolute_grants(box_paths)
        try:
            with _TrustedFile(path, trusted_root) as file:
                if file.is_visible_through(box_paths):
                    raise HarnessRefusal("broker_secret_visible_in_box")
                if not stat.S_ISREG(file.info.st_mode):
                    raise HarnessRefusal("not_a_regular_file")
                for info, mode in ((file.folder, 0o700), (file.info, 0o600)):
                    if stat.S_IMODE(info.st_mode) != mode or info.st_uid != os.getuid():
                        raise HarnessRefusal("broker_secret_not_private")
                if file.exposed:
                    raise HarnessRefusal("broker_secret_path_writable_by_others")
                data = file.read(4096)
                # Last, so that a name added while the file was read counts as well.
                if os.fstat(file.handle).st_nlink != 1:
                    raise HarnessRefusal("broker_secret_multiply_linked")
        except (OSError, TypeError, ValueError):
            raise HarnessRefusal("broker_secret_unreadable") from None
        return cls(data.removesuffix(b"\n"), _LOADED)

    @classmethod
    def load_fd(cls, fd, *, require_root_owner=True, _stat_fn=os.fstat, _flags_fn=None):
        """Read the key from a descriptor that this process inherited, and close it.

        The idea is that root opens a file only root can read, gives up its rights for good and
        then starts the broker, so the user of the broker can never open the key by name. The
        descriptor is a regular file or a pipe, open for reading only. With require_root_owner it
        has to belong to root while this process must not run as root. Only such a key can go live.

        _stat_fn and _flags_fn are for tests, which cannot make files of root.
        """
        if type(fd) is not int or fd < 3:
            # Closing one of the standard descriptors would do harm of its own.
            raise HarnessRefusal("broker_secret_fd_invalid")
        try:
            os.set_inheritable(fd, False)
            flags = (_flags_fn or _status_flags)(fd)
            if flags & os.O_ACCMODE != os.O_RDONLY or flags & os.O_PATH:
                raise HarnessRefusal("broker_secret_fd_not_read_only")
            info = _stat_fn(fd)
            regular = stat.S_ISREG(info.st_mode)
            if not regular and not stat.S_ISFIFO(info.st_mode):
                raise HarnessRefusal("broker_secret_fd_kind_refused")
            if regular and stat.S_IMODE(info.st_mode) & 0o077:
                raise HarnessRefusal("broker_secret_not_private")
            if regular and info.st_nlink > 1:
                raise HarnessRefusal("broker_secret_multiply_linked")
            if require_root_owner:
                if 0 in (os.geteuid(), *os.getresuid()):
                    raise HarnessRefusal("broker_runs_as_root")
                if info.st_uid != 0:
                    raise HarnessRefusal("broker_secret_not_owned_by_root")
            data = _read_file_fd(fd) if regular else _read_pipe_fd(fd)
            return cls(data.removesuffix(b"\n"),
                       _LOADED_FD if require_root_owner is True else _LOADED_UNOWNED_FD)
        except HarnessRefusal as refusal:
            codes = refusal.codes
        except (OSError, TypeError, ValueError):
            codes = ["broker_secret_unreadable"]
        finally:
            data = None
            try:
                os.close(fd)
            except OSError:
                # It was not open, which is why the load failed.
                pass
        # Raised here, because the frames of the first exception still hold what was read.
        raise HarnessRefusal(*codes)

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


def _status_flags(fd):
    return fcntl.fcntl(fd, fcntl.F_GETFL)


def _read_file_fd(fd):
    # Whoever opened it may have read from it, and half a key must not pass for one.
    os.lseek(fd, 0, os.SEEK_SET)
    return common.read_descriptor(fd, MAX_SECRET_FILE)


def _read_pipe_fd(fd):
    """All of a pipe up to its end. The writer has to close it in time."""
    deadline, data = time.monotonic() + SECRET_PIPE_SECONDS, b""
    while len(data) <= MAX_SECRET_FILE:
        if not select.select([fd], [], [], max(deadline - time.monotonic(), 0))[0]:
            raise TimeoutError
        chunk = os.read(fd, MAX_SECRET_FILE + 1 - len(data))
        if not chunk:
            return data
        data += chunk
    raise HarnessRefusal("file_over_read_limit")


# --------------------------------------------------------------------------
# Budget
# --------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True, slots=True)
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
            name, value = field.name, getattr(self, field.name)
            low, high, types = 1, MAX_TOKENS, (int,)
            if name == "max_retries":
                low = high = 0
            elif name == "max_calls":
                high = MAX_CALLS
            elif name.endswith("_bytes"):
                high = common.MAX_BODY
            elif name.endswith("_seconds"):
                low, high, types = 0, MAX_SECONDS, (int, float)
            # Comparing needs no conversion, so a huge int cannot overflow. NaN fails too.
            valid = type(value) in types and low <= value <= high
            if not valid or (name.endswith("_seconds") and not value):
                raise HarnessRefusal("cap_invalid:" + name)


@dataclasses.dataclass(frozen=True, slots=True)
class Ticket:
    """One reserved call: its deadline and the most tokens it may turn out to have used."""
    call_id: int
    broker: int
    deadline: float
    input_tokens: int
    output_tokens: int


# The phases of a live ticket, in the only order there is.
RESERVED, DIALING, SENDING = "reserved", "dialing", "sending"


class Budget:
    """All accounting under one lock. The first latch reason wins and is never cleared.

    Brokers that share a cap get the same instance. A call is reserved, dials, sends and ends,
    and latch(), close_broker() and these steps exclude each other. Every step needs the very
    ticket that reserve() returned, in the right phase. Any other one is refused with
    HarnessRefusal("ticket_invalid_state") and changes nothing.
    """

    def __init__(self, caps):
        if type(caps) is not BudgetCaps:
            raise HarnessRefusal("caps_missing")
        self.caps = caps
        # Held while a settled call is written down, so running totals are recorded in order.
        self.settlement = threading.Lock()
        self._lock = threading.Lock()
        self._ends = time.monotonic() + caps.max_wall_seconds
        self._latched = None
        self._audit_failures = 0
        self._call_ids = self._brokers = self._calls = 0
        self._closed = set()
        # call_id to (ticket, phase), from the reservation to the end of the call.
        self._live = {}
        # call_id to the ticket of a settled call whose reply may be delivered, once.
        self._settled = {}
        # Every call_id that ever had a ticket. None gets a second one.
        self._ticketed = set()
        self._used = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
        self._reserved = dict(self._used)

    def add_broker(self):
        with self._lock:
            self._brokers += 1
            return self._brokers

    def close_broker(self, broker, latch=None):
        """No call of this broker starts after this. latch stops all others as well."""
        with self._lock:
            self._closed.add(broker)
            self._latched = self._latched or latch

    def next_call_id(self):
        with self._lock:
            self._call_ids += 1
            return self._call_ids

    def deadline(self, accepted):
        return min(self._ends, accepted + self.caps.request_timeout_seconds)

    def late(self):
        """The refusal of a request whose deadline has passed."""
        if time.monotonic() >= self._ends:
            return _Refused(403, "budget", "wall_clock_exhausted")
        return _Refused(408, "budget", "request_timeout")

    def _require_open(self, broker, deadline):
        if broker in self._closed:
            raise _Refused(403, "budget", "broker_closed")
        if self._latched:
            raise _Refused(403, "budget", "budget_latched")
        if time.monotonic() >= deadline:
            raise self.late()

    def reserve(self, request_bytes, output_limit, call_id=None, broker=0, deadline=None):
        """Take a call slot, which is never given back, or refuse with a fixed reason.

        A token covers at least one byte of text, so the size of the request is an upper
        bound for the input it holds. The provider can add a few tokens of its own.
        """
        if type(request_bytes) is not int or request_bytes < 0:
            raise HarnessRefusal("request_bytes_invalid")
        if type(output_limit) is not int or output_limit <= 0:
            raise HarnessRefusal("output_limit_invalid")
        caps = self.caps
        spend = {"input_tokens": max(1, request_bytes), "output_tokens": output_limit}
        spend["total_tokens"] = sum(spend.values())
        if deadline is None:
            deadline = self.deadline(time.monotonic())
        if call_id is None:
            call_id = self.next_call_id()
        if type(call_id) is not int or call_id <= 0:
            raise HarnessRefusal("call_id_invalid")
        # NaN fails as well.
        if type(deadline) not in (int, float) or not deadline <= self._ends:
            raise HarnessRefusal("deadline_invalid")
        ticket = Ticket(call_id, broker, deadline, spend["input_tokens"], output_limit)
        with self._lock:
            if call_id in self._ticketed:
                raise HarnessRefusal("call_id_reused")
            self._require_open(broker, deadline)
            reason = None
            if self._calls >= caps.max_calls:
                reason = "max_calls_reached"
            elif request_bytes > caps.max_request_bytes:
                reason = "request_too_large"
            elif any(used >= getattr(caps, "max_" + name) for name, used in self._used.items()):
                reason = "token_cap_reached"
            else:
                for name, count in spend.items():
                    held = self._used[name] + self._reserved[name]
                    if held + count > getattr(caps, "max_" + name):
                        reason = name.replace("tokens", "over_headroom")
                        break
            if reason:
                raise _Refused(403, "budget", reason)
            self._calls += 1
            self._call_ids = max(self._call_ids, call_id)
            self._ticketed.add(call_id)
            self._live[call_id] = (ticket, RESERVED)
            for name, count in spend.items():
                self._reserved[name] += count
        return ticket

    def _phase(self, ticket):
        """The phase of a live ticket, or None. An equal copy is not the ticket."""
        issued, phase = self._live.get(getattr(ticket, "call_id", None), (None, None))
        return phase if ticket is issued else None

    def _require_phase(self, ticket, *phases):
        phase = self._phase(ticket)
        if phase not in phases:
            raise HarnessRefusal("ticket_invalid_state")
        return phase

    def begin_dial(self, ticket):
        """Allow a reserved call to connect, but not to send anything yet.

        This and begin_send() refuse a call that must not go on, and authorize one step. A
        latch after that does not undo it.
        """
        self._advance(ticket, RESERVED, DIALING)

    def begin_send(self, ticket):
        """Allow a call that has dialled to send its request. Afterwards it counts as sent."""
        self._advance(ticket, DIALING, SENDING)

    def _advance(self, ticket, before, after):
        with self._lock:
            self._require_phase(ticket, before)
            self._require_open(ticket.broker, ticket.deadline)
            self._live[ticket.call_id] = (ticket, after)

    def commit_delivery(self, ticket, first_write):
        """Run first_write, or refuse if the reply of this settled call has to be withheld.

        latch() and close_broker() come before the first bytes of a reply or after them, never
        in between. first_write must not block, because everything else waits for it.
        """
        with self._lock:
            if type(ticket) is not Ticket or self._settled.get(ticket.call_id) is not ticket:
                raise HarnessRefusal("ticket_invalid_state")
            del self._settled[ticket.call_id]
            self._require_open(ticket.broker, ticket.deadline)
            return first_write()

    def settle(self, ticket, usage):
        """End a sent call with the reported usage.

        Returns the running totals and whether the usage is plausible. More than was reserved
        means that a bound does not hold, so nothing may follow.
        """
        if type(usage) is not dict or usage.keys() != self._used.keys() or not all(
                type(count) is int and count >= 0 for count in usage.values()):
            raise HarnessRefusal("usage_invalid")
        with self._lock:
            self._require_phase(ticket, SENDING)
            self._end(ticket)
            consistent = (
                usage["input_tokens"] <= ticket.input_tokens
                and usage["output_tokens"] <= ticket.output_tokens
                and usage["total_tokens"] == usage["input_tokens"] + usage["output_tokens"]
            )
            for name, count in usage.items():
                self._used[name] += count
            if consistent:
                self._settled[ticket.call_id] = ticket
            else:
                self._latched = self._latched or "usage_inconsistent"
            return dict(self._used), consistent

    def abandon(self, ticket, latch=None, unless_ended=False):
        """End a call that reported no usage. latch blocks later calls.

        Nobody knows what a call that was sent has cost, so that always latches. With
        unless_ended a ticket that is not live is left alone, for cleanup on every way out.
        """
        with self._lock:
            if unless_ended and self._phase(ticket) is None:
                return
            if self._require_phase(ticket, RESERVED, DIALING, SENDING) == SENDING:
                latch = latch or "usage_unknown"
            self._end(ticket)
            self._latched = self._latched or latch

    def latch(self, reason):
        with self._lock:
            self._latched = self._latched or reason

    def audit_failed(self):
        """Counted apart from the latch, which keeps the first reason only."""
        with self._lock:
            self._audit_failures += 1
            self._latched = self._latched or "audit_write_failed"

    def _end(self, ticket):
        """Give back what a live ticket reserved."""
        del self._live[ticket.call_id]
        self._reserved["input_tokens"] -= ticket.input_tokens
        self._reserved["output_tokens"] -= ticket.output_tokens
        self._reserved["total_tokens"] -= ticket.input_tokens + ticket.output_tokens

    def snapshot(self):
        with self._lock:
            return dict(self._used, calls=self._calls, in_flight=len(self._live),
                        latched=self._latched, audit_failures=self._audit_failures)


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
# Worker connections
# --------------------------------------------------------------------------


class _Admission:
    """Server mixin: a bounded number of connections, each stamped with its accept time."""

    broker = None

    def process_request(self, request, _address):
        accepted = time.monotonic()
        if self.broker._enter(request):
            try:
                # socketserver hands the second argument to the handler as its client address.
                threading.Thread(target=self.process_request_thread, args=(request, accepted),
                                 daemon=True).start()
                return
            except RuntimeError:
                pass
        # No thread for it. It counts as active until its refusal is written down and sent.
        try:
            self.broker._turn_away(request, accepted)
            self.shutdown_request(request)
        finally:
            self.broker._leave(request)

    def process_request_thread(self, request, accepted):
        try:
            super().process_request_thread(request, accepted)
        finally:
            self.broker._leave(request)

    def handle_error(self, _request, _address):
        # The base class would print the exception.
        return


def _write_error(connection, data, deadline):
    """Send a short fixed error, after the deadline only if that needs no waiting."""
    connection.settimeout(max(deadline - time.monotonic(), 0))
    connection.sendall(data)


class _Connection(common.QuietHandler):
    """One worker connection with one request. Only the reply format is the base class's."""

    broker = None

    def setup(self):
        self.connection = self.request
        self.accepted = self.client_address
        self.deadline = self.broker.budget.deadline(self.accepted)
        self.stream = broker_http.Stream(self.connection, self.deadline, broker_http.MAX_HEAD)
        self.wfile = io.BytesIO()
        self.command, self.requestline, self.request_version = None, "", "HTTP/1.1"
        # Set when the whole request was read.
        self.complete = False
        # The type of a reply with status 200. Errors are always JSON.
        self.content_type = "application/json"

    def handle(self):
        if self.stream.started():
            self.broker._handle(self)

    def render(self, status, reply):
        """The bytes of a reply. Sends nothing, because the base class writes to wfile."""
        self.wfile = io.BytesIO()
        kind = self.content_type if status == 200 else "application/json"
        self.reply(status, reply, content_type=kind, close=True)
        return self.wfile.getvalue()

    def finish(self):
        """Close in a way that lets a worker that is still sending read its answer."""
        if self.complete:
            return
        try:
            self.connection.shutdown(socket.SHUT_WR)
            deadline = min(self.deadline, time.monotonic() + LINGER_SECONDS)
            unread = LINGER_BYTES
            while unread > 0:
                self.connection.settimeout(broker_http.left(deadline))
                size = len(self.connection.recv(65536))
                if not size:
                    break
                unread -= size
        except OSError:
            pass


# --------------------------------------------------------------------------
# Broker
# --------------------------------------------------------------------------


def _fault_reason(error):
    if isinstance(error, ssl.SSLCertVerificationError):
        return {10: "tls_certificate_expired", 62: "tls_hostname_mismatch"}.get(
            error.verify_code, "tls_certificate_untrusted")
    if isinstance(error, TimeoutError):
        return "upstream_timeout"
    if isinstance(error, ssl.SSLError):
        return "tls_failure"
    if isinstance(error, broker_http.TooLarge):
        return "response_too_large"
    if isinstance(error, broker_stream.Refused):
        return error.reason
    if isinstance(error, broker_http.WrongType):
        return "upstream_content_type"
    if isinstance(error, ValueError):
        return "upstream_bad_response"
    return "upstream_unreachable"


def _stream_facts(refusal):
    """What the ledger says about a refused stream. The worker gets the reason alone."""
    return {"stream_event": refusal.event, "stream_rule": refusal.rule}


class LiveBroker:
    """Serve one live ceiling to one worker, by default against a loopback HTTPS server only.

    caps is a BudgetCaps, or a Budget that several brokers share. Without unix_path the
    worker side listens on a loopback TCP port, which is for tests with fake keys only.
    environment is checked in addition to the one of this process, never instead of it.

    box_port is the loopback port under which a boxed claude CLI reaches this broker. The CLI
    names that address in Host, so with box_port exactly this Host is accepted and no other.
    What goes upstream names the provider either way.

    live_upstream=True goes to the real provider. See require_live_gates() for what that takes. The
    process is hardened first, for good.

    latch_on_refusal makes every refused request the last one of the whole budget. Without it, a
    request that is denied before it reserved anything leaves the budget open.
    """

    def __init__(self, vendor, secret, caps, ca_file, ledger, unix_path=None,
                 local_tls_upstream=None, broker_authorization=None, environment=None,
                 allowed_models=None, box_port=None, live_upstream=False,
                 latch_on_refusal=False):
        if type(live_upstream) is not bool or type(latch_on_refusal) is not bool:
            raise HarnessRefusal("broker_option_invalid")
        # First, so a locked broker reads no file and opens no socket. A matching
        # authorization is necessary for live mode but does not unlock it.
        self._live = live_upstream
        self._latch_on_refusal = latch_on_refusal
        self._upstream = local_tls_upstream
        self._live_facts = (broker_authorization, unix_path)
        self.vendor, self._secret, self._box_port = vendor, secret, box_port
        if live_upstream:
            self._require_live_gates()
            # Before a connection can come in or go out.
            harden_broker_process()
        self._require_target()
        if vendor not in FORWARD_HEADERS:
            raise HarnessRefusal("unknown_vendor")
        self.policy = gateway.LIVE_CEILINGS[vendor]
        if broker_authorization not in (None, self.policy.sha256()):
            raise HarnessRefusal("broker_authorization_mismatch")
        self._route = route = self.policy.routes[0]
        # The literal values a worker may send as Host.
        self._hosts = (route.host, "%s:%d" % (route.host, route.port))
        if box_port is not None:
            if vendor != "claude":
                raise HarnessRefusal("box_port_not_supported")
            if type(box_port) is not int or not 0 < box_port < 65536:
                raise HarnessRefusal("box_port_invalid")
            self._hosts = ("%s:%d" % (LOOPBACK, box_port),)
        # The literal targets: the path alone or with a listed query.
        self._targets = tuple(
            route.path + ("?" + query if query else "") for query in route.queries)
        self._environment = {} if environment is None else environment
        self._require_clean_environment()
        if type(secret) is not BrokerSecret:
            raise HarnessRefusal("broker_secret_missing")
        try:
            self._models = broker_requests.approved_models(vendor, allowed_models)
        except ValueError:
            raise HarnessRefusal("allowed_models_invalid") from None
        self._shares_budget = type(caps) is Budget
        self.budget = caps if self._shares_budget else Budget(caps)
        self._context = tls_context(ca_file, live=self._live)
        self.ledger = ledger
        # requests is the sum of all OUTCOMES. denied means refused before a call was reserved,
        # cancelled that nothing was sent upstream, withheld that a complete reply did not
        # reach the kernel as a whole. The other counters overlap with these.
        self.counters = dict.fromkeys((*OUTCOMES, *_OTHER_COUNTERS), 0)
        # How often each fixed reason came up, also those that decided no outcome.
        self.reasons = {}
        self._lock = threading.Condition()
        # The connections with a thread, and the ones that are being turned away.
        self._connections, self._turning_away = set(), set()
        self._shutdown_incomplete = False
        self._broker = self.budget.add_broker()
        try:
            self._record("broker_start", {}, policy_sha256=self.policy.sha256(),
                         caps=dataclasses.asdict(self.budget.caps),
                         shared_budget=self._shares_budget, allowed_models=self._models,
                         live_mode_unlocked=LIVE_MODE_UNLOCKED,
                         **({} if box_port is None else {"box_port": box_port}),
                         **({"live_upstream": True} if self._live else {}))
        except _AuditFailed:
            raise HarnessRefusal("audit_write_failed") from None
        self._service = common.Service(
            type("Handler", (_Connection,), {"broker": self}), unix_path,
            type("Admission", (_Admission,), {"broker": self}))
        self.endpoint = self._service.endpoint

    def close(self, timeout=None):
        """Start no more calls and let the ones that were sent settle.

        Returns once every handler has finished and written its last ledger entry. If that
        takes longer than timeout seconds, it raises HarnessRefusal("shutdown_incomplete") and
        latches the budget. Handlers then still need the ledger, so keep it open until another
        close() returns. After a clean close, other brokers on a shared budget go on.
        """
        if timeout is None:
            timeout = self.budget.caps.request_timeout_seconds + 5
        deadline = time.monotonic() + timeout
        self.budget.close_broker(
            self._broker, None if self._shares_budget else "broker_closed")
        # In a thread, because the accept loop may be busy with a connection it turns away.
        stopping = threading.Thread(target=self._service.close, daemon=True)
        stopping.start()
        stopping.join(max(timeout, 0))
        with self._lock:
            for connection in self._connections:
                try:
                    # Whoever is still reading a request gets no more of it.
                    connection.shutdown(socket.SHUT_RD)
                except OSError:
                    pass
        idle = self.wait_idle(max(deadline - time.monotonic(), 0))
        incomplete = stopping.is_alive() or not idle
        with self._lock:
            # Kept apart from the latch, which may hold an earlier reason.
            self._shutdown_incomplete = incomplete
        if incomplete:
            self.budget.latch("shutdown_incomplete")
            raise HarnessRefusal("shutdown_incomplete")

    def wait_idle(self, timeout):
        """Wait until every accepted connection is finished, also those turned away.

        Returns whether that happened. The counters are final only then.
        """
        with self._lock:
            return self._lock.wait_for(
                lambda: not self._connections and not self._turning_away, timeout)

    def snapshot(self):
        with self._lock:
            counters = dict(self.counters, reasons=dict(self.reasons),
                            audit_failed=self.counters["audit_failures"] > 0,
                            shutdown_incomplete=self._shutdown_incomplete)
        return dict(counters, budget=self.budget.snapshot())

    def _count(self, name, reason=None):
        with self._lock:
            self.counters[name] += 1
            if reason:
                self.reasons[reason] = self.reasons.get(reason, 0) + 1

    def _record(self, kind, facts, **more):
        """Write one ledger entry. After a gap in the evidence no call may follow."""
        try:
            self.ledger.append(kind, **{**facts, **more})
        except Exception:  # noqa: BLE001 - whatever it was, the entry is missing
            self.budget.audit_failed()
            self._count("audit_failures", "audit_write_failed")
            raise _AuditFailed from None

    def _require_clean_environment(self):
        require_no_proxy_environment(os.environ)
        require_no_proxy_environment(self._environment)

    def _require_live_gates(self):
        require_live_gates(self.vendor, self._secret, self._upstream, self._live_facts[0],
                           self._live_facts[1], self._box_port)

    def _require_target(self):
        """The loopback address to dial, or None when a live broker still has all it needs."""
        if not self._live:
            return require_loopback_target(self._upstream)
        self._require_live_gates()
        if not is_broker_process_hardened():
            raise HarnessRefusal("broker_not_hardened")
        return None

    # ---- worker side ----

    def _enter(self, connection):
        """Whether this connection may have a thread. Either way it is active until _leave()."""
        with self._lock:
            free = len(self._connections) < MAX_CONNECTIONS
            (self._connections if free else self._turning_away).add(connection)
            return free

    def _leave(self, connection):
        with self._lock:
            self._connections.discard(connection)
            self._turning_away.discard(connection)
            self._lock.notify_all()

    def _new_request(self):
        """Count a request. Returns the facts for its ledger entries."""
        self._count("requests")
        return {"call_id": self.budget.next_call_id()}

    def _turn_away(self, connection, accepted):
        """Answer a connection there is no thread for. Never waits for the worker."""
        facts = self._new_request()
        status, answer = self._outcome(facts, self._refuse_busy)
        body = common.canonical(answer).encode()
        head = "HTTP/1.1 %d Refused\r\nContent-Type: application/json\r\n" \
            "Content-Length: %d\r\nConnection: close\r\n\r\n" % (status, len(body))
        try:
            _write_error(connection, head.encode("ascii") + body, accepted)
        except OSError:
            self._write_failed(facts, status)

    @staticmethod
    def _refuse_busy():
        raise _Refused(503, "policy", "too_many_connections")

    @staticmethod
    def _refuse(reason, status=403, kind="policy"):
        raise _Refused(status, kind, reason)

    def _handle(self, connection):
        facts = self._new_request()
        self._send(connection, facts,
                   *self._outcome(facts, lambda: self._serve(connection, facts)))

    def _outcome(self, facts, work):
        """Run work and return 200 and its result, or the status and body of an error.

        An error is the outcome of the request. It is counted once, here, and stays the outcome
        when it cannot be written down. No answer quotes an exception.
        """
        extra = {}
        try:
            return 200, work()
        except _Refused as refusal:
            kind, reason = _LEDGER_KINDS[refusal.outcome], refusal.reason
            answer = refusal.status, {"error": refusal.answer}
            extra = refusal.extra
            self._count(refusal.outcome, reason)
            if self._latch_on_refusal:
                self.budget.latch(reason)
        except _AuditFailed:
            # An entry the call depends on, so this is what ended it.
            self._count("internal_errors")
            return _FAILED
        except Exception:  # noqa: BLE001 - its text could hold request data
            kind, reason, answer = "broker_internal_error", "internal_error", _FAILED
            self.budget.latch(reason)
            self._count("internal_errors", reason)
        try:
            self._record(kind, facts, reason=reason, **extra)
        except _AuditFailed:
            return _FAILED
        return answer

    def _send(self, connection, facts, status, reply):
        """Answer the worker. With 200, reply is what _serve() returned, not yet delivered."""
        if status == 200:
            status, reply = self._outcome(
                facts, lambda: self._deliver(connection, facts, *reply))
            if status == 200:
                return
        try:
            _write_error(connection.connection, connection.render(status, reply),
                         connection.deadline)
        except OSError:
            self._write_failed(facts, status)

    def _deliver(self, connection, facts, ticket, data):
        """Write a complete reply, unless a latch, a close or the deadline came first.

        The bytes are ready before that is decided, and the first of them go to the kernel in
        the same step. From then on the rest follows, and only the deadline cuts it off.
        """
        sock = connection.connection
        try:
            message = memoryview(connection.render(200, data))
            sock.settimeout(0)
            sent = self.budget.commit_delivery(
                ticket, lambda: sock.send(message[:FIRST_WRITE_BYTES]))
            if sent < len(message):
                sock.settimeout(broker_http.left(ticket.deadline))
                sock.sendall(message[sent:])
        except _Refused as refusal:
            refusal.outcome = "withheld"
            raise
        except OSError:
            # Part of the reply may be out, so no other answer can follow.
            self._count("withheld")
            self._write_failed(facts, 200)
        else:
            # The kernel took it. That does not mean that the worker read it.
            self._count("delivered_writes")

    def _write_failed(self, facts, status):
        """Note that the worker did not get its answer. The outcome was counted before."""
        self._count("worker_write_errors", "worker_write_failed")
        try:
            self._record("broker_write_error", facts, reply_status=status,
                         reason="worker_write_failed")
        except _AuditFailed:
            # Counted and latched, and there is nobody left to tell.
            pass

    def _serve(self, connection, facts):
        """Check one request and make the call. Returns its ticket and the body of the reply."""
        stream = connection.stream
        try:
            method, target, headers, padded = broker_http.read_request(stream)
        except TimeoutError:
            raise self.budget.late() from None
        except broker_http.TooLarge:
            self._refuse("headers_too_large", 431)
        except broker_http.BadRequestLine:
            self._refuse("malformed_request", 400)
        except (OSError, ValueError):
            self._refuse("malformed_headers", 400)
        connection.command = method
        forward = self._check_head(method, target, headers, facts, "host" in padded)
        try:
            size = broker_http.body_length(headers)
        except ValueError:
            self._refuse("bad_body_framing")
        facts["request_bytes"] = size
        if size > self.budget.caps.max_request_bytes:
            # Before any of it is read. The length is only what the worker declared.
            self._refuse("request_too_large", kind="budget")
        try:
            body = stream.body(size)
        except TimeoutError:
            raise self.budget.late() from None
        except (OSError, ValueError):
            self._refuse("bad_body_framing")
        connection.complete = not stream.pending
        limit, streamed = self._check_body(body)
        if streamed:
            facts["streamed"] = True
            connection.content_type = "text/event-stream"
        try:
            # Again before the dial. Here a refusal costs no call.
            self._require_target()
            self._require_clean_environment()
        except HarnessRefusal as refusal:
            self._refuse(refusal.codes[0])
        ticket = self.budget.reserve(
            size, limit, facts["call_id"], self._broker, connection.deadline)
        return ticket, self._call(ticket, facts, target, forward, body)

    def _check_head(self, method, target, headers, facts, host_padded):
        """Apply the policy to everything but the body. Returns the headers to forward.

        host_padded says that white space followed the value of Host.
        """
        route = self._route
        hosts = headers.get("host", [])
        if self._box_port is not None and hosts == [*self._hosts] and not host_padded:
            # This exact name of the broker stands for the provider. The policy knows no other.
            hosts, authority = [route.host], (route.host, route.port)
            headers = dict(headers, host=hosts)
            literal = True
        else:
            authority = gateway.split_authority(hosts[0], route.port) if len(hosts) == 1 else None
            literal = len(hosts) == 1 and hosts[0] in self._hosts
        path, _, query = target.partition("?")
        # The worker chooses these strings, so only expected ones are written down.
        facts.update(
            method=method if method in ("GET", "POST", "CONNECT") else "other",
            host=route.host if authority == (route.host, route.port) else "other",
            path=path if path == route.path else "other",
        )
        if "expect" in headers:
            # Never answered with 100 Continue, so no body is invited before it is checked.
            self._refuse("expect_refused", 417)
        if method != "CONNECT" and not target.startswith("/"):
            self._refuse("target_form_refused")
        # The worker's hop is a Unix socket, so the origin form stands for https.
        verdict = gateway.decide_head(
            self.policy, method, "https", authority, path, query, headers)
        if not verdict.allowed:
            self._refuse(verdict.reason)
        if target not in self._targets:
            self._refuse("query_not_allowed")
        if not literal:
            self._refuse("host_not_literal")
        return self._forward_headers(headers)

    def _forward_headers(self, headers):
        """The few headers that go upstream. Refuses what the gateway leaves to the caller."""
        for name in headers:
            if name.startswith("proxy-"):
                self._refuse("proxy_header")
            if name not in ("authorization", "x-api-key") and _CREDENTIAL_NAME.search(name):
                self._refuse("credential_header")
        forward = {"content-type": "application/json"}
        for name in FORWARD_HEADERS[self.vendor]:
            values = headers.get(name)
            if values is None:
                continue
            if len(values) != 1 or not _HEADER_VALUE.fullmatch(values[0]) \
                    or not broker_requests.claude_header_allowed(name, values[0]):
                self._refuse("header_value_refused")
            forward[name] = values[0]
        if not _JSON_TYPE.fullmatch(forward["content-type"]):
            self._refuse("content_type_refused")
        if forward.get("accept", "application/json") != "application/json":
            self._refuse("accept_refused")
        return forward

    def _check_body(self, body):
        """Parse the body once and check it.

        Returns the declared output limit and whether the reply has to be a stream.
        """
        try:
            parsed = common.strict_json(body)
        except ValueError:
            self._refuse("body_not_strict_json")
        verdict = gateway.decide_body(parsed)
        if not verdict.allowed:
            self._refuse(verdict.reason)
        try:
            limit = broker_requests.check(self.vendor, parsed, self._models)
        except broker_requests.NotAllowed as refusal:
            self._refuse(refusal.reason)
        return limit, parsed.get("stream", False)

    # ---- upstream side ----

    def _call(self, ticket, facts, target, forward, body):
        """One upstream call for one ticket. Every way out ends the ticket exactly once."""
        streamed = facts.get("streamed", False)
        try:
            self._count("admitted")
            self._record("broker_allow", facts, reserved_input_tokens=ticket.input_tokens,
                         reserved_output_tokens=ticket.output_tokens)
            try:
                status, data = self._exchange(
                    ticket, target, forward, body, streamed)
            except _Refused as refusal:
                # From begin_dial() or begin_send(), so the worker's request never went out.
                refusal.outcome = "cancelled"
                raise
            except HarnessRefusal as refusal:
                raise _Refused(403, "policy", refusal.codes[0], "cancelled") from None
            except (OSError, ValueError, broker_http.TooLarge) as error:
                reason = _fault_reason(error)
                # Reasons that say more than that the cost is unknown.
                telling = isinstance(error, (
                    broker_http.TooLarge, broker_http.WrongType, broker_stream.Refused))
                self.budget.abandon(ticket, reason if telling else None)
                extra = _stream_facts(error) if isinstance(error, broker_stream.Refused) else None
                raise self._upstream_error(reason, extra) from None
            if status != 200:
                # Whether an error or a redirect is billed was never verified.
                facts["status"] = status
                if 300 <= status < 400:
                    self.budget.abandon(ticket, "redirect_refused")
                    raise _Refused(403, "policy", "redirect_refused", "upstream_errors")
                self.budget.abandon(ticket, "upstream_non_200")
                raise _Refused(
                    status if status >= 400 else 502, "upstream_error", "upstream_non_200",
                    "upstream_errors", {"type": "upstream_error", "status": status})
            self._settle(ticket, facts, data)
            return data
        finally:
            self.budget.abandon(ticket, unless_ended=True)

    @staticmethod
    def _upstream_error(reason, extra=None):
        return _Refused(502, "upstream_error", reason, "upstream_errors", extra=extra)

    def _settle(self, ticket, facts, data):
        """Judge the body of a 200 reply and record what it cost, also when it is late."""
        usage, reason, broken = None, "usage_missing_or_invalid", {}
        echoed = self._secret.appears_in(data)
        try:
            if facts.get("streamed"):
                events = broker_stream.parse(data)
                # Again without JSON escapes, and with the pieces of the deltas joined.
                echoed = echoed or any(
                    self._secret.appears_in(text.encode("utf-8", "surrogatepass"))
                    for text in broker_stream.texts(events))
                reply = {"usage": broker_stream.usage(events)}
            else:
                reply = common.strict_json(data)
                # Again without the JSON escapes that could hide it.
                echoed = echoed or self._secret.appears_in(common.canonical(reply).encode())
            usage = read_usage(self.vendor, reply)
        except broker_stream.Refused as refusal:
            reason, broken = refusal.reason, _stream_facts(refusal)
        except (ValueError, RecursionError):
            pass
        if echoed:
            # Nothing else is written down, so the entry says nothing about where the key stood.
            reason, broken = "upstream_secret_echo", {}
        if echoed or usage is None:
            self.budget.abandon(ticket, reason)
            raise self._upstream_error(reason, broken)
        with self.budget.settlement:
            totals, consistent = self.budget.settle(ticket, usage)
            self._record("broker_usage", facts, usage=usage, totals=totals,
                         consistent=consistent, latched=self.budget.snapshot()["latched"])
        if not consistent:
            raise self._upstream_error("usage_inconsistent")

    def _connect(self, ticket):
        # Both again right before the dial, because either could have changed since.
        address = self._require_target()
        self._require_clean_environment()
        if self._live:
            # The lookup cannot be interrupted, so begin_dial() looks at the deadline after it.
            resolved = resolve_live_target(
                self._route.host, self._route.port, socket.getaddrinfo)
        self.budget.begin_dial(ticket)
        timeout = broker_http.left(ticket.deadline)
        self._count("dial_attempts")
        if self._live:
            raw = _dial_once(resolved, timeout)
        else:
            raw = socket.create_connection(address, timeout=timeout)
        try:
            raw.settimeout(broker_http.left(ticket.deadline))
            return self._context.wrap_socket(
                raw, server_hostname=self._route.host, suppress_ragged_eofs=False)
        except BaseException:
            raw.close()
            raise

    def _exchange(self, ticket, target, forward, body, streamed):
        """Send one request. Returns the status, and the body of a 200 reply."""
        with self._connect(ticket) as tls:
            head = ["%s %s HTTP/1.1" % (self._route.method, target),
                    "Host: " + self._route.host,
                    "Content-Length: %d" % len(body),
                    "Accept-Encoding: identity", "Connection: close"]
            head += ["%s: %s" % item for item in forward.items()]
            message = memoryview(b"".join((
                "\r\n".join(head).encode("ascii"), b"\r\n",
                self._secret.header(self.vendor), b"\r\n", body)))
            self.budget.begin_send(ticket)
            while message:
                tls.settimeout(broker_http.left(ticket.deadline))
                message = message[tls.send(message[:65536]):]
            limit = self.budget.caps.max_response_bytes
            allowance = _FRAMING_ALLOWANCE + (limit // _STREAM_FRAMING_SHARE if streamed else 0)
            stream = broker_http.Stream(tls, ticket.deadline, limit + allowance)
            if not streamed:
                return broker_http.read_response(
                    stream, limit, _JSON_TYPE if self.vendor == "claude" else None)
            try:
                return broker_http.read_response(stream, limit, _STREAM_TYPE)
            except (broker_http.EndOfStream, ssl.SSLEOFError, ConnectionError):
                raise broker_stream.Refused(
                    "stream_truncated", rule="transport_eof") from None
