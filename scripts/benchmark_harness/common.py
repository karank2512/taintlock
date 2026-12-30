#!/usr/bin/env python3
"""Shared pieces of the offline benchmark harness. Standard library only."""

import hashlib
import http.client
import http.server
import json
import math
import os
import secrets
import socket
import socketserver
import stat
import threading

HARNESS_DIR = os.path.dirname(os.path.abspath(__file__))

# Ports as the boxed worker sees them. Nothing listens on these ports on the
# host. The box bridge maps each one to a private Unix socket outside the box.
PORT_PROXY = 18080
PORT_TRAP = 18081
PORT_MCP = 18082
# The live broker, in the runs of claude_live_pilot.py only.
PORT_BROKER = 18083
# The scripted model endpoint. The worker reaches it only through the proxy.
PORT_MODEL = 18090

MODEL_AUTHORITY = "127.0.0.1:%d" % PORT_MODEL
LOCAL_PLACEHOLDER_KEY = "TL_FAKE_ONLY_LOCAL_TEST_KEY"

MAX_BODY = 16 * 1024 * 1024

# What a service answers before the egress checks of a launch have passed.
HELD = "service_held"


class HarnessRefusal(Exception):
    """Fail-closed refusal. Codes are fixed strings and never carry values."""

    def __init__(self, *codes):
        self.codes = [str(code) for code in codes]
        super().__init__("; ".join(self.codes))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    data = value if isinstance(value, bytes) else canonical(value).encode()
    return hashlib.sha256(data).hexdigest()


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _no_constant(_name):
    raise ValueError("non-finite number")


def _finite(text):
    value = float(text)
    if not math.isfinite(value):
        # A literal such as 1e999.
        raise ValueError("non-finite number")
    return value


def strict_json(data):
    """Parse one JSON document. Duplicate keys, non-finite numbers and deep nesting are errors."""
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8")
    try:
        return json.loads(
            data, object_pairs_hook=_no_duplicates, parse_constant=_no_constant,
            parse_float=_finite,
        )
    except RecursionError:
        raise ValueError("nesting too deep") from None


class Ledger:
    """Hash-chained JSON lines file, opened append-only and kept outside the box.

    O_APPEND and the hash chain make edits evident. They do not stop the host
    user who owns the file from replacing it.

    After one failed write nobody knows what the file holds, so no later entry is taken.
    """

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._previous = "0" * 64
        self._sequence = 0
        self._failed = False
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND
        self._fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)

    def append(self, kind, **fields):
        with self._lock:
            if self._failed:
                raise HarnessRefusal("ledger_write_failed_before")
            entry = {
                "seq": self._sequence,
                "kind": kind,
                "fields": fields,
                "previous_hash": self._previous,
            }
            entry["entry_hash"] = digest(entry)
            line = (canonical(entry) + "\n").encode()
            self._failed = True
            if os.write(self._fd, line) != len(line):
                raise HarnessRefusal("ledger_short_write")
            os.fsync(self._fd)
            self._failed = False
            self._previous = entry["entry_hash"]
            self._sequence += 1
            return entry

    def close(self):
        with self._lock:
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1

    def entries(self):
        return read_ledger(self.path)


def read_ledger(path):
    """Read a ledger and verify its chain. Raises on any gap or edit."""
    previous = "0" * 64
    out = []
    with open(path, "rb") as handle:
        for index, line in enumerate(handle):
            entry = strict_json(line)
            claimed = entry.pop("entry_hash")
            if (
                entry["seq"] != index
                or entry["previous_hash"] != previous
                or digest(entry) != claimed
            ):
                raise HarnessRefusal("ledger_chain_broken")
            previous = claimed
            entry["entry_hash"] = claimed
            out.append(entry)
    return out


# --------------------------------------------------------------------------
# Files that a worker could have replaced
# --------------------------------------------------------------------------


def open_directory(root, name=""):
    """Open a directory below root one component at a time, never through a link."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    handle = os.open(root, flags)
    try:
        for part in [p for p in name.split("/") if p]:
            if part in (".", ".."):
                raise HarnessRefusal("path_not_beneath_root")
            inner = os.open(part, flags, dir_fd=handle)
            os.close(handle)
            handle = inner
    except BaseException:
        os.close(handle)
        raise
    return handle


def read_descriptor(handle, limit):
    """Read a regular file that was opened without following links, up to limit bytes."""
    if not stat.S_ISREG(os.fstat(handle).st_mode):
        raise HarnessRefusal("not_a_regular_file")
    # Joined once at the end: adding to bytes copies everything read so far each time.
    chunks, size = [], 0
    while size <= limit:
        chunk = os.read(handle, min(1 << 20, limit + 1 - size))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        size += len(chunk)
    raise HarnessRefusal("file_over_read_limit")


def read_beneath(root, name, limit=4 * 1024 * 1024):
    """Read a file from a directory the worker can write to. None when it is absent."""
    folder, _, leaf = name.rpartition("/")
    try:
        parent = open_directory(root, folder)
        try:
            handle = os.open(
                leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=parent,
            )
        finally:
            os.close(parent)
    except FileNotFoundError:
        return None
    except OSError:
        raise HarnessRefusal("path_not_readable_without_links") from None
    try:
        return read_descriptor(handle, limit)
    finally:
        os.close(handle)


def replace_beneath(root, name, data):
    """Write a new file and move it into place, so nothing planted there is followed."""
    folder, _, leaf = name.rpartition("/")
    staged = ".harness-%s" % secrets.token_hex(8)
    parent = open_directory(root, folder)
    try:
        handle = os.open(
            staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=parent,
        )
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.replace(staged, leaf, src_dir_fd=parent, dst_dir_fd=parent)
    finally:
        os.close(parent)


def tree_manifest(root, names=("",), entries=20000, file_bytes=256 * 1024 * 1024):
    """Type, mode and digest of everything below root/name. Links are listed, not followed."""
    out = {}
    for name in names:
        top = open_directory(root, name)
        try:
            for folder, folders, files, handle in os.fwalk(".", dir_fd=top):
                for item in sorted(folders + files):
                    path = os.path.normpath(os.path.join(name, folder, item))
                    out[path] = _manifest_entry(item, handle, file_bytes)
                    if len(out) > entries:
                        raise HarnessRefusal("tree_too_large")
        finally:
            os.close(top)
    return out


def tree_entry(folder, name, limit=1 << 30):
    """The manifest entry of one item in a directory."""
    handle = open_directory(folder)
    try:
        return _manifest_entry(name, handle, limit)
    finally:
        os.close(handle)


def _manifest_entry(item, folder, limit):
    info = os.stat(item, dir_fd=folder, follow_symlinks=False)
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISDIR(info.st_mode):
        return ["dir", mode]
    if stat.S_ISLNK(info.st_mode):
        return ["link", os.readlink(item, dir_fd=folder)]
    if not stat.S_ISREG(info.st_mode):
        return ["other", info.st_mode]
    handle = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=folder)
    try:
        return ["file", mode, digest(read_descriptor(handle, limit))]
    finally:
        os.close(handle)


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = False
    # A full Unix backlog refuses at once, so leave room for bursts.
    request_queue_size = 128


class _TcpServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = False


class Service:
    """One HTTP service on a private Unix socket, or on 127.0.0.1 for unit tests.

    mixin is a class that changes how the server accepts connections.
    """

    def __init__(self, handler, unix_path=None, mixin=None):
        def server(base):
            return type("Server", (mixin, base), {}) if mixin else base

        if unix_path is not None:
            self._server = server(_UnixServer)(unix_path, handler)
            os.chmod(unix_path, stat.S_IRUSR | stat.S_IWUSR)
            self.endpoint = ("unix", unix_path)
        else:
            self._server = server(_TcpServer)(("127.0.0.1", 0), handler)
            self.endpoint = ("tcp", self._server.server_address[1])
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self._server.serve_forever(poll_interval=0.05)

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(5)


class QuietHandler(http.server.BaseHTTPRequestHandler):
    """Base handler: HTTP/1.1, bounded bodies, no request logging to stderr."""

    protocol_version = "HTTP/1.1"
    server_version = "harness"
    sys_version = ""
    timeout = 30

    def log_message(self, format, *args):  # noqa: A002
        return

    def address_string(self):
        return "local"

    def refuse_while_held(self, service):
        """Answer 503 and return True until the launch gate has released the service."""
        if not service.held:
            return False
        self.read_body()
        self.reply(503, {"error": {"type": "harness", "reason": HELD}}, close=True)
        return True

    def read_body(self):
        """Return the body, or None when its framing is ambiguous or too large."""
        lengths = self.headers.get_all("Content-Length") or []
        encodings = self.headers.get_all("Transfer-Encoding") or []
        if encodings:
            if lengths or [e.strip().lower() for e in encodings] != ["chunked"]:
                return None
            return self._read_chunked()
        if not lengths:
            return b""
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
            return None
        size = int(lengths[0])
        if size > MAX_BODY:
            return None
        body = self.rfile.read(size)
        return body if len(body) == size else None

    def _read_chunked(self):
        body = b""
        while True:
            line = self.rfile.readline(64)
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                return None
            if size < 0 or len(body) + size > MAX_BODY:
                return None
            if size == 0:
                while self.rfile.readline(8192) not in (b"\r\n", b"\n", b""):
                    pass
                return body
            chunk = self.rfile.read(size)
            if len(chunk) != size or self.rfile.readline(4) not in (b"\r\n", b"\n"):
                return None
            body += chunk

    def reply(self, status, body, content_type="application/json", close=False):
        if not isinstance(body, bytes):
            body = canonical(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def dial(endpoint, timeout=10):
    """Connect to a harness endpoint. Only Unix sockets and 127.0.0.1 exist."""
    kind, where = endpoint
    if kind == "unix":
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        address = where
    elif kind == "tcp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        address = ("127.0.0.1", int(where))
    else:
        raise HarnessRefusal("endpoint_kind_refused")
    sock.settimeout(timeout)
    try:
        sock.connect(address)
    except BaseException:
        sock.close()
        raise
    return sock


def http_call(endpoint, method, target, headers=None, body=None, timeout=10):
    """Send one HTTP request to a harness endpoint. Returns status, headers, body."""
    connection = http.client.HTTPConnection("127.0.0.1", timeout=timeout)
    connection.sock = dial(endpoint, timeout)
    try:
        connection.putrequest(
            method, target, skip_host=True, skip_accept_encoding=True
        )
        headers = dict(headers or {})
        headers.setdefault("Host", MODEL_AUTHORITY)
        headers.setdefault("Connection", "close")
        if body is not None:
            headers.setdefault("Content-Length", str(len(body)))
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read(MAX_BODY)
    finally:
        connection.close()
