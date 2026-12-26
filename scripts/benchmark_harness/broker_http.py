#!/usr/bin/env python3
"""Strict HTTP/1.1 framing for live_broker.py, in both directions.

http.client and http.server repair or ignore many malformed messages. The broker decides on
what it reads here, so anything RFC 9112 calls invalid or ambiguous is refused instead.
"""

import re
import time

MAX_HEAD = 32 * 1024
MAX_FIELDS = 100

_REQUEST_LINE = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}) ([\x21-\x7e]{1,8192}) HTTP/1\.1")
# The reason may be empty, but not the space before it.
_STATUS_LINE = re.compile(rb"HTTP/1\.1 ([1-5][0-9]{2}) [\t\x20-\x7e\x80-\xff]*")
_FIELD_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# NUL, bare CR, bare LF and every other control character except the tab.
_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_LENGTH = re.compile(r"[0-9]{1,19}", re.ASCII)
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,16}")


class Malformed(ValueError):
    """The message breaks the framing rules."""


class BadRequestLine(Malformed):
    pass


class WrongType(Malformed):
    """A complete head announces a body of another type than the one asked for."""


class EndOfStream(Malformed):
    """The peer closed the connection before the message was complete."""


class TooLarge(Exception):
    """A size limit was reached before the message was complete."""


def left(deadline):
    """Seconds until deadline. TimeoutError when it has passed."""
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


class Stream:
    """Reads a socket until an absolute deadline or a byte limit, however slowly data arrives."""

    def __init__(self, sock, deadline, limit):
        self._sock, self._deadline, self._limit = sock, deadline, limit
        self._buffer = bytearray()

    @property
    def pending(self):
        """Bytes that arrived and were not asked for yet."""
        return len(self._buffer)

    def _fill(self):
        if self._limit <= 0:
            raise TooLarge
        self._sock.settimeout(left(self._deadline))
        data = self._sock.recv(min(65536, self._limit))
        if not data:
            raise EndOfStream
        self._limit -= len(data)
        self._buffer += data

    def started(self):
        """Wait for the first bytes. False when the peer left without sending any."""
        try:
            self._fill()
        except TimeoutError:
            # Not closed, only late. The next read reports it.
            return True
        except (OSError, EndOfStream):
            return False
        return True

    def until(self, mark, limit, overflow=TooLarge):
        """The bytes before mark, which is consumed. Both together have at most limit bytes."""
        start = 0
        while (end := self._buffer.find(mark, start, limit)) < 0:
            if len(self._buffer) >= limit:
                raise overflow
            start = max(0, len(self._buffer) - len(mark) + 1)
            self._fill()
        out = bytes(self._buffer[:end])
        del self._buffer[:end + len(mark)]
        return out

    def exactly(self, size):
        while len(self._buffer) < size:
            self._fill()
        out = bytes(self._buffer[:size])
        del self._buffer[:size]
        return out

    def body(self, size):
        """A body of a length that was checked. The limit of the head no longer applies."""
        self._limit = max(0, size - len(self._buffer))
        return self.exactly(size)


def _parse_head(head):
    """Split a head into its first line and a map of lower-case names to value lists.

    The values have no white space around them. The third result is the set of names with a value
    that had some at its end, for a caller that needs the exact text.
    """
    lines = head.split(b"\r\n")
    if len(lines) > MAX_FIELDS + 1 or any(_CONTROL.search(line) for line in lines[1:]):
        raise Malformed
    fields, padded = {}, set()
    for line in lines[1:]:
        # A folded line starts with white space, so it has no valid name either.
        name, colon, value = line.partition(b":")
        if not colon or not _FIELD_NAME.fullmatch(name):
            raise Malformed
        name = name.decode("ascii").lower()
        fields.setdefault(name, []).append(value.strip(b" \t").decode("latin-1"))
        if value.endswith((b" ", b"\t")):
            padded.add(name)
    return lines[0], fields, padded


def read_request(stream):
    """Read a request head.

    Returns the method, the raw target, the headers and the names of those that end in white space.
    """
    line, _, rest = stream.until(b"\r\n\r\n", MAX_HEAD).partition(b"\r\n")
    match = _REQUEST_LINE.fullmatch(line)
    if not match:
        raise BadRequestLine
    _, headers, padded = _parse_head(b"\r\n" + rest) if rest else (b"", {}, set())
    return match.group(1).decode("ascii"), match.group(2).decode("ascii"), headers, padded


def body_length(headers):
    """The declared body length. One Content-Length of plain digits is the only framing."""
    lengths = headers.get("content-length", [])
    if "transfer-encoding" in headers or len(lengths) != 1 or not _LENGTH.fullmatch(lengths[0]):
        raise Malformed
    return int(lengths[0])


def read_response(stream, limit, content_type=None):
    """Read a reply. Returns the status, and the body when the status is 200, else None.

    content_type is a pattern that the one Content-Type of a 200 reply has to match.
    """
    line, fields, _ = _parse_head(stream.until(b"\r\n\r\n", MAX_HEAD))
    match = _STATUS_LINE.fullmatch(line)
    if not match:
        raise Malformed
    status = int(match.group(1))
    if status != 200:
        # Never read, so no provider text can reach the worker or a log.
        return status, None
    if content_type is not None:
        kinds = fields.get("content-type", [])
        if len(kinds) != 1 or not content_type.fullmatch(kinds[0]):
            raise WrongType
    codings = fields.get("transfer-encoding")
    if codings is not None:
        if "content-length" in fields or [c.lower() for c in codings] != ["chunked"]:
            raise Malformed
        body = _read_chunks(stream, limit)
    else:
        size = body_length(fields)
        if size > limit:
            raise TooLarge
        body = stream.exactly(size)
    if stream.pending:
        raise Malformed
    return status, body


def _read_chunks(stream, limit):
    """Strict chunks: no extensions, no trailers, exact line ends and a complete last chunk."""
    body = bytearray()
    while True:
        line = stream.until(b"\r\n", 18, overflow=Malformed)
        if not _CHUNK_SIZE.fullmatch(line):
            raise Malformed
        size = int(line, 16)
        if len(body) + size > limit:
            raise TooLarge
        body += stream.exactly(size)
        if stream.exactly(2) != b"\r\n":
            raise Malformed
        if not size:
            return bytes(body)
