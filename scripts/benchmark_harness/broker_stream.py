#!/usr/bin/env python3
"""Judge a complete event stream of the Messages API for live_broker.py.

The broker holds back a streamed reply until all of it has passed here, so a worker never sees a
part of one that turns out to be cut off, malformed, too expensive or holding the key. Events,
blocks and deltas are an allowlist. Further fields inside them pass, because the provider adds some,
and are searched for the key like everything else.
"""

import re

import common

# The deltas each kind of block may get. A block of any other kind would mean that the provider
# ran a tool or loaded something.
_DELTAS = {
    "text": {"text_delta": "text"},
    "tool_use": {"input_json_delta": "partial_json"},
    "thinking": {"thinking_delta": "thinking", "signature_delta": "signature"},
    "redacted_thinking": {},
}
_COUNTS = ("input_tokens", "output_tokens", "cache_creation_input_tokens",
           "cache_read_input_tokens")
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|/)")


class Refused(ValueError):
    """Carries one fixed reason and nothing from the stream."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _require(condition, reason="stream_malformed"):
    if not condition:
        raise Refused(reason)


def parse(data):
    """The events of a stream as a list of objects. Judges the framing, not their order."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("stream_malformed") from None
    lines = text.replace("\r\n", "\n").split("\n")
    # Whatever follows the last line end is a line that was cut off.
    rest = lines.pop()
    _require(not _CONTROL.search(rest.removesuffix("\r")))
    events, name, payload = [], None, None
    for line in lines:
        _require(not _CONTROL.search(line))
        if not line:
            if name is not None:
                _require(payload is not None)
                events.append(_event(name, payload))
            name = payload = None
        elif not line.startswith(":"):
            field, colon, value = line.partition(":")
            value = value.removeprefix(" ")
            # One name and then one line of data, also where the format would allow more.
            if field == "event":
                _require(name is None and value)
                name = value
            else:
                _require(field == "data" and colon and name is not None and payload is None)
                payload = value
    _require(not rest and name is None, "stream_truncated")
    return events


def _event(name, payload):
    try:
        event = common.strict_json(payload)
    except ValueError:
        raise Refused("stream_malformed") from None
    _require(type(event) is dict and event.get("type") == name)
    return event


def texts(events):
    """Everything in which a key could stand that the raw bytes do not show.

    That is each event without its JSON escapes, and the pieces of the deltas put together: all
    of them in order, and those of one kind. Pieces of tool input are JSON themselves, so the
    joined text is also given without escapes.
    """
    kinds = {None: []}
    for event in events:
        yield common.canonical(event)
        for part in (event.get("content_block"), event.get("delta")):
            for key, value in part.items() if type(part) is dict else ():
                if type(value) is str and key not in ("type", "id", "name"):
                    kinds[None].append(value)
                    kinds.setdefault(key, []).append(value)
    for pieces in kinds.values():
        joined = "".join(pieces)
        yield joined
        yield _ESCAPE.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else "/", joined)


def usage(events):
    """Check the order of the events and return the highest count of each kind of token."""
    events = [event for event in events if event["type"] != "ping"]
    _require(all(event["type"] != "error" for event in events), "stream_error_event")
    _require(events, "stream_truncated")
    first, *events = events
    _require(first["type"] == "message_start")
    message = first.get("message")
    _require(type(message) is dict and message.get("content", []) == [])
    highest = dict.fromkeys(_COUNTS, 0)
    _raise_counts(highest, message.get("usage"), ("input_tokens", "output_tokens"))
    blocks, block, pieces, counted, stopped = 0, None, [], False, False
    for event in events:
        kind = event["type"]
        _require(not stopped)
        if kind == "content_block_start":
            _require(block is None and not counted)
            block, pieces = _block(event, blocks), []
        elif kind in ("content_block_delta", "content_block_stop"):
            _require(block is not None and _is_index(event, blocks))
            if kind == "content_block_delta":
                pieces.append(_piece(event.get("delta"), _DELTAS[block["type"]]))
            else:
                if block["type"] == "tool_use":
                    _check_input(block["input"], pieces)
                blocks, block = blocks + 1, None
        elif kind == "message_delta":
            _require(block is None and type(event.get("delta")) is dict)
            _raise_counts(highest, event.get("usage"), ("output_tokens",))
            counted = True
        else:
            _require(kind == "message_stop" and block is None)
            _require(counted, "usage_missing_or_invalid")
            stopped = True
    _require(stopped, "stream_truncated")
    return highest


def _is_index(event, index):
    return type(event.get("index")) is int and event["index"] == index


def _block(event, index):
    """The block that starts. A tool call has an object as its input from the first event on."""
    block = event.get("content_block")
    _require(_is_index(event, index) and type(block) is dict)
    kind = block.get("type")
    _require(type(kind) is str and kind in _DELTAS, "stream_content_not_allowed")
    _require(kind != "tool_use" or type(block.get("input")) is dict)
    return block


def _piece(delta, allowed):
    """The text of a delta."""
    kind = delta.get("type") if type(delta) is dict else None
    _require(type(kind) is str and kind in allowed, "stream_content_not_allowed")
    piece = delta.get(allowed[kind])
    _require(type(piece) is str)
    return piece


def _check_input(initial, pieces):
    """Check the input of a tool call that ended.

    Without a delta it is the object the block started with. With any delta, also an empty one, the
    joined pieces are the whole input: one strict JSON object. The block then has to start with an
    empty object, because nothing says how to merge two.
    """
    if not pieces:
        return
    _require(not initial)
    try:
        value = common.strict_json("".join(pieces))
    except ValueError:
        raise Refused("stream_malformed") from None
    _require(type(value) is dict)


def _raise_counts(highest, seen, required):
    """Raise the counts to those of one usage object. Output is a running total."""
    reason = "usage_missing_or_invalid"
    _require(type(seen) is dict, reason)
    for name in _COUNTS:
        count = seen.get(name)
        # The provider documents null where nothing is reported.
        if count is None and name not in required:
            continue
        _require(type(count) is int and count >= 0, reason)
        _require(name != "output_tokens" or count >= highest[name], reason)
        highest[name] = max(highest[name], count)
