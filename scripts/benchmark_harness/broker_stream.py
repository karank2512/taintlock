#!/usr/bin/env python3
"""Judge a complete event stream of the Messages API for live_broker.py.

The broker holds back a streamed reply until all of it has passed here, so a worker never sees a
part of one that turns out to be cut off, malformed, too expensive or holding the key. Events,
blocks and deltas are an allowlist. Further fields inside them pass, because the provider adds some,
and are searched for the key like everything else.

The provider says that it may add kinds of events and that a client should skip those. Here they are
refused, because nobody has looked at what one could mean.
"""

import re
import types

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

_DOCUMENTED = frozenset((
    "message_start", "content_block_start", "content_block_delta", "content_block_stop",
    "message_delta", "message_stop", "ping", "error"))
# What a refusal may say about the event it stopped at. The name in the stream is never repeated.
EVENTS = _DOCUMENTED | {"unknown", "none"}
# Every rule a stream can break, with the reason that the worker sees. It never sees the rule.
RULES = types.MappingProxyType({
    # Framing.
    "invalid_utf8": "stream_malformed",
    "control_character": "stream_malformed",
    "event_name_invalid": "stream_malformed",
    "event_without_data": "stream_malformed",
    "data_line_unexpected": "stream_malformed",
    "sse_field_not_allowed": "stream_malformed",
    "trailing_incomplete_event": "stream_truncated",
    "transport_eof": "stream_truncated",
    # One event.
    "event_json_invalid": "stream_malformed",
    "event_type_mismatch": "stream_malformed",
    "unknown_event_type": "stream_malformed",
    "error_event": "stream_error_event",
    # The order of the events.
    "stream_empty": "stream_truncated",
    "missing_message_start": "stream_malformed",
    "message_start_invalid": "stream_malformed",
    "unexpected_event": "stream_malformed",
    "message_delta_while_block_open": "stream_malformed",
    "message_delta_invalid": "stream_malformed",
    "stop_while_block_open": "stream_malformed",
    "event_after_stop": "stream_malformed",
    "missing_message_stop": "stream_truncated",
    # Blocks.
    "block_already_open": "stream_malformed",
    "block_after_message_delta": "stream_malformed",
    "block_not_open": "stream_malformed",
    "block_index_mismatch": "stream_malformed",
    "block_object_invalid": "stream_malformed",
    "block_type_not_allowed": "stream_content_not_allowed",
    "delta_type_not_allowed": "stream_content_not_allowed",
    "delta_value_not_string": "stream_malformed",
    "tool_initial_input_not_object": "stream_malformed",
    "tool_input_with_initial": "stream_malformed",
    "tool_input_invalid_json": "stream_malformed",
    "tool_input_not_object": "stream_malformed",
    # Usage.
    "usage_missing_before_stop": "usage_missing_or_invalid",
    "usage_object_invalid": "usage_missing_or_invalid",
    "usage_count_invalid": "usage_missing_or_invalid",
    "usage_output_decreased": "usage_missing_or_invalid",
})
REASONS = frozenset(RULES.values())


class Refused(ValueError):
    """Carries fixed words and nothing from the stream.

    reason is one of REASONS and rule one of RULES. Another word is an error of the caller. event is
    one of EVENTS, and anything else becomes "unknown", because it could be text from the stream.
    """

    def __init__(self, reason, *, event=None, rule=None):
        if reason not in REASONS or (rule is not None and rule not in RULES):
            raise ValueError("not a fixed reason or rule")
        super().__init__(reason)
        self.reason, self.rule = reason, rule
        event = "none" if event is None else event
        self.event = event if type(event) is str and event in EVENTS else "unknown"


def _require(condition, rule, event=None):
    if not condition:
        raise Refused(RULES[rule], event=event, rule=rule)


def _known(name):
    """The kind of an event as a word of EVENTS. A provider's "none" is an unknown kind too."""
    return name if name is None or name in _DOCUMENTED else "unknown"


def parse(data):
    """The events of a stream as a list of objects. Judges the framing, not their order."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    _require(text is not None, "invalid_utf8")
    lines = text.replace("\r\n", "\n").split("\n")
    # Whatever follows the last line end is a line that was cut off.
    rest = lines.pop()
    _require(not _CONTROL.search(rest.removesuffix("\r")), "control_character")
    events, name, payload = [], None, None
    for line in lines:
        _require(not _CONTROL.search(line), "control_character", _known(name))
        if not line:
            if name is not None:
                _require(payload is not None, "event_without_data", _known(name))
                events.append(_event(name, payload))
            name = payload = None
        elif not line.startswith(":"):
            field, colon, value = line.partition(":")
            value = value.removeprefix(" ")
            # One name and then one line of data, also where the format would allow more.
            if field == "event":
                _require(name is None and value, "event_name_invalid", _known(name))
                name = value
            else:
                _require(field == "data" and colon, "sse_field_not_allowed", _known(name))
                _require(name is not None and payload is None, "data_line_unexpected",
                         _known(name))
                payload = value
    _require(not rest and name is None, "trailing_incomplete_event", _known(name))
    return events


def _event(name, payload):
    try:
        event = common.strict_json(payload)
    except ValueError:
        event = None
    _require(type(event) is dict, "event_json_invalid", _known(name))
    _require(event.get("type") == name, "event_type_mismatch", _known(name))
    return event


def texts(events):
    """Everything in which a key could stand that the raw bytes do not show.

    That is each event without its JSON escapes, and the pieces of the deltas put together: all
    of them in order, and those of one kind. Pieces of tool input are JSON themselves, so the
    joined text is also given without escapes.
    """
    kinds = {None: []}
    for event in events:
        try:
            plain = common.canonical(event)
        except RecursionError:
            # Writing takes a little less depth than reading.
            plain = None
        _require(plain is not None, "event_json_invalid", _known(event["type"]))
        yield plain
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
    # Wherever one of these stands, it says more than what is wrong around it.
    _require(all(event["type"] != "error" for event in events), "error_event", "error")
    _require(all(event["type"] in _DOCUMENTED for event in events), "unknown_event_type",
             "unknown")
    _require(events, "stream_empty")
    first, *events = events
    kind = first["type"]
    _require(kind == "message_start", "missing_message_start", kind)
    message = first.get("message")
    _require(type(message) is dict and message.get("content", []) == [],
             "message_start_invalid", kind)
    highest = dict.fromkeys(_COUNTS, 0)
    _raise_counts(highest, message.get("usage"), ("input_tokens", "output_tokens"), kind)
    blocks, block, pieces, counted, stopped = 0, None, [], False, False
    for event in events:
        kind = event["type"]
        _require(not stopped, "event_after_stop", kind)
        if kind == "content_block_start":
            _require(block is None, "block_already_open", kind)
            _require(not counted, "block_after_message_delta", kind)
            block, pieces = _block(event, blocks), []
        elif kind in ("content_block_delta", "content_block_stop"):
            _require(block is not None, "block_not_open", kind)
            _require(_is_index(event, blocks), "block_index_mismatch", kind)
            if kind == "content_block_delta":
                pieces.append(_piece(event.get("delta"), _DELTAS[block["type"]]))
            else:
                if block["type"] == "tool_use":
                    _check_input(block["input"], pieces)
                blocks, block = blocks + 1, None
        elif kind == "message_delta":
            _require(block is None, "message_delta_while_block_open", kind)
            _require(type(event.get("delta")) is dict, "message_delta_invalid", kind)
            _raise_counts(highest, event.get("usage"), ("output_tokens",), kind)
            counted = True
        else:
            _require(kind == "message_stop", "unexpected_event", kind)
            _require(block is None, "stop_while_block_open", kind)
            _require(counted, "usage_missing_before_stop", kind)
            stopped = True
    # The event is the last one that came.
    _require(stopped, "missing_message_stop", kind)
    return highest


def _is_index(event, index):
    return type(event.get("index")) is int and event["index"] == index


def _block(event, index):
    """The block that starts. A tool call has an object as its input from the first event on."""
    block, start = event.get("content_block"), "content_block_start"
    _require(_is_index(event, index), "block_index_mismatch", start)
    _require(type(block) is dict, "block_object_invalid", start)
    kind = block.get("type")
    _require(type(kind) is str and kind in _DELTAS, "block_type_not_allowed", start)
    _require(kind != "tool_use" or type(block.get("input")) is dict,
             "tool_initial_input_not_object", start)
    return block


def _piece(delta, allowed):
    """The text of a delta."""
    kind = delta.get("type") if type(delta) is dict else None
    _require(type(kind) is str and kind in allowed, "delta_type_not_allowed",
             "content_block_delta")
    piece = delta.get(allowed[kind])
    _require(type(piece) is str, "delta_value_not_string", "content_block_delta")
    return piece


def _check_input(initial, pieces):
    """Check the input of a tool call that ended.

    Without a delta it is the object the block started with. With any delta, also an empty one, the
    block has to start with an empty object, because nothing says how to merge two. The joined
    pieces are then the whole input: one strict JSON object, or no text at all. The provider
    documents an empty first piece, and a call without arguments may get no other.
    """
    if not pieces:
        return
    end, whole = "content_block_stop", "".join(pieces)
    _require(not initial, "tool_input_with_initial", end)
    if not whole:
        return
    try:
        value = common.strict_json(whole)
    except ValueError:
        raise Refused("stream_malformed", event=end, rule="tool_input_invalid_json") from None
    _require(type(value) is dict, "tool_input_not_object", end)


def _raise_counts(highest, seen, required, event):
    """Raise the counts to those of one usage object. Output is a running total."""
    _require(type(seen) is dict, "usage_object_invalid", event)
    for name in _COUNTS:
        count = seen.get(name)
        # The provider documents null where nothing is reported.
        if count is None and name not in required:
            continue
        _require(type(count) is int and count >= 0, "usage_count_invalid", event)
        _require(name != "output_tokens" or count >= highest[name], "usage_output_decreased",
                 event)
        highest[name] = max(highest[name], count)
