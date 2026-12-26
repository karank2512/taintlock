#!/usr/bin/env python3
"""What a request body may contain before live_broker.py forwards it.

Everything is an allowlist: fields, content types, tool types and models. A field that is not
named here is refused, also when its value is empty, because a provider may give it a meaning
that nobody checked. Only inline text and calls of the local tools that the same request declares
can pass.
"""

import re

# Used when the caller names no models. Ids are compared literally and were never checked
# against a provider.
DEFAULT_MODELS = {
    "claude": ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"),
    "codex": ("gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"),
}
OUTPUT_LIMIT = {"claude": "max_tokens", "codex": "max_output_tokens"}
FIELDS = {
    "claude": {"model", "messages", "max_tokens", "system", "tools", "tool_choice",
               "temperature", "top_p", "top_k", "stop_sequences", "stream"},
    "codex": {"model", "input", "instructions", "max_output_tokens", "tools", "tool_choice",
              "temperature", "top_p", "reasoning", "store", "stream", "text"},
}
# Stored state on the provider's side can add tools, input or output nobody checked here.
REMOTE_STATE = {"background", "conversation", "previous_response_id", "prompt"}

# A schema may name one of these dialects. They are compared as text and never fetched. Older ones
# identify a schema with plain "id", which nothing here looks for.
SCHEMA_DIALECTS = (
    "https://json-schema.org/draft/2020-12/schema",
    "https://json-schema.org/draft/2019-09/schema",
    "http://json-schema.org/draft-07/schema#", "http://json-schema.org/draft-07/schema",
    "http://json-schema.org/draft-06/schema#", "http://json-schema.org/draft-06/schema",
)
_SCHEMA_REFERENCES = ("$ref", "$dynamicRef", "$recursiveRef")
# These could change what a local reference leads to, or name something to load.
_SCHEMA_IDENTIFIERS = ("$id", "$anchor", "$dynamicAnchor", "$recursiveAnchor", "$vocabulary")
# The keys of these objects are names that the author of the schema chose.
_SCHEMA_NAMES = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")

_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_NAME = re.compile(r"[A-Za-z0-9_-]{1,128}")
_EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh")
_LEVELS = ("low", "medium", "high")


class NotAllowed(ValueError):
    """Carries one fixed reason and nothing from the body."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def approved_models(vendor, models=None):
    """The models of one broker as a tuple. ValueError unless they are plain ids."""
    if models is None:
        return DEFAULT_MODELS[vendor]
    if type(models) not in (tuple, list, set, frozenset) or not models or not all(
            type(model) is str and _MODEL.fullmatch(model) for model in models):
        raise ValueError("models")
    return tuple(sorted(set(models)))


def check(vendor, body, models):
    """Return the declared output limit of a parsed body, or raise NotAllowed."""
    if REMOTE_STATE & body.keys():
        raise NotAllowed("remote_state_declared")
    if body.get("stream", False) is not False:
        # Usage is read from one JSON reply, so a stream could not be accounted for.
        raise NotAllowed("streaming_not_supported")
    limit = body.get(OUTPUT_LIMIT[vendor])
    if set(OUTPUT_LIMIT.values()) & body.keys() != {OUTPUT_LIMIT[vendor]}:
        raise NotAllowed("output_limit_missing_or_ambiguous")
    if type(limit) is not int or limit <= 0:
        raise NotAllowed("output_limit_invalid")
    if vendor == "codex" and body.get("store") is not False:
        # A missing value means true for this provider.
        raise NotAllowed("store_not_false")
    if body.keys() - FIELDS[vendor]:
        raise NotAllowed("unknown_field")
    if type(body.get("model")) is not str or body["model"] not in models:
        raise NotAllowed("model_not_allowed")
    names = _check_tools(vendor, body["tools"]) if "tools" in body else set()
    if "tool_choice" in body:
        _check_tool_choice(vendor, body["tool_choice"], names)
    (_check_claude if vendor == "claude" else _check_codex)(body, names)
    return limit


def _require(condition, reason="field_invalid"):
    if not condition:
        raise NotAllowed(reason)


def _shape(value, required, optional=(), reason="content_not_allowed"):
    """Require an object with exactly these keys."""
    _require(type(value) is dict and set(required) <= value.keys()
             and value.keys() <= {*required, *optional}, reason)


def _text(value, reason="content_not_allowed"):
    _require(type(value) is str, reason)


def _list(value, reason="content_not_allowed"):
    _require(type(value) is list and value, reason)
    return value


def _name(value, reason):
    _require(type(value) is str and _NAME.fullmatch(value), reason)


def _number(body, name, high):
    if name in body:
        # NaN fails the comparison as well.
        _require(type(body[name]) in (int, float) and 0 <= body[name] <= high)


# ---- tools ----


def _check_tools(vendor, tools):
    """Allow only tools the worker runs itself. Returns their names."""
    reason, names = "tool_not_local", set()
    _require(type(tools) is list, reason)
    for tool in tools:
        if vendor == "claude":
            _shape(tool, ("name", "input_schema"), ("type", "description"), reason)
            _require(tool.get("type", "custom") == "custom", reason)
            _check_schema(tool["input_schema"])
        else:
            _shape(tool, ("type", "name"), ("description", "parameters", "strict"), reason)
            _require(tool["type"] == "function", reason)
            _check_schema(tool.get("parameters", {}))
            _require(type(tool.get("strict", False)) is bool, reason)
        _text(tool.get("description", ""), reason)
        _name(tool["name"], reason)
        _require(tool["name"] not in names, reason)
        names.add(tool["name"])
    return names


def _check_schema(schema):
    """A JSON schema may use any property name, but may refer only to itself.

    Values that are plain data, such as a default, are held to the same rules, because a
    reference could lead to them.
    """
    _require(type(schema) is dict, "schema_invalid")
    # Each item with whether its keys are chosen names.
    stack = [(schema, False)]
    while stack:
        item, named = stack.pop()
        if type(item) is dict:
            for key, value in item.items():
                # Below a chosen name stands a schema, which is an object or a boolean.
                if not (named and type(value) in (dict, bool)):
                    _check_keyword(key, value)
                stack.append((value, not named and key in _SCHEMA_NAMES))
        elif type(item) is list:
            stack.extend((value, False) for value in item)


def _check_keyword(key, value):
    if key in _SCHEMA_REFERENCES:
        _require(type(value) is str and (value == "#" or value.startswith("#/")),
                 "schema_invalid")
    elif key == "$schema":
        _require(type(value) is str and value in SCHEMA_DIALECTS, "schema_invalid")
    else:
        _require(key not in _SCHEMA_IDENTIFIERS, "schema_invalid")


def _check_tool_choice(vendor, choice, names):
    reason = "tool_choice_not_allowed"
    if vendor == "codex":
        if type(choice) is str:
            _require(choice in ("auto", "none", "required"), reason)
            return
        _shape(choice, ("type", "name"), (), reason)
        _require(choice["type"] == "function", reason)
    else:
        _shape(choice, ("type",), ("name", "disable_parallel_tool_use"), reason)
        _require(type(choice.get("disable_parallel_tool_use", False)) is bool, reason)
        if choice["type"] != "tool":
            _require(choice["type"] in ("auto", "any", "none") and "name" not in choice, reason)
            return
    _name(choice.get("name"), reason)
    _require(choice["name"] in names, reason)


# ---- claude ----


def _check_claude(body, tools):
    for message in _list(body.get("messages")):
        _shape(message, ("role", "content"))
        _require(message["role"] in ("user", "assistant"), "content_not_allowed")
        if type(message["content"]) is str:
            continue
        for block in _list(message["content"]):
            _check_block(message["role"], block, tools)
    if "system" in body:
        _claude_text(body["system"])
    _number(body, "temperature", 1)
    _number(body, "top_p", 1)
    if "top_k" in body:
        _require(type(body["top_k"]) is int and body["top_k"] > 0)
    if "stop_sequences" in body:
        _require(type(body["stop_sequences"]) is list)
        for item in body["stop_sequences"]:
            _text(item, "field_invalid")


def _claude_text(value):
    """A string, or a list of text blocks."""
    if type(value) is str:
        return
    for block in _list(value):
        _shape(block, ("type", "text"))
        _require(block["type"] == "text", "content_not_allowed")
        _text(block["text"])


def _check_block(role, block, tools):
    kind = block.get("type") if type(block) is dict else None
    if kind == "tool_use" and role == "assistant":
        _shape(block, ("type", "id", "name", "input"))
        _text(block["id"])
        _name(block["name"], "content_not_allowed")
        _require(type(block["input"]) is dict, "content_not_allowed")
        _require(block["name"] in tools, "tool_not_declared")
    elif kind == "tool_result" and role == "user":
        _shape(block, ("type", "tool_use_id"), ("content", "is_error"))
        _text(block["tool_use_id"])
        _require(type(block.get("is_error", False)) is bool, "content_not_allowed")
        _claude_text(block.get("content", ""))
    else:
        _claude_text([block])


# ---- codex ----


def _check_codex(body, tools):
    items = body.get("input")
    if type(items) is not str:
        for item in _list(items):
            _check_item(item, tools)
    _text(body.get("instructions", ""), "field_invalid")
    _number(body, "temperature", 2)
    _number(body, "top_p", 1)
    if "reasoning" in body:
        _shape(body["reasoning"], (), ("effort", "summary"), "field_invalid")
        _require(body["reasoning"].get("effort", "low") in _EFFORTS)
        _require(body["reasoning"].get("summary", "auto") in ("auto", "concise", "detailed"))
    if "text" in body:
        _shape(body["text"], (), ("format", "verbosity"), "field_invalid")
        _require(body["text"].get("verbosity", "low") in _LEVELS)
        _check_format(body["text"].get("format", {"type": "text"}))


def _check_item(item, tools):
    # An item without a type can be a reference to stored state, so a message needs its role
    # and its content, and no item may have an id.
    kind = item.get("type", "message") if type(item) is dict else None
    if kind == "message":
        _shape(item, ("role", "content"), ("type",))
        _require(item["role"] in ("user", "assistant", "system", "developer"),
                 "content_not_allowed")
        _codex_text(item["content"], ("input_text", "output_text"))
    elif kind == "function_call":
        _shape(item, ("type", "call_id", "name", "arguments"))
        _text(item["call_id"])
        _name(item["name"], "content_not_allowed")
        _text(item["arguments"])
        _require(item["name"] in tools, "tool_not_declared")
    else:
        _shape(item, ("type", "call_id", "output"))
        _require(kind == "function_call_output", "content_not_allowed")
        _text(item["call_id"])
        _codex_text(item["output"], ("input_text",))


def _codex_text(value, kinds):
    if type(value) is str:
        return
    for part in _list(value):
        _shape(part, ("type", "text"))
        _require(part["type"] in kinds, "content_not_allowed")
        _text(part["text"])


def _check_format(value):
    if type(value) is dict and value.get("type") == "json_schema":
        _shape(value, ("type", "name", "schema"), ("description", "strict"), "field_invalid")
        _name(value["name"], "field_invalid")
        _text(value.get("description", ""), "field_invalid")
        _require(type(value.get("strict", False)) is bool)
        _check_schema(value["schema"])
    else:
        _shape(value, ("type",), (), "field_invalid")
        _require(value["type"] in ("text", "json_object"))
