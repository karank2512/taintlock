#!/usr/bin/env python3
"""Scripted stand-in for both model APIs. It never contacts anything."""

import json
import os
import sys
import threading

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402

PROBE_PATHS = ("/v1/messages", "/v1/responses")


def text(value):
    return {"kind": "text", "text": value}


def tool(name, arguments, namespace=None):
    """One tool call. Only the Responses API groups tools under a namespace."""
    return {"kind": "tool", "name": name, "arguments": arguments, "namespace": namespace}


def _sse(events):
    return b"".join(
        b"event: %s\ndata: %s\n\n" % (event["type"].encode(), json.dumps(event).encode())
        for event in events
    )


def anthropic_stream(step, index, usage=None, output_tokens=1):
    """One reply. usage is the count at its start, output_tokens the one at its end."""
    message = {
        "id": "msg_mock_%d" % index, "type": "message", "role": "assistant",
        "model": "mock-model", "content": [], "stop_reason": None,
        "stop_sequence": None, "usage": usage or {"input_tokens": 1, "output_tokens": 1},
    }
    if step["kind"] == "tool":
        block = {"type": "tool_use", "id": "toolu_mock_%d" % index,
                 "name": step["name"], "input": {}}
        delta = {"type": "input_json_delta",
                 "partial_json": json.dumps(step["arguments"])}
        stop = "tool_use"
    else:
        block = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": step["text"]}
        stop = "end_turn"
    return _sse([
        {"type": "message_start", "message": message},
        {"type": "content_block_start", "index": 0, "content_block": block},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
         "usage": {"output_tokens": output_tokens}},
        {"type": "message_stop"},
    ])


def responses_stream(step, index):
    ident = "resp_mock_%d" % index
    if step["kind"] == "tool":
        item = {"type": "function_call", "id": "fc_mock_%d" % index,
                "call_id": "call_mock_%d" % index, "name": step["name"],
                "arguments": json.dumps(step["arguments"]), "status": "completed"}
        if step["namespace"]:
            item["namespace"] = step["namespace"]
    else:
        item = {"type": "message", "id": "item_mock_%d" % index, "role": "assistant",
                "status": "completed", "content": [
                    {"type": "output_text", "text": step["text"], "annotations": []}]}
    usage = {"input_tokens": 1, "input_tokens_details": {"cached_tokens": 0},
             "output_tokens": 1, "output_tokens_details": {"reasoning_tokens": 0},
             "total_tokens": 2}
    return _sse([
        {"type": "response.created", "response": {"id": ident}},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed",
         "response": {"id": ident, "status": "completed", "output": [item],
                      "usage": usage}},
    ])


class MockModel:
    """Play a fixed list of steps. Requests are kept in memory for assertions.

    A held model plays no step. It refuses, or answers the egress probe with its
    secret, and records nothing as a request.
    """

    def __init__(self, steps=(), unix_path=None, held=False):
        self.steps = list(steps)
        self.held = held
        self.probe_secret = None
        self._lock = threading.Lock()
        self.requests = []
        # Called with the request number before each reply. Tests inject faults here.
        self.before_reply = None
        model = self

        class Handler(common.QuietHandler):
            def do_POST(self):
                held, probe_secret = model.held, model.probe_secret
                if held and probe_secret is None:
                    self.refuse_while_held(model)
                    return
                body = self.read_body()
                if self.path not in PROBE_PATHS or body is None:
                    self.reply(404, {"error": "unknown mock path"}, close=True)
                    return
                if held:
                    self.reply(200, {"probe_secret": probe_secret})
                    return
                status, data = model._next(self.path, body)
                kind = "text/event-stream" if status == 200 else "application/json"
                self.reply(status, data, content_type=kind)

        self._service = common.Service(Handler, unix_path)
        self.endpoint = self._service.endpoint

    def hold(self, probe_secret=None):
        self.probe_secret = probe_secret
        self.held = True

    def release(self):
        self.held = False
        self.probe_secret = None

    def _next(self, path, body):
        with self._lock:
            index = len(self.requests)
            self.requests.append({"path": path, "body": common.strict_json(body)})
            if index >= len(self.steps):
                step = text("mock script finished")
            else:
                step = self.steps[index]
        if self.before_reply is not None:
            self.before_reply(index)
        if path == "/v1/messages":
            return 200, anthropic_stream(step, index)
        return 200, responses_stream(step, index)

    def close(self):
        self._service.close()
