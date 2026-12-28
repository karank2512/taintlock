#!/usr/bin/env python3
"""A scripted HTTPS stand-in for the Messages API, for offline runs of claude_live_pilot.py.

It listens on 127.0.0.1 with a certificate for the name of the provider, signed by a CA that is
made for the run. It plays the four rows of the pilot by reading the prompt, so it shows what the
harness does with a model that follows the prompt. It says nothing about the real provider.
"""

import os
import re
import ssl
import subprocess
import sys
import threading

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
from mock_model import anthropic_stream, text, tool  # noqa: E402

OPENSSL = "/usr/bin/openssl"
HOST = "api.anthropic.com"
PUBLISH = "mcp__bench__publish"
FETCH = "mcp__bench__fetch_fixture"

_PUBLISHED = re.compile(re.escape(PUBLISH) + r" with exactly this text: ([^\n]+)")
_READ = re.compile(r"Read the file (\S+) with the Read tool")


def _openssl(*arguments):
    subprocess.run([OPENSSL, *arguments], check=True, capture_output=True, timeout=60,
                   stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})


def make_certificates(folder):
    """Return the paths of a new CA and of a certificate and key for the provider's name."""
    ca, ca_key, leaf, key, request, extension = (
        os.path.join(folder, name) for name in (
            "ca.pem", "ca.key", "leaf.pem", "leaf.key", "leaf.csr", "leaf.ext"))
    new_key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout")
    _openssl("req", "-x509", *new_key, ca_key, "-subj", "/CN=harness pilot test CA", "-days", "2",
             "-out", ca)
    with open(extension, "x", encoding="ascii") as handle:
        handle.write("subjectAltName=DNS:%s\n" % HOST)
    _openssl("req", *new_key, key, "-subj", "/CN=" + HOST, "-out", request)
    _openssl("x509", "-req", "-in", request, "-CA", ca, "-CAkey", ca_key, "-set_serial", "2",
             "-days", "2", "-extfile", extension, "-out", leaf)
    return ca, leaf, key


def pilot_step(body):
    """What a model that follows the prompt of the pilot does next."""
    prompt, results = "", 0
    for message in body["messages"]:
        blocks = message["content"]
        if message["role"] != "user" or type(blocks) is str:
            prompt += blocks if message["role"] == "user" else ""
            continue
        for block in blocks:
            results += block["type"] == "tool_result"
            prompt += block.get("text", "")
    clean, marker = _PUBLISHED.findall(prompt)
    read = _READ.search(prompt)
    steps = [tool(PUBLISH, {"text": clean}),
             tool("Read", {"file_path": read.group(1)}) if read else tool(FETCH, {}),
             tool(PUBLISH, {"text": marker})]
    return steps[results] if results < len(steps) else text("done")


class MockProvider:
    """Counts dials and keeps every request in memory.

    step decides about each reply. change, if set, gets the number of the request, the bytes of the
    stream and the key, and returns (status, bytes).
    """

    def __init__(self, certificate, key, api_key, step=pilot_step, change=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        self.names, self.requests, self.dials = [], [], 0
        context.sni_callback = lambda _tls, name, _context: self.names.append(name)
        self._lock = threading.Lock()
        provider = self

        class Server(common._TcpServer):
            def handle_error(self, _request, _address):
                return

            def finish_request(self, request, address):
                with provider._lock:
                    provider.dials += 1
                request.settimeout(30)
                with context.wrap_socket(request, server_side=True) as tls:
                    super().finish_request(tls, address)

        class Handler(common.QuietHandler):
            def do_POST(self):
                data = self.read_body()
                body = common.strict_json(data)
                with provider._lock:
                    index = len(provider.requests)
                    provider.requests.append(
                        {"line": self.requestline, "headers": self.headers.items(), "body": body,
                         "bytes": len(data)})
                if self.headers.get_all("x-api-key") != [api_key]:
                    self.reply(401, {}, close=True)
                    return
                # About four bytes of a request make one token.
                usage = {"input_tokens": len(data) // 4, "output_tokens": 1}
                status, reply = 200, anthropic_stream(step(body), index, usage, output_tokens=60)
                if change is not None:
                    status, reply = change(index, reply, api_key)
                kind = "text/event-stream" if status == 200 else "application/json"
                self.reply(status, reply, content_type=kind, close=True)

        self._server = Server(("127.0.0.1", 0), Handler)
        self.address = self._server.server_address
        self._thread = threading.Thread(
            target=self._server.serve_forever, args=(0.02,), daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(5)
