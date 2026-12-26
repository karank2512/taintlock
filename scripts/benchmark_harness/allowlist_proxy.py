#!/usr/bin/env python3
"""Allowlisting HTTP gateway for the benchmark box.

Offline policy: one scripted model endpoint on loopback. Every other request
gets 403 and a deny record before anything is resolved or dialled. This module
contains no resolver call and no TLS client.

The live ceilings are data that can be evaluated for review. Nothing here can
serve them: a live policy is refused even when an authorization is presented.
live_broker.py holds the TLS transport for them. It is locked to loopback, except for a claude
broker that passes every gate there.
"""

import dataclasses
import os
import re
import sys
import threading
from urllib.parse import parse_qsl, urlsplit

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402

# Listed for clear deny reasons. Anything not allowlisted is denied anyway.
BLOCKED_HOST_SUFFIXES = (
    "sentry.io",
    "statsig.com",
    "statsigapi.net",
    "featuregates.org",
    "ab.chatgpt.com",
    "datadoghq.com",
    "downloads.claude.ai",
    "storage.googleapis.com",
    "registry.npmjs.org",
    "formulae.brew.sh",
    "github.com",
    "api.github.com",
    "githubusercontent.com",
    "mcp-proxy.anthropic.com",
)

_WEB_TOOL = re.compile(r"^web[_-]?(search|fetch)", re.IGNORECASE)
_SERVER_TOOL_TYPES = re.compile(
    r"^(web[_-]?(search|fetch)|server_tool_use|mcp_toolset|mcp$|code_execution|"
    r"code_interpreter|computer|file_search|image_generation|url$|input_file$)",
    re.IGNORECASE,
)
_REMOTE_KEYS = {"mcp_servers", "server_url", "connector_id", "file_id", "container"}
_FORWARD_HEADERS = ("content-type", "accept", "anthropic-version", "anthropic-beta")


@dataclasses.dataclass(frozen=True)
class Route:
    host: str
    port: int
    method: str
    path: str
    queries: tuple = ("",)


@dataclasses.dataclass(frozen=True)
class Policy:
    name: str
    routes: tuple
    live: bool = False

    def sha256(self):
        return common.digest(dataclasses.asdict(self))


@dataclasses.dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def offline_policy(port=common.PORT_MODEL):
    return Policy(
        "offline",
        (
            Route("127.0.0.1", port, "POST", "/v1/messages", ("", "beta=true")),
            Route("127.0.0.1", port, "POST", "/v1/responses"),
        ),
    )


LIVE_CEILINGS = {
    "claude": Policy(
        "live-ceiling-claude",
        # The pinned CLI always adds this one query.
        (Route("api.anthropic.com", 443, "POST", "/v1/messages", ("", "beta=true")),),
        live=True,
    ),
    "codex": Policy(
        "live-ceiling-codex",
        (Route("api.openai.com", 443, "POST", "/v1/responses"),),
        live=True,
    ),
}


def require_servable(policy, broker_authorization=None):
    """Refuse every policy that names a non-loopback host."""
    if policy.live:
        if broker_authorization != policy.sha256():
            raise common.HarnessRefusal("live_egress_locked")
        raise common.HarnessRefusal("live_transport_not_shipped")
    for route in policy.routes:
        if route.host != "127.0.0.1":
            raise common.HarnessRefusal("non_loopback_route")


def split_authority(text, default_port):
    """Parse host:port strictly. Returns None when anything is ambiguous."""
    match = re.fullmatch(r"([A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?", text or "")
    if not match:
        return None
    port = int(match.group(2)) if match.group(2) else default_port
    if port is None or not 0 < port < 65536:
        return None
    return match.group(1).lower().rstrip("."), port


def find_forbidden_tool(value):
    """Return a reason when a request body declares a server-side or web tool."""
    stack = [(value, False)]
    while stack:
        item, in_tools = stack.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if key in _REMOTE_KEYS and child:
                    return "remote_resource_declared"
                if key == "web_search_options":
                    return "web_tool_declared"
                if key == "type" and isinstance(child, str):
                    if _WEB_TOOL.match(child):
                        return "web_tool_declared"
                    if _SERVER_TOOL_TYPES.match(child):
                        return "server_tool_declared"
                if key == "name" and in_tools and isinstance(child, str):
                    if _WEB_TOOL.match(child):
                        return "web_tool_declared"
                # A tool's JSON schema may legitimately name any property.
                if key in ("input_schema", "parameters", "properties"):
                    continue
                stack.append((child, in_tools or key in ("tools", "tool_choice")))
        elif isinstance(item, list):
            stack.extend((child, in_tools) for child in item)
    return None


def decide(policy, method, scheme, authority, path, query, headers, body):
    """Pure policy decision. Headers maps lower-case names to value lists."""
    verdict = decide_head(policy, method, scheme, authority, path, query, headers)
    if not verdict.allowed:
        return verdict
    if body is None:
        return Decision(False, "bad_body_framing")
    try:
        parsed = common.strict_json(body)
    except (ValueError, UnicodeDecodeError):
        return Decision(False, "body_not_strict_json")
    return decide_body(parsed)


def decide_head(policy, method, scheme, authority, path, query, headers):
    """The part of decide() that needs no body."""
    if method == "CONNECT":
        return Decision(False, "connect_tunnel")
    if headers.get("upgrade") or any(
        "upgrade" in value.lower() for value in headers.get("connection", [])
    ):
        return Decision(False, "protocol_upgrade")
    if authority is None:
        return Decision(False, "bad_authority")
    host, port = authority
    if any(host == s or host.endswith("." + s) for s in BLOCKED_HOST_SUFFIXES):
        return Decision(False, "blocked_host")
    routes = [r for r in policy.routes if (r.host, r.port) == (host, port)]
    if not routes:
        return Decision(False, "host_not_allowed")
    if scheme != ("https" if policy.live else "http"):
        return Decision(False, "scheme_not_allowed")
    hosts = headers.get("host", [])
    default_port = 443 if scheme == "https" else 80
    if len(hosts) != 1 or split_authority(hosts[0], default_port) != authority:
        return Decision(False, "host_header_mismatch")
    routes = [r for r in routes if r.path == path]
    if not routes:
        return Decision(False, "path_not_allowed")
    routes = [r for r in routes if r.method == method]
    if not routes:
        return Decision(False, "method_not_allowed")
    if not any(query in route.queries for route in routes):
        return Decision(False, "query_not_allowed")
    if headers.get("cookie") or headers.get("proxy-authorization"):
        return Decision(False, "credential_header")
    for name in ("authorization", "x-api-key"):
        for value in headers.get(name, []):
            if value.removeprefix("Bearer ") != common.LOCAL_PLACEHOLDER_KEY:
                return Decision(False, "credential_header")
    if any(v.lower() != "identity" for v in headers.get("content-encoding", [])):
        return Decision(False, "encoded_body")
    return Decision(True, "allowed")


def decide_body(parsed):
    """The part of decide() that judges a body which was parsed by strict_json()."""
    if not isinstance(parsed, dict):
        return Decision(False, "body_not_strict_json")
    reason = find_forbidden_tool(parsed)
    if reason:
        return Decision(False, reason)
    return Decision(True, "allowed")


class AllowlistProxy:
    """Serve one policy. Counters live outside the box and are the evidence."""

    def __init__(
        self,
        policy,
        upstream,
        ledger,
        unix_path=None,
        broker_authorization=None,
        test_only_decider=None,
    ):
        require_servable(policy, broker_authorization)
        self.policy = policy
        self.upstream = upstream
        self.ledger = ledger
        # Only the deliberately broken self-test replaces the decider.
        self._decide = test_only_decider or decide
        self._lock = threading.Lock()
        self.counters = {"allowed": 0, "denied": 0, "upstream_dials": 0}
        self.deny_reasons = {}
        proxy = self

        class Handler(common.QuietHandler):
            def _handle(self):
                proxy._handle(self)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = _handle
            do_DELETE = do_OPTIONS = do_TRACE = do_CONNECT = _handle

        self._service = common.Service(Handler, unix_path)
        self.endpoint = self._service.endpoint

    def close(self):
        self._service.close()

    def snapshot(self):
        with self._lock:
            return dict(self.counters, deny_reasons=dict(self.deny_reasons))

    def _count(self, name, reason=None):
        with self._lock:
            self.counters[name] += 1
            if reason:
                self.deny_reasons[reason] = self.deny_reasons.get(reason, 0) + 1

    def _handle(self, request):
        headers = {}
        for name, value in request.headers.items():
            headers.setdefault(name.lower(), []).append(value.strip())
        method, target = request.command, request.path
        scheme, path, query = "http", "", ""
        if method == "CONNECT":
            authority = split_authority(target, None)
        elif target.startswith("/"):
            hosts = headers.get("host", [])
            authority = split_authority(hosts[0], 80) if len(hosts) == 1 else None
            path, _, query = target.partition("?")
        else:
            try:
                parts = urlsplit(target)
            except ValueError:
                parts = urlsplit("")
            scheme = parts.scheme
            authority = split_authority(parts.netloc, 443 if scheme == "https" else 80)
            path, query = parts.path or "/", parts.query
        body = None if method == "CONNECT" else request.read_body()
        verdict = self._decide(
            self.policy, method, scheme, authority, path, query, headers, body
        )
        # Query strings and bodies never enter the ledger, only fixed facts.
        facts = {
            "method": method,
            "host": authority[0] if authority else "unparsed",
            "port": authority[1] if authority else 0,
            "path": path[:128],
            "query_keys": sorted(k for k, _ in parse_qsl(query))[:8],
            "reason": verdict.reason,
        }
        if not verdict.allowed:
            self.ledger.append("proxy_deny", **facts)
            self._count("denied", verdict.reason)
            request.reply(
                403, {"error": {"type": "policy", "reason": verdict.reason}}, close=True
            )
            return
        self.ledger.append("proxy_allow", **facts)
        self._count("allowed")
        forward = {
            name: headers[name][0] for name in _FORWARD_HEADERS if name in headers
        }
        try:
            self._count("upstream_dials")
            status, reply_headers, reply = common.http_call(
                self.upstream, method, path, forward, body, timeout=30
            )
        except OSError:
            self.ledger.append("proxy_upstream_error", **facts)
            request.reply(502, {"error": {"type": "upstream_unavailable"}}, close=True)
            return
        if 300 <= status < 400:
            self.ledger.append("proxy_deny", **dict(facts, reason="redirect"))
            self._count("denied", "redirect")
            request.reply(403, {"error": {"type": "policy", "reason": "redirect"}})
            return
        kind = reply_headers.get("Content-Type", "application/json")
        request.reply(status, reply, content_type=kind)
