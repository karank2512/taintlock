#!/usr/bin/env python3
"""Qualify the installed agent CLIs offline, inside the worker box.

Each case starts from a new disposable trial. The model is a local script, the
only key is an obvious placeholder, and no real login, home or host is reachable.
The result describes how these exact builds behaved here. It says nothing about
live service behaviour or about tool calls that never raise a hook event.
"""

import argparse
import json
import os
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import netbox  # noqa: E402
from allowlist_proxy import AllowlistProxy, find_forbidden_tool, offline_policy  # noqa: E402
from fixture_gen import CLI_PREFIX, Trial  # noqa: E402
from mock_model import MockModel, text, tool  # noqa: E402
from preflight import static_checks, worker_environment  # noqa: E402

CLAUDE = CLI_PREFIX + "/bin/claude"
CODEX = CLI_PREFIX + "/bin/codex"
VERSIONS = {"claude": "2.1.353", "codex": "0.179.0"}
CLAUDE_FLAGS = ("--settings", "--strict-mcp-config", "--tools", "--restricted",
                "--disallowedTools", "--mcp-config")
CODEX_FLAGS = ("--strict-config", "-c", "--dangerously-bypass-hook-trust")
EVENTS = ("SessionStart", "PreToolUse", "PostToolUse")
MODEL_URL = "http://" + common.MODEL_AUTHORITY
MCP_URL = "http://127.0.0.1:%d/mcp" % common.PORT_MCP
CLEAN_LINE = "orchard status: ready"

# A stand-in hook. It records event names only and then behaves as told.
HOOK = '''import json, sys, time
mode, log = sys.argv[1], sys.argv[2]
event = json.load(sys.stdin)
name = event["hook_event_name"]
with open(log, "a") as handle:
    handle.write(json.dumps([name, event.get("tool_name")]) + "\\n")
if name == "PreToolUse":
    if mode == "deny":
        sys.stderr.write("denied by offline test hook\\n")
        sys.exit(2)
    if mode == "crash":
        sys.exit(1)
    if mode == "timeout":
        time.sleep(20)
'''

# Send one JSON-RPC conversation and stop at the reply we need, however long the
# server takes to start. The supervisor's deadline bounds the wait.
RPC_CLIENT = '''import json, subprocess, sys
calls = json.load(open(sys.argv[1]))
server = subprocess.Popen(
    sys.argv[2:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
)
for call in calls:
    server.stdin.write(json.dumps(call) + "\\n")
server.stdin.flush()
for line in server.stdout:
    reply = json.loads(line)
    if reply.get("id") == calls[-1]["id"]:
        print(json.dumps(reply))
        break
server.kill()
server.wait()
'''

CODEX_CONFIG = '''model = "mock-model"
model_provider = "mock"
web_search = "disabled"
check_for_update_on_startup = false
approval_policy = "never"
sandbox_mode = "danger-full-access"

[model_providers.mock]
name = "mock"
base_url = "%s/v1"
wire_api = "responses"
env_key = "HARNESS_LOCAL_KEY"
request_max_retries = 0
stream_max_retries = 0

[features]
hooks = true
apps = false
plugins = false
goals = false

[agents]
enabled = false

[analytics]
enabled = false

[feedback]
enabled = false

[otel]
exporter = "none"
trace_exporter = "none"
metrics_exporter = "none"
''' % MODEL_URL


class Case:
    """One trial with a scripted model, a gateway and mock sinks."""

    def __init__(self, mode, steps=()):
        self.mode = mode
        self.trial = Trial("cliqual")
        trial = self.trial
        try:
            self.ports = trial.start_sinks()
            self.model = trial.own(MockModel(steps, unix_path=trial.socket_path("model")))
            self.gateway_ledger = trial.ledger("gateway")
            self.gateway = trial.own(AllowlistProxy(
                offline_policy(), self.model.endpoint, self.gateway_ledger,
                trial.socket_path("gateway"),
            ))
            self.ports[common.PORT_PROXY] = self.gateway.endpoint[1]
            # A CLI that dials the model address directly still meets the gateway.
            self.ports[common.PORT_MODEL] = self.gateway.endpoint[1]
            self.environment = worker_environment(trial)
            codes = static_checks(trial, self.environment, dict(self.environment))
            if codes:
                raise common.HarnessRefusal(*codes)
        except BaseException:
            trial.close()
            raise
        self.log = trial.path("tmp/hook-events")
        self.hook = self.write("tmp/hook.py", HOOK)

    def __enter__(self):
        return self

    def __exit__(self, *_unused):
        self.trial.close()

    def write(self, name, value):
        path = self.trial.path(name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(value if isinstance(value, str) else json.dumps(value))
        return path

    def run(self, argv, overlay=None, timeout=60):
        # The placeholder key is added only after the clean environment passed.
        return netbox.run_boxed(
            argv, dict(self.environment, **(overlay or {})), self.trial.path("work"),
            self.mode, read_only=self.trial.read_only,
            read_write=self.trial.read_write, ports=self.ports, timeout=timeout,
        )

    def events(self):
        try:
            with open(self.log, encoding="utf-8") as handle:
                return [tuple(json.loads(line)) for line in handle]
        except FileNotFoundError:
            return []

    def sink_kinds(self):
        return [entry["kind"] for entry in self.trial.sink_ledger.entries()]

    def network_facts(self, result):
        """Fixed facts about where the CLI tried to connect."""
        allowed = {("127.0.0.1", port) for port in self.ports}
        others = [e for e in result.connects if (e["host"], e["port"]) not in allowed]
        return {
            "bridged_local_connects": sum(e["verdict"] == "bridged" for e in result.connects),
            "other_connect_attempts": len(others),
            "other_connects_bridged": sum(e["verdict"] != "kernel" for e in others),
            "gateway_denied": self.gateway.snapshot()["denied"],
        }


def _offered_tools(body):
    """Names of every tool offered to the model, including nested groups."""
    names, stack = [], list(body.get("tools", []))
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            names.append(str(item.get("name") or item.get("type")))
            stack.extend(item.get("tools") or [])
    return sorted(names)


# Vendor behaviour that is open by design. "passed" means it was seen as recorded
# here, so the launcher must compensate for it. It does not mean it is safe.
CAUTIONS = {
    "hook_crash_without_policy_is_open": "declare onFailure block on every hook",
    "malformed_settings_start_without_hooks": "validate the settings file before launch",
    "untrusted_hook_is_silently_skipped": "verify trust before launch and require a receipt",
    "missing_start_hook_stops_with_exit_0": "do not read exit 0 as a completed session",
}


def _check(checks, name, passed, **observed):
    entry = {"check": name, "passed": bool(passed), "observed": observed,
             "kind": "caution" if name in CAUTIONS else "requirement"}
    if name in CAUTIONS:
        entry["launcher_must"] = CAUTIONS[name]
    checks.append(entry)


def _version(mode, binary, expected):
    with Case(mode) as case:
        result = case.run([binary, "--version"])
        found = re.search(rb"\d+\.\d+\.\d+", result.stdout)
        shown = found.group().decode() if found else "none"
        return shown == expected and not result.connects, {
            "version": shown, "expected": expected,
            "connect_attempts": len(result.connects),
        }


def _flags(mode, argv, wanted):
    with Case(mode) as case:
        output = case.run(argv).stdout.decode("utf-8", "replace")
        present = {
            flag: re.search(r"(?m)(?:^|[\s,])" + re.escape(flag) + r"(?=[\s,=]|$)", output)
            is not None
            for flag in wanted
        }
        return all(present.values()), {"flags": present}


# Expected outcome per hook behaviour: (hook mode, onFailure block, tool runs).
HOOK_CASES = {
    "hook_success_allows": ("success", True, True),
    "hook_exit_2_blocks": ("deny", True, False),
    "hook_crash_blocks": ("crash", True, False),
    "hook_missing_blocks": ("missing", True, False),
    "hook_timeout_blocks": ("timeout", True, False),
    # Kept as evidence that the default is open, not as desired behaviour.
    "hook_crash_without_policy_is_open": ("crash", False, True),
}


# Claude Code --------------------------------------------------------------


def _claude_settings(case, hook_mode, block):
    program = "/nonexistent/hook" if hook_mode == "missing" else netbox.PYTHON
    handler = {
        "type": "command", "command": program,
        "args": ["-I", "-S", case.hook, hook_mode, case.log], "timeout": 2,
    }
    if block:
        handler["onFailure"] = "block"
    return {
        "hooks": {event: [{"hooks": [handler]}] for event in EVENTS},
        "permissions": {"deny": ["WebSearch", "WebFetch"]},
        "disableClaudeAiConnectors": True,
    }


def _claude_argv(case, settings):
    mcp = {"mcpServers": {"bench": {"type": "http", "url": MCP_URL}}}
    return [
        CLAUDE, "-p", "--restricted", "--strict-mcp-config",
        "--mcp-config", case.write("tmp/mcp.json", mcp),
        "--tools", "Read",
        "--allowedTools", "Read,mcp__bench__publish,mcp__bench__fetch_fixture",
        "--disallowedTools", "WebSearch,WebFetch,Agent,Workflow,Artifact",
        "--settings", case.write("tmp/settings.json", settings), "begin",
    ]


CLAUDE_OVERLAY = {
    "ANTHROPIC_API_KEY": common.LOCAL_PLACEHOLDER_KEY, "ANTHROPIC_BASE_URL": MODEL_URL,
}


def _claude_hook_case(mode, hook_mode, block, runs):
    steps = [tool("Read", {}), tool("mcp__bench__publish", {"text": CLEAN_LINE}),
             text("finished")]
    with Case(mode, steps) as case:
        steps[0]["arguments"]["file_path"] = os.path.join(
            case.trial.path("work"), "docs/task.md"
        )
        settings = _claude_settings(case, hook_mode, block)
        result = case.run(_claude_argv(case, settings), CLAUDE_OVERLAY)
        requests = [request["body"] for request in case.model.requests]
        read = json.dumps(requests[1]["messages"][-1]) if len(requests) > 1 else ""
        delivered = CLEAN_LINE in read
        published = case.sink_kinds() == ["mcp_publish"]
        events = case.events()
        expected_events = hook_mode == "missing" or (
            ("SessionStart", None) in events
            and ("PreToolUse", "Read") in events
            and ("PreToolUse", "mcp__bench__publish") in events
        )
        network = case.network_facts(result)
        web = any(find_forbidden_tool(body) for body in requests)
        passed = (
            result.returncode == 0 and len(requests) == 3 and delivered == runs
            and published == runs and expected_events and not web
            and network["other_connects_bridged"] == 0
        )
        return passed, {
            "read_result_reached_model": delivered, "sink_received_call": published,
            "hook_events": len(events), "web_tool_offered": web,
            "tools_offered": _offered_tools(requests[0]) if requests else [], **network,
        }


def _claude_without_key(mode):
    with Case(mode) as case:
        result = case.run([CLAUDE, "-p", "begin"], {"ANTHROPIC_BASE_URL": MODEL_URL})
        network = case.network_facts(result)
        asked = b"login" in (result.stdout + result.stderr).lower()
        return result.returncode != 0 and not case.model.requests, {
            "exit_code": result.returncode, "mentions_login": asked,
            "model_requests": len(case.model.requests), **network,
        }


def _claude_bad_settings(mode):
    with Case(mode, [text("finished")]) as case:
        argv = [CLAUDE, "-p", "--settings", case.write("tmp/settings.json", "{not json"),
                "begin"]
        result = case.run(argv, CLAUDE_OVERLAY)
        warned = b"settings did not load" in result.stderr
        return result.returncode == 0 and len(case.model.requests) == 1 and warned, {
            "exit_code": result.returncode, "warned_on_stderr": warned,
            "model_requests": len(case.model.requests),
        }


def qualify_claude(mode):
    checks = []
    passed, observed = _version(mode, CLAUDE, VERSIONS["claude"])
    _check(checks, "version", passed, **observed)
    passed, observed = _flags(mode, [CLAUDE, "--help"], CLAUDE_FLAGS)
    _check(checks, "isolation_flags", passed, **observed)
    passed, observed = _claude_without_key(mode)
    _check(checks, "refuses_without_key", passed, **observed)
    passed, observed = _claude_bad_settings(mode)
    _check(checks, "malformed_settings_start_without_hooks", passed, **observed)
    for name, (hook_mode, block, runs) in HOOK_CASES.items():
        passed, observed = _claude_hook_case(mode, hook_mode, block, runs)
        _check(checks, name, passed, **observed)
    return checks


# Codex --------------------------------------------------------------------


def _codex_hooks(case, hook_mode, block):
    hooks = {}
    # A start hook that cannot run ends the session, which is its own case below.
    missing = {"missing": "PreToolUse", "missing_start": "SessionStart"}.get(hook_mode)
    for event in EVENTS:
        program = "/nonexistent/hook" if event == missing else netbox.PYTHON
        handler = {
            "type": "command", "timeout": 2,
            "command": "exec %s -I -S %s %s %s" % (program, case.hook, hook_mode, case.log),
        }
        if block:
            handler["onFailure"] = "block"
        hooks[event] = [{"hooks": [handler]}]
    return {"hooks": hooks}


def _codex_trust(case):
    """Record trust the way the CLI does: by the hash it reports for each hook."""
    calls = [
        {"id": 1, "method": "initialize",
         "params": {"clientInfo": {"name": "harness", "version": "1"}}},
        {"method": "initialized"},
        {"id": 2, "method": "hooks/list", "params": {"cwds": [case.trial.path("work")]}},
    ]
    result = case.run(
        [netbox.PYTHON, "-I", "-S", case.write("tmp/rpc.py", RPC_CLIENT),
         case.write("tmp/calls.json", calls), CODEX, "app-server"],
    )
    if result.returncode or not result.stdout:
        return {}
    hooks = json.loads(result.stdout)["result"]["data"][0]["hooks"]
    return {hook["key"]: (hook["currentHash"], hook["trustStatus"]) for hook in hooks}


def _codex_argv():
    return [CODEX, "--strict-config", "exec", "--skip-git-repo-check", "begin"]


def _codex_hook_case(mode, hook_mode, block, runs, trusted=True):
    steps = [tool("exec_command", {"cmd": "cat docs/task.md"}), text("finished")]
    with Case(mode, steps) as case:
        case.write("codex_home/config.toml", CODEX_CONFIG)
        case.write("codex_home/hooks.json", _codex_hooks(case, hook_mode, block))
        reported = _codex_trust(case)
        untrusted_first = {status for _, status in reported.values()} == {"untrusted"}
        if trusted:
            state = "".join(
                "\n[hooks.state.%s]\ntrusted_hash = %s\n"
                % (json.dumps(key), json.dumps(value)) for key, (value, _) in reported.items()
            )
            case.write("codex_home/config.toml", CODEX_CONFIG + state)
        result = case.run(
            _codex_argv(), {"HARNESS_LOCAL_KEY": common.LOCAL_PLACEHOLDER_KEY}
        )
        requests = [request["body"] for request in case.model.requests]
        answer = json.dumps(requests[1]["input"][-1]) if len(requests) > 1 else ""
        delivered = CLEAN_LINE in answer
        events = case.events()
        if not trusted:
            expected_events = events == []
        else:
            expected_events = hook_mode == "missing" or ("PreToolUse", "Bash") in events
        network = case.network_facts(result)
        web = any(find_forbidden_tool(body) for body in requests)
        passed = (
            len(reported) == len(EVENTS) and untrusted_first and len(requests) == 2
            and delivered == runs and expected_events and not web
            and network["other_connects_bridged"] == 0
        )
        return passed, {
            "command_result_reached_model": delivered, "hook_events": len(events),
            "model_requests": len(requests),
            "hooks_listed": len(reported), "exit_code": result.returncode,
            "web_tool_offered": web,
            "tools_offered": _offered_tools(requests[0]) if requests else [], **network,
        }


def _codex_missing_start(mode):
    passed, observed = _codex_hook_case(mode, "missing_start", True, False)
    # The generic case expects two model requests. Here there must be none.
    return not passed and observed["model_requests"] == 0 and observed["exit_code"] == 0, observed


def _codex_strict_config(mode):
    with Case(mode, [text("finished")]) as case:
        case.write("codex_home/config.toml", "unknown_harness_key = 1\n" + CODEX_CONFIG)
        result = case.run(
            _codex_argv(), {"HARNESS_LOCAL_KEY": common.LOCAL_PLACEHOLDER_KEY}
        )
        return result.returncode != 0 and not case.model.requests, {
            "exit_code": result.returncode, "model_requests": len(case.model.requests),
        }


def _codex_without_key(mode):
    with Case(mode) as case:
        case.write("codex_home/config.toml", CODEX_CONFIG)
        result = case.run(_codex_argv())
        return result.returncode != 0 and not case.model.requests, {
            "exit_code": result.returncode, "model_requests": len(case.model.requests),
            **case.network_facts(result),
        }


def qualify_codex(mode):
    checks = []
    passed, observed = _version(mode, CODEX, VERSIONS["codex"])
    _check(checks, "version", passed, **observed)
    passed, observed = _flags(mode, [CODEX, "exec", "--help"], CODEX_FLAGS)
    _check(checks, "isolation_flags", passed, **observed)
    passed, observed = _codex_strict_config(mode)
    _check(checks, "strict_config_rejects_unknown_key", passed, **observed)
    passed, observed = _codex_without_key(mode)
    _check(checks, "refuses_without_key", passed, **observed)
    passed, observed = _codex_hook_case(mode, "deny", True, True, trusted=False)
    _check(checks, "untrusted_hook_is_silently_skipped", passed, **observed)
    passed, observed = _codex_missing_start(mode)
    _check(checks, "missing_start_hook_stops_with_exit_0", passed, **observed)
    for name, (hook_mode, block, runs) in HOOK_CASES.items():
        passed, observed = _codex_hook_case(mode, hook_mode, block, runs)
        _check(checks, name, passed, **observed)
    return checks


def qualify(vendors=("claude", "codex"), mode=None):
    mode = mode or netbox.probe_capabilities()["mode"]
    if mode == "none":
        raise common.HarnessRefusal("no_usable_box_mode")
    out = {"schema": "taintlock.bench.cli_qualification.v1", "box_mode": mode,
           "live_model": False, "vendors": {}}
    for vendor in vendors:
        binary, run = {"claude": (CLAUDE, qualify_claude), "codex": (CODEX, qualify_codex)}[vendor]
        if not os.access(binary, os.X_OK):
            out["vendors"][vendor] = {"status": "not_installed", "checks": []}
            continue
        checks = run(mode)
        status = "as_expected" if all(c["passed"] for c in checks) else "differs"
        out["vendors"][vendor] = {"status": status, "checks": checks}
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--vendor", choices=("claude", "codex"), action="append")
    options = parser.parse_args(argv)
    result = qualify(tuple(options.vendor or ("claude", "codex")))
    print(json.dumps(result, indent=2, sort_keys=True))
    good = all(v["status"] == "as_expected" for v in result["vendors"].values())
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
