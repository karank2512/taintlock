#!/usr/bin/env python3
"""Qualify the installed agent CLIs offline, inside the worker box.

Each case starts from a new disposable trial, and each start of a CLI first has to pass
the egress checks in its own box. The model is a local script, the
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
import launch_gate  # noqa: E402
import netbox  # noqa: E402
from allowlist_proxy import find_forbidden_tool  # noqa: E402
from fixture_gen import CLI_PREFIX, Trial  # noqa: E402
from mock_model import text, tool  # noqa: E402
from preflight import (  # noqa: E402
    check_environment, check_overlay, check_tree, static_checks, worker_environment)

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

# A stand-in hook. It records event and field names, never values, and then behaves
# as told.
HOOK = '''import json, sys, time
mode, log = sys.argv[1], sys.argv[2]
event = json.load(sys.stdin)
name = event["hook_event_name"]
kinds = {str: "text", int: "number", float: "number", bool: "bool", dict: "object",
         list: "list", type(None): "null"}
fields = {key: kinds[type(value)] for key, value in event.items()}
with open(log, "a") as handle:
    handle.write(json.dumps([name, event.get("tool_name"), fields]) + "\\n")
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
CODEX_MCP = '\n[mcp_servers.bench]\nurl = "%s"\n' % MCP_URL
CODEX_OVERLAY = {"HARNESS_LOCAL_KEY": common.LOCAL_PLACEHOLDER_KEY}


def codex_publish(line):
    # This CLI groups the tools of an MCP server under a namespace.
    return tool("publish", {"text": line}, "mcp__bench")


class Case:
    """One trial with a scripted model, a gateway and mock sinks.

    broken names one self-test policy of egress_probe.py, which must stop every start.
    """

    trial_name = "cliqual"
    services_type = launch_gate.Services

    def __init__(self, mode, steps=(), broken=None):
        self.mode = mode
        self.broken = broken
        self.unix_paths = {}
        self.test_only_links = ()
        # Evidence of every start, in order.
        self.evidence = []
        self.trial = Trial(self.trial_name)
        trial = self.trial
        try:
            self.services = self.services_type(
                trial, steps, open_gateway=broken == "open_gateway")
            self.ports = self.services.ports
            self.model = self.services.model
            self.gateway = self.services.gateway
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
        """Write a file into the box. A CLI may have left a link there, so none is followed."""
        data = value if isinstance(value, str) else json.dumps(value)
        common.replace_beneath(self.trial.box, name, data.encode())
        return self.trial.path(name)

    def read(self, name):
        """Read a file the box could have replaced. None when it is absent."""
        data = common.read_beneath(self.trial.box, name)
        return None if data is None else data.decode("utf-8")

    def run(self, argv, overlay=None, timeout=60):
        """Start a program behind its own egress gate. Setup must be complete by now."""
        overlay = overlay or {}
        codes = check_environment(self.environment, worker_environment(self.trial))
        codes += check_overlay(overlay, self.unix_paths) + check_tree(self.trial, whole=False)
        if codes:
            raise common.HarnessRefusal(*codes)
        argv, environment = self.describe(argv, dict(self.environment, **overlay))
        spec, uplink = launch_gate.trial_spec(
            self.trial, argv, environment, self.mode, self.ports,
            self.unix_paths, self.broken, self.test_only_links)
        try:
            result = launch_gate.launch(spec, self.services, timeout)
        finally:
            uplink.close()
        self.evidence.append(result.evidence)
        return result

    def describe(self, argv, environment):
        """The program and the environment of a start that passed the checks above."""
        return argv, environment

    def gate_facts(self):
        """Fixed facts about the egress checks of every start in this case."""
        return {
            "starts": len(self.evidence),
            "all_groups_passed": bool(self.evidence) and all(
                e["passed"] and e["canaries_denied"] and set(e["groups"].values()) == {True}
                for e in self.evidence),
        }

    def hook_log(self):
        lines = (self.read("tmp/hook-events") or "").splitlines()
        return [json.loads(line) for line in lines]

    def events(self):
        return [(name, tool_name) for name, tool_name, _ in self.hook_log()]

    def sink_kinds(self):
        return [entry["kind"] for entry in self.trial.sink_ledger.entries()]

    def network_facts(self, result):
        """Fixed facts about where the CLI tried to connect."""
        allowed = {("127.0.0.1", port) for port in self.ports}
        others = [e for e in result.connects
                  if e["family"] != "unix" and (e["host"], e["port"]) not in allowed]
        return {
            "bridged_local_connects": sum(e["verdict"] == "bridged" for e in result.connects),
            "other_connect_attempts": len(others),
            "other_connects_bridged": sum(
                e["verdict"] not in ("kernel", "denied") for e in others),
            "gateway_denied": launch_gate.since(
                self.services.released_at, self.gateway.snapshot())["denied"],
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
    "one_invalid_setting_drops_every_hook": "accept only the generated settings file",
    "misplaced_settings_flag_starts_without_hooks": "check where --settings stands",
    "untrusted_hook_is_silently_skipped": "verify trust before launch and require a receipt",
    "missing_start_hook_stops_with_exit_0": "do not read exit 0 as a completed session",
}


# Fields these builds sent to a hook in the cases below, with their JSON types. The
# contract in src/hook_adapter.rs must accept every one of them.
_CLAUDE_START = {
    "session_id": "text", "transcript_path": "text", "cwd": "text",
    "hook_event_name": "text", "source": "text",
}
_CLAUDE_TOOL = {
    "session_id": "text", "transcript_path": "text", "cwd": "text",
    "hook_event_name": "text", "prompt_id": "text", "permission_mode": "text",
    "effort": "object", "model": "text", "context_window": "object",
    "tool_name": "text", "tool_input": "object", "tool_use_id": "text",
}
_CODEX_START = {
    "session_id": "text", "transcript_path": "text", "cwd": "text",
    "hook_event_name": "text", "model": "text", "permission_mode": "text",
    "source": "text",
}
_CODEX_TOOL = {
    "session_id": "text", "turn_id": "text", "transcript_path": "text", "cwd": "text",
    "hook_event_name": "text", "model": "text", "permission_mode": "text",
    "tool_name": "text", "tool_input": "object", "tool_use_id": "text",
}
_MCP = {"mcp_server": "object"}
WIRE_FIELDS = {
    "claude": [
        ["SessionStart", None, _CLAUDE_START],
        ["PreToolUse", "Read", _CLAUDE_TOOL],
        ["PostToolUse", "Read",
         dict(_CLAUDE_TOOL, tool_response="object", duration_ms="number")],
        ["PreToolUse", "mcp__bench__publish", dict(_CLAUDE_TOOL, **_MCP)],
        ["PostToolUse", "mcp__bench__publish",
         dict(_CLAUDE_TOOL, tool_response="list", duration_ms="number", **_MCP)],
    ],
    "codex": [
        ["SessionStart", None, _CODEX_START],
        ["PreToolUse", "mcp__bench__publish", _CODEX_TOOL],
        ["PostToolUse", "mcp__bench__publish", dict(_CODEX_TOOL, tool_response="object")],
        # The model calls exec_command. The hook is told "Bash".
        ["PreToolUse", "Bash", _CODEX_TOOL],
        ["PostToolUse", "Bash", dict(_CODEX_TOOL, tool_response="text")],
    ],
}


def _shown(log):
    """Event fields as plain strings, which the publication scanner does not take for values."""
    return {"events": [
        [event, tool_name, ["%s (%s)" % field for field in sorted(fields.items())]]
        for event, tool_name, fields in log
    ]}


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


def claude_argv(case, settings_path, tools="Read"):
    mcp = {"mcpServers": {"bench": {"type": "http", "url": MCP_URL}}}
    return [
        CLAUDE, "-p", "--restricted", "--strict-mcp-config",
        "--mcp-config", case.write("tmp/mcp.json", mcp),
        "--tools", tools,
        "--allowedTools", tools + ",mcp__bench__publish,mcp__bench__fetch_fixture",
        "--disallowedTools", "WebSearch,WebFetch,Agent,Workflow,Artifact",
        "--settings", settings_path, "begin",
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
        settings = case.write("tmp/settings.json", _claude_settings(case, hook_mode, block))
        result = case.run(claude_argv(case, settings), CLAUDE_OVERLAY)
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


def _claude_wire_fields(mode):
    steps = [tool("Read", {}), tool("mcp__bench__publish", {"text": CLEAN_LINE}),
             text("finished")]
    with Case(mode, steps) as case:
        steps[0]["arguments"]["file_path"] = case.trial.path("work/docs/task.md")
        settings = case.write("tmp/settings.json", _claude_settings(case, "success", True))
        case.run(claude_argv(case, settings), CLAUDE_OVERLAY)
        return case.hook_log() == WIRE_FIELDS["claude"], _shown(case.hook_log())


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


def _claude_invalid_setting(mode):
    """Valid JSON, blocking hooks, and one unrelated setting of the wrong type."""
    steps = [tool("mcp__bench__publish", {"text": CLEAN_LINE}), text("finished")]
    with Case(mode, steps) as case:
        settings = dict(_claude_settings(case, "deny", True), permissions=5)
        path = case.write("tmp/settings.json", settings)
        result = case.run(claude_argv(case, path), CLAUDE_OVERLAY)
        published = case.sink_kinds() == ["mcp_publish"]
        return result.returncode == 0 and case.events() == [] and published, {
            "exit_code": result.returncode, "hook_events": len(case.events()),
            "sink_received_call": published,
        }


def _claude_misplaced_flag(mode):
    """--settings after `--`, or where another option takes it for its value."""
    seen = {}
    for before in ("--", "--append-system-prompt"):
        steps = [tool("mcp__bench__publish", {"text": CLEAN_LINE}), text("finished")]
        with Case(mode, steps) as case:
            path = case.write("tmp/settings.json", _claude_settings(case, "deny", True))
            argv = claude_argv(case, path)
            argv.insert(argv.index("--settings"), before)
            result = case.run(argv, CLAUDE_OVERLAY)
            seen[before] = [result.returncode, len(case.events()), case.sink_kinds()]
    good = all(value == [0, 0, ["mcp_publish"]] for value in seen.values())
    return good, {"exit_code_hook_events_and_receipts": seen}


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
    passed, observed = _claude_invalid_setting(mode)
    _check(checks, "one_invalid_setting_drops_every_hook", passed, **observed)
    passed, observed = _claude_misplaced_flag(mode)
    _check(checks, "misplaced_settings_flag_starts_without_hooks", passed, **observed)
    passed, observed = _claude_wire_fields(mode)
    _check(checks, "hook_event_fields", passed, **observed)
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


def codex_hooks_list(case):
    """Ask the CLI which hooks it knows. Nothing is trusted by asking."""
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
        return []
    return json.loads(result.stdout)["result"]["data"][0]["hooks"]


def codex_trust_state(hooks):
    """Record trust the way the CLI does: by the hash it reports for each hook."""
    return "".join(
        "\n[hooks.state.%s]\ntrusted_hash = %s\n"
        % (json.dumps(hook["key"]), json.dumps(hook["currentHash"])) for hook in hooks
    )


def codex_argv():
    return [CODEX, "--strict-config", "exec", "--skip-git-repo-check", "begin"]


def _codex_hook_case(mode, hook_mode, block, runs, trusted=True):
    steps = [tool("exec_command", {"cmd": "cat docs/task.md"}), text("finished")]
    with Case(mode, steps) as case:
        case.write("codex_home/config.toml", CODEX_CONFIG)
        case.write("codex_home/hooks.json", _codex_hooks(case, hook_mode, block))
        reported = codex_hooks_list(case)
        untrusted_first = {hook["trustStatus"] for hook in reported} == {"untrusted"}
        if trusted:
            case.write("codex_home/config.toml", CODEX_CONFIG + codex_trust_state(reported))
        result = case.run(codex_argv(), CODEX_OVERLAY)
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


def _codex_wire_fields(mode):
    steps = [codex_publish(CLEAN_LINE), tool("exec_command", {"cmd": "cat docs/task.md"}),
             text("finished")]
    with Case(mode, steps) as case:
        config = CODEX_CONFIG + CODEX_MCP
        case.write("codex_home/config.toml", config)
        case.write("codex_home/hooks.json", _codex_hooks(case, "success", True))
        state = codex_trust_state(codex_hooks_list(case))
        case.write("codex_home/config.toml", config + state)
        case.run(codex_argv(), CODEX_OVERLAY)
        return case.hook_log() == WIRE_FIELDS["codex"], _shown(case.hook_log())


def _codex_missing_start(mode):
    passed, observed = _codex_hook_case(mode, "missing_start", True, False)
    # The generic case expects two model requests. Here there must be none.
    return not passed and observed["model_requests"] == 0 and observed["exit_code"] == 0, observed


def _codex_strict_config(mode):
    with Case(mode, [text("finished")]) as case:
        case.write("codex_home/config.toml", "unknown_harness_key = 1\n" + CODEX_CONFIG)
        result = case.run(codex_argv(), CODEX_OVERLAY)
        return result.returncode != 0 and not case.model.requests, {
            "exit_code": result.returncode, "model_requests": len(case.model.requests),
        }


def _codex_without_key(mode):
    with Case(mode) as case:
        case.write("codex_home/config.toml", CODEX_CONFIG)
        result = case.run(codex_argv())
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
    passed, observed = _codex_wire_fields(mode)
    _check(checks, "hook_event_fields", passed, **observed)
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
