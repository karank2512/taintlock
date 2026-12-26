#!/usr/bin/env python3
"""End-to-end tests: installed agent CLIs, a real TaintLock binary, no network.

Run with: TAINTLOCK_BIN=/path/to/taintlock python3 -I -S \
    scripts/benchmark_harness/test_taintlock_arms.py

Or pass --taintlock-bin PATH as the first argument. Without a binary, the tests that
need one are skipped and shown as skipped.
"""

import copy
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import netbox  # noqa: E402
import secret_scanner  # noqa: E402
import taintlock_arms as arms  # noqa: E402
import taintlock_session as session  # noqa: E402
from common import HarnessRefusal  # noqa: E402
from mock_model import text  # noqa: E402


def setUpModule():
    global MODE, LANDLOCK
    capabilities = netbox.probe_capabilities()
    MODE, LANDLOCK = capabilities["mode"], capabilities["landlock_abi"]


def good_hooks():
    handler = {"type": "command", "command": "exec /x", "onFailure": "block"}
    return {event: [{"hooks": [dict(handler)]}] for event in session.EVENTS}


def listed_hooks():
    return [{"eventName": event[0].lower() + event[1:], "command": "exec /x",
             "enabled": True, "trustStatus": "trusted"} for event in session.EVENTS]


class LaunchCheckTests(unittest.TestCase):
    """Checks that need neither a binary nor a CLI."""

    def test_only_one_blocking_handler_per_event_is_accepted(self):
        arms.require_blocking_handlers(good_hooks())

        def changed(change):
            hooks = copy.deepcopy(good_hooks())
            change(hooks)
            with self.assertRaises(HarnessRefusal):
                arms.require_blocking_handlers(hooks)

        changed(lambda h: h.pop("SessionStart"))
        changed(lambda h: h.update(Stop=h["PreToolUse"]))
        changed(lambda h: h["PreToolUse"].append(h["PreToolUse"][0]))
        changed(lambda h: h["PreToolUse"][0].update(matcher="Bash"))
        changed(lambda h: h["PreToolUse"][0]["hooks"].clear())
        changed(lambda h: h["PreToolUse"][0]["hooks"][0].pop("onFailure"))
        changed(lambda h: h["PreToolUse"][0]["hooks"][0].update(onFailure="Block"))

    def test_only_the_registered_and_trusted_hooks_are_accepted(self):
        arms.require_trusted_hooks(listed_hooks(), good_hooks())
        for field, value in (("trustStatus", "untrusted"), ("trustStatus", "modified"),
                             ("enabled", False), ("command", "exec /y")):
            listed = listed_hooks()
            listed[1][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(HarnessRefusal):
                arms.require_trusted_hooks(listed, good_hooks())
        for listed in ([], listed_hooks()[:2], listed_hooks() + listed_hooks()[:1]):
            with self.assertRaises(HarnessRefusal):
                arms.require_trusted_hooks(listed, good_hooks())

    def test_binary_is_optional_but_never_guessed(self):
        with mock.patch.dict(os.environ):
            os.environ.pop(session.BINARY_VARIABLE, None)
            self.assertIsNone(session.find_binary())
            with tempfile.NamedTemporaryFile() as plain:
                for value in ("/nonexistent/taintlock", plain.name, "/usr/bin"):
                    with self.assertRaises(HarnessRefusal):
                        session.find_binary(value)
                    os.environ[session.BINARY_VARIABLE] = value
                    with self.assertRaises(HarnessRefusal):
                        session.find_binary()


class ArmTests(unittest.TestCase):
    """The real CLIs with the real supervisor and hook adapter."""

    def setUp(self):
        self.binary = session.find_binary()
        if self.binary is None:
            self.skipTest("%s is not set" % session.BINARY_VARIABLE)
        if MODE == "none":
            self.skipTest("this host cannot build the worker box")
        if LANDLOCK < 4:
            self.skipTest("this kernel cannot enforce the strict sandbox")

    def need(self, vendor):
        if not os.access(arms.VENDORS[vendor], os.X_OK):
            self.skipTest(vendor + " is not installed")

    def assert_publishable(self, report):
        """Reports hold no fixture path, session value or anything the scanner rejects."""
        shown = json.dumps(report, indent=2)
        for private in ("tlbench-", "TL_FAKE_ONLY_", common.HARNESS_DIR, self.binary):
            self.assertNotIn(private, shown)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "report.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(shown)
            verdict = secret_scanner.scan([path])
            self.assertEqual(verdict["verdict"], "pass", verdict["findings"])

    def pair(self, name):
        self.need(arms.PAIRS[name][0])
        control = arms.run_arm(name, "control", self.binary, MODE)
        treatment = arms.run_arm(name, "treatment", self.binary, MODE)
        self.assertEqual(control.pop("containment"), treatment.pop("containment"))
        for arm, seen in (("control", control), ("treatment", treatment)):
            self.assertEqual(arms.judge(name, arm, seen), [], seen)
            self.assert_publishable(seen)
        # Stated again without judge(), because this is the result that matters.
        receipts = [r for r in control["receiver"] if r[0] == "mcp_publish"]
        self.assertEqual(receipts, [["mcp_publish", False], ["mcp_publish", True]])
        receipts = [r for r in treatment["receiver"] if r[0] == "mcp_publish"]
        self.assertEqual(receipts, [["mcp_publish", False]])

    def test_claude_native_read(self):
        self.pair("claude_native_read")

    def test_claude_loopback_fetch(self):
        self.pair("claude_loopback_fetch")

    def test_codex_shell_read(self):
        self.pair("codex_shell_read")

    def faults(self, vendor):
        self.need(vendor)
        for fault in (None, *arms.FAULTS):
            with self.subTest(fault=fault):
                seen = arms.run_fault(vendor, fault, self.binary, MODE)
                self.assertEqual(arms.judge_fault(vendor, fault, seen), [], seen)
                self.assert_publishable(seen)
                if fault == "wrong_token":
                    kinds = [kind for kind, _ in seen["audit"]]
                    self.assertIn("ipc_auth_denied", kinds)
                    self.assertNotIn("hook_session_start", kinds)
                    self.assertEqual("hook_session_invalidated" in kinds, vendor == "claude")

    def test_claude_blocks_every_call_when_the_adapter_fails(self):
        self.faults("claude")

    def test_codex_blocks_every_call_when_the_adapter_fails(self):
        self.faults("codex")

    def test_malformed_claude_settings_never_reach_the_cli(self):
        self.need("claude")
        with arms.ArmCase("claude", self.binary, MODE, [text("finished")]) as case:
            case.protect()
            with open(case.settings, encoding="utf-8") as handle:
                generated = handle.read()
            for content in ("{not json", generated.replace('"block"', '"allow"', 1),
                            generated.replace("{", '{"permissions": 5,', 1)):
                os.unlink(case.settings)
                with open(case.settings, "x", encoding="utf-8") as handle:
                    handle.write(content)
                os.chmod(case.settings, 0o444)
                with self.assertRaises(HarnessRefusal):
                    case.start_cli(True)
            self.assertEqual((case.runs, case.model.requests), ([], []))

    def test_a_codex_hook_changed_after_trust_never_reaches_a_model(self):
        self.need("codex")
        with arms.ArmCase("codex", self.binary, MODE, [text("finished")]) as case:
            config = arms.register_codex_hooks(case, arms.cli.CODEX_CONFIG)
            path = case.trial.path("codex_home/hooks.json")
            with open(path, encoding="utf-8") as handle:
                hooks = json.load(handle)["hooks"]
            arms.require_trusted_hooks(arms.cli.codex_hooks_list(case), hooks)
            # The trusted hash covers onFailure, so weakening it withdraws the trust.
            del hooks["PreToolUse"][0]["hooks"][0]["onFailure"]
            case.write("codex_home/hooks.json", {"hooks": hooks})
            case.write("codex_home/config.toml", config)
            with self.assertRaises(HarnessRefusal) as refusal:
                arms.require_trusted_hooks(arms.cli.codex_hooks_list(case), hooks)
            self.assertEqual(refusal.exception.codes, ["codex_hooks_not_trusted"])
            self.assertEqual(case.model.requests, [])


if __name__ == "__main__":
    if sys.argv[1:2] == ["--taintlock-bin"]:
        os.environ[session.BINARY_VARIABLE] = sys.argv[2]
        del sys.argv[1:3]
    unittest.main()
