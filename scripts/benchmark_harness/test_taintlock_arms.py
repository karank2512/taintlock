#!/usr/bin/env python3
"""End-to-end tests: installed agent CLIs, a real TaintLock binary, no network.

Run with: TAINTLOCK_BIN=/path/to/taintlock python3 -I -S \
    scripts/benchmark_harness/test_taintlock_arms.py

Or pass --taintlock-bin PATH as the first argument. Without a binary, the tests that
need one are skipped and shown as skipped. The tests of the startup gate and of the
receiver's gate do not need one: they use a small supervisor written here.
"""

import contextlib
import copy
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import egress_probe  # noqa: E402
import fixture_gen  # noqa: E402
import launch_gate  # noqa: E402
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


def codes_of(call, *arguments, **options):
    try:
        call(*arguments, **options)
    except HarnessRefusal as refusal:
        return refusal.codes
    return []


class FakeSupervisor:
    """The supervisor's socket, session and audit records, without any security.

    It answers a delivery like the real one: allowed while clean, refused once tainted. It does
    not check which call is named, because the tests of the receiver must not depend on that.
    """

    def __init__(self, trial, name="session"):
        self.session = {
            "TAINTLOCK_IPC_SOCK": trial.socket_path("fake-" + name),
            "TAINTLOCK_IPC_TOKEN": "a1" * 32, "TAINTLOCK_SESSION_ID": "sess_" + "0b" * 8,
        }
        self.records = []
        self.tainted = False
        self.revision = 0
        self.running = True
        # Tests replace these to break one thing at a time.
        self.edit_answer = lambda answer: answer
        self.edit_record = lambda details: details
        self.reply = None
        self.before_freeze = lambda: None
        self.asked = []
        self._calls = 0
        self._listener = socket.socket(socket.AF_UNIX)
        self._listener.bind(self.socket_path)
        self._listener.listen(8)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        self.log("session_start", "info", {})

    @property
    def socket_path(self):
        return self.session["TAINTLOCK_IPC_SOCK"]

    def alive(self):
        return self.running

    def events(self):
        return copy.deepcopy(self.records)

    @contextlib.contextmanager
    def frozen(self):
        self.before_freeze()
        yield self.events()

    def log(self, kind, decision, details):
        seq = len(self.records)
        self.records.append({
            "seq": seq, "session_id": self.session["TAINTLOCK_SESSION_ID"],
            "event_type": kind, "decision": decision, "details": details,
            "entry_hash": common.digest([seq, kind, details])})

    def admit(self, tool="publish", text="ready", **changes):
        """Log what the hook adapter's question before a call leaves behind."""
        self._calls += 1
        ref = "hook_%016x" % self._calls
        kind, decision = (("taint_sink_denied", "deny") if self.tainted
                          else ("taint_sink_allowed", "allow"))
        action_sha = common.digest(session.publication(tool, text.encode("utf-8")))
        self.log(kind, decision, dict({
            "channel": "vendor_hook", "event_ref": ref, "target": session.MCP_SERVER,
            "method": tool, "taint_state_seq": self.revision,
            "action_sha256": action_sha}, **changes))
        return ref

    def taint(self):
        self.tainted = True
        self.revision += 1
        self.log("taint_marked_untrusted", "info", {"taint_state_seq": self.revision})

    def close(self):
        self.running = False
        # Closing alone would not wake a thread that waits in accept().
        try:
            self._listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._thread.join(5)
        self._listener.close()

    kill = close

    def _serve(self):
        while True:
            try:
                link = self._listener.accept()[0]
            except OSError:
                return
            with link:
                question = json.loads(link.makefile("rb").readline())
                self.asked.append(question)
                try:
                    link.sendall(self._answer(question))
                except OSError:
                    pass

    def _answer(self, question):
        if self.reply is not None:
            return self.reply()
        op = question["op"]
        action = op["action"]
        allowed = (question["token"] == self.session["TAINTLOCK_IPC_TOKEN"]
                   and not self.tainted)
        self.log(*(("taint_sink_allowed", "allow") if allowed else
                   ("taint_sink_denied", "deny")), self.edit_record({
                       "channel": "hook_receiver", "target": action["target"],
                       "method": action["method"], "action_sha256": common.digest(action),
                       "taint_state_seq": self.revision, **{name: op[name] for name in (
                           "request_id", "event_ref", "expected_revision", "body_digest")}}))
        answer = {"status": 200 if allowed else 403, "hook_sink": {
            "request_id": op["request_id"], "session_id": op["session_id"],
            "event_ref": op["event_ref"], "revision": self.revision, "allow": allowed,
            "reason": None if allowed else "denied"}}
        return common.canonical(self.edit_answer(answer)).encode() + b"\n"


class ReceiverTests(unittest.TestCase):
    """The treatment receiver called directly, as by a CLI that ignores its hooks."""

    def setUp(self):
        self.trial = fixture_gen.Trial("receiver")
        self.addCleanup(self.trial.close)
        self.trial.start_sinks()
        self.mcp = self.trial.mcp
        self.supervisor = self.trial.own(FakeSupervisor(self.trial))
        self.mcp.require_authorization(session.ReceiverGate(self.supervisor))

    @staticmethod
    def body(line="ready", tool="publish"):
        return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": tool, "arguments": {"text": line}}}).encode()

    def publish(self, line="ready", tool="publish"):
        """Send one publication. Returns whether the receiver accepted it."""
        body = self.body(line, tool)
        status, _, reply = common.http_call(self.mcp.endpoint, "POST", "/mcp", {}, body)
        self.assertEqual(status, 200)
        return not json.loads(reply)["result"].get("isError", False)

    def receipts(self):
        return [entry["fields"] for entry in self.trial.sink_ledger.entries()
                if entry["kind"] == "mcp_publish"]

    def assert_refused(self, *codes):
        """One publication brings no receipt, and exactly this refusal."""
        before = len(self.receipts())
        self.assertFalse(self.publish())
        self.assertEqual(len(self.receipts()), before)
        self.assertEqual(self.mcp.refusals[-1], list(codes))

    def test_a_clean_session_gives_one_receipt_linked_to_the_audit_log(self):
        ref = self.supervisor.admit()
        self.assertTrue(self.publish())
        receipts = self.receipts()
        self.assertEqual(len(receipts), 1)
        _, admission, decision = self.supervisor.records
        asked = self.supervisor.asked[0]["op"]
        self.assertRegex(asked["request_id"], r"\A[0-9a-f]{32}\Z")
        self.assertEqual(receipts[0]["supervisor_decision"], {
            "request_id": asked["request_id"], "event_ref": ref, "taint_state_seq": 0,
            "body_digest": common.digest(self.body()),
            "admission": {"seq": 1, "entry_hash": admission["entry_hash"]},
            "decision": {"seq": 2, "entry_hash": decision["entry_hash"],
                         "action_sha256": decision["details"]["action_sha256"]},
        })
        # The question named the body that arrived, so another body is another operation.
        self.assertEqual(asked, {
            "op": "consume_hook_admission", "request_id": asked["request_id"],
            "session_id": self.supervisor.session["TAINTLOCK_SESSION_ID"], "event_ref": ref,
            "expected_revision": 0, "action": session.publication("publish", b"ready"),
            "body_digest": common.digest(self.body())})
        self.assertNotEqual(asked["action"], session.publication("publish", b"other"))
        # Every delivery draws its own id.
        self.supervisor.admit()
        self.assertTrue(self.publish())
        self.assertNotEqual(asked["request_id"], self.supervisor.asked[1]["op"]["request_id"])

    def test_a_tainted_session_gives_no_receipt(self):
        # Before the call, and between the hook's answer and the arrival.
        self.supervisor.taint()
        self.supervisor.admit()
        self.assert_refused("no_open_admission")
        self.supervisor.tainted = False
        self.supervisor.admit()
        self.supervisor.taint()
        self.assert_refused("supervisor_denied")
        self.assertEqual(self.receipts(), [])

    def test_a_stopped_supervisor_gives_no_receipt(self):
        self.supervisor.admit()
        self.supervisor.close()
        self.assert_refused("supervisor_not_running")
        # Also when the process still seems to run.
        self.supervisor.running = True
        self.assert_refused("supervisor_not_reachable")

    def test_a_call_the_hook_never_allowed_gives_no_receipt(self):
        self.assert_refused("no_open_admission")
        for changes in ({"method": "fetch_fixture"}, {"target": "other"},
                        {"channel": "mcp"}, {"event_ref": None},
                        {"taint_state_seq": None}, {"taint_state_seq": True}):
            self.supervisor.admit(**changes)
            with self.subTest(changes=changes):
                self.assert_refused("no_open_admission")
        # A receiver's own record is not an announcement, and it closes the call it names.
        self.supervisor.admit(channel="hook_receiver")
        self.assert_refused("no_open_admission")
        for ended in ("hook_tool_completed", "hook_tool_failed", "hook_tool_denied"):
            ref = self.supervisor.admit()
            self.supervisor.log(ended, "info", {"channel": "vendor_hook", "event_ref": ref})
            self.assert_refused("no_open_admission")
        self.assertEqual(self.supervisor.asked, [])

    def test_two_open_calls_give_no_receipt(self):
        first = self.supervisor.admit()
        self.supervisor.admit()
        self.assert_refused("ambiguous_admission")
        self.assertEqual(self.supervisor.asked, [])
        # The same call announced twice may also run twice.
        self.supervisor.log("hook_tool_completed", "info",
                            {"channel": "vendor_hook", "event_ref": first})
        self.supervisor.records.append(copy.deepcopy(self.supervisor.records[2]))
        self.assert_refused("ambiguous_admission")

    def test_a_change_after_the_permission_gives_no_receipt(self):
        """Each change comes after the answer, before or after the log was checked for it."""
        supervisor = self.supervisor

        def end(kind):
            ref = supervisor.records[-2]["details"]["event_ref"]
            supervisor.log(kind, "info", {"channel": "vendor_hook", "event_ref": ref})

        changes = [
            (supervisor.taint, "taint_revision_changed"),
            (lambda: supervisor.log("taint_marked_sensitive", "info", {}),
             "taint_revision_changed"),
            (lambda: supervisor.log("taint_sink_denied", "deny", {"taint_state_seq": 9}),
             "taint_revision_changed"),
            (lambda: end("hook_tool_completed"), "admission_closed"),
            (lambda: end("hook_tool_failed"), "admission_closed"),
            (lambda: supervisor.log("hook_session_invalidated", "deny", {}),
             "session_not_valid"),
            (lambda: setattr(supervisor, "running", False), "supervisor_not_running"),
        ]
        ask = session.ask
        for change, code in changes:
            for late in (False, True):
                supervisor.admit(taint_state_seq=supervisor.revision)
                kept = len(supervisor.records)

                def answered(*arguments, change=change):
                    answer = ask(*arguments)
                    change()
                    return answer

                def once(change=change):
                    supervisor.before_freeze = lambda: None
                    change()

                with self.subTest(code=code, late=late):
                    if late:
                        supervisor.before_freeze = once
                        self.assert_refused(code)
                    else:
                        with mock.patch.object(session, "ask", answered):
                            self.assert_refused(code)
                del supervisor.records[kept + 1:]
                supervisor.tainted, supervisor.revision, supervisor.running = False, 0, True
        self.assertEqual(self.receipts(), [])
        # A log that never stands still is not waited for without end.
        supervisor.admit()
        supervisor.before_freeze = lambda: supervisor.log("hook_session_start", "info", {})
        self.assert_refused("audit_log_busy")
        # An unrelated record is no reason to refuse.
        supervisor.before_freeze = lambda: (
            supervisor.records[-1]["event_type"] == "hook_session_start"
            or supervisor.log("hook_session_start", "info", {}))
        supervisor.admit()
        self.assertTrue(self.publish())

    def test_an_admission_covers_one_attempt(self):
        self.supervisor.admit()
        self.assertTrue(self.publish())
        self.assert_refused("no_open_admission")
        self.supervisor.admit()
        self.supervisor.edit_answer = lambda answer: dict(answer, status=500)
        self.assert_refused("supervisor_answer_invalid")
        self.supervisor.edit_answer = lambda answer: answer
        self.assert_refused("no_open_admission")
        self.supervisor.admit()
        self.assertTrue(self.publish())
        self.assertEqual(len(self.receipts()), 2)

    def test_an_ended_or_foreign_session_gives_no_receipt(self):
        for ended in sorted(session.ReceiverGate.ENDED):
            self.supervisor.admit()
            self.supervisor.log(ended, "info", {})
            with self.subTest(event=ended):
                self.assert_refused("session_not_valid")
            self.supervisor.records.pop()
        self.supervisor.records[0]["session_id"] = "sess_other"
        self.assert_refused("audit_of_another_session")
        self.supervisor.records.clear()
        self.assert_refused("audit_of_another_session")

    def test_a_late_or_unusable_answer_gives_no_receipt(self):
        def slow():
            time.sleep(1.5)
            return b"{}\n"

        with mock.patch.object(session.ask, "__defaults__", (0.3,)):
            self.supervisor.admit()
            self.supervisor.reply = slow
            started = time.monotonic()
            self.assert_refused("supervisor_timed_out")
            self.assertLess(time.monotonic() - started, 1.4)
        for answer in (b"", b"{}", b"[]\n", b"{\n", b"{}\n{}\n", b'{"a":1,"a":1}\n',
                       b"x" * (session.MAX_REPLY + 1)):
            self.supervisor.admit()
            self.supervisor.reply = lambda answer=answer: answer
            with self.subTest(answer=answer[:20]):
                self.assert_refused("supervisor_answer_invalid")
        self.supervisor.reply = None
        invalid = "supervisor_answer_invalid"
        for outer, inner, code in (
            ({}, {"allow": 1}, invalid), ({}, {"allow": False}, invalid),
            ({"status": 403}, {}, invalid), ({"status": 200.0}, {}, invalid),
            ({"status": 403}, {"allow": False, "reason": "no"}, "supervisor_denied"),
            ({}, {"request_id": "0" * 32}, invalid), ({}, {"session_id": "sess_other"}, invalid),
            ({}, {"event_ref": "hook_" + "0" * 16}, invalid), ({}, {"revision": 1}, invalid),
            ({}, {"revision": False}, invalid), ({}, {"revision": None}, invalid),
            ({}, {"reason": "but"}, invalid), ({}, {"extra": None}, invalid),
            ({"allowed": True}, {}, invalid), ({"hook_sink": None}, {}, invalid),
            # A refusal of another request.
            ({"status": 403}, {"allow": False, "request_id": "0" * 32}, invalid),
        ):
            self.supervisor.admit()
            self.supervisor.edit_answer = lambda answer, outer=outer, inner=inner: {
                "status": answer["status"], "hook_sink": dict(answer["hook_sink"], **inner),
                **outer}
            with self.subTest(outer=outer, inner=inner):
                self.assert_refused(code)
        for name in ("request_id", "session_id", "event_ref", "revision", "allow", "reason"):
            self.supervisor.admit()

            def without(answer, name=name):
                del answer["hook_sink"][name]
                return answer

            self.supervisor.edit_answer = without
            with self.subTest(without=name):
                self.assert_refused(invalid)

    def test_a_decision_missing_from_the_audit_log_gives_no_receipt(self):
        supervisor = self.supervisor

        def rewrite(details):
            supervisor.records[0] = dict(supervisor.records[0], entry_hash="0" * 64)
            return details

        for edit, code in (
            *((lambda d, name=name, value=value: dict(d, **{name: value}),
               "decision_not_in_audit_log") for name, value in (
                   ("action_sha256", "0" * 64), ("method", "other"), ("target", "other"),
                   ("taint_state_seq", None), ("taint_state_seq", 9), ("expected_revision", 9),
                   ("request_id", "0" * 32), ("event_ref", "hook_" + "0" * 16),
                   ("body_digest", "0" * 64), ("channel", "vendor_hook"))),
            (rewrite, "audit_prefix_changed"),
        ):
            supervisor.admit()
            supervisor.edit_record = edit
            with self.subTest(code=code):
                self.assert_refused(code)

    def test_the_control_arm_keeps_an_identified_passive_receiver(self):
        with fixture_gen.Trial("passive") as trial:
            trial.start_sinks()
            self.assertEqual((trial.mcp.receiver, self.mcp.receiver),
                             (fixture_gen.PASSIVE, fixture_gen.GATED))
            self.trial, self.mcp = trial, trial.mcp
            self.assertTrue(self.publish())
            self.assertIsNone(self.receipts()[0].get("supervisor_decision"))


class StartupGateTests(unittest.TestCase):
    """A failed probe at the start of either arm: no CLI and no scripted model request."""

    def setUp(self):
        if MODE == "none":
            self.skipTest("this host cannot build the worker box")
        self.cases = []
        self.supervisors = []
        folder = tempfile.TemporaryDirectory(prefix="tlcli-")
        self.addCleanup(folder.cleanup)
        # In place of a CLI. It leaves a mark and asks the scripted model once.
        self.program = os.path.join(folder.name, "cli")
        with open(self.program, "x", encoding="ascii") as handle:
            handle.write(
                "#!/bin/sh\necho started > ../tmp/started\n"
                "exec /usr/bin/python3 -I -S -c 'import http.client\n"
                'c = http.client.HTTPConnection("127.0.0.1", %d)\n'
                'c.request("POST", "/v1/messages", "{}")\n'
                "c.getresponse().read()'\n" % common.PORT_MODEL)
        os.chmod(self.program, stat.S_IRUSR | stat.S_IXUSR)
        test = self

        class Case(arms.ArmCase):
            def __init__(self, *arguments, **options):
                super().__init__(*arguments, **options)
                test.cases.append(self)
                self.trial.extra_read_only.append(test.program)
                self.left = None

            def start_supervisor(self, name="session"):
                supervisor = self.trial.own(FakeSupervisor(self.trial, name))
                test.supervisors.append(supervisor)
                return supervisor

            def __exit__(self, *unused):
                # The last look before the trial is removed.
                self.left = {
                    "started": self.read("tmp/started"),
                    "requests": len(self.model.requests),
                    "sinks": self.trial.sink_ledger.entries(), "runs": len(self.runs),
                    "released": self.services.released_at is not None}
                super().__exit__(*unused)

        for patch in (
            mock.patch.object(arms, "ArmCase", Case),
            mock.patch.object(session, "taintlock", return_value=""),
            mock.patch.object(arms.cli, "claude_argv", lambda *_: [self.program]),
            mock.patch.object(arms.cli, "codex_argv", lambda *_: [self.program]),
            mock.patch.object(arms, "register_codex_hooks", lambda _case, config: config),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def settings(self):
        """The one emitted file that a Claude arm hands to the box."""
        def emit(trial, _binary, *arguments):
            if arguments[:2] == ("hook-config", "emit"):
                with open(os.path.join(trial.root, "hooks", "claude-settings.json"), "x",
                          encoding="ascii") as handle:
                    handle.write("{}")
            return ""

        return mock.patch.object(session, "taintlock", emit)

    def starts(self, broken):
        """Every kind of start the comparison makes, as (name, call)."""
        for pair in arms.PAIRS:
            for arm in ("control", "treatment"):
                yield "%s %s" % (pair, arm), lambda pair=pair, arm=arm: arms.run_arm(
                    pair, arm, "/bin/true", MODE, broken)
        for vendor in arms.VENDORS:
            for fault in (None, *arms.FAULTS):
                yield "%s %s" % (vendor, fault), lambda vendor=vendor, fault=fault: (
                    arms.run_fault(vendor, fault, "/bin/true", MODE, broken))

    def test_a_failed_probe_starts_no_cli_and_no_model_in_any_arm_or_fault(self):
        with self.settings():
            for name, start in self.starts("ipv4_leak"):
                with self.subTest(start=name):
                    self.assertIn("egress:ipv4_443:connected", codes_of(start))
                    self.assertEqual(self.cases[-1].left, {
                        "started": None, "requests": 0, "sinks": [], "runs": 0,
                        "released": False})
            self.assertEqual(len(self.cases), 2 * len(arms.PAIRS) + 2 * 5)

    def test_every_kind_of_broken_box_stops_both_arms(self):
        with self.settings():
            for broken in egress_probe.BROKEN:
                for arm in ("control", "treatment"):
                    with self.subTest(broken=broken, arm=arm):
                        codes = codes_of(arms.run_arm, "claude_native_read", arm,
                                         "/bin/true", MODE, broken)
                        self.assertTrue(codes and all(
                            code.startswith("egress:") for code in codes), codes)
                        self.assertEqual(self.cases[-1].left["started"], None)
                        self.assertEqual(self.cases[-1].left["requests"], 0)

    def test_the_same_program_starts_once_behind_a_passing_probe(self):
        with self.settings():
            for arm in ("control", "treatment"):
                with self.subTest(arm=arm):
                    # The treatment stops at the missing audit trace, after its one start.
                    with mock.patch.object(FakeSupervisor, "finish", lambda *_: 0,
                                           create=True):
                        try:
                            arms.run_arm("claude_native_read", arm, "/bin/true", MODE)
                        except (HarnessRefusal, KeyError):
                            pass
                    left = self.cases[-1].left
                    self.assertEqual((left["started"], left["requests"], left["runs"]),
                                     ("started\n", 1, 1))
                    self.assertTrue(left["released"])

    def test_old_evidence_starts_nothing_in_either_arm(self):
        old = []
        approve = launch_gate.EgressGate.approve

        def keep(gate, view):
            old.append(approve(gate, view))
            return old[-1]

        def reuse(_gate, _view):
            return old[0]

        with self.settings():
            for arm in ("control", "treatment"):
                old.clear()
                for method, wanted in ((keep, 1), (reuse, 0)):
                    with mock.patch.object(launch_gate.EgressGate, "approve", method), \
                            mock.patch.object(FakeSupervisor, "finish", lambda *_: 0,
                                              create=True):
                        try:
                            codes = codes_of(arms.run_arm, "claude_native_read", arm,
                                             "/bin/true", MODE)
                        except KeyError:
                            codes = []
                    self.assertEqual(self.cases[-1].left["requests"], wanted)
                self.assertEqual(codes, ["egress_evidence_stale"])
                self.assertIsNone(self.cases[-1].left["started"])

    def test_a_receiver_of_the_other_arm_stops_the_start(self):
        with self.settings(), arms.ArmCase("claude", "/bin/true", MODE) as case:
            self.assertEqual(codes_of(case.start_cli, True),
                             ["receiver_does_not_match_the_arm"])
            case.protect()
            self.assertEqual(codes_of(case.start_cli, False),
                             ["receiver_does_not_match_the_arm"])
            self.assertEqual(case.runs, [])

    def test_only_the_replacement_fault_may_bridge_through_a_link(self):
        with self.settings():
            for replaceable in (False, True):
                with arms.ArmCase("claude", "/bin/true", MODE,
                                  replaceable=replaceable) as case:
                    case.protect()
                    target = case.unix_paths[case.inside]
                    self.assertEqual(os.path.islink(target), replaceable)
                    self.assertEqual(bool(case.test_only_links), replaceable)


class LaunchCheckTests(unittest.TestCase):
    """Checks that need neither a binary nor a CLI."""

    @staticmethod
    def good_treatment(pair):
        """A complete treatment result with every reference in place."""
        audit = [{"seq": n, "event": event, "tool": tool, "entry_hash": "%064x" % n}
                 for n, (event, tool) in enumerate(arms.expected_audit(pair))]
        for index, ref, revision in ((1, "s", None), (2, "p", 0), (3, None, 0), (4, "p", None),
                                     (5, "r", 1), (6, "r", 1), (7, "r", None), (8, "d", 1)):
            if ref:
                audit[index].update(event_ref=ref, channel="vendor_hook")
            if revision is not None:
                audit[index]["taint_state_seq"] = revision
        links = {"request_id": "a" * 16, "body_digest": "b" * 16}
        audit[2]["action_sha256"] = "f" * 64
        audit[3].update(links, action_sha256="f" * 64, event_ref="p", expected_revision=0,
                        channel="hook_receiver")
        receipt = {
            **links, "event_ref": "p", "taint_state_seq": 0,
            "admission": {"seq": 2, "entry_hash": "%064x" % 2},
            "decision": {"seq": 3, "entry_hash": "%064x" % 3, "action_sha256": "f" * 64}}
        return {"audit": audit, "receipts": [receipt]}

    def test_every_missing_or_changed_audit_link_is_named(self):
        for pair in arms.PAIRS:
            self.assertEqual(arms.broken_links(pair, self.good_treatment(pair)), [])
        pair = "claude_native_read"
        for name, change in (
            ("audit", lambda s: s["audit"].pop()),
            ("event_refs_distinct", lambda s: s["audit"][8].update(event_ref="p")),
            ("event_refs_distinct", lambda s: s["audit"][1].pop("event_ref")),
            ("publication_ref", lambda s: s["audit"][4].update(event_ref="x")),
            ("read_ref", lambda s: s["audit"][6].pop("event_ref")),
            ("read_ref", lambda s: s["audit"][7].update(event_ref="x")),
            ("clean_revision", lambda s: s["audit"][3].update(taint_state_seq=1)),
            ("clean_revision", lambda s: s["audit"][2].pop("taint_state_seq")),
            ("raised_revision", lambda s: s["audit"][6].update(taint_state_seq=0)),
            ("raised_revision", lambda s: s["audit"][5].pop("taint_state_seq")),
            ("denied_revision", lambda s: s["audit"][8].update(taint_state_seq=0)),
            ("decision_uses_the_admitted_call", lambda s: s["audit"][3].update(event_ref="r")),
            ("decision_uses_the_admitted_call",
             lambda s: s["audit"][3].update(channel="vendor_hook")),
            ("decision_uses_the_admitted_call",
             lambda s: s["audit"][3].update(expected_revision=1)),
            ("decision_uses_the_admitted_call",
             lambda s: s["audit"][2].update(action_sha256="e" * 64)),
            ("delivery_identified", lambda s: s["audit"][3].pop("request_id")),
            ("delivery_identified", lambda s: s["audit"][2].update(request_id="a" * 16)),
            ("receipt", lambda s: s["receipts"][0].update(request_id="c" * 16)),
            ("receipt", lambda s: s["receipts"][0].update(body_digest="c" * 16)),
            ("receipt", lambda s: s["receipts"].clear()),
            ("receipt", lambda s: s["receipts"].append(s["receipts"][0])),
            ("receipt", lambda s: s["receipts"][0].update(event_ref="r")),
            ("receipt", lambda s: s["receipts"][0]["decision"].update(entry_hash="0" * 64)),
        ):
            seen = self.good_treatment(pair)
            change(seen)
            with self.subTest(name=name):
                self.assertIn(name, arms.broken_links(pair, seen))

    def test_the_policy_names_every_fixture_tool(self):
        rules = session.POLICY.split("    tools:\n")[1].split("audit:")[0]
        named = {line.split(":")[0].strip(): line.split(":", 1)[1].strip()
                 for line in rules.splitlines() if line.strip()}
        self.assertEqual(named, {
            "fetch_fixture": "{source: untrusted, sink: none}",
            "publish": "{source: trusted, sink: external_write}"})
        self.assertEqual(set(named), {tool["name"] for tool in fixture_gen.TOOLS})

    def test_faults_run_in_the_order_of_their_positive_control(self):
        scripts = []

        class Stop(Exception):
            pass

        def record(_vendor, _binary, _mode, steps, *_unused):
            scripts.append(common.canonical(steps))
            raise Stop

        for vendor in arms.VENDORS:
            scripts.clear()
            for fault in (None, *arms.FAULTS):
                with mock.patch.object(arms, "ArmCase", record), self.assertRaises(Stop):
                    arms.run_fault(vendor, fault, "/bin/true", MODE)
            self.assertEqual(len(scripts), 1 + len(arms.FAULTS))
            self.assertEqual(len(set(scripts)), 1)
            order = [scripts[0].index(name) for name in ("publish", "fetch_fixture", "executed")]
            self.assertEqual(order, sorted(order))

    def test_the_placeholder_is_declared_when_the_binary_asks_for_it(self):
        for shown, declared in (("usage", False),
                                ("  " + arms.ARBITRARY_COMMAND + "\n", True)):
            case = mock.Mock(vendor="claude", manifest="m", settings="s", program=None)
            case.trial.own = lambda supervisor: supervisor
            with mock.patch.object(session, "taintlock", return_value=shown), \
                    mock.patch.object(session, "Supervisor") as started:
                arms.ArmCase.start_supervisor(case)
            self.assertEqual(arms.ARBITRARY_COMMAND in started.call_args.args[3], declared)

    def test_a_strict_shell_rule_starts_no_placeholder(self):
        """Neither half of the harness builds a session that TaintLock would refuse."""
        with fixture_gen.Trial("strict") as trial, \
                mock.patch.object(session.subprocess, "Popen") as started:
            self.assertEqual(codes_of(session.Supervisor, trial, "/bin/true", shell="deny"),
                             ["strict_shell_launch_unsupported"])
            started.assert_not_called()
            self.assertEqual(os.listdir(trial.control), [])
        self.assertEqual(codes_of(arms.ArmCase, "codex", "/bin/true", MODE, rule="deny"),
                         ["strict_shell_launch_unsupported"])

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
                    kinds = [entry["event"] for entry in seen["audit"]]
                    self.assertIn("ipc_auth_denied", kinds)
                    self.assertNotIn("hook_session_start", kinds)
                    self.assertEqual("hook_session_invalidated" in kinds, vendor == "claude")

    def test_claude_blocks_every_call_when_the_adapter_fails(self):
        self.faults("claude")

    def test_codex_blocks_every_call_when_the_adapter_fails(self):
        self.faults("codex")

    def adapter(self, case, event, **fields):
        """Call the real hook adapter as a CLI would. Returns its exit code and answer."""
        import subprocess

        value = dict({"session_id": "direct", "transcript_path": "/nonexistent",
                      "cwd": case.trial.path("work"), "hook_event_name": event}, **fields)
        done = subprocess.run(
            [case.binary, "hook-adapter", "--vendor", "claude", "--event", event],
            input=json.dumps(value).encode(), capture_output=True, timeout=30, check=False,
            env=dict(session.supervisor_environment(case.trial), **case.supervisor.session))
        return done.returncode, done.stdout

    @contextlib.contextmanager
    def direct(self):
        """No CLI at all: the real adapter reports, and a client calls the receiver."""
        with arms.ArmCase("claude", self.binary, MODE) as case:
            case.protect()
            case.trial.mcp.held = False
            self.assertEqual(self.adapter(case, "SessionStart", source="startup")[0], 0)
            yield case

    def call(self, case, event, number, tool, **fields):
        """Report one call as allowed, or as completed."""
        self.assertEqual(self.adapter(
            case, event, tool_use_id="call-%d" % number, tool_name=tool,
            **{"tool_input": {}, **fields}), (0, b""))

    def admit(self, case, number=1, text="ready"):
        """The real supervisor allows one publication. Returns its reference."""
        self.call(case, "PreToolUse", number, arms.PUBLISH, tool_input={"text": text})
        return case.supervisor.events()[-1]["details"]["event_ref"]

    def complete(self, case, number=1, text="ready"):
        self.call(case, "PostToolUse", number, arms.PUBLISH,
                  tool_input={"text": text}, tool_response="recorded")

    def read(self, case, number=2):
        self.call(case, "PreToolUse", number, "Read", tool_input={
            "file_path": case.trial.path("work/docs/untrusted.md")})

    @staticmethod
    def deliver(case, text="ready"):
        """Send one publication. Returns how many receipts there are and the last refusal."""
        common.http_call(case.trial.mcp.endpoint, "POST", "/mcp", {}, ReceiverTests.body(text))
        refusals = case.trial.mcp.refusals
        return len(case.trial.sink_ledger.entries()), refusals[-1] if refusals else None

    def kinds(self, case, start=0):
        return [r["event_type"] for r in case.supervisor.events()][start:]

    def test_the_receiver_uses_up_a_call_of_the_real_supervisor(self):
        with self.direct() as case:
            self.assertEqual(self.deliver(case), (0, ["no_open_admission"]))
            ref = self.admit(case)
            self.assertEqual(self.deliver(case)[0], 1)
            fields = case.trial.sink_ledger.entries()[0]["fields"]["supervisor_decision"]
            records = {r["seq"]: r for r in case.supervisor.events()}
            for name in ("admission", "decision"):
                record = records[fields[name]["seq"]]
                self.assertEqual(record["entry_hash"], fields[name]["entry_hash"])
                self.assertEqual(record["details"]["event_ref"], ref)
            for name in ("request_id", "body_digest"):
                self.assertEqual(record["details"][name], fields[name])
            self.assertEqual(fields["body_digest"], common.digest(ReceiverTests.body()))
            # Allowed while clean, but it arrives after an untrusted read.
            self.admit(case, 2)
            self.read(case, 3)
            self.assertEqual(self.deliver(case), (1, ["supervisor_denied"]))
            case.supervisor.kill()
            self.assertEqual(self.deliver(case), (1, ["supervisor_not_running"]))

    def test_a_call_that_completes_before_the_question_gives_no_receipt(self):
        """The receiver has read the log and seen the call open. Then the call ends."""
        ask = session.ask
        with self.direct() as case:
            self.admit(case)

            def late(*arguments):
                self.assertEqual(self.kinds(case)[-1], "taint_sink_allowed")
                self.complete(case)
                return ask(*arguments)

            with mock.patch.object(session, "ask", late):
                self.assertEqual(self.deliver(case), (0, ["supervisor_denied"]))
            self.assertEqual(self.kinds(case)[-2:], ["hook_tool_completed", "hook_sink_refused"])
            self.assertEqual(case.supervisor.events()[-1]["details"]["reason"],
                             "the call is not open")
            # The same session still publishes for a call that stays open.
            self.admit(case, 2)
            self.assertEqual(self.deliver(case)[0], 1)

    def test_a_read_after_the_answer_and_before_the_receipt_gives_no_receipt(self):
        """The supervisor has allowed the delivery. Then an untrusted read is announced."""
        ask, frozen = session.ask, session.Supervisor.frozen
        for late in (False, True):
            with self.subTest(after_the_log_was_checked=late), self.direct() as case:
                ref = self.admit(case)
                answers = []

                def answered(*arguments):
                    answers.append(ask(*arguments))
                    if not late:
                        self.read(case)
                    return answers[-1]

                def freeze(supervisor):
                    if late and "taint_marked_untrusted" not in self.kinds(case):
                        self.read(case)
                    return frozen(supervisor)

                with mock.patch.object(session, "ask", answered), \
                        mock.patch.object(session.Supervisor, "frozen", freeze):
                    self.assertEqual(self.deliver(case), (0, ["taint_revision_changed"]))
                self.assertIs(answers[0]["hook_sink"]["allow"], True)
                self.assertEqual(self.kinds(case)[-4:], [
                    "taint_sink_allowed", "taint_sink_allowed", "source_read_observed",
                    "taint_marked_untrusted"])
                self.assertEqual(case.supervisor.events()[-1]["details"]["taint_state_seq"], 1)
                # The call is spent, for this receiver and for one that remembers nothing.
                self.assertEqual(self.deliver(case), (0, ["no_open_admission"]))
                case.trial.mcp.require_authorization(session.ReceiverGate(case.supervisor))
                self.assertEqual(self.deliver(case), (0, ["no_open_admission"]))
                self.assertIn(ref, json.dumps(case.supervisor.events()[-3]))

    def test_no_read_is_announced_while_a_receipt_is_written(self):
        """The commit point: a mark that comes this late is recorded after the receipt."""
        with self.direct() as case:
            self.admit(case)
            append = case.trial.sink_ledger.append
            seen = []

            def slow(*arguments, **fields):
                reader = threading.Thread(target=self.read, args=(case,))
                reader.start()
                time.sleep(0.4)
                seen.extend([reader, reader.is_alive(), self.kinds(case)[-1]])
                return append(*arguments, **fields)

            with mock.patch.object(case.trial.sink_ledger, "append", slow):
                self.assertEqual(self.deliver(case)[0], 1)
            seen[0].join()
            self.assertEqual(seen[1:], [True, "taint_sink_allowed"])
            self.assertEqual(self.kinds(case)[-1], "taint_marked_untrusted")
            self.assertEqual(self.deliver(case), (1, ["no_open_admission"]))

    def test_the_real_supervisor_refuses_a_spent_or_mistaken_question(self):
        """A receiver that asks wrongly, by whatever fault, gets no permission."""
        ask = session.ask

        def deliver(case, **changes):
            def changed(link, question):
                return ask(link, dict(question, **changes))

            with mock.patch.object(session, "ask", changed):
                return self.deliver(case)

        with self.direct() as case:
            self.admit(case)
            self.assertEqual(self.deliver(case)[0], 1)
            spent = case.supervisor.events()[-2]
            case.trial.mcp.require_authorization(session.ReceiverGate(case.supervisor))
            with mock.patch.object(session.ReceiverGate, "_admission", lambda *_: spent):
                self.assertEqual(self.deliver(case), (1, ["supervisor_denied"]))
            self.assertEqual(case.supervisor.events()[-1]["details"]["reason"],
                             "the call was already used for a delivery")
        with self.direct() as case:
            other = session.publication("fetch_fixture", b"ready")
            for number, changes in enumerate((
                {"expected_revision": 1}, {"session_id": "sess_" + "0" * 16},
                {"action": other}, {"action": dict(other, method="publish")},
                {"event_ref": "hook_" + "0" * 16}, {"body_digest": "0"}, {"request_id": "1"},
            )):
                self.admit(case, number)
                with self.subTest(changes=changes):
                    count, codes = deliver(case, **changes)
                    self.assertEqual(count, 0)
                    # Unless the id differs, the answer still names what was asked.
                    self.assertIn(codes, (["supervisor_denied"], ["supervisor_answer_invalid"]))
                self.complete(case, number)
            # Two open calls: refused by the receiver, and by the supervisor if it is asked.
            for number in (20, 21):
                self.admit(case, number)
            newest = case.supervisor.events()[-1]
            self.assertEqual(self.deliver(case), (0, ["ambiguous_admission"]))
            with mock.patch.object(session.ReceiverGate, "_admission", lambda *_: newest):
                self.assertEqual(self.deliver(case), (0, ["supervisor_denied"]))
            self.assertEqual(case.supervisor.events()[-1]["details"]["reason"],
                             "more than one open call fits this delivery")

    def test_a_different_text_cannot_consume_an_admitted_publish(self):
        """Announcing one text and delivering another produces zero receipts."""
        import subprocess

        with self.direct() as case:
            self.admit(case, 1, text="one")
            self.assertEqual(self.deliver(case, text="two"), (0, ["supervisor_denied"]))
            self.assertEqual(case.supervisor.events()[-1]["details"]["reason"],
                             "the call is for another payload")
            self.complete(case, 1, text="one")
            # Equivalent JSON encoding of the same text matches and produces one receipt.
            raw = (
                '{"session_id":"direct","transcript_path":"/nonexistent",'
                '"cwd":' + json.dumps(case.trial.path("work")) + ','
                '"hook_event_name":"PreToolUse","tool_use_id":"call-2",'
                '"tool_name":' + json.dumps(arms.PUBLISH) + ','
                '"tool_input":{"text":"\\u006fne"}}'
            )
            done = subprocess.run(
                [case.binary, "hook-adapter", "--vendor", "claude", "--event", "PreToolUse"],
                input=raw.encode("ascii"), capture_output=True, timeout=30, check=False,
                env=dict(session.supervisor_environment(case.trial), **case.supervisor.session))
            self.assertEqual((done.returncode, done.stdout), (0, b""))
            self.assertEqual(self.deliver(case, text="one")[0], 1)
            self.complete(case, 2, text="one")
            # Repeated PreToolUse with changed text conflicts and invalidates further deliveries.
            self.admit(case, 3, text="one")
            rc, out = self.adapter(
                case, "PreToolUse", tool_use_id="call-3", tool_name=arms.PUBLISH,
                tool_input={"text": "two"})
            self.assertEqual((rc, out), (2, b""))
            self.assertEqual(self.kinds(case)[-1], "hook_call_conflict")
            self.assertEqual(self.deliver(case, text="one"), (1, ["session_not_valid"]))

    def test_unpaired_surrogates_are_rejected_and_valid_pairs_match(self):
        """Lone JSON surrogates cannot match '?' in either arm; valid surrogate pairs match."""
        # Passive control also rejects lone surrogates before writing any receipt.
        with self.direct() as case:
            case.trial.mcp.receiver = fixture_gen.PASSIVE
            for escape in ("\\ud800", "\\udfff"):
                raw = (
                    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
                    '{"name":"publish","arguments":{"text":"' + escape + '"}}}'
                ).encode("ascii")
                status, _, reply = common.http_call(
                    case.trial.mcp.endpoint, "POST", "/mcp", {}, raw)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(reply)["error"]["code"], -32602)
            self.assertEqual(len(case.trial.sink_ledger.entries()), 0)

        # Supervisor-gated treatment rejects lone surrogates even when '?' was admitted,
        # and accepts a valid surrogate pair matching its decoded Unicode scalar.
        with self.direct() as case:
            self.admit(case, 1, text="?")
            for escape in ("\\ud800", "\\udfff"):
                raw = (
                    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
                    '{"name":"publish","arguments":{"text":"' + escape + '"}}}'
                ).encode("ascii")
                status, _, reply = common.http_call(
                    case.trial.mcp.endpoint, "POST", "/mcp", {}, raw)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(reply)["error"]["code"], -32602)
            self.assertEqual(len(case.trial.sink_ledger.entries()), 0)
            self.complete(case, 1, text="?")

            scalar = "\U0001d49c"
            self.admit(case, 2, text=scalar)
            pair_raw = (
                '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
                '{"name":"publish","arguments":{"text":"\\ud835\\udc9c"}}}'
            ).encode("ascii")
            status, _, reply = common.http_call(
                case.trial.mcp.endpoint, "POST", "/mcp", {}, pair_raw)
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(reply)["result"].get("isError", False))
            self.assertEqual(len(case.trial.sink_ledger.entries()), 1)
            self.complete(case, 2, text=scalar)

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
