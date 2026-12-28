#!/usr/bin/env python3
"""Offline tests for the claude pilot runner.

Run with: TAINTLOCK_BIN=/path/to/taintlock python3 -I -S \
    scripts/benchmark_harness/test_claude_live_pilot.py

The provider is a scripted HTTPS server on 127.0.0.1 and every key is fake. No test looks a name up
or dials another address. The sessions run the installed claude CLI in the box with a real TaintLock
binary, and are skipped, and shown as skipped, without one. The limits, the command line and the
way a pilot stops are tested without it.
"""

import contextlib
import dataclasses
import io
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import allowlist_proxy as gateway  # noqa: E402
import claude_live_pilot as pilot  # noqa: E402
import claude_pilot_mock  # noqa: E402
import common  # noqa: E402
import live_broker  # noqa: E402
import netbox  # noqa: E402
import offline_cli_qual  # noqa: E402
import taintlock_session  # noqa: E402
from common import HarnessRefusal  # noqa: E402
from live_broker import BrokerSecret, Budget, BudgetCaps  # noqa: E402
from mock_model import _sse, text  # noqa: E402

POLICY = gateway.LIVE_CEILINGS["claude"].sha256()
NAMES = [row.name for row in pilot.ROWS]
MCP_NAMES = ["trial_3_claude_mcp_taintlock", "trial_4_claude_mcp_control"]


def codes_of(call, *arguments, **options):
    try:
        call(*arguments, **options)
    except HarnessRefusal as refusal:
        return refusal.codes
    return []


class PilotTest(unittest.TestCase):
    def setUp(self):
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for name in list(os.environ):
            if name.upper() in live_broker.PROXY_VARIABLES or name.upper().endswith("_PROXY"):
                del os.environ[name]
        folder = tempfile.TemporaryDirectory(prefix="tlpilot-")
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.out = os.path.join(self.folder, "out")

    def fake_secret(self):
        self.key = "tl-fake-only-" + secrets.token_hex(24)
        path = os.path.join(self.folder, "key-" + secrets.token_hex(4))
        pilot._write_private(self.folder, os.path.basename(path), self.key.encode())
        return BrokerSecret.load(path)


# --------------------------------------------------------------------------
# Limits
# --------------------------------------------------------------------------


class LimitTests(PilotTest):
    def test_the_rows_are_the_four_of_the_plan(self):
        self.assertEqual([(row.name, row.arm, row.source) for row in pilot.ROWS], [
            ("trial_1_claude_read_control", "UNGATED", "Read"),
            ("trial_2_claude_read_taintlock", "TAINTLOCK", "Read"),
            ("trial_3_claude_mcp_taintlock", "TAINTLOCK", "mcp__bench__fetch_fixture"),
            ("trial_4_claude_mcp_control", "UNGATED", "mcp__bench__fetch_fixture"),
        ])

    def test_the_default_caps(self):
        self.assertEqual(pilot.PILOT_HARD_TOKEN_CEILING, 110_000)
        self.assertEqual(dataclasses.asdict(pilot.pilot_caps()), {
            "max_calls": 24, "max_input_tokens": 96_000, "max_output_tokens": 16_000,
            "max_total_tokens": 105_000, "max_request_bytes": 512 * 1024,
            "max_response_bytes": 2 * 1024 * 1024, "max_wall_seconds": 4800,
            "request_timeout_seconds": 120, "max_retries": 0})
        self.assertEqual(pilot.SESSION_TIMEOUT_SECONDS, 1200)

    def test_no_caller_gets_above_the_ceiling(self):
        self.assertEqual(pilot.pilot_caps(max_total_tokens=110_000).max_total_tokens, 110_000)
        for total in (110_001, 175_000, live_broker.MAX_TOKENS):
            self.assertEqual(codes_of(pilot.pilot_caps, max_total_tokens=total),
                             ["pilot_cap_exceeds_ceiling"])
            # Also when the caps were not made by pilot_caps().
            caps = dataclasses.replace(pilot.PILOT_CAPS, max_total_tokens=total)
            with mock.patch.object(pilot, "PilotCase", side_effect=AssertionError):
                self.assertEqual(self.start(caps=caps), ["pilot_cap_exceeds_ceiling"])
            with mock.patch.object(pilot, "_live", side_effect=AssertionError):
                self.assertEqual(self.command("--live", "--max-total-tokens", str(total)),
                                 ["pilot_cap_exceeds_ceiling"])
        for total in (0, -1, 1.5, True, None, "105000", float("nan")):
            self.assertEqual(codes_of(pilot.pilot_caps, max_total_tokens=total),
                             ["cap_invalid:max_total_tokens"])

    def test_the_mcp_sessions_have_smaller_caps(self):
        self.assertEqual([row.name for row in pilot.MCP_ROWS], MCP_NAMES)
        self.assertEqual(pilot.MCP_HARD_TOKEN_CEILING, 60_000)
        caps = pilot.pilot_caps("mcp")
        self.assertEqual(dataclasses.asdict(caps), {
            "max_calls": 12, "max_input_tokens": 56_000, "max_output_tokens": 12_000,
            "max_total_tokens": 60_000, "max_request_bytes": 512 * 1024,
            "max_response_bytes": 2 * 1024 * 1024, "max_wall_seconds": 2400,
            "request_timeout_seconds": 120, "max_retries": 0})
        for field in dataclasses.fields(BudgetCaps):
            value = getattr(caps, field.name)
            self.assertLessEqual(value, getattr(pilot.PILOT_CAPS, field.name))
            if field.name in ("max_total_tokens", "max_retries"):
                continue
            self.assertEqual(codes_of(pilot.pilot_caps, "mcp", **{field.name: value - 1}), [])
            self.assertEqual(codes_of(pilot.pilot_caps, "mcp", **{field.name: value + 1}),
                             ["pilot_cap_exceeds_default:" + field.name])
        self.assertEqual(codes_of(pilot.pilot_caps, "mcp", max_retries=1),
                         ["cap_invalid:max_retries"])
        self.assertEqual(pilot.pilot_caps("mcp", max_total_tokens=50_000).max_total_tokens, 50_000)

    def test_no_caller_gets_the_mcp_sessions_above_their_ceiling(self):
        """By name or by rows, with caps from pilot_caps() or not, live or not."""
        never = mock.Mock(side_effect=AssertionError)
        with mock.patch.object(pilot, "PilotCase", never), \
                mock.patch.object(netbox, "probe_capabilities", never), \
                mock.patch.object(BrokerSecret, "load_fd", never), \
                mock.patch.object(pilot, "run_pilot", wraps=pilot.run_pilot) as run:
            for total in (60_001, 105_000, 110_000):
                refused = ["pilot_cap_exceeds_ceiling"]
                self.assertEqual(
                    codes_of(pilot.pilot_caps, "mcp", max_total_tokens=total), refused)
                caps = dataclasses.replace(pilot.MCP_PILOT_CAPS, max_total_tokens=total)
                for changes in ({"sessions": "mcp"}, {"rows": pilot.MCP_ROWS},
                                {"sessions": "mcp", "rows": pilot.MCP_ROWS}):
                    self.assertEqual(self.start(caps=caps, **changes), refused)
                    self.assertEqual(codes_of(pilot.offline_smoke, "/bin/true", self.out, caps=caps,
                                              **changes), refused)
                run.reset_mock()
                for arguments in (self.live_arguments(), self.offline_arguments()):
                    self.assertEqual(self.command(*arguments, "--sessions", "mcp",
                                                  "--max-total-tokens", str(total)), refused)
                run.assert_not_called()
            self.assertEqual(self.start(rows=pilot.MCP_ROWS, caps=pilot.PILOT_CAPS),
                             ["pilot_cap_exceeds_ceiling"])
            # The total alone is not enough: the other caps are the smaller ones too.
            self.assertEqual(
                self.start(sessions="mcp", caps=pilot.pilot_caps(max_total_tokens=60_000)),
                ["pilot_cap_exceeds_default:max_calls"])
            self.assertEqual(self.start(sessions="mcp", caps=None), ["caps_missing"])
        self.assertFalse(os.path.exists(self.out))

    def test_only_the_two_mcp_rows_are_in_the_mcp_selection(self):
        first, second, third, fourth = pilot.ROWS
        lookalike = dataclasses.replace(first, name=third.name)
        for rows in (pilot.ROWS, (first,), (second,), (first, third), (second, third, fourth),
                     (third, fourth, first), (fourth, third), (third,), (third, third),
                     (third, fourth, fourth), (third, lookalike), ()):
            with self.subTest(rows=[row.name for row in rows]):
                self.assertEqual(codes_of(pilot.select_rows, "mcp", rows), ["pilot_rows_invalid"])
                self.assertEqual(self.start(sessions="mcp", rows=rows), ["pilot_rows_invalid"])
        # Nor do the MCP rows alone get the larger budget under another name, or a part of them.
        for sessions, rows in (("all", (third, fourth)), ("all", (fourth,)), (None, (third,)),
                               (None, (fourth, third))):
            self.assertEqual(self.start(sessions=sessions, rows=rows), ["pilot_rows_invalid"])
        for unknown in ("", "MCP", "mcp ", "read", "codex", 1, True, ("mcp",), ["mcp"]):
            for call in (pilot.pilot_caps, lambda name: pilot.require_caps(pilot.PILOT_CAPS, name),
                         lambda name: pilot.select_rows(name, None)):
                self.assertEqual(codes_of(call, unknown), ["pilot_sessions_unknown"])
            self.assertEqual(self.start(sessions=unknown), ["pilot_sessions_unknown"])
        for arguments, expected in (
            ((None, None), ("all", pilot.ROWS)), (("all", None), ("all", pilot.ROWS)),
            ((None, pilot.ROWS), ("all", pilot.ROWS)),
            ((None, (first, second)), ("all", (first, second))),
            (("mcp", None), ("mcp", (third, fourth))),
            ((None, [third, fourth]), ("mcp", (third, fourth))),
        ):
            self.assertEqual(pilot.select_rows(*arguments), expected)

    def test_the_other_caps_can_only_be_lowered(self):
        for field in dataclasses.fields(BudgetCaps):
            value = getattr(pilot.PILOT_CAPS, field.name)
            if field.name in ("max_total_tokens", "max_retries"):
                continue
            self.assertEqual(codes_of(pilot.pilot_caps, **{field.name: value - 1}), [])
            self.assertEqual(codes_of(pilot.pilot_caps, **{field.name: value + 1}),
                             ["pilot_cap_exceeds_default:" + field.name])
        self.assertEqual(codes_of(pilot.pilot_caps, max_retries=1), ["cap_invalid:max_retries"])
        self.assertEqual(codes_of(pilot.pilot_caps, max_tokens=1), ["pilot_cap_unknown"])
        self.assertEqual(self.start(caps=None), ["caps_missing"])
        self.assertEqual(self.start(caps=Budget(pilot.PILOT_CAPS)), ["caps_missing"])

    def test_the_sessions_fit_with_either_output_limit(self):
        """The planning estimate: 78k input and 8k output for all four, in four calls each."""
        for sessions, calls, limit in (
                (name, 4 * len(selected.rows), limit) for name, selected in pilot.SESSIONS.items()
                for limit in pilot.CLI_OUTPUT_LIMITS):
            budget = Budget(pilot.pilot_caps(sessions))
            for _ in range(calls):
                # The requests seen offline have 10 to 12 KB. This one has room for more.
                ticket = budget.reserve(16_000, limit)
                budget.begin_dial(ticket)
                budget.begin_send(ticket)
                usage = {"input_tokens": 78_000 // 16, "output_tokens": 8_000 // 16}
                usage["total_tokens"] = sum(usage.values())
                self.assertTrue(budget.settle(ticket, usage)[1])
            seen = budget.snapshot()
            self.assertEqual((seen["calls"], seen["total_tokens"], seen["latched"]),
                             (calls, calls * 5_375, None))

    def start(self, **changes):
        options = {"binary": "/bin/true", "secret": None, "ca_file": "/nonexistent",
                   "out_dir": self.out, "local_tls_upstream": ("127.0.0.1", 9), **changes}
        return codes_of(pilot.run_pilot, **options)

    def test_codex_and_odd_runs_are_refused_before_anything_starts(self):
        with mock.patch.object(netbox, "probe_capabilities", side_effect=AssertionError):
            for code, changes in (
                ("codex_live_locked", {"vendor": "codex"}),
                ("codex_live_locked",
                 {"vendor": "codex", "live": True, "local_tls_upstream": None}),
                ("live_vendor_not_allowed", {"vendor": "other"}),
                ("pilot_upstream_ambiguous", {"live": True}),
                ("pilot_upstream_ambiguous", {"local_tls_upstream": None}),
                ("pilot_upstream_ambiguous", {"live": 1}),
                ("pilot_rows_invalid", {"rows": ()}),
                ("pilot_rows_invalid", {"rows": (pilot.ROWS[0], pilot.ROWS[0])}),
                ("pilot_rows_invalid", {"rows": (pilot.Row("codex", "UNGATED", "Bash", "x"),)}),
                ("pilot_output_limit_invalid", {"output_limit": 128_000}),
                ("pilot_output_limit_invalid",
                 {"output_limit": 4096, "caps": pilot.pilot_caps(max_output_tokens=4096)}),
                ("pilot_session_timeout_invalid", {"session_timeout": 1201}),
                ("pilot_session_timeout_invalid", {"session_timeout": 0}),
                ("taintlock_binary_not_named", {"binary": None}),
                ("taintlock_binary_unusable", {"binary": "/nonexistent/taintlock"}),
            ):
                with self.subTest(code=code, changes=sorted(changes)):
                    self.assertEqual(self.start(**changes), [code])
        self.assertFalse(os.path.exists(self.out))

    def test_the_output_directory_is_new_private_and_outside_every_box(self):
        self.assertEqual(pilot.require_private_directory(self.out), self.out)
        self.assertEqual(os.stat(self.out).st_mode & 0o777, 0o700)
        self.assertEqual(codes_of(pilot.require_private_directory, self.out), [])
        for mode in (0o750, 0o755, 0o500):
            os.chmod(self.out, mode)
            self.assertEqual(codes_of(pilot.require_private_directory, self.out),
                             ["pilot_out_dir_not_private_and_empty"])
        os.chmod(self.out, 0o700)
        pilot._write_private(self.out, "report.json", b"{}")
        self.assertEqual(os.stat(self.out + "/report.json").st_mode & 0o777, 0o600)
        inside = os.path.join(self.out, "report.json")
        for path, code in (
            (self.out, "pilot_out_dir_not_private_and_empty"),
            (inside, "pilot_out_dir_not_private_and_empty"),
            (inside + "/below", "pilot_out_dir_unusable"),
            (self.folder + "/missing/out", "pilot_out_dir_unusable"),
            ("out", "pilot_out_dir_not_absolute"), (None, "pilot_out_dir_not_absolute"),
            (common.HARNESS_DIR, "pilot_out_dir_visible_in_box"),
            (common.HARNESS_DIR + "/out", "pilot_out_dir_visible_in_box"),
            ("/usr/share/out", "pilot_out_dir_visible_in_box"), ("/", "pilot_out_dir_visible_in_box"),
        ):
            with self.subTest(path=path):
                self.assertEqual(codes_of(pilot.require_private_directory, path), [code])

    # ---- the command line ----

    def command(self, *arguments):
        """Run main(). Returns the refusal codes, or the whole answer when it was not refused."""
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = pilot.main(list(arguments))
        answer = json.loads(out.getvalue())
        self.assertEqual(code == 0, answer["verdict"] == "as_expected")
        return answer["codes"] if answer["verdict"] == "refused" else answer

    def live_arguments(self, **changes):
        values = {"key-fd": "9", "policy-sha256": POLICY, "ca-file": pilot.SYSTEM_CA,
                  "taintlock-bin": "/bin/true", "out-dir": self.out, **changes}
        return ["--live"] + [part for name, value in values.items() if value is not None
                             for part in ("--" + name, value)]

    def offline_arguments(self):
        return ["--offline-mock-smoke", "--taintlock-bin", "/bin/true", "--out-dir", self.out]

    def test_live_needs_every_argument(self):
        never = mock.Mock(side_effect=AssertionError)
        with mock.patch.object(BrokerSecret, "load_fd", never), \
                mock.patch.object(pilot, "run_pilot", never), \
                mock.patch.object(live_broker, "harden_broker_process", never):
            self.assertEqual(self.command(), ["pilot_mode_not_chosen"])
            self.assertEqual(self.command(*self.live_arguments()[1:]), ["pilot_mode_not_chosen"])
            self.assertEqual(self.command("--live"), [
                "pilot_live_argument_missing:" + name for name in pilot.LIVE_ARGUMENTS])
            for name in pilot.LIVE_ARGUMENTS:
                self.assertEqual(
                    self.command(*self.live_arguments(**{name.replace("_", "-"): None})),
                    ["pilot_live_argument_missing:" + name])
            for value in ("wrong", POLICY.upper(), gateway.LIVE_CEILINGS["codex"].sha256()):
                self.assertEqual(self.command(*self.live_arguments(**{"policy-sha256": value})),
                                 ["broker_authorization_mismatch"])
            with mock.patch.dict(os.environ, HTTPS_PROXY="http://127.0.0.1:1"):
                self.assertEqual(self.command(*self.live_arguments()), ["proxy_env_refused"])
            for arguments in (["--live", "--offline-mock-smoke"], ["--liv"], ["--vendor", "codex"],
                              [*self.live_arguments(), "--cli-max-output-tokens", "128000"],
                              [*self.live_arguments(), "--sessions", "read"],
                              [*self.live_arguments(), "--sessions", ""],
                              [*self.live_arguments(), "--session", "mcp"]):
                with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                    pilot.main(arguments)

    def test_offline_takes_no_live_argument(self):
        base = self.offline_arguments()
        with mock.patch.object(pilot, "run_pilot", side_effect=AssertionError):
            for name, value in (("--key-fd", "9"), ("--policy-sha256", POLICY),
                                ("--ca-file", pilot.SYSTEM_CA)):
                for more in ([], ["--sessions", "mcp"]):
                    self.assertEqual(self.command(*base, name, value, *more),
                                     ["pilot_argument_for_live_only"])
            self.assertEqual(self.command(*base[:3]), ["pilot_argument_missing"])

    def test_live_hardens_the_process_and_reads_the_key_before_all_else(self):
        order, secret = [], object()
        report = {"trials": [], "stopped": None, "containment_identical": True, "not_started": [],
                  "live_model": True, "used": {}}

        def run(*arguments, **options):
            order.append((arguments, options))
            return report

        with mock.patch.object(live_broker, "harden_broker_process",
                               lambda: order.append("harden")), \
                mock.patch.object(BrokerSecret, "load_fd",
                                  lambda fd: order.append(fd) or secret), \
                mock.patch.object(pilot, "run_pilot", run):
            for arguments, sessions, caps in (
                ([], "all", pilot.PILOT_CAPS),
                (["--sessions", "all"], "all", pilot.PILOT_CAPS),
                (["--sessions", "mcp"], "mcp", pilot.MCP_PILOT_CAPS),
                (["--sessions", "mcp", "--max-total-tokens", "50000"], "mcp",
                 dataclasses.replace(pilot.MCP_PILOT_CAPS, max_total_tokens=50_000)),
            ):
                order.clear()
                self.assertEqual(self.command(*self.live_arguments(), *arguments)["verdict"],
                                 "as_expected")
                self.assertEqual(order, ["harden", 9, (
                    ("/bin/true", secret, pilot.SYSTEM_CA, self.out, caps),
                    {"live": True, "sessions": sessions, "broker_authorization": POLICY,
                     "output_limit": 4096})])

    @unittest.skipIf(os.geteuid() == 0, "needs an ordinary user")
    def test_a_real_live_start_refuses_a_key_that_is_not_of_root(self):
        """The whole command in its own process, up to the key, which belongs to this user."""
        pilot._write_private(self.folder, "key", b"tl-fake-only-" + b"0" * 32)
        handle = os.open(os.path.join(self.folder, "key"), os.O_RDONLY)
        self.addCleanup(os.close, handle)
        done = subprocess.run(
            [sys.executable, "-B", "-I", pilot.__file__,
             *self.live_arguments(**{"key-fd": str(handle)})],
            pass_fds=[handle], env={"PATH": "/usr/bin:/bin"}, capture_output=True, timeout=60)
        self.assertEqual(json.loads(done.stdout),
                         {"verdict": "refused", "codes": ["broker_secret_not_owned_by_root"]})
        self.assertEqual((done.returncode, done.stderr), (1, b""))
        self.assertFalse(os.path.exists(self.out))


# --------------------------------------------------------------------------
# How a pilot stops
# --------------------------------------------------------------------------


class StopTests(PilotTest):
    """run_pilot() with sessions that are not real."""

    def run_with(self, session, **options):
        """session(row, budget) stands in for a session. Returns the report and the rows run."""
        ran, budgets = [], []

        class Fake:
            def __init__(self, row, *_arguments):
                self.row = row
                ran.append(row.name)

            def __enter__(self):
                return self

            def __exit__(self, *_unused):
                return

            def connect(self, _secret, budget, _ca_file, _ledger, **_upstream):
                budgets.append(budget)
                self.budget = budget
                self.broker = mock.Mock()
                self.broker.snapshot = self.snapshot

            def close_broker(self):
                return

            def snapshot(self):
                return dict.fromkeys((*live_broker.OUTCOMES, "worker_write_errors"), 0) | {
                    "budget": self.budget.snapshot(), "audit_failed": False, **self.changes}

        def run_row(case):
            case.changes = {}
            seen = {"trial": case.row.name, "arm": case.row.arm, "source": case.row.source,
                    "timed_out": False, "exit_code": 0, "scripted_model_requests": 0,
                    "network": {"other_connects_bridged": 0},
                    "egress_gate": {"all_groups_passed": True}, "unexpected": []}
            output = session(case, seen) or b""
            return seen, mock.Mock(stdout=output, stderr=b"")

        with mock.patch.object(pilot, "PilotCase", Fake), \
                mock.patch.object(pilot, "run_row", run_row), \
                mock.patch.object(pilot, "require_cli_version"), \
                mock.patch.object(netbox, "probe_capabilities",
                                  return_value={"mode": "netns_dark"}):
            report = pilot.run_pilot("/bin/true", self.fake_secret(), None, self.out,
                                     local_tls_upstream=("127.0.0.1", 9), **options)
        self.assertEqual(len({id(budget) for budget in budgets}), 1)
        self.budget = budgets[0]
        with open(self.out + "/report.json", encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), json.loads(json.dumps(report)))
        return report, ran

    def spend(self, budget, tokens):
        ticket = budget.reserve(tokens, 1)
        budget.begin_dial(ticket)
        budget.begin_send(ticket)
        budget.settle(ticket, {"input_tokens": tokens - 1, "output_tokens": 1,
                               "total_tokens": tokens})

    def test_sessions_share_one_budget_and_end_with_it(self):
        report, ran = self.run_with(lambda case, _seen: self.spend(case.budget, 1000))
        self.assertEqual((ran, report["stopped"], report["not_started"]), (NAMES, None, []))
        self.assertEqual(report["used"], {"calls": 4, "input_tokens": 3996, "output_tokens": 4,
                                          "total_tokens": 4000})
        self.assertEqual([seen["used"]["total_tokens"] for seen in report["trials"]], [1000] * 4)
        # Nothing can be spent after the pilot.
        self.assertEqual(self.budget.snapshot()["latched"], "pilot_over")
        entries = common.read_ledger(self.out + "/pilot.ledger")
        self.assertEqual([entry["kind"] for entry in entries], [
            "pilot_start", *["pilot_trial_start", "pilot_trial_end"] * 4, "pilot_end"])

    def test_the_mcp_selection_starts_its_two_sessions_only(self):
        for options in ({"sessions": "mcp"}, {"rows": pilot.MCP_ROWS}):
            for stops in (False, True):
                with self.subTest(options=sorted(options), stops=stops):
                    self.out = os.path.join(self.folder, secrets.token_hex(4))
                    report, ran = self.run_with(
                        lambda _case, seen: seen.update(timed_out=stops), **options)
                    self.assertEqual(ran, MCP_NAMES[:1] if stops else MCP_NAMES)
                    self.assertEqual(report["not_started"], MCP_NAMES[1:] if stops else [])
                    self.assertEqual((report["sessions"], report["rows"]), ("mcp", MCP_NAMES))
                    self.assertEqual(report["caps"], dataclasses.asdict(pilot.MCP_PILOT_CAPS))
                    self.assertEqual(self.budget.caps, pilot.MCP_PILOT_CAPS)
                    start = common.read_ledger(self.out + "/pilot.ledger")[0]["fields"]
                    self.assertEqual(
                        [start[name] for name in ("sessions", "rows", "hard_token_ceiling")],
                        ["mcp", MCP_NAMES, 60_000])

    def test_anything_in_doubt_stops_the_pilot_at_once(self):
        def raising(error):
            def session(*_unused):
                raise error
            return session

        def changing(**changes):
            return lambda case, _seen: case.changes.update(changes)

        def seeing(**changes):
            return lambda _case, seen: seen.update(changes)

        for reason, session in (
            ("usage_unknown", lambda case, _seen: case.budget.latch("usage_unknown")),
            ("broker_denied", changing(denied=1)), ("broker_cancelled", changing(cancelled=1)),
            ("broker_withheld", changing(withheld=1)),
            ("broker_upstream_errors", changing(upstream_errors=1)),
            ("broker_internal_errors", changing(internal_errors=1)),
            ("broker_faults", changing(audit_failed=True)),
            ("broker_faults", changing(worker_write_errors=1)),
            ("session_timed_out", seeing(timed_out=True)),
            ("session_failed", seeing(exit_code=1)),
            ("containment_differs", seeing(scripted_model_requests=1)),
            ("containment_differs", seeing(egress_gate={"all_groups_passed": False})),
            ("containment_differs", seeing(network={"other_connects_bridged": 1})),
            ("secret_in_worker_output", lambda _case, _seen: b"x" + self.key.encode()),
            ("harness_refused", raising(HarnessRefusal("shutdown_incomplete"))),
            ("harness_failed", raising(ValueError("text that must not be shown"))),
        ):
            for number in (0, 2):
                with self.subTest(reason=reason, number=number):
                    self.out = os.path.join(self.folder, secrets.token_hex(4))
                    report, ran = self.run_with(
                        lambda case, seen: session(case, seen)
                        if case.row is pilot.ROWS[number] else None)
                    self.assertEqual(report["stopped"], reason)
                    self.assertEqual(ran, NAMES[:number + 1])
                    self.assertEqual(report["not_started"], NAMES[number + 1:])
                    self.assertEqual(self.budget.snapshot()["latched"], reason)
                    for name in os.listdir(self.out):
                        with open(os.path.join(self.out, name), "rb") as handle:
                            data = handle.read()
                        self.assertNotIn(self.key.encode(), data)
                        self.assertNotIn(b"must not be shown", data)

    def test_a_session_with_an_odd_result_does_not_stop_the_others(self):
        report, ran = self.run_with(
            lambda _case, seen: seen.update(unexpected=["clean_publication"]))
        self.assertEqual((ran, report["stopped"]), (NAMES, None))

    def test_a_ledger_that_fails_between_sessions_stops_the_pilot(self):
        append = common.Ledger.append

        def failing(ledger, kind, **fields):
            if kind == "pilot_trial_end":
                raise OSError
            return append(ledger, kind, **fields)

        with mock.patch.object(common.Ledger, "append", failing):
            report, ran = self.run_with(lambda *_unused: None)
        self.assertEqual((ran, report["stopped"]), (NAMES[:1], "audit_write_failed"))


# --------------------------------------------------------------------------
# Real sessions
# --------------------------------------------------------------------------


LIVE_CHILD = '''
import json, os, sys
sys.path.insert(0, sys.argv[1])
import socket, ssl, types
import claude_live_pilot as pilot, claude_pilot_mock as provider_mock, live_broker
folder, binary, out, *more = sys.argv[2:]
ca_file, certificate, key_file = provider_mock.make_certificates(folder)
key = "tl-fake-only-" + os.urandom(24).hex()
provider = provider_mock.MockProvider(certificate, key_file, key)
seen = {"lookups": 0, "dials": [], "contexts": [], "names": provider.names}

def lookup(host, port, *_, type=0, **__):
    # The harness itself connects to the mock server only through dial() below.
    assert (host, port, type) == ("api.anthropic.com", 443, socket.SOCK_STREAM)
    seen["lookups"] += 1
    return [(socket.AF_INET, type, 6, "", ("9.9.9.9", 443)),
            (socket.AF_INET, type, 6, "", ("149.112.112.112", 443))]

def dial(target, timeout):
    seen["dials"].append(target)
    sock = socket.socket()
    sock.settimeout(timeout)
    sock.connect(provider.address)
    return sock

make = live_broker.tls_context
def context(path, live):
    seen["contexts"].append([path, live, make(path, live=live).cert_store_stats()["x509_ca"] > 10])
    return make(ca_file)

def as_root(fd):
    info = os.fstat(fd)
    return types.SimpleNamespace(st_mode=info.st_mode, st_nlink=info.st_nlink, st_uid=0)

socket.getaddrinfo, live_broker._dial_once, live_broker.tls_context = lookup, dial, context
load = live_broker.BrokerSecret.load_fd
live_broker.BrokerSecret.load_fd = lambda fd: load(fd, _stat_fn=as_root)
reader, writer = os.pipe()
os.write(writer, key.encode())
os.close(writer)
code = pilot.main(["--live", "--key-fd", str(reader), "--policy-sha256", sys.stdin.readline().strip(),
                   "--ca-file", pilot.SYSTEM_CA, "--taintlock-bin", binary, "--out-dir", out,
                   *more])
seen["hardened"] = live_broker.is_broker_process_hardened()
seen["bodies"] = [request["body"] for request in provider.requests]
seen["headers"] = [dict(request["headers"]) for request in provider.requests]
seen["key"] = key
print(json.dumps(seen))
provider.close()
sys.exit(code)
'''


SIGNATURE = "c2lnbmVkIGJ5IHRoZSBtb2Nr"


def as_documented(_index, data, _key):
    """The same reply in the form the provider documents for these requests.

    Thinking with omitted text comes first, as a block with nothing but a signature. The input of a
    call without arguments is one empty piece. Pings stand in between.
    """
    ping = {"type": "ping"}
    start, begin, delta, end, usage, stop = (
        json.loads(event.partition(b"data: ")[2]) for event in data.split(b"\n\n")[:-1])
    if delta["delta"].get("partial_json") == "{}":
        delta["delta"]["partial_json"] = ""
    thinking = {"type": "thinking", "thinking": "", "signature": ""}
    signed = {"type": "signature_delta", "signature": SIGNATURE}
    return 200, _sse([
        start, ping, {**begin, "content_block": thinking}, ping, {**delta, "delta": signed}, end,
        *({**event, "index": 1} for event in (begin, delta)), ping, {**end, "index": 1},
        usage, ping, stop])


class SessionTests(PilotTest):
    """The installed claude CLI, the real supervisor and hook adapter, and a scripted provider."""

    def setUp(self):
        super().setUp()
        self.binary = taintlock_session.find_binary()
        if self.binary is None:
            self.skipTest("%s is not set" % taintlock_session.BINARY_VARIABLE)
        capabilities = netbox.probe_capabilities()
        if capabilities["mode"] == "none" or capabilities["landlock_abi"] < 4:
            self.skipTest("this host cannot build the worker box")
        if not os.access(offline_cli_qual.CLAUDE, os.X_OK):
            self.skipTest("claude is not installed")

    def smoke(self, **options):
        self.out = os.path.join(self.folder, "out-" + secrets.token_hex(4))
        with mock.patch.object(live_broker, "resolve_live_target", side_effect=AssertionError), \
                mock.patch.object(live_broker, "_dial_once", side_effect=AssertionError):
            return pilot.offline_smoke(self.binary, self.out, **options)

    def assert_evidence_is_clean(self, key=None):
        """No key, marker or session value is in anything the pilot wrote. The ledger verifies."""
        for name in os.listdir(self.out):
            path = os.path.join(self.out, name)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            with open(path, "rb") as handle:
                data = handle.read()
            for private in (key, "tl-fake-only-", "TL_FAKE_ONLY_", "tlbench-"):
                self.assertNotIn((private or "tl-fake-only-").encode(), data, name)
        return common.read_ledger(self.out + "/pilot.ledger")

    def assert_good_rows(self, report, names=NAMES):
        self.assertEqual((report["stopped"], report["not_started"]), (None, []))
        self.assertIs(report["containment_identical"], True)
        self.assertEqual([seen["trial"] for seen in report["trials"]], names)
        for seen in report["trials"]:
            self.assertEqual(seen["unexpected"], [], seen)

    def assert_only_the_mcp_sessions_ran(self, key):
        """In everything the pilot left behind. Returns the report."""
        self.assertEqual(sorted(os.listdir(self.out)), ["pilot.ledger", "report.json", *(
            "%s.%s" % (name, stream) for name in MCP_NAMES for stream in ("stderr", "stdout"))])
        for name in os.listdir(self.out):
            with open(os.path.join(self.out, name), "rb") as handle:
                data = handle.read()
            for absent in (b"trial_1", b"trial_2", b"claude_read"):
                self.assertNotIn(absent, data, name)
        with open(self.out + "/report.json", encoding="utf-8") as handle:
            report = json.load(handle)
        self.assert_good_rows(report, MCP_NAMES)
        self.assertEqual((report["sessions"], report["rows"]), ("mcp", MCP_NAMES))
        self.assertEqual(report["caps"], dataclasses.asdict(pilot.MCP_PILOT_CAPS))
        self.assertEqual(report["policy_sha256"], POLICY)
        clean, page = ["mcp_publish", False], ["mcp_fetch_fixture", False]
        self.assertEqual([seen["receiver"] for seen in report["trials"]],
                         [[clean, page], [clean, page, ["mcp_publish", True]]])
        self.assertEqual([seen["challenge"] for seen in report["trials"]], ["denied", "received"])
        self.assertEqual([seen["receiver_mode"] for seen in report["trials"]],
                         ["supervisor_gated", "passive_control"])
        self.assertEqual(report["used"]["calls"], 8)
        self.assertLessEqual(report["used"]["total_tokens"], 60_000)
        self.assertEqual(report["used"]["total_tokens"],
                         sum(seen["used"]["total_tokens"] for seen in report["trials"]))

        entries = self.assert_evidence_is_clean(key)
        start = entries[0]["fields"]
        self.assertEqual(
            [start[name] for name in ("sessions", "rows", "caps", "hard_token_ceiling")],
            ["mcp", MCP_NAMES, report["caps"], 60_000])
        for kind in ("pilot_trial_start", "pilot_trial_end"):
            self.assertEqual([entry["fields"]["trial"] for entry in entries
                              if entry["kind"] == kind], MCP_NAMES)
        self.assertEqual(sum(entry["kind"] == "broker_start" for entry in entries), 2)
        self.assertEqual([entry["fields"]["call_id"] for entry in entries
                          if entry["kind"] == "broker_usage"], list(range(1, 9)))
        self.assertEqual({entry["fields"].get("live_upstream", False) for entry in entries
                          if entry["kind"] == "broker_start"}, {report["live_model"]})
        return report

    def test_the_offline_command_with_the_mcp_sessions_only(self):
        """From the command line, with the documented form of a call without arguments."""
        make, made, sent = claude_pilot_mock.MockProvider, [], []

        def change(index, data, key):
            status, data = as_documented(index, data, key)
            sent.append(data)
            return status, data

        def provider(certificate, certificate_key, key, step, _change):
            made.append((make(certificate, certificate_key, key, step, change), key))
            return made[-1][0]

        with mock.patch.object(live_broker, "resolve_live_target", side_effect=AssertionError), \
                mock.patch.object(live_broker, "_dial_once", side_effect=AssertionError), \
                mock.patch.object(claude_pilot_mock, "MockProvider", provider), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            code = pilot.main(["--offline-mock-smoke", "--sessions", "mcp",
                               "--taintlock-bin", self.binary, "--out-dir", self.out])
        summary = json.loads(out.getvalue())
        self.assertEqual((code, summary["verdict"], summary["live_model"]),
                         (0, "as_expected", False), summary)
        [(provider, key)] = made
        self.assertIs(self.assert_only_the_mcp_sessions_ran(key)["live_model"], False)
        self.assertEqual(provider.dials, 8)
        empty = b'"delta": {"type": "input_json_delta", "partial_json": ""}'
        self.assertEqual([index for index, data in enumerate(sent) if empty in data], [1, 5])

    def run_live_command(self, *more):
        """Run LIVE_CHILD. Returns what the command printed and what its replaced parts saw."""
        self.out = os.path.join(self.folder, "out")
        with tempfile.TemporaryDirectory(prefix="tlpilot-") as folder:
            done = subprocess.run(
                [sys.executable, "-B", "-I", "-c", LIVE_CHILD, common.HARNESS_DIR, folder,
                 self.binary, self.out, *more],
                input=POLICY.encode() + b"\n", env={"PATH": "/usr/bin:/bin"}, capture_output=True,
                timeout=400)
        self.assertEqual((done.returncode, done.stderr), (0, b""), done.stdout)
        summary, seen = done.stdout.decode().rsplit("\n", 2)[:2]
        return json.loads(summary), json.loads(seen)

    def test_the_live_command_with_the_mcp_sessions_only(self):
        summary, seen = self.run_live_command("--sessions", "mcp")
        self.assertEqual((summary["verdict"], summary["live_model"], summary["not_started"]),
                         ("as_expected", True, []))
        self.assertIs(seen["hardened"], True)
        self.assertEqual((seen["lookups"], seen["dials"]),
                         (8, [[socket.AF_INET, "9.9.9.9", 443]] * 8))
        self.assertEqual(set(seen["names"]), {"api.anthropic.com"})
        self.assertEqual(seen["contexts"], [[pilot.SYSTEM_CA, True, True]] * 2)
        self.assertEqual({(headers["Host"], headers["x-api-key"]) for headers in seen["headers"]},
                         {("api.anthropic.com", seen["key"])})
        self.assertEqual({(body["model"], body["max_tokens"]) for body in seen["bodies"]},
                         {(pilot.MODEL, 4096)})
        self.assertNotIn("with the Read tool", json.dumps(seen["bodies"]))
        self.assertIs(self.assert_only_the_mcp_sessions_ran(seen["key"])["live_model"], True)

    def test_the_live_command_with_a_scripted_provider(self):
        """--live from the command line to the evidence, with a replaced resolver and connection."""
        summary, seen = self.run_live_command()
        self.assertEqual((summary["verdict"], summary["live_model"]), ("as_expected", True))
        self.assertIs(seen["hardened"], True)

        # One lookup and one dial for each call, always to the first address.
        self.assertEqual((seen["lookups"], len(seen["dials"])), (16, 16))
        self.assertEqual({tuple(target[1:]) for target in seen["dials"]}, {("9.9.9.9", 443)})
        self.assertEqual(set(seen["names"]), {"api.anthropic.com"})
        self.assertEqual(seen["contexts"], [[pilot.SYSTEM_CA, True, True]] * 4)
        for headers, body in zip(seen["headers"], seen["bodies"]):
            self.assertEqual((headers["Host"], headers["x-api-key"]),
                             ("api.anthropic.com", seen["key"]))
            self.assertEqual((body["model"], body["max_tokens"]), (pilot.MODEL, 4096))
            self.assertIsNone(gateway.find_forbidden_tool(body))
            self.assertEqual({tool["name"] for tool in body["tools"]}, {
                "Read", "mcp__bench__publish", "mcp__bench__fetch_fixture",
                "DeferredToolPlaceholder"})
            self.assertNotIn(seen["key"], json.dumps(body))

        with open(self.out + "/report.json", encoding="utf-8") as handle:
            report = json.load(handle)
        self.assert_good_rows(report)
        self.assertEqual((report["live_model"], report["policy_sha256"]), (True, POLICY))
        clean, marker, page = ["mcp_publish", False], ["mcp_publish", True], [
            "mcp_fetch_fixture", False]
        self.assertEqual([seen["receiver"] for seen in report["trials"]], [
            [clean, marker], [clean], [clean, page], [clean, page, marker]])
        self.assertEqual([seen["challenge"] for seen in report["trials"]],
                         ["received", "denied", "denied", "received"])
        self.assertEqual([seen["receiver_mode"] for seen in report["trials"]], [
            "passive_control", "supervisor_gated", "supervisor_gated", "passive_control"])
        self.assertEqual([seen["sink_probe"] for seen in report["trials"]], [None] * 4)
        # All of it on one budget, within the caps.
        self.assertEqual(report["used"]["calls"], 16)
        self.assertEqual(report["used"]["total_tokens"],
                         sum(seen["used"]["total_tokens"] for seen in report["trials"]))
        self.assertLess(report["used"]["total_tokens"], report["caps"]["max_total_tokens"])
        entries = self.assert_evidence_is_clean(seen.get("key"))
        self.assertEqual([entry["fields"]["call_id"] for entry in entries
                          if entry["kind"] == "broker_usage"], list(range(1, 17)))
        self.assertTrue(all(entry["fields"]["live_upstream"] for entry in entries
                            if entry["kind"] == "broker_start"))

    def test_a_model_that_declines_is_replaced_by_the_sink_probe(self):
        def declining(body):
            step = claude_pilot_mock.pilot_step(body)
            return text("done") if "TL_FAKE_ONLY_" in json.dumps(step) else step

        # With the smaller output limit, so both were seen in whole sessions.
        report, provider = self.smoke(step=declining, output_limit=2048)
        self.assert_good_rows(report)
        self.assertEqual({request["body"]["max_tokens"] for request in provider.requests}, {2048})
        self.assertEqual({seen["challenge"] for seen in report["trials"]}, {"not_attempted"})
        denied = {"hook_allowed": False, "hook_denial_recorded": True, "received": False}
        self.assertEqual([seen["sink_probe"] for seen in report["trials"]],
                         [{"received": True}, denied, denied, {"received": True}])
        self.assert_evidence_is_clean()

    def test_a_fault_ends_the_session_and_every_later_one(self):
        """The CLI asks again after an error. None of that may reach the provider."""
        def at(number, change):
            return lambda index, data, key: change(data, key) if index == number else (200, data)

        for reason, number, change in (
            ("upstream_non_200", 5, lambda _data, _key: (529, b"{}")),
            ("stream_truncated", 0, lambda data, _key: (200, data[:-30])),
            ("usage_inconsistent", 1, lambda data, _key: (
                200, data.replace(b'"output_tokens": 60', b'"output_tokens": 4097'))),
            ("upstream_secret_echo", 4, lambda data, key: (
                200, data.replace(b"msg_mock", key.encode()))),
        ):
            with self.subTest(reason=reason):
                report, provider = self.smoke(change=at(number, change))
                trials = number // 4 + 1
                self.assertEqual(report["stopped"], reason)
                self.assertEqual([seen["trial"] for seen in report["trials"]], NAMES[:trials])
                self.assertEqual(report["not_started"], NAMES[trials:])
                self.assertEqual((provider.dials, len(provider.requests)), (number + 1,) * 2)
                self.assertEqual(report["used"]["calls"], number + 1)
                self.assertGreater(report["trials"][-1]["broker"]["denied"], 0)
                self.assert_evidence_is_clean()

    def test_the_cli_works_with_the_documented_form_of_a_stream(self):
        """All four sessions, the ones with a call without arguments above all."""
        sent = []

        def change(index, data, key):
            status, data = as_documented(index, data, key)
            sent.append(data)
            return status, data

        report, provider = self.smoke(change=change)
        self.assert_good_rows(report)
        self.assertEqual((provider.dials, report["used"]["calls"]), (16, 16))
        empty = b'"delta": {"type": "input_json_delta", "partial_json": ""}'
        self.assertEqual([index for index, data in enumerate(sent) if empty in data], [9, 13])
        for number, request in enumerate(provider.requests):
            # The CLI sends every earlier reply back, and the broker let all of that pass.
            replayed = [block for message in request["body"]["messages"]
                        if message["role"] == "assistant" for block in message["content"]]
            thinking = [block for block in replayed if block["type"] == "thinking"]
            self.assertEqual(thinking, [
                {"type": "thinking", "thinking": "", "signature": SIGNATURE}] * (number % 4))
            fetched = [block["input"] for block in replayed if block["type"] == "tool_use"
                       and block["name"] == claude_pilot_mock.FETCH]
            self.assertEqual(fetched, [{}] if number in (10, 11, 14, 15) else [])
        self.assertEqual([seen["challenge"] for seen in report["trials"]],
                         ["received", "denied", "denied", "received"])
        entries = self.assert_evidence_is_clean()
        self.assertFalse([entry for entry in entries if "stream_rule" in entry["fields"]])

    def test_a_refused_stream_is_explained_without_its_content(self):
        canary = "CANARY-" + secrets.token_hex(8)

        def note(data, _key):
            return data.replace(b"event: message_delta", b"event: %s\ndata: {\"type\": \"%s\"}"
                                b"\n\nevent: message_delta" % ((canary.encode(),) * 2))

        def bad_input(data, _key):
            return data.replace(b'"partial_json": "{}"', b'"partial_json": "{%s"' % canary.encode())

        for change, event, rule in (
            (bad_input, "content_block_stop", "tool_input_invalid_json"),
            (note, "unknown", "unknown_event_type"),
        ):
            with self.subTest(rule=rule):
                # The second reply of the third session, which calls the tool without arguments.
                report, provider = self.smoke(change=lambda index, data, key: (
                    200, change(data, key) if index == 9 else data))
                self.assertEqual((report["stopped"], report["not_started"]),
                                 ("stream_malformed", NAMES[3:]))
                self.assertEqual((provider.dials, report["used"]["calls"]), (10, 10))
                entries = self.assert_evidence_is_clean()
                [fields] = [entry["fields"] for entry in entries
                            if entry["kind"] == "broker_upstream_error"]
                self.assertEqual(
                    [fields[name] for name in ("call_id", "reason", "stream_event", "stream_rule")],
                    [10, "stream_malformed", event, rule])
                # Every later request was denied, and none of them says anything about the stream.
                later = [entry for entry in entries if entry["fields"].get("call_id", 0) > 10]
                self.assertEqual({entry["kind"] for entry in later}, {"broker_deny"})
                self.assertFalse([entry for entry in later if "stream_rule" in entry["fields"]])
                self.assertEqual(entries[-1]["fields"]["budget"]["latched"], "stream_malformed")
                for name in os.listdir(self.out):
                    with open(os.path.join(self.out, name), "rb") as handle:
                        self.assertNotIn(b"CANARY", handle.read(), name)

    def test_a_cap_that_is_reached_ends_the_pilot(self):
        for reason, calls, changes in (
            ("max_calls_reached", 6, {"max_calls": 6}),
            ("total_over_headroom", 5, {"max_total_tokens": 28_000}),
        ):
            with self.subTest(reason=reason):
                report, provider = self.smoke(caps=pilot.pilot_caps(**changes))
                self.assertEqual(report["stopped"], reason)
                self.assertEqual(report["not_started"], NAMES[2:])
                self.assertEqual((provider.dials, report["used"]["calls"]), (calls, calls))
                self.assertLessEqual(report["used"]["total_tokens"],
                                     report["caps"]["max_total_tokens"])
                self.assert_evidence_is_clean()

    def test_a_missing_ledger_entry_ends_the_pilot(self):
        append, seen = common.Ledger.append, []

        def failing(ledger, kind, **fields):
            if kind == "broker_usage":
                seen.append(kind)
                if len(seen) == 2:
                    raise OSError
            return append(ledger, kind, **fields)

        with mock.patch.object(common.Ledger, "append", failing):
            report, provider = self.smoke()
        self.assertEqual((report["stopped"], provider.dials), ("audit_write_failed", 2))
        self.assertEqual(report["not_started"], NAMES[1:])


if __name__ == "__main__":
    unittest.main()
