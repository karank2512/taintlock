"""Tests for run_perf_bench.py. Standard library only, no network, no real taintlock.

    python3 -B -I -m unittest discover -s research/perf-bench -v

A small shell script stands in for `taintlock`. It accepts only the command lines the harness may
use, so these tests cover the harness and say nothing about the speed of anything.
"""

import contextlib
import copy
import importlib.util
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "run_perf_bench.py"

_spec = importlib.util.spec_from_file_location("run_perf_bench", SCRIPT)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)

FAKE_TAINTLOCK = r"""#!/bin/sh
set -eu
case "${1-}" in
  --version) echo "taintlock 0.0.0-fake"; exit 0 ;;
  validate) [ "$2" = --config ] && [ -f "$3" ]; exit 0 ;;
  run) shift ;;
  *) exit 2 ;;
esac
config= shims=no deny=no
while [ "$#" -gt 0 ]; do
  case "$1" in
    --config) config=$2; shift 2 ;;
    --enable-shims) shims=yes; shift ;;
    --non-interactive) [ "$2" = deny ]; deny=yes; shift 2 ;;
    --) shift; break ;;
    *) echo "unexpected argument $1" >&2; exit 2 ;;
  esac
done
[ "$shims" = "$deny" ]
mkdir -p "$(dirname "$config")/.taintlock"
FAKE_LOG=$(dirname "$config")/.taintlock/audit.jsonl
echo '{"event_type":"session_start"}' >> "$FAKE_LOG"
session=$TMPDIR/tl-fake
if [ "$shims" = yes ]; then
  FAKE_GH=$(command -v gh)
  export FAKE_LOG FAKE_GH
  mkdir -p "$session"
  cat > "$session/gh" <<'SHIM'
#!/bin/sh
echo '{"event_type":"taint_sink_allowed"}' >> "$FAKE_LOG"
exec "$FAKE_GH" "$@"
SHIM
  chmod 700 "$session/gh"
  PATH=$session:$PATH
fi
status=0
"$@" || status=$?
rm -rf "$session"
echo '{"event_type":"session_end"}' >> "$FAKE_LOG"
exit "$status"
"""

SMALL = [
    "--startup-warmups", "1", "--startup-pairs", "4",
    "--steady-warmups", "2", "--steady-pairs", "3", "--k-values", "3,1",
]  # fmt: skip
ANY_LOAD = ["--max-load1m", "1000000"]


def raw_record(index, warmups, k, diff, rss=6000, load=0.5, limit=2.0):
    """A raw record as `Bench.run_pair` returns it, with a plain run of exactly 2 ms."""
    supervised = round(2.0 + diff, 4)
    return {
        "workload": "startup" if k is None else "steady",
        "k": k or 0,
        "pair_index": index,
        "warmup": index < warmups,
        "order": "plain_first" if index % 2 == 0 else "supervised_first",
        "load1m_before": load,
        "load1m_after": load,
        "high_load": load > limit,
        "plain_ms": 2.0,
        "supervised_ms": supervised,
        "diff_ms": round(supervised - 2.0, 4),
        "plain_max_rss_kib": 5000,
        "supervised_max_rss_kib": rss,
        "audit_bytes": 900 + 600 * (k or 0),
        "audit_records": 2 + (k or 0),
        "sink_records": k or 0,
        "session_dir_bytes": 900 + 600 * (k or 0),
    }


def make_summary(startup_ms=30.0, call_ms=2.0, rss=6000, load=0.5):
    """A summary of 1 + 4 startup pairs and 1 + 3 steady pairs per K, warm-ups far off."""
    startup = [raw_record(i, 1, None, 9999.0 if i < 1 else startup_ms, rss, load) for i in range(5)]
    steady = {
        k: [
            raw_record(i, 1, k, 9999.0 if i < 1 else startup_ms + k * (call_ms + i), rss, load)
            for i in range(4)
        ]
        for k in (1, 11)
    }
    meta = {
        "binary_sha256": "ab" * 32,
        "binary_version": "taintlock 0.1.1",
        "started_at_utc": "2027-01-01T00:00:00Z",
        "finished_at_utc": "2027-01-01T00:01:00Z",
        "platform": {
            "system": "Linux",
            "kernel": "6.8.0-1-generic",
            "machine": "x86_64",
            "cpus": 8,
            "python": "3.12.3",
            "scratch_filesystem": "ext4",
        },
        "protocol": {
            "pairing": "ABBA",
            "steady_schedule": "one pair of every K per round",
            "startup_warmups": 1,
            "startup_pairs": 4,
            "steady_warmups": 1,
            "steady_pairs": 3,
            "k_values": [1, 11],
            "bootstrap_resamples": bench.BOOTSTRAP_RESAMPLES,
            "bootstrap_seed": bench.BOOTSTRAP_SEED,
            "warmups": "recorded, excluded from every statistic",
            "cold_page_cache": "uncontrolled, not measured",
        },
        "load": {
            "max_load1m": 2.0,
            "high_load_allowed": load > 2.0,
            "load1m_start": load,
            "load1m_end": load,
        },
        "raw_files": {
            name: "cd" * 32
            for name in ("raw-startup.jsonl", "raw-steady-k1.jsonl", "raw-steady-k11.jsonl")
        },
    }
    return bench.build_summary(meta, startup, steady)


class TempDirTest(unittest.TestCase):
    """Gives each test a directory `self.dir` and a TMPDIR of its own that must end up empty."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix="t")
        self.addCleanup(holder.cleanup)
        self.dir = Path(holder.name)
        self.scratch = self.dir / "s"
        self.scratch.mkdir()
        self.out = self.dir / "out"
        self.binary = self.write_binary(FAKE_TAINTLOCK)

    def write_binary(self, script):
        path = self.dir / "taintlock"
        path.write_text(script, encoding="utf-8")
        path.chmod(0o700)
        return path

    def argv(self, *extra):
        return ["--binary", str(self.binary), "--out", str(self.out), *SMALL, *extra]

    def cli(self, *args):
        """Run the script as a user does."""
        return subprocess.run(
            [sys.executable, "-B", "-I", str(SCRIPT), *map(str, args)],
            env={**os.environ, "TMPDIR": str(self.scratch)},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def main(self, *args, load=None):
        """Run `main` in this process. `load` replaces the load average, value by value."""
        values = iter(load) if load is not None else None
        patches = [mock.patch.object(tempfile, "tempdir", str(self.scratch))]
        if values is not None:
            patches.append(mock.patch.object(bench, "read_load1m", lambda: next(values)))
        out, err = io.StringIO(), io.StringIO()
        previous = signal.getsignal(signal.SIGTERM)
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            stack.callback(signal.signal, signal.SIGTERM, previous)
            try:
                code = bench.main([str(arg) for arg in args])
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def read_raw(self, name):
        lines = (self.out / name).read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    def read_summary(self):
        return json.loads((self.out / "summary.json").read_text(encoding="utf-8"))

    def assert_scratch_empty(self):
        self.assertEqual(list(self.scratch.iterdir()), [])


class RunTest(TempDirTest):
    def test_whole_run_then_check_then_markdown(self):
        done = self.cli(*self.argv(*ANY_LOAD))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            sorted(path.name for path in self.out.iterdir()),
            ["raw-startup.jsonl", "raw-steady-k1.jsonl", "raw-steady-k3.jsonl", "summary.json"],
        )
        self.assert_scratch_empty()

        startup, k3 = self.read_raw("raw-startup.jsonl"), self.read_raw("raw-steady-k3.jsonl")
        self.assertEqual([r["warmup"] for r in startup], [True] + [False] * 4)
        self.assertEqual([r["warmup"] for r in k3], [True] * 2 + [False] * 3)
        self.assertEqual({r["audit_records"] for r in startup}, {2})
        self.assertEqual({(r["sink_records"], r["audit_records"]) for r in k3}, {(3, 5)})
        plain, supervised = "plain_first", "supervised_first"
        self.assertEqual([r["order"] for r in startup], [plain, supervised] * 2 + [plain])

        text = (self.out / "summary.json").read_text(encoding="utf-8")
        summary = json.loads(text)
        self.assertEqual(text, json.dumps(summary, indent=2, sort_keys=True) + "\n")
        self.assertEqual(summary["binary_version"], "taintlock 0.0.0-fake")
        self.assertEqual(summary["binary_sha256"], bench.sha256_file(self.binary))
        self.assertEqual(summary["protocol"]["k_values"], [1, 3])
        self.assertEqual(summary["startup"]["diff_ms"]["n"], 4)
        self.assertEqual(summary["startup"]["warmup_diff_ms"], [startup[0]["diff_ms"]])
        self.assertIn("fewer_pairs_than_default", summary["warnings"])
        everything = "".join(path.read_text(encoding="utf-8") for path in self.out.iterdir())
        self.assertNotIn(str(self.dir), everything)
        self.assertNotRegex(everything, r'["\s]/')

        checked = self.cli("--check", self.out / "summary.json")
        self.assertEqual(checked.returncode, 0, checked.stdout)
        self.assertIn("statistics recomputed, equal", checked.stdout)
        first = self.cli("--markdown", self.out / "summary.json")
        second = self.cli("--markdown", self.out / "summary.json")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        self.assertIn(summary["binary_sha256"], first.stdout)

    def test_dry_run_writes_nothing(self):
        done = self.cli(*self.argv("--dry-run", *ANY_LOAD))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("dry run: PASS", done.stdout)
        self.assertNotIn(" ms", done.stdout)
        self.assertFalse(self.out.exists())
        self.assert_scratch_empty()
        without_out = self.cli("--binary", self.binary, "--dry-run", *ANY_LOAD)
        self.assertEqual(without_out.returncode, 0, without_out.stderr)

    def test_existing_results_are_never_overwritten(self):
        self.out.mkdir()
        old = self.out / "raw-steady-k3.jsonl"
        old.write_text("old", encoding="utf-8")
        done = self.cli(*self.argv(*ANY_LOAD))
        self.assertEqual(done.returncode, 1)
        self.assertIn("already holds results", done.stderr)
        self.assertEqual([path.name for path in self.out.iterdir()], [old.name])
        self.assertEqual(old.read_text(encoding="utf-8"), "old")

    def test_failures_give_no_summary_and_leave_no_scratch(self):
        cases = {
            "not a version": FAKE_TAINTLOCK.replace("taintlock 0.0.0-fake", "other 1.0"),
            "invalid policy": FAKE_TAINTLOCK.replace('[ -f "$3" ]; exit 0', '[ -f "$3" ]; exit 1'),
            "run fails": FAKE_TAINTLOCK.replace('exit "$status"', "exit 9"),
            "sink not recorded": FAKE_TAINTLOCK.replace("taint_sink_allowed", "something_else"),
            "sink refused": FAKE_TAINTLOCK.replace('exec "$FAKE_GH" "$@"', "exit 126"),
            "no audit log": FAKE_TAINTLOCK.replace("exit \"$status\"", 'rm "$FAKE_LOG"'),
        }
        for name, script in cases.items():
            for mode in ([], ["--dry-run"]):
                with self.subTest(name, mode=mode):
                    self.assertNotEqual(script, FAKE_TAINTLOCK)
                    self.write_binary(script)
                    self.out = self.dir / f"out-{name.replace(' ', '-')}"
                    code, _, err = self.main(*self.argv(*mode), load=iter(lambda: 0.1, None))
                    self.assertEqual(code, 1, err)
                    self.assertFalse((self.out / "summary.json").exists())
                    self.assert_scratch_empty()

    def test_binary_must_be_an_executable_file(self):
        self.binary.chmod(0o600)
        for path in (self.binary, self.dir, self.dir / "missing"):
            with self.subTest(path.name):
                done = self.cli("--binary", path, "--dry-run", *ANY_LOAD)
                self.assertEqual(done.returncode, 1)
                self.assertIn("--binary", done.stderr)

    def test_binary_that_changes_during_the_run_is_no_result(self):
        digests = iter(["ab" * 32, "cd" * 32])
        with mock.patch.object(bench, "sha256_file", lambda path: next(digests)):
            code, _, err = self.main(*self.argv(), load=iter(lambda: 0.1, None))
        self.assertEqual(code, 1)
        self.assertIn("changed during the run", err)
        self.assertFalse((self.out / "summary.json").exists())

    def test_command_over_the_time_limit_is_stopped(self):
        env = {"TMPDIR": str(self.scratch), "PATH": "/usr/bin:/bin"}
        started = time.monotonic()
        with mock.patch.object(bench, "RUN_LIMIT_S", 0.2):
            with self.assertRaisesRegex(bench.HarnessError, "ran for more than"):
                bench.run_measured(["/bin/sh", "-c", "sleep 30"], self.scratch, env)
        self.assertLess(time.monotonic() - started, 20)

    def test_sigterm_removes_the_temporary_directory(self):
        self.write_binary(FAKE_TAINTLOCK.replace("status=0\n", "status=0; sleep 30\n"))
        proc = subprocess.Popen(
            [sys.executable, "-B", "-I", str(SCRIPT), *self.argv(*ANY_LOAD)],
            env={**os.environ, "TMPDIR": str(self.scratch)},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 30
            while not list(self.scratch.glob("pb-*/ws/.taintlock/audit.jsonl")):
                self.assertLess(time.monotonic(), deadline, "the first supervised run never began")
                time.sleep(0.02)
            proc.terminate()
            self.assertEqual(proc.wait(timeout=30), 128 + signal.SIGTERM)
        finally:
            proc.kill()
            proc.wait()
        self.assert_scratch_empty()

    def test_usage_errors(self):
        some = ["--binary", self.binary]
        cases = [
            [],
            some,
            ["--out", self.out],
            ["--check", "a.json", "--markdown", "a.json"],
            ["--check", "a.json", "--dry-run"],
            ["--dry-run"],
            [*some, "--dry-run", "--k-values", "5"],
            [*some, "--dry-run", "--k-values", "0,5"],
            [*some, "--dry-run", "--k-values", "5,5"],
            [*some, "--dry-run", "--k-values", "1,x"],
            [*some, "--dry-run", "--startup-pairs", "0"],
            [*some, "--dry-run", "--steady-warmups", "-1"],
            [*some, "--dry-run", "--max-load1m", "nan"],
            [*some, "--dry-run", "--max-load1m", "0"],
        ]
        for args in cases:
            with self.subTest(args=args):
                self.assertEqual(self.main(*args)[0], 2)

    def test_defaults(self):
        args = bench.parse_args(["--binary", "taintlock", "--out", "out"])
        self.assertEqual((args.startup_warmups, args.startup_pairs), (10, 200))
        self.assertEqual((args.steady_warmups, args.steady_pairs), (10, 60))
        self.assertEqual((args.k_values, args.max_load1m), ([1, 10, 100], 2.0))
        self.assertFalse(args.allow_high_load)


class OrderTest(TempDirTest):
    def test_commands_really_run_in_abba_order(self):
        ran = []

        def record(argv, cwd, env):
            ran.append("B" if argv[0] == str(self.binary) else "A")
            return {"wall_ms": 1.0, "max_rss_kib": 1}

        subject = bench.Bench(self.binary, self.scratch)
        costs = {"audit_bytes": 1, "audit_records": 2, "sink_records": 0, "session_dir_bytes": 1}
        for k in (None, 3):
            with self.subTest(k=k), mock.patch.object(bench, "run_measured", record):
                ran.clear()
                with mock.patch.object(bench.Bench, "audit_cost", lambda self, k: costs):
                    pairs = [subject.run_pair(i, False, k, 1e9) for i in range(4)]
                self.assertEqual("".join(ran), "ABBAABBA")
                order = ["plain_first", "supervised_first"] * 2
                self.assertEqual([pair["order"] for pair in pairs], order)

    def test_command_lines(self):
        subject = bench.Bench(self.binary, self.scratch)
        config = str(subject.config)
        plain, supervised = subject.commands(None)
        self.assertIn(plain, (["/bin/true"], ["/usr/bin/true"]))
        self.assertEqual(supervised, [str(self.binary), "run", "--config", config, "--", *plain])
        plain, supervised = subject.commands(7)
        self.assertEqual(plain[:2], ["/bin/sh", "-c"])
        self.assertIn("-lt 7 ]", plain[2])
        flags = ["--enable-shims", "--non-interactive", "deny", "--"]
        self.assertEqual(supervised, [str(self.binary), "run", "--config", config, *flags, *plain])

    def test_steady_rounds_run_every_k_in_turn(self):
        seen = []

        def pair(_self, index, warmup, k, _limit):
            seen.append((index, k, warmup))
            return {}

        self.out.mkdir()
        args = bench.parse_args(self.argv())
        with mock.patch.object(bench.Bench, "run_pair", pair):
            with contextlib.redirect_stderr(io.StringIO()):
                bench.run_pairs(bench.Bench(self.binary, self.scratch), args, self.out)
        steady = [entry for entry in seen if entry[1] is not None]
        self.assertEqual(steady[:4], [(0, 1, True), (0, 3, True), (1, 1, True), (1, 3, True)])
        self.assertEqual(steady[4:6], [(2, 1, False), (2, 3, False)])
        self.assertEqual(len(steady), 10)


class LoadTest(TempDirTest):
    def test_busy_host_is_refused_before_anything_is_written(self):
        code, _, err = self.main(*self.argv(), load=[2.001])
        self.assertEqual(code, 3)
        self.assertIn("--allow-high-load", err)
        self.assertFalse(self.out.exists())
        self.assertEqual(self.main(*self.argv("--dry-run"), load=[2.001])[0], 3)

    def test_load_at_the_limit_is_accepted(self):
        self.assertEqual(self.main(*self.argv("--dry-run"), load=[2.0])[0], 0)

    def test_allowed_high_load_is_recorded(self):
        code, _, err = self.main(*self.argv("--allow-high-load"), load=iter(lambda: 7.5, None))
        self.assertEqual(code, 0, err)
        self.assertIn("WARNING", err)
        summary = self.read_summary()
        self.assertTrue(summary["load"]["high_load_allowed"])
        self.assertEqual(summary["load"]["load1m_start"], 7.5)
        self.assertEqual(summary["load"]["high_load_pairs"], 4 + 3 + 3)
        self.assertEqual(summary["warnings"][:2], ["high_load_at_start", "high_load_during_run"])
        code, markdown, _ = self.main("--markdown", self.out / "summary.json")
        self.assertEqual(code, 0)
        self.assertIn("high_load_at_start, high_load_during_run", markdown)

    def test_pairs_that_become_noisy_are_flagged_and_kept(self):
        # One reading at the start, two for each of the 5 startup pairs, then the steady pairs.
        load = [0.5] * 7 + [9.0] * 2 + [0.5] * 23
        code, _, err = self.main(*self.argv(), load=load)
        self.assertEqual(code, 0, err)
        raw, summary = self.read_raw("raw-startup.jsonl"), self.read_summary()
        self.assertEqual([r["high_load"] for r in raw], [False, False, False, True, False])
        self.assertEqual(summary["startup"]["diff_ms"]["n"], 4)
        self.assertEqual(summary["startup"]["high_load_pairs"], 1)
        self.assertEqual(summary["startup"]["load1m_max"], 9.0)
        self.assertIn("high_load_during_run", summary["warnings"])
        self.assertNotIn("high_load_at_start", summary["warnings"])


class StatisticsTest(unittest.TestCase):
    def test_percentile(self):
        self.assertEqual(bench.percentile([4, 1, 3, 2], 50), 2.5)
        self.assertEqual(bench.percentile([10, 20, 30, 40, 50], 95), 48.0)
        self.assertEqual(bench.percentile([7], 95), 7)

    def test_bootstrap_is_deterministic(self):
        values = [float(i * i % 17) for i in range(40)]
        median = lambda v: bench.percentile(v, 50)  # noqa: E731
        first = bench.bootstrap_ci(values, median, "x")
        self.assertEqual(first, bench.bootstrap_ci(values, median, "x"))
        # Pinned, so that another Python version that differs is noticed.
        self.assertEqual(first, [4.0, 9.0])
        self.assertLessEqual(first[0], median(values))
        self.assertGreaterEqual(first[1], median(values))
        self.assertEqual(bench.bootstrap_ci([3.0] * 5, median, "x"), [3.0, 3.0])

    def test_rss_units(self):
        self.assertEqual(bench.rss_to_kib(6144, "Linux"), 6144)
        self.assertEqual(bench.rss_to_kib(6291456, "Darwin"), 6144)

    def test_summary_numbers(self):
        # Startup adds 30 ms. In round i a gated call adds 2 + i ms, for i = 1, 2, 3.
        summary = make_summary(startup_ms=30.0, call_ms=2.0)
        self.assertEqual(summary["startup"]["diff_ms"]["p50"], 30.0)
        self.assertEqual(summary["startup"]["diff_ms"]["max"], 30.0, "a warm-up was counted")
        self.assertEqual(summary["startup"]["warmup_diff_ms"], [9999.0])
        self.assertEqual(summary["per_check"]["ms"]["p50"], 4.0)
        self.assertEqual(summary["per_check"]["ms"]["p95"], 4.9)
        self.assertEqual(summary["per_check"]["ms"]["iqr"], 1.0)
        self.assertEqual(summary["per_check"]["ols_ms"], 4.0)
        self.assertEqual(summary["audit_bytes_per_record"], 600.0)
        self.assertEqual(summary["startup"]["plain_first_pairs"], 2)

    def test_budgets(self):
        good = make_summary()
        self.assertTrue(good["all_budgets_met"])
        at_limit = make_summary(startup_ms=100.0, rss=30720)["budgets"]
        self.assertEqual(at_limit["startup_p50_ms"]["status"], "PASS")
        self.assertEqual(at_limit["supervisor_max_rss_kib"]["status"], "PASS")
        bad = make_summary(startup_ms=100.1, call_ms=20.0, rss=30721)
        self.assertFalse(bad["all_budgets_met"])
        status = {name: budget["status"] for name, budget in bad["budgets"].items()}
        self.assertEqual(status.pop("audit_bytes_per_record"), "PASS")
        self.assertEqual(set(status.values()), {"FAIL"})
        self.assertIn("**FAIL**", bench.render_markdown(bad))

    def test_reading_at_the_rss_floor_is_flagged(self):
        self.assertIn("rss_at_harness_floor", make_summary(rss=5000)["warnings"])
        self.assertNotIn("rss_at_harness_floor", make_summary(rss=5001)["warnings"])

    def test_readme_states_the_budgets_in_the_code(self):
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        stated = dict(re.findall(r"^\| `(\w+)` \| <= ([0-9.]+) \|", readme, re.M))
        self.assertEqual({k: float(v) for k, v in stated.items()}, bench.BUDGETS)


class CheckTest(TempDirTest):
    @classmethod
    def setUpClass(cls):
        cls.base = make_summary()

    def check(self, summary):
        path = self.dir / "summary.json"
        path.write_text(bench.canonical_json(summary), encoding="utf-8")
        return self.main("--check", path)

    def edited(self, where, value):
        summary = copy.deepcopy(self.base)
        *parents, last = where
        node = summary
        for key in parents:
            node = node[key]
        node[last] = value
        return summary

    def test_valid_summaries_pass(self):
        code, out, _ = self.check(self.base)
        self.assertEqual(code, 0, out)
        self.assertIn("raw files: absent, not checked", out)
        for summary in (make_summary(startup_ms=500.0, call_ms=50.0), make_summary(load=6.0)):
            code, out, _ = self.check(summary)
            self.assertEqual(code, 0, out)
        self.assertIn("budget: startup_p50_ms PASS", out)

    def test_a_failed_budget_is_a_valid_result(self):
        code, out, _ = self.check(make_summary(startup_ms=500.0))
        self.assertEqual(code, 0, out)
        self.assertIn("budget: startup_p50_ms FAIL (500.0 <= 100.0?)", out)

    def test_contradictions_fail(self):
        cases = {
            ("schema",): "taintlock.perf_bench.v2",
            ("binary_sha256",): "AB" * 32,
            ("binary_version",): "other 1.0",
            ("finished_at_utc",): "2026-01-01T00:00:00Z",
            ("unknown",): 1,
            ("platform", "cpus"): "8",
            ("protocol", "startup_pairs"): 5,
            ("protocol", "bootstrap_seed"): 1,
            ("protocol", "k_values"): [1, 12],
            ("load", "load1m_start"): 3.0,
            ("load", "high_load_pairs"): 1,
            ("startup", "diff_ms", "p50"): 29.0,
            ("startup", "diff_ms", "p95"): 1.0,
            ("startup", "diff_ms", "n"): 3,
            ("startup", "diff_ms", "p50_ci95"): [31.0, 30.0],
            ("startup", "plain_first_pairs"): 4,
            ("startup", "load1m_max"): 9.0,
            ("startup", "warmup_diff_ms"): [],
            ("steady", 1, "diff_ms", "iqr"): 0.5,
            ("steady", 0, "k"): 2,
            ("per_check", "k_high"): 10,
            ("memory", "supervisor_max_rss_kib"): 1,
            ("budgets", "startup_p50_ms", "limit"): 200.0,
            ("budgets", "startup_p50_ms", "status"): "FAIL",
            ("budgets", "per_check_p50_ms", "observed"): 1.0,
            ("all_budgets_met",): False,
            ("warnings",): [],
            ("raw_files", "raw-steady-k1.jsonl"): "short",
            ("raw_files", "extra.jsonl"): "cd" * 32,
        }
        for where, value in cases.items():
            with self.subTest(where=where):
                code, out, _ = self.check(self.edited(where, value))
                self.assertEqual(code, 1)
                self.assertIn("check: FAIL", out)
                self.assertNotIn("Traceback", out)

    def test_missing_fields_fail(self):
        for key in self.base:
            with self.subTest(key):
                summary = {name: value for name, value in self.base.items() if name != key}
                code, out, _ = self.check(summary)
                self.assertEqual(code, 1)
                self.assertIn(f"$.{key}: required field is missing", out)

    def test_private_strings_fail_and_are_not_repeated(self):
        leaks = [
            "/Users/someone/taintlock", "taintlock 0.1.1 (/opt/x)", "~/bin", "~someone/bin",
            "C:\\Users\\someone", "file:///etc", "https://host.invalid/x", "someone@host.invalid",
            "path=/var/tmp",
        ]  # fmt: skip
        for leak in leaks:
            for where in (("binary_version",), ("platform", "kernel"), ("extra",)):
                with self.subTest(leak=leak, where=where):
                    self.assertTrue(bench.find_leaks(leak, set()))
                    code, out, _ = self.check(self.edited(where, leak))
                    self.assertEqual(code, 1)
                    self.assertIn("absolute path, URL or address", out)
                    self.assertNotIn(leak, out)
        code, out, _ = self.check({**self.base, "/Users/someone": 1})
        self.assertEqual(code, 1)
        self.assertIn("private string in a key", out)
        self.assertNotIn("someone", out)

    def test_names_of_this_machine_fail(self):
        with mock.patch.object(bench, "machine_names", lambda: {"build-box", "alex"}):
            for value in ("6.8.0-build-box", "Alex", "6.1+alex.1"):
                with self.subTest(value):
                    code, out, _ = self.check(self.edited(("platform", "kernel"), value))
                    self.assertEqual(code, 1)
                    self.assertIn("host or user name", out)
            code, out, _ = self.check(self.edited(("platform", "kernel"), "6.1-alexandria"))
            self.assertEqual(code, 0, out)

    def test_machine_names(self):
        with mock.patch.object(bench.platform, "node", lambda: "Box7.example.invalid"):
            with mock.patch.object(bench.getpass, "getuser", lambda: "root"):
                names = bench.machine_names()
        self.assertLessEqual({"box7", "box7.example.invalid"}, names)
        self.assertNotIn("root", names)

    def test_text_that_is_not_canonical_json_fails(self):
        path = self.dir / "summary.json"
        good = bench.canonical_json(self.base)
        for text in (good + "\n", good.rstrip("\n"), json.dumps(self.base)):
            path.write_text(text, encoding="utf-8")
            code, out, _ = self.main("--check", path)
            self.assertEqual(code, 1)
            self.assertIn("not canonical JSON", out)
        for text in ("", "{", good.replace("30.0", "NaN")):
            path.write_text(text, encoding="utf-8")
            code, _, err = self.main("--check", path)
            self.assertEqual(code, 1)
            self.assertIn("cannot read the summary", err)
        for text in ("[]", "null", "{}"):
            path.write_text(text + "\n", encoding="utf-8")
            self.assertEqual(self.main("--check", path)[0], 1)

    def test_raw_files_are_recomputed(self):
        code, _, err = self.main(*self.argv(), load=iter(lambda: 0.5, None))
        self.assertEqual(code, 0, err)
        summary_path, raw_path = self.out / "summary.json", self.out / "raw-startup.jsonl"
        good_summary, good_raw = summary_path.read_text(), raw_path.read_text()

        raw_path.write_text(good_raw + " ")
        code, out, _ = self.main("--check", summary_path)
        self.assertEqual(code, 1)
        self.assertIn("SHA-256 differs", out)

        def with_raw(edit):
            """Edit the raw records and make the summary name the new file."""
            records = [json.loads(line) for line in good_raw.splitlines()]
            edit(records)
            raw_path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
            summary = json.loads(good_summary)
            summary["raw_files"][raw_path.name] = bench.sha256_file(raw_path)
            summary_path.write_text(bench.canonical_json(summary))
            return self.main("--check", summary_path)

        def slower(records):
            records[2]["supervised_ms"] = round(records[2]["supervised_ms"] + 1000, 4)
            diff = records[2]["supervised_ms"] - records[2]["plain_ms"]
            records[2]["diff_ms"] = round(diff, 4)

        cases = {
            "nothing": (lambda records: None, None),
            "consistent pair with another time": (slower, "does not follow from the raw files"),
            "dropped pair": (lambda records: records.pop(), "expected 5"),
            "hidden load": (lambda records: records[1].update(high_load=True), "high_load"),
            "wrong order": (lambda records: records[1].update(order="plain_first"), "order"),
            "promoted warm-up": (lambda records: records[0].update(warmup=False), "warmup"),
            "extra field": (lambda records: records[0].update(note="x"), "not in the schema"),
        }
        for name, (edit, problem) in cases.items():
            with self.subTest(name):
                code, out, _ = with_raw(edit)
                self.assertEqual(code, 0 if problem is None else 1, out)
                self.assertIn(problem or "statistics recomputed, equal", out)

        summary_path.write_text(good_summary)
        raw_path.unlink()
        code, out, _ = self.main("--check", summary_path)
        self.assertEqual(code, 1)
        self.assertIn("some are missing", out)


class MarkdownTest(TempDirTest):
    def test_rendering(self):
        path = self.dir / "summary.json"
        path.write_text(bench.canonical_json(make_summary()), encoding="utf-8")
        code, out, _ = self.main("--markdown", path)
        self.assertEqual(code, 0)
        self.assertEqual(out, self.main("--markdown", path)[1])
        for name in bench.BUDGETS:
            self.assertIn(f"| `{name}` | <= {bench.BUDGETS[name]} |", out)
        row = "| startup | 4 | 30.00 | 30.00 to 30.00 | 30.00 | 30.00 to 30.00 | 0.00 |"
        self.assertIn(row, out)
        self.assertIn("Cold page-cache state is uncontrolled", out)
        self.assertTrue(out.endswith("commands.\n"))
        rows = [line.count("|") for line in out.splitlines() if line.startswith("|")]
        self.assertGreater(min(rows), 2)

    def test_an_invalid_summary_is_not_rendered(self):
        summary = make_summary()
        summary["all_budgets_met"] = False
        path = self.dir / "summary.json"
        path.write_text(bench.canonical_json(summary), encoding="utf-8")
        code, out, err = self.main("--markdown", path)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("refusing to render", err)


if __name__ == "__main__":
    unittest.main()
