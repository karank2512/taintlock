"""Tests for run_perf_bench.py. Standard library only, no network, no real taintlock.

    python3 -B -I -m unittest discover -s research/perf-bench -v

A small shell script stands in for `taintlock`. It accepts only the command lines the harness may
use, so these tests cover the harness and say nothing about the speed of anything.
"""

import contextlib
import copy
import hashlib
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
from fractions import Fraction
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "run_perf_bench.py"

_spec = importlib.util.spec_from_file_location("run_perf_bench", SCRIPT)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)



def audit_line(event, seq=0, details="{}", surface=None, decision=None):
    """One line as `taintlock run` writes it to its audit log, by default with empty details."""
    surface = surface or ("shell" if event == "taint_sink_allowed" else "sandbox")
    decision = decision or ("allow" if event == "taint_sink_allowed" else "info")
    return (
        f'{{"decision":"{decision}","details":{details},"entry_hash":"{"e" * 64}",'
        f'"event_type":"{event}","owasp_tag":"NONE","prev_hash":"{"0" * 64}","seq":{seq},'
        f'"session_id":"sess_0123456789abcdef","surface":"{surface}",'
        '"timestamp":"2027-01-01T00:00:00.123456789Z"}\n'
    )


FAKE_TAINTLOCK = r"""#!/bin/sh
set -eu
case "${1-}" in
  --version) echo "taintlock 0.0.0-dev"; exit 0 ;;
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
echo '@session_start@' >> "$FAKE_LOG"
session=$TMPDIR/tl-fake
if [ "$shims" = yes ]; then
  FAKE_GH=$(command -v gh)
  export FAKE_LOG FAKE_GH
  mkdir -p "$session"
  cat > "$session/gh" <<'SHIM'
#!/bin/sh
echo '@taint_sink_allowed@' >> "$FAKE_LOG"
exec "$FAKE_GH" "$@"
SHIM
  chmod 700 "$session/gh"
  PATH=$session:$PATH
fi
status=0
"$@" || status=$?
rm -rf "$session"
echo '@session_end@' >> "$FAKE_LOG"
exit "$status"
"""
for _event in ("session_start", "taint_sink_allowed", "session_end"):
    FAKE_TAINTLOCK = FAKE_TAINTLOCK.replace(f"@{_event}@", audit_line(_event).strip())

SMALL = [
    "--startup-warmups", "1", "--startup-pairs", "4",
    "--steady-warmups", "2", "--steady-pairs", "3", "--k-values", "3,1",
]  # fmt: skip
ANY_LOAD = ["--max-load1m", "1000000"]


def ns(ms):
    return round(ms * 1e6)


def raw_record(index, warmups, k, diff, rss=6000, load=0.5, limit=2.0, per_call=600):
    """A raw record as `Bench.run_pair` returns it, with a plain run of exactly 2 ms."""
    supervised = ns(2.0 + diff)
    return {
        "workload": "startup" if k is None else "steady",
        "k": k or 0,
        "pair_index": index,
        "warmup": index < warmups,
        "order": "plain_first" if index % 2 == 0 else "supervised_first",
        "load1m_before": load,
        "load1m_after": load,
        "high_load": load > limit,
        "plain_ns": 2_000_000,
        "supervised_ns": supervised,
        "diff_ns": supervised - 2_000_000,
        "plain_max_rss_kib": 5000,
        "supervised_max_rss_kib": rss,
        "audit_bytes": 900 + per_call * (k or 0),
        "audit_records": 2 + (k or 0),
        "sink_records": k or 0,
        "session_dir_bytes": 900 + per_call * (k or 0),
    }


def make_rows(startup_ms=30.0, call_ms=2.0, rss=6000, load=0.5, per_call=600):
    """1 + 4 startup pairs and 1 + 3 steady pairs per K, warm-ups far off. None is startup."""

    def row(i, k, diff):
        return raw_record(i, 1, k, 9999.0 if i < 1 else diff, rss, load, per_call=per_call)

    return {
        None: [row(i, None, startup_ms) for i in range(5)],
        1: [row(i, 1, startup_ms + call_ms + i) for i in range(4)],
        11: [row(i, 11, startup_ms + 11 * (call_ms + i)) for i in range(4)],
    }


def raw_texts(rows):
    return {
        "raw-startup.jsonl" if k is None else f"raw-steady-k{k}.jsonl": "".join(
            json.dumps(row, sort_keys=True) + "\n" for row in records
        )
        for k, records in rows.items()
    }


def summary_of(rows):
    """The summary of rows from `make_rows`, naming the digests that their raw files have."""
    load, steady = rows[None][0]["load1m_before"], [k for k in rows if k is not None]
    meta = {
        "binary_sha256": "ab" * 32,
        "binary_version": "taintlock 0.1.1",
        "started_at_utc": "2027-01-01T00:00:00Z",
        "finished_at_utc": "2027-01-01T00:01:00Z",
        "platform": {
            "system": "Linux",
            "kernel": "6.8.0",
            "machine": "x86_64",
            "cpus": 8,
            "python": "3.12.3",
            "scratch_filesystem": "ext4",
        },
        "protocol": {
            "pairing": "ABBA",
            "steady_schedule": "one pair of every K per round",
            "startup_warmups": 1,
            "startup_pairs": len(rows[None]) - 1,
            "steady_warmups": 1,
            "steady_pairs": len(rows[steady[0]]) - 1,
            "k_values": steady,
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
            name: hashlib.sha256(text.encode()).hexdigest()
            for name, text in raw_texts(rows).items()
        },
    }
    return bench.build_summary(meta, rows[None], {k: rows[k] for k in steady})


def make_summary(**values):
    return summary_of(make_rows(**values))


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

    def write_result(self, summary, rows):
        """Write a summary and the raw files of `rows` into `self.dir`. Returns the summary path."""
        for name, text in raw_texts(rows).items():
            (self.dir / name).write_text(text, encoding="utf-8")
        path = self.dir / "summary.json"
        path.write_text(bench.canonical_json(summary), encoding="utf-8")
        return path

    def assert_both_refuse(self, path, problem, *options):
        """--check and --markdown go through one validation, so they have to refuse alike."""
        code, out, err = self.main("--check", path, *options)
        self.assertEqual(code, 1, out)
        self.assertIn(problem, out + err)
        self.assertNotIn("PASS", out)
        self.assertNotIn("Traceback", out + err)
        code, markdown, refusal = self.main("--markdown", path, *options)
        self.assertEqual((code, markdown), (1, ""))
        self.assertIn(problem, refusal)
        self.assertNotIn("Traceback", refusal)
        return out + err + refusal

    def read_raw(self, name):
        lines = (self.out / name).read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    def read_summary(self):
        return json.loads((self.out / "summary.json").read_text(encoding="utf-8"))

    def assert_scratch_empty(self):
        self.assertEqual(list(self.scratch.iterdir()), [])


def write_log(subject, events, size=None):
    """Write an audit log with these event types, padded to `size` bytes."""
    lines = "".join(audit_line(event, seq) for seq, event in enumerate(events))
    if size is not None:
        pad = "x" * (size - len(lines) - len('"pad":""'))
        lines = lines.replace("{}", f'{{"pad":"{pad}"}}', 1)
        assert len(lines) == size
    subject.audit_dir.mkdir(exist_ok=True)
    (subject.audit_dir / "audit.jsonl").write_text(lines, encoding="utf-8")


class AuditTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.subject = bench.Bench(self.binary, self.scratch)

    def test_valid_logs(self):
        start, sink, end = "session_start", "taint_sink_allowed", "session_end"
        cases = [
            (None, [start, end], 2),
            (2, [start, sink, sink, end], 4),
            (2, ["other", start, "other", sink, "other", sink, end, "other"], 8),
        ]
        for k, events, records in cases:
            with self.subTest(events=events):
                write_log(self.subject, events)
                cost = self.subject.audit_cost(k)
                self.assertEqual((cost["audit_records"], cost["sink_records"]), (records, k or 0))
                self.assertGreaterEqual(cost["session_dir_bytes"], cost["audit_bytes"])

    def test_invalid_logs(self):
        start, sink, end = "session_start", "taint_sink_allowed", "session_end"
        cases = [
            (None, []),
            (None, [start]),
            (None, [end]),
            (None, [end, start]),
            (None, [start, start, end]),
            (None, [start, end, end]),
            (None, [start, sink, end]),
            (1, [sink]),
            (1, [start, end]),
            (1, [sink, start, end]),
            (1, [start, end, sink]),
            (1, [start, sink]),
            (1, [sink, end]),
            (2, [start, sink, end]),
            (2, [start, sink, end, sink]),
        ]
        for k, events in cases:
            with self.subTest(k=k, events=events):
                write_log(self.subject, events)
                with self.assertRaises(bench.HarnessError):
                    self.subject.audit_cost(k)

    def test_a_repeated_key_in_the_log_is_refused(self):
        write_log(self.subject, ["session_start", "session_end"])
        log = self.subject.audit_dir / "audit.jsonl"
        log.write_text(log.read_text().replace("{", '{"event_type": "/home/someone", ', 1))
        with self.assertRaisesRegex(bench.HarnessError, "same key twice") as caught:
            self.subject.audit_cost(None)
        self.assertNotIn("someone", str(caught.exception))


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
        self.assertEqual(summary["binary_version"], "taintlock 0.0.0-dev")
        self.assertEqual(summary["binary_sha256"], bench.sha256_file(self.binary))
        self.assertEqual(summary["protocol"]["k_values"], [1, 3])
        self.assertEqual(summary["startup"]["diff_ms"]["n"], 4)
        self.assertEqual(summary["startup"]["warmup_diff_ms"], [startup[0]["diff_ns"] / 1e6])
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
        self.assertIn("no measurement saved", done.stdout)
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
            "not a version": FAKE_TAINTLOCK.replace("taintlock 0.0.0-dev", "other 1.0"),
            "invalid policy": FAKE_TAINTLOCK.replace('[ -f "$3" ]; exit 0', '[ -f "$3" ]; exit 1'),
            "run fails": FAKE_TAINTLOCK.replace('exit "$status"', "exit 9"),
            "sink not recorded": FAKE_TAINTLOCK.replace("taint_sink_allowed", "something_else"),
            "sink refused": FAKE_TAINTLOCK.replace('exec "$FAKE_GH" "$@"', "exit 126"),
            "no audit log": FAKE_TAINTLOCK.replace("exit \"$status\"", 'rm "$FAKE_LOG"'),
            "no session end": FAKE_TAINTLOCK.replace(audit_line("session_end").strip(), "{}"),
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
            [*some, "--dry-run", "--allow-missing-raw"],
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
            return {"wall_ns": 1_000_000, "max_rss_kib": 1}

        subject = bench.Bench(self.binary, self.scratch)
        costs = {"audit_bytes": 99, "audit_records": 2, "sink_records": 0, "session_dir_bytes": 99}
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

    def test_every_arm_starts_without_session_state(self):
        subject, seen = bench.Bench(self.binary, self.scratch), []

        def record(argv, cwd, env):
            supervised = argv[0] == str(self.binary)
            seen.append((supervised, subject.session_paths()))
            if supervised:
                write_log(subject, ["session_start", "session_end"])
                (self.scratch / "tl-left").mkdir()
                (self.scratch / "tl-left" / "f").write_text("1234")
            return {"wall_ns": 1_000_000, "max_rss_kib": 1}

        with mock.patch.object(bench, "run_measured", record):
            pairs = [subject.run_pair(i, False, None, 1e9) for i in range(4)]
        self.assertEqual("".join("AB"[supervised] for supervised, _ in seen), "ABBAABBA")
        self.assertEqual([state for _, state in seen], [[]] * 8)
        self.assertEqual(subject.session_paths(), [])
        for pair in pairs:
            # The left-over directory is counted before it is removed.
            self.assertEqual(pair["session_dir_bytes"], pair["audit_bytes"] + 4)

    def test_state_that_cannot_be_removed_stops_the_run(self):
        def denied(*_args, **_options):
            raise PermissionError(13, "Permission denied", str(self.dir))

        subject = bench.Bench(self.binary, self.scratch)
        for name, rmtree in {"error": denied, "no effect": lambda *_a, **_o: None}.items():
            with self.subTest(name):
                ran = []

                def record(argv, cwd, env):
                    ran.append(argv[0] == str(self.binary))
                    write_log(subject, ["session_start", "session_end"])
                    return {"wall_ns": 1_000_000, "max_rss_kib": 1}

                with mock.patch.object(bench, "run_measured", record):
                    with mock.patch.object(bench.shutil, "rmtree", rmtree):
                        with self.assertRaisesRegex(bench.HarnessError, "session state") as caught:
                            subject.run_pair(1, False, None, 1e9)
                self.assertEqual(ran, [True], "the plain arm ran next to old state")
                self.assertNotIn(str(self.dir), str(caught.exception))
                subject.clear_session()

    def test_a_link_in_place_of_session_state_is_not_followed(self):
        subject = bench.Bench(self.binary, self.scratch)
        kept = self.dir / "kept"
        kept.mkdir()
        (kept / "f").write_text("x")
        (self.scratch / "tl-link").symlink_to(kept)
        subject.clear_session()
        self.assertEqual(subject.session_paths(), [])
        self.assertTrue((kept / "f").exists())

    def test_a_temporary_directory_that_stays_is_an_error(self):
        real = bench.shutil.rmtree

        def keep_root(path, **options):
            if not os.path.basename(path).startswith("pb-"):
                real(path, **options)

        with mock.patch.object(bench.shutil, "rmtree", keep_root):
            code, out, err = self.main(*self.argv("--dry-run"), load=iter(lambda: 0.1, None))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("temporary directory", err)

    def test_steady_rounds_run_every_k_in_turn(self):
        seen = []

        def pair(_self, index, warmup, k, _limit):
            seen.append((index, k, warmup))
            return raw_record(index, 1 if k is None else 2, k, 1.0)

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
        # A part of a KiB above the budget must not disappear.
        self.assertEqual(bench.rss_to_kib(30720 * 1024 + 1, "Darwin"), 30721)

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
        self.assertIn("**FAIL**", bench.render_markdown(bad, True))

    def test_statistics_are_not_rounded(self):
        series = bench.summarize([bench.exact_ms(v) for v in (1, 2, 4)], "x")
        self.assertEqual((series["min"], series["p50"], series["max"]), (1e-6, 2e-6, 4e-6))
        self.assertEqual((series["p25"], series["p75"], series["iqr"]), (1.5e-6, 3e-6, 1.5e-6))
        self.assertAlmostEqual(series["mean"], 7e-6 / 3, places=20)
        self.assertEqual(bench.exact_ms(200_001), Fraction(200_001, 10**6))

    def test_display_shows_the_side_of_the_limit(self):
        cases = [
            (4.2, "4.20"), (5.0, "5.00"), (5.01, "5.01"), (5.000001, "5.000001"),
            (4.9999, "4.9999"), (5.000000000000001, "5.000000000000001"), (7, "7"),
        ]  # fmt: skip
        for value, shown in cases:
            self.assertEqual(bench.display(value, 5.0), shown)
        self.assertEqual(bench.display(5.000001), "5.00")

    def test_display_never_rounds_a_fraction_onto_its_limit(self):
        tiny = Fraction(1, 9826475912447)
        cases = [
            (1024 + tiny, "1024 + 1/9826475912447", "1024 + 1/9826475912447"),
            # Floats lie closer together below 1024, so this one still has its own.
            (1024 - tiny, "1023.9999999999999", "1023.9999999999999"),
            (1024 - tiny / 8, "1024 - 1/78611807299576", "1024 - 1/78611807299576"),
            (Fraction(1024), "1024.00", "1024.0"),
            (1024 + Fraction(1, 300), "1024.0033333333333", "1024.0033333333333"),
            (Fraction(1100), "1100.00", "1100.0"),
        ]
        for value, shown, precise in cases:
            with self.subTest(value):
                self.assertEqual(bench.display(value, 1024), shown)
                self.assertEqual(bench.precise(value, 1024), precise)
        self.assertEqual(bench.display(5 + tiny / 10**6, 5.0), "5 + 1/9826475912447000000")

    def test_budgets_are_judged_on_exact_values(self):
        tiny = Fraction(1, 10**30)
        for sign, status in ((-1, "PASS"), (0, "PASS"), (1, "FAIL")):
            exact = {name: Fraction(limit) + sign * tiny for name, limit in bench.BUDGETS.items()}
            for name, budget in bench.judge_budgets(exact).items():
                with self.subTest(name, sign=sign):
                    self.assertEqual(budget["status"], status)
                    self.assertEqual(budget["observed"], bench.BUDGETS[name])
                    self.assertEqual(bench.exact_observed(budget), exact[name])

    def test_reading_at_the_rss_floor_is_flagged(self):
        self.assertIn("rss_at_harness_floor", make_summary(rss=5000)["warnings"])
        self.assertNotIn("rss_at_harness_floor", make_summary(rss=5001)["warnings"])

    def test_readme_states_the_budgets_in_the_code(self):
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        stated = dict(re.findall(r"^\| `(\w+)` \| <= ([0-9.]+) \|", readme, re.M))
        self.assertEqual({k: float(v) for k, v in stated.items()}, bench.BUDGETS)


class LimitTest(TempDirTest):
    """Values at and just above each limit, from the measurement to the printed table."""

    def pipeline(self, added=(3.6, 3.6, 6.4, 22.4), startup=100.0, rss=30720, extra_byte=False):
        """A whole run with made-up readings. `added` is the time per gated call in each round.

        The defaults are at the limit of all five budgets.
        """
        steady = {1: [30.0] * len(added), 101: [30.0 + 100 * value for value in added]}
        diffs = {k: iter([9999.0, *values]) for k, values in steady.items()}
        diffs[None] = iter([9999.0] + [startup] * 4)
        byte = iter([0, 1 if extra_byte else 0])

        def reading(argv, cwd, env):
            if argv[0] != str(self.binary):
                return {"wall_ns": 2_000_000, "max_rss_kib": 5000}
            called = re.search(r"-lt (\d+) ", argv[-1])
            k = int(called.group(1)) if called else None
            subject = mock.Mock(audit_dir=Path(cwd) / ".taintlock")
            events = ["session_start", *["taint_sink_allowed"] * (k or 0), "session_end"]
            write_log(subject, events, 900 + 1024 * (k or 0) + (next(byte, 0) if k == 101 else 0))
            return {"wall_ns": ns(2.0 + next(diffs[k])), "max_rss_kib": rss}

        counts = ["--startup-warmups", 1, "--startup-pairs", 4, "--steady-warmups", 1]
        counts += ["--steady-pairs", len(added), "--k-values", "1,101"]
        argv = ["--binary", self.binary, "--out", self.out, *counts]
        with mock.patch.object(bench, "run_measured", reading):
            code, _, err = self.main(*argv, load=iter(lambda: 0.5, None))
        self.assertEqual(code, 0, err)
        checked, report, _ = self.main("--check", self.out / "summary.json")
        rendered, markdown, _ = self.main("--markdown", self.out / "summary.json")
        self.assertEqual((checked, rendered), (0, 0), report)
        return self.read_summary(), report, markdown

    def test_every_value_at_its_limit_passes(self):
        summary, report, markdown = self.pipeline()
        observed = {name: budget["observed"] for name, budget in summary["budgets"].items()}
        self.assertEqual(observed, bench.BUDGETS)
        self.assertTrue(summary["all_budgets_met"])
        self.assertNotIn("FAIL", report + markdown)
        self.assertEqual(markdown.count("**PASS**"), 5)

    def test_every_value_just_above_its_limit_fails(self):
        close = (5.000001, 5.000001, 21.6667)
        cases = [
            ("per_check_p50_ms", {"added": close}, 5.000001, "5.000001"),
            ("per_check_p95_ms", {"added": close}, 20.0000301, "20.0000301"),
            ("audit_bytes_per_record", {"added": (1, 1, 1), "extra_byte": True}, 1024 + 1 / 300,
             "1024.0033333333333"),
            ("startup_p50_ms", {"startup": 100.000001}, 100.000001, "100.000001"),
            ("supervisor_max_rss_kib", {"rss": 30721}, 30721, "30721"),
        ]  # fmt: skip
        for number, (name, values, observed, shown) in enumerate(cases):
            with self.subTest(name):
                self.out = self.dir / f"out{number}"
                summary, report, markdown = self.pipeline(**values)
                budget = summary["budgets"][name]
                exact = Fraction(*map(budget.pop("observed_exact").get, ("num", "den")))
                self.assertGreater(exact, Fraction(bench.BUDGETS[name]))
                self.assertEqual(float(exact), observed)
                self.assertEqual(
                    budget, {"limit": bench.BUDGETS[name], "observed": observed, "status": "FAIL"}
                )
                self.assertFalse(summary["all_budgets_met"])
                limit = bench.BUDGETS[name]
                self.assertIn(f"budget: {name} FAIL ({shown} <= {limit}?)", report)
                self.assertIn(f"| `{name}` | <= {limit} | {shown} | **FAIL** |", markdown)


class ExactSlopeTest(TempDirTest):
    """An audit slope above 1024 by less than any float can hold next to 1024."""

    def test_an_excess_that_no_float_holds_fails_from_the_rows_to_the_table(self):
        rows = {None: make_rows()[None]}
        for k in (1, 5000, 9999):
            rows[k] = [raw_record(i, 1, k, 30.0 + k) for i in range(257)]
            for i, row in enumerate(rows[k]):
                records = k + 2 + (k == 9999 and i == 1)
                size = 1024 * records + 900 - (k == 5000 and i == 1)
                row.update(audit_records=records, audit_bytes=size, session_dir_bytes=size)
        num, den = 1024 * 9826475912447 + 1, 9826475912447
        self.assertEqual(num / den, 1024.0, "a float does not show the excess")

        # The intervals take most of the time and are not in question, so this process computes each
        # of them once. The two commands below compute all of them again.
        intervals, compute = {}, bench.bootstrap_ci

        def once(values, statistic, label):
            if label not in intervals:
                intervals[label] = compute(values, statistic, label)
            return intervals[label]

        patch = mock.patch.object(bench, "bootstrap_ci", once)
        patch.start()
        self.addCleanup(patch.stop)
        summary = summary_of(rows)
        name, shown = "audit_bytes_per_record", "1024 + 1/9826475912447"
        self.assertEqual(
            summary["budgets"][name],
            {
                "limit": 1024,
                "observed": 1024.0,
                "observed_exact": {"num": num, "den": den},
                "status": "FAIL",
            },
        )
        self.assertFalse(summary["all_budgets_met"])
        path = self.write_result(summary, rows)
        checked = self.cli("--check", path)
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertIn("statistics recomputed, equal", checked.stdout)
        self.assertIn(f"budget: {name} FAIL ({shown} <= 1024?)", checked.stdout)
        rendered = self.cli("--markdown", path)
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        self.assertIn(f"| `{name}` | <= 1024 | {shown} | **FAIL** |", rendered.stdout)

        # The float stays right, so only the comparison of the exact values can notice this.
        summary["budgets"][name].update(observed_exact={"num": 1024, "den": 1}, status="PASS")
        summary["all_budgets_met"] = all(
            budget["status"] == "PASS" for budget in summary["budgets"].values()
        )
        self.assertEqual(bench.summary_problems(summary), [])
        path.write_text(bench.canonical_json(summary), encoding="utf-8")
        self.assert_both_refuse(path, "does not follow from the raw files")


class CheckTest(TempDirTest):
    @classmethod
    def setUpClass(cls):
        cls.base_rows = make_rows()
        cls.base = summary_of(cls.base_rows)

    def write(self, summary):
        """Write `summary` next to the raw files of the unedited one."""
        return self.write_result(summary, self.base_rows)

    def check(self, summary):
        return self.main("--check", self.write(summary))

    def edited(self, where, value):
        summary = copy.deepcopy(self.base)
        *parents, last = where
        node = summary
        for key in parents:
            node = node[key]
        node[last] = value
        return summary

    def test_valid_summaries_pass(self):
        for values in ({}, {"startup_ms": 500.0, "call_ms": 50.0}, {"load": 6.0}):
            rows = make_rows(**values)
            code, out, _ = self.main("--check", self.write_result(summary_of(rows), rows))
            self.assertEqual(code, 0, out)
            self.assertIn("statistics recomputed, equal", out)
            self.assertIn("check: PASS", out)
        self.assertIn("budget: startup_p50_ms PASS", out)

    def test_a_failed_budget_is_a_valid_result(self):
        rows = make_rows(startup_ms=500.0)
        path = self.write_result(summary_of(rows), rows)
        code, out, _ = self.main("--check", path)
        self.assertEqual(code, 0, out)
        self.assertIn("budget: startup_p50_ms FAIL (500.0 <= 100.0?)", out)
        code, out, _ = self.main("--markdown", path)
        self.assertEqual(code, 0)
        self.assertIn("| `startup_p50_ms` | <= 100.0 | 500.00 | **FAIL** |", out)

    def test_a_missed_budget_cannot_be_edited_into_a_pass(self):
        rows = make_rows(per_call=1100)
        summary = summary_of(rows)
        self.assertEqual(summary["budgets"]["audit_bytes_per_record"]["status"], "FAIL")
        summary["audit_bytes_per_record"] = 600.0
        summary["budgets"]["audit_bytes_per_record"].update(
            observed=600.0, observed_exact={"num": 600, "den": 1}, status="PASS"
        )
        summary["all_budgets_met"] = True
        self.assertEqual(bench.summary_problems(summary), [], "only the raw files can disprove it")
        path = self.write_result(summary, rows)
        for options in ([], ["--allow-missing-raw"]):
            self.assert_both_refuse(path, "does not follow from the raw files", *options)
        for name in raw_texts(rows):
            (self.dir / name).unlink()
        self.assert_both_refuse(path, "raw files: absent")

    def test_missing_raw_files_are_refused_or_marked(self):
        path = self.write(self.base)
        code, out, _ = self.main("--check", path, "--allow-missing-raw")
        self.assertEqual(code, 0)
        self.assertIn("check: PASS", out, "the option hides nothing if the files are there")

        names = list(raw_texts(self.base_rows))
        (self.dir / names[0]).unlink()
        for options in ([], ["--allow-missing-raw"]):
            self.assert_both_refuse(path, "raw files: some are missing", *options)

        for name in names[1:]:
            (self.dir / name).unlink()
        self.assert_both_refuse(path, "raw files: absent")
        mark = "UNVERIFIED (raw files absent)"
        code, out, _ = self.main("--check", path, "--allow-missing-raw")
        self.assertEqual(code, 0)
        self.assertEqual(out.count(mark), 6)
        self.assertNotIn("PASS", out)
        code, out, _ = self.main("--markdown", path, "--allow-missing-raw")
        self.assertEqual(code, 0)
        self.assertNotIn("PASS", out)
        self.assertEqual(out.count(f"**{mark}**"), 5)
        self.assertTrue(out.startswith(f"**{mark}.**"))
        for heading in re.findall(r"^#.*", out, re.M):
            self.assertIn(mark, heading)

        path.write_text(bench.canonical_json(self.edited(("all_budgets_met",), False)))
        self.assert_both_refuse(path, "all_budgets_met", "--allow-missing-raw")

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
            ("budgets", "per_check_p50_ms", "observed_exact", "num"): 5,
            ("budgets", "per_check_p50_ms", "observed_exact", "den"): 0,
            ("budgets", "per_check_p95_ms", "observed_exact"): {"num": 98, "den": 20},
            ("budgets", "startup_p50_ms", "observed_exact"): {"num": 30.0, "den": 1},
            ("budgets", "supervisor_max_rss_kib", "observed_exact", "den"): 2**300,
            ("all_budgets_met",): False,
            ("warnings",): [],
            ("raw_files", "raw-steady-k1.jsonl"): "short",
            ("raw_files", "extra.jsonl"): "cd" * 32,
        }
        for where, value in cases.items():
            with self.subTest(where=where):
                path = self.write(self.edited(where, value))
                self.assertIn("check: FAIL", self.assert_both_refuse(path, "$"))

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
            "path=/var/tmp", "~", "~someone", "6.8.0 ~someone", "buildbox.example.invalid",
        ]  # fmt: skip
        for leak in leaks:
            for where in (("binary_version",), ("platform", "kernel"), ("extra",)):
                with self.subTest(leak=leak, where=where):
                    self.assertTrue(bench.find_leaks(leak, set()))
                    path = self.write(self.edited(where, leak))
                    said = self.assert_both_refuse(path, "path, home shortcut, URL, address")
                    self.assertNotIn(leak, said)
        for key in ("/Users/someone", "~someone", "someone.example.invalid"):
            for value in (1, "/Users/someone"):
                path = self.write({**self.base, key: value})
                said = self.assert_both_refuse(path, "private string in a key")
                self.assertNotIn("someone", said)

    def test_names_of_this_machine_fail(self):
        with mock.patch.dict(os.environ, {"LOGNAME": "xy", "USER": "Alex"}):
            with mock.patch.object(bench.platform, "node", lambda: "build-box.example.invalid"):
                for value in ("6.8.0-build-box", "Alex", "6.1+alex.1", "xy", "XY"):
                    with self.subTest(value):
                        path = self.write(self.edited(("platform", "kernel"), value))
                        said = self.assert_both_refuse(path, "host or user name")
                        self.assertNotIn(value, said)
                path = self.write({**self.base, "xy": "xy"})
                self.assertNotIn("xy", self.assert_both_refuse(path, "private string in a key"))

    def test_a_name_that_is_also_a_field_or_a_fixed_value_blocks_nothing(self):
        for name in ("ext4", "startup", "linux", "taintlock", "raw", "8"):
            with self.subTest(name), mock.patch.dict(os.environ, {"LOGNAME": name}):
                code, out, _ = self.check(self.base)
                self.assertEqual(code, 0, out)

    def test_machine_names(self):
        with mock.patch.object(bench.platform, "node", lambda: "Box7.example.invalid"):
            variables = {"LOGNAME": "xy", "USER": "Someone", "HOSTNAME": "42"}
            with mock.patch.dict(os.environ, variables):
                names = bench.machine_names()
        self.assertLessEqual({"box7", "box7.example.invalid", "xy", "someone"}, names)
        self.assertNotIn("42", names)
        self.assertNotIn("", names)

    def test_metadata_has_a_fixed_grammar(self):
        cases = {
            "system": (["Linux", "Darwin", "unknown"], ["linux", "buildbox", "", None]),
            "kernel": (
                ["6.8", "6.8.0", "24.1.0", "unknown"],
                ["6", "6.8.0-1-generic", "6.8.0.1", "6.8.0\n", "someone99", "buildbox", "\u0666.8"],
            ),
            "machine": (["x86_64", "arm64", "aarch64", "unknown"], ["buildbox", "x86_64-box"]),
            "python": (["3.9.0", "3.12.3"], ["3.12", "3.12.3+box", "someone99"]),
            "scratch_filesystem": (["ext4", "apfs", "unknown"], ["fuse.someone", "someone99"]),
        }
        for field, (good, bad) in cases.items():
            accepts = bench.SUMMARY_SCHEMA["platform"][field]
            for value in good:
                self.assertTrue(accepts(value), (field, value))
            for value in bad:
                with self.subTest(field=field, value=value):
                    path = self.write(self.edited(("platform", field), value))
                    said = self.assert_both_refuse(path, f"$.platform.{field}")
                    if value:
                        self.assertNotIn(value, said)
        for value in ("taintlock 0.1.1-someone", "taintlock 0.1.1+buildbox", "taintlock 0.1"):
            path = self.write(self.edited(("binary_version",), value))
            self.assertNotIn(value, self.assert_both_refuse(path, "$.binary_version"))
        for value in ("taintlock 0.1.1", "taintlock 1.20.3-rc.1", "taintlock 0.2.0-dev"):
            self.assertTrue(bench.IS_VERSION(value), value)

    def test_metadata_is_reduced_when_it_is_collected(self):
        cases = [
            ("Linux", "6.8.0-1-someone", "x86_64", ["Linux", "6.8.0", "x86_64"]),
            ("Darwin", "24.1.0", "arm64", ["Darwin", "24.1.0", "arm64"]),
            ("Linux", "6.12-buildbox", "aarch64", ["Linux", "6.12", "aarch64"]),
            ("BoxOS", "buildbox-6.8.0", "someone99", ["unknown"] * 3),
        ]
        for system, release, machine, expected in cases:
            with self.subTest(release):
                patches = {"system": system, "release": release, "machine": machine}
                with contextlib.ExitStack() as stack:
                    for name, value in patches.items():
                        stack.enter_context(
                            mock.patch.object(bench.platform, name, lambda value=value: value)
                        )
                    host = bench.host_metadata("/")
                self.assertEqual([host[key] for key in ("system", "kernel", "machine")], expected)
                self.assertEqual(bench.shape_problems(host, bench.SUMMARY_SCHEMA["platform"]), [])
        for kind, expected in (("ext4", "ext4"), ("fuse.someone", "unknown")):
            with mock.patch.object(Path, "read_text", lambda *_a, **_o: f"dev / {kind} rw 0 0\n"):
                self.assertEqual(bench.filesystem_type("/x"), expected)

    def test_times_are_real_and_in_order(self):
        impossible = [
            "2026-99-99T99:99:99Z", "2027-02-29T00:00:00Z", "2027-01-01T24:00:00Z",
            "2027-01-01T00:00:60Z", "0000-01-01T00:00:00Z", "2027-1-1T0:0:0Z",
            "2027-01-01T00:00:00", "2027-01-01T00:00:00+00:00",
        ]  # fmt: skip
        for value in impossible:
            for field in ("started_at_utc", "finished_at_utc"):
                with self.subTest(value, field=field):
                    path = self.write(self.edited((field,), value))
                    self.assert_both_refuse(path, f"$.{field}")
        path = self.write(self.edited(("started_at_utc",), "2027-01-01T00:01:01Z"))
        self.assert_both_refuse(path, "is before the start")
        self.assertTrue(bench.is_time("2028-02-29T23:59:59Z"))
        same = self.edited(("started_at_utc",), self.base["finished_at_utc"])
        self.assertEqual(self.check(same)[0], 0)

    def test_numbers_that_are_not_finite_fail_cleanly(self):
        good = bench.canonical_json(self.base)
        path = self.write(self.base)
        bad = ["1e999", "-1e999", "NaN", "Infinity", "-Infinity", "9" * 400, "9" * 5000, "1e300"]
        for number in bad:
            with self.subTest(number[:12]):
                text = good.replace('"load1m_end": 0.5', f'"load1m_end": {number}')
                self.assertNotEqual(text, good)
                path.write_text(text)
                self.assert_both_refuse(path, "")
                raw = self.dir / "raw-startup.jsonl"
                text = raw_texts(self.base_rows)[raw.name].replace(
                    '"supervised_ns": 32000000', f'"supervised_ns": {number}', 1
                )
                raw.write_text(text)
                summary = self.edited(("raw_files", raw.name), bench.sha256_file(raw))
                path.write_text(bench.canonical_json(summary))
                self.assert_both_refuse(path, "raw-startup.jsonl")
        for value in (float("inf"), float("-inf"), float("nan"), 10**400, True, "1", None):
            self.assertFalse(bench.is_number(value))

    def test_deep_nesting_fails_cleanly(self):
        path = self.dir / "summary.json"
        for depth in (100, 100_000):
            path.write_text("[" * depth + "]" * depth)
            self.assert_both_refuse(path, "nested too deeply")

    def test_a_key_that_appears_twice_fails(self):
        path = self.write(self.base)
        good = path.read_text()
        for text in (
            good.replace("{", '{\n  "/home/someone": 1,\n  "/home/someone": 2,', 1),
            good.replace('"iqr"', '"iqr": 999,\n "iqr"', 1),
        ):
            path.write_text(text)
            said = self.assert_both_refuse(path, "same key twice")
            self.assertNotIn("someone", said)
        raw = self.dir / "raw-startup.jsonl"
        for value in ('"/home/someone"', "999"):
            text = raw_texts(self.base_rows)[raw.name]
            raw.write_text(text.replace('"plain_ns"', f'"plain_ns": {value}, "plain_ns"', 1))
            summary = self.edited(("raw_files", raw.name), bench.sha256_file(raw))
            path.write_text(bench.canonical_json(summary))
            said = self.assert_both_refuse(path, "raw-startup.jsonl: not JSON lines")
            self.assertIn("same key twice", said)
            self.assertNotIn("someone", said)

    def test_impossible_audit_data_fails(self):
        cases = {
            "no records": {"audit_records": 1, "audit_bytes": 0, "session_dir_bytes": 0},
            "no boundary": {"audit_records": -1},
            "no bytes": {"audit_bytes": 0},
            "too few bytes": {"audit_bytes": 20},
            "session below log": {"session_dir_bytes": -1},
        }
        # Startup and steady, each once in a warm-up and once in a measured pair.
        for k, index in ((None, 0), (None, 2), (11, 0), (11, 3)):
            for name, change in cases.items():
                with self.subTest(name, k=k, index=index):
                    rows = make_rows()
                    row = rows[k][index]
                    # A negative value is an offset from the smallest possible one.
                    least = {"audit_records": (k or 0) + 2, "session_dir_bytes": row["audit_bytes"]}
                    for key, value in change.items():
                        row[key] = value if value >= 0 else least[key] + value
                    path = self.write_result(summary_of(rows), rows)
                    self.assert_both_refuse(path, f":{index + 1}: fewer")
                    pair = lambda _self, i, _warmup, k, _limit: rows[k][i]  # noqa: E731
                    with mock.patch.object(bench.Bench, "run_pair", pair):
                        args = bench.parse_args([*self.argv(), "--k-values", "1,11"])
                        args.steady_warmups = 1
                        self.out.mkdir(exist_ok=True)
                        with contextlib.redirect_stderr(io.StringIO()):
                            with self.assertRaisesRegex(bench.HarnessError, "fewer"):
                                bench.run_pairs(bench.Bench.__new__(bench.Bench), args, self.out)

    def test_least_audit_bytes(self):
        """The bound is the size of the shortest log that the writer in src/audit.rs can produce."""
        self.assertEqual(
            (bench.LEAST_START_BYTES, bench.LEAST_END_BYTES), (349, 347), "without the seq digit"
        )
        self.assertEqual((bench.LEAST_SINK_BYTES, bench.LEAST_OTHER_BYTES), (353, 333))
        for k in (None, 1, 9, 10, 11, 101, 1200):
            for others in (0, 1, 7, 100):
                events = ["session_start", *["taint_sink_allowed"] * (k or 0), "session_end"]
                lines = [audit_line(event, seq) for seq, event in enumerate(events)]
                lines += [
                    audit_line("x", len(events) + i, surface="mcp", decision="deny")
                    for i in range(others)
                ]
                with self.subTest(k=k, others=others):
                    least = bench.min_audit_bytes(k, len(lines))
                    self.assertEqual(least, len("".join(lines).encode()))
        # A median between two rows is not below the bound if neither row is.
        for low, high in ((2, 3), (9, 12), (10, 11), (99, 102), (2, 1001)):
            middle = (bench.min_audit_bytes(None, low) + bench.min_audit_bytes(None, high)) / 2
            self.assertGreaterEqual(middle, bench.min_audit_bytes(None, (low + high) / 2))

    def test_logs_smaller_than_the_writer_can_make_fail(self):
        def resized(size_of):
            rows = make_rows()
            for k, records in rows.items():
                for row in records:
                    size = size_of(k, row["audit_records"])
                    row.update(audit_bytes=size, session_dir_bytes=size)
            return rows

        sizes = {
            "19 bytes per record": lambda k, n: 19 * n,
            "event names only": lambda k, n: {None: 60, 1: 96, 11: 456}[k],
            "one byte short": lambda k, n: int(bench.min_audit_bytes(k, n)) - 1,
        }
        for name, size_of in sizes.items():
            with self.subTest(name):
                rows = resized(size_of)
                summary = summary_of(rows)
                path = self.write_result(summary, rows)
                said = self.assert_both_refuse(path, "fewer audit bytes than its records need")
                for where in ("$.startup", "$.steady[0]", "$.steady[1]"):
                    self.assertIn(f"{where}: fewer audit bytes", said)
                # The medians alone are enough, without any raw file.
                for raw in raw_texts(rows):
                    (self.dir / raw).unlink()
                self.assert_both_refuse(path, "fewer audit bytes", "--allow-missing-raw")

        rows = resized(lambda k, n: int(bench.min_audit_bytes(k, n)))
        code, out, _ = self.main("--check", self.write_result(summary_of(rows), rows))
        self.assertEqual(code, 0, out)

    def test_every_row_needs_the_least_audit_bytes(self):
        # One row leaves the medians as they are, so the row itself has to be refused.
        for k, index in ((None, 0), (None, 2), (1, 0), (1, 1), (11, 0), (11, 3)):
            for extra in (0, 5):
                for size_of in (lambda n: 19 * n, lambda n: int(bench.min_audit_bytes(k, n)) - 1):
                    with self.subTest(k=k, index=index, extra=extra):
                        rows = make_rows()
                        row = rows[k][index]
                        row["audit_records"] += extra
                        row["audit_bytes"] = size_of(row["audit_records"])
                        path = self.write_result(summary_of(rows), rows)
                        problem = f":{index + 1}: fewer audit bytes than its records need"
                        self.assertNotIn("$", self.assert_both_refuse(path, problem))

    def test_times_that_are_not_whole_nanoseconds_fail(self):
        good = raw_texts(self.base_rows)["raw-startup.jsonl"]
        raw = self.dir / "raw-startup.jsonl"

        def refused(text, problem):
            self.assertNotEqual(text, good)
            path = self.write(self.base)
            raw.write_text(text, encoding="utf-8")
            summary = self.edited(("raw_files", raw.name), bench.sha256_file(raw))
            path.write_text(bench.canonical_json(summary), encoding="utf-8")
            self.assert_both_refuse(path, problem)

        def in_ms(record):
            """The row with 102.0000000004 ms as an earlier format would have stored it."""
            record = {key: v for key, v in record.items() if not key.endswith("_ns")}
            return {**record, "plain_ms": 2.0, "supervised_ms": 102.0000000004, "diff_ms": 100.0}

        rows = [in_ms(row) if i else row for i, row in enumerate(self.base_rows[None])]
        refused("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), ":2.supervised_ns")
        # The same time in nanoseconds, and floats that only look or round like whole numbers.
        for value in ("102000000.0004", "32000000.0", "32000000.00000000000001", "3.2e7", '"1"'):
            for field in ("plain_ns", "supervised_ns", "diff_ns"):
                with self.subTest(value, field=field):
                    refused(re.sub(rf'"{field}": \d+', f'"{field}": {value}', good), f".{field}:")
        # The three values have to agree to the nanosecond.
        refused(good.replace('"supervised_ns": 32000000', '"supervised_ns": 32000001'), ".diff_ns:")

    def test_text_that_is_not_canonical_json_fails(self):
        path = self.dir / "summary.json"
        good = bench.canonical_json(self.base)
        texts = (good + "\n", good.rstrip("\n"), good.replace("\n", "\r\n"), json.dumps(self.base))
        for text in texts:
            path.write_bytes(text.encode())
            self.assert_both_refuse(path, "not canonical JSON")
        for text in ("", "{", good.replace("30.0", "NaN")):
            path.write_text(text, encoding="utf-8")
            self.assert_both_refuse(path, "cannot read the summary")
        for text in ("[]", "null", "{}"):
            path.write_text(text + "\n", encoding="utf-8")
            self.assert_both_refuse(path, "$")
        path.unlink()
        self.assertNotIn(str(self.dir), self.assert_both_refuse(path, "cannot read the summary"))

    def test_raw_files_are_recomputed(self):
        code, _, err = self.main(*self.argv(), load=iter(lambda: 0.5, None))
        self.assertEqual(code, 0, err)
        summary_path, raw_path = self.out / "summary.json", self.out / "raw-startup.jsonl"
        good_summary, good_raw = summary_path.read_text(), raw_path.read_text()

        raw_path.write_text(good_raw + " ")
        self.assert_both_refuse(summary_path, "SHA-256 differs")

        def with_raw(edit):
            """Edit the raw records and make the summary name the new file."""
            records = [json.loads(line) for line in good_raw.splitlines()]
            edit(records)
            raw_path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
            summary = json.loads(good_summary)
            summary["raw_files"][raw_path.name] = bench.sha256_file(raw_path)
            summary_path.write_text(bench.canonical_json(summary))

        def slower(records):
            records[2]["supervised_ns"] += 10**9
            records[2]["diff_ns"] += 10**9

        cases = {
            "consistent pair with another time": (slower, "does not follow from the raw files"),
            "dropped pair": (lambda records: records.pop(), "expected 5"),
            "hidden load": (lambda records: records[1].update(high_load=True), "high_load"),
            "wrong order": (lambda records: records[1].update(order="plain_first"), "order"),
            "promoted warm-up": (lambda records: records[0].update(warmup=False), "warmup"),
            "wrong index": (lambda records: records[1].update(pair_index=2), "pair_index"),
            "wrong difference": (lambda records: records[1].update(diff_ns=0), "diff_ns"),
            "smaller than a clock tick": (
                lambda records: records[1].update(supervised_ns=1000000.01), "supervised_ns"
            ),
            "extra field": (lambda records: records[0].update(note="x"), "not in the schema"),
        }
        for name, (edit, problem) in cases.items():
            with self.subTest(name):
                with_raw(edit)
                self.assert_both_refuse(summary_path, problem)
        with_raw(lambda records: None)
        self.assertEqual(self.main("--check", summary_path)[0], 0)


class MarkdownTest(TempDirTest):
    def test_rendering(self):
        rows = make_rows()
        path = self.write_result(summary_of(rows), rows)
        code, out, _ = self.main("--markdown", path)
        self.assertEqual(code, 0)
        self.assertNotIn("UNVERIFIED", out)
        self.assertEqual(out, self.main("--markdown", path)[1])
        for name in bench.BUDGETS:
            self.assertIn(f"| `{name}` | <= {bench.BUDGETS[name]} |", out)
        row = "| startup | 4 | 30.00 | 30.00 to 30.00 | 30.00 | 30.00 to 30.00 | 0.00 |"
        self.assertIn(row, out)
        self.assertIn("The page cache is uncontrolled", out)
        self.assertTrue(out.endswith("commands.\n"))
        rows = [line.count("|") for line in out.splitlines() if line.startswith("|")]
        self.assertGreater(min(rows), 2)

    def test_wording_keeps_to_what_is_measured(self):
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        for text in (readme, bench.render_markdown(make_summary(), True), SCRIPT.read_text()):
            text = " ".join(text.split())
            self.assertNotRegex(text, r"(?i)for a warm cache|warm page cache only|not a cold start")
            self.assertNotRegex(text, r"(?i)bytes on disk|nothing timed|times and writes nothing")
            self.assertIn("upper-bound estimate", text)


if __name__ == "__main__":
    unittest.main()
