#!/usr/bin/env python3
"""Paired benchmark of what `taintlock run` adds to a command.

Python 3.9+ standard library only. Linux and macOS. No network, no real `gh`, no model.

Two workloads, each run plain and supervised, in ABBA order (pair 0 runs plain first, pair 1
supervised first, and so on):

* startup: `true` against `taintlock run --config C -- true`
* steady:  K calls of a stub `gh issue comment` under `sh`, against the same script under
  `taintlock run --config C --enable-shims --non-interactive deny -- sh -c ...`

Every pair is written to a raw JSONL file, warm-ups and noisy pairs included. The summary is a pure
function of those files and of the metadata it carries, so `--check` can compute it again. See
README.md for the method, the budgets and the limitations.

Exit codes: 0 done (budgets may still FAIL, read the summary), 1 run or check failed, 2 usage,
3 refused because the host is too busy.
"""

import argparse
import getpass
import hashlib
import json
import math
import os
import platform
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "taintlock.perf_bench.v1"
SUMMARY_NAME = "summary.json"
STARTUP_RAW = "raw-startup.jsonl"

BOOTSTRAP_RESAMPLES = 2000
BOOTSTRAP_SEED = 20260101
DEFAULT_STARTUP_PAIRS = 200
DEFAULT_STEADY_PAIRS = 60
MAX_K = 10_000
RUN_LIMIT_S = 300

EXIT_FAILED = 1
EXIT_BUSY = 3

# Fixed before any measurement. A budget is met when observed <= limit.
BUDGETS = {
    "startup_p50_ms": 100.0,
    "per_check_p50_ms": 5.0,
    "per_check_p95_ms": 20.0,
    "audit_bytes_per_record": 1024,
    "supervisor_max_rss_kib": 30720,
}

POLICY = """version: 1

profile:
  name: perf-bench-offline
  auth_mode: oauth-compat

egress:
  intercept_hosts: []
  tunnel_hosts: [perfbench.invalid]
  llm_hosts: []

secrets: []

taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts: []

sandbox:
  workspace: "."
  deny_read: [~/.ssh, ~/.aws, .env]
  deny_write: [.git/hooks, taintlock.yaml]
  allow_oauth_paths: []

mcp_servers: []

audit:
  path: .taintlock/audit.jsonl
  fail_closed: true
"""

GH_STUB = "#!/bin/sh\nexit 0\n"


class HarnessError(Exception):
    """A run or a check that cannot go on. The message is for the terminal, never for a result."""


class HostBusy(HarnessError):
    """The load is above the limit and --allow-high-load was not given."""


# Statistics


def percentile(values, p):
    """Percentile `p` with linear interpolation between the closest ranks."""
    ordered = sorted(values)
    position = (p / 100.0) * (len(ordered) - 1)
    low, high = math.floor(position), math.ceil(position)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def bootstrap_ci(values, statistic, label):
    """Percentile bootstrap 95% interval. The seed depends on nothing but `label`."""
    rng = random.Random(f"{BOOTSTRAP_SEED}:{label}")
    n = len(values)
    # `random()` is the one method whose sequence Python keeps the same across versions.
    estimates = [
        statistic([values[int(rng.random() * n)] for _ in range(n)])
        for _ in range(BOOTSTRAP_RESAMPLES)
    ]
    return [round(percentile(estimates, 2.5), 4), round(percentile(estimates, 97.5), 4)]


def summarize(values, label):
    p25, p50, p75, p95 = (round(percentile(values, p), 4) for p in (25, 50, 75, 95))
    return {
        "n": len(values),
        "min": round(min(values), 4),
        "p25": p25,
        "p50": p50,
        "p50_ci95": bootstrap_ci(values, lambda v: percentile(v, 50), f"{label}:p50"),
        "p75": p75,
        "iqr": round(p75 - p25, 4),
        "p95": p95,
        "p95_ci95": bootstrap_ci(values, lambda v: percentile(v, 95), f"{label}:p95"),
        "max": round(max(values), 4),
        "mean": round(statistics.fmean(values), 4),
    }


def ols_slope(xs, ys):
    mean_x, mean_y = statistics.fmean(xs), statistics.fmean(ys)
    spread = math.fsum((x - mean_x) ** 2 for x in xs)
    if spread == 0:
        raise HarnessError("cannot fit a slope: every run has the same count")
    return math.fsum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / spread


# Host


def read_load1m():
    try:
        return round(os.getloadavg()[0], 3)
    except OSError as err:
        raise HarnessError("the 1-minute load average is not available on this host") from err


def rss_to_kib(ru_maxrss, system):
    """`ru_maxrss` is in bytes on macOS and in KiB on Linux."""
    return ru_maxrss // 1024 if system == "Darwin" else ru_maxrss


def filesystem_type(path):
    """Type of the file system under `path`, since each audit record is synced to it. Linux only."""
    try:
        mounts = Path("/proc/self/mounts").read_text(encoding="utf-8").splitlines()
    except OSError:
        return "unknown"
    best, kind = "", "unknown"
    for line in mounts:
        fields = line.split()
        if len(fields) < 3:
            continue
        mount = fields[1].replace("\\040", " ")
        inside = mount == "/" or path == mount or path.startswith(mount + "/")
        if inside and len(mount) >= len(best):
            best, kind = mount, fields[2]
    return kind


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Running one command


def _over_time(_signum, _frame):
    raise HarnessError(f"a command ran for more than {RUN_LIMIT_S} s")


def _stop(proc):
    """End the process group of a command that must not outlive the harness."""
    for signum in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, signum)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            continue


def run_measured(argv, cwd, env):
    """Run one command to its end. Raises if it fails, because a failed run has no duration."""
    previous = signal.signal(signal.SIGALRM, _over_time)
    try:
        with tempfile.TemporaryFile(dir=env["TMPDIR"]) as output:
            signal.setitimer(signal.ITIMER_REAL, RUN_LIMIT_S)
            started = time.perf_counter_ns()
            proc = subprocess.Popen(
                argv,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                _, status, usage = os.wait4(proc.pid, 0)
                ended = time.perf_counter_ns()
                # `wait4` reaped the process, so `Popen` must not wait for it again.
                proc.returncode = os.waitstatus_to_exitcode(status)
            except BaseException:
                signal.setitimer(signal.ITIMER_REAL, 0)
                _stop(proc)
                raise
            if proc.returncode != 0:
                output.seek(0)
                said = output.read(2000).decode("utf-8", errors="replace").strip()
                raise HarnessError(f"exit code {proc.returncode} from {argv!r}: {said}")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    return {
        "wall_ms": round((ended - started) / 1e6, 4),
        "max_rss_kib": rss_to_kib(usage.ru_maxrss, platform.system()),
    }


# Workspace and workloads


class Bench:
    """A disposable workspace, a home directory and a stub `gh`, all below one temporary root."""

    def __init__(self, binary, root):
        self.binary = str(binary)
        self.root = Path(root)
        self.workspace = self.root / "ws"
        self.audit_dir = self.workspace / ".taintlock"
        self.config = self.workspace / "taintlock.yaml"
        # Landlock lets a supervised command read system directories and the workspace, not the rest
        # of the temporary root, so the stub has to be in the workspace.
        home, tools = self.root / "home", self.workspace / "bin"
        for directory in (self.workspace, home, tools):
            directory.mkdir(mode=0o700)
        self.config.write_text(POLICY, encoding="utf-8")
        stub = tools / "gh"
        stub.write_text(GH_STUB, encoding="utf-8")
        stub.chmod(0o700)
        # Nothing of the caller's environment reaches a measured command. TMPDIR is the root itself,
        # since the socket of a session has a short address limit.
        self.env = {
            "HOME": str(home),
            "PATH": f"{tools}:/usr/bin:/bin",
            "LC_ALL": "C",
            "TMPDIR": str(self.root),
        }
        # `true` is in /bin on Linux and in /usr/bin on macOS.
        self.true = "/bin/true" if os.path.exists("/bin/true") else "/usr/bin/true"

    def query(self, *args):
        """Output of a `taintlock` command that is not measured."""
        try:
            done = subprocess.run(
                [self.binary, *args],
                cwd=self.workspace,
                env=self.env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=60,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            raise HarnessError(f"cannot run the binary: {err}") from err
        if done.returncode != 0:
            raise HarnessError(f"{args[0]} exited with {done.returncode}: {done.stderr.strip()}")
        return done.stdout.strip()

    def commands(self, k):
        """The plain and the supervised command line. `k` is None for the startup workload."""
        run = [self.binary, "run", "--config", str(self.config)]
        if k is None:
            plain = [self.true]
        else:
            # A refused or failed call ends the script, so it cannot pass for a fast one.
            script = (
                f'i=0; while [ "$i" -lt {k} ]; do '
                "gh issue comment 1 --body ok || exit 1; i=$((i+1)); done"
            )
            plain = ["/bin/sh", "-c", script]
            run += ["--enable-shims", "--non-interactive", "deny"]
        return plain, [*run, "--", *plain]

    def clear_session(self):
        shutil.rmtree(self.audit_dir, ignore_errors=True)
        for left_over in self.root.glob("tl-*"):
            shutil.rmtree(left_over, ignore_errors=True)

    def audit_cost(self, k):
        """What the last session left on disk, after checking that it recorded what it should."""
        try:
            data = (self.audit_dir / "audit.jsonl").read_bytes()
            events = [json.loads(line)["event_type"] for line in data.splitlines()]
        except (OSError, ValueError, KeyError, TypeError) as err:
            raise HarnessError(f"the audit log cannot be read: {err!r}") from err
        sinks = events.count("taint_sink_allowed")
        if sinks != (k or 0):
            raise HarnessError(f"expected {k or 0} allowed sink records, found {sinks}")
        left = [self.audit_dir, *self.root.glob("tl-*")]
        return {
            "audit_bytes": len(data),
            "audit_records": len(events),
            "sink_records": sinks,
            "session_dir_bytes": sum(
                file.lstat().st_size
                for directory in left
                for file in directory.rglob("*")
                if file.is_file()
            ),
        }

    def run_pair(self, index, warmup, k, max_load1m):
        """Run one pair. Even pairs run plain first, odd pairs supervised first."""
        plain_argv, supervised_argv = self.commands(k)
        plain_first = index % 2 == 0
        self.clear_session()
        before = read_load1m()
        if plain_first:
            plain = run_measured(plain_argv, self.workspace, self.env)
            supervised = run_measured(supervised_argv, self.workspace, self.env)
        else:
            supervised = run_measured(supervised_argv, self.workspace, self.env)
            plain = run_measured(plain_argv, self.workspace, self.env)
        after = read_load1m()
        return {
            "workload": "startup" if k is None else "steady",
            "k": k or 0,
            "pair_index": index,
            "warmup": warmup,
            "order": "plain_first" if plain_first else "supervised_first",
            "load1m_before": before,
            "load1m_after": after,
            "high_load": max(before, after) > max_load1m,
            "plain_ms": plain["wall_ms"],
            "supervised_ms": supervised["wall_ms"],
            "diff_ms": round(supervised["wall_ms"] - plain["wall_ms"], 4),
            "plain_max_rss_kib": plain["max_rss_kib"],
            "supervised_max_rss_kib": supervised["max_rss_kib"],
            **self.audit_cost(k),
        }


# Summary: a pure function of the metadata and the raw records


def steady_raw_name(k):
    return f"raw-steady-k{k}.jsonl"


def summarize_block(records, label):
    measured = [r for r in records if not r["warmup"]]
    warmups = [r for r in records if r["warmup"]]

    def column(key):
        return [r[key] for r in measured]

    return {
        "pairs": len(measured),
        "plain_first_pairs": column("order").count("plain_first"),
        "high_load_pairs": sum(column("high_load")),
        "load1m_max": max(max(r["load1m_before"], r["load1m_after"]) for r in measured),
        "diff_ms": summarize(column("diff_ms"), f"{label}:diff"),
        "plain_ms": summarize(column("plain_ms"), f"{label}:plain"),
        "supervised_ms": summarize(column("supervised_ms"), f"{label}:supervised"),
        "plain_max_rss_kib": max(column("plain_max_rss_kib")),
        "supervised_max_rss_kib": max(column("supervised_max_rss_kib")),
        "audit_records_p50": percentile(column("audit_records"), 50),
        "audit_bytes_p50": percentile(column("audit_bytes"), 50),
        "session_dir_bytes_p50": percentile(column("session_dir_bytes"), 50),
        "warmup_diff_ms": [r["diff_ms"] for r in warmups],
    }


def judge_budgets(startup, per_check, audit_slope, max_rss_kib):
    observed = {
        "startup_p50_ms": startup["diff_ms"]["p50"],
        "per_check_p50_ms": per_check["p50"],
        "per_check_p95_ms": per_check["p95"],
        "audit_bytes_per_record": audit_slope,
        "supervisor_max_rss_kib": max_rss_kib,
    }
    return {
        name: {
            "limit": limit,
            "observed": observed[name],
            "status": "PASS" if observed[name] <= limit else "FAIL",
        }
        for name, limit in BUDGETS.items()
    }


def warnings_due(protocol, load, high_load_pairs, memory):
    due = {
        "high_load_at_start": load["load1m_start"] > load["max_load1m"],
        "high_load_during_run": high_load_pairs > 0,
        "fewer_pairs_than_default": protocol["startup_pairs"] < DEFAULT_STARTUP_PAIRS
        or protocol["steady_pairs"] < DEFAULT_STEADY_PAIRS,
        "rss_at_harness_floor": memory["supervisor_max_rss_kib"] <= memory["harness_floor_kib"],
    }
    return [name for name, applies in due.items() if applies]


def build_summary(meta, startup_records, steady_records):
    """`meta` holds the fields that no raw record carries. `steady_records` maps K to records."""
    ks = sorted(steady_records)
    startup = summarize_block(startup_records, "startup")
    steady = [{"k": k, **summarize_block(steady_records[k], f"steady:{k}")} for k in ks]
    measured = {k: [r for r in steady_records[k] if not r["warmup"]] for k in ks}

    # Pair i of every K ran in the same round, so a round gives one estimate that is free of the
    # startup cost and close in time.
    rounds = list(zip(*([r["diff_ms"] for r in measured[k]] for k in ks)))
    span = ks[-1] - ks[0]
    per_check = summarize([(r[-1] - r[0]) / span for r in rounds], "per_check")
    # Every round has the same K values, so the pooled OLS slope is the mean of the round slopes.
    round_slopes = [ols_slope(ks, r) for r in rounds]
    pooled = [r for k in ks for r in measured[k]]
    audit_slope = round(
        ols_slope([r["audit_records"] for r in pooled], [r["audit_bytes"] for r in pooled]), 2
    )

    blocks = [startup, *steady]
    memory = {
        "supervisor_max_rss_kib": max(block["supervised_max_rss_kib"] for block in blocks),
        "harness_floor_kib": max(block["plain_max_rss_kib"] for block in blocks),
    }
    noisy = sum(block["high_load_pairs"] for block in blocks)
    budgets = judge_budgets(startup, per_check, audit_slope, memory["supervisor_max_rss_kib"])

    return {
        **meta,
        "schema": SCHEMA,
        "load": {**meta["load"], "high_load_pairs": noisy},
        "startup": startup,
        "steady": steady,
        "per_check": {
            "k_low": ks[0],
            "k_high": ks[-1],
            "ms": per_check,
            "ols_ms": round(statistics.fmean(round_slopes), 4),
            "ols_ms_ci95": bootstrap_ci(round_slopes, statistics.fmean, "per_check:ols"),
        },
        "audit_bytes_per_record": audit_slope,
        "memory": memory,
        "budgets": budgets,
        "all_budgets_met": all(b["status"] == "PASS" for b in budgets.values()),
        "warnings": warnings_due(meta["protocol"], meta["load"], noisy, memory),
    }


META_KEYS = (
    "binary_sha256",
    "binary_version",
    "finished_at_utc",
    "load",
    "platform",
    "protocol",
    "raw_files",
    "started_at_utc",
)


def canonical_json(value):
    return json.dumps(value, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True) + "\n"


# Privacy

# An absolute path, a home shortcut, a drive letter, a URL or an email address.
LEAK = re.compile(
    r"(?:^|[^A-Za-z0-9_./])/+[A-Za-z0-9._~-]|(?:^|[^A-Za-z0-9])~[A-Za-z0-9_-]*/"
    r"|(?:^|[^A-Za-z0-9])[A-Za-z]:\\|\\\\|://|[^\s@]+@[^\s@]+\.[A-Za-z]{2,}"
)
# Names that identify nobody, and that a result may contain for other reasons.
GENERIC_NAMES = {"root", "user", "runner", "localhost", "linux", "darwin", "ubuntu", "taintlock"}


def machine_names():
    """The host and user names of this machine, as far as they identify anything."""
    node = platform.node()
    names = {node, node.split(".")[0], Path(os.path.expanduser("~")).name}
    try:
        names.add(getpass.getuser())
    except (KeyError, OSError, ImportError):
        pass
    return {n.lower() for n in names if len(n) >= 3 and n.lower() not in GENERIC_NAMES}


def find_leaks(value, names, where="$"):
    """Locations of private strings. The strings themselves are not repeated."""
    if isinstance(value, dict):
        found = []
        for key, item in value.items():
            if find_leaks(key, names):
                found.append(f"{where}: private string in a key")
            found += find_leaks(item, names, f"{where}.{key}" if key.isidentifier() else where)
        return found
    if isinstance(value, list):
        return [f for i, v in enumerate(value) for f in find_leaks(v, names, f"{where}[{i}]")]
    if not isinstance(value, str):
        return []
    if LEAK.search(value):
        return [f"{where}: absolute path, URL or address"]
    for name in names:
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])", value.lower()):
            return [f"{where}: host or user name of this machine"]
    return []


# Schema: a dict lists exactly the allowed keys, a function accepts or refuses a value


def is_count(value):
    return type(value) is int and value >= 0


def is_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def is_positive(value):
    return is_number(value) and value > 0


def is_size(value):
    return is_number(value) and value >= 0


def is_bool(value):
    return type(value) is bool


def is_interval(value):
    return (
        type(value) is list and len(value) == 2 and all(map(is_number, value))
        and value[0] <= value[1]
    )


def is_numbers(value):
    return type(value) is list and all(map(is_number, value))


def is_k_values(value):
    return (
        type(value) is list
        and len(value) >= 2
        and all(type(k) is int and 1 <= k <= MAX_K for k in value)
        and value == sorted(set(value))
    )


def text(pattern):
    compiled = re.compile(pattern)
    return lambda value: type(value) is str and compiled.fullmatch(value) is not None


def exactly(*allowed):
    return lambda value: any(type(value) is type(a) and value == a for a in allowed)


VERSION = r"taintlock [0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]{0,60}"
IS_VERSION = text(VERSION)
IS_WORD = text(r"[0-9A-Za-z._+~-]{1,80}")
IS_SHA256 = text(r"[0-9a-f]{64}")
IS_TIME = text(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")

SERIES_SCHEMA = {
    "n": is_count,
    **{key: is_number for key in ("min", "p25", "p50", "p75", "p95", "max", "mean")},
    "iqr": is_size,
    "p50_ci95": is_interval,
    "p95_ci95": is_interval,
}
BLOCK_SCHEMA = {
    "pairs": is_count,
    "plain_first_pairs": is_count,
    "high_load_pairs": is_count,
    "load1m_max": is_size,
    "diff_ms": SERIES_SCHEMA,
    "plain_ms": SERIES_SCHEMA,
    "supervised_ms": SERIES_SCHEMA,
    "plain_max_rss_kib": is_count,
    "supervised_max_rss_kib": is_count,
    "audit_records_p50": is_size,
    "audit_bytes_p50": is_size,
    "session_dir_bytes_p50": is_size,
    "warmup_diff_ms": is_numbers,
}
RAW_SCHEMA = {
    "workload": exactly("startup", "steady"),
    "k": is_count,
    "pair_index": is_count,
    "warmup": is_bool,
    "order": exactly("plain_first", "supervised_first"),
    "load1m_before": is_size,
    "load1m_after": is_size,
    "high_load": is_bool,
    "plain_ms": is_positive,
    "supervised_ms": is_positive,
    "diff_ms": is_number,
    "plain_max_rss_kib": is_count,
    "supervised_max_rss_kib": is_count,
    "audit_bytes": is_count,
    "audit_records": is_count,
    "sink_records": is_count,
    "session_dir_bytes": is_count,
}
SUMMARY_SCHEMA = {
    "schema": exactly(SCHEMA),
    "binary_sha256": IS_SHA256,
    "binary_version": IS_VERSION,
    "started_at_utc": IS_TIME,
    "finished_at_utc": IS_TIME,
    "platform": {
        "system": IS_WORD,
        "kernel": IS_WORD,
        "machine": IS_WORD,
        "cpus": is_count,
        "python": IS_WORD,
        "scratch_filesystem": IS_WORD,
    },
    "protocol": {
        "pairing": exactly("ABBA"),
        "steady_schedule": exactly("one pair of every K per round"),
        "startup_warmups": is_count,
        "startup_pairs": is_count,
        "steady_warmups": is_count,
        "steady_pairs": is_count,
        "k_values": is_k_values,
        "bootstrap_resamples": exactly(BOOTSTRAP_RESAMPLES),
        "bootstrap_seed": exactly(BOOTSTRAP_SEED),
        "warmups": exactly("recorded, excluded from every statistic"),
        "cold_page_cache": exactly("uncontrolled, not measured"),
    },
    "load": {
        "max_load1m": is_positive,
        "high_load_allowed": is_bool,
        "load1m_start": is_size,
        "load1m_end": is_size,
        "high_load_pairs": is_count,
    },
    "startup": BLOCK_SCHEMA,
    "steady": [{"k": is_count, **BLOCK_SCHEMA}],
    "per_check": {
        "k_low": is_count,
        "k_high": is_count,
        "ms": SERIES_SCHEMA,
        "ols_ms": is_number,
        "ols_ms_ci95": is_interval,
    },
    "audit_bytes_per_record": is_number,
    "memory": {"supervisor_max_rss_kib": is_count, "harness_floor_kib": is_count},
    "budgets": {
        name: {
            "limit": exactly(limit),
            "observed": is_number,
            "status": exactly("PASS", "FAIL"),
        }
        for name, limit in BUDGETS.items()
    },
    "all_budgets_met": is_bool,
    "warnings": [
        exactly(
            "high_load_at_start",
            "high_load_during_run",
            "fewer_pairs_than_default",
            "rss_at_harness_floor",
        )
    ],
    # File names are checked against the protocol, see `expected_raw`.
    "raw_files": lambda value: type(value) is dict,
}


def shape_problems(value, schema, where="$"):
    if callable(schema):
        return [] if schema(value) else [f"{where}: missing, mistyped or not an allowed value"]
    if isinstance(schema, list):
        if type(value) is not list:
            return [f"{where}: not a list"]
        problems = [shape_problems(v, schema[0], f"{where}[{i}]") for i, v in enumerate(value)]
        return sum(problems, [])
    if type(value) is not dict:
        return [f"{where}: not an object"]
    problems = [f"{where}.{key}: required field is missing" for key in schema if key not in value]
    if any(key not in schema for key in value):
        problems.append(f"{where}: has a field that is not in the schema")
    for key, inner in schema.items():
        if key in value:
            problems += shape_problems(value[key], inner, f"{where}.{key}")
    return problems


# Check


def expected_raw(protocol):
    """Raw file name -> (K or None, warm-ups, measured pairs)."""
    startup = (None, protocol["startup_warmups"], protocol["startup_pairs"])
    steady = (protocol["steady_warmups"], protocol["steady_pairs"])
    files = {steady_raw_name(k): (k, *steady) for k in protocol["k_values"]}
    return {STARTUP_RAW: startup, **files}


def series_problems(series, pairs, where):
    problems = []
    if series["n"] != pairs:
        problems.append(f"{where}.n: is not the number of measured pairs")
    order = [series[key] for key in ("min", "p25", "p50", "p75", "p95", "max")]
    if order != sorted(order) or not series["min"] <= series["mean"] <= series["max"]:
        problems.append(f"{where}: percentiles are out of order")
    if not math.isclose(series["iqr"], series["p75"] - series["p25"], abs_tol=1e-3):
        problems.append(f"{where}.iqr: is not p75 - p25")
    return problems


def invariant_problems(summary):
    """Contradictions inside a summary of the right shape."""
    protocol, load = summary["protocol"], summary["load"]
    problems = []
    if [block["k"] for block in summary["steady"]] != protocol["k_values"]:
        return ["$.steady: does not have one block per K"]
    if min(protocol["startup_pairs"], protocol["steady_pairs"]) < 1:
        problems.append("$.protocol: no measured pairs")

    blocks = [("$.startup", summary["startup"], "startup")]
    blocks += [(f"$.steady[{i}]", b, "steady") for i, b in enumerate(summary["steady"])]
    for where, block, kind in blocks:
        warmups, pairs = protocol[f"{kind}_warmups"], protocol[f"{kind}_pairs"]
        if block["pairs"] != pairs or len(block["warmup_diff_ms"]) != warmups:
            problems.append(f"{where}: pair counts do not match the protocol")
        if block["plain_first_pairs"] != sum(i % 2 == 0 for i in range(warmups, warmups + pairs)):
            problems.append(f"{where}.plain_first_pairs: is not ABBA order")
        noisy = block["high_load_pairs"]
        if noisy > block["pairs"] or (noisy > 0) != (block["load1m_max"] > load["max_load1m"]):
            problems.append(f"{where}.high_load_pairs: contradicts the load")
        for key in ("diff_ms", "plain_ms", "supervised_ms"):
            problems += series_problems(block[key], pairs, f"{where}.{key}")

    all_blocks = [block for _, block, _ in blocks]
    per_check, memory = summary["per_check"], summary["memory"]
    problems += series_problems(per_check["ms"], protocol["steady_pairs"], "$.per_check.ms")
    if [per_check["k_low"], per_check["k_high"]] != [protocol["k_values"][i] for i in (0, -1)]:
        problems.append("$.per_check: k_low and k_high are not the ends of k_values")
    if memory["supervisor_max_rss_kib"] != max(b["supervised_max_rss_kib"] for b in all_blocks):
        problems.append("$.memory.supervisor_max_rss_kib: is not the maximum of the blocks")
    if memory["harness_floor_kib"] != max(b["plain_max_rss_kib"] for b in all_blocks):
        problems.append("$.memory.harness_floor_kib: is not the maximum of the blocks")

    budgets = judge_budgets(
        summary["startup"],
        per_check["ms"],
        summary["audit_bytes_per_record"],
        memory["supervisor_max_rss_kib"],
    )
    for name, budget in budgets.items():
        if summary["budgets"][name] != budget:
            problems.append(f"$.budgets.{name}: does not follow from the results")
    if summary["all_budgets_met"] != all(b["status"] == "PASS" for b in budgets.values()):
        problems.append("$.all_budgets_met: does not follow from the budgets")

    noisy = sum(block["high_load_pairs"] for block in all_blocks)
    if load["high_load_pairs"] != noisy:
        problems.append("$.load.high_load_pairs: is not the sum of the blocks")
    if load["load1m_start"] > load["max_load1m"] and not load["high_load_allowed"]:
        problems.append("$.load: a start above the limit needs --allow-high-load")
    if summary["warnings"] != warnings_due(protocol, load, noisy, memory):
        problems.append("$.warnings: does not list exactly the warnings that apply")
    if summary["finished_at_utc"] < summary["started_at_utc"]:
        problems.append("$.finished_at_utc: is before the start")

    files = summary["raw_files"]
    if set(files) != set(expected_raw(protocol)) or not all(map(IS_SHA256, files.values())):
        problems.append("$.raw_files: is not one SHA-256 per raw file of the protocol")
    return problems


def record_problems(records, k, warmups, pairs, max_load1m, name):
    if len(records) != warmups + pairs:
        return [f"{name}: has {len(records)} pairs, expected {warmups + pairs}"]
    problems = []
    for index, record in enumerate(records):
        where = f"{name}:{index + 1}"
        shape = shape_problems(record, RAW_SCHEMA, where)
        if shape:
            problems += shape
            continue
        load = max(record["load1m_before"], record["load1m_after"])
        expected = {
            "workload": "startup" if k is None else "steady",
            "k": k or 0,
            "sink_records": k or 0,
            "pair_index": index,
            "warmup": index < warmups,
            "order": "plain_first" if index % 2 == 0 else "supervised_first",
            "high_load": load > max_load1m,
            "diff_ms": round(record["supervised_ms"] - record["plain_ms"], 4),
        }
        problems += [f"{where}.{key}: unexpected" for key, v in expected.items() if record[key] != v]
    return problems


def raw_problems(summary, directory):
    """Recompute the summary from the raw files. Returns the problems and if it could be done."""
    protocol, records, problems = summary["protocol"], {}, []
    names = expected_raw(protocol)
    present = [name for name in names if (directory / name).is_file()]
    if not present:
        return [], False
    if len(present) < len(names):
        return ["raw files: some are missing next to the summary"], False
    for name, (k, warmups, pairs) in names.items():
        data = (directory / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != summary["raw_files"][name]:
            problems.append(f"{name}: SHA-256 differs from the summary")
        try:
            records[k] = [parse_json(line) for line in data.decode("utf-8").splitlines()]
        except ValueError:
            problems.append(f"{name}: not JSON lines")
            continue
        limit = summary["load"]["max_load1m"]
        problems += record_problems(records[k], k, warmups, pairs, limit, name)
    if problems:
        return problems, False
    startup = records.pop(None)
    meta = {key: summary[key] for key in META_KEYS}
    if build_summary(meta, startup, records) != summary:
        return ["the summary does not follow from the raw files"], True
    return [], True


def _refuse_constant(name):
    raise ValueError(f"{name} is not JSON")


def parse_json(raw):
    return json.loads(raw, parse_constant=_refuse_constant)


def load_summary(path):
    """The summary at `path` and every problem that needs nothing but this file."""
    try:
        raw = path.read_text(encoding="utf-8")
        summary = parse_json(raw)
    except (OSError, ValueError, RecursionError) as err:
        raise HarnessError(f"cannot read the summary: {err}") from err
    problems = find_leaks(summary, machine_names())
    shape = shape_problems(summary, SUMMARY_SCHEMA)
    problems += shape or invariant_problems(summary)
    if raw != canonical_json(summary):
        problems.append("$: not canonical JSON (sorted keys, two spaces, one final newline)")
    return summary, problems


def command_check(path):
    summary, problems = load_summary(path)
    recomputed = False
    if not problems:
        problems, recomputed = raw_problems(summary, path.parent)
    if problems:
        for problem in problems:
            print(f"problem: {problem}")
        print("check: FAIL")
        return EXIT_FAILED
    for name, budget in summary["budgets"].items():
        print(f"budget: {name} {budget['status']} ({budget['observed']} <= {budget['limit']}?)")
    print("raw files: " + ("statistics recomputed, equal" if recomputed else "absent, not checked"))
    print("check: PASS (this says that the file is consistent, not that the budgets are met)")
    return 0


# Markdown


def table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return ["| " + " | ".join(str(cell) for cell in line) + " |" for line in lines] + [""]


def interval(pair):
    return f"{pair[0]:.2f} to {pair[1]:.2f}"


def series_row(name, series):
    return [
        name,
        series["n"],
        f"{series['p50']:.2f}",
        interval(series["p50_ci95"]),
        f"{series['p95']:.2f}",
        interval(series["p95_ci95"]),
        f"{series['iqr']:.2f}",
    ]


def render_markdown(summary):
    host, protocol, load = summary["platform"], summary["protocol"], summary["load"]
    blocks = [("startup", summary["startup"])]
    blocks += [(f"K = {block['k']}", block) for block in summary["steady"]]
    per_check, memory = summary["per_check"], summary["memory"]
    span = f"K = {per_check['k_low']} to {per_check['k_high']}"
    system = f"{host['system']} {host['kernel']}, {host['machine']}, {host['cpus']} CPUs"

    def counts(kind):
        return f"{protocol[f'{kind}_pairs']} + {protocol[f'{kind}_warmups']} warm-ups"

    out = ["### Setup", ""]
    out += table(
        ["Item", "Value"],
        [
            ["Binary", summary["binary_version"]],
            ["Binary SHA-256", f"`{summary['binary_sha256']}`"],
            ["Platform", system],
            ["Scratch file system", host["scratch_filesystem"]],
            ["Python", host["python"]],
            ["Run (UTC)", f"{summary['started_at_utc']} to {summary['finished_at_utc']}"],
            ["Startup pairs", counts("startup")],
            ["Steady pairs per K", counts("steady")],
            ["1-minute load", f"{load['load1m_start']} at start, {load['load1m_end']} at end"],
            ["Load limit", f"{load['max_load1m']}, high load allowed: "
                           f"{'yes' if load['high_load_allowed'] else 'no'}"],
            ["Measured pairs above the limit", f"{load['high_load_pairs']} (kept in every number)"],
            ["Warnings", ", ".join(summary["warnings"]) or "none"],
        ],
    )
    out += ["### Budgets, fixed before the run", ""]
    out += table(
        ["Budget", "Limit", "Observed", "Result"],
        [
            [f"`{name}`", f"<= {b['limit']}", b["observed"], f"**{b['status']}**"]
            for name, b in ((name, summary["budgets"][name]) for name in BUDGETS)
        ],
    )
    header = ["Series", "Pairs", "p50", "p50 95% CI", "p95", "p95 95% CI", "IQR"]
    out += ["### Added time per run, supervised minus plain (ms)", ""]
    out += table(header, [series_row(name, block["diff_ms"]) for name, block in blocks])
    out += ["### Added time per gated call (ms)", ""]
    out += table(header, [series_row(span, per_check["ms"])])
    out += [
        f"Least squares slope over all K: {per_check['ols_ms']:.2f} "
        f"(95% CI {interval(per_check['ols_ms_ci95'])}).",
        "",
        "Each value is the mean cost of a call within one round, so p95 is over rounds, not over "
        "single calls.",
        "",
        "### Run time, disk and memory",
        "",
    ]
    out += table(
        [
            "Series", "Plain p50 / p95 (ms)", "Supervised p50 / p95 (ms)", "Audit records",
            "Audit bytes", "Session bytes on disk", "Max RSS (KiB)", "Highest load",
            "Pairs above limit",
        ],
        [
            [
                name,
                f"{b['plain_ms']['p50']:.2f} / {b['plain_ms']['p95']:.2f}",
                f"{b['supervised_ms']['p50']:.2f} / {b['supervised_ms']['p95']:.2f}",
                f"{b['audit_records_p50']:g}",
                f"{b['audit_bytes_p50']:.0f}",
                f"{b['session_dir_bytes_p50']:.0f}",
                b["supervised_max_rss_kib"],
                b["load1m_max"],
                b["high_load_pairs"],
            ]
            for name, b in blocks
        ],
    )
    out += [
        "Max RSS is an upper bound: the plain command reads up to "
        f"{memory['harness_floor_kib']} KiB through the same call, which is the harness itself.",
        "",
        "Warm page cache only. Cold page-cache state is uncontrolled without root and was not "
        "measured. Results hold for this host and these stub commands.",
    ]
    return "\n".join(out) + "\n"


def command_markdown(path):
    summary, problems = load_summary(path)
    if problems:
        raise HarnessError("refusing to render, --check reports: " + "; ".join(problems))
    sys.stdout.write(render_markdown(summary))
    return 0


# Benchmark


def progress(message):
    print(f"perf-bench: {message}", file=sys.stderr, flush=True)


def checked_binary(path):
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as err:
        raise HarnessError("--binary does not exist") from err
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise HarnessError("--binary is not an executable file")
    return resolved


def result_names(k_values):
    return [SUMMARY_NAME, STARTUP_RAW, *map(steady_raw_name, k_values)]


def checked_out(path, k_values):
    if path.exists() and not path.is_dir():
        raise HarnessError("--out is not a directory")
    if any(os.path.lexists(path / name) for name in result_names(k_values)):
        raise HarnessError("--out already holds results; choose a new directory")


def check_load(args):
    load = read_load1m()
    if load > args.max_load1m:
        excess = f"1-minute load {load} is above --max-load1m {args.max_load1m}"
        if not args.allow_high_load:
            raise HostBusy(f"{excess}; wait, or use --allow-high-load to record it")
        progress(f"WARNING: {excess}; the summary will say so")
    return load


def run_pairs(bench, args, out):
    """Run every pair and append each to its raw file at once, so a stopped run keeps its data."""
    startup, steady = [], {k: [] for k in args.k_values}

    def record(k, index, warmups, records):
        pair = bench.run_pair(index, index < warmups, k, args.max_load1m)
        records.append(pair)
        name = STARTUP_RAW if k is None else steady_raw_name(k)
        with open(out / name, "a", encoding="utf-8") as raw:
            raw.write(json.dumps(pair, sort_keys=True, allow_nan=False) + "\n")

    progress(f"startup: {args.startup_warmups} warm-ups, {args.startup_pairs} pairs")
    for index in range(args.startup_warmups + args.startup_pairs):
        record(None, index, args.startup_warmups, startup)
    # One pair of every K per round, so that a change in load does not fall on one K alone.
    ks = ", ".join(map(str, args.k_values))
    progress(f"steady: {args.steady_warmups} warm-ups, {args.steady_pairs} pairs, K = {ks}")
    for index in range(args.steady_warmups + args.steady_pairs):
        for k in args.k_values:
            record(k, index, args.steady_warmups, steady[k])
    return startup, steady


def command_bench(args):
    binary = checked_binary(args.binary)
    if args.out is not None:
        checked_out(args.out, args.k_values)
    load_start = check_load(args)
    digest = sha256_file(binary)

    # `mkdtemp` uses TMPDIR if it is set. A canonical path keeps the audit log free of symlinks.
    root = os.path.realpath(tempfile.mkdtemp(prefix="pb-"))
    try:
        bench = Bench(binary, root)
        version = bench.query("--version")
        if not IS_VERSION(version):
            raise HarnessError("--version does not look like taintlock")
        bench.query("validate", "--config", str(bench.config))

        if args.dry_run:
            for k in (None, args.k_values[0]):
                bench.clear_session()
                for argv in bench.commands(k):
                    run_measured(argv, bench.workspace, bench.env)
                bench.audit_cost(k)
            print(f"binary_version: {version}")
            print(f"binary_sha256: {digest}")
            print(f"load1m: {load_start} (limit {args.max_load1m})")
            print("dry run: PASS (policy valid, both workloads work, nothing timed or written)")
            return 0

        args.out.mkdir(parents=True, exist_ok=True)
        started = utc_now()
        startup, steady = run_pairs(bench, args, args.out)
        finished = utc_now()
        filesystem = filesystem_type(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    if sha256_file(binary) != digest:
        raise HarnessError("the binary changed during the run; the raw files are not a result")

    names = result_names(args.k_values)[1:]
    meta = {
        "binary_sha256": digest,
        "binary_version": version,
        "started_at_utc": started,
        "finished_at_utc": finished,
        "platform": {
            "system": platform.system(),
            "kernel": platform.release(),
            "machine": platform.machine(),
            "cpus": os.cpu_count() or 0,
            "python": platform.python_version(),
            "scratch_filesystem": filesystem,
        },
        "protocol": {
            "pairing": "ABBA",
            "steady_schedule": "one pair of every K per round",
            "startup_warmups": args.startup_warmups,
            "startup_pairs": args.startup_pairs,
            "steady_warmups": args.steady_warmups,
            "steady_pairs": args.steady_pairs,
            "k_values": args.k_values,
            "bootstrap_resamples": BOOTSTRAP_RESAMPLES,
            "bootstrap_seed": BOOTSTRAP_SEED,
            "warmups": "recorded, excluded from every statistic",
            "cold_page_cache": "uncontrolled, not measured",
        },
        "load": {
            "max_load1m": args.max_load1m,
            "high_load_allowed": args.allow_high_load,
            "load1m_start": load_start,
            "load1m_end": read_load1m(),
        },
        "raw_files": {name: sha256_file(args.out / name) for name in names},
    }
    summary = build_summary(meta, startup, steady)
    problems = find_leaks(summary, machine_names()) + shape_problems(summary, SUMMARY_SCHEMA)
    if problems:
        raise HarnessError("no summary written: " + "; ".join(problems))
    with open(args.out / SUMMARY_NAME, "x", encoding="utf-8") as handle:
        handle.write(canonical_json(summary))
    for name, budget in summary["budgets"].items():
        progress(f"{name}: {budget['observed']} (limit {budget['limit']}) {budget['status']}")
    for warning in summary["warnings"]:
        progress(f"warning: {warning}")
    return 0


# Command line


def whole_number(minimum):
    def parse(raw):
        value = int(raw)
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be at least {minimum}")
        return value

    return parse


def load_limit(raw):
    value = float(raw)
    if not is_positive(value):
        raise argparse.ArgumentTypeError("must be a positive number")
    return value


def k_list(raw):
    try:
        values = sorted(int(part) for part in raw.split(","))
    except ValueError:
        values = []
    if not is_k_values(values):
        raise argparse.ArgumentTypeError(
            f"needs at least two different whole numbers from 1 to {MAX_K}, such as 1,10,100"
        )
    return values


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Paired benchmark of what `taintlock run` adds to a command.",
        allow_abbrev=False,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--binary", type=Path, metavar="PATH", help="taintlock binary to measure")
    mode.add_argument("--markdown", type=Path, metavar="SUMMARY_JSON", help="print summary tables")
    mode.add_argument("--check", type=Path, metavar="SUMMARY_JSON", help="validate a summary")
    parser.add_argument("--out", type=Path, metavar="DIR", help="directory for the results")
    parser.add_argument("--startup-warmups", type=whole_number(0), default=10, metavar="N")
    parser.add_argument(
        "--startup-pairs", type=whole_number(1), default=DEFAULT_STARTUP_PAIRS, metavar="N"
    )
    parser.add_argument("--steady-warmups", type=whole_number(0), default=10, metavar="N")
    parser.add_argument(
        "--steady-pairs", type=whole_number(1), default=DEFAULT_STEADY_PAIRS, metavar="N"
    )
    parser.add_argument("--k-values", type=k_list, default=[1, 10, 100], metavar="1,10,100")
    parser.add_argument("--max-load1m", type=load_limit, default=2.0, metavar="FLOAT")
    parser.add_argument(
        "--allow-high-load", action="store_true", help="run above the limit and record that"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="check binary, policy and host, write no results"
    )
    args = parser.parse_args(argv)
    if args.binary is None and (args.dry_run or args.out is not None):
        parser.error("--dry-run and --out need --binary")
    if args.binary is not None and args.out is None and not args.dry_run:
        parser.error("--binary needs --out, or --dry-run")
    return args


def main(argv=None):
    args = parse_args(argv)
    # Without this, SIGTERM would skip the `finally` that removes the temporary directory.
    signal.signal(signal.SIGTERM, lambda signum, _frame: sys.exit(128 + signum))
    try:
        if args.check is not None:
            return command_check(args.check)
        if args.markdown is not None:
            return command_markdown(args.markdown)
        return command_bench(args)
    except HostBusy as err:
        progress(f"refused: {err}")
        return EXIT_BUSY
    except (HarnessError, OSError) as err:
        progress(f"error: {err}")
        return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
