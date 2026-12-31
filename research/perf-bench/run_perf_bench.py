#!/usr/bin/env python3
"""Paired benchmark of what `taintlock run` adds to a command.

Python 3.9+ standard library only. Linux and macOS. No network, no real `gh`, no model.

Two workloads, each run plain and supervised, in ABBA order (pair 0 runs plain first, pair 1
supervised first, and so on):

* startup: `true` against `taintlock run --config C -- true`
* steady:  K calls of a stub `gh issue comment` under `sh`, against the same script under
  `taintlock run --config C --enable-shims --non-interactive deny -- sh -c ...`

Every pair is written to a raw JSONL file, warm-ups and noisy pairs included. The summary is a pure
function of those files and of the metadata it carries, so `--check` and `--markdown` compute it
again before they accept it. That shows that the files agree with each other. It cannot show that
the metadata, such as the binary digest, is true. See README.md for the method, the budgets and the
limitations.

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
from fractions import Fraction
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
# No accepted number is larger, so no statistic can overflow. A duration is far below its own bound,
# since a command is stopped after RUN_LIMIT_S.
MAX_NUMBER = 2**53
MAX_NS = 10**12
# For the parts of an exact fraction. Sums over the accepted numbers stay far below it.
MAX_FRACTION_PART = 2**256
MAX_JSON_DEPTH = 32
UNVERIFIED = "UNVERIFIED (raw files absent)"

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


# The point estimates are exact fractions. Budgets are judged on them, and the summary stores each
# judged value as a fraction next to the nearest float, so no rounding can move a value across a
# budget. The bootstrap uses floats, since no budget depends on it.


def exact_ms(ns):
    """A whole number of nanoseconds in milliseconds."""
    return Fraction(ns, 10**6)


def percentile(values, p):
    """Percentile `p`, in steps of 0.1, with linear interpolation between the closest ranks."""
    ordered = sorted(values)
    # In whole numbers, so that fractions stay exact and floats stay fast.
    rank, thousandths = divmod(round(p * 10) * (len(ordered) - 1), 1000)
    if thousandths == 0:
        return ordered[rank]
    low, high = ordered[rank], ordered[rank + 1]
    # The bounds matter for floats only, where the last digit could fall outside.
    return min(max(low + (high - low) * thousandths / 1000, low), high)


def bootstrap_ci(values, statistic, label):
    """Percentile bootstrap 95% interval. The seed depends on nothing but `label`."""
    rng = random.Random(f"{BOOTSTRAP_SEED}:{label}")
    values = [float(value) for value in values]
    n = len(values)
    # `random()` is the one method whose sequence Python keeps the same across versions.
    estimates = [
        statistic([values[int(rng.random() * n)] for _ in range(n)])
        for _ in range(BOOTSTRAP_RESAMPLES)
    ]
    return [percentile(estimates, 2.5), percentile(estimates, 97.5)]


def summarize(values, label):
    """Statistics of exact values, each stored as the nearest float."""
    p25, p50, p75, p95 = (percentile(values, p) for p in (25, 50, 75, 95))
    return {
        "n": len(values),
        "min": float(min(values)),
        "p25": float(p25),
        "p50": float(p50),
        "p50_ci95": bootstrap_ci(values, lambda v: percentile(v, 50), f"{label}:p50"),
        "p75": float(p75),
        "iqr": float(p75 - p25),
        "p95": float(p95),
        "p95_ci95": bootstrap_ci(values, lambda v: percentile(v, 95), f"{label}:p95"),
        "max": float(max(values)),
        "mean": float(sum(values) / Fraction(len(values))),
    }


def ols_slope(xs, ys):
    """Least squares slope as an exact fraction."""
    xs, ys, n = [Fraction(x) for x in xs], [Fraction(y) for y in ys], len(xs)
    spread = n * sum(x * x for x in xs) - sum(xs) ** 2
    if spread == 0:
        raise HarnessError("cannot fit a slope: every run has the same count")
    return (n * sum(x * y for x, y in zip(xs, ys)) - sum(xs) * sum(ys)) / spread


# Host


def read_load1m():
    try:
        return os.getloadavg()[0]
    except OSError as err:
        raise HarnessError("the 1-minute load average is not available on this host") from err


def rss_to_kib(ru_maxrss, system):
    """`ru_maxrss` is in bytes on macOS and in KiB on Linux. A part of a KiB counts as one."""
    return -(-ru_maxrss // 1024) if system == "Darwin" else ru_maxrss


def filesystem_type(path):
    """Type of the file system under `path`, since each audit record is synced to it. Linux only.

    A type that is not in the fixed list is `unknown`, because a FUSE type can hold any text.
    """
    try:
        mounts = Path("/proc/self/mounts").read_text(encoding="utf-8").splitlines()
    except OSError:
        return UNKNOWN
    best, kind = "", UNKNOWN
    for line in mounts:
        fields = line.split()
        if len(fields) < 3:
            continue
        mount = fields[1].replace("\\040", " ")
        inside = mount == "/" or path == mount or path.startswith(mount + "/")
        if inside and len(mount) >= len(best):
            best, kind = mount, fields[2]
    return kind if kind in FILESYSTEMS else UNKNOWN


# The only host metadata a summary may hold. Anything else becomes UNKNOWN before it is stored.
UNKNOWN = "unknown"
SYSTEMS = ("Linux", "Darwin", UNKNOWN)
MACHINES = (
    "x86_64", "amd64", "aarch64", "arm64", "armv6l", "armv7l", "i386", "i686", "riscv64",
    "ppc64le", "s390x", "loongarch64", UNKNOWN,
)  # fmt: skip
FILESYSTEMS = (
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "jfs", "tmpfs", "ramfs",
    "overlay", "nfs", "nfs4", "cifs", "9p", "virtiofs", "fuse", "fuseblk", "apfs", "hfs", "vfat",
    "exfat", "ntfs3", UNKNOWN,
)  # fmt: skip


def host_metadata(root):
    """What the summary says about the host, reduced to values that identify nobody."""
    system, machine = platform.system(), platform.machine()
    # The rest of a release string is free text: a distribution, a build host or a custom suffix.
    kernel = re.match(r"[0-9]{1,5}\.[0-9]{1,5}(?:\.[0-9]{1,5})?", platform.release())
    return {
        "system": system if system in SYSTEMS else UNKNOWN,
        "kernel": kernel.group() if kernel else UNKNOWN,
        "machine": machine if machine in MACHINES else UNKNOWN,
        "cpus": os.cpu_count() or 0,
        "python": "{}.{}.{}".format(*sys.version_info[:3]),
        "scratch_filesystem": filesystem_type(root),
    }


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
    """Run one command to its end. Raises if it fails, because a failed run has no duration.

    `max_rss_kib` is what `wait4` reports for the command: the largest resident size of any single
    process it waited for, not a sum. On Linux it can include memory that the child held between
    `fork` and `exec`, when it was still a copy of the harness. So it is an upper-bound estimate,
    and the reading of the plain command shows about how large that inherited part is.
    """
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
        "wall_ns": ended - started,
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

    def session_paths(self):
        """What a session keeps: the audit directory, and `tl-*` if the supervisor left it."""
        paths = [self.audit_dir, *self.root.glob("tl-*")]
        return [path for path in paths if os.path.lexists(path)]

    def clear_session(self):
        """Remove what a session left and make sure it is gone, so no run starts with old state."""
        for path in self.session_paths():
            try:
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                else:
                    path.unlink()
            except FileNotFoundError:
                pass
            except OSError as err:
                raise HarnessError(f"cannot remove old session state: {err.strerror}") from err
        if self.session_paths():
            raise HarnessError("old session state is still there after its removal")

    def audit_cost(self, k):
        """What the last session retained, after checking that it recorded what it should.

        `session_dir_bytes` is the sum of the logical lengths of the retained files. It is neither
        the disk space allocated for them nor the most that the session used while it ran.
        """
        try:
            data = (self.audit_dir / "audit.jsonl").read_bytes()
            events = [parse_json(line)["event_type"] for line in data.splitlines()]
        except (OSError, ValueError, KeyError, TypeError) as err:
            raise HarnessError(f"the audit log cannot be read: {err!r}") from err
        sinks = [i for i, event in enumerate(events) if event == "taint_sink_allowed"]
        if len(sinks) != (k or 0):
            raise HarnessError(f"expected {k or 0} allowed sink records, found {len(sinks)}")
        if events.count("session_start") != 1 or events.count("session_end") != 1:
            raise HarnessError("the audit log needs one session_start and one session_end")
        # Other event types are allowed anywhere. Only the boundary and the sinks have an order.
        order = [events.index("session_start"), *sinks, events.index("session_end")]
        if order != sorted(order):
            raise HarnessError("the audit log has a sink record outside of the session")
        cost = {
            "audit_bytes": len(data),
            "audit_records": len(events),
            "sink_records": len(sinks),
            "session_dir_bytes": sum(
                file.lstat().st_size
                for directory in self.session_paths()
                for file in directory.rglob("*")
                if file.is_file()
            ),
        }
        impossible = cost_problems(cost, k)
        if impossible:
            raise HarnessError(f"the audit log is impossible: {'; '.join(impossible)}")
        return cost

    def run_arm(self, argv, k, supervised):
        """Run one command from a clean state. Read what a session cost, then remove its state."""
        self.clear_session()
        result = run_measured(argv, self.workspace, self.env)
        cost = self.audit_cost(k) if supervised else {}
        self.clear_session()
        return result, cost

    def run_pair(self, index, warmup, k, max_load1m):
        """Run one pair. Even pairs run plain first, odd pairs supervised first."""
        plain_argv, supervised_argv = self.commands(k)
        plain_first = index % 2 == 0
        before = read_load1m()
        if plain_first:
            plain, _ = self.run_arm(plain_argv, k, False)
        supervised, cost = self.run_arm(supervised_argv, k, True)
        if not plain_first:
            plain, _ = self.run_arm(plain_argv, k, False)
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
            "plain_ns": plain["wall_ns"],
            "supervised_ns": supervised["wall_ns"],
            "diff_ns": supervised["wall_ns"] - plain["wall_ns"],
            "plain_max_rss_kib": plain["max_rss_kib"],
            "supervised_max_rss_kib": supervised["max_rss_kib"],
            **cost,
        }


# Summary: a pure function of the metadata and the raw records


def steady_raw_name(k):
    return f"raw-steady-k{k}.jsonl"


def summarize_block(records, label):
    measured = [r for r in records if not r["warmup"]]
    warmups = [r for r in records if r["warmup"]]

    def column(key):
        return [r[key] for r in measured]

    def times(name):
        return summarize([exact_ms(ns) for ns in column(f"{name}_ns")], f"{label}:{name}")

    return {
        "pairs": len(measured),
        "plain_first_pairs": column("order").count("plain_first"),
        "high_load_pairs": sum(column("high_load")),
        "load1m_max": max(max(r["load1m_before"], r["load1m_after"]) for r in measured),
        "diff_ms": times("diff"),
        "plain_ms": times("plain"),
        "supervised_ms": times("supervised"),
        "plain_max_rss_kib": max(column("plain_max_rss_kib")),
        "supervised_max_rss_kib": max(column("supervised_max_rss_kib")),
        "audit_records_p50": float(percentile(column("audit_records"), 50)),
        "audit_bytes_p50": float(percentile(column("audit_bytes"), 50)),
        "session_dir_bytes_p50": float(percentile(column("session_dir_bytes"), 50)),
        "warmup_diff_ms": [float(exact_ms(r["diff_ns"])) for r in warmups],
    }


def judge_budgets(exact):
    """Judge exact values, by budget name: an int, or a Fraction. A float must never get here."""
    return {
        name: {
            "limit": limit,
            "observed": exact[name] if type(exact[name]) is int else float(exact[name]),
            "observed_exact": {"num": exact[name].numerator, "den": exact[name].denominator},
            "status": "PASS" if exact[name] <= Fraction(limit) else "FAIL",
        }
        for name, limit in BUDGETS.items()
    }


def exact_observed(budget):
    """The value that a budget was judged on: an int for a count, else a fraction."""
    exact = Fraction(budget["observed_exact"]["num"], budget["observed_exact"]["den"])
    whole = type(budget["observed"]) is int and exact.denominator == 1
    return exact.numerator if whole else exact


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
    rounds = list(zip(*([exact_ms(r["diff_ns"]) for r in measured[k]] for k in ks)))
    span = ks[-1] - ks[0]
    per_call = [(r[-1] - r[0]) / span for r in rounds]
    # Every round has the same K values, so the pooled OLS slope is the mean of the round slopes.
    round_slopes = [ols_slope(ks, r) for r in rounds]
    pooled = [r for k in ks for r in measured[k]]
    audit_slope = ols_slope(
        [r["audit_records"] for r in pooled], [r["audit_bytes"] for r in pooled]
    )

    blocks = [startup, *steady]
    memory = {
        "supervisor_max_rss_kib": max(block["supervised_max_rss_kib"] for block in blocks),
        "harness_floor_kib": max(block["plain_max_rss_kib"] for block in blocks),
    }
    noisy = sum(block["high_load_pairs"] for block in blocks)
    startup_diffs = [exact_ms(r["diff_ns"]) for r in startup_records if not r["warmup"]]
    budgets = judge_budgets(
        {
            "startup_p50_ms": percentile(startup_diffs, 50),
            "per_check_p50_ms": percentile(per_call, 50),
            "per_check_p95_ms": percentile(per_call, 95),
            "audit_bytes_per_record": audit_slope,
            "supervisor_max_rss_kib": memory["supervisor_max_rss_kib"],
        }
    )

    return {
        **meta,
        "schema": SCHEMA,
        "load": {**meta["load"], "high_load_pairs": noisy},
        "startup": startup,
        "steady": steady,
        "per_check": {
            "k_low": ks[0],
            "k_high": ks[-1],
            "ms": summarize(per_call, "per_check"),
            "ols_ms": float(sum(round_slopes) / len(round_slopes)),
            "ols_ms_ci95": bootstrap_ci(round_slopes, statistics.fmean, "per_check:ols"),
        },
        "audit_bytes_per_record": float(audit_slope),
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


# Reading JSON


def _refuse_constant(name):
    raise ValueError(f"{name} is not JSON")


def _finite_float(raw):
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("a number is too large")
    return value


def _unique_keys(pairs):
    # The key is not repeated in the message, since it can be anything.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("an object has the same key twice")
    return result


def parse_json(raw):
    """The one way this file reads JSON. Raises ValueError and never repeats what it read."""
    try:
        value = json.loads(
            raw,
            parse_constant=_refuse_constant,
            parse_float=_finite_float,
            object_pairs_hook=_unique_keys,
        )
    except RecursionError:
        raise ValueError("the JSON is nested too deeply") from None
    level = [value]
    for _ in range(MAX_JSON_DEPTH):
        level = [
            inner
            for item in level
            if isinstance(item, (dict, list))
            for inner in (item.values() if isinstance(item, dict) else item)
        ]
    if level:
        raise ValueError("the JSON is nested too deeply")
    return value


# Privacy

# A path, a home shortcut such as ~ or ~name, a URL, an email address or a dotted host name. No
# value that the schema accepts has any of these, apart from the fixed texts in `is_fixed_text`.
LEAK = re.compile(r"[/\\~@]|(?<![A-Za-z0-9])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
NAME_VARIABLES = ("LOGNAME", "USER", "LNAME", "USERNAME", "SUDO_USER", "HOSTNAME")
# Every text the schema spells out, collected below.
FIXED_TEXTS = set()


def machine_names():
    """The host and user names of this machine, except numbers."""
    node = platform.node()
    names = {node, node.split(".")[0], Path(os.path.expanduser("~")).name}
    names.update(os.environ.get(variable, "") for variable in NAME_VARIABLES)
    try:
        names.add(getpass.getuser())
    except (KeyError, OSError, ImportError):
        pass
    return {name.lower() for name in names if re.search(r"[^\W\d_]", name)}


def is_fixed_text(value):
    """A text of the harness itself, allowed even on a host or for a user of the same name."""
    return value in FIXED_TEXTS or IS_VERSION(value) or IS_RAW_NAME(value)


def find_leaks(value, names, where="$"):
    """Locations of private strings. The strings themselves are not repeated."""
    if isinstance(value, dict):
        found = []
        for key, item in value.items():
            if find_leaks(key, names):
                found.append(f"{where}: private string in a key")
            found += find_leaks(item, names, f"{where}.{key}" if key in FIXED_TEXTS else where)
        return found
    if isinstance(value, list):
        return [f for i, v in enumerate(value) for f in find_leaks(v, names, f"{where}[{i}]")]
    if not isinstance(value, str) or is_fixed_text(value):
        return []
    if LEAK.search(value):
        return [f"{where}: path, home shortcut, URL, address or host name"]
    for name in names:
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])", value.lower()):
            return [f"{where}: host or user name of this machine"]
    return []


# Schema: a dict lists exactly the allowed keys, a function accepts or refuses a value


def is_count(value):
    return type(value) is int and 0 <= value <= MAX_NUMBER


def is_number(value):
    # False for NaN, for the infinities and for an integer that no float can hold.
    return type(value) in (int, float) and -MAX_NUMBER <= value <= MAX_NUMBER


def is_positive(value):
    return is_number(value) and value > 0


def is_positive_count(value):
    return is_count(value) and value > 0


def is_whole_ns(value):
    """The clock counts nanoseconds, so a time is a JSON integer. A float is refused, even 1.0."""
    return type(value) is int and abs(value) <= MAX_NS


def is_duration(value):
    return is_whole_ns(value) and value > 0


def is_numerator(value):
    return type(value) is int and abs(value) <= MAX_FRACTION_PART


def is_denominator(value):
    return is_numerator(value) and value > 0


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


def is_time(value):
    """A real UTC date and time in the one format that the harness writes."""
    return IS_TIME_SHAPED(value) and parse_time(value) is not None


def parse_time(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def exactly(*allowed):
    FIXED_TEXTS.update(a for a in allowed if type(a) is str)
    return lambda value: any(type(value) is type(a) and value == a for a in allowed)


IS_VERSION = text(
    r"taintlock [0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(?:-(?:alpha|beta|dev|rc)(?:\.?[0-9]{1,5})?)?"
)
IS_KERNEL = text(rf"[0-9]{{1,5}}\.[0-9]{{1,5}}(?:\.[0-9]{{1,5}})?|{UNKNOWN}")
IS_PYTHON = text(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
IS_RAW_NAME = text(r"raw-startup\.jsonl|raw-steady-k[0-9]{1,5}\.jsonl")
IS_SHA256 = text(r"[0-9a-f]{64}")
IS_TIME_SHAPED = text(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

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
    "plain_max_rss_kib": is_positive_count,
    "supervised_max_rss_kib": is_positive_count,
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
    "plain_ns": is_duration,
    "supervised_ns": is_duration,
    "diff_ns": is_whole_ns,
    "plain_max_rss_kib": is_positive_count,
    "supervised_max_rss_kib": is_positive_count,
    "audit_bytes": is_count,
    "audit_records": is_count,
    "sink_records": is_count,
    "session_dir_bytes": is_count,
}
SUMMARY_SCHEMA = {
    "schema": exactly(SCHEMA),
    "binary_sha256": IS_SHA256,
    "binary_version": IS_VERSION,
    "started_at_utc": is_time,
    "finished_at_utc": is_time,
    "platform": {
        "system": exactly(*SYSTEMS),
        "kernel": IS_KERNEL,
        "machine": exactly(*MACHINES),
        "cpus": is_count,
        "python": IS_PYTHON,
        "scratch_filesystem": exactly(*FILESYSTEMS),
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
    "memory": {"supervisor_max_rss_kib": is_positive_count, "harness_floor_kib": is_positive_count},
    "budgets": {
        name: {
            "limit": exactly(limit),
            "observed": is_number,
            "observed_exact": {"num": is_numerator, "den": is_denominator},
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


def field_names(schema):
    if isinstance(schema, list):
        return field_names(schema[0])
    if not isinstance(schema, dict):
        return set()
    return set(schema).union(*map(field_names, schema.values()))


FIXED_TEXTS |= field_names(SUMMARY_SCHEMA) | field_names(RAW_SCHEMA)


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
    noise = 1e-12 * max(1, abs(series["p25"]), abs(series["p75"]))
    if abs(series["iqr"] - (series["p75"] - series["p25"])) > noise:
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
        # The even numbers from `warmups` up to `warmups + pairs`.
        if block["plain_first_pairs"] != (warmups + pairs + 1) // 2 - (warmups + 1) // 2:
            problems.append(f"{where}.plain_first_pairs: is not ABBA order")
        noisy = block["high_load_pairs"]
        if noisy > block["pairs"] or (noisy > 0) != (block["load1m_max"] > load["max_load1m"]):
            problems.append(f"{where}.high_load_pairs: contradicts the load")
        for key in ("diff_ms", "plain_ms", "supervised_ms"):
            problems += series_problems(block[key], pairs, f"{where}.{key}")
        sizes = ("audit_records", "audit_bytes", "session_dir_bytes")
        cost = {key: block[f"{key}_p50"] for key in sizes}
        problems += [f"{where}: {problem}" for problem in cost_problems(cost, block.get("k"))]

    all_blocks = [block for _, block, _ in blocks]
    per_check, memory = summary["per_check"], summary["memory"]
    problems += series_problems(per_check["ms"], protocol["steady_pairs"], "$.per_check.ms")
    if [per_check["k_low"], per_check["k_high"]] != [protocol["k_values"][i] for i in (0, -1)]:
        problems.append("$.per_check: k_low and k_high are not the ends of k_values")
    if memory["supervisor_max_rss_kib"] != max(b["supervised_max_rss_kib"] for b in all_blocks):
        problems.append("$.memory.supervisor_max_rss_kib: is not the maximum of the blocks")
    if memory["harness_floor_kib"] != max(b["plain_max_rss_kib"] for b in all_blocks):
        problems.append("$.memory.harness_floor_kib: is not the maximum of the blocks")

    # The exact values are in the budgets only. Each has to round to the statistic that it is.
    stated = {
        "startup_p50_ms": summary["startup"]["diff_ms"]["p50"],
        "per_check_p50_ms": per_check["ms"]["p50"],
        "per_check_p95_ms": per_check["ms"]["p95"],
        "audit_bytes_per_record": summary["audit_bytes_per_record"],
        "supervisor_max_rss_kib": memory["supervisor_max_rss_kib"],
    }
    exact = {name: exact_observed(budget) for name, budget in summary["budgets"].items()}
    budgets = judge_budgets(exact)
    for name, budget in budgets.items():
        # This also refuses a fraction that is not in lowest terms.
        if summary["budgets"][name] != budget or budget["observed"] != stated[name]:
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
    if parse_time(summary["finished_at_utc"]) < parse_time(summary["started_at_utc"]):
        problems.append("$.finished_at_utc: is before the start")

    files = summary["raw_files"]
    if set(files) != set(expected_raw(protocol)) or not all(map(IS_SHA256, files.values())):
        problems.append("$.raw_files: is not one SHA-256 per raw file of the protocol")
    return problems


def least_record_bytes(event_type, surface, decision):
    """Bytes of the shortest audit line of this kind, line feed included, digits of `seq` not.

    `AuditLogger::append` in src/audit.rs writes every field of `AuditRecord` as compact JSON and
    adds a line feed. The hashes, the time stamp and the session id of `taintlock run` have a fixed
    length. What `details` holds depends on the version, so it counts as an empty object.
    """
    record = {
        "decision": decision,
        "details": {},
        "entry_hash": "0" * 64,
        "event_type": event_type,
        "owasp_tag": "NONE",
        "prev_hash": "0" * 64,
        "seq": 0,
        "session_id": "sess_" + "0" * 16,
        "surface": surface,
        "timestamp": "2000-01-01T00:00:00.000000000Z",
    }
    return len(json.dumps(record, separators=(",", ":")) + "\n") - len("0")


LEAST_START_BYTES = least_record_bytes("session_start", "sandbox", "info")
LEAST_END_BYTES = least_record_bytes("session_end", "sandbox", "info")
LEAST_SINK_BYTES = least_record_bytes("taint_sink_allowed", "shell", "allow")
# Any other record: the shortest name that is not empty, and the shortest value of each enum.
LEAST_OTHER_BYTES = least_record_bytes("x", "mcp", "info")


def min_audit_bytes(k, audit_records):
    """The fewest bytes of a log with one start, one end, `k` allowed sinks and other records.

    `k` is None for startup. Between whole numbers this is linear, and its slope never falls. So it
    also holds for the medians of rows that each respect it, where a count can end in .5.
    """
    sinks, records = k or 0, Fraction(audit_records)
    # The digits of `seq` from 0 to `records` - 1: one each, and one more from each power of ten on.
    digits, power = records, 10
    while power < records:
        digits += records - power
        power *= 10
    others = max(records - sinks - 2, 0)
    fixed = LEAST_START_BYTES + LEAST_END_BYTES + sinks * LEAST_SINK_BYTES
    return fixed + others * LEAST_OTHER_BYTES + digits


def cost_problems(cost, k):
    """Sizes and counts that no successful session can leave. `k` is None for startup."""
    problems = []
    if cost["audit_records"] < (k or 0) + 2:
        problems.append("fewer audit records than the sinks, the start and the end")
    if cost["audit_bytes"] < min_audit_bytes(k, cost["audit_records"]):
        problems.append("fewer audit bytes than its records need")
    if cost["session_dir_bytes"] < cost["audit_bytes"]:
        problems.append("fewer session bytes than audit bytes")
    return problems


def one_record_problems(record, k, index, warmups, max_load1m, where):
    """The rules for one raw row, measured or warm-up, when it is collected and when it is read."""
    shape = shape_problems(record, RAW_SCHEMA, where)
    if shape:
        return shape
    expected = {
        "workload": "startup" if k is None else "steady",
        "k": k or 0,
        "sink_records": k or 0,
        "pair_index": index,
        "warmup": index < warmups,
        "order": "plain_first" if index % 2 == 0 else "supervised_first",
        "high_load": max(record["load1m_before"], record["load1m_after"]) > max_load1m,
        "diff_ns": record["supervised_ns"] - record["plain_ns"],
    }
    problems = [f"{where}.{key}: unexpected" for key, v in expected.items() if record[key] != v]
    return problems + [f"{where}: {problem}" for problem in cost_problems(record, k)]


def record_problems(records, k, warmups, pairs, max_load1m, name):
    if len(records) != warmups + pairs:
        return [f"{name}: has {len(records)} pairs, expected {warmups + pairs}"]
    return [
        problem
        for index, record in enumerate(records)
        for problem in one_record_problems(
            record, k, index, warmups, max_load1m, f"{name}:{index + 1}"
        )
    ]


def raw_problems(summary, directory):
    """Recompute the summary from the raw files. Returns problems and if every file is absent."""
    protocol, records, problems = summary["protocol"], {}, []
    names = expected_raw(protocol)
    present = [name for name in names if (directory / name).is_file()]
    if not present:
        return ["raw files: absent, so the summary cannot be verified"], True
    if len(present) < len(names):
        return ["raw files: some are missing next to the summary"], False
    for name, (k, warmups, pairs) in names.items():
        try:
            data = (directory / name).read_bytes()
        except OSError as err:
            problems.append(f"{name}: cannot be read: {err.strerror}")
            continue
        if hashlib.sha256(data).hexdigest() != summary["raw_files"][name]:
            problems.append(f"{name}: SHA-256 differs from the summary")
        try:
            records[k] = [parse_json(line) for line in data.decode("utf-8").splitlines()]
        except ValueError as err:
            problems.append(f"{name}: not JSON lines: {err}")
            continue
        limit = summary["load"]["max_load1m"]
        problems += record_problems(records[k], k, warmups, pairs, limit, name)
    if problems:
        return problems, False
    startup = records.pop(None)
    meta = {key: summary[key] for key in META_KEYS}
    if canonical_json(build_summary(meta, startup, records)) != canonical_json(summary):
        return ["the summary does not follow from the raw files"], False
    return [], False


def summary_problems(summary):
    """Every problem that needs nothing but the summary."""
    problems = find_leaks(summary, machine_names())
    return problems + (shape_problems(summary, SUMMARY_SCHEMA) or invariant_problems(summary))


def verify(path, allow_missing_raw):
    """The one validation behind --check and --markdown.

    Returns the summary, its problems, and if it was recomputed from its raw files. Without any raw
    file that is a problem, unless the caller accepts an unverified summary.
    """
    try:
        raw = path.read_bytes().decode("utf-8")
        summary = parse_json(raw)
    except OSError as err:
        raise HarnessError(f"cannot read the summary: {err.strerror}") from err
    except ValueError as err:
        raise HarnessError(f"cannot read the summary: {err}") from err
    problems = summary_problems(summary)
    if raw != canonical_json(summary):
        problems.append("$: not canonical JSON (sorted keys, two spaces, one final newline)")
    if problems:
        return summary, problems, False
    problems, absent = raw_problems(summary, path.parent)
    if absent and allow_missing_raw:
        return summary, [], False
    return summary, problems, not problems


def command_check(path, allow_missing_raw):
    summary, problems, verified = verify(path, allow_missing_raw)
    if problems:
        for problem in problems:
            print(f"problem: {problem}")
        print("check: FAIL")
        progress(f"error: the check found {len(problems)} problem(s)")
        return EXIT_FAILED
    for name, budget in summary["budgets"].items():
        status = budget["status"] if verified else UNVERIFIED
        shown = precise(exact_observed(budget), budget["limit"])
        print(f"budget: {name} {status} ({shown} <= {budget['limit']}?)")
    if verified:
        print("raw files: statistics recomputed, equal")
        print("check: PASS (this says that the files are consistent, not that the budgets are met)")
    else:
        print(f"check: {UNVERIFIED}. Nothing shows that these numbers were measured.")
    return 0


# Markdown


def table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return ["| " + " | ".join(str(cell) for cell in line) + " |" for line in lines] + [""]


def same_side(shown, value, limit):
    """If a rounded number is above, at or below the limit just as the exact value is."""
    return (shown > limit, shown < limit) == (value > limit, value < limit)


def precise(value, limit):
    """A number with every digit of its float, or as limit and distance if a float would hide it."""
    if type(value) is int:
        return str(value)
    if same_side(float(value), value, limit):
        return repr(float(value))
    distance = value - Fraction(limit)
    return f"{Fraction(limit)} {'+' if distance > 0 else '-'} {abs(distance)}"


def display(value, limit=None):
    """Two decimals, or more if two would hide on which side of its limit a value is."""
    if type(value) is int:
        return str(value)
    short = f"{float(value):.2f}"
    if limit is None or same_side(float(short), value, limit):
        return short
    return precise(value, limit)


def interval(pair):
    return f"{pair[0]:.2f} to {pair[1]:.2f}"


def series_row(name, series, p50_budget=None, p95_budget=None):
    """A row of a time table. A percentile with a budget shows the exact value that was judged."""

    def cell(key, budget):
        if budget is None:
            return display(series[key])
        return display(exact_observed(budget), budget["limit"])

    return [
        name,
        series["n"],
        cell("p50", p50_budget),
        interval(series["p50_ci95"]),
        cell("p95", p95_budget),
        interval(series["p95_ci95"]),
        display(series["iqr"]),
    ]


def render_markdown(summary, verified):
    host, protocol, load = summary["platform"], summary["protocol"], summary["load"]
    blocks = [("startup", summary["startup"])]
    blocks += [(f"K = {block['k']}", block) for block in summary["steady"]]
    per_check, memory, budgets = summary["per_check"], summary["memory"], summary["budgets"]
    span = f"K = {per_check['k_low']} to {per_check['k_high']}"
    system = f"{host['system']} {host['kernel']}, {host['machine']}, {host['cpus']} CPUs"

    start, end = (display(load[key], load["max_load1m"]) for key in ("load1m_start", "load1m_end"))

    def counts(kind):
        return f"{protocol[f'{kind}_pairs']} + {protocol[f'{kind}_warmups']} warm-ups"

    # Every heading has the mark, so a table that is copied with its heading keeps it.
    mark = "" if verified else f" [{UNVERIFIED}]"
    if verified:
        out = ["Every statistic was computed again from the raw files before this was printed."]
    else:
        out = [
            f"**{UNVERIFIED}.** These are the claims of a summary without its raw files. Nothing "
            "here shows that they were measured, and no budget is judged."
        ]
    out += ["", f"### Setup{mark}", ""]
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
            ["1-minute load", f"{start} at start, {end} at end"],
            ["Load limit", f"{load['max_load1m']}, high load allowed: "
                           f"{'yes' if load['high_load_allowed'] else 'no'}"],
            ["Measured pairs above the limit", f"{load['high_load_pairs']} (kept in every number)"],
            ["Warnings", ", ".join(summary["warnings"]) or "none"],
        ],
    )
    out += [
        "The binary, the platform, the times and the load at the start and the end are statements "
        "of the producer. The raw files cannot confirm them.",
        "",
        f"### Budgets, fixed before the run{mark}",
        "",
    ]
    out += table(
        ["Budget", "Limit", "Observed", "Result"],
        [
            [
                f"`{name}`",
                f"<= {b['limit']}",
                display(exact_observed(b), b["limit"]),
                f"**{b['status'] if verified else UNVERIFIED}**",
            ]
            for name, b in ((name, budgets[name]) for name in BUDGETS)
        ],
    )
    header = ["Series", "Pairs", "p50", "p50 95% CI", "p95", "p95 95% CI", "IQR"]
    out += [f"### Added time per run, supervised minus plain (ms){mark}", ""]
    judged = {"startup": budgets["startup_p50_ms"]}
    out += table(
        header,
        [series_row(name, block["diff_ms"], judged.get(name)) for name, block in blocks],
    )
    out += [f"### Added time per gated call (ms){mark}", ""]
    judged = budgets["per_check_p50_ms"], budgets["per_check_p95_ms"]
    out += table(header, [series_row(span, per_check["ms"], *judged)])
    out += [
        f"Least squares slope over all K: {per_check['ols_ms']:.2f} "
        f"(95% CI {interval(per_check['ols_ms_ci95'])}).",
        "",
        "Each value is the mean cost of a call within one round, so p95 is over rounds, not over "
        "single calls.",
        "",
        f"### Run time, retained files and memory{mark}",
        "",
    ]
    out += table(
        [
            "Series", "Plain p50 / p95 (ms)", "Supervised p50 / p95 (ms)", "Audit records",
            "Audit bytes", "Retained session bytes", "Max RSS (KiB)", "Highest load",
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
                display(b["load1m_max"], load["max_load1m"]),
                b["high_load_pairs"],
            ]
            for name, b in blocks
        ],
    )
    out += [
        "Counts and sizes are medians. Retained session bytes are the logical lengths of the files "
        "a session left behind, not allocated disk blocks and not the peak use during the run.",
        "",
        "Max RSS is an upper-bound estimate for the largest single process, not a sum over "
        "processes. On Linux it can include memory inherited from the harness between fork and "
        f"exec. The plain commands read up to {memory['harness_floor_kib']} KiB the same way, "
        "which is a baseline for that part and not the lifetime peak of the harness.",
        "",
        "The page cache is uncontrolled without root, so no result is for a known warm or cold "
        "cache. Results hold for this host and these stub commands.",
    ]
    return "\n".join(out) + "\n"


def command_markdown(path, allow_missing_raw):
    summary, problems, verified = verify(path, allow_missing_raw)
    if problems:
        raise HarnessError("refusing to render: " + "; ".join(problems))
    sys.stdout.write(render_markdown(summary, verified))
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
        name = STARTUP_RAW if k is None else steady_raw_name(k)
        where = f"{name}:{index + 1}"
        problems = one_record_problems(pair, k, index, warmups, args.max_load1m, where)
        if problems:
            raise HarnessError("a pair is not a valid result: " + "; ".join(problems))
        records.append(pair)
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
                plain_argv, supervised_argv = bench.commands(k)
                bench.run_arm(plain_argv, k, False)
                bench.run_arm(supervised_argv, k, True)
        else:
            args.out.mkdir(parents=True, exist_ok=True)
            started = utc_now()
            startup, steady = run_pairs(bench, args, args.out)
            finished = utc_now()
            host = host_metadata(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
        left_over = os.path.lexists(root)
        if left_over:
            progress(f"error: cannot remove the temporary directory {os.path.basename(root)}")
    if left_over:
        raise HarnessError("stopped, because the temporary directory is still there")

    if args.dry_run:
        print(f"binary_version: {version}")
        print(f"binary_sha256: {digest}")
        print(f"load1m: {load_start} (limit {args.max_load1m})")
        print("dry run: PASS (policy valid, each workload ran once, no measurement saved)")
        return 0

    if sha256_file(binary) != digest:
        raise HarnessError("the binary changed during the run; the raw files are not a result")

    names = result_names(args.k_values)[1:]
    meta = {
        "binary_sha256": digest,
        "binary_version": version,
        "started_at_utc": started,
        "finished_at_utc": finished,
        "platform": host,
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
    # What --check would refuse is not written.
    problems = summary_problems(summary) or raw_problems(summary, args.out)[0]
    if problems:
        raise HarnessError("no summary written: " + "; ".join(problems))
    with open(args.out / SUMMARY_NAME, "x", encoding="utf-8") as handle:
        handle.write(canonical_json(summary))
    for name, budget in summary["budgets"].items():
        shown = precise(exact_observed(budget), budget["limit"])
        progress(f"{name}: {shown} (limit {budget['limit']}) {budget['status']}")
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
        "--dry-run",
        action="store_true",
        help="check binary, policy and host with one run per workload, save no measurement",
    )
    parser.add_argument(
        "--allow-missing-raw",
        action="store_true",
        help="let --check and --markdown show a summary without raw files, marked as UNVERIFIED",
    )
    args = parser.parse_args(argv)
    if args.binary is None and (args.dry_run or args.out is not None):
        parser.error("--dry-run and --out need --binary")
    if args.binary is not None and args.allow_missing_raw:
        parser.error("--allow-missing-raw needs --check or --markdown")
    if args.binary is not None and args.out is None and not args.dry_run:
        parser.error("--binary needs --out, or --dry-run")
    return args


def main(argv=None):
    args = parse_args(argv)
    # Without this, SIGTERM would skip the `finally` that removes the temporary directory.
    signal.signal(signal.SIGTERM, lambda signum, _frame: sys.exit(128 + signum))
    try:
        if args.check is not None:
            return command_check(args.check, args.allow_missing_raw)
        if args.markdown is not None:
            return command_markdown(args.markdown, args.allow_missing_raw)
        return command_bench(args)
    except HostBusy as err:
        progress(f"refused: {err}")
        return EXIT_BUSY
    except (HarnessError, OSError) as err:
        progress(f"error: {err}")
        return EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
