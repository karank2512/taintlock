# Runtime overhead benchmark

`run_perf_bench.py` measures what `taintlock run` adds to a command: once per session, and once per
gated shell call. Python 3.9+ standard library only, on Linux or macOS.

**This directory holds the harness and its unit tests. No timing results are claimed or committed
here yet.** They need a quiet host, and the budgets below were fixed first.

## Run it

Build or install a release binary, then from the repository root:

```bash
BENCH=research/perf-bench/run_perf_bench.py

# 1. Check the binary, the policy and the load. Runs each workload once, times and writes nothing.
python3 -B -I $BENCH --binary target/release/taintlock --dry-run

# 2. Measure. Choose a new directory: existing results are never overwritten.
python3 -B -I $BENCH --binary target/release/taintlock --out ../perf-results

# 3. Validate the summary and compute it again from the raw files next to it.
python3 -B -I $BENCH --check ../perf-results/summary.json

# 4. Print the tables.
python3 -B -I $BENCH --markdown ../perf-results/summary.json
```

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `--startup-warmups`, `--startup-pairs` | 10, 200 | Startup pairs that are excluded and measured |
| `--steady-warmups`, `--steady-pairs` | 10, 60 | The same for each K |
| `--k-values` | `1,10,100` | Gated calls per run, at least two different values |
| `--max-load1m` | 2.0 | Highest 1-minute load at which a run may start |
| `--allow-high-load` | off | Start above that limit. The summary then carries a warning |

Exit codes: `0` done, `1` the run or the check failed, `2` wrong usage, `3` the host is too busy. A
missed budget is a result, not an error, so it also exits `0`. Read the summary.

The tests use a small shell script in place of `taintlock` and need no build and no network:

```bash
python3 -B -I -m unittest discover -s research/perf-bench -v
```

## Method

Both workloads run in a temporary directory (below `TMPDIR` if it is set) that is removed
afterwards, with an empty home, a fixed environment and a stub `gh` that only exits.

| Workload | Plain | Supervised |
| :--- | :--- | :--- |
| Startup | `true` | `taintlock run --config C -- true` |
| Steady | `sh` calling `gh issue comment 1 --body ok` K times | the same under `taintlock run --config C --enable-shims --non-interactive deny` |

* **Pairs.** Pair 0 runs plain first, pair 1 supervised first, and so on (ABBA). The statistics are
  over the differences within pairs.
* **Rounds.** Each steady round runs one pair of every K, so a change in load does not fall on one K.
* **Warm-ups** come first. They are in the raw files with `"warmup": true` and in no statistic.
* **Nothing is dropped.** The load is recorded before and after each pair. A pair above the limit is
  flagged, counted and kept.
* **Cost per gated call.** In each round, the added time at the largest K minus that at the smallest K,
  divided by the difference in K. This removes the startup cost. A least squares slope over all K is
  reported next to it.
* **Statistics.** p50, p95, interquartile range, and a 95% bootstrap interval (2000 resamples, fixed
  seed), so the same raw files always give the same summary.
* **Each supervised run is verified.** It must exit `0` and leave exactly K `taint_sink_allowed` audit
  records. Otherwise the benchmark stops and writes no summary.
* **Audit size** is the slope of log bytes over log records. Disk use of the session is what a run leaves
  behind in `.taintlock/`.

`summary.json` has sorted keys and holds no path, user name or host name. The harness refuses to
write one that does, and `--check` refuses to accept one. It does name the operating system, kernel
release, CPU count and the type of the file system.

## Budgets

Fixed before any measurement with this harness. Each is met if the observed value is at most the limit.

| Budget | Limit | Observed value |
| :--- | :--- | :--- |
| `startup_p50_ms` | <= 100.0 | Median added time of a startup pair |
| `per_check_p50_ms` | <= 5.0 | Median over rounds of the cost per gated call |
| `per_check_p95_ms` | <= 20.0 | 95th percentile over the same rounds |
| `audit_bytes_per_record` | <= 1024 | Log bytes for each further record |
| `supervisor_max_rss_kib` | <= 30720 | Highest `ru_maxrss` of any measured supervised run |

A missed budget is reported as `FAIL` next to the others. Do not change a limit, or repeat a run until it
passes, without saying so.

## Limitations

* **Cold page cache is not measured.** Dropping it needs root. Every result is for a warm cache, and the
  first warm-up is not a cold start either.
* **Other work on the host changes the numbers.** Pairing and rounds reduce this and cannot remove it.
  The benchmark itself also adds to the load, mostly at large K.
* **One host, stub commands.** The results say nothing about other machines, a real `gh`, network
  time or an agent session. Never pool hosts. State the storage and how the binary was built.
* **Storage matters.** TaintLock syncs each audit record. On `tmpfs` that is nearly free, so set
  `TMPDIR` to a real disk. The summary names the file system on Linux and says `unknown` on macOS.
* **p95 per call is over rounds.** Each round gives the mean of many calls. A single slow call can
  take longer than this p95 suggests.
* **Max RSS is an upper bound.** `wait4` reports the largest single process, not a sum, and on Linux
  a child starts with the peak of the Python process that launched it. The summary gives that floor
  as `harness_floor_kib` and warns if the supervised reading is not above it.
* **A gated call is more than a check.** It starts a shell shim and `taintlock` itself, asks the
  supervisor, syncs an audit record and then runs the stub. The benchmark does not split these.
* The repository ignores `*.jsonl`. To publish a result, its raw files have to be added on purpose.
