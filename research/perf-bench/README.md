# Runtime overhead benchmark

`run_perf_bench.py` measures what `taintlock run` adds to a command: once per session, and once per
gated shell call. Python 3.9+ standard library only, on Linux or macOS.

**This directory holds the harness and its unit tests. No timing results are claimed or committed
here yet.** They need a quiet host, and the budgets below were fixed first.

## Run it

Build or install a release binary, then from the repository root:

```bash
BENCH=research/perf-bench/run_perf_bench.py

# 1. Check the binary, the policy and the load. This runs each workload once through the same timing
#    helper, in a temporary directory, and saves no measurement.
python3 -B -I $BENCH --binary target/release/taintlock --dry-run

# 2. Measure. Choose a new directory: existing results are never overwritten.
python3 -B -I $BENCH --binary target/release/taintlock --out ../perf-results

# 3. Validate the summary and compute it again from the raw files next to it.
python3 -B -I $BENCH --check ../perf-results/summary.json

# 4. Do the same, then print the tables. If step 3 fails, this prints no table.
python3 -B -I $BENCH --markdown ../perf-results/summary.json
```

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `--startup-warmups`, `--startup-pairs` | 10, 200 | Startup pairs that are excluded and measured |
| `--steady-warmups`, `--steady-pairs` | 10, 60 | The same for each K |
| `--k-values` | `1,10,100` | Gated calls per run, at least two different values |
| `--max-load1m` | 2.0 | Highest 1-minute load at which a run may start |
| `--allow-high-load` | off | Start above that limit. The summary then carries a warning |
| `--allow-missing-raw` | off | Let `--check` and `--markdown` show a summary that has none of its raw files |

Exit codes: `0` done, `1` the run or the check failed, `2` wrong usage, `3` the host is too busy. A
missed budget is a result, not an error, so it also exits `0`. Read the summary.

`--check` and `--markdown` need every raw file. With `--allow-missing-raw` and no raw file at all, they
still validate the summary and then mark all of their output `UNVERIFIED (raw files absent)`, without
any `PASS`. If only some raw files are missing, they always refuse.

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
* **Clean state.** Both runs of a pair share one workspace and home. The log of a supervised run is read
  directly after it. Then `.taintlock/` and any `tl-*` directory are removed, and the benchmark stops if
  they cannot be, so no run starts next to the state of another.
* **Rounds.** Each steady round runs one pair of every K, so a change in load does not fall on one K.
* **Warm-ups** come first. They are in the raw files with `"warmup": true` and in no statistic.
* **Nothing is dropped.** The load is recorded before and after each pair. A pair above the limit is
  flagged, counted and kept.
* **Cost per gated call.** In each round, the added time at the largest K minus that at the smallest K,
  divided by the difference in K. This removes the startup cost. A least squares slope over all K is
  reported next to it.
* **Statistics.** p50, p95, interquartile range, and a 95% bootstrap interval (2000 resamples, fixed
  seed), so the same raw files always give the same summary.
* **No rounding before a verdict.** Raw times are whole nanoseconds, stored as integers (`plain_ns`,
  `supervised_ns`, `diff_ns`). A float in their place is refused, and the difference has to be exact.
  Budgets are judged on exact fractions. The summary stores each judged value as `observed_exact`
  (`num` / `den`, in lowest terms) next to `observed`, the nearest float, and a check compares both.
  Tables show two decimals, or every digit of the float if two decimals would hide the reason for a
  result. If the float would hide it too, they show the limit and the distance, such as
  `1024 + 1/9826475912447`.
* **Each supervised run is verified.** It must exit `0` and leave exactly K `taint_sink_allowed` audit
  records between one `session_start` and one `session_end`. Otherwise the benchmark stops and writes no
  summary. The same limits on counts and sizes hold for every raw row that is read, warm-ups included.
* **A log has a least size.** `AuditLogger::append` in `src/audit.rs` writes ten fields per record as
  compact JSON with a line feed. Without the digits of `seq` that is at least 349 bytes for
  `session_start`, 347 for `session_end`, 353 for each `taint_sink_allowed` and 333 for any other
  record. The digits of each `seq` are added. A raw row or a median below the sum is refused. The bound
  counts `details` as empty, since its content depends on the version, so real records are larger.
* **Audit size** is the slope of log bytes over log records.
* **Retained session bytes** are the summed logical lengths of the files that a run leaves behind in
  `.taintlock/` and `tl-*`. They are not allocated disk blocks and not the peak use during the run.

## What a check can show

`--check` and `--markdown` show that a summary follows from its raw files and that both are consistent.
They cannot show that the raw files are genuine measurements.

| Field | Source |
| :--- | :--- |
| Statistics, budgets, `memory`, `warnings`, pairs above the load limit | Computed again from the raw files |
| `raw_files` | Compared with the SHA-256 of each file |
| Pair counts, K values, `max_load1m` | Stated by the producer, must agree with the raw files |
| `binary_sha256`, `binary_version` | Stated by the producer, no raw file identifies the binary |
| `platform`, `started_at_utc`, `finished_at_utc` | Stated by the producer, only the format and order are checked |
| `load1m_start`, `load1m_end`, `high_load_allowed` | Stated by the producer |

Each of these fields accepts only fixed names or a strict format, both when it is written and when it is
read. The kernel release is cut to its numbers, such as `6.8.0`. A system, architecture or file system
that is not in the list of the harness becomes `unknown`. So `summary.json` has no place for a path, a
home shortcut, a user name or a host name, and a refused value is not repeated in the message.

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

* **The page cache is uncontrolled.** Dropping it needs root. Warm-ups make cached files likely and do not
  guarantee them, and with zero warm-ups even that is missing. No result is for a known warm or cold cache.
* **Other work on the host changes the numbers.** Pairing and rounds reduce this and cannot remove it.
  The benchmark itself also adds to the load, mostly at large K.
* **One host, stub commands.** The results say nothing about other machines, a real `gh`, network
  time or an agent session. Never pool hosts. State the storage and how the binary was built.
* **Storage matters.** TaintLock syncs each audit record. On `tmpfs` that is nearly free, so set
  `TMPDIR` to a real disk. The summary names the file system on Linux and says `unknown` on macOS.
* **p95 per call is over rounds.** Each round gives the mean of many calls. A single slow call can
  take longer than this p95 suggests.
* **Max RSS is an upper-bound estimate.** `wait4` reports the largest single process, not a sum over
  processes. On Linux the reading can include memory that the child inherited from the harness between
  `fork` and `exec`, which depends on what the harness holds at that moment and is not its lifetime peak.
  `harness_floor_kib` is the highest reading of a plain command. It includes that command itself, so it
  is an estimate of the inherited part. The summary warns if the supervised reading is not above it.
* **A gated call is more than a check.** It starts a shell shim and `taintlock` itself, asks the
  supervisor, syncs an audit record and then runs the stub. The benchmark does not split these.
* The repository ignores `*.jsonl`. To publish a result, its raw files have to be added on purpose.
