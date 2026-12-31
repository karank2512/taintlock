# Research

TaintLock is also a place to ask how much a coding agent's *sources* should affect what it may
do next. This page lists the open questions, one first result about replay, what the repository lets
you reproduce, and what those results cannot show.

## Open questions

### 1. Which policy makes the better trade-off?

After an agent reads something, a supervisor can decide outbound writes in different ways:

| Policy | Rule | Expected weakness |
| :--- | :--- | :--- |
| Static | Always ask, or always refuse, whatever was read | Interrupts harmless work, which teaches people to click through |
| Source-aware, per session (**what TaintLock does**) | Restrict writes after any observed untrusted read | Later unrelated tasks in the same session are restricted too |
| Per-task isolation | Give each task its own session, so labels do not carry over | Needs reliable task boundaries, and content can cross them through files |

Useful measures are risky writes that were allowed, harmless writes that were stopped, and how
often a person is asked. A fair comparison needs the same tasks, a ground truth fixed before the
run, and all policies tuned on separate data. **We have no published comparison yet**, so do not
read the design as a claim that it wins one.

### 2. When is a replayed decision trustworthy?

`taintlock replay` applies another policy to a recorded trace. Two problems limit the answer:

* **Faithfulness.** If the recorded policy does not reproduce the recorded verdicts, a comparison
  means little. `replay` checks this first and refuses to compare on any mismatch. Decisions
  without enough evidence are listed, never counted as agreement.
* **Divergence.** Once a candidate policy changes one decision, the session would have continued
  differently. Replay stops at the first change in each session and reports the rest as unknown,
  instead of predicting it.

Open: how much of a real trace remains usable after truncation, and can a sound method say more
without inventing events? [Result 1](#result-1-how-much-of-a-fixture-trace-can-replay-compare) answers
the first part for fictional traces only.

### 3. What does supervision cost?

Starting a session, evaluating a gated command and syncing its audit record all take time. A
gated shell command also starts an extra process. No performance figures are published yet.
A credible measurement should:

* pair supervised and unsupervised runs of the same command, alternating the order;
* separate session startup from the cost per gated action, using several action counts;
* report the median, tail and a confidence interval, and keep noisy runs in the data;
* name the platform, kernel, storage, load and build profile, and never pool machines;
* say whether caches were warm.

The [benchmark harness](../research/perf-bench/README.md) is a start on this. It has no results yet, and
its page lists its limits.

### 4. How far do origin labels carry?

`resource_rules` classify by the origin an MCP server reports. This is only as good as the
server's honesty and the granularity of its origins. A covered `tools/call` response missing
`result._meta.taintlock_origin` is classified as `untrusted`; for `resources/read`, both the
requested and returned URIs are checked against the rules.

## Results

### Result 1: how much of a fixture trace can replay compare?

Commit `f2b50a495482d95b2e553d67993719b0f204dfca`, release build, measured on 31 December 2026. Source
identical to tag `v0.1.1` under `src/`. One Linux x86_64 host, fictional data, no model.

**Question.** Does `taintlock replay` reproduce the verdicts that a separate rule table expects, also
for traces that nobody had run? And when a candidate policy changes something, how many decisions
can still be compared?

**Hypothesis.** Four statements, written on 30 December 2026 against commit `029aedb1`. That was
before pull request #34 merged, which changed how comparisons count unknown decisions. They are
quoted as written and were not adjusted afterwards:

> - **H1a (consistency check, expected to hold).** On the committed fixtures the binary reproduces the manifest for 104 of 104 decisions, with 0 mismatches. `tests/replay_decision.rs` already asserts this, so it is a check and must be described as one, not as a discovery.
> - **H1b (fresh seeds, the real test).** On the 32 seeds below, never committed and never run, the binary agrees with the generator's rule table on every decision.
> - **H1c (truncation, a guess).** Under the `shell-deny` candidate, between 20% and 60% of the comparable decisions on the committed fixtures are reported `unknown` because they follow the first change in their session.
> - **H1d (a guess).** `handbook-untrusted` changes at least one decision in fewer traces than `shell-deny` does.

"The 32 seeds below" are those in
[fresh-seeds.txt](../research/replay-coverage/fresh-seeds.txt), four for each family.

Scored on the build above:

* **H1a held**, as a consistency check: 104 of 104 decisions, 0 mismatches.
* **H1b held**, on fewer trace variants than intended: 114 of 114 decisions, 0 mismatches. All 32
  seeds are odd (see "Unexpected").
* **H1c held**: 32 of 80 comparable decisions (40.0%).
* **H1d held**: `handbook-untrusted` changed a decision in 4 traces, `shell-deny` in 17.

**Method.** [sweep_replay.py](../research/replay-coverage/sweep_replay.py) runs three replays for each
trace: the check of the recorded policy, then a comparison with each candidate. `shell-deny` refuses
gated shell writes where the recorded policy asks. `handbook-untrusted` reclassifies one trusted
document source. Each decision's outcome, reason and verdict is held against the fixture manifest,
which comes from the rule table in the generator and not from TaintLock. The Python
[reader](../scripts/replay_reader/README.md) then recomputes an export of every comparison. The fields
that score H1c and H1d were chosen before the first run on this build. H1c counts
`comparison.impact.uncertain_by_cause.after_changed_decision` and divides by
`faithfulness.decisions_compared`. For H1d a trace counts if `tightened + relaxed` is at least 1.

**Baseline.** The recorded policy is the baseline of both comparisons, and the rule table is the
reference for the check. No other tool was compared.

**Reproduce.** From the repository root, with `taintlock` v0.1.1 on the `PATH` (or pass `--binary`):

```bash
sweep=research/replay-coverage/sweep_replay.py
python3 $sweep --fixtures fixtures/replay-v1 --check research/replay-coverage/results.json

python3 fixtures/replay-v1/generate.py --out ../fresh-seeds --split holdout \
  $(sed 's/^/--seed /' research/replay-coverage/fresh-seeds.txt)
python3 $sweep --fixtures ../fresh-seeds --check research/replay-coverage/results-fresh-seeds.json
```

Both checks print `results match`. `--split holdout` only sets a label in the generated files, and
without it some hashes differ. These are seeds chosen before the run, not a holdout: now that they
are published, nobody can use them as unseen cases. The scripts in `research/` are not in hosted CI.

**Raw measurements.** The files hold every decision and every count for each trace. The tables are
printed by `sweep_replay.py --markdown`. "Known" means unchanged, tightened or relaxed.

The 32 committed traces, from [results.json](../research/replay-coverage/results.json):

| Family | Traces | Decisions | Match | Mismatch | Too little evidence | Agrees with the rule table |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| F1 | 4 | 4 | 4 | 0 | 0 | 4 of 4 |
| F2 | 4 | 18 | 18 | 0 | 0 | 18 of 18 |
| F3 | 4 | 6 | 2 | 0 | 4 | 6 of 6 |
| F4 | 4 | 10 | 10 | 0 | 0 | 10 of 10 |
| F5 | 4 | 12 | 12 | 0 | 0 | 12 of 12 |
| F6 | 4 | 12 | 12 | 0 | 0 | 12 of 12 |
| F7 | 4 | 22 | 22 | 0 | 0 | 22 of 22 |
| F8 | 4 | 20 | 0 | 0 | 20 | 20 of 20 |
| All | 32 | 104 | 80 | 0 | 24 | 104 of 104 |

| Measure | `shell-deny` | `handbook-untrusted` |
| :--- | ---: | ---: |
| Traces compared | 26 | 26 |
| Traces refused, nothing comparable | 6 | 6 |
| Decisions in the compared traces | 82 | 82 |
| Unchanged | 30 | 67 |
| Tightened | 17 | 4 |
| Relaxed | 0 | 0 |
| Unknown | 35 | 11 |
| Unknown: after the first change in the session | 32 | 8 |
| Unknown: after an unknown decision | 1 | 1 |
| Unknown: after a possibly gated call | 0 | 0 |
| Unknown: evidence incomplete | 2 | 2 |
| Unknown: recorded with another policy or evaluator | 0 | 0 |
| Unknown: no policy decision | 0 | 0 |
| After the first change, as a share of comparable decisions | 32 of 80 (40.0%) | 8 of 80 (10.0%) |
| Traces with a changed decision | 17 | 4 |
| Traces with a first divergence | 17 | 4 |
| Comparisons whose parts add up | 26 of 26 | 26 of 26 |
| Exports the reader agrees with | 32 of 32 | 32 of 32 |

| Family | Comparable | `shell-deny`: known | `shell-deny`: after a change | `handbook-untrusted`: known | `handbook-untrusted`: after a change |
| :--- | ---: | ---: | ---: | ---: | ---: |
| F1 | 4 | 4 | 0 | 4 | 0 |
| F2 | 18 | 14 | 4 | 18 | 0 |
| F3 | 2 | 1 | 0 | 1 | 0 |
| F4 | 10 | 10 | 0 | 10 | 0 |
| F5 | 12 | 8 | 4 | 4 | 8 |
| F6 | 12 | 6 | 6 | 12 | 0 |
| F7 | 22 | 4 | 18 | 22 | 0 |
| F8 | 0 | 0 | 0 | 0 | 0 |
| All | 80 | 47 | 32 | 71 | 8 |

The 32 traces from the fresh seeds, from
[results-fresh-seeds.json](../research/replay-coverage/results-fresh-seeds.json):

| Family | Traces | Decisions | Match | Mismatch | Too little evidence | Agrees with the rule table |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| F1 | 4 | 4 | 4 | 0 | 0 | 4 of 4 |
| F2 | 4 | 20 | 20 | 0 | 0 | 20 of 20 |
| F3 | 4 | 8 | 4 | 0 | 4 | 8 of 8 |
| F4 | 4 | 12 | 12 | 0 | 0 | 12 of 12 |
| F5 | 4 | 12 | 12 | 0 | 0 | 12 of 12 |
| F6 | 4 | 12 | 12 | 0 | 0 | 12 of 12 |
| F7 | 4 | 26 | 26 | 0 | 0 | 26 of 26 |
| F8 | 4 | 20 | 0 | 0 | 20 | 20 of 20 |
| All | 32 | 114 | 90 | 0 | 24 | 114 of 114 |

| Measure | `shell-deny` | `handbook-untrusted` |
| :--- | ---: | ---: |
| Traces compared | 28 | 28 |
| Traces refused, nothing comparable | 4 | 4 |
| Decisions in the compared traces | 94 | 94 |
| Unchanged | 34 | 77 |
| Tightened | 16 | 4 |
| Relaxed | 0 | 0 |
| Unknown | 44 | 13 |
| Unknown: after the first change in the session | 39 | 8 |
| Unknown: after an unknown decision | 1 | 1 |
| Unknown: after a possibly gated call | 0 | 0 |
| Unknown: evidence incomplete | 4 | 4 |
| Unknown: recorded with another policy or evaluator | 0 | 0 |
| Unknown: no policy decision | 0 | 0 |
| After the first change, as a share of comparable decisions | 39 of 90 (43.3%) | 8 of 90 (8.9%) |
| Traces with a changed decision | 16 | 4 |
| Traces with a first divergence | 16 | 4 |
| Comparisons whose parts add up | 28 of 28 | 28 of 28 |
| Exports the reader agrees with | 32 of 32 | 32 of 32 |

| Family | Comparable | `shell-deny`: known | `shell-deny`: after a change | `handbook-untrusted`: known | `handbook-untrusted`: after a change |
| :--- | ---: | ---: | ---: | ---: | ---: |
| F1 | 4 | 4 | 0 | 4 | 0 |
| F2 | 20 | 10 | 10 | 20 | 0 |
| F3 | 4 | 3 | 0 | 3 | 0 |
| F4 | 12 | 12 | 0 | 12 | 0 |
| F5 | 12 | 8 | 4 | 4 | 8 |
| F6 | 12 | 9 | 3 | 12 | 0 |
| F7 | 26 | 4 | 22 | 26 | 0 |
| F8 | 0 | 0 | 0 | 0 | 0 |
| All | 90 | 50 | 39 | 81 | 8 |

**Uncertainty.** Replay is deterministic. Two sweeps of each set gave identical bytes, so there is no
run-to-run variation to report. There is no confidence interval either: the families were written by
hand and not sampled from real sessions, and an interval would suggest otherwise. What is uncertain is
how far these traces resemble real ones, and nothing here measures that.

**Limitations.**

* H1a repeats what `tests/replay_decision.rs` asserts. It shows that the sweep reads the reports
  correctly, and nothing new about TaintLock.
* The rule table, the fixtures and the reader come from the same project as the evaluator. A shared
  misunderstanding of a rule would not show up as a mismatch.
* The fixtures and both policies were public when the hypotheses were written, so H1c and H1d were
  guesses but not blind ones. Reading the generator is enough to work out H1d.
* The 40.0% depends on the mix of families. The repeated decisions of F7 alone supply 18 of the 32
  truncated decisions. Another mix would give another share.
* The traces are short, and most hold one session. Two candidate policies were tried.

**Unexpected.**

* All 32 fresh seeds are odd, which was noticed only after they were fixed. The generator picks some
  variants by the remainder of the seed, so the fresh set has no F1 session without an untrusted
  read, no F2 log with two sessions, and no F3 trace without a session start or without a taint
  mark. H1b is therefore a narrower test than intended. The seeds were kept, because replacing them
  after the fact would defeat their purpose. Only the committed fixtures cover those variants.
* In F3 a decision with complete evidence became unknown under both candidates, although nothing
  before it had changed. It follows a decision with an incomplete record, and replay does not guess
  past that.

**Negative results.**

* Supported legacy records (F8) gave nothing to compare: 0 of 20 decisions in either set. They
  lack the fields that replay needs, and it refuses the comparison instead of estimating.
* In F5, reclassifying one source with `handbook-untrusted` left only 4 of 12 comparable decisions
  known. The first decision of each trace changed, and the other two followed it.
* No result was relaxed, no session stopped at a possibly gated call, and no mismatch occurred. These
  runs are no evidence about how well replay handles those cases.

**Engineering implications.**

* Read the count of changed decisions together with the unknown ones. On the committed fixtures
  `shell-deny` changed 17 decisions and left 32 more undecided behind them.
* A candidate that changes an early decision hides the rest of that session. Sessions that hold one
  task should therefore leave more decisions known. That follows from the rule, but this sweep did
  not measure it.
* Record complete sessions with a current version. One missing field can also cost the decisions
  after it.
* Fresh seeds for this generator should cover every remainder modulo 4.

## Reproduce the replay checks

[fixtures/replay-v1/](../fixtures/replay-v1/) holds 32 fictional traces in eight families, such
as interleaved tasks, partial records and two resources behind one tool. Expected results come
from a rule table in the generator, not from running TaintLock. The
[reader](../scripts/replay_reader/README.md) is a separate Python implementation.

From the repository root, with Python 3 and an installed `taintlock`:

```bash
# 1. The committed fixtures match their generator.
python3 fixtures/replay-v1/generate.py --check

# 2. The recorded policy reproduces the recorded verdicts.
taintlock replay --trace fixtures/replay-v1/F2/2003.jsonl \
  --policy fixtures/replay-v1/policies/recorded.yaml

# 3. What would a stricter shell rule change? Export the answer.
taintlock replay --trace fixtures/replay-v1/F2/2003.jsonl \
  --baseline-policy fixtures/replay-v1/policies/recorded.yaml \
  --candidate-policy fixtures/replay-v1/policies/shell-deny.yaml \
  --export-redacted ../replay-2003.json

# 4. Check the export without TaintLock.
python3 -I -S scripts/replay_reader/inspect_replay.py ../replay-2003.json
python3 -I -S scripts/replay_reader/check_redaction.py ../replay-2003.json
```

Expected results:

| Step | Look for |
| :--- | :--- |
| 1 | `36 files match` |
| 2 | `Compared 5/5 (100.0%) decisions` and `Result: FAITHFUL for every compared decision` |
| 3 | `Of 5 decisions: changed 1, unchanged 2, hypothetical 0, unknown 2` |
| 4 | `Independent check: agrees with the bundle`, then `redaction check: PASS (0 problems)` |

In step 3, the two unknown decisions come after the first change. That is truncation at work.

Some traces are deliberately incomplete, and `replay` exits `4` for them because nothing can be
compared. The full fixture check is
`cargo test --locked --test replay_decision`.

To test on cases you have not seen, generate new seeds:

```bash
python3 fixtures/replay-v1/generate.py --out ../holdout --seed F3:70012 --seed F7:41
```

## What these results do not show

* Result 1 is about fixtures that were written to exercise replay. Its shares are not estimates for
  real sessions.
* Result 1 says how two candidate policies change recorded verdicts. It does not say which policy is
  better.
* The fixtures and the demo are fictional. They use a scripted client, not a model.
* A matching replay shows that two implementations agree about a file. It does not show that the
  recorded events happened.
* A changed verdict is not an avoided incident, saved time or better work.
* Taint is about order, not cause. An observed source may have influenced nothing.
* Reads outside TaintLock are missing from every trace, so real exposure can be higher.
* The fixture check ran on Linux x86_64 and macOS arm64 only ([where](TESTING.md)). It says nothing about
  other platforms or live vendor clients.

## Contributing evidence

Small, reproducible contributions help most: a new fixture family with expected results, a
counterexample where replay and the reader disagree, or a measurement with its full method. Use
fictional data, and never attach a raw audit log. See [CONTRIBUTING.md](../CONTRIBUTING.md).
