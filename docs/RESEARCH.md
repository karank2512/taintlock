# Research

TaintLock is also a place to ask how much a coding agent's *sources* should affect what it may
do next. This page lists the open questions, what the repository lets you reproduce, and what
those results cannot show. No study results are published here.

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
without inventing events?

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
