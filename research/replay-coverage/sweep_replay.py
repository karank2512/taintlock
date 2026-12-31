#!/usr/bin/env python3
"""Run `taintlock replay` over a directory of replay-v1 fixtures. Python 3 standard library only.

For each trace: check the recorded policy, then compare it with both candidate policies. Every
decision is held against the rule table in the fixture manifest, which was not made by running
TaintLock. Each comparison is also exported and recomputed by `scripts/replay_reader/`.

  sweep_replay.py --binary PATH --fixtures DIR --out FILE     write the results
  sweep_replay.py --binary PATH --fixtures DIR --check FILE   fail if FILE differs from a new sweep
  sweep_replay.py --markdown FILE                             print the tables of docs/RESEARCH.md

The results hold no path, time or host data, so the same build and fixtures give the same bytes.
A verdict that differs from the rule table is a result: it is written down, and the sweep still
exits 0. The sweep ends instead if a report repeats a sequence number, if a comparison does not name
the same decisions as the check of the recorded policy, or if a policy fingerprint is unexpected.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

READER = pathlib.Path(__file__).resolve().parents[2] / "scripts/replay_reader/inspect_replay.py"
RECORDED = "recorded"
CANDIDATES = ["shell-deny", "handbook-untrusted"]
CAUSES = [
    ("after_changed_decision", "Unknown: after the first change in the session"),
    ("after_unknown_decision", "Unknown: after an unknown decision"),
    ("after_possibly_gated_call", "Unknown: after a possibly gated call"),
    ("evidence_incomplete", "Unknown: evidence incomplete"),
    ("recorded_differently", "Unknown: recorded with another policy or evaluator"),
    ("no_policy_decision", "Unknown: no policy decision"),
]
KNOWN = ["unchanged", "tightened", "relaxed"]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def render(results):
    """Canonical JSON with one trace per line, so that a difference is easy to find."""
    lines = []
    for key in sorted(results):
        value = canonical(results[key])
        if key == "traces":
            value = "[\n" + ",\n".join(canonical(t) for t in results[key]) + "\n]"
        lines.append(f"{canonical(key)}:{value}")
    return "{\n" + ",\n".join(lines) + "\n}\n"


# --- one trace -------------------------------------------------------------------------------


def replay(binary, trace, *args):
    """Exit 3 (not faithful) and 4 (nothing to compare) also come with a report."""
    command = [binary, "replay", "--trace", str(trace), "--json", *map(str, args)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if done.returncode not in (0, 3, 4):
        sys.exit(f"replay exited {done.returncode}: {done.stderr.strip()}")
    return json.loads(done.stdout), done.returncode


def by_seq(source, pairs):
    """Index decisions by sequence number. A repeated number would hide a decision."""
    found = {}
    for seq, decision in pairs:
        if seq in found:
            sys.exit(f"{source} names sequence {seq} more than once")
        found[seq] = decision
    return found


def event_seqs(source, rows):
    """The sequence numbers in a list of `evt:N` references, or of rows that hold one, in order."""
    if not isinstance(rows, list):
        sys.exit(f"{source} is not a list")
    seqs = []
    for row in rows:
        ref = row.get("event_ref") if isinstance(row, dict) else row
        number = re.fullmatch(r"evt:(0|[1-9][0-9]{0,19})", ref) if isinstance(ref, str) else None
        if number is None:
            sys.exit(f"{source} has the event reference {ref!r}, which is not evt:N")
        seqs.append(int(number[1]))
    by_seq(source, ((seq, None) for seq in seqs))
    return seqs


def check_same(source, seqs, baseline):
    if seqs != baseline:
        sys.exit(f"{source} names the sequences {seqs}, but the recorded-policy report names {baseline}")


def check_known(source, seqs, known):
    unknown = [seq for seq in seqs if seq not in known]
    if unknown:
        sys.exit(f"{source} names sequences that the recorded-policy report does not: {unknown}")


def faithfulness_seqs(source, faithfulness, baseline=None):
    """The decisions of a faithfulness check, in order. `baseline` is the list they must equal."""
    where = f"{source}: faithfulness.decisions"
    seqs = event_seqs(where, faithfulness.get("decisions"))
    if baseline is not None:
        check_same(where, seqs, baseline)
    # A mismatch is a decision or a read, and mismatch_seqs holds bare numbers.
    reads = event_seqs(f"{source}: faithfulness.reads.mismatches", faithfulness["reads"]["mismatches"])
    where = f"{source}: faithfulness.mismatch_seqs"
    mismatches = event_seqs(where, [f"evt:{n}" for n in faithfulness.get("mismatch_seqs") or []])
    check_known(where, mismatches, {*seqs, *reads})
    return seqs


def note_policy(digests, name, policy):
    """Keep the fingerprint that a report gives for a policy. All reports must give the same one."""
    digest = (policy or {}).get("policy_sha256")
    if digests.setdefault(name, digest) != digest:
        sys.exit(f"the reports give different fingerprints for the policy {name}")


def against_manifest(expected, decisions):
    """One row for each decision that the rule table or the binary names."""
    want = by_seq("the manifest", ((d["seq"], d) for d in expected))
    got = dict(zip(event_seqs("the report", decisions), decisions))
    rows = []
    for seq in sorted(want | got):
        row = {"seq": seq, "outcome": None, "reason": None, "verdict": None}
        if seq in got:
            d = got[seq]
            row |= {"outcome": d["outcome"], "reason": d["reason"]}
            # Without enough evidence replay compares no verdict, and the rule table has none.
            if d["outcome"] != "insufficient_evidence":
                row["verdict"] = d["actual"]["verdict"]
        row["agrees"] = row == want.get(seq)
        if not row["agrees"]:
            row["expected"] = want.get(seq)
        rows.append(row)
    return rows


def compare(binary, trace, policies, candidate, scratch, digests, baseline):
    export = scratch / "export.json"
    report, code = replay(
        binary, trace, "--baseline-policy", policies / f"{RECORDED}.yaml",
        "--candidate-policy", policies / f"{candidate}.yaml", "--export-redacted", export,
    )
    reader = subprocess.run(
        [sys.executable, "-B", "-I", "-S", str(READER), str(export)], capture_output=True, timeout=120
    )
    export.unlink()
    c = report["comparison"]
    source = f"{trace.parent.name}/{trace.name} with {candidate}"
    faithfulness_seqs(source, report["faithfulness"], baseline)
    note_policy(digests, RECORDED, report["baseline_policy"])
    # A refused comparison names no candidate policy.
    if c["status"] == "compared" or report["candidate_policy"] is not None:
        note_policy(digests, candidate, report["candidate_policy"])
    row = {"exit_code": code, "reader_exit_code": reader.returncode, "status": c["status"]}
    if c["status"] != "compared":
        if c.get("decisions"):
            sys.exit(f"{source}: a comparison that was not made has decisions")
        return row | {"why": c["why"]}
    impact = c["impact"]
    where = f"{source}: comparison.decisions"
    check_same(where, event_seqs(where, c.get("decisions")), baseline)
    for key, rows in (
        ("changed_decisions", impact.get("changed_decisions")),
        ("evidence.partial_decisions", impact["evidence"].get("partial_decisions")),
    ):
        where = f"{source}: comparison.impact.{key}"
        check_known(where, event_seqs(where, rows), baseline)
    row |= {k: c[k] for k in ("decisions_total", "counts", "changes", "unknown_by_reason")}
    row |= {k: impact[k] for k in (*KNOWN, "uncertain", "uncertain_by_cause", "human_review")}
    row["newly_gated_calls"] = {k: v for k, v in impact["newly_gated_calls"].items() if k != "calls"}
    row["evidence"] = {k: impact["evidence"][k] for k in ("complete", "partial")}
    row["has_first_divergence"] = c["first_divergence"] is not None
    for key in ("unrecorded_sink_calls", "undetermined_calls"):
        # These calls have no decision record, so the recorded-policy report does not list them.
        row[key] = len(event_seqs(f"{source}: comparison.{key}", c.get(key, [])))
    parts = sum(impact[k] for k in (*KNOWN, "uncertain"))
    row["parts_add_up"] = parts == c["decisions_total"]
    return row


def sweep_trace(binary, fixtures, case, scratch, digests):
    trace, policies = fixtures / case["file"], fixtures / "policies"
    digest = hashlib.sha256(trace.read_bytes()).hexdigest()
    if digest != case["sha256"]:
        sys.exit(f"{case['file']} is not the file that the manifest describes")
    report, code = replay(binary, trace, "--policy", policies / f"{RECORDED}.yaml")
    note_policy(digests, RECORDED, report["baseline_policy"])
    faithfulness = report["faithfulness"]
    baseline = faithfulness_seqs(f"{case['file']} with {RECORDED}", faithfulness)
    row = {
        "family": case["family"], "seed": case["seed"], "sha256": digest, "check_exit_code": code,
        "decisions": against_manifest(case["decisions"], faithfulness.pop("decisions")),
        "faithfulness": faithfulness,
        "candidates": {
            c: compare(binary, trace, policies, c, scratch, digests, baseline) for c in CANDIDATES
        },
    }
    versions = {k: report[k] for k in ("evaluator_version", "replay_schema_version")}
    return row, versions


# --- totals ----------------------------------------------------------------------------------


def total(traces):
    """The totals of some traces: the faithfulness check, then each candidate."""
    f = [t["faithfulness"] for t in traces]
    rows = [d for t in traces for d in t["decisions"]]
    excluded = collections.Counter()
    for one in f:
        excluded.update(one["excluded_by_reason"])
    out = {
        "traces": len(traces),
        "decisions": sum(x["decisions_total"] for x in f),
        "comparable": sum(x["decisions_compared"] for x in f),
        "matches": sum(x["matches"] for x in f),
        "mismatches": sum(x["mismatches"] for x in f),
        "insufficient_evidence": sum(x["insufficient_evidence"] for x in f),
        "excluded_by_reason": dict(excluded),
        "rule_table_rows": len(rows),
        "rule_table_agrees": sum(d["agrees"] for d in rows),
        "candidates": {},
    }
    for name in CANDIDATES:
        every = [t["candidates"][name] for t in traces]
        done = [c for c in every if c["status"] == "compared"]
        causes = collections.Counter()
        for c in done:
            causes.update(c["uncertain_by_cause"])
        out["candidates"][name] = {
            "compared": len(done),
            "refused": len(every) - len(done),
            "decisions": sum(c["decisions_total"] for c in done),
            **{k: sum(c[k] for c in done) for k in (*KNOWN, "uncertain")},
            "uncertain_by_cause": dict(causes),
            "traces_with_a_change": sum(c["tightened"] + c["relaxed"] >= 1 for c in done),
            "traces_with_a_first_divergence": sum(c["has_first_divergence"] for c in done),
            "parts_add_up": sum(c["parts_add_up"] for c in done),
            "reader_agrees": sum(c["reader_exit_code"] == 0 for c in every),
        }
    return out


def check_policies(digests, policies):
    """Hold the fingerprints from the reports against the manifest."""
    # A refused comparison gives no candidate fingerprint, so a corpus of refusals has none to check.
    absent = [c for c in CANDIDATES if digests.get(c) is None]
    unequal = [n for n in sorted({*digests, *policies} - {*absent}) if digests.get(n) != policies.get(n)]
    if unequal:
        sys.exit("the policy fingerprints in the reports are not those in the manifest: " + ", ".join(unequal))
    if absent:
        sys.exit("no compared trace produced a candidate policy fingerprint: " + ", ".join(absent))


def sweep(binary, fixtures):
    raw = (fixtures / "manifest.json").read_bytes()
    manifest = json.loads(raw)
    recorded = manifest["policies"].get(RECORDED)
    if manifest.get("recorded_policy_sha256", recorded) != recorded:
        sys.exit("the manifest gives two fingerprints for the recorded policy: "
                 "recorded_policy_sha256 is not policies.recorded")
    version = subprocess.run([binary, "--version"], capture_output=True, text=True, check=True)
    traces, versions, digests = [], None, {}
    with tempfile.TemporaryDirectory() as scratch:
        for case in manifest["fixtures"]:
            row, seen = sweep_trace(binary, fixtures, case, pathlib.Path(scratch), digests)
            if versions not in (None, seen):
                sys.exit("the reports name different schema or evaluator versions")
            versions = seen
            traces.append(row)
    check_policies(digests, manifest["policies"])
    families = sorted({t["family"] for t in traces})
    return {
        **versions,
        "taintlock_version": version.stdout.strip(),
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "policies": digests,
        "totals": total(traces),
        "totals_by_family": {f: total([t for t in traces if t["family"] == f]) for f in families},
        "traces": traces,
    }


# --- tables ----------------------------------------------------------------------------------


def table(header, rows):
    lines = [header, [":---"] + ["---:"] * (len(header) - 1), *rows]
    return "\n".join("| " + " | ".join(map(str, line)) + " |" for line in lines) + "\n"


def share(part, whole):
    return f"{part} of {whole} ({100 * part / whole:.1f}%)" if whole else f"{part} of {whole}"


def markdown(results):
    everything = results["totals"]
    families = [*results["totals_by_family"].items(), ("All", everything)]
    check = table(
        ["Family", "Traces", "Decisions", "Match", "Mismatch", "Too little evidence", "Agrees with the rule table"],
        [
            [name, t["traces"], t["decisions"], t["matches"], t["mismatches"], t["insufficient_evidence"],
             f"{t['rule_table_agrees']} of {t['rule_table_rows']}"]
            for name, t in families
        ],
    )

    columns = [everything["candidates"][c] for c in CANDIDATES]
    comparable = everything["comparable"]

    def line(label, value):
        return [label, *(value(c) for c in columns)]

    compared = table(
        ["Measure", *(f"`{c}`" for c in CANDIDATES)],
        [
            line("Traces compared", lambda c: c["compared"]),
            line("Traces refused, nothing comparable", lambda c: c["refused"]),
            line("Decisions in the compared traces", lambda c: c["decisions"]),
            line("Unchanged", lambda c: c["unchanged"]),
            line("Tightened", lambda c: c["tightened"]),
            line("Relaxed", lambda c: c["relaxed"]),
            line("Unknown", lambda c: c["uncertain"]),
            *(line(label, lambda c, k=k: c["uncertain_by_cause"].get(k, 0)) for k, label in CAUSES),
            line("After the first change, as a share of comparable decisions",
                 lambda c: share(c["uncertain_by_cause"].get("after_changed_decision", 0), comparable)),
            line("Traces with a changed decision", lambda c: c["traces_with_a_change"]),
            line("Traces with a first divergence", lambda c: c["traces_with_a_first_divergence"]),
            line("Comparisons whose parts add up", lambda c: f"{c['parts_add_up']} of {c['compared']}"),
            line("Exports the reader agrees with",
                 lambda c: f"{c['reader_agrees']} of {c['compared'] + c['refused']}"),
        ],
    )

    def known(t, candidate):
        return sum(t["candidates"][candidate][k] for k in KNOWN)

    def after(t, candidate):
        return t["candidates"][candidate]["uncertain_by_cause"].get("after_changed_decision", 0)

    usable = table(
        ["Family", "Comparable", *(f"`{c}`: {what}" for c in CANDIDATES for what in ("known", "after a change"))],
        [
            [name, t["comparable"], *(f(t, c) for c in CANDIDATES for f in (known, after))]
            for name, t in families
        ],
    )
    return "\n".join([check, compared, usable])


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default="taintlock", help="the taintlock to run (default: from PATH)")
    parser.add_argument("--fixtures", type=pathlib.Path, help="a directory written by generate.py")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=pathlib.Path, metavar="FILE")
    mode.add_argument("--check", type=pathlib.Path, metavar="FILE")
    mode.add_argument("--markdown", type=pathlib.Path, metavar="FILE")
    args = parser.parse_args()
    if args.markdown:
        sys.stdout.write(markdown(json.loads(args.markdown.read_text())))
        return 0
    if args.fixtures is None:
        parser.error("--out and --check need --fixtures")

    text = render(sweep(args.binary, args.fixtures))
    if args.out:
        args.out.write_bytes(text.encode("utf-8"))
        print(f"wrote {len(json.loads(text)['traces'])} traces")
        return 0
    # Compare bytes: reading as text would hide changed line endings.
    if args.check.read_bytes() == text.encode("utf-8"):
        print("results match")
        return 0
    old, new = args.check.read_bytes().splitlines(), text.encode("utf-8").splitlines()
    lines = [n + 1 for n in range(max(len(old), len(new))) if old[n : n + 1] != new[n : n + 1]]
    print(f"results differ in line {', '.join(map(str, lines)) or 'endings'}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
