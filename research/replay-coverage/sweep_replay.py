#!/usr/bin/env python3
"""Run `taintlock replay` over a directory of replay-v1 fixtures. Python 3 standard library only.

For each trace: check the recorded policy, then compare it with both candidate policies. Every
decision is held against the rule table in the fixture manifest, which was not made by running
TaintLock. Each report is also exported and recomputed by `scripts/replay_reader/`.

  sweep_replay.py --binary PATH --fixtures DIR --out FILE     write the results
  sweep_replay.py --binary PATH --fixtures DIR --check FILE   fail if FILE differs from a new sweep
  sweep_replay.py --markdown FILE                             print the tables of docs/RESEARCH.md

The results hold no path, time or host data, so the same build and fixtures give the same bytes.
A verdict that differs from the rule table is a result: it is written down, and the sweep still
exits 0. So is a mismatch that replay itself reports, and a comparison that the reader finds different.

A report that contradicts itself is not a result, and the sweep then ends with exit code 1. Before
anything is summed up, each printed report must equal its own export without the events, the events
must be those of the trace, and all reports of one trace must agree on the recorded policy. Every total
is counted again from the rows, and every row must belong to an event of the right type.
"""
import argparse
import collections
import hashlib
import json
import math
import pathlib
import re
import reprlib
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
# The cause of each unknown reason. For any other reason it is `evidence_incomplete`.
CAUSE_OF = {
    "policy_hash_mismatch": "recorded_differently",
    "evaluator_version_mismatch": "recorded_differently",
    "not_a_policy_decision": "no_policy_decision",
    "dependent_on_divergent_path": "after_changed_decision",
    "dependent_on_unknown_decision": "after_unknown_decision",
    "possibly_gated_call": "after_possibly_gated_call",
}
STRICTNESS = ["allow", "prompt", "deny"]
EXIT_CODES = {"faithful": 0, "mismatch": 3, "insufficient_evidence": 4}

# The fields of each part of a report. See src/replay.rs and src/replay/impact.rs.
BUNDLE = (
    "report replay_schema_version label authority evaluator_version trace baseline_policy candidate_policy "
    "faithfulness comparison limitations events"
)
FAITHFULNESS = (
    "status coverage decisions_total decisions_compared matches mismatches mismatch_seqs insufficient_evidence "
    "excluded_by_reason duplicate_holds repeated_proposals reads decisions"
)
CHECKED_DECISION = (
    "event_ref session task outcome reason sink_kind expected actual inferred_verdict consistent_not_exact "
    "state_seq untrusted_read sensitive_read evidence evidence_total after_verdict"
)
COMPARISON = (
    "status estimate_label first_divergence first_divergence_by_session decisions_total counts changes "
    "unknown_by_reason verdicts impact unrecorded_sink_calls reads decisions changed_settings"
)
IMPACT = (
    "unchanged tightened relaxed uncertain uncertain_by_cause human_review newly_gated_calls evidence "
    "changed_decisions changed_server_commands"
)
CHANGED_DECISION = "event_ref session direction change review baseline candidate human reasons evidence"
# The rows of a comparison. One that was refused has none, and an empty list says the same.
COMPARISON_ROWS = "decisions reads first_divergence_by_session unrecorded_sink_calls undetermined_calls".split()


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


# --- strict values ---------------------------------------------------------------------------


def need(condition, problem):
    if not condition:
        sys.exit(problem)


def unique_keys(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("an object repeats a key")
    return found


def finite(text):
    """Also called for NaN and Infinity, which are not JSON."""
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("a number is not finite")
    return number


def parse_json(where, raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys, parse_float=finite, parse_constant=finite)
    except (ValueError, RecursionError) as error:
        sys.exit(f"{where} is not strict JSON: {error}")


def strict_equal(a, b):
    """Equal as JSON. Python alone takes `True` for 1 and 1.0 for 1."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(strict_equal(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(map(strict_equal, a, b))
    return a == b


def check_values(where, given, own):
    for key, value in own.items():
        need(key in given and strict_equal(given[key], value),
             f"{where}.{key} is {reprlib.repr(given.get(key))}, but the rows and the trace give {reprlib.repr(value)}")


def check_fields(where, value, names, optional=""):
    need(type(value) is dict, f"{where} is not an object")
    names = set(names.split())
    need(names <= set(value) <= names | set(optional.split()), f"{where} has missing or unknown fields")


def is_count(value):
    return type(value) is int and value >= 0


def is_words(value):
    return type(value) is list and all(type(v) is str for v in value) and len(set(value)) == len(value)


def tally(values):
    return dict(collections.Counter(values))


# --- rows ------------------------------------------------------------------------------------


def by_seq(source, pairs):
    """Index rows by sequence number. A repeated number would hide a row."""
    found = {}
    for seq, row in pairs:
        need(is_count(seq), f"{source} has the sequence number {seq!r}")
        need(seq not in found, f"{source} names sequence {seq} more than once")
        found[seq] = row
    return found


def event_rows(source, rows, events, kind, names, optional=""):
    """Index rows by their `event_ref`. Each must name another event of this kind, in order."""
    need(type(rows) is list, f"{source} is not a list")
    pairs = []
    for row in rows:
        check_fields(f"a row of {source}", row, names, optional)
        ref = row["event_ref"]
        number = re.fullmatch(r"evt:(0|[1-9][0-9]{0,19})", ref) if type(ref) is str else None
        need(number, f"{source} has the event reference {ref!r}, which is not evt:N")
        pairs.append((int(number[1]), row))
    found = by_seq(source, pairs)
    for seq, row in found.items():
        need(seq in events, f"{source} names sequence {seq}, which is not in the trace")
        need(events[seq]["event"]["type"] == kind, f"{source} names sequence {seq}, which is not a {kind} event")
        if "session" in names.split():
            check_values(f"{source} evt:{seq}", row, {"session": events[seq]["session"]})
    need(list(found) == sorted(found), f"{source} is out of order")
    return found


def check_same(source, rows, wanted):
    need(list(rows) == list(wanted), f"{source} names the sequences {list(rows)} instead of {list(wanted)}")


def verdict_of(where, decision):
    check_fields(where, decision, "verdict rule")
    need(decision["verdict"] in STRICTNESS and type(decision["rule"]) is str, f"{where} is not a verdict and a rule")
    return decision["verdict"]


# --- the trace -------------------------------------------------------------------------------


def one_of(value, words):
    """A value of a closed set, or None as in an import."""
    return value if type(value) is str and value in words.split() else None


def imported(record):
    """The event types that an audit record can become, and the values that the event copies from it."""
    kind, d = record["event_type"], record["details"] if type(record["details"]) is dict else {}
    state = {"state_seq": d.get("taint_state_seq") if is_count(d.get("taint_state_seq")) else None}
    sink_kind = one_of(d.get("sink_kind"), "local external_http_write mcp_external_write mcp_exec shell_network_write")
    if kind in ("session_start", "session_end", "session_interrupted"):
        return [kind], {}
    if kind == "source_read_observed":
        channel = one_of(d.get("channel"), "http mcp_tool mcp_resource local_file vendor_hook")
        copied = {"channel": channel, "classification": one_of(d.get("classification"), "trusted untrusted")}
        return ["source" if channel else "gap"], copied
    if kind == "mcp_untrusted_read":
        if type(d.get("event_ref")) is str:
            return ["duplicate", "gap"], {}
        return ["source"], {"channel": "mcp_tool", "classification": "untrusted"}
    if kind in ("taint_marked_untrusted", "taint_marked_sensitive"):
        return ["taint_mark"], {"label": kind.removeprefix("taint_marked_"), **state}
    if kind in ("taint_cleared_by_human", "taint_cleared_by_admin"):
        return ["taint_clear"], {"by": kind.removeprefix("taint_cleared_by_"), **state}
    if kind == "mcp_sink_denied":
        recorded = {"verdict": None, "rule": None, "sink_kind": sink_kind, "state_seq": None}
        return ["sink_proposal", "duplicate"], {"surface": record["surface"], "recorded": recorded}
    if kind in ("taint_sink_allowed", "taint_sink_approved_once", "taint_sink_denied", "taint_sink_approval_late",
                "taint_sink_held_pending"):
        verdict = one_of(d.get("pre_human_verdict"), " ".join(STRICTNESS))
        return ["sink_proposal"], {
            "surface": record["surface"], "recorded": {"verdict": verdict, "sink_kind": sink_kind, **state},
        }
    # Replay knows which other records carry no decision. Any record it does not know is a gap.
    return ["non_decision", "gap"], {}


def check_audit_event(where, event, record, session):
    kinds, copied = imported(record)
    body = event["event"]
    check_values(where, event, {"seq": record["seq"], "session": session})
    need(body["type"] in kinds, f"{where} is a {body['type']} event, but its audit record is not")
    if body["type"] in ("source", "taint_mark", "taint_clear", "sink_proposal"):
        recorded = copied.pop("recorded", {})
        check_values(where, body, copied)
        check_values(f"{where}.recorded", body.get("recorded", {}), recorded)


def check_events(source, raw, bundle):
    """Hold the exported events against the trace itself and index them by sequence number."""
    events, header = bundle["events"], bundle["trace"]["header"]
    lines = raw.removesuffix(b"\n").split(b"\n")
    records = [parse_json(f"{source} line {n}", line) for n, line in enumerate(lines, 1)]
    need(all(type(record) is dict for record in records), f"{source} has a line that is not an object")
    need(type(events) is list, f"{source}: the events are not a list")
    redacted = "replay_schema_version" in records[0]
    if redacted:
        own = records.pop(0)
        # An optional field may be null in a trace. The export then leaves it out.
        need(strict_equal(header, {k: v for k, v in own.items() if k != "fixture" or v is not None}),
             f"{source}: the export has another trace header")
    need(len(events) == len(records), f"{source}: the export has {len(events)} events for {len(records)} records")
    check_values(f"{source}: trace.header", header, {"records": len(records)})
    aliases, sessions = {}, 0
    for n, (event, record) in enumerate(zip(events, records)):
        where = f"{source}: event {n}"
        check_fields(where, event, "seq session event", "task")
        need(type(event["event"]) is dict and type(event["event"].get("type")) is str, f"{where} has no type")
        if redacted:
            own = {k: v for k, v in record.items() if k != "task" or v is not None}
            own["event"] = {k: v for k, v in record["event"].items() if k != "hook_call" or v is not None}
            need(strict_equal(event, own), f"{where} is not the event in the trace")
            continue
        # A session id that starts again is another session.
        if record["session_id"] not in aliases or record["event_type"] == "session_start":
            aliases[record["session_id"]], sessions = f"session:{sessions}", sessions + 1
        check_audit_event(where, event, record, aliases[record["session_id"]])
    return by_seq(f"{source}: the event list", ((event["seq"], event) for event in events))


# --- one report ------------------------------------------------------------------------------


def replay(binary, trace, source, scratch, *args):
    """Run one replay. Return its export, its exit code and the exit code of the reader.

    Everything else is taken from the export, because that is what the reader has recomputed. So the
    printed report must say exactly the same.
    """
    export = scratch / "export.json"
    command = [binary, "replay", "--trace", trace, "--json", *args, "--export-redacted", export]
    done = subprocess.run([str(part) for part in command], capture_output=True, timeout=120)
    # Exit 3 (not faithful) and 4 (nothing to compare) also come with a report.
    if done.returncode not in EXIT_CODES.values():
        sys.exit(f"replay exited {done.returncode}: {done.stderr.decode(errors='replace').strip()}")
    reader = subprocess.run(
        [sys.executable, "-B", "-I", "-S", str(READER), str(export)], capture_output=True, timeout=120
    )
    if reader.returncode not in (0, 3):
        sys.exit(f"{source}: the reader cannot use the export: {reader.stderr.decode(errors='replace').strip()}")
    bundle = parse_json(f"{source}: the export", export.read_bytes())
    export.unlink()
    check_fields(f"{source}: the export", bundle, BUNDLE)
    report = parse_json(f"{source}: the report", done.stdout)
    need(type(report) is dict, f"{source}: the report is not an object")
    printed = report.get("comparison")
    if type(printed) is dict and strict_equal(printed.get("status"), "refused"):
        report["comparison"] = {k: v for k, v in printed.items() if k not in COMPARISON_ROWS or v != []}
    exported = {k: v for k, v in bundle.items() if k != "events"}
    differs = [k for k in sorted({*report, *exported})
               if k not in report or k not in exported or not strict_equal(report[k], exported[k])]
    need(not differs, f"{source}: the printed report is not the exported one in: {', '.join(differs)}")
    return bundle, done.returncode, reader.returncode


def check_reads(where, reads, events):
    """The reads that the recorded policy classes differently than the trace, by sequence number."""
    check_fields(where, reads, "total matches not_compared mismatches", "attempted_via_vendor_hook")
    sources = [e["event"] for e in events.values() if e["event"]["type"] == "source"]
    mismatches = event_rows(f"{where}.mismatches", reads["mismatches"], events, "source", "event_ref expected actual")
    for seq, row in mismatches.items():
        check_values(f"{where}.mismatches evt:{seq}", row, {"expected": events[seq]["event"]["classification"]})
        need([row["expected"], row["actual"]] in (["trusted", "untrusted"], ["untrusted", "trusted"]),
             f"{where}.mismatches evt:{seq} does not name two classes")
    need(is_count(reads["matches"]) and is_count(reads["not_compared"]), f"{where} has a count that is not a number")
    need(reads["matches"] + reads["not_compared"] + len(mismatches) == len(sources), f"{where} does not add up")
    announced = sum(s["channel"] == "vendor_hook" and s["basis"] not in ("orphan_completion", "resumed_context")
                    for s in sources)
    attempted = {"attempted_via_vendor_hook": announced} if announced else {}
    need(attempted or "attempted_via_vendor_hook" not in reads, f"{where} counts hooked calls, but there are none")
    check_values(where, reads, {"total": len(sources), **attempted})
    return mismatches


def check_faithfulness(source, bundle, events, code):
    """Check the first part of a report and return its decisions by sequence number."""
    f, where = bundle["faithfulness"], f"{source}: faithfulness"
    check_fields(where, f, FAITHFULNESS)
    rows = event_rows(f"{where}.decisions", f["decisions"], events, "sink_proposal", CHECKED_DECISION)
    proposals = {seq: e["event"] for seq, e in events.items() if e["event"]["type"] == "sink_proposal"}
    check_same(f"{where}.decisions", rows, proposals)
    for seq, row in rows.items():
        at, body, recorded = f"{where}.decisions evt:{seq}", proposals[seq], proposals[seq]["recorded"]
        check_values(at, row, {
            "task": events[seq].get("task"), "sink_kind": recorded["sink_kind"], "state_seq": recorded["state_seq"],
            "expected": {"verdict": recorded["verdict"], "rule": recorded["rule"]},
            "inferred_verdict": body["inferred_verdict"],
            "after_verdict": {"human": body["human"], "effect": body["effect"]},
        })
        need(row["outcome"] in ("match", "mismatch", "insufficient_evidence"), f"{at} has an unknown outcome")
        if row["outcome"] == "insufficient_evidence":
            need(type(row["reason"]) is str, f"{at} is excluded without a reason")
            continue
        need(row["reason"] is None, f"{at} is compared, but has a reason not to be")
        verdict_of(f"{at}.actual", row["actual"])
        need(row["outcome"] == "mismatch" or strict_equal(row["actual"], row["expected"]),
             f"{at} is called a match, but its verdicts differ")
    misread = check_reads(f"{where}.reads", f["reads"], events)

    # A mismatch is a decision or a read, and mismatch_seqs holds bare numbers.
    given, at = f["mismatch_seqs"], f"{where}.mismatch_seqs"
    need(type(given) is list, f"{at} is not a list")
    by_seq(at, ((seq, None) for seq in given))
    mismatched = sorted({*misread, *(seq for seq, row in rows.items() if row["outcome"] == "mismatch")})
    check_same(at, given, mismatched)

    outcomes = collections.Counter(row["outcome"] for row in rows.values())
    matches, compared = outcomes["match"], outcomes["match"] + outcomes["mismatch"]
    status = "mismatch" if mismatched else "faithful" if matches else "insufficient_evidence"
    actions = [(events[seq]["session"], p["action"]) for seq, p in proposals.items() if p["action"] is not None]
    check_values(where, f, {
        "status": status,
        "coverage": f"{compared}/{len(rows)} ({100 * compared / len(rows):.1f}%)" if rows else "0/0",
        "decisions_total": len(rows),
        "decisions_compared": compared,
        "matches": matches,
        "mismatches": outcomes["mismatch"],
        "insufficient_evidence": outcomes["insufficient_evidence"],
        "excluded_by_reason": tally(row["reason"] for row in rows.values() if row["reason"] is not None),
        "duplicate_holds": sum(p["duplicate_hold"] for p in proposals.values()),
        "repeated_proposals": len(actions) - len(set(actions)),
    })
    check_values(f"{source}: trace", bundle["trace"], {"records": len(events), "decisions": len(rows)})
    need(code == EXIT_CODES[status], f"{source}: replay exited {code}, but the report says {status}")
    return rows


# --- one comparison --------------------------------------------------------------------------


def check_compared_rows(where, c, events, checked, stops):
    """Check each decision of a comparison. Return the verdicts of the known ones and the reasons of the others.

    `stops` are the calls without a decision at which the evidence of their session ends, and why.
    """
    rows = event_rows(f"{where}.decisions", c["decisions"], events, "sink_proposal",
                      "event_ref session task basis status", "candidate_input baseline candidate settings reason")
    check_same(f"{where}.decisions", rows, checked)
    known, unknown, ended = {}, {}, {}
    for seq, event in events.items():
        session = event["session"]
        if seq in stops:
            need(session not in ended, f"{where}: evt:{seq} is a second end of the evidence of {session}")
            ended[session] = stops[seq]
        if seq not in rows:
            continue
        row, at, before = rows[seq], f"{where}.decisions evt:{seq}", ended.get(session)
        check_values(at, row, {"task": event.get("task"), "basis": "truncated" if before else "recorded_prefix"})
        found = set(row) - {"event_ref", "session", "task", "basis", "status"}
        why = before or checked[seq]["reason"]
        applied = {"candidate_input", "baseline"} if not why else set()
        if applied:
            check_values(at, row, {"baseline": checked[seq]["actual"]})
        if row["status"] == "unknown":
            need(found == {"reason", *applied}, f"{at} has missing or unknown fields for an unknown decision")
            check_values(at, row, {"reason": why or "candidate_input_not_recorded"})
            unknown[seq] = row["reason"]
            if row["reason"] != "not_a_policy_decision":
                ended.setdefault(session, "dependent_on_unknown_decision")
            continue
        need(not why, f"{at} has a result, but nothing is known there: {why}")
        was = verdict_of(f"{at}.baseline", row["baseline"])
        now = verdict_of(f"{at}.candidate", row.get("candidate"))
        check_values(at, row, {"status": "unchanged" if was == now else "changed"})
        applied |= {"candidate", "settings"} if was != now else {"candidate"}
        need(found == applied, f"{at} has missing or unknown fields for a known decision")
        known[seq] = (was, now)
        if was != now:
            ended[session] = "dependent_on_divergent_path"
    return known, unknown


def check_changed_rows(where, impact, events, rows, changed, partial):
    """Check the row of each changed decision and return how each one changes human review."""
    where = f"{where}.changed_decisions"
    changes = event_rows(where, impact["changed_decisions"], events, "sink_proposal", CHANGED_DECISION)
    check_same(where, changes, changed)
    for seq, row in changes.items():
        at, (was, now) = f"{where} evt:{seq}", changed[seq]
        gaps = partial[seq]["gaps"] if seq in partial else []
        check_values(at, row, {
            "direction": direction(was, now), "change": f"{was}->{now}",
            "baseline": rows[seq]["baseline"], "candidate": rows[seq]["candidate"],
            "human": events[seq]["event"]["human"],
            "evidence": {"status": "partial" if gaps else "complete", "gaps": gaps},
        })
        need(is_words(row["reasons"]) and row["reasons"], f"{at} has no reasons")
        kind = "removed" if was == "prompt" else "added" if now == "prompt" else None
        reviews = [kind, f"{kind}_unconfirmed"] if kind else ["same"]
        need(row["review"] in reviews, f"{at} has a review that its verdicts do not allow")
    return collections.Counter(row["review"] for row in changes.values())


def direction(was, now):
    step = STRICTNESS.index(now) - STRICTNESS.index(was)
    return "tightened" if step > 0 else "relaxed" if step < 0 else "unchanged"


def check_calls(where, c, events):
    """Check the calls without a decision record, which are reads of the trace and not decisions."""
    source, names = "source", "event_ref session"
    gated = event_rows(f"{where}.unrecorded_sink_calls", c["unrecorded_sink_calls"], events, source, f"{names} kind")
    for seq, row in gated.items():
        check_values(f"{where}.unrecorded_sink_calls evt:{seq}", row, {"kind": "unrecorded_sink_call"})
    at = f"{where}.undetermined_calls"
    open_ = event_rows(at, c.get("undetermined_calls", []), events, source, f"{names} reason")
    need(open_ or "undetermined_calls" not in c, f"{at} is empty instead of absent")
    for seq, row in open_.items():
        need(row["reason"] in ("possibly_gated_call", "hook_call_not_recorded"),
             f"{at} evt:{seq} has an unknown reason")
    at, summary = f"{where}.impact.newly_gated_calls", c["impact"]["newly_gated_calls"]
    check_fields(at, summary, "total confirmed possible review_required refused refused_without_review calls")
    calls = event_rows(f"{at}.calls", summary["calls"], events, source, "event_ref verdict result")
    possible = [seq for seq, row in open_.items() if row["reason"] == "possibly_gated_call"]
    check_same(f"{at}.calls", calls, sorted([*gated, *possible]))
    for seq, row in calls.items():
        # Under `prompt` a hook refuses the call, because it can ask nobody.
        results = {None: ["possible"], "prompt": ["review_required", "refused"], "deny": ["refused"]}
        verdicts = [None] if seq in open_ else ["prompt", "deny"]
        need(row["verdict"] in verdicts and row["result"] in results[row["verdict"]],
             f"{at}.calls evt:{seq} has a verdict or result that the call cannot have")
    results = collections.Counter(row["result"] for row in calls.values())
    check_values(at, summary, {
        "total": len(calls), "confirmed": len(gated), "possible": len(possible),
        "review_required": results["review_required"], "refused": results["refused"],
        "refused_without_review": sum(r["verdict"] == "prompt" for r in calls.values()) - results["review_required"],
    })
    stops = dict.fromkeys(gated, "dependent_on_divergent_path") | {seq: row["reason"] for seq, row in open_.items()}
    return gated, stops, results["review_required"]


def check_comparison(source, bundle, events, checked):
    c, where = bundle["comparison"], f"{source}: comparison"
    if bundle["faithfulness"]["status"] != "faithful":
        # A refused comparison names no candidate policy and has no rows.
        check_fields(where, c, "status why")
        check_values(where, c, {"status": "refused"})
        need(type(c["why"]) is str, f"{where}.why is not text")
        check_values(source, bundle, {"candidate_policy": None})
        return
    check_fields(where, c, COMPARISON, "undetermined_calls")
    check_values(where, c, {"status": "compared"})
    impact = c["impact"]
    check_fields(f"{where}.impact", impact, IMPACT)

    sources = [seq for seq, e in events.items() if e["event"]["type"] == "source"]
    reads = event_rows(f"{where}.reads", c["reads"], events, "source",
                       "event_ref baseline_class candidate_class candidate_raises")
    check_same(f"{where}.reads", reads, sources)
    for seq, row in reads.items():
        check_values(f"{where}.reads evt:{seq}", row, {"baseline_class": events[seq]["event"]["classification"]})

    gated, stops, asked = check_calls(where, c, events)
    known, unknown = check_compared_rows(where, c, events, checked, stops)
    changed = {seq: (was, now) for seq, (was, now) in known.items() if was != now}
    divergences = [
        {"event_ref": f"evt:{seq}", "session": events[seq]["session"], **(
            {"kind": "unrecorded_sink_call"} if seq in gated
            else {"kind": "decision", "change": "->".join(changed[seq]), "basis": "recorded_prefix"}
        )}
        for seq in sorted([*gated, *changed])
    ]

    def verdicts(verdict):
        was, now = (sum(pair[side] == verdict for pair in known.values()) for side in (0, 1))
        return {"baseline": was, "candidate": now, "delta": now - was}

    check_values(where, c, {
        "first_divergence": divergences[0] if divergences else None,
        "first_divergence_by_session": divergences,
        "decisions_total": len(checked),
        "counts": {
            "changed": len(changed), "unchanged": len(known) - len(changed), "hypothetical": 0, "unknown": len(unknown),
        },
        "changes": tally("->".join(pair) for pair in changed.values()),
        "unknown_by_reason": tally(unknown.values()),
        "verdicts": {"recorded_prefix": {
            "permitted": verdicts("allow"), "review_required": verdicts("prompt"), "refused": verdicts("deny"),
        }},
    })

    where = f"{where}.impact"
    evidence = impact["evidence"]
    check_fields(f"{where}.evidence", evidence, "complete partial partial_decisions")
    at = f"{where}.evidence.partial_decisions"
    partial = event_rows(at, evidence["partial_decisions"], events, "sink_proposal", "event_ref gaps")
    for seq, row in partial.items():
        need(seq in known, f"{at} names sequence {seq}, whose result is not known")
        need(is_words(row["gaps"]) and row["gaps"], f"{at} evt:{seq} has no gaps")
    check_values(f"{where}.evidence", evidence, {"complete": len(known) - len(partial), "partial": len(partial)})
    rows = {int(row["event_ref"][4:]): row for row in c["decisions"]}
    review = check_changed_rows(where, impact, events, rows, changed, partial)
    directions = collections.Counter(direction(*pair) for pair in known.values())
    prompts, net_change = verdicts("prompt"), review["added"] + asked - review["removed"]
    check_values(where, impact, {
        **{k: directions[k] for k in KNOWN},
        "uncertain": len(unknown),
        "uncertain_by_cause": tally(CAUSE_OF.get(why, "evidence_incomplete") for why in unknown.values()),
        "human_review": {
            **prompts,
            **{k: review[k] for k in ("added", "added_unconfirmed", "removed", "removed_unconfirmed")},
            "newly_gated": asked,
            "net_change": net_change,
            "net_change_min": net_change - review["removed_unconfirmed"],
            "net_change_max": net_change + review["added_unconfirmed"],
        },
    })


# --- one trace -------------------------------------------------------------------------------


def note_policy(digests, name, policy):
    """Keep the fingerprint that a report gives for a policy. All reports must give the same one."""
    digest = policy.get("policy_sha256") if type(policy) is dict else None
    need(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest),
         f"a report gives no fingerprint for the policy {name}")
    need(digests.setdefault(name, digest) == digest,
         f"the reports give different fingerprints for the policy {name}")


def against_manifest(expected, decisions):
    """One row for each decision that the rule table or the binary names."""
    want = by_seq("the manifest", ((d["seq"], d) for d in expected))
    rows = []
    for seq in sorted({*want, *decisions}):
        row = {"seq": seq, "outcome": None, "reason": None, "verdict": None}
        if seq in decisions:
            d = decisions[seq]
            row |= {"outcome": d["outcome"], "reason": d["reason"]}
            # Without enough evidence replay compares no verdict, and the rule table has none.
            if d["outcome"] != "insufficient_evidence":
                row["verdict"] = d["actual"]["verdict"]
        row["agrees"] = strict_equal(row, want.get(seq))
        if not row["agrees"]:
            row["expected"] = want.get(seq)
        rows.append(row)
    return rows


def compare(binary, trace, name, policies, candidate, scratch, digests, recorded, events, checked):
    source = f"{name} with {candidate}"
    bundle, code, reader = replay(
        binary, trace, source, scratch, "--baseline-policy", policies / f"{RECORDED}.yaml",
        "--candidate-policy", policies / f"{candidate}.yaml",
    )
    # Only these two parts are about the candidate. The events have been held against the trace.
    for key in sorted({*bundle} - {"candidate_policy", "comparison"}):
        need(strict_equal(bundle[key], recorded[key]),
             f"{source}: {key} is not the same as in the recorded-policy report")
    check_faithfulness(source, bundle, events, code)
    check_comparison(source, bundle, events, checked)
    c = bundle["comparison"]
    row = {"exit_code": code, "reader_exit_code": reader, "status": c["status"]}
    if c["status"] != "compared":
        return row | {"why": c["why"]}
    note_policy(digests, candidate, bundle["candidate_policy"])
    impact = c["impact"]
    row |= {k: c[k] for k in ("decisions_total", "counts", "changes", "unknown_by_reason")}
    row |= {k: impact[k] for k in (*KNOWN, "uncertain", "uncertain_by_cause", "human_review")}
    row["newly_gated_calls"] = {k: v for k, v in impact["newly_gated_calls"].items() if k != "calls"}
    row["evidence"] = {k: impact["evidence"][k] for k in ("complete", "partial")}
    row["has_first_divergence"] = c["first_divergence"] is not None
    for key in ("unrecorded_sink_calls", "undetermined_calls"):
        row[key] = len(c.get(key, []))
    parts = sum(impact[k] for k in (*KNOWN, "uncertain"))
    row["parts_add_up"] = parts == c["decisions_total"]
    return row


def sweep_trace(binary, fixtures, case, scratch, digests):
    name, policies = case["file"], fixtures / "policies"
    trace = fixtures / name
    raw = trace.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    need(digest == case["sha256"], f"{name} is not the file that the manifest describes")
    source = f"{name} with {RECORDED}"
    bundle, code, reader = replay(binary, trace, source, scratch, "--policy", policies / f"{RECORDED}.yaml")
    need(reader == 0, f"{source}: the reader disagrees with the export")
    note_policy(digests, RECORDED, bundle["baseline_policy"])
    events = check_events(name, raw, bundle)
    checked = check_faithfulness(source, bundle, events, code)
    check_values(source, bundle, {"candidate_policy": None, "comparison": {"status": "not_requested"}})
    row = {
        "family": case["family"], "seed": case["seed"], "sha256": digest, "check_exit_code": code,
        "decisions": against_manifest(case["decisions"], checked),
        "faithfulness": {k: v for k, v in bundle["faithfulness"].items() if k != "decisions"},
        "candidates": {
            c: compare(binary, trace, name, policies, c, scratch, digests, bundle, events, checked)
            for c in CANDIDATES
        },
    }
    versions = {k: bundle[k] for k in ("evaluator_version", "replay_schema_version")}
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
    manifest = parse_json("the manifest", raw)
    need(manifest["fixtures"], "the manifest lists no traces")
    by_name = collections.Counter(case["file"] for case in manifest["fixtures"])
    need(max(by_name.values()) == 1, "the manifest lists a trace more than once")
    recorded = manifest["policies"].get(RECORDED)
    if manifest.get("recorded_policy_sha256", recorded) != recorded:
        sys.exit("the manifest gives two fingerprints for the recorded policy: "
                 "recorded_policy_sha256 is not policies.recorded")
    version = subprocess.run([binary, "--version"], capture_output=True, text=True, check=True)
    traces, versions, digests = [], None, {}
    with tempfile.TemporaryDirectory() as scratch:
        for case in manifest["fixtures"]:
            row, seen = sweep_trace(binary, fixtures, case, pathlib.Path(scratch), digests)
            need(versions is None or strict_equal(versions, seen),
                 "the reports name different schema or evaluator versions")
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


def run():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default="taintlock", help="the taintlock to run (default: from PATH)")
    parser.add_argument("--fixtures", type=pathlib.Path, help="a directory written by generate.py")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=pathlib.Path, metavar="FILE")
    mode.add_argument("--check", type=pathlib.Path, metavar="FILE")
    mode.add_argument("--markdown", type=pathlib.Path, metavar="FILE")
    args = parser.parse_args()
    if args.markdown:
        sys.stdout.write(markdown(parse_json(args.markdown, args.markdown.read_bytes())))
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


def main():
    try:
        return run()
    except (ArithmeticError, AttributeError, LookupError, OSError, RecursionError, TypeError, ValueError,
            subprocess.SubprocessError) as error:
        # The checks above name what they refuse. This is for any other input of the wrong shape.
        sys.exit(f"the sweep cannot use its input: {type(error).__name__}: {error}")


if __name__ == "__main__":
    sys.exit(main())
