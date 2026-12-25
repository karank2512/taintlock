#!/usr/bin/env python3
"""Inspect a redacted `taintlock replay` export without installing TaintLock.

Python 3 standard library only. Reads one file and writes text to stdout. It runs nothing,
contacts nothing and can approve nothing.

  inspect_replay.py BUNDLE.json                    explain and independently re-check a bundle
  inspect_replay.py --check-redaction FILE         check a bundle or JSONL trace for raw values

The rules are implemented here a second time, so a disagreement with TaintLock is visible.

Exit codes: 0 consistent, 2 not a version 1 export, 3 results disagree, 5 redaction failed.
"""
import argparse
import json
import re
import sys

SCHEMA = 1
EVALUATOR = "taintlock.eval.v1"
HYPOTHETICAL = "HYPOTHETICAL_FIXED_TRACE"
MAX_BYTES = 256 * 1024 * 1024
MAX_EVIDENCE = 8
RULES = ["tier0_local", "tier0_llm_host", "clean_session_allow", "untrusted_sink_deny", "untrusted_sink_prompt"]
SETTING = {
    "external_http_write": "external_write",
    "mcp_external_write": "mcp_external_write",
    "mcp_exec": "mcp_exec",
    "shell_network_write": "shell_network_write",
}
SINK_CLASS = {"none": "local", "local_read": "local", "external_write": "mcp_external_write", "exec": "mcp_exec"}

# Keys allowed in each event type.
EVENTS = {
    "session_start": "policy_sha256 evaluator_version",
    "session_end": "",
    "session_interrupted": "",
    "source": "channel host server tool method classification basis rule origin_status raised_state session_policy",
    "taint_mark": "label state_seq source_seq",
    "taint_clear": "by state_seq action",
    "sink_proposal": "surface action host server tool command method recorded inferred_verdict evidence_gap duplicate_hold human effect",
    "duplicate": "of kind",
    "non_decision": "",
    "gap": "reason",
}
BUNDLE = (
    "report replay_schema_version label authority evaluator_version trace baseline_policy "
    "candidate_policy faithfulness comparison limitations events"
)


class FormatError(Exception):
    pass


def need(condition, what):
    if not condition:
        raise FormatError(what)


def unique(pairs):
    out = dict(pairs)
    need(len(out) == len(pairs), "a repeated key")
    return out


def load(path):
    with open(path, "rb") as f:
        raw = f.read(MAX_BYTES + 1)
    need(len(raw) <= MAX_BYTES, "a file larger than 256 MiB")

    def refuse(_):
        raise FormatError("a non-finite number")

    def parse(text):
        try:
            return json.loads(text, object_pairs_hook=unique, parse_constant=refuse)
        except (ValueError, RecursionError):
            raise FormatError("invalid JSON") from None

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FormatError("text that is not UTF-8") from None
    lines = [line for line in text.split("\n") if line]
    need(lines, "an empty file")
    first = parse(lines[0]) if len(lines) > 1 else parse(text)
    need(isinstance(first, dict), "no JSON object")
    if first.get("type") == "header":
        return {"header": first, "events": [parse(line) for line in lines[1:]]}, True
    need(len(lines) == 1, "more than one JSON document")
    return first, False


# --- redaction ---------------------------------------------------------------------------------
# Everything is refused unless it is a known word or sentence, an alias or a policy hash. Raw text of any
# kind, including a path, payload, host, credential or command, therefore fails.

ALIAS = r"(?:(?:session|task|act):\d{1,9}|(?:host|srv|origin):[pxc]\d{1,9}|(?:tool|rule):(?:p\d{1,9}\.\d{1,9}|[xc]\d{1,9}))"
SERVER_SETTING = (
    r"mcp_servers\.srv:[pxc]\d{1,9}\.(?:default_source|default_sink|"
    rf"tools(?:\.{ALIAS}\.(?:source|sink))?|"
    rf"resource_rules(?:\.{ALIAS}\.(?:source|origin|order|tools|resources_read))?)?"
)
TOKEN = re.compile(
    rf"(?:{ALIAS}|evt:\d{{1,18}}|(?:allow|prompt|deny)->(?:allow|prompt|deny)|\d+/\d+(?: \(\d+\.\d%\))?"
    rf"|taint\.on_untrusted_read\.(?:{'|'.join(SETTING.values())})"
    rf"|taint\.trusted_read_hosts|egress\.llm_hosts|{SERVER_SETTING})"
)
HASH = re.compile(r"[0-9a-f]{64}")
# The only sentences an export contains, word for word.
PROSE = {
    "EXPERIMENTAL OFFLINE ANALYSIS (read-only; nothing was executed, sent or approved)",
    "no recorded decision has enough evidence to compare",
    "the recorded policy did not reproduce every recorded verdict; inspect the mismatches first",
    "Only recorded decisions are covered. Direct file reads and traffic outside TaintLock are not in the trace.",
    "Only the decision policy is compared: sink actions, trusted and LLM hosts, and MCP source and sink classes. Egress, secret and sandbox settings are not.",
    "Approvals and effects are shown as recorded. They are never predicted.",
    "The counts say which policy verdicts change on these recorded events, not what people or agents would have done next.",
}
HASH_KEYS = {"policy_sha256", "alias_policy_sha256"}
WORDS = set(
    f"""{' '.join(RULES)} {' '.join(SETTING)} {' '.join(EVENTS)} {EVALUATOR} {HYPOTHETICAL}
    taintlock.replay unrecognized none header audit_jsonl fixture dev holdout F1 F2 F3 F4 F5 F6 F7 F8
    allow prompt deny local http mcp shell sandbox supervisor
    mcp_tool mcp_resource local_file trusted untrusted sensitive
    tool_policy server_default resource_rule missing_metadata_default host_allowlist host_default
    matched missing invalid unmatched human admin mcp_proxy_read_copy mcp_proxy_denial_copy
    not_consulted allowed_once cleared_and_allowed not_approved held unknown
    not_recorded pending_record local_receipt_verified unrecognized_event records_missing
    pre_human_verdict_ambiguous missing_replay_fields incomplete_record not_a_policy_decision
    evaluation_record_missing session_start_missing state_unknown_after_gap policy_unknown
    policy_hash_mismatch evaluator_version_mismatch baseline_mismatch candidate_input_not_recorded
    dependent_on_divergent_path dependent_on_unknown_decision
    local_read external_write exec GET POST PUT PATCH DELETE HEAD OPTIONS git gh ssh
    match mismatch insufficient_evidence faithful not_requested refused compared
    compared_despite_mismatches recorded_prefix truncated unchanged changed
    decision unrecorded_sink_call""".split()
)
KEYS = set(
    f"""{BUNDLE} {' '.join(EVENTS.values())} type seq session task event verdict sink_kind state_seq
    header source_format chain_verified records alias_policy_sha256 fixture family seed split
    decisions duplicates without_decision gaps source_and_state sessions
    on_untrusted_read llm_hosts trusted_read_hosts mcp_servers {' '.join(SETTING.values())}
    default_source default_sink tools resource_rules source sink order origin resources_read
    status coverage decisions_total decisions_compared matches mismatches insufficient_evidence
    excluded_by_reason duplicate_holds repeated_proposals reads total not_compared
    event_ref outcome expected actual consistent_not_exact untrusted_read sensitive_read evidence evidence_total
    after_verdict estimate_label first_divergence first_divergence_by_session counts changes
    unknown_by_reason verdicts recorded_prefix {HYPOTHETICAL} unrecorded_sink_calls changed_settings
    permitted review_required refused baseline candidate delta unchanged changed unknown change basis
    baseline_class candidate_class candidate_raises candidate_input llm_host settings setting
    supporting_events why""".split()
)


def redaction_problems(value, key="", where="$"):
    """Yield the location of each value that is not allowed, without repeating the value."""
    if isinstance(value, dict):
        for i, (k, v) in enumerate(value.items()):
            if k in KEYS or k in WORDS or TOKEN.fullmatch(k):
                yield from redaction_problems(v, k, f"{where}.{k}")
            else:
                yield f"{where}: key {i + 1} is not in the export format"
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from redaction_problems(v, key, f"{where}[{i}]")
    elif isinstance(value, str):
        ok = (
            HASH.fullmatch(value) if key in HASH_KEYS
            else value in WORDS or value in PROSE or TOKEN.fullmatch(value)
        )
        if key == "authority" and value != "none":
            ok = False
        if not ok:
            yield f"{where}: text that is not a known word, alias or policy hash"
    elif isinstance(value, float):
        yield f"{where}: a fractional number"


# --- the format --------------------------------------------------------------------------------


def check_keys(value, keys, what, optional=()):
    need(isinstance(value, dict), f"{what} is not an object")
    need(set(value) - set(optional) == set(keys.split()), f"{what} has missing or unknown fields")


def check_format(bundle):
    need(bundle.get("replay_schema_version") == SCHEMA, "an unsupported replay_schema_version")
    check_keys(bundle, BUNDLE, "the bundle")
    need(bundle["report"] == "taintlock.replay", "another report type")
    need(bundle["authority"] == "none", "a claim of authority")
    need(bundle["evaluator_version"] == EVALUATOR, "an unknown evaluator version")
    events = bundle["events"]
    need(isinstance(events, list), "no event list")
    need(bundle["trace"]["header"]["records"] == len(events), "a wrong event count")
    last = -1
    for e in events:
        check_keys(e, "seq session event", "an event", optional=("task",))
        need(type(e["seq"]) is int and e["seq"] > last, "events out of order")
        last = e["seq"]
        body = e["event"]
        kind = body.get("type") if isinstance(body, dict) else None
        need(kind in EVENTS, "an unknown event type")
        check_keys(body, f"type {EVENTS[kind]}", f"a {kind} event")
        if kind == "sink_proposal":
            check_keys(body["recorded"], "verdict rule sink_kind state_seq", "a recorded verdict")


# --- the rules, implemented independently --------------------------------------------------------


def evaluate(policy, kind, untrusted, llm_host):
    if kind == "local":
        return "allow", "tier0_local"
    if kind == "external_http_write" and llm_host:
        return "allow", "tier0_llm_host"
    if not untrusted:
        return "allow", "clean_session_allow"
    action = policy["on_untrusted_read"][SETTING[kind]]
    return action, f"untrusted_sink_{action}"


def evaluate_partly_known(policy, kind, untrusted, llm_host):
    """The first result if every unknown input leads to the same verdict, else None."""
    results = [
        evaluate(policy, k, u, h)
        for k in ([kind] if kind else ["local", "mcp_external_write", "mcp_exec"])
        for u in ([untrusted] if untrusted is not None else [False, True])
        for h in ([llm_host] if llm_host is not None else [False, True])
    ]
    return results[0] if len({v for v, _ in results}) == 1 else None


class Session:
    def __init__(self):
        self.start = self.gap = None
        self.changes, self.conflict, self.events = {}, False, []
        self.marked, self.trusted = set(), []

    def add(self, e):
        self.events.append(e)
        body = e["event"]
        if body["type"] == "session_start":
            self.start = e
        elif body["type"] == "gap" and self.gap is None:
            self.gap = e["seq"]
        elif body["type"] in ("taint_mark", "taint_clear") and body["state_seq"] is not None:
            self.conflict |= body["state_seq"] in self.changes
            self.changes[body["state_seq"]] = e
        elif body["type"] == "source" and body["classification"] == "trusted":
            self.trusted.append(e["seq"])
        if body["type"] == "taint_mark" and body["label"] == "untrusted":
            self.marked.add(body["source_seq"])

    def reads_at(self, revision):
        """Untrusted reads since the last clear, or None if a state change is missing."""
        if self.conflict or any(n not in self.changes for n in range(1, revision + 1)) or 0 in self.changes:
            return None
        reads = []
        for n in range(1, revision + 1):
            body = self.changes[n]["event"]
            if body["type"] == "taint_clear":
                reads = []
            elif body["label"] == "untrusted":
                reads.append(self.changes[n]["seq"] if body["source_seq"] is None else body["source_seq"])
        return reads

    def excluded(self, e, policy_sha256):
        body, start = e["event"], self.start
        recorded = body["recorded"]
        if body["evidence_gap"]:
            return body["evidence_gap"]
        if start is None or start["seq"] > e["seq"]:
            return "session_start_missing"
        if self.gap is not None and self.gap < e["seq"]:
            return "state_unknown_after_gap"
        if start["event"]["policy_sha256"] is None:
            return "policy_unknown"
        if start["event"]["policy_sha256"] != policy_sha256:
            return "policy_hash_mismatch"
        if start["event"]["evaluator_version"] != EVALUATOR:
            return "evaluator_version_mismatch"
        if None in recorded.values() or recorded["rule"] == "unrecognized":
            return "incomplete_record"
        if self.reads_at(recorded["state_seq"]) is None:
            return "state_unknown_after_gap"
        return None


def refs(seqs):
    return [f"evt:{n}" for n in seqs]


def same_evidence(row, reads):
    """A bundle lists the latest reads and how many there were."""
    return row.get("evidence") == refs(reads[-MAX_EVIDENCE:]) and row.get("evidence_total") == len(reads)


def verify_baseline(bundle, sessions):
    """Return each decision's own result and every disagreement with the bundle."""
    policy, problems, results = bundle["baseline_policy"], [], {}
    rows = {r["event_ref"]: r for r in bundle["faithfulness"]["decisions"]}
    proposals = [e for e in bundle["events"] if e["event"]["type"] == "sink_proposal"]
    if len(rows) != len(bundle["faithfulness"]["decisions"]) or list(rows) != refs(e["seq"] for e in proposals):
        problems.append("the bundle does not list every recorded decision exactly once")
    for e in proposals:
        ref, body, session = f"evt:{e['seq']}", e["event"], sessions[e["session"]]
        recorded, reason = body["recorded"], session.excluded(e, policy["policy_sha256"])
        if reason:
            results[ref] = ("insufficient_evidence", reason, None)
        else:
            reads = session.reads_at(recorded["state_seq"])
            llm = body["surface"] == "http" and body["host"] in policy["llm_hosts"]
            verdict = evaluate(policy, recorded["sink_kind"], bool(reads), llm)
            server = policy["mcp_servers"].get(body["server"])
            configured = recorded["sink_kind"]
            if server:
                tool = server["tools"].get(body["tool"])
                configured = SINK_CLASS[tool["sink"] if tool else server["default_sink"]]
            same = verdict == (recorded["verdict"], recorded["rule"]) and configured == recorded["sink_kind"]
            results[ref] = ("match" if same else "mismatch", None, verdict)
            if not same_evidence(rows.get(ref, {}), reads):
                problems.append(f"{ref}: source evidence differs")
        row = rows.get(ref, {})
        outcome, why, verdict = results[ref]
        if (row.get("outcome"), row.get("reason")) != (outcome, why):
            problems.append(f"{ref}: this reader finds {outcome}, the bundle says otherwise")
        elif verdict and row["actual"] != {"verdict": verdict[0], "rule": verdict[1]}:
            problems.append(f"{ref}: replayed verdict differs")
    f = bundle["faithfulness"]
    for key, outcome in (("matches", "match"), ("mismatches", "mismatch"), ("insufficient_evidence",) * 2):
        if f[key] != sum(r[0] == outcome for r in results.values()):
            problems.append(f"the count of {key} differs")
    return results, problems


def candidate_reads(session, raises, e, revision):
    cleared = max((n for n, c in session.changes.items() if n <= revision and c["event"]["type"] == "taint_clear"), default=0)
    cleared_seq = session.changes[cleared]["seq"] if cleared else -1
    found = {}
    for n in range(cleared + 1, revision + 1):
        body = session.changes[n]["event"]
        if body["type"] == "taint_mark" and body["label"] == "untrusted" and body["source_seq"] is not None:
            found[body["source_seq"]] = raises[body["source_seq"]]
    for seq in session.trusted:
        if cleared_seq < seq < e["seq"] and seq not in session.marked:
            found[seq] = raises[seq]
    found = {seq: r for seq, r in found.items() if r is not False}
    return (True if True in found.values() else None if found else False), sorted(found)


def verify_comparison(bundle, sessions, baseline):
    """Recompute candidate verdicts, where evidence ends, and the first divergence."""
    c, policy, problems = bundle["comparison"], bundle["candidate_policy"], []
    if c["status"] not in ("compared", "compared_despite_mismatches"):
        return problems
    if any(r[0] == "mismatch" for r in baseline.values()) and c["status"] == "compared":
        problems.append("a comparison is presented as valid although a recorded verdict was not reproduced")
    rows = {r["event_ref"]: r for r in c["decisions"]}
    if list(rows) != list(baseline):
        problems.append("the comparison does not list every recorded decision exactly once")
        return problems
    raises = {int(r["event_ref"][4:]): r["candidate_raises"] for r in c["reads"]}
    unlinked = {
        e["seq"] for e in bundle["events"]
        if e["event"]["type"] == "taint_mark" and e["event"]["label"] == "untrusted" and e["event"]["source_seq"] is None
    }
    calls = {r["event_ref"] for r in c["unrecorded_sink_calls"]}
    divergences = []
    for name, session in sessions.items():
        region, diverged = "recorded_prefix", False
        for e in session.events:
            ref, body = f"evt:{e['seq']}", e["event"]
            if ref in calls:
                if not diverged:
                    divergences.append((e["seq"], ref))
                region, diverged = "truncated", True
            if body["type"] != "sink_proposal":
                continue
            row, (outcome, _, was) = rows[ref], baseline[ref]
            if row["basis"] != region:
                problems.append(f"{ref}: should be labelled {region}")
            status = "unknown"
            if region != "truncated" and outcome == "match":
                given = row["candidate_input"]
                now = evaluate_partly_known(policy, given["sink_kind"], given["untrusted_read"], given["llm_host"])
                if not unlinked:
                    label, reads = candidate_reads(session, raises, e, body["recorded"]["state_seq"])
                    if label != given["untrusted_read"] or not same_evidence(given, reads):
                        problems.append(f"{ref}: candidate source evidence differs")
                if now:
                    status = "unchanged" if now[0] == was[0] else "changed"
                    if row.get("candidate", {}).get("verdict") != now[0]:
                        problems.append(f"{ref}: candidate verdict differs")
            if row["status"] != status:
                problems.append(f"{ref}: this reader finds {status}, the bundle says otherwise")
            if status == "changed":
                if not diverged:
                    divergences.append((e["seq"], ref))
                diverged = True
                ran = was[0] == "allow" or (was[0] == "prompt" and body["human"] not in ("held", "not_approved"))
                region = HYPOTHETICAL if now[0] == "deny" and not ran else "truncated"
            elif status == "unknown" and body["evidence_gap"] != "not_a_policy_decision":
                region = "truncated"
    first = min(divergences)[1] if divergences else None
    if (c["first_divergence"] or {}).get("event_ref") != first:
        problems.append("the first divergence differs")
    for status, n in c["counts"].items():
        if n != sum(r["status"] == status for r in c["decisions"]):
            problems.append(f"the count of {status} differs")
    return problems


# --- output --------------------------------------------------------------------------------------


def describe(source):
    body = source["event"]
    if body["type"] != "source":
        return "a reported read with no source record"
    where = body["tool"] or body["server"] or body["host"] or body["channel"]
    why = body["rule"] or body["basis"] or "basis not recorded"
    return f"{where} read as {body['classification'] or 'unknown'} ({why})"


def show(bundle, baseline, problems):
    events = {f"evt:{e['seq']}": e for e in bundle["events"]}
    f, c = bundle["faithfulness"], bundle["comparison"]
    compared = {r["event_ref"]: r for r in c.get("decisions", [])}
    print("EXPERIMENTAL OFFLINE ANALYSIS, read by an independent program. This file grants no authority.")
    print(f"Recorded policy {bundle['baseline_policy']['policy_sha256'][:12]}: compared {f['coverage']} decisions, {f['mismatches']} mismatches")
    for row in f["decisions"]:
        ref = row["event_ref"]
        e = events[ref]
        body, (outcome, reason, verdict) = e["event"], baseline[ref]
        target = body["tool"] or body["host"] or body["command"] or "target not recorded"
        task = f" {e['task']}" if e.get("task") else ""
        print(f"\n{ref} {e['session']}{task}: {body['recorded']['sink_kind'] or 'sink'} to {target}")
        if reason:
            print(f"  INSUFFICIENT EVIDENCE: {reason}")
        else:
            print(f"  recorded {body['recorded']['verdict']}, recomputed {verdict[0]} by rule {verdict[1]}: {outcome.upper()}")
            for ref_ in row["evidence"]:
                print(f"  because {ref_}: {describe(events[ref_])}")
            if row["evidence_total"] > len(row["evidence"]):
                print(f"  and {row['evidence_total'] - len(row['evidence'])} earlier reads")
            if not row["evidence"]:
                print("  no untrusted read was recorded before it")
        print(f"  after the verdict (not part of the check): {body['human']}, effect {body['effect']}")
        if ref in compared:
            r = compared[ref]
            if "reason" in r or "candidate" not in r:
                print(f"  candidate: UNKNOWN, {r.get('reason')}" + ("  [TRUNCATED]" if r["basis"] == "truncated" else ""))
            else:
                mark = "  [HYPOTHETICAL]" if r["basis"] == HYPOTHETICAL else ""
                now = r["candidate"]
                print(f"  candidate: {r['status'].upper()}, {now['verdict']} by rule {now['rule']}{mark}")
    print()
    if c["status"] in ("compared", "compared_despite_mismatches"):
        for s in c["changed_settings"]:
            print(f"Changed setting {s['setting']}: {json.dumps(s['baseline'])} -> {json.dumps(s['candidate'])}")
        first = (c["first_divergence"] or {}).get("event_ref", "none")
        n = c["counts"]
        print(f"First divergence: {first}. Unchanged {n['unchanged']}, changed {n['changed']}, unknown {n['unknown']} ({HYPOTHETICAL})")
    elif c["status"] == "refused":
        print(f"No comparison: {c['why']}")
    for p in problems:
        print(f"DISAGREES: {p}")
    print("Independent check: " + ("DISAGREES with the bundle" if problems else "agrees with the bundle"))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("file")
    parser.add_argument("--check-redaction", action="store_true", help="only look for values that are not redacted")
    args = parser.parse_args()
    try:
        data, is_trace = load(args.file)
        problems = list(redaction_problems(data))
        if args.check_redaction:
            for p in problems[:50]:
                print(f"NOT REDACTED: {p}")
            print(f"redaction check: {'FAIL' if problems else 'PASS'} ({len(problems)} problems)")
            return 5 if problems else 0
        need(not is_trace, "a JSONL trace; only bundles can be inspected (use --check-redaction)")
        # Also keeps untrusted text off the terminal.
        need(not problems, "values that are not redacted; run --check-redaction")
        check_format(data)
        sessions = {}
        for e in data["events"]:
            sessions.setdefault(e["session"], Session()).add(e)
        baseline, problems = verify_baseline(data, sessions)
        problems += verify_comparison(data, sessions, baseline)
        show(data, baseline, problems)
        return 3 if problems else 0
    except OSError:
        print("cannot read the file", file=sys.stderr)
    except FormatError as err:
        print(f"not a valid export: {err}", file=sys.stderr)
    except (KeyError, TypeError, AttributeError, ValueError, IndexError):
        print("not a valid export: fields have unexpected values", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
