#!/usr/bin/env python3
"""Inspect a redacted `taintlock replay` export without installing TaintLock.

Python 3 standard library only, plus check_redaction.py from this directory. Reads one file and
writes text to stdout. It runs nothing, contacts nothing and can approve nothing.

  inspect_replay.py BUNDLE.json                    explain and independently re-check a bundle
  inspect_replay.py --check-redaction FILE         the same check as check_redaction.py FILE

The rules are implemented here a second time, so a disagreement with TaintLock is visible. Every
summary is recomputed from the events first. If any differs, only the disagreement is printed.

Exit codes: 0 consistent, 2 not a version 1 export, 3 results disagree, 5 redaction failed.
"""
import argparse
import json
import os
import sys

# Isolated mode (-I) leaves this directory out. It goes last, so nothing here can replace a
# standard module, and no bytecode is written next to the script.
sys.dont_write_bytecode = True
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from check_redaction import (  # noqa: E402
    BUNDLE, EVALUATOR, EVENTS, HOOK_CALLS, HYPOTHETICAL, SETTING, FormatError, load, need, redaction_problems, report,
)

SCHEMA = 1
MAX_EVIDENCE = 8
# Reported by a hook, but not as a call that was about to run.
NO_CALL = ("orphan_completion", "resumed_context")
SINK_CLASS = {"none": "local", "local_read": "local", "external_write": "mcp_external_write", "exec": "mcp_exec"}
TRACE = "header records decisions duplicates without_decision gaps source_and_state sessions"
FAITHFULNESS = (
    "status coverage decisions_total decisions_compared matches mismatches mismatch_seqs "
    "insufficient_evidence excluded_by_reason duplicate_holds repeated_proposals reads decisions"
)
COMPARISON = (
    "status estimate_label first_divergence first_divergence_by_session decisions_total counts changes "
    "unknown_by_reason verdicts unrecorded_sink_calls reads decisions changed_settings"
)
IMPACT = (
    "unchanged tightened relaxed uncertain uncertain_by_cause human_review newly_gated_calls evidence "
    "changed_decisions changed_server_commands"
)
MISMATCHED = "the recorded policy did not reproduce every recorded verdict; inspect the mismatches first"
NO_EVIDENCE = "no recorded decision has enough evidence to compare"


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
    check_keys(bundle["trace"], TRACE, "the trace summary")
    check_keys(bundle["faithfulness"], FAITHFULNESS, "the faithfulness result")
    check_keys(bundle["faithfulness"]["reads"], "total matches not_compared mismatches", "the read summary", optional=("attempted_via_vendor_hook",))
    status = bundle["comparison"].get("status")
    need(status in ("not_requested", "refused", "compared"), "an unknown comparison status")
    keys = {"not_requested": "status", "refused": "status why", "compared": COMPARISON}[status]
    check_keys(bundle["comparison"], keys, "the comparison", optional=("undetermined_calls", "impact") if status == "compared" else ())
    need((status == "compared") == (bundle["candidate_policy"] is not None), "a candidate policy that was not compared")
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
        check_keys(body, f"type {EVENTS[kind]}", f"a {kind} event", optional=("hook_call",) if kind == "source" else ())
        if "hook_call" in body:
            need(body["channel"] == "vendor_hook" and body["hook_call"] in HOOK_CALLS.split(), "an unknown kind of hooked call")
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
    def __init__(self, legacy=False):
        self.legacy = legacy
        self.start = self.gap = None
        self.changes, self.conflict, self.events = {}, False, []
        self.marked, self.unraised = set(), []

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
        elif body["type"] == "source" and body["classification"] != "untrusted":
            # Also a read without a recorded class, which must not pass for a trusted one. TaintLock
            # 0.1.0 left it out, and its exports are checked by what they claim.
            if body["classification"] is not None or not self.legacy:
                self.unraised.append(e["seq"])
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

    def reads_before(self, e):
        """The same at a decision. Without usable revisions TaintLock goes by the order of the records."""
        revision = e["event"]["recorded"]["state_seq"]
        reads = None if revision is None else self.reads_at(revision)
        if reads is not None:
            return reads
        reads = []
        for change in self.events:
            body = change["event"]
            if change["seq"] >= e["seq"]:
                break
            if body["type"] == "taint_clear":
                reads = []
            elif body["type"] == "taint_mark" and body["label"] == "untrusted":
                reads.append(change["seq"] if body["source_seq"] is None else body["source_seq"])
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


def by_origin(rules, covering, body):
    """The class the resource rules give. A record names the rule that matched, not the origin itself."""
    if body["origin_status"] in ("missing", "invalid", "unmatched"):
        return "untrusted"
    rule = body["rule"]
    if body["origin_status"] != "matched" or rule is None or not rule.startswith("rule:p"):
        return None
    order = int(rule.partition(".")[2])
    if order >= len(rules):
        return None
    matched = rules[order]

    def class_of(origin):
        return next(r["source"] for r in rules if r["origin"] == origin)

    if class_of(matched["origin"]) == "untrusted":
        return "untrusted"
    # A response can combine origins and only the deciding one is recorded. A read recorded as
    # trusted had only trusted origins. Any other needs every covering rule to be trusted.
    others = [r for r in covering if r["origin"] != matched["origin"]]
    if body["classification"] == "trusted":
        others = [r for r in others if r["source"] == "trusted"]
    return "trusted" if all(class_of(r["origin"]) == "trusted" for r in others) else None


def classify(policy, body, aliases_usable):
    """The class the recorded policy gives a read, or None if the export does not settle it."""
    channel = body["channel"]
    need(channel in ("local_file", "http", "mcp_tool", "mcp_resource", "vendor_hook"), "an unknown source channel")
    if body["session_policy"] is False:
        return None
    if channel == "local_file" or (channel == "vendor_hook" and body["server"] is None):
        return "untrusted"
    # Every other class depends on a name, and aliases numbered by another policy name nothing here.
    if not aliases_usable:
        return None
    if channel == "http":
        if body["host"] is None:
            return None
        return "trusted" if body["host"] in policy["llm_hosts"] + policy["trusted_read_hosts"] else "untrusted"
    server, tool = policy["mcp_servers"].get(body["server"]), body["tool"]
    if server is None or (channel != "mcp_resource" and tool is None):
        return None
    rules = sorted(server["resource_rules"].values(), key=lambda r: r["order"])
    covering = [r for r in rules if (tool in r["tools"] if channel != "mcp_resource" else r["resources_read"])]
    if covering:
        # A hook runs before the tool, so no origin is known yet.
        return "untrusted" if channel == "vendor_hook" else by_origin(rules, covering, body)
    if channel != "mcp_resource" and tool in server["tools"]:
        return server["tools"][tool]["source"]
    if channel == "vendor_hook" and server["default_sink"] in ("external_write", "exec"):
        return "untrusted"
    return server["default_source"]


def check_reads(bundle, sessions):
    """Classify every recorded read again and sort it into match, mismatch or not compared."""
    policy = bundle["baseline_policy"]
    usable = bundle["trace"]["header"]["alias_policy_sha256"] == policy["policy_sha256"]
    out = {"total": 0, "matches": 0, "not_compared": 0, "mismatches": []}
    for e in bundle["events"]:
        body, start = e["event"], sessions[e["session"]].start
        if body["type"] != "source":
            continue
        out["total"] += 1
        if body["channel"] == "vendor_hook" and body["basis"] not in NO_CALL:
            out["attempted_via_vendor_hook"] = out.get("attempted_via_vendor_hook", 0) + 1
        was, now = body["classification"], classify(policy, body, usable)
        same_policy = start is not None and start["event"]["policy_sha256"] == policy["policy_sha256"]
        if not same_policy or was is None or now is None:
            out["not_compared"] += 1
        elif was == now:
            out["matches"] += 1
        else:
            out["mismatches"].append({"event_ref": f"evt:{e['seq']}", "expected": was, "actual": now})
    return out


def refs(seqs):
    return [f"evt:{n}" for n in seqs]


def same_evidence(row, reads):
    """A bundle lists the latest reads and how many there were. A read counts once for each of its marks."""
    return row.get("evidence") == refs(reads[-MAX_EVIDENCE:]) and row.get("evidence_total") == len(reads)


def same(a, b):
    """Equal as JSON. Python alone would accept `true` for 1."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def differing(shipped, own, where):
    """Name each recomputed field that the bundle states differently."""
    return [f"{where}.{key} differs from the value recomputed from the decisions" for key in own if not same(shipped.get(key), own[key])]


def tally(values):
    out = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def fraction(part, whole):
    return f"{part}/{whole} ({part * 100.0 / whole:.1f}%)" if whole else "0/0"


def verify_baseline(bundle, sessions):
    """Return each decision's own result and every disagreement with the bundle."""
    policy, problems, results = bundle["baseline_policy"], [], {}
    # Aliases numbered by another policy name no host or server of this one.
    usable = bundle["trace"]["header"]["alias_policy_sha256"] == policy["policy_sha256"]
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
            if body["surface"] == "http" and (body["host"] is None or not usable):
                llm = None
            verdict = evaluate_partly_known(policy, recorded["sink_kind"], bool(reads), llm)
            if verdict is None:
                reason = "incomplete_record"
                results[ref] = ("insufficient_evidence", reason, None)
        if not reason:
            server = policy["mcp_servers"].get(body["server"]) if usable else None
            configured = recorded["sink_kind"]
            if server and body["tool"] is not None:
                tool = server["tools"].get(body["tool"])
                configured = SINK_CLASS[tool["sink"] if tool else server["default_sink"]]
            same = verdict == (recorded["verdict"], recorded["rule"]) and configured == recorded["sink_kind"]
            results[ref] = ("match" if same else "mismatch", None, verdict)
        row = rows.get(ref, {})
        if not same_evidence(row, session.reads_before(e)):
            problems.append(f"{ref}: source evidence differs")
        outcome, why, verdict = results[ref]
        if (row.get("outcome"), row.get("reason")) != (outcome, why):
            problems.append(f"{ref}: this reader finds {outcome}, the bundle says otherwise")
        elif verdict and row["actual"] != {"verdict": verdict[0], "rule": verdict[1]}:
            problems.append(f"{ref}: replayed verdict differs")
    return results, problems + verify_summary(bundle, sessions, proposals, results)


def verify_summary(bundle, sessions, proposals, results):
    """Recompute every total of the trace and of the first check."""
    f, events = bundle["faithfulness"], bundle["events"]
    kinds = tally(e["event"]["type"] for e in events)
    outcomes = tally(r[0] for r in results.values())
    matches, mismatches = outcomes.get("match", 0), outcomes.get("mismatch", 0)
    reads = check_reads(bundle, sessions)
    misread = [r["event_ref"] for r in reads["mismatches"]]
    apart = [kinds.get(k, 0) for k in ("sink_proposal", "duplicate", "non_decision", "gap")]
    actions = {(e["session"], e["event"]["action"]) for e in proposals if e["event"]["action"]}
    seqs = [int(ref[4:]) for ref, r in results.items() if r[0] == "mismatch"] + [int(ref[4:]) for ref in misread]
    problems = differing(bundle["trace"], {
        "records": len(events),
        "decisions": apart[0],
        "duplicates": apart[1],
        "without_decision": apart[2],
        "gaps": apart[3],
        "source_and_state": len(events) - sum(apart),
        "sessions": len(sessions),
    }, "trace")
    problems += differing(f, {
        "status": "mismatch" if seqs else "faithful" if matches else "insufficient_evidence",
        "coverage": fraction(matches + mismatches, len(results)),
        "decisions_total": len(results),
        "decisions_compared": matches + mismatches,
        "matches": matches,
        "mismatches": mismatches,
        "mismatch_seqs": sorted(seqs),
        "insufficient_evidence": outcomes.get("insufficient_evidence", 0),
        "excluded_by_reason": tally(r[1] for r in results.values() if r[1]),
        "duplicate_holds": sum(e["event"]["duplicate_hold"] for e in proposals),
        "repeated_proposals": sum(bool(e["event"]["action"]) for e in proposals) - len(actions),
    }, "faithfulness")
    problems += differing(f["reads"], reads, "faithfulness.reads")
    c = bundle["comparison"]
    why = MISMATCHED if seqs else None if matches else NO_EVIDENCE
    if c["status"] == "compared" and why:
        problems.append("a candidate is compared although the recorded policy was not reproduced")
    elif c["status"] == "refused" and c["why"] != why:
        problems.append("the comparison is refused for another reason than the decisions give")
    return problems


def candidate_reads(session, raises, e, revision, unlinked=False):
    """The candidate's label and the reads behind it. `unlinked` is what a mark without a read counts as."""
    cleared = max((n for n, c in session.changes.items() if n <= revision and c["event"]["type"] == "taint_clear"), default=0)
    cleared_seq = session.changes[cleared]["seq"] if cleared else -1
    # Like TaintLock, keep a read once for each mark that names it.
    found = []
    for n in (n for n in session.changes if cleared < n <= revision):
        body = session.changes[n]["event"]
        if body["type"] == "taint_mark" and body["label"] == "untrusted":
            read = body["source_seq"]
            found.append((session.changes[n]["seq"], unlinked) if read is None else (read, raises[read]))
    for seq in session.unraised:
        if cleared_seq < seq < e["seq"] and seq not in session.marked:
            found.append((seq, raises[seq]))
    found = [(seq, r) for seq, r in found if r is not False]
    return (True if any(r for _, r in found) else None if found else False), sorted(seq for seq, _ in found)


def newly_refused_shell(bundle, session, body):
    """Whether only the candidate refuses this call because it is a shell call. None if the export does not say."""
    policy, start = bundle["baseline_policy"], session.start
    rules = [p["on_untrusted_read"]["shell_network_write"] for p in (policy, bundle["candidate_policy"])]
    if rules[0] == "deny" or rules[1] != "deny":
        return False
    if start is None or start["event"]["policy_sha256"] != policy["policy_sha256"]:
        return False
    # An MCP tool is no shell, and without an announcement no call was up for a decision.
    if body["channel"] != "vendor_hook" or body["server"] is not None or body["basis"] in NO_CALL:
        return False
    kind = body.get("hook_call")
    return None if kind is None else kind in ("shell", "skill_shell")


# What an export leaves open. The bundle's own answer is then taken as given.
UNSAID = object()


def mcp_sink(policy, body):
    """The sink kind a policy gives an MCP tool, or None if it does not have the server."""
    server, tool = policy["mcp_servers"].get(body["server"]), body["tool"]
    if server is None:
        return None
    if tool in server["tools"]:
        return SINK_CLASS[server["tools"][tool]["sink"]]
    # A tool the recorded policy does not name may be one that only this policy names.
    named = set(server["tools"]).union(*(r["tools"] for r in server["resource_rules"].values()))
    if not tool.startswith("tool:p") and not all(name.startswith("tool:p") for name in named):
        return UNSAID
    return SINK_CLASS[server["default_sink"]]


def newly_gates(bundle, session, raises, e):
    """What the candidate makes of a call that the recorded policy let through without a decision.

    False if it lets the call through too, else (verdict, whether a hook decides). The verdict is
    None if the call may be gated or not. UNSAID if this depends on a name the export leaves out.
    """
    body, baseline, candidate = e["event"], bundle["baseline_policy"], bundle["candidate_policy"]
    hook = body["channel"] == "vendor_hook"
    if hook and (body["basis"] in NO_CALL or body.get("hook_call") == "refused_mcp"):
        return False
    if not hook and body["channel"] != "mcp_tool" or body["server"] is None or body["tool"] is None:
        return False
    if bundle["trace"]["header"]["alias_policy_sha256"] != baseline["policy_sha256"]:
        return False
    recorded = session.start["event"]["policy_sha256"] if session.start else None
    if hook and recorded != baseline["policy_sha256"]:
        return False
    server, tool = baseline["mcp_servers"].get(body["server"]), body["tool"]
    if server is None:
        # In a session with another policy the names are not numbered by this one.
        return UNSAID if recorded not in (None, baseline["policy_sha256"]) else False
    if mcp_sink(baseline, body) != "local":
        return False
    if hook:
        # A hook admits only tools that the policy lists.
        if tool not in server["tools"]:
            return False
        if tool not in candidate["mcp_servers"].get(body["server"], {"tools": {}})["tools"]:
            return "deny", True
    kind = mcp_sink(candidate, body)
    if kind in ("local", UNSAID):
        return False if kind == "local" else UNSAID
    # A hook marks an untrusted tool before it decides. The proxy marks the response.
    own = classify(candidate, body, True) if hook else "trusted"
    # The settings of the servers differ here, so a mark that names no read settles nothing.
    revision = max((n for n, c in session.changes.items() if c["seq"] < e["seq"]), default=0)
    label, _ = candidate_reads(session, raises, e, revision, unlinked=None)
    if own == "untrusted" or label is True:
        untrusted = True
    elif own == "trusted" and label is False:
        return False
    else:
        untrusted = None
    verdict = evaluate_partly_known(candidate, kind, untrusted, False)
    return verdict and verdict[0], hook


def same_exported_sources(bundle):
    """Whether both policies are exported with the same hosts and MCP servers."""
    baseline, candidate = bundle["baseline_policy"], bundle["candidate_policy"]
    return all(same(baseline[key], candidate[key]) for key in ("llm_hosts", "trusted_read_hosts", "mcp_servers"))


def same_sources(bundle):
    """The same, also in the server commands, which are not exported. TaintLock 0.1.0 did not say so."""
    impact = bundle["comparison"].get("impact")
    return same_exported_sources(bundle) and not (impact and impact["changed_server_commands"])


def check_server_commands(bundle):
    """The servers whose command differs: each once, and only servers that both policies have."""
    if "impact" not in bundle["comparison"]:
        return []
    given = bundle["comparison"]["impact"].get("changed_server_commands")
    both = set(bundle["baseline_policy"]["mcp_servers"]) & set(bundle["candidate_policy"]["mcp_servers"])
    if isinstance(given, list) and len(set(given)) == len(given) and set(given) <= both:
        return []
    return ["comparison.impact.changed_server_commands does not list servers of both policies"]


def unclassified_raises(bundle, body, now):
    """Whether a read without a recorded class or mark taints under the candidate: False, or None if unknown.

    The recorded policy did not mark it, and why is not recorded. That carries over only if the
    candidate trusts the read or gives it the class that the recorded policy gives it.
    """
    if body["channel"] == "http" and body["method"] not in (None, "GET"):
        return False
    baseline = bundle["baseline_policy"]
    usable = bundle["trace"]["header"]["alias_policy_sha256"] == baseline["policy_sha256"]
    alike = now is not None and now == classify(baseline, body, usable)
    return False if now == "trusted" or alike else None


def check_raises(bundle, sessions):
    """Check whether each read taints under the candidate, given the class the bundle states for it."""
    rows, legacy = bundle["comparison"]["reads"], "impact" not in bundle["comparison"]
    baseline, alike, unchanged = bundle["baseline_policy"], same_exported_sources(bundle), same_sources(bundle)
    usable = bundle["trace"]["header"]["alias_policy_sha256"] == baseline["policy_sha256"]
    reads = [e for e in bundle["events"] if e["event"]["type"] == "source"]
    if [r["event_ref"] for r in rows] != refs(e["seq"] for e in reads):
        return ["the comparison does not list every read exactly once"]
    problems = []
    for e, row in zip(reads, rows):
        body, now, given = e["event"], row["candidate_class"], row["candidate_raises"]
        was = body["classification"]
        # Policies that are exported alike class every read alike, so here the class is not taken as given.
        if alike and now != classify(baseline, body, usable):
            problems.append(f"evt:{e['seq']}: the candidate's class of the read differs")
        if was is None and e["seq"] not in sessions[e["session"]].marked:
            ok = legacy or given is (False if unchanged else unclassified_raises(bundle, body, now))
        elif now is None:
            ok = given is None
        elif now == "trusted":
            ok = given is False
        elif was != "trusted":
            ok = given is (body["raised_state"] is not False)
        elif body["channel"] != "http":
            ok = given is True
        elif body["method"] is None:
            # Only GET responses taint. TaintLock 0.1.0 took a missing method for another one.
            ok = given is (False if legacy else None)
        else:
            ok = given is (body["method"] == "GET")
        if not ok or row["baseline_class"] != was:
            problems.append(f"evt:{e['seq']}: whether the read taints under the candidate differs")
    return problems


def legacy_notes(bundle, sessions):
    """Where an export of TaintLock 0.1.0 states as known what a current one leaves open or finds."""
    c = bundle["comparison"]
    if c["status"] != "compared" or "impact" in c:
        return []
    if same_sources(bundle):
        return []
    raises = {int(r["event_ref"][4:]): r["candidate_raises"] for r in c["reads"]}
    classes = {r["event_ref"]: r["candidate_class"] for r in c["reads"]}
    stopped = {r["event_ref"] for r in c["unrecorded_sink_calls"]}
    notes = []
    for e in bundle["events"]:
        body, session, ref = e["event"], sessions[e["session"]], f"evt:{e['seq']}"
        if body["type"] != "source":
            continue
        gate = newly_gates(bundle, session, raises, e)
        if gate is UNSAID:
            gate = False
        if body["channel"] == "mcp_tool":
            if gate and gate[0] is None and ref in stopped:
                notes.append(f"{ref}: the comparison takes this call as newly gated, but it only may be")
        elif gate:
            notes.append(f"{ref}: the candidate {'gates' if gate[0] else 'may gate'} this hooked call, and the comparison does not stop there")
        if classes[ref] == "trusted" or e["seq"] in session.marked:
            continue
        if body["classification"] is None:
            notes.append(f"{ref}: the class of this read was not recorded, and the comparison takes it as clean")
        elif body["classification"] == "trusted" and body["channel"] == "http" and body["method"] is None:
            notes.append(f"{ref}: the method of this read was not recorded, and the comparison takes it as clean")
    return notes


# The kind of uncertainty. Every other reason is evidence that is missing or ambiguous.
CAUSE = {
    "policy_hash_mismatch": "recorded_differently",
    "evaluator_version_mismatch": "recorded_differently",
    "not_a_policy_decision": "no_policy_decision",
    "dependent_on_divergent_path": "after_changed_decision",
    "dependent_on_unknown_decision": "after_unknown_decision",
    "possibly_gated_call": "after_possibly_gated_call",
}
STRICTNESS = ("allow", "prompt", "deny")


def evidence_gaps(events, given, reads, raises):
    """What the export leaves out about a decision with a known result."""
    gaps = set()
    if None in (given["sink_kind"], given["untrusted_read"], given["llm_host"]):
        gaps.add("candidate_input_unsettled")
    for seq in reads:
        read = events[seq]
        if read["type"] != "source":
            gaps.add("read_not_linked")
            continue
        no_method = read["channel"] == "http" and read["method"] is None
        if read["classification"] is None or read["basis"] is None or (no_method and raises[seq] is None):
            gaps.add("read_metadata_missing")
        if read["origin_status"] in ("missing", "invalid"):
            gaps.add("origin_not_reported")
        if raises[seq] is None:
            gaps.add("read_class_unsettled")
    return sorted(gaps)


def changed_inputs(bundle, body, given, was, now, reads_then):
    """Every input of the rules that differs for one changed decision, whether the candidate uses it or not."""
    kind, then = given["sink_kind"], body["recorded"]["sink_kind"]
    actions = [bundle[p]["on_untrusted_read"] for p in ("baseline_policy", "candidate_policy")]
    used = [SETTING[k] for k in (then, kind) if k in SETTING]
    found = {
        "sink_action_changed": any(actions[0][key] != actions[1][key] for key in used),
        "sink_class_changed": kind != then,
        "llm_host_list_changed": body["host"] is not None and given["llm_host"] != (was[1] == "tier0_llm_host"),
        "source_class_changed": given["untrusted_read"] is not None and given["untrusted_read"] != bool(reads_then),
    }
    return [reason for reason, applies in found.items() if applies]


def verify_impact(bundle, known, reasons, gated):
    """Recompute the summary of what the candidate means for people from the checked decisions."""
    impact = bundle["comparison"].get("impact")
    # Exports from before the summary existed do not have one.
    if impact is None:
        return []
    directions, reviews, partial, changed = [], [], [], []
    for k in known:
        was, now, body = k["was"], k["now"], k["body"]
        step = STRICTNESS.index(now[0]) - STRICTNESS.index(was[0])
        direction = "tightened" if step > 0 else "relaxed" if step < 0 else "unchanged"
        # Under `prompt` a hook asks nobody. An MCP decision does not say whether a hook made it, unless
        # it was approved or held, and only the shims name a shell command.
        review, mcp = "same", body["surface"] == "mcp"
        if step and was[0] == "prompt":
            reviewed = body["human"] in ("allowed_once", "cleared_and_allowed", "held")
            review = "removed_unconfirmed" if mcp and not reviewed else "removed"
        elif step and now[0] == "prompt":
            unnamed = body["surface"] == "shell" and body["command"] is None
            review = "added_unconfirmed" if mcp or unnamed else "added"
        directions.append(direction)
        reviews.append(review)
        if k["gaps"]:
            partial.append((k["seq"], {"event_ref": f"evt:{k['seq']}", "gaps": k["gaps"]}))
        if step:
            changed.append((k["seq"], {
                "event_ref": f"evt:{k['seq']}",
                "session": k["session"],
                "direction": direction,
                "change": f"{was[0]}->{now[0]}",
                "review": review,
                "baseline": {"verdict": was[0], "rule": was[1]},
                "candidate": {"verdict": now[0], "rule": now[1]},
                "human": body["human"],
                "reasons": k["reasons"],
                "evidence": {"status": "partial" if k["gaps"] else "complete", "gaps": k["gaps"]},
            }))
    calls = [
        {
            "event_ref": f"evt:{seq}", "verdict": verdict,
            "result": "possible" if verdict is None else "review_required" if verdict == "prompt" and not hook else "refused",
        }
        for seq, verdict, hook in sorted(gated, key=lambda g: g[0])
    ]
    would = tally(c["result"] for c in calls)
    asked = would.get("review_required", 0)
    was, now = (sum(k[side][0] == "prompt" for k in known) for side in ("was", "now"))
    net_change = reviews.count("added") + asked - reviews.count("removed")
    problems = [] if {c["verdict"] for c in calls} <= {"prompt", "deny", None} else ["a newly gated call has an impossible verdict"]
    return problems + differing(impact, {
        "unchanged": directions.count("unchanged"),
        "tightened": directions.count("tightened"),
        "relaxed": directions.count("relaxed"),
        "uncertain": len(reasons),
        "uncertain_by_cause": tally(CAUSE.get(r, "evidence_incomplete") for r in reasons),
        "human_review": {
            "baseline": was,
            "candidate": now,
            "delta": now - was,
            "added": reviews.count("added"),
            "added_unconfirmed": reviews.count("added_unconfirmed"),
            "removed": reviews.count("removed"),
            "removed_unconfirmed": reviews.count("removed_unconfirmed"),
            "newly_gated": asked,
            "net_change": net_change,
            "net_change_min": net_change - reviews.count("removed_unconfirmed"),
            "net_change_max": net_change + reviews.count("added_unconfirmed"),
        },
        "newly_gated_calls": {
            "total": len(calls),
            "confirmed": len(calls) - would.get("possible", 0),
            "possible": would.get("possible", 0),
            "review_required": asked,
            "refused": would.get("refused", 0),
            "refused_without_review": sum(c["verdict"] == "prompt" for c in calls) - asked,
            "calls": calls,
        },
        "evidence": {
            "complete": len(known) - len(partial),
            "partial": len(partial),
            "partial_decisions": [row for _, row in sorted(partial, key=lambda p: p[0])],
        },
        "changed_decisions": [row for _, row in sorted(changed, key=lambda c: c[0])],
        # Only the exporter sees the commands. `check_server_commands` has checked the form.
        "changed_server_commands": impact["changed_server_commands"],
    }, "comparison.impact") + (["comparison.impact has unknown fields"] if set(impact) != set(IMPACT.split()) else [])


def verify_comparison(bundle, sessions, baseline):
    """Recompute candidate verdicts, where evidence ends, and every total."""
    c, policy, problems = bundle["comparison"], bundle["candidate_policy"], []
    if c["status"] != "compared":
        return problems
    rows = {r["event_ref"]: r for r in c["decisions"]}
    if len(rows) != len(c["decisions"]) or list(rows) != list(baseline):
        problems.append("the comparison does not list every recorded decision exactly once")
        return problems
    problems += check_server_commands(bundle) or check_raises(bundle, sessions)
    if problems:
        return problems
    raises = {int(r["event_ref"][4:]): r["candidate_raises"] for r in c["reads"]}
    legacy = "impact" not in c
    # What a mark without a read may count as. It stands only if no source setting differs. An export of
    # 0.1.0 does not say so for the commands, so there the decisions must all fit the same answer.
    stands = [True] if same_sources(bundle) else [None]
    if legacy and same_exported_sources(bundle):
        stands = [True, None]
    calls = {r["event_ref"] for r in c["unrecorded_sink_calls"]}
    stated = {} if legacy else {r["event_ref"]: r["verdict"] for r in c["impact"]["newly_gated_calls"]["calls"]}
    undetermined = []
    divergences, statuses, reasons, changes, firm = [], [], [], [], []
    bodies = {e["seq"]: e["event"] for e in bundle["events"]}
    known, gated = [], []
    for name, session in sessions.items():
        # Why the recorded events stopped applying: a changed or an unknown decision.
        ended = None
        for e in session.events:
            ref, body = f"evt:{e['seq']}", e["event"]
            applies = body["type"] == "source" and not ended
            shell = applies and newly_refused_shell(bundle, session, body)
            gate = ("deny", True) if shell else applies and shell is False and newly_gates(bundle, session, raises, e)
            if gate is UNSAID:
                gate = (stated.get(ref), False) if ref in calls or ref in stated else False
            elif legacy and gate and gate[1] and not shell:
                # TaintLock 0.1.0 did not look at these. `legacy_notes` names them.
                gate = False
            # It also counted a call that may be gated as one that is.
            firmly = bool(gate) and (gate[0] is not None or legacy)
            if (ref in calls) != firmly:
                problems.append(f"{ref}: an unrecorded sink call is {'out of place' if ref in calls else 'missing'}")
            if gate:
                gated.append((e["seq"], *gate))
            if shell is None or (gate and not firmly):
                ended = "hook_call_not_recorded" if shell is None else "possibly_gated_call"
                undetermined.append((e["seq"], {"event_ref": ref, "session": name, "reason": ended}))
            elif gate:
                divergences.append((e["seq"], {"event_ref": ref, "session": name, "kind": "unrecorded_sink_call"}))
                ended = "dependent_on_divergent_path"
            if body["type"] != "sink_proposal":
                continue
            row, (outcome, excluded, was) = rows[ref], baseline[ref]
            basis = "truncated" if ended else "recorded_prefix"
            if row["basis"] != basis:
                problems.append(f"{ref}: should be labelled {basis}")
            status, now, reason = "unknown", None, ended or excluded
            if outcome == "mismatch":
                reason = reason or "not reproduced"
            if not reason:
                if "candidate_input" not in row:
                    # The rest of the bundle follows from where it stopped, so nothing more is checked.
                    return problems + [f"{ref}: the bundle gives up on a decision that this reader can check"]
                given = row["candidate_input"]
                now = evaluate_partly_known(policy, given["sink_kind"], given["untrusted_read"], given["llm_host"])
                found = [(u, *candidate_reads(session, raises, e, body["recorded"]["state_seq"], u)) for u in stands]
                fits = [u for u, label, _ in found if label is given["untrusted_read"]]
                # The answer changes the label only, never which reads are listed.
                if not fits or not same_evidence(given, found[0][2]):
                    problems.append(f"{ref}: candidate source evidence differs")
                stands = fits or stands
                if now:
                    status = "unchanged" if now[0] == was[0] else "changed"
                    revision = body["recorded"]["state_seq"]
                    reads_then = session.reads_at(revision)
                    # The marks without a read are in the first list under any policy.
                    reads = set(reads_then) | set(candidate_reads(session, raises, e, revision)[1])
                    known.append({
                        "seq": e["seq"], "session": name, "body": body, "was": was, "now": now,
                        "gaps": evidence_gaps(bodies, given, reads, raises),
                        "reasons": changed_inputs(bundle, body, given, was, now, reads_then),
                    })
                    firm.append((was[0], now[0]))
                else:
                    reason = "candidate_input_not_recorded"
            expected = now and {"verdict": now[0], "rule": now[1]}
            if not same(row.get("candidate"), expected):
                problems.append(f"{ref}: candidate verdict differs")
            if now and not same(row["baseline"], {"verdict": was[0], "rule": was[1]}):
                problems.append(f"{ref}: recorded policy's verdict differs")
            if row["status"] != status or row.get("reason") != (reason if status == "unknown" else None):
                problems.append(f"{ref}: this reader finds {status}, the bundle says otherwise")
            statuses.append(status)
            if status == "changed":
                # Whatever a person answered, the other policy would not have asked the same
                # question at this point. Nothing after it is known.
                change = f"{was[0]}->{now[0]}"
                changes.append(change)
                divergences.append((e["seq"], {
                    "event_ref": ref, "session": name, "kind": "decision", "change": change, "basis": basis,
                }))
                ended = "dependent_on_divergent_path"
            elif status == "unknown":
                reasons.append(reason)
                if reason != "not_a_policy_decision":
                    ended = ended or "dependent_on_unknown_decision"
    ordered, unsettled = ([d for _, d in sorted(found, key=lambda d: d[0])] for found in (divergences, undetermined))
    if not same(c.get("undetermined_calls", []), unsettled):
        problems.append("the calls that the candidate may gate differ")
    counts = tally(statuses)
    verdicts = {}
    for label, verdict in (("permitted", "allow"), ("review_required", "prompt"), ("refused", "deny")):
        then, after = (sum(pair[i] == verdict for pair in firm) for i in (0, 1))
        verdicts[label] = {"baseline": then, "candidate": after, "delta": after - then}
    return problems + differing(c, {
        "estimate_label": HYPOTHETICAL,
        "decisions_total": len(statuses),
        # Each decision is in exactly one of these. No estimate is made past a divergence.
        "counts": {k: counts.get(k, 0) for k in ("changed", "unchanged", "hypothetical", "unknown")},
        "changes": tally(changes),
        "unknown_by_reason": tally(reasons),
        "verdicts": {"recorded_prefix": verdicts},
        "first_divergence": ordered[0] if ordered else None,
        "first_divergence_by_session": ordered,
        "changed_settings": changed_settings(bundle["baseline_policy"], policy, c["decisions"]),
    }, "comparison") + verify_impact(bundle, known, reasons, gated)


def changed_settings(baseline, candidate, decisions):
    def leaves(at, value, out):
        if isinstance(value, dict):
            for k, v in value.items():
                leaves(f"{at}.{k}", v, out)
        else:
            out[at] = value

    was, now = {}, {}
    for policy, out in ((baseline, was), (candidate, now)):
        leaves("taint.on_untrusted_read", policy["on_untrusted_read"], out)
        leaves("egress.llm_hosts", policy["llm_hosts"], out)
        leaves("taint.trusted_read_hosts", policy["trusted_read_hosts"], out)
        leaves("mcp_servers", policy["mcp_servers"], out)
    return [
        {
            "setting": key, "baseline": was.get(key), "candidate": now.get(key),
            "supporting_events": [
                r["event_ref"] for r in decisions
                if any(key == s or (s.endswith(".") and key.startswith(s)) for s in r.get("settings", []))
            ],
        }
        for key in sorted(set(was) | set(now)) if not same(was.get(key), now.get(key))
    ]


# --- output --------------------------------------------------------------------------------------


def describe(source):
    body = source["event"]
    if body["type"] != "source":
        return "a reported read with no source record"
    where = body["tool"] or body["server"] or body["host"] or body["channel"]
    why = body["rule"] or body["basis"] or "basis not recorded"
    return f"{where} read as {body['classification'] or 'unknown'} ({why})"


def show(bundle, baseline, notes):
    """Print a bundle whose every result and total has been confirmed."""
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
                now = r["candidate"]
                print(f"  candidate: {r['status'].upper()}, {now['verdict']} by rule {now['rule']}")
    print()
    if c["status"] == "compared":
        for s in c["changed_settings"]:
            print(f"Changed setting {s['setting']}: {json.dumps(s['baseline'])} -> {json.dumps(s['candidate'])}")
        for server in c.get("impact", {}).get("changed_server_commands", []):
            print(f"Changed setting: the command of {server}, which the export does not show")
        first = (c["first_divergence"] or {}).get("event_ref", "none")
        n = c["counts"]
        print(f"First divergence: {first} ({HYPOTHETICAL})")
        for call in c.get("undetermined_calls", []):
            why = "may gate it" if call["reason"] == "possibly_gated_call" else "refuses it if it was a shell call"
            print(f"UNKNOWN from {call['event_ref']} on in {call['session']}: the candidate {why}, and the trace does not settle that")
        print(
            f"Of {c['decisions_total']} decisions: changed {n['changed']}, unchanged {n['unchanged']}, "
            f"hypothetical {n['hypothetical']}, unknown {n['unknown']}"
        )
        if "impact" in c:
            i, h, g = c["impact"], c["impact"]["human_review"], c["impact"]["newly_gated_calls"]
            sure = h["net_change_min"] == h["net_change_max"]
            within = "" if sure else f" confirmed ({h['net_change_min']:+d} to {h['net_change_max']:+d} with the unconfirmed ones)"
            print(
                f"Impact: tightened {i['tightened']}, relaxed {i['relaxed']}, uncertain {i['uncertain']}; "
                f"human review net change {h['net_change']:+d}{within}; "
                f"known results with partial evidence {i['evidence']['partial']}"
            )
            if g["total"]:
                print(
                    f"Calls without a decision: {g['confirmed']} newly gated (need a person {g['review_required']}, "
                    f"refused {g['refused']}, of these by a hook under `prompt` {g['refused_without_review']}), "
                    f"{g['possible']} possibly gated"
                )
        for note in notes:
            print(f"NOTE older export, {note}")
    elif c["status"] == "refused":
        print(f"No comparison: {c['why']}")
    print("Independent check: agrees with the bundle")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("file")
    parser.add_argument("--check-redaction", action="store_true", help="only look for values that are not redacted")
    args = parser.parse_args()
    try:
        data, is_trace = load(args.file)
        problems = list(redaction_problems(data))
        if args.check_redaction:
            return report(problems)
        need(not is_trace, "a JSONL trace; only bundles can be inspected (use --check-redaction)")
        # Also keeps untrusted text off the terminal.
        need(not problems, "values that are not redacted; run --check-redaction")
        check_format(data)
        # TaintLock 0.1.0 wrote no impact summary and knew less about what a trace leaves open.
        legacy = data["comparison"]["status"] == "compared" and "impact" not in data["comparison"]
        sessions = {}
        for e in data["events"]:
            sessions.setdefault(e["session"], Session(legacy)).add(e)
        baseline, problems = verify_baseline(data, sessions)
        problems += verify_comparison(data, sessions, baseline)
        if problems:
            print("integrity mismatch: the bundle disagrees with its own events; its results are not shown", file=sys.stderr)
            for p in problems[:50]:
                print(f"DISAGREES: {p}", file=sys.stderr)
            return 3
        show(data, baseline, legacy_notes(data, sessions))
        return 0
    except OSError:
        print("cannot read the file", file=sys.stderr)
    except FormatError as err:
        print(f"not a valid export: {err}", file=sys.stderr)
    except (KeyError, TypeError, AttributeError, ValueError, IndexError, RecursionError):
        print("not a valid export: fields have unexpected values", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
