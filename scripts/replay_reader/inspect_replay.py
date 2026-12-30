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
import contextlib
import io
import itertools
import json
import os
import re
import sys

# Isolated mode (-I) leaves this directory out. It goes last, so nothing here can replace a
# standard module, and no bytecode is written next to the script.
sys.dont_write_bytecode = True
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from check_redaction import (  # noqa: E402
    BUNDLE, EVALUATOR, HOOK_CALLS, HYPOTHETICAL, LABEL, LIMITATIONS, RULES, SETTING, FormatError, load, need,
    redaction_problems, report,
)

SCHEMA = 1
MAX_EVIDENCE = 8
# Ways tried in which servers may share the names of tools. See `resolutions`.
MAX_RESOLUTIONS = 1000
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


# Python takes `True` for 1, so the types are compared too, everywhere in this file.


def is_bool(v):
    return type(v) is bool


def is_count(v):
    return type(v) is int and 0 <= v < 1 << 64


def word(words):
    known = words.split()
    return lambda v: type(v) is str and v in known


def alias(pattern):
    return lambda v: type(v) is str and re.fullmatch(pattern, v) is not None


def maybe(check):
    return lambda v: v is None or check(v)


def names(kind, origins="px"):
    """An alias of this kind. `p` numbers the recorded policy, `x` the trace and `c` the candidate."""
    if kind in ("tool", "rule"):
        others = "".join(o for o in origins if o != "p")
        fresh = f"|[{others}][0-9]{{1,9}}" if others else ""
        return alias(rf"{kind}:(?:p[0-9]{{1,9}}\.[0-9]{{1,9}}{fresh})")
    return alias(rf"{kind}:[{origins}][0-9]{{1,9}}")


SHA256, SESSION, TASK, ACTION = alias("[0-9a-f]{64}"), alias("session:[0-9]{1,9}"), alias("task:[0-9]{1,9}"), alias("act:[0-9]{1,9}")
CLASS, VERDICT = word("trusted untrusted"), word("allow prompt deny")
METHOD = word("GET POST PUT PATCH DELETE HEAD OPTIONS")
REASON = word(
    "pre_human_verdict_ambiguous missing_replay_fields incomplete_record not_a_policy_decision "
    "evaluation_record_missing session_start_missing state_unknown_after_gap policy_unknown policy_hash_mismatch "
    "evaluator_version_mismatch candidate_input_not_recorded dependent_on_divergent_path "
    "dependent_on_unknown_decision hook_call_not_recorded possibly_gated_call"
)
HEADER = {
    "type": word("header"), "replay_schema_version": lambda v: type(v) is int and v == SCHEMA,
    "source_format": word("audit_jsonl fixture"), "chain_verified": is_bool, "records": is_count,
    "alias_policy_sha256": maybe(SHA256), "fixture": lambda v: check_fields(v, FIXTURE, "the fixture"),
}
FIXTURE = {"family": word("F1 F2 F3 F4 F5 F6 F7 F8"), "seed": is_count, "split": word("dev holdout")}
RECORDED = {
    "verdict": maybe(VERDICT), "rule": maybe(word(" ".join(RULES) + " unrecognized")),
    "sink_kind": maybe(word(" ".join(SETTING) + " local")), "state_seq": maybe(is_count),
}
# The fields of each event type and what each may hold.
EVENT_FIELDS = {
    "session_start": {"policy_sha256": maybe(SHA256), "evaluator_version": maybe(word(f"{EVALUATOR} unrecognized"))},
    "session_end": {},
    "session_interrupted": {},
    "source": {
        "channel": word("local_file http mcp_tool mcp_resource vendor_hook"),
        "host": maybe(names("host")), "server": maybe(names("srv")), "tool": maybe(names("tool")),
        "method": maybe(METHOD), "classification": maybe(CLASS),
        "basis": maybe(word(
            "tool_policy server_default resource_rule missing_metadata_default host_allowlist host_default "
            "conservative_pretool orphan_completion resumed_context"
        )),
        "rule": maybe(names("rule")), "origin_status": maybe(word("matched missing invalid unmatched")),
        "raised_state": maybe(is_bool), "session_policy": maybe(is_bool), "hook_call": word(HOOK_CALLS),
    },
    "taint_mark": {"label": word("untrusted sensitive"), "state_seq": maybe(is_count), "source_seq": maybe(is_count)},
    "taint_clear": {"by": word("human admin"), "state_seq": maybe(is_count), "action": maybe(ACTION)},
    "sink_proposal": {
        "surface": word("http mcp shell sandbox supervisor"), "action": maybe(ACTION),
        "host": maybe(names("host")), "server": maybe(names("srv")), "tool": maybe(names("tool")),
        "command": maybe(word("git gh ssh")), "method": maybe(METHOD),
        "recorded": lambda v: check_fields(v, RECORDED, "a recorded verdict"),
        "inferred_verdict": maybe(VERDICT), "evidence_gap": maybe(REASON), "duplicate_hold": is_bool,
        "human": word("not_consulted allowed_once cleared_and_allowed not_approved held unknown"),
        "effect": word("not_recorded pending_record local_receipt_verified"),
    },
    "duplicate": {"of": is_count, "kind": word("mcp_proxy_read_copy mcp_proxy_denial_copy")},
    "non_decision": {},
    "gap": {"reason": word("unrecognized_event records_missing")},
}


def check_keys(value, keys, what, optional=()):
    need(isinstance(value, dict), f"{what} is not an object")
    keys = keys.split() if isinstance(keys, str) else keys
    need(set(value) - set(optional) == set(keys) - set(optional), f"{what} has missing or unknown fields")


def check_fields(value, checks, what, optional=()):
    check_keys(value, checks, what, optional)
    for key, v in value.items():
        need(checks[key](v), f"{what} has an unexpected value in {key}")
    return True


def check_policy(policy, origins, what):
    def aliases(kind):
        return lambda v: type(v) is list and all(map(names(kind, origins), v)) and v == sorted(v)

    def table(kind, checks):
        named = names(kind, origins)
        return lambda v: type(v) is dict and all(named(k) and check_fields(entry, checks, what) for k, entry in v.items())

    sink = word(" ".join(SINK_CLASS))
    server = {
        "default_source": CLASS, "default_sink": sink, "tools": table("tool", {"source": CLASS, "sink": sink}),
        "resource_rules": table("rule", {
            "order": is_count, "source": CLASS, "origin": names("origin", "xc"), "tools": aliases("tool"), "resources_read": is_bool,
        }),
    }
    check_fields(policy, {
        "policy_sha256": SHA256,
        "on_untrusted_read": lambda v: check_fields(v, dict.fromkeys(SETTING.values(), word("prompt deny")), what),
        "llm_hosts": aliases("host"), "trusted_read_hosts": aliases("host"), "mcp_servers": table("srv", server),
    }, what)
    for s in policy["mcp_servers"].values():
        orders = sorted(r["order"] for r in s["resource_rules"].values())
        need(orders == list(range(len(orders))), f"{what} has resource rules out of order")


def check_event(e, seen, started):
    """An event may refer only to an earlier one of the right type in its session."""
    body = e["event"]
    kind = body.get("type") if isinstance(body, dict) else None
    need(type(kind) is str and kind in EVENT_FIELDS, "an unknown event type")
    checks = {"type": word(kind), **EVENT_FIELDS[kind]}
    check_fields(body, checks, f"a {kind} event", optional=("hook_call",) if kind == "source" else ())
    need("hook_call" not in body or body["channel"] == "vendor_hook", "a kind of hooked call on another channel")
    if kind == "session_start":
        need(e["session"] not in started, "a second start of a session")
        started.add(e["session"])
    if kind == "taint_mark" and body["source_seq"] is not None:
        need(seen.get(body["source_seq"]) == (e["session"], "source"), "a mark of a read that is not there")
    if kind == "duplicate":
        need(seen.get(body["of"]) in ((e["session"], "source"), (e["session"], "sink_proposal")), "a copy of a record that is not there")
    seen[e["seq"]] = (e["session"], kind)


def check_format(bundle):
    version = bundle.get("replay_schema_version")
    need(type(version) is int and version == SCHEMA, "an unsupported replay_schema_version")
    check_keys(bundle, BUNDLE, "the bundle")
    need(bundle["report"] == "taintlock.replay", "another report type")
    need(bundle["authority"] == "none", "a claim of authority")
    need(bundle["evaluator_version"] == EVALUATOR, "an unknown evaluator version")
    need(bundle["label"] == LABEL and bundle["limitations"] == LIMITATIONS, "another label or other limitations")
    check_keys(bundle["trace"], TRACE, "the trace summary")
    check_fields(bundle["trace"]["header"], HEADER, "the trace header", optional=("fixture",))
    check_keys(bundle["faithfulness"], FAITHFULNESS, "the faithfulness result")
    check_keys(bundle["faithfulness"]["reads"], "total matches not_compared mismatches", "the read summary", optional=("attempted_via_vendor_hook",))
    need(isinstance(bundle["comparison"], dict), "the comparison is not an object")
    status = bundle["comparison"].get("status")
    need(status in ("not_requested", "refused", "compared"), "an unknown comparison status")
    keys = {"not_requested": "status", "refused": "status why", "compared": COMPARISON}[status]
    check_keys(bundle["comparison"], keys, "the comparison", optional=("undetermined_calls", "impact") if status == "compared" else ())
    # An export without a summary is an older one. An empty summary is neither.
    need(isinstance(bundle["comparison"].get("impact", {}), dict), "an impact summary that is not an object")
    need((status == "compared") == (bundle["candidate_policy"] is not None), "a candidate policy that was not compared")
    check_policy(bundle["baseline_policy"], "p", "the recorded policy")
    if status == "compared":
        check_policy(bundle["candidate_policy"], "pxc", "the candidate policy")
    events = bundle["events"]
    need(isinstance(events, list), "no event list")
    need(bundle["trace"]["header"]["records"] == len(events), "a wrong event count")
    last, seen, started = -1, {}, set()
    for e in events:
        check_fields(e, {"seq": is_count, "session": SESSION, "event": lambda v: True, "task": TASK}, "an event", optional=("task",))
        need(e["seq"] > last, "events out of order")
        last = e["seq"]
        check_event(e, seen, started)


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

    @staticmethod
    def labels(changes):
        """The untrusted reads since the last clear, and whether a sensitive one was marked since then."""
        reads, sensitive = [], False
        for change in changes:
            body = change["event"]
            if body["type"] == "taint_clear":
                reads, sensitive = [], False
            elif body["type"] == "taint_mark" and body["label"] == "untrusted":
                reads.append(change["seq"] if body["source_seq"] is None else body["source_seq"])
            elif body["type"] == "taint_mark":
                sensitive = True
        return reads, sensitive

    def labels_at(self, revision):
        """The labels at a revision, or None if a state change is missing."""
        if self.conflict or any(n not in self.changes for n in range(1, revision + 1)) or 0 in self.changes:
            return None
        return self.labels(self.changes[n] for n in range(1, revision + 1))

    def labels_before(self, e):
        """The same at a decision. Without usable revisions TaintLock goes by the order of the records."""
        revision = e["event"]["recorded"]["state_seq"]
        exact = None if revision is None else self.labels_at(revision)
        return exact or self.labels(change for change in self.events if change["seq"] < e["seq"])

    def foreign(self, policy_sha256):
        """Whether it was recorded with another policy, so that its names are not numbered by this one."""
        return self.start is not None and self.start["event"]["policy_sha256"] not in (None, policy_sha256)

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
        if self.labels_at(recorded["state_seq"]) is None:
            return "state_unknown_after_gap"
        return None


def by_origin(before, rules, covers, body):
    """The class the resource rules give. A record names the rule that matched, not the origin itself.

    `before` are the rules of the recorded policy, in order. The answer is known only while `rules` cover
    the same origins.
    """
    if body["origin_status"] is None or before is None:
        return None
    if body["origin_status"] in ("missing", "invalid"):
        return "untrusted"
    if {r["origin"] for r in rules if covers(r)} != {r["origin"] for r in before if covers(r)}:
        return None
    if body["origin_status"] == "unmatched":
        return "untrusted"
    rule = body["rule"]
    if rule is None or not rule.startswith("rule:p"):
        return None
    order = int(rule.partition(".")[2])
    if order >= len(before):
        return None
    matched = before[order]

    def class_of(origin):
        return next((r["source"] for r in rules if r["origin"] == origin), None)

    if class_of(matched["origin"]) != "trusted":
        return class_of(matched["origin"])
    # A response can combine origins and only the deciding one is recorded. A read recorded as
    # trusted had only trusted origins. Any other needs every covering rule to be trusted.
    others = [r for r in before if covers(r) and r["origin"] != matched["origin"]]
    if body["classification"] == "trusted":
        others = [r for r in others if r["source"] == "trusted"]
    return "trusted" if all(class_of(r["origin"]) == "trusted" for r in others) else None


def rules_of(server):
    return sorted(server["resource_rules"].values(), key=lambda r: r["order"])


def tools_of(server):
    """Every tool that a policy names for a server."""
    return set(server["tools"]).union(*(r["tools"] for r in server["resource_rules"].values()))


def all_tools(policy):
    return set().union(*map(tools_of, policy["mcp_servers"].values()))


def policy_alias(alias):
    """The alias as the exported policies write it. TaintLock reads the numbers of a `p` alias, so `srv:p01` is
    `srv:p1`. Every other alias, also of a session, task or action, is only text."""
    return re.sub("(?<![0-9])0+(?=[0-9])", "", alias) if alias is not None and ":p" in alias else alias


def resolutions(bundle):
    """Give each read and decision the `names` to look up in the policies. The aliases as recorded stay as they are.

    TaintLock resolves a tool alias to a name, then looks for that name in the server of the event. If the
    alias numbers a tool of another server, the export does not say whether both have a tool of that name.
    So this sets the names once for each possible answer, first for none, and the caller tries them.
    """
    baseline, candidate = bundle["baseline_policy"], bundle["candidate_policy"]
    usable = bundle["trace"]["header"]["alias_policy_sha256"] == baseline["policy_sha256"]
    bodies = [e["event"] for e in bundle["events"] if "server" in e["event"]]
    for body in bodies:
        body["names"] = {key: policy_alias(body[key]) for key in ("host", "server", "tool")}
    pairs = {(body["names"]["server"], body["names"]["tool"]) for body in bodies}
    servers = baseline["mcp_servers"]
    elsewhere = sorted(
        (server, tool) for server, tool in pairs
        if usable and server in servers and tool in all_tools(baseline) and not tool.startswith(f"tool:{server[4:]}.")
    )
    options = []
    for server, _ in elsewhere:
        here = [p["mcp_servers"][server] for p in (baseline, candidate) if p and server in p["mcp_servers"]]
        options.append([None, *sorted(set().union(*map(tools_of, here)))])
    for choice in itertools.islice(itertools.product(*options), MAX_RESOLUTIONS):
        shared = {pair: tool for pair, tool in zip(elsewhere, choice) if tool}
        for body in bodies:
            names = body["names"]
            names["tool"] = policy_alias(body["tool"])
            names["tool"] = shared.get((names["server"], names["tool"]), names["tool"])
        yield


def classify(policy, body, aliases_usable, baseline):
    """The class a policy gives a read, or None if the export does not settle it."""
    channel = body["channel"]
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
        return "trusted" if body["names"]["host"] in policy["llm_hosts"] + policy["trusted_read_hosts"] else "untrusted"
    server, tool = policy["mcp_servers"].get(body["names"]["server"]), body["names"]["tool"]
    if server is None or (channel != "mcp_resource" and tool is None):
        return None

    def covers(rule):
        return rule["resources_read"] if channel == "mcp_resource" else tool in rule["tools"]

    rules = rules_of(server)
    if any(covers(r) for r in rules):
        # A hook runs before the tool, so no origin is known yet.
        if channel == "vendor_hook":
            return "untrusted"
        before = baseline["mcp_servers"].get(body["names"]["server"])
        return by_origin(before and rules_of(before), rules, covers, body)
    if channel != "mcp_resource" and tool in server["tools"]:
        return server["tools"][tool]["source"]
    if channel == "vendor_hook" and server["default_sink"] in ("external_write", "exec"):
        return "untrusted"
    return server["default_source"]


def candidate_classes(bundle, session, body):
    """Every class the candidate may give a read. More than one only if a name it depends on is left out."""
    baseline, candidate = bundle["baseline_policy"], bundle["candidate_policy"]
    usable = bundle["trace"]["header"]["alias_policy_sha256"] == baseline["policy_sha256"]
    now = classify(candidate, body, usable, baseline)
    channel = body["channel"]
    named = channel != "local_file" and (channel == "http" or body["server"] is not None)
    if not usable or not named or body["session_policy"] is False:
        return [now]
    if session.foreign(baseline["policy_sha256"]):
        return [None, "trusted", "untrusted"]
    if channel == "http":
        known = baseline["llm_hosts"] + baseline["trusted_read_hosts"]
        listed = candidate["llm_hosts"] + candidate["trusted_read_hosts"]
        # A host that only the candidate lists may be the unnamed one of the trace.
        open_ = body["names"]["host"] not in known + listed and not set(listed) <= set(known)
    else:
        open_ = channel != "mcp_resource" and tool_unnamed(candidate, baseline, body)
    return [now, None] if open_ else [now]


def tool_unnamed(policy, baseline, body):
    """Whether a tool may be one that only this policy names, for a server of this policy."""
    server, tool = policy["mcp_servers"].get(body["names"]["server"]), body["names"]["tool"]
    if server is None or tool is None or tool in all_tools(baseline) | all_tools(policy):
        return False
    before = baseline["mcp_servers"].get(body["names"]["server"])
    return not tools_of(server) <= (tools_of(before) if before else set())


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
        was, now = body["classification"], classify(policy, body, usable, policy)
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


def latest(reads):
    """A bundle lists the latest reads and how many there were. A read counts once for each of its marks."""
    return {"evidence": refs(reads[-MAX_EVIDENCE:]), "evidence_total": len(reads)}


def same(a, b):
    """Equal as JSON. Python alone would accept `true` for 1."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def one_of(value, options):
    return any(same(value, o) for o in options)


def result(verdict):
    return verdict and {"verdict": verdict[0], "rule": verdict[1]}


def differing(shipped, own, where):
    """Name each recomputed field that the bundle states differently."""
    return [f"{where}.{key} differs from the value recomputed from the decisions" for key in own if key not in shipped or not same(shipped[key], own[key])]


def check_row(ref, row, own, says):
    """Compare a whole row. A field that is null is not the same as one that is missing."""
    keys = [*own, *(key for key in row if key not in own)]
    wrong = [key for key in keys if key not in row or key not in own or not same(row[key], own[key])]
    return list(dict.fromkeys(f"{ref}: {says.get(key, f'{key} differs')}" for key in wrong))


def tally(values):
    out = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def fraction(part, whole):
    return f"{part}/{whole} ({part * 100.0 / whole:.1f}%)" if whole else "0/0"


def replayed(policy, session, body, usable, untrusted):
    """Every verdict the recorded policy may give a decision, and the sink kind it gives the tool.

    More than one verdict only for a session with another policy, whose names the export leaves out.
    """
    kind, configured = body["recorded"]["sink_kind"], None
    if body["server"] is not None and body["tool"] is not None and usable:
        configured = mcp_sink(policy, policy, body)
    kinds = [kind or configured or {"http": "external_http_write", "shell": "shell_network_write"}.get(body["surface"])]
    llm = [body["names"]["host"] in policy["llm_hosts"]]
    if body["surface"] != "http":
        llm = [False]
    elif body["host"] is None or not usable:
        llm = [None]
    if usable and session.foreign(policy["policy_sha256"]):
        if body["surface"] == "http" and body["host"] is not None and not body["host"].startswith("host:p"):
            llm = [False, True]
        if kind is None and body["server"] is not None and not body["server"].startswith("srv:p"):
            kinds += SINK_CLASS.values()
    return [evaluate_partly_known(policy, k, untrusted, h) for k in kinds for h in llm], configured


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
        row = rows.get(ref, {})
        reads, sensitive = session.labels_before(e)
        verdicts, configured = replayed(policy, session, body, usable, bool(reads))
        verdict = next((v for v in verdicts if same(row.get("actual"), result(v))), verdicts[0])
        if verdict is None:
            reason = reason or "incomplete_record"
        if reason:
            outcome = "insufficient_evidence"
        else:
            agrees = verdict == (recorded["verdict"], recorded["rule"]) and configured in (None, recorded["sink_kind"])
            outcome = "match" if agrees else "mismatch"
        results[ref] = (outcome, reason, None if reason else verdict)
        # An excluded decision also says what replay would give, and whether that fits.
        seen = recorded["verdict"] or body["inferred_verdict"]
        differs = f"this reader finds {outcome}, the bundle says otherwise"
        problems += check_row(ref, row, {
            "event_ref": ref,
            "session": e["session"],
            "task": e.get("task"),
            "outcome": outcome,
            "reason": reason,
            "sink_kind": recorded["sink_kind"],
            "expected": {"verdict": recorded["verdict"], "rule": recorded["rule"]},
            "actual": result(verdict),
            "inferred_verdict": body["inferred_verdict"],
            "consistent_not_exact": seen == verdict[0] if reason and seen and verdict else None,
            "state_seq": recorded["state_seq"],
            "untrusted_read": bool(reads),
            "sensitive_read": sensitive,
            **latest(reads),
            "after_verdict": {"human": body["human"], "effect": body["effect"]},
        }, {
            "outcome": differs, "reason": differs, "actual": "replayed verdict differs",
            "evidence": "source evidence differs", "evidence_total": "source evidence differs",
        })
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
    if set(f["reads"]) - set(reads):
        problems.append("faithfulness.reads counts hooked calls although there are none")
    c = bundle["comparison"]
    why = MISMATCHED if seqs else None if matches else NO_EVIDENCE
    if c["status"] == "compared" and why:
        problems.append("a candidate is compared although the recorded policy was not reproduced")
    elif c["status"] == "refused" and (why is None or c["why"] != why):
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


def mcp_sink(policy, baseline, body):
    """The sink kind a policy gives an MCP tool, or None if it does not have the server."""
    server, tool = policy["mcp_servers"].get(body["names"]["server"]), body["names"]["tool"]
    if server is None:
        return None
    if tool in server["tools"]:
        return SINK_CLASS[server["tools"][tool]["sink"]]
    return UNSAID if tool_unnamed(policy, baseline, body) else SINK_CLASS[server["default_sink"]]


def candidate_facts(bundle, body):
    """Every sink kind and every LLM host answer the candidate may get for a compared decision."""
    baseline, candidate = bundle["baseline_policy"], bundle["candidate_policy"]
    usable = bundle["trace"]["header"]["alias_policy_sha256"] == baseline["policy_sha256"]
    if body["server"] is None:
        kinds = [body["recorded"]["sink_kind"]]
    elif not usable or body["tool"] is None:
        kinds = [None]
    else:
        kinds = [mcp_sink(candidate, baseline, body)]
        if kinds == [UNSAID]:
            kinds = [None, SINK_CLASS[candidate["mcp_servers"][body["names"]["server"]]["default_sink"]]]
    if body["surface"] != "http":
        return kinds, [False]
    if body["host"] is None or not usable:
        return kinds, [None]
    host = body["names"]["host"]
    if host in candidate["llm_hosts"]:
        return kinds, [True]
    known = baseline["llm_hosts"] + baseline["trusted_read_hosts"]
    return kinds, [False] if host in known or set(candidate["llm_hosts"]) <= set(known) else [False, None]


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
    name, tool = body["names"]["server"], body["names"]["tool"]
    server = baseline["mcp_servers"].get(name)
    if server is None:
        # In a session with another policy the names are not numbered by this one.
        return UNSAID if recorded not in (None, baseline["policy_sha256"]) else False
    if mcp_sink(baseline, baseline, body) != "local":
        return False
    if hook:
        # A hook admits only tools that the policy lists.
        if tool not in server["tools"]:
            return False
        if tool not in candidate["mcp_servers"].get(name, {"tools": {}})["tools"]:
            return "deny", True
    kind = mcp_sink(candidate, baseline, body)
    if kind in ("local", UNSAID):
        return False if kind == "local" else UNSAID
    # A hook marks an untrusted tool before it decides. The proxy marks the response.
    own = classify(candidate, body, True, baseline) if hook else "trusted"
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
    alike = now is not None and now == classify(baseline, body, usable, baseline)
    return False if now == "trusted" or alike else None


def check_raises(bundle, sessions):
    """Check the class of each read under the candidate and whether it taints, as far as the export settles them."""
    rows, legacy, unchanged = bundle["comparison"]["reads"], "impact" not in bundle["comparison"], same_sources(bundle)
    reads = [e for e in bundle["events"] if e["event"]["type"] == "source"]
    if [r["event_ref"] for r in rows] != refs(e["seq"] for e in reads):
        return ["the comparison does not list every read exactly once"]
    problems = []
    for e, row in zip(reads, rows):
        body, session = e["event"], sessions[e["session"]]
        was, classes = body["classification"], candidate_classes(bundle, session, body)
        if not one_of(row["candidate_class"], classes):
            problems.append(f"evt:{e['seq']}: the candidate's class of the read differs")
            continue
        now = row["candidate_class"]
        if was is None and e["seq"] not in session.marked and not legacy:
            raises = False if unchanged else unclassified_raises(bundle, body, now)
        elif now is None:
            raises = None
        elif now == "trusted":
            raises = False
        elif was != "trusted":
            # TaintLock 0.1.0 also said this of a read without a class. It never used the answer.
            raises = body["raised_state"] is not False
        elif body["channel"] != "http":
            raises = True
        elif body["method"] is None:
            # Only GET responses taint. TaintLock 0.1.0 took a missing method for another one.
            raises = False if legacy else None
        else:
            raises = body["method"] == "GET"
        differs = "whether the read taints under the candidate differs"
        problems += check_row(f"evt:{e['seq']}", row, {
            "event_ref": f"evt:{e['seq']}", "baseline_class": was, "candidate_class": now, "candidate_raises": raises,
        }, {"candidate_raises": differs, "baseline_class": differs})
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


def settings_behind(events, body, given, was, reads_then, reads_now):
    """The settings that can explain one changed decision. One that ends in a dot stands for all below it."""
    kind, then = given["sink_kind"], body["recorded"]["sink_kind"]
    found = {f"taint.on_untrusted_read.{SETTING[k]}" for k in (then, kind) if k in SETTING}
    if body["host"] is not None and given["llm_host"] is not (was[1] == "tier0_llm_host"):
        found.add("egress.llm_hosts")
    if body["server"] is not None and kind != then:
        found.add(f"mcp_servers.{body['server']}.")
    if (not reads_then) == (given["untrusted_read"] is not False):
        for read in (events[seq] for seq in set(reads_then) ^ set(reads_now)):
            if read["type"] == "source" and read["server"] is not None:
                found.add(f"mcp_servers.{read['server']}.")
            elif read["type"] == "source":
                found |= {"taint.trusted_read_hosts", "egress.llm_hosts"}
    return sorted(found)


def verify_impact(bundle, known, reasons, gated):
    """Recompute the summary of what the candidate means for people from the checked decisions."""
    # Exports from before the summary existed do not have one.
    if "impact" not in bundle["comparison"]:
        return []
    impact = bundle["comparison"]["impact"]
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
                "baseline": result(was),
                "candidate": result(now),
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
    known, gated, own_rows = [], [], []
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
            # The whole row. What it must not have is as much a claim as what it states.
            own = {"event_ref": ref, "session": name, "task": e.get("task"), "basis": basis}
            status, now, reason = "unknown", None, ended or excluded
            if outcome == "mismatch":
                reason = reason or "not reproduced"
            unsupported = "source evidence without a result to explain"
            if not reason:
                if not isinstance(row.get("candidate_input"), dict):
                    # The rest of the bundle follows from where it stopped, so nothing more is checked.
                    return problems + [f"{ref}: the bundle gives up on a decision that this reader can check"]
                given, unsupported = row["candidate_input"], "candidate source evidence differs"
                kinds, hosts = candidate_facts(bundle, body)
                if not one_of(given["sink_kind"], kinds) or not one_of(given["llm_host"], hosts):
                    return problems + [f"{ref}: the sink kind or LLM host under the candidate differs"]
                revision = body["recorded"]["state_seq"]
                found = [(u, *candidate_reads(session, raises, e, revision, u)) for u in stands]
                fits = [u for u, label, _ in found if label is given["untrusted_read"]]
                if not fits:
                    return problems + [f"{ref}: {unsupported}"]
                stands = fits
                # The answer changes the label only, never which reads are listed.
                reads_now = found[0][2]
                now = evaluate_partly_known(policy, given["sink_kind"], given["untrusted_read"], given["llm_host"])
                own["candidate_input"] = {**{k: given[k] for k in ("sink_kind", "untrusted_read", "llm_host")}, **latest(reads_now)}
                own["baseline"] = result(was)
                if now:
                    status = "unchanged" if now[0] == was[0] else "changed"
                    reads_then = session.labels_at(revision)[0]
                    own["candidate"] = result(now)
                    if status == "changed":
                        own["settings"] = settings_behind(bodies, body, given, was, reads_then, reads_now)
                    # The marks without a read are in the first list under any policy.
                    known.append({
                        "seq": e["seq"], "session": name, "body": body, "was": was, "now": now,
                        "gaps": evidence_gaps(bodies, given, set(reads_then) | set(reads_now), raises),
                        "reasons": changed_inputs(bundle, body, given, was, now, reads_then),
                    })
                    firm.append((was[0], now[0]))
                else:
                    reason = "candidate_input_not_recorded"
            own["status"] = status
            if status == "unknown":
                own["reason"] = reason
            own_rows.append((e["seq"], own))
            differs = f"this reader finds {status}, the bundle says otherwise"
            problems += check_row(ref, row, own, {
                "status": differs, "reason": differs, "basis": f"should be labelled {basis}",
                "candidate": "candidate verdict differs", "baseline": "recorded policy's verdict differs",
                "candidate_input": unsupported,
            })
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
    # Left out if there are none.
    if ("undetermined_calls" in c) != bool(unsettled) or not same(c.get("undetermined_calls", []), unsettled):
        problems.append("the calls that the candidate may gate differ")
    own_rows = [row for _, row in sorted(own_rows, key=lambda r: r[0])]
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
        "unrecorded_sink_calls": [d for d in ordered if d["kind"] == "unrecorded_sink_call"],
        "changed_settings": changed_settings(bundle["baseline_policy"], policy, own_rows),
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
            if r["status"] == "unknown":
                print(f"  candidate: UNKNOWN, {r['reason']}" + ("  [TRUNCATED]" if r["basis"] == "truncated" else ""))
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
        problems = None
        for _ in resolutions(data):
            baseline, found = verify_baseline(data, sessions)
            found += verify_comparison(data, sessions, baseline)
            # If nothing fits, the closest answer says what is wrong.
            problems = found if problems is None else min(problems, found, key=len)
            if not problems:
                break
        if problems:
            print("integrity mismatch: the bundle disagrees with its own events; its results are not shown", file=sys.stderr)
            for p in problems[:50]:
                print(f"DISAGREES: {p}", file=sys.stderr)
            return 3
        # All or nothing on standard output, also if the text cannot be made.
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            show(data, baseline, legacy_notes(data, sessions))
        sys.stdout.write(text.getvalue())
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
