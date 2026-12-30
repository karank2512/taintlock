#!/usr/bin/env python3
"""Check a `taintlock replay` export for values that are not redacted.

Python 3 standard library only, and no other file is needed. Reads one bundle or JSONL trace and
writes text to stdout. It names the place of a problem and never repeats the value.

  python3 -I -S check_redaction.py FILE

Exit codes: 0 redacted, 2 not a readable export, 5 redaction failed.
"""
import argparse
import json
import re
import sys

EVALUATOR = "taintlock.eval.v1"
HYPOTHETICAL = "HYPOTHETICAL_FIXED_TRACE"
MAX_BYTES = 256 * 1024 * 1024
MAX_U64 = (1 << 64) - 1
RULES = ["tier0_local", "tier0_llm_host", "clean_session_allow", "untrusted_sink_deny", "untrusted_sink_prompt"]
SETTING = {
    "external_http_write": "external_write",
    "mcp_external_write": "mcp_external_write",
    "mcp_exec": "mcp_exec",
    "shell_network_write": "shell_network_write",
}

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
# Present only in some events or comparisons.
HOOK_CALLS = "shell skill_shell refused_shell refused_mcp not_shell"
OPTIONAL = "hook_call undetermined_calls impact"
# Why decisions stay uncertain, why one changes, and what the evidence behind a known one lacks.
CAUSES = (
    "evidence_incomplete recorded_differently no_policy_decision after_changed_decision after_unknown_decision "
    "after_possibly_gated_call"
)
REASONS = "sink_action_changed sink_class_changed llm_host_list_changed source_class_changed"
GAPS = "candidate_input_unsettled read_not_linked read_metadata_missing origin_not_reported read_class_unsettled"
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
    rf"(?:{ALIAS}|(?:allow|prompt|deny)->(?:allow|prompt|deny)|\d+/\d+(?: \(\d+\.\d%\))?"
    rf"|taint\.on_untrusted_read\.(?:{'|'.join(SETTING.values())})"
    rf"|taint\.trusted_read_hosts|egress\.llm_hosts|{SERVER_SETTING})",
    re.ASCII,
)
# A sequence number is any unsigned 64-bit number, written without leading zeros.
EVENT = re.compile(r"evt:(0|[1-9][0-9]{0,19})")
HASH = re.compile(r"[0-9a-f]{64}")
# A server of the recorded policy. Only these can be listed as having another command.
POLICY_SERVER = re.compile(r"srv:p[0-9]{1,9}")
LABEL = "EXPERIMENTAL OFFLINE ANALYSIS (read-only; nothing was executed, sent or approved)"
LIMITATIONS = [
    "Only recorded decisions are covered. Direct file reads and traffic outside TaintLock are not in the trace.",
    "Only the decision policy is compared: sink actions, trusted and LLM hosts, and MCP source and sink classes. Egress, secret and sandbox settings are not.",
    "Approvals and effects are shown as recorded. They are never predicted.",
    "The counts say which policy verdicts change on these recorded events, not what people or agents would have done next.",
]
# The only sentences an export contains, word for word.
PROSE = {
    LABEL,
    *LIMITATIONS,
    "no recorded decision has enough evidence to compare",
    "the recorded policy did not reproduce every recorded verdict; inspect the mismatches first",
}
HASH_KEYS = {"policy_sha256", "alias_policy_sha256"}
WORDS = set(
    f"""{' '.join(RULES)} {' '.join(SETTING)} {' '.join(EVENTS)} {EVALUATOR} {HYPOTHETICAL}
    taintlock.replay unrecognized none header audit_jsonl fixture dev holdout F1 F2 F3 F4 F5 F6 F7 F8
    allow prompt deny local http mcp shell sandbox supervisor
    mcp_tool mcp_resource local_file vendor_hook trusted untrusted sensitive
    tool_policy server_default resource_rule missing_metadata_default host_allowlist host_default
    conservative_pretool orphan_completion resumed_context
    matched missing invalid unmatched human admin mcp_proxy_read_copy mcp_proxy_denial_copy
    not_consulted allowed_once cleared_and_allowed not_approved held unknown
    not_recorded pending_record local_receipt_verified unrecognized_event records_missing
    pre_human_verdict_ambiguous missing_replay_fields incomplete_record not_a_policy_decision
    evaluation_record_missing session_start_missing state_unknown_after_gap policy_unknown
    policy_hash_mismatch evaluator_version_mismatch candidate_input_not_recorded
    dependent_on_divergent_path dependent_on_unknown_decision hook_call_not_recorded possibly_gated_call
    {HOOK_CALLS}
    local_read external_write exec GET POST PUT PATCH DELETE HEAD OPTIONS git gh ssh
    match mismatch insufficient_evidence faithful not_requested refused compared
    recorded_prefix truncated unchanged changed
    decision unrecorded_sink_call
    {CAUSES} {REASONS} {GAPS} tightened relaxed added added_unconfirmed removed removed_unconfirmed same complete partial
    possible review_required""".split()
)
KEYS = set(
    f"""{BUNDLE} {' '.join(EVENTS.values())} {OPTIONAL} type seq session task event verdict sink_kind state_seq
    header source_format chain_verified records alias_policy_sha256 fixture family seed split
    decisions duplicates without_decision gaps source_and_state sessions
    on_untrusted_read llm_hosts trusted_read_hosts mcp_servers {' '.join(SETTING.values())}
    default_source default_sink tools resource_rules source sink order origin resources_read
    status coverage decisions_total decisions_compared matches mismatches mismatch_seqs insufficient_evidence
    excluded_by_reason duplicate_holds repeated_proposals reads total not_compared attempted_via_vendor_hook
    event_ref outcome expected actual consistent_not_exact untrusted_read sensitive_read evidence evidence_total
    after_verdict estimate_label first_divergence first_divergence_by_session counts changes
    unknown_by_reason verdicts recorded_prefix unrecorded_sink_calls changed_settings
    permitted review_required refused baseline candidate delta unchanged changed hypothetical unknown change basis
    baseline_class candidate_class candidate_raises candidate_input llm_host settings setting
    supporting_events why
    tightened relaxed uncertain uncertain_by_cause human_review added added_unconfirmed removed removed_unconfirmed
    newly_gated net_change net_change_min net_change_max newly_gated_calls confirmed possible refused_without_review calls result complete partial partial_decisions gaps
    changed_decisions changed_server_commands direction review reasons""".split()
)


def is_token(text):
    event = EVENT.fullmatch(text)
    return int(event[1]) <= MAX_U64 if event else TOKEN.fullmatch(text) is not None


def redaction_problems(value, key="", where="$"):
    """Yield the location of each value that is not allowed, without repeating the value."""
    if key == "changed_server_commands":
        # Any other alias, word or number here is not a server, so it is refused too.
        if not isinstance(value, list):
            yield f"{where}: not a list of server aliases"
            return
        for i, v in enumerate(value):
            if not isinstance(v, str) or not POLICY_SERVER.fullmatch(v):
                yield f"{where}[{i}]: not the alias of a server in the recorded policy"
    elif isinstance(value, dict):
        for i, (k, v) in enumerate(value.items()):
            if k in KEYS or k in WORDS or is_token(k):
                yield from redaction_problems(v, k, f"{where}.{k}")
            else:
                yield f"{where}: key {i + 1} is not in the export format"
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from redaction_problems(v, key, f"{where}[{i}]")
    elif isinstance(value, str):
        ok = (
            HASH.fullmatch(value) if key in HASH_KEYS
            else value in WORDS or value in PROSE or is_token(value)
        )
        if key == "authority" and value != "none":
            ok = False
        if not ok:
            yield f"{where}: text that is not a known word, alias or policy hash"
    elif isinstance(value, float):
        yield f"{where}: a fractional number"
    elif isinstance(value, int) and not -MAX_U64 <= value <= MAX_U64:
        yield f"{where}: a number of more than 64 bits"


def report(problems):
    """Print the result and return the exit code."""
    for p in problems[:50]:
        print(f"NOT REDACTED: {p}")
    print(f"redaction check: {'FAIL' if problems else 'PASS'} ({len(problems)} problems)")
    return 5 if problems else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("file")
    args = parser.parse_args()
    try:
        data, _ = load(args.file)
        return report(list(redaction_problems(data)))
    except OSError:
        print("cannot read the file", file=sys.stderr)
    except (FormatError, RecursionError) as err:
        what = err if isinstance(err, FormatError) else "nested too deeply"
        print(f"not a valid export: {what}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
