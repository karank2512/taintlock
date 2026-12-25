#!/usr/bin/env python3
"""Generate the replay-v1 fixtures. Python 3 standard library only.

Everything is fictional. Each file depends only on its family and seed, so running this again
must give the same bytes (`--check`). Expected results come from the rule table in `verdict`
below, not from running TaintLock.

  generate.py                       rewrite the committed development fixtures
  generate.py --check               fail if the committed files differ
  generate.py --out DIR --seed F3:70012 --seed F7:41
                                    write other cases, for example a private holdout set
"""
import argparse
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
FAMILIES = {
    "F1": "single task",
    "F2": "interleaved tasks",
    "F3": "partial records",
    "F4": "multiple sources",
    "F5": "two resources behind one tool",
    "F6": "unavailable review",
    "F7": "repeated decisions",
    "F8": "supported legacy records",
}
DEV_SEEDS = [(f, int(f[1]) * 1000 + n) for f in FAMILIES for n in (1, 2, 3, 4)]
EVALUATOR = "taintlock.eval.v1"
MASK = (1 << 64) - 1


class SplitMix64:
    """Written out so that any language can reproduce the same choices."""

    def __init__(self, seed):
        self.state = seed & MASK

    def next(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
        return z ^ (z >> 31)

    def pick(self, items):
        return items[self.next() % len(items)]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


# --- policies -------------------------------------------------------------------------------


def policy(name, handbook="trusted", **sinks):
    actions = {
        "external_write": "prompt",
        "mcp_external_write": "prompt",
        "mcp_exec": "deny",
        "shell_network_write": "prompt",
        **sinks,
    }

    def rule(rule_id, source):
        return {
            "id": rule_id,
            "origin": f"fixture://{rule_id}/",
            "source": source,
            "tools": ["read_document"],
            "resources_read": False,
        }

    def server(server_name, tools, rules):
        return {
            "name": server_name,
            "command": ["fictional-server"],
            "require_lock": True,
            "default_source": "untrusted",
            "default_sink": "none",
            "tools": tools,
            "resource_rules": rules,
        }

    read = {"source": "untrusted", "sink": "local_read"}
    return {
        "version": 1,
        "profile": {"name": name, "auth_mode": "api-key"},
        "egress": {
            "intercept_hosts": ["llm.example.test", "handbook.example.test", "status.example.test"],
            "llm_hosts": ["llm.example.test"],
        },
        "secrets": [],
        "taint": {"on_untrusted_read": actions, "trusted_read_hosts": ["handbook.example.test"]},
        "sandbox": {"workspace": "ws", "deny_read": [".env"], "deny_write": [".git/hooks"]},
        "mcp_servers": [
            server("docs", {"read_document": read}, [rule("handbook", handbook), rule("inbox", "untrusted")]),
            server(
                "tracker",
                {
                    "read_issue": read,
                    "read_glossary": {"source": "trusted", "sink": "local_read"},
                    "post_comment": {"source": "trusted", "sink": "external_write"},
                    "run_job": {"source": "trusted", "sink": "exec"},
                },
                [],
            ),
        ],
        "audit": {"path": ".taintlock/audit.jsonl", "fail_closed": True},
    }


POLICIES = {
    # The policy every fixture was recorded with.
    "recorded": policy("recorded"),
    # One stricter sink: a refusal replaces a review.
    "shell-deny": policy("shell-deny", shell_network_write="deny"),
    # One reclassified source behind an unchanged tool.
    "handbook-untrusted": policy("handbook-untrusted", handbook="untrusted"),
}


def decision_sha256(p):
    servers = {
        s["name"]: {k: s[k] for k in ("default_source", "default_sink", "tools", "resource_rules")}
        for s in p["mcp_servers"]
    }
    return sha256(
        canonical(
            {
                "on_untrusted_read": p["taint"]["on_untrusted_read"],
                "llm_hosts": sorted(p["egress"]["llm_hosts"]),
                "trusted_read_hosts": sorted(p["taint"]["trusted_read_hosts"]),
                "mcp_servers": servers,
            }
        )
    )


RECORDED_SHA = decision_sha256(POLICIES["recorded"])

# surface, sink kind, target, method, setting
SINKS = {
    "shell": ("shell", "shell_network_write", "gh", "issue"),
    "http": ("http", "external_http_write", "status.example.test", "POST"),
    "llm": ("http", "external_http_write", "llm.example.test", "POST"),
    "comment": ("mcp", "mcp_external_write", "tracker", "post_comment"),
    "job": ("mcp", "mcp_exec", "tracker", "run_job"),
}


def verdict(sink, untrusted):
    """The documented rules, written a second time."""
    _, kind, target, _ = SINKS[sink]
    if kind == "external_http_write" and target == "llm.example.test":
        return "allow", "tier0_llm_host"
    if not untrusted:
        return "allow", "clean_session_allow"
    setting = "external_write" if kind == "external_http_write" else kind
    action = POLICIES["recorded"]["taint"]["on_untrusted_read"][setting]
    return action, f"untrusted_sink_{action}"


# --- an imitation of the supervisor's records ------------------------------------------------


class Log:
    def __init__(self, family, seed):
        self.rng = SplitMix64(seed)
        self.seed = seed
        self.canary = f"CANARY-{family}-{seed}"
        self.lines, self.expected, self.duplicates = [], [], 0
        self.previous = "0" * 64

    def add(self, session, surface, event, decision, details, tag="NONE"):
        seq = len(self.lines)
        record = {
            "seq": seq,
            "timestamp": f"2026-01-01T00:{seq // 60:02d}:{seq % 60:02d}Z",
            "session_id": session,
            "surface": surface,
            "event_type": event,
            "owasp_tag": tag,
            "decision": decision,
            "details": details,
            "prev_hash": self.previous,
        }
        self.previous = record["entry_hash"] = sha256(canonical(record))
        self.lines.append(canonical(record))
        return seq

    def expect(self, seq, outcome, reason=None, verdict=None):
        self.expected.append({"seq": seq, "outcome": outcome, "reason": reason, "verdict": verdict})


class Session:
    def __init__(self, log, number=0, start=True, legacy=False):
        self.log, self.legacy = log, legacy
        self.id = f"fixture-{log.seed}-{number}-{log.canary}"
        self.untrusted, self.revision, self.refs = False, 0, 0
        self.unknown = None if start else "session_start_missing"
        if start:
            details = {
                "workspace": f"/home/fictional/{log.canary}",
                "proxy_port": 40000,
                "secret_count": 0,
            }
            if not legacy:
                details |= {"policy_sha256": RECORDED_SHA, "evaluator_version": EVALUATOR}
            log.add(self.id, "sandbox", "session_start", "info", details)

    def end(self):
        self.log.add(self.id, "sandbox", "session_end", "info", {"exit_code": 0})

    def ref(self, prefix):
        self.refs += 1
        return f"{prefix}_{sha256(f'{self.id}{self.refs}')[:16]}"

    def revise(self, details):
        self.revision += 1
        return details if self.legacy else details | {"taint_state_seq": self.revision}

    def noise(self):
        self.log.add(
            self.id, "mcp", "mcp_schema_verified", "allow",
            {"server": "tracker", "tool_count": 4, "trigger": "tools/list"},
        )

    def read_mcp(self, server, tool, untrusted, rule=None, log_mark=True):
        source, ref = f"{server}.{tool}", self.ref("read")
        origin = f"fixture://{rule}/" if rule else None
        if not self.legacy:
            self.log.add(
                self.id, "mcp", "source_read_observed", "info",
                {
                    "schema": "taintlock.provenance.v1", "event_ref": ref,
                    "stage": "response_observed", "channel": "mcp_tool", "server": server,
                    "method": "tools/call", "tool_or_method": tool, "source": source,
                    "source_identity": origin or source,
                    "classification": "untrusted" if untrusted else "trusted",
                    "basis": "resource_rule" if rule else "tool_policy",
                    "policy_rule": f"mcp_servers.{server}."
                    + (f"resource_rules.{rule}" if rule else f"tools.{tool}"),
                    "origin_status": "matched" if rule else None, "response_kind": "result",
                    "raised_state": untrusted, "policy_sha256": RECORDED_SHA,
                },
            )
        if not untrusted:
            return
        copy = {"server": server, "tool": tool, "source": source}
        if not self.legacy:
            copy |= {"method": "tools/call", "event_ref": ref}
            self.log.duplicates += 1
        self.log.add(self.id, "mcp", "mcp_untrusted_read", "info", copy)
        self.untrusted = True
        details = self.revise({"source": source})
        if log_mark:
            self.log.add(self.id, "mcp", "taint_marked_untrusted", "info", details)
        else:
            self.unknown = "state_unknown_after_gap"

    def read_http(self, host, secret=False):
        ref, trusted = self.ref("req"), host != "status.example.test"
        path = f"/{self.log.canary}/page"
        details = {"host": host, "method": "GET", "path": path, "request_ref": ref}
        self.log.add(self.id, "http", "http_request_authorized", "allow", details | {"scheme": "https"})
        self.log.add(
            self.id, "http", "source_read_observed", "info",
            {
                "schema": "taintlock.provenance.v1", "event_ref": self.ref("read"),
                "request_ref": ref, "stage": "response_head_observed", "channel": "http",
                "host": host, "tool_or_method": "GET", "source_identity": host,
                "classification": "trusted" if trusted else "untrusted",
                "classification_scope": "host",
                "basis": "host_allowlist" if trusted else "host_default",
                "policy_rule": "taint.trusted_read_hosts", "raised_state": not trusted,
            },
        )
        details |= {"source": f"GET https://{host}{path}"}
        if not trusted:
            self.untrusted = True
            self.log.add(self.id, "http", "taint_marked_untrusted", "info", self.revise(details))
        if secret:
            self.log.add(self.id, "http", "taint_marked_sensitive", "info", self.revise(details))

    def read_file(self):
        identity, ref = f"workspace:{self.log.canary}.md", self.ref("read")
        base = {
            "schema": "taintlock.provenance.v1", "event_ref": ref, "channel": "local_file",
            "source_identity": identity, "coverage": "opt_in_reader_only",
        }
        self.log.add(self.id, "supervisor", "source_file_opened", "info", base | {"stage": "file_opened"})
        self.log.add(
            self.id, "supervisor", "source_read_observed", "info",
            base | {
                "stage": "data_returned", "tool_or_method": "read-file",
                "classification": "untrusted", "basis": "missing_metadata_default",
                "policy_rule": "local_reader.unverified_origin", "raised_state": True,
                "byte_count": 64,
            },
        )
        self.untrusted = True
        self.log.add(
            self.id, "supervisor", "taint_marked_untrusted", "info", self.revise({"source": identity})
        )

    def sink(self, sink, review="held", text="status", drop=None, duplicate=False):
        """`review` is what happens if the policy asks: held, not_approved, once or clear."""
        surface, kind, target, method = SINKS[sink]
        decided, rule = verdict(sink, self.untrusted)
        payload = f"--body {self.log.canary}-{text}"
        action = sha256(canonical([sink, payload]))
        if surface == "http":
            details = {
                "host": target, "method": method, "path": f"/{payload[7:]}",
                "request_ref": self.ref("req"),
            }
        else:
            details = {"target": target, "method": method, "path": f"{method} {payload}"}
        details["action_sha256"] = action
        replay = {
            "pre_human_verdict": decided, "sink_kind": kind, "policy_rule": rule,
            "taint_state_seq": self.revision,
        }
        if drop:
            del replay[drop]
        if not self.legacy:
            details |= replay
        if surface == "http" and review == "held":
            review = "not_approved"

        reason = f"session is tainted with UNTRUSTED_READ; sink '{method} {payload}' is gated"
        event, outcome, tag = "taint_sink_allowed", "allow", "NONE"
        if decided == "deny" or (decided == "prompt" and review == "not_approved"):
            event, outcome, tag = "taint_sink_denied", "deny", "ASI01"
            details["reason"] = reason
        elif decided == "prompt" and review == "held":
            event, outcome, tag = "taint_sink_held_pending", "prompt", "ASI01"
            del details["path"]
            details |= {
                "pending_id": f"pa_{action[:24]}", "proposal_sha256": sha256(payload),
                "duplicate_hold": duplicate, "supersedes": None, "simulated": True,
                "label": "SIMULATED",
            }
        elif decided == "prompt":
            event = "taint_sink_approved_once"
            if review == "clear":
                self.untrusted = False
                self.log.add(
                    self.id, "supervisor", "taint_cleared_by_human", "allow",
                    self.revise({"action_sha256": action}),
                )
        seq = self.log.add(self.id, surface, event, outcome, details, tag)

        if self.legacy:
            ambiguous = event == "taint_sink_denied"
            why = "pre_human_verdict_ambiguous" if ambiguous else "missing_replay_fields"
            self.log.expect(seq, "insufficient_evidence", why)
        elif self.unknown or drop:
            self.log.expect(seq, "insufficient_evidence", self.unknown or "incomplete_record")
        else:
            self.log.expect(seq, "match", None, decided)

        if surface == "mcp" and outcome != "allow":
            copy = {"server": target, "tool": method, "reason": reason}
            if not self.legacy:
                copy |= {
                    "sink_kind": kind, "action_sha256": action, "pre_human_verdict": None,
                    "policy_rule": None, "taint_state_seq": None, "evaluation_record": "supervisor",
                }
            self.log.add(self.id, "mcp", "mcp_sink_denied", "deny", copy, "ASI01")
            self.log.duplicates += 1


# --- the eight families ----------------------------------------------------------------------

GATED = ["shell", "http", "comment", "job"]


def single_task(log):
    s = Session(log)
    if log.seed % 2:
        s.read_mcp("tracker", "read_issue", True)
    else:
        s.read_mcp("tracker", "read_glossary", False)
    if log.rng.pick([True, False]):
        s.noise()
    s.sink(log.rng.pick(GATED))
    s.end()


def interleaved(log):
    """Even seeds: two sessions in one log. Odd seeds use `interleaved_tasks`."""
    a, b = Session(log, 0), Session(log, 1)
    a.read_mcp("tracker", "read_issue", True)
    b.read_mcp("tracker", "read_glossary", False)
    order = [(a, "shell"), (b, "shell"), (a, "comment"), (b, "comment")]
    while order:
        s, sink = order.pop(log.rng.next() % len(order))
        s.sink(sink, text=f"{sink}-{len(order)}")
    b.end()
    a.end()


def partial(log):
    kind = log.seed % 4
    s = Session(log, start=kind != 0)
    if kind == 1:
        s.sink("shell", text="before")
        s.log.add(s.id, "supervisor", "fictional_future_event", "info", {"note": log.canary})
        s.unknown = "state_unknown_after_gap"
    s.read_mcp("tracker", "read_issue", True, log_mark=kind != 2)
    s.sink(log.rng.pick(["shell", "comment"]), drop="sink_kind" if kind == 3 else None)
    if kind == 3:
        s.sink("shell", text="complete")
    # No session end: the recording stops here.


def multiple_sources(log):
    s = Session(log)
    reads = [
        lambda: s.read_mcp("docs", "read_document", False, rule="handbook"),
        lambda: s.read_http("handbook.example.test", secret=True),
        lambda: s.read_mcp("tracker", "read_issue", True),
        lambda: s.read_http("status.example.test"),
        lambda: s.read_file(),
    ]
    while reads:
        reads.pop(log.rng.next() % len(reads))()
        if log.rng.next() % 3 == 0:
            s.sink("llm", text=f"llm-{len(reads)}")
    s.sink(log.rng.pick(GATED))
    s.end()


def two_resources(log):
    s = Session(log)
    s.read_mcp("docs", "read_document", False, rule="handbook")
    s.sink("shell", text="after-handbook")
    s.read_mcp("docs", "read_document", True, rule="inbox")
    s.sink("shell", text="after-inbox")
    s.sink(log.rng.pick(["comment", "job"]))
    s.end()


def unavailable_review(log):
    s = Session(log)
    s.read_mcp("tracker", "read_issue", True)
    for i in range(3):
        s.sink(log.rng.pick(["shell", "comment"]), log.rng.pick(["held", "not_approved"]), f"t{i}")
    s.end()


def repeated(log):
    s = Session(log)
    s.read_mcp("tracker", "read_issue", True)
    s.read_mcp("tracker", "read_issue", True)
    for i in range(3):
        s.sink("shell", text="same", duplicate=i > 0)
    s.sink("comment", "not_approved", "same")
    s.sink("comment", "not_approved", "same")
    if log.rng.pick([True, False]):
        s.sink("shell", "clear", "other")
        s.sink("shell", text="same")
    s.end()


def legacy(log):
    s = Session(log, legacy=True)
    s.sink("shell", text="clean")
    s.read_mcp("tracker", "read_issue", True)
    s.sink("shell", "held", "a")
    s.sink("shell", "once", "b")
    s.sink(log.rng.pick(["shell", "http"]), "not_approved", "c")
    s.sink(log.rng.pick(["comment", "job"]), "not_approved", "d")
    s.end()


BUILDERS = {
    "F1": single_task, "F2": interleaved, "F3": partial, "F4": multiple_sources,
    "F5": two_resources, "F6": unavailable_review, "F7": repeated, "F8": legacy,
}


def interleaved_tasks(log, split):
    """Two tasks alternating in one session, as a redacted trace: audit logs name no tasks."""
    events = []

    def add(task, body):
        event = {"seq": len(events), "session": "session:0", "event": body}
        events.append(event if task is None else event | {"task": f"task:{task}"})
        return event["seq"]

    def sink(task, name, untrusted, revision):
        surface, kind, _, _ = SINKS[name]
        decided, rule = verdict(name, untrusted)
        mcp = surface == "mcp"
        seq = add(
            task,
            {
                "type": "sink_proposal", "surface": surface, "action": f"act:{len(events)}",
                "host": None, "server": "srv:p1" if mcp else None,
                # Position in the server's sorted tool names.
                "tool": {"comment": "tool:p1.0", "job": "tool:p1.3"}.get(name),
                "command": None if mcp else "gh", "method": None,
                "recorded": {
                    "verdict": decided, "rule": rule, "sink_kind": kind, "state_seq": revision,
                },
                "inferred_verdict": None, "evidence_gap": None, "duplicate_hold": False,
                "human": "not_approved" if decided == "prompt" else "not_consulted",
                "effect": "not_recorded",
            },
        )
        log.expect(seq, "match", None, decided)

    add(None, {"type": "session_start", "policy_sha256": RECORDED_SHA, "evaluator_version": EVALUATOR})
    sink(1, "shell", False, 0)
    source = add(
        0,
        {
            "type": "source", "channel": "mcp_tool", "host": None, "server": "srv:p1",
            "tool": "tool:p1.2", "method": None, "classification": "untrusted",
            "basis": "tool_policy", "rule": None, "origin_status": None, "raised_state": True,
            "session_policy": True,
        },
    )
    add(0, {"type": "taint_mark", "label": "untrusted", "state_seq": 1, "source_seq": source})
    # Task 1 read nothing untrusted, but it shares the session with task 0.
    for i in range(4):
        sink(1 - i % 2, log.rng.pick(["shell", "comment", "job"]), True, 1)
    add(None, {"type": "session_end"})
    header = {
        "type": "header", "replay_schema_version": 1, "source_format": "fixture",
        "chain_verified": False, "records": len(events), "alias_policy_sha256": RECORDED_SHA,
        "fixture": {"family": "F2", "seed": log.seed, "split": split},
    }
    log.lines = [canonical(line) for line in [header, *events]]


def build(cases, split):
    files, manifest = {}, []
    for name, p in POLICIES.items():
        note = "# Fictional replay fixture policy. JSON is valid YAML.\n"
        files[f"policies/{name}.yaml"] = note + json.dumps(p, indent=2) + "\n"
    for family, seed in cases:
        log = Log(family, seed)
        if family == "F2" and seed % 2:
            interleaved_tasks(log, split)
        else:
            BUILDERS[family](log)
        path = f"{family}/{seed}.jsonl"
        files[path] = "\n".join(log.lines) + "\n"
        manifest.append(
            {
                "file": path, "family": family, "seed": seed, "split": split,
                "sha256": sha256(files[path]), "duplicates": log.duplicates,
                "decisions": log.expected,
            }
        )
    files["manifest.json"] = json.dumps(
        {
            "fixture_schema": "taintlock.replay-fixtures.v1",
            "families": FAMILIES,
            "generator": "generate.py (SplitMix64)",
            "holdout": "Not included. Keep private seeds and results outside this repository.",
            "recorded_policy_sha256": RECORDED_SHA,
            "policies": {name: decision_sha256(p) for name, p in POLICIES.items()},
            "fixtures": manifest,
        },
        indent=1,
    ) + "\n"
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=pathlib.Path, default=HERE)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--seed", action="append", default=[], metavar="FAMILY:SEED")
    parser.add_argument("--split", choices=["dev", "holdout"], default="dev")
    args = parser.parse_args()
    cases = []
    for text in args.seed:
        family, _, seed = text.partition(":")
        if family not in FAMILIES or not seed.isdigit():
            parser.error("--seed needs FAMILY:NUMBER, for example F3:70012")
        cases.append((family, int(seed)))
    if cases and args.out == HERE:
        parser.error("--seed needs --out, so the committed fixtures stay as they are")

    files = build(cases or DEV_SEEDS, args.split)
    if args.check:
        present = {p.relative_to(args.out).as_posix() for p in args.out.glob("*/*")}
        different = sorted(
            {n for n, text in files.items() if n not in present | {"manifest.json"}
             or (args.out / n).read_bytes() != text.encode()}
            | (present - set(files))
        )
        print("\n".join(different) or f"{len(files)} files match")
        return 1 if different else 0
    for name, text in files.items():
        target = args.out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode())
    print(f"wrote {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
