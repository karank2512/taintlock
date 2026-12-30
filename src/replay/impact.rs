//! What a candidate policy means for a team: which recorded decisions get stricter or looser, how
//! many need a person, and which ones the evidence leaves open. This only sums up the rows of the
//! comparison. Every value is a number, a reference or a member of a closed set.

use super::*;

/// The inputs of one decision that the comparison settled.
pub(super) struct Settled<'a> {
    pub was: Decision,
    pub now: Decision,
    pub facts: Facts,
    /// Untrusted reads since the last clear, under the candidate.
    pub reads: &'a [u64],
    /// How the candidate treats each recorded read. `None` if the trace does not settle it.
    pub raises: &'a BTreeMap<u64, Option<bool>>,
}

/// A change towards `deny` is tighter, one towards `allow` looser.
fn direction(was: Verdict, now: Verdict) -> &'static str {
    match was.cmp(&now) {
        std::cmp::Ordering::Less => "tightened",
        std::cmp::Ordering::Equal => "unchanged",
        std::cmp::Ordering::Greater => "relaxed",
    }
}

/// Whether the policy newly asks a person here, or no longer does. A `prompt` is not always a
/// question: under it a hook refuses an MCP call and lets a shell call run, and asks nobody. A
/// decision does not say whether a hook made it, so where one may have, the change is unconfirmed.
fn review(p: &Proposal, was: Verdict, now: Verdict) -> &'static str {
    match (was == Verdict::Prompt, now == Verdict::Prompt) {
        // An approval or a hold shows that the call was up for review.
        (true, false)
            if p.surface == AuditSurface::Mcp
                && !matches!(
                    p.human,
                    Human::AllowedOnce | Human::ClearedAndAllowed | Human::Held
                ) =>
        {
            "removed_unconfirmed"
        }
        (true, false) => "removed",
        (false, true) if p.surface == AuditSurface::Mcp => "added_unconfirmed",
        // Only the shims name a command.
        (false, true) if p.surface == AuditSurface::Shell && p.command.is_none() => {
            "added_unconfirmed"
        }
        (false, true) => "added",
        _ => "same",
    }
}

/// Every input of the evaluator that differs between the policies, also one that the candidate's rule
/// no longer reaches. If several do, nothing says which of them mattered more. These are the inputs
/// for which `settings_behind` names settings.
fn reasons(
    c: &Checked<'_>,
    s: &Settled<'_>,
    baseline: &Config,
    candidate: &Config,
) -> Vec<&'static str> {
    const LLM_RULE: &str = "tier0_llm_host";
    let then = c.proposal.recorded.sink_kind;
    let untrusted_then = c.state.as_ref().is_some_and(|state| state.untrusted);
    let differs = |k| sink_action(baseline, k) != sink_action(candidate, k);
    [
        (
            "sink_action_changed",
            [then, s.facts.kind].into_iter().flatten().any(differs),
        ),
        ("sink_class_changed", s.facts.kind != then),
        (
            "llm_host_list_changed",
            c.proposal.host.is_some() && s.facts.llm_host != Some(s.was.rule == LLM_RULE),
        ),
        (
            "source_class_changed",
            s.facts.untrusted.is_some_and(|now| now != untrusted_then),
        ),
    ]
    .into_iter()
    .filter_map(|(reason, applies)| applies.then_some(reason))
    .collect()
}

fn sink_action(cfg: &Config, kind: SinkKind) -> Option<TaintSinkAction> {
    let sinks = &cfg.taint.on_untrusted_read;
    match kind {
        SinkKind::Local => None,
        SinkKind::ExternalHttpWrite => Some(sinks.external_write),
        SinkKind::McpExternalWrite => Some(sinks.mcp_external_write),
        SinkKind::McpExec => Some(sinks.mcp_exec),
        SinkKind::ShellNetworkWrite => Some(sinks.shell_network_write),
    }
}

/// What the trace leaves out about a settled decision. Its verdict is the same for every value of
/// what is missing, or it would not be settled.
fn evidence_gaps(session: &Session<'_>, c: &Checked<'_>, s: &Settled<'_>) -> Vec<&'static str> {
    let mut gaps = BTreeSet::new();
    let f = s.facts;
    if f.kind.is_none() || f.untrusted.is_none() || f.llm_host.is_none() {
        gaps.insert("candidate_input_unsettled");
    }
    let then = c.state.as_ref().map_or(&[][..], |state| &state.evidence);
    for seq in then.iter().chain(s.reads) {
        let at = session.events.partition_point(|e| e.seq < *seq);
        let read = session.events.get(at).map(|e| &e.event);
        let Some(Body::Source(read)) = read else {
            gaps.insert("read_not_linked");
            continue;
        };
        let unsettled = s.raises.get(seq) == Some(&None);
        let no_method = read.channel == Channel::Http && read.method.is_none();
        if read.classification.is_none() || read.basis.is_none() || (unsettled && no_method) {
            gaps.insert("read_metadata_missing");
        }
        if matches!(
            read.origin_status,
            Some(OriginStatus::Missing | OriginStatus::Invalid)
        ) {
            gaps.insert("origin_not_reported");
        }
        if unsettled {
            gaps.insert("read_class_unsettled");
        }
    }
    gaps.into_iter().collect()
}

fn explain_gap(gap: &str) -> &'static str {
    match gap {
        "candidate_input_unsettled" => "an input of the candidate policy is not in the trace",
        "read_not_linked" => "a taint mark names no recorded read",
        "read_metadata_missing" => "a read has no recorded class, basis or method",
        "origin_not_reported" => "a read has no usable origin, so it counts as untrusted",
        "read_class_unsettled" => {
            "the trace does not say whether a read taints under the candidate"
        }
        _ => "",
    }
}

fn explain_reason(reason: &str) -> &'static str {
    match reason {
        "sink_action_changed" => {
            "the policy action for a kind of write this call has or had differs"
        }
        "sink_class_changed" => "the tool has, or may have, another sink class",
        "llm_host_list_changed" => "the host is, or may be, on only one of the LLM host lists",
        "source_class_changed" => "the reads before it are classed differently",
        _ => "",
    }
}

fn explain_cause(cause: &str) -> &'static str {
    match cause {
        "evidence_incomplete" => "a needed record or field is missing or ambiguous",
        "recorded_differently" => "recorded with another policy or evaluator version",
        "no_policy_decision" => "refused without a policy answer",
        "after_changed_decision" => {
            "follows a changed decision, so it may not have happened that way"
        }
        "after_unknown_decision" => "follows a decision whose result is unknown",
        "after_possibly_gated_call" => {
            "follows a call that the candidate might gate; whether it would is not settled"
        }
        _ => "",
    }
}

#[derive(Default)]
pub(super) struct Impact {
    directions: BTreeMap<&'static str, usize>,
    reviews: BTreeMap<&'static str, usize>,
    /// Decisions with the verdict `prompt`: under the baseline and under the candidate.
    prompts: (i64, i64),
    complete: usize,
    partial: Vec<(u64, Value)>,
    causes: BTreeMap<&'static str, usize>,
    changed: Vec<(u64, Value)>,
    gated: Vec<(u64, Value)>,
}

impl Impact {
    pub(super) fn unknown(&mut self, why: Reason) {
        *self.causes.entry(why.cause()).or_default() += 1;
    }

    /// A call without a decision record that the candidate gates or may gate.
    pub(super) fn gated_call(&mut self, seq: u64, call: &NewlyGated) {
        let result = match (call.verdict, call.by_hook) {
            (None, _) => "possible",
            (Some(Verdict::Prompt), false) => "review_required",
            _ => "refused",
        };
        self.gated.push((
            seq,
            json!({"event_ref": event_ref(seq), "verdict": call.verdict, "result": result}),
        ));
    }

    pub(super) fn settled(
        &mut self,
        session: &Session<'_>,
        c: &Checked<'_>,
        s: &Settled<'_>,
        policies: (&Config, &Config),
    ) {
        let (was, now) = (s.was.verdict, s.now.verdict);
        let (direction, review) = (direction(was, now), review(c.proposal, was, now));
        *self.directions.entry(direction).or_default() += 1;
        *self.reviews.entry(review).or_default() += 1;
        self.prompts.0 += i64::from(was == Verdict::Prompt);
        self.prompts.1 += i64::from(now == Verdict::Prompt);

        let (seq, at) = (c.event.seq, event_ref(c.event.seq));
        let gaps = evidence_gaps(session, c, s);
        let evidence = if gaps.is_empty() {
            self.complete += 1;
            "complete"
        } else {
            self.partial
                .push((seq, json!({"event_ref": at, "gaps": gaps})));
            "partial"
        };
        if was != now {
            self.changed.push((
                seq,
                json!({
                    "event_ref": at,
                    "session": c.event.session,
                    "direction": direction,
                    "change": format!("{}->{}", name(&was), name(&now)),
                    "review": review,
                    "baseline": s.was.json(),
                    "candidate": s.now.json(),
                    "human": c.proposal.human,
                    "reasons": reasons(c, s, policies.0, policies.1),
                    "evidence": {"status": evidence, "gaps": gaps},
                }),
            ));
        }
    }

    pub(super) fn json(self) -> Value {
        let of = |tally: &BTreeMap<&str, usize>, key| tally.get(key).copied().unwrap_or(0);
        let uncertain: usize = self.causes.values().sum();
        let sorted = |mut rows: Vec<(u64, Value)>| -> Vec<Value> {
            rows.sort_by_key(|(seq, _)| *seq);
            rows.into_iter().map(|(_, row)| row).collect()
        };
        let gated = sorted(self.gated);
        let would = |result: &str| gated.iter().filter(|g| g["result"] == result).count();
        let (was, now) = self.prompts;
        let (asked, possible) = (would("review_required"), would("possible"));
        let policy_asks = json!(Verdict::Prompt);
        let prompts = gated.iter().filter(|g| g["verdict"] == policy_asks).count();
        let review = |key| of(&self.reviews, key) as i64;
        let net_change = review("added") + asked as i64 - review("removed");
        json!({
            "unchanged": of(&self.directions, "unchanged"),
            "tightened": of(&self.directions, "tightened"),
            "relaxed": of(&self.directions, "relaxed"),
            "uncertain": uncertain,
            "uncertain_by_cause": self.causes,
            "human_review": {
                "baseline": was,
                "candidate": now,
                "delta": now - was,
                "added": review("added"),
                "added_unconfirmed": review("added_unconfirmed"),
                "removed": review("removed"),
                "removed_unconfirmed": review("removed_unconfirmed"),
                "newly_gated": asked,
                "net_change": net_change,
                "net_change_min": net_change - review("removed_unconfirmed"),
                "net_change_max": net_change + review("added_unconfirmed"),
            },
            "newly_gated_calls": {
                "total": gated.len(),
                "confirmed": gated.len() - possible,
                "possible": possible,
                "review_required": asked,
                "refused": would("refused"),
                "refused_without_review": prompts - asked,
                "calls": gated,
            },
            "evidence": {
                "complete": self.complete,
                "partial": self.partial.len(),
                "partial_decisions": sorted(self.partial),
            },
            "changed_decisions": sorted(self.changed),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Text output
// ---------------------------------------------------------------------------------------------

/// The totals, for the top of the comparison.
pub(super) fn render_summary(out: &mut String, c: &Value) -> std::fmt::Result {
    let i = &c["impact"];
    let changes = |direction: &str| {
        let mut found: BTreeMap<String, usize> = BTreeMap::new();
        for d in rows(&i["changed_decisions"]).filter(|d| d["direction"] == direction) {
            *found.entry(show(&d["change"])).or_default() += 1;
        }
        let found: Vec<String> = found.iter().map(|(k, n)| format!("{k}: {n}")).collect();
        if found.is_empty() {
            String::new()
        } else {
            format!("  ({})", found.join(", "))
        }
    };
    writeln!(
        out,
        "   Impact on {} recorded decisions",
        c["decisions_total"]
    )?;
    writeln!(out, "     unchanged  {}", i["unchanged"])?;
    for direction in ["tightened", "relaxed"] {
        let changes = changes(direction);
        writeln!(out, "     {direction:<9}  {}{changes}", i[direction])?;
    }
    writeln!(out, "     uncertain  {}", i["uncertain"])?;
    for (cause, n) in i["uncertain_by_cause"].as_object().into_iter().flatten() {
        writeln!(out, "       {n} {cause}: {}", explain_cause(cause))?;
    }

    let h = &i["human_review"];
    let n = |key: &str| h[key].as_i64().unwrap_or(0);
    let (added, removed) = (n("added_unconfirmed"), n("removed_unconfirmed"));
    let range = if added + removed == 0 {
        String::new()
    } else {
        let (min, max) = (n("net_change_min"), n("net_change_max"));
        format!(" confirmed, {min:+} to {max:+} with the unconfirmed ones")
    };
    writeln!(
        out,
        "   Human review: net change {:+}{range}. `prompt` verdicts: {} -> {} ({} added, {} removed)",
        n("net_change"),
        h["baseline"],
        h["candidate"],
        n("added") + added,
        n("removed") + removed
    )?;
    if added + removed != 0 {
        writeln!(
            out,
            "     unconfirmed: {added} of the added ones may ask nobody, {removed} of the removed ones may have asked nobody. The record does not say whether a hook decided, and under `prompt` a hook refuses an MCP call and lets a shell call run"
        )?;
    }
    let g = &i["newly_gated_calls"];
    if g["confirmed"] != 0 {
        writeln!(
            out,
            "     {} call(s) left no decision and would now be gated: {} need a person, {} refused ({} of them by a hook although the verdict is `prompt`)",
            g["confirmed"], g["review_required"], g["refused"], g["refused_without_review"]
        )?;
    }
    if g["possible"] != 0 {
        writeln!(
            out,
            "     {} call(s) left no decision and might be gated; the trace does not settle it",
            g["possible"]
        )?;
    }
    if i["uncertain"] != 0 || rows(&c["undetermined_calls"]).next().is_some() {
        writeln!(
            out,
            "     Uncertain results are left out and could move this either way"
        )?;
    }
    let e = &i["evidence"];
    writeln!(
        out,
        "   Evidence behind the known results: {} complete, {} partial",
        e["complete"], e["partial"]
    )?;
    for d in rows(&e["partial_decisions"]) {
        writeln!(
            out,
            "     PARTIAL {:<8} {}",
            show(&d["event_ref"]),
            gaps_text(&d["gaps"])
        )?;
    }
    Ok(())
}

fn gaps_text(gaps: &Value) -> String {
    let text = |gap: &Value| {
        let gap = show(gap);
        format!("{gap}: {}", explain_gap(&gap))
    };
    rows(gaps).map(text).collect::<Vec<_>>().join("; ")
}

/// One explanation for each changed decision. A session has at most one.
pub(super) fn render_changes(out: &mut String, r: &Value) -> std::fmt::Result {
    let c = &r["comparison"];
    let row = |section: &Value, at: &Value| {
        let found = rows(&section["decisions"]).find(|d| d["event_ref"] == *at);
        found.cloned().unwrap_or_default()
    };
    for d in rows(&c["impact"]["changed_decisions"]) {
        let at = &d["event_ref"];
        writeln!(
            out,
            "   {} {:<8} {}",
            show(&d["direction"]).to_uppercase(),
            show(at),
            show(&d["change"])
        )?;
        writeln!(
            out,
            "     recorded   {}, afterwards: {}",
            decision_text(&d["baseline"]),
            show(&d["human"])
        )?;
        writeln!(
            out,
            "     candidate  {}, human review: {}",
            decision_text(&d["candidate"]),
            show(&d["review"])
        )?;
        for reason in rows(&d["reasons"]) {
            let reason = show(reason);
            writeln!(out, "     because    {reason}: {}", explain_reason(&reason))?;
            if reason == "source_class_changed" {
                writeln!(
                    out,
                    "                untrusted reads: {} -> {}",
                    sources(&row(&r["faithfulness"], at)),
                    sources(&row(c, at)["candidate_input"])
                )?;
            }
        }
        let settings: Vec<String> = rows(&c["changed_settings"])
            .filter(|s| rows(&s["supporting_events"]).any(|e| e == at))
            .map(|s| show(&s["setting"]))
            .collect();
        writeln!(out, "     settings   {}", settings.join(", "))?;
        let e = &d["evidence"];
        let gaps = if e["status"] == "partial" {
            format!(
                " ({}); the verdict is the same whatever is missing",
                gaps_text(&e["gaps"])
            )
        } else {
            String::new()
        };
        writeln!(out, "     evidence   {}{gaps}", show(&e["status"]))?;
    }
    Ok(())
}
