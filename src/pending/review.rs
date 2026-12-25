//! Read-only projection. Never open an AuditLogger, prepare a decision or reconcile a claim.
use super::provenance::AuditLog;
use super::*;

/// The recorded time of one step, if both of its forms are present and agree.
fn stamp(v: &Value, step: &str) -> Option<u64> {
    let ms = v[format!("{step}_unix_ms")].as_u64().filter(|ms| *ms > 0)?;
    (v[format!("{step}_at")] == rfc3339_ms(ms)).then_some(ms)
}

/// Whether a decision agrees with itself. Closing decisions carry `kind: closed` and repeat
/// the outcome in `state`; an approval repeats it in `kind`.
fn decision_consistent(d: &Value) -> bool {
    let repeated = match d["decision"].as_str() {
        Some("approved") => &d["kind"],
        Some(_) if d["kind"] == "closed" => &d["state"],
        _ => return false,
    };
    *repeated == d["decision"]
        && d["simulated"] == true
        && d["label"] == SIMULATED
        && stamp(d, "decided").is_some()
}

/// Whether an approval decision agrees with itself, the proposal and the proposal window.
fn approval_consistent(record: &PendingRecord, d: &Value, p: &Value) -> bool {
    record.belongs(d)
        && d["schema"] == DECISION_SCHEMA
        && d["decision"] == "approved"
        && decision_consistent(d)
        && stamp(d, "decided").is_some_and(|ms| !is_expired(p, ms))
        && d["proposal_file_sha256"]
            == sha256_hex(record.proposal_bytes.as_deref().unwrap_or_default())
        && d["proposal_sha256"] == p["proposal_sha256"]
        && d["sink_root"] == p["bindings"]["sink_root"]
}

/// When a consistent approval was decided. Never a default for a missing or invalid time.
pub(super) fn approved_at(record: &PendingRecord, d: &Value, p: &Value) -> Option<String> {
    approval_consistent(record, d, p)
        .then(|| stamp(d, "decided").map(rfc3339_ms))
        .flatten()
}

fn ledger_evidence(record: &PendingRecord, p: &Value, sink: &Path) -> (Option<usize>, bool) {
    let key = effect_key(&record.id, str_at(p, "/proposal_sha256"));
    let Ok(lines) = ledger_matches(sink, &key) else {
        return (None, false);
    };
    // Counts alone cannot establish completion. Link both receipts to the exact line.
    let verified = match (
        lines.as_slice(),
        record.effect_value(),
        record.completed_value(),
    ) {
        ([line], Some(claim), Some(done)) => {
            let hash = sha256_hex(line.raw.as_bytes());
            p["label"] == SIMULATED
                && record.belongs(&claim)
                && record.belongs(&done)
                && claim["simulated"] == true
                && claim["label"] == SIMULATED
                && claim["kind"] == "apply"
                && done["simulated"] == true
                && done["label"] == SIMULATED
                && claim["sink_root"] == p["bindings"]["sink_root"]
                // The receipts must name this mock sink and the ledger bound at hold.
                && done["sink"] == MOCK_SINK_KIND
                && p["bindings"]["ledger_file"] == LEDGER_FILE
                && claim["ledger_file"] == LEDGER_FILE
                && done["ledger_file"] == LEDGER_FILE
                && claim["schema"] == EFFECT_SCHEMA
                && done["schema"] == COMPLETED_SCHEMA
                && claim["effect_key"] == key
                && done["effect_key"] == key
                && claim["proposal_sha256"] == p["proposal_sha256"]
                && done["proposal_sha256"] == p["proposal_sha256"]
                && claim["ledger_line_sha256"] == hash
                && done["ledger_line_sha256"] == hash
                && done["effect_file_sha256"]
                    == sha256_hex(record.effect_bytes.as_deref().unwrap_or_default())
                && claim["ledger_line"] == line.value
                && line.value == ledger_line_value(record, p, u64_at(&claim, "/claimed_unix_ms"))
                && stamp(&claim, "claimed")
                    .zip(stamp(&done, "completed"))
                    .is_some_and(|(claimed, completed)| {
                        !is_expired(p, claimed)
                            && completed >= claimed
                            && record
                                .decision_value()
                                .filter(|d| approval_consistent(record, d, p))
                                .and_then(|d| stamp(&d, "decided"))
                                .is_some_and(|decided| claimed >= decided)
                    })
        }
        _ => false,
    };
    (Some(lines.len()), verified)
}

pub(crate) fn read(
    store: &PendingStore,
    id: Option<&str>,
    session: Option<&str>,
    minutes: Option<u64>,
    workspace: Option<&Path>,
    audit: Option<&Path>,
    op: &Operator<'_>,
) -> Result<Value> {
    let now = op.clock.now_unix_ms();
    let ids = match id {
        Some(id) => vec![id.to_owned()],
        None => store.list_ids()?,
    };
    let mut latest = None;
    for id in ids {
        let record = store.load(&id)?;
        let p = record
            .verified_proposal()
            .map_err(|e| integrity_error(&e))?;
        let created = u64_at(&p, "/created_unix_ms");
        if session.is_some_and(|s| s != str_at(&p, "/session_id"))
            || minutes.is_some_and(|n| created > now || now - created > n.saturating_mul(60_000))
        {
            continue;
        }
        // list_ids sorts ascending, so the larger ID wins a timestamp tie.
        if latest.as_ref().is_none_or(|(time, _, _)| created >= *time) {
            latest = Some((created, record, p));
        }
    }
    let (_, record, p) = latest.ok_or_else(|| perr("no matching pending record"))?;
    project(store, &record, &p, workspace, &AuditLog::load(audit), op)
}

/// Project one verified record. Shared by `pending review` and `taintlock review`, so both
/// derive state, drift, audit linkage and completion from the same evidence rules.
pub(super) fn project(
    store: &PendingStore,
    record: &PendingRecord,
    p: &Value,
    workspace: Option<&Path>,
    audit: &AuditLog,
    op: &Operator<'_>,
) -> Result<Value> {
    let now = op.clock.now_unix_ms();
    let sink = check_bindings(store, p, op, false)?;
    let root = Path::new(str_at(p, "/bindings/workspace_root"));
    let ws = &p["workspace"];
    let drift = match workspace {
        None => "UNKNOWN (workspace not supplied)",
        Some(path)
            if fs::canonicalize(path).as_deref().ok() != Some(root)
                || Path::new(str_at(p, "/workspace/root")) != root =>
        {
            "UNVERIFIED (workspace unlinked)"
        }
        Some(_) => match workspace_digest_now(p) {
            Ok(digest) if digest == ws["digest_at_hold"] => "unchanged",
            Ok(_) => "changed",
            Err(_) => "UNKNOWN (workspace unavailable)",
        },
    };
    let expired = is_expired(p, now);
    let persisted = record.persisted_state().ok().filter(|_| {
        let commit = parse(&record.committed_bytes).unwrap_or_default();
        p["label"] == SIMULATED
            && commit["schema"] == COMMIT_SCHEMA
            && record.belongs(&commit)
            && commit["label"] == SIMULATED
            && commit["proposal_sha256"] == p["proposal_sha256"]
            && commit["audit_event_type"] == HELD_EVENT_TYPE
            && commit["audit_recorded"] == true
            && stamp(&commit, "committed").is_some_and(|ms| ms >= u64_at(p, "/created_unix_ms"))
            && record.effect_value().is_none_or(|e| {
                e["kind"] != "closed"
                    || (e["schema"] == EFFECT_SCHEMA
                        && decision_consistent(&e)
                        && e["proposal_file_sha256"]
                            == sha256_hex(record.proposal_bytes.as_deref().unwrap_or_default()))
            })
            && record.decision_value().is_none_or(|d| {
                if d["decision"] == "approved" {
                    approval_consistent(record, &d, p)
                } else {
                    d["schema"] == DECISION_SCHEMA
                        && decision_consistent(&d)
                        && d["proposal_file_sha256"]
                            == sha256_hex(record.proposal_bytes.as_deref().unwrap_or_default())
                }
            })
    });
    let (lines, verified) = ledger_evidence(record, p, &sink);
    let state = match persisted {
        Some(PendingState::Pending | PendingState::Approved)
            if superseded_by(store, p, &record.id)?.is_some() =>
        {
            "stale"
        }
        Some(PendingState::Pending | PendingState::Approved) if expired => "expired",
        Some(PendingState::Pending | PendingState::Approved) if drift == "changed" => "stale",
        Some(PendingState::Changed) => "stale",
        Some(PendingState::Completed) if verified => "applied",
        None | Some(PendingState::Completed | PendingState::Applying | PendingState::Staged) => {
            "unknown"
        }
        Some(s) => s.as_str(),
    };
    let next = match state {
        "unknown" => "none (inspect unverified records)",
        "approved" | "pending"
            if lines != Some(0) || (workspace.is_some() && drift != "unchanged") =>
        {
            "none (verify bindings and ledger)"
        }
        "pending" if !presentable(p) => "pending refuse or pending cancel",
        "pending" => "pending approve or pending refuse",
        "approved" => "pending resume or pending refuse",
        _ => "none (terminal)",
    };
    let outcome = match (lines, persisted) {
        (_, Some(PendingState::Completed)) if verified => "VERIFIED one SIMULATED local append",
        (None, _) => "UNKNOWN (ledger unavailable)",
        (_, Some(PendingState::Completed | PendingState::Applying) | None) => {
            "UNVERIFIED (incomplete or inconsistent evidence)"
        }
        (Some(0), _) => "no matching local effect observed",
        _ => "UNVERIFIED (unlinked ledger evidence)",
    };
    let decision = record.closing_value().unwrap_or_default();
    let updated = [
        record.completed_value(),
        record.effect_value(),
        record.decision_value(),
        parse(&record.committed_bytes),
    ]
    .into_iter()
    .flatten()
    .find_map(|v| {
        ["completed", "claimed", "decided", "committed"]
            .iter()
            .find_map(|step| stamp(&v, step).map(rfc3339_ms))
    })
    .unwrap_or_else(|| str_at(p, "/created_at").to_owned());
    Ok(json!({
        "label": SIMULATED, "pending_id": record.id, "project": ws["root"], "session_id": p["session_id"],
        "created_at": p["created_at"], "updated_at": updated, "expires_at": p["expires_at"],
        "window": if expired {"expired"} else {"active"},
        "digest_at_hold": ws["digest_at_hold"], "drift": drift, "edits": ws["local_edits_in_session"],
        "edits_total": ws["local_edits_total"], "why": p["taint"], "tool": p["action"]["target"],
        "argv": proposal_argv(p), "proposal_sha256": p["proposal_sha256"],
        "state": state, "recorded_state": persisted.map(PendingState::as_str).unwrap_or("unknown"),
        "decision_reason": decision["reason"].as_str().unwrap_or("UNKNOWN"),
        "operator": "UNKNOWN (identity not recorded)", "audit": audit.evidence(p),
        "ledger_lines_for_effect": lines, "outcome": outcome, "next": next,
        "scope": format!("{} offline SIMULATED mock sink only. Local confinement UNVERIFIED by review. Linux and live clients UNVERIFIED. External delivery UNKNOWN.", std::env::consts::OS),
    }))
}

pub(crate) fn print_text(v: &Value) {
    let field = |k: &str| display(v[k].as_str().unwrap_or("UNKNOWN"));
    println!(
        "SIMULATED review {} | session {}",
        field("pending_id"),
        field("session_id")
    );
    println!("Project  {}", field("project"));
    println!(
        "Window   {} | created {} | updated {} | expires {}",
        field("window"),
        field("created_at"),
        field("updated_at"),
        field("expires_at")
    );
    println!(
        "Scope    {} | drift {} | {} session edits",
        field("digest_at_hold"),
        field("drift"),
        v["edits_total"]
    );
    if let Some(edits) = v["edits"].as_array() {
        for e in edits {
            println!(
                "  {}  {} -> {}",
                display(&e["path"].to_string()),
                e["before"],
                e["after"]
            );
        }
    }
    println!(
        "Held     {} | {} {}",
        display(&v["why"].to_string()),
        field("tool"),
        display(&v["argv"].to_string())
    );
    println!("Proposal {}", field("proposal_sha256"));
    println!(
        "Decision {} (recorded {}) | {} | operator {}",
        field("state"),
        field("recorded_state"),
        field("decision_reason"),
        field("operator")
    );
    println!("Audit    {}", field("audit"));
    println!(
        "Outcome  {} | matching lines {}",
        field("outcome"),
        v["ledger_lines_for_effect"]
    );
    println!("Next     {}\n{}", field("next"), field("scope"));
}
