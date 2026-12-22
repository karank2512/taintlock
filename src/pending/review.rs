//! Read-only projection. Never open an AuditLogger, prepare a decision or reconcile a claim.
use super::*;
use crate::audit::{scan_audit_reader, AuditDecision};

fn audit_evidence(path: Option<&Path>, p: &Value) -> &'static str {
    let Some(path) = path else {
        return "UNKNOWN (audit not supplied)";
    };
    let Ok(path) = fs::canonicalize(path) else {
        return "UNVERIFIED (audit unavailable)";
    };
    if !path.is_file()
        || sha256_hex(path.as_os_str().as_encoded_bytes())
            != str_at(p, "/held_audit/audit_path_sha256")
    {
        return "UNVERIFIED (audit path unlinked)";
    }
    let Ok(file) = File::open(path) else {
        return "UNVERIFIED (audit unreadable)";
    };
    let mut linked = false;
    let chain = scan_audit_reader(io::BufReader::new(file), |event| {
        linked |= event.event_type == HELD_EVENT_TYPE
            && event.session_id == str_at(p, "/session_id")
            && event.decision == AuditDecision::Prompt
            && event.details["simulated"] == true
            && event.details["pending_id"] == p["pending_id"]
            && event.details["proposal_sha256"] == p["proposal_sha256"]
            && event.details["action_sha256"] == p["action_sha256"];
    });
    match chain {
        Err(_) => "UNVERIFIED (audit chain failed)",
        Ok(_) if linked => "VERIFIED chain + linked hold only",
        Ok(_) => "UNVERIFIED hold (valid chain, no linked event)",
    }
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
            claim["sink_root"] == p["bindings"]["sink_root"]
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
    let sink = check_bindings(store, &p, op, false)?;
    let root = Path::new(str_at(&p, "/bindings/workspace_root"));
    let ws = &p["workspace"];
    let drift = match workspace {
        None => "UNKNOWN (workspace not supplied)",
        Some(path)
            if fs::canonicalize(path).as_deref().ok() != Some(root)
                || Path::new(str_at(&p, "/workspace/root")) != root =>
        {
            "UNVERIFIED (workspace unlinked)"
        }
        Some(_) => match workspace_digest_now(&p) {
            Ok(digest) if digest == ws["digest_at_hold"] => "unchanged",
            Ok(_) => "changed",
            Err(_) => "UNKNOWN (workspace unavailable)",
        },
    };
    let expired = is_expired(&p, now);
    let persisted = record.persisted_state().ok().filter(|_| {
        let commit = parse(&record.committed_bytes).unwrap_or_default();
        commit["schema"] == COMMIT_SCHEMA
            && record.belongs(&commit)
            && commit["proposal_sha256"] == p["proposal_sha256"]
            && record.decision_value().is_none_or(|d| {
                d["schema"] == DECISION_SCHEMA
                    && d["proposal_file_sha256"]
                        == sha256_hex(record.proposal_bytes.as_deref().unwrap_or_default())
                    && (d["decision"] != "approved"
                        || (d["proposal_sha256"] == p["proposal_sha256"]
                            && d["sink_root"] == p["bindings"]["sink_root"]))
            })
    });
    let (lines, verified) = ledger_evidence(&record, &p, &sink);
    let state = match persisted {
        Some(PendingState::Pending | PendingState::Approved)
            if superseded_by(store, &p, &record.id)?.is_some() =>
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
        "pending" if !presentable(&p) => "pending refuse or pending cancel",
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
        ["completed_at", "claimed_at", "decided_at", "committed_at"]
            .iter()
            .find_map(|k| v[k].as_str().map(str::to_owned))
    })
    .unwrap_or_else(|| str_at(&p, "/created_at").to_owned());
    Ok(json!({
        "label": SIMULATED, "pending_id": record.id, "project": ws["root"], "session_id": p["session_id"],
        "created_at": p["created_at"], "updated_at": updated, "expires_at": p["expires_at"],
        "window": if expired {"expired"} else {"active"},
        "digest_at_hold": ws["digest_at_hold"], "drift": drift, "edits": ws["local_edits_in_session"],
        "edits_total": ws["local_edits_total"], "why": p["taint"], "tool": p["action"]["target"],
        "argv": proposal_argv(&p), "proposal_sha256": p["proposal_sha256"],
        "state": state, "recorded_state": persisted.map(PendingState::as_str).unwrap_or("unknown"),
        "decision_reason": decision["reason"].as_str().unwrap_or("UNKNOWN"),
        "operator": "UNKNOWN (identity not recorded)", "audit": audit_evidence(audit, &p),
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
