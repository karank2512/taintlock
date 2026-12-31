//! `taintlock review`: a read-only answer to what changed, what still needs a person, what
//! happened after approval and which evidence is missing.
//!
//! State always comes from [`review::project`]. This module selects records, adds verified
//! audit provenance and renders. It never opens an AuditLogger or writes any file.
use super::provenance::{
    is_untrusted, rule_for, untrusted_only, AuditLog, SessionLog, BOUNDARY, MCP_UNSUPERVISED,
    OTHER, POLICY, RULE_IDS, SCOPE_NOTE, SESSION_INTEGRITY, TRUSTED_OBSERVED,
    UNCLASSIFIED_OBSERVED, UNTRUSTED_OBSERVED, UNTRUSTED_READ,
};
use super::*;
use crate::provenance::READ_INTENT_LABEL;
use crate::taint::LATE_APPROVAL_EVENT;

pub(crate) const REVIEW_SCHEMA_VERSION: u64 = 1;
/// Optional file inside `--dir` naming the retained parts by relative path.
pub(crate) const BUNDLE_FILE: &str = "review-bundle.json";
/// `mode` of a bundle that holds one redacted handoff and no local records.
const SNAPSHOT_MODE: &str = "redacted_snapshot";
const SNAPSHOT_NOTE: &str = "Read-only redacted snapshot. There is no local pending store or audit log here, so nothing can be verified, approved or resumed from it. It shows the state when it was written, not the current state.";
const MAX_SNAPSHOT_BYTES: u64 = 1024 * 1024;
const MAX_JSON_SESSIONS: usize = 50;
const MAX_TEXT_ROWS: usize = 10;
const MAX_TEXT_SESSIONS: usize = 5;
/// Untrusted sources named on one line of the list, which counts the rest.
const MAX_LIST_SOURCES: usize = 3;
/// Characters printed of the summary of what needs a person.
const MAX_SUMMARY: usize = 2048;
/// Waiting items named by one attention entry, and by its line in the text.
const MAX_WAITING_IDS: usize = 10;
const MAX_TEXT_WAITING_IDS: usize = 3;
const OMITTED: &str = "[redacted]";
const HANDOFF_KIND: &str = "taintlock.review-handoff";
const SENSITIVE_READ: &str = "SENSITIVE_READ";

#[derive(Debug, Default)]
pub(crate) struct Request {
    pub dir: Option<PathBuf>,
    pub store: Option<PathBuf>,
    pub audit: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub id: Option<String>,
    pub latest: bool,
    pub list: bool,
    pub session: Option<String>,
    pub minutes: Option<u64>,
}

impl Request {
    /// Fill locators that were not given explicitly from `--dir`, or from the current
    /// directory when no locator was given at all. Explicit paths win. Returns the handoff
    /// when the directory is a redacted snapshot instead of local records.
    fn locate(&mut self) -> Result<Option<Value>> {
        let implicit = self.dir.is_none() && self.store.is_none() && self.audit.is_none();
        if self.dir.is_none() && !implicit {
            return Ok(None);
        }
        let (dir, place) = match &self.dir {
            Some(dir) => (dir.clone(), "--dir"),
            None => (PathBuf::from("."), "the current directory"),
        };
        let root = fs::canonicalize(dir)
            .ok()
            .filter(|d| d.is_dir())
            .ok_or_else(|| perr(format!("{place} is not a readable directory")))?;
        let bundle = Bundle::read(root, place)?;
        if self.store.is_none() && self.audit.is_none() {
            if let Some(handoff) = bundle.snapshot()? {
                return Ok(Some(handoff));
            }
        }
        if self.store.is_none() {
            self.store = bundle.find(
                "pending_store",
                &["pending", "pending-store"],
                "--pending-store",
            )?;
        }
        if self.audit.is_none() {
            self.audit = bundle.find("audit", &["audit.jsonl"], "--audit")?;
        }
        if self.store.is_none() && self.audit.is_none() {
            return Err(perr(if implicit {
                "nothing to review: pass --pending-store <DIR> (the --pending-dir used by `taintlock run --non-interactive hold`), --audit <FILE>, or --dir <DIR> containing them, or run this inside a directory that holds them"
            } else {
                "nothing to review in --dir: expected pending/ or audit.jsonl (or review-bundle.json); pass --pending-store or --audit explicitly"
            }));
        }
        if self.workspace.is_none() {
            self.workspace = bundle.find("workspace", &["workspace", "ws"], "--workspace")?;
        }
        Ok(None)
    }
}

/// A directory searched for review inputs. Nothing outside its canonical root is accepted.
struct Bundle {
    root: PathBuf,
    place: &'static str,
    listed: Value,
}

impl Bundle {
    fn read(root: PathBuf, place: &'static str) -> Result<Self> {
        let mut bundle = Self {
            root,
            place,
            listed: Value::Null,
        };
        if let Some(path) = bundle.candidate(BUNDLE_FILE)? {
            let bytes = fs::read(path)
                .map_err(|_| perr(format!("{BUNDLE_FILE} in {place} could not be read")))?;
            bundle.listed = serde_json::from_slice::<Value>(&bytes)
                .ok()
                .filter(Value::is_object)
                .ok_or_else(|| perr(format!("{BUNDLE_FILE} in {place} is not a JSON object")))?;
        }
        Ok(bundle)
    }

    /// The handoff of a redacted snapshot, or `None` for a bundle of local records. The file
    /// may come from someone else, so only a bounded, contained handoff is accepted.
    fn snapshot(&self) -> Result<Option<Value>> {
        let place = self.place;
        if self.listed["mode"].is_null() {
            return Ok(None);
        }
        let local = ["pending_store", "audit", "workspace"];
        if self.listed["mode"] != SNAPSHOT_MODE
            || local.iter().any(|key| !self.listed[*key].is_null())
        {
            return Err(perr(format!(
                "{BUNDLE_FILE} in {place} has an unsupported \"mode\", or mixes a snapshot with local records"
            )));
        }
        let path = self.listed["handoff"]
            .as_str()
            .and_then(|rel| self.contained(rel))
            .ok_or_else(|| {
                perr(format!(
                    "{BUNDLE_FILE}: \"handoff\" is missing or outside {place}"
                ))
            })?;
        let meta = fs::metadata(&path).map_err(|_| {
            perr(format!(
                "the handoff named by {BUNDLE_FILE} in {place} is not a readable TaintLock handoff"
            ))
        })?;
        if !meta.is_file() {
            return Err(perr(format!(
                "the handoff named by {BUNDLE_FILE} in {place} is not a readable TaintLock handoff"
            )));
        }
        if meta.len() > MAX_SNAPSHOT_BYTES {
            return Err(perr(format!(
                "the handoff named by {BUNDLE_FILE} in {place} is too large ({} bytes; maximum is {MAX_SNAPSHOT_BYTES} bytes)",
                meta.len()
            )));
        }
        fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .filter(|h| {
                h["kind"] == HANDOFF_KIND
                    && h["review_schema_version"] == REVIEW_SCHEMA_VERSION
                    && h["simulated"] == true
                    && h["read_only"] == true
                    && h["execution_authority"] == "none"
            })
            .map(Some)
            .ok_or_else(|| {
                perr(format!(
                    "the handoff named by {BUNDLE_FILE} in {place} is not a readable TaintLock handoff"
                ))
            })
    }

    /// Canonical path of `rel`, or `None` if it does not resolve strictly inside the root.
    fn contained(&self, rel: &str) -> Option<PathBuf> {
        fs::canonicalize(self.root.join(rel))
            .ok()
            .filter(|path| path.starts_with(&self.root) && path != &self.root)
    }

    /// `Ok(None)` when `name` does not exist. A link that leaves the root is an error.
    fn candidate(&self, name: &str) -> Result<Option<PathBuf>> {
        match fs::symlink_metadata(self.root.join(name)) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            _ => self.contained(name).map(Some).ok_or_else(|| {
                perr(format!(
                    "{name} in {place} is unreadable or resolves outside {place}",
                    place = self.place
                ))
            }),
        }
    }

    /// The one path for a role: named by the bundle file, or the only conventional match.
    fn find(&self, key: &str, names: &[&str], flag: &str) -> Result<Option<PathBuf>> {
        let place = self.place;
        if !self.listed[key].is_null() {
            return self.listed[key]
                .as_str()
                .and_then(|rel| self.contained(rel))
                .map(Some)
                .ok_or_else(|| {
                    perr(format!(
                        "{BUNDLE_FILE}: \"{key}\" is missing or outside {place}"
                    ))
                });
        }
        let mut found = BTreeSet::new();
        for name in names {
            found.extend(self.candidate(name)?);
        }
        if found.len() > 1 {
            return Err(perr(format!(
                "ambiguous: {place} contains {} and they are different; pass {flag} explicitly",
                names.join(" and ")
            )));
        }
        Ok(found.pop_first())
    }
}

/// A record that verified, or the fixed reason why it did not.
enum Entry {
    Verified {
        record: PendingRecord,
        proposal: Value,
        view: Value,
    },
    Unverifiable {
        id: String,
        reason: String,
    },
}

/// Error detail that never carries a path.
fn fixed_reason(err: &TaintLockError) -> String {
    match err {
        TaintLockError::Pending(msg) => msg.clone(),
        _ => "the record could not be read".to_string(),
    }
}

fn load_entry(
    store: &PendingStore,
    id: &str,
    workspace: Option<&Path>,
    audit: &AuditLog,
    op: &Operator<'_>,
) -> Entry {
    let loaded = store.load(id).and_then(|record| {
        let proposal = record
            .verified_proposal()
            .map_err(|e| integrity_error(&e))?;
        let view = review::project(store, &record, &proposal, workspace, audit, op)?;
        Ok((record, proposal, view))
    });
    match loaded {
        Ok((record, proposal, view)) => Entry::Verified {
            record,
            proposal,
            view,
        },
        Err(err) => Entry::Unverifiable {
            id: id.to_string(),
            reason: fixed_reason(&err),
        },
    }
}

/// The bound mock ledger could not be read, so nothing may be said about an append.
fn ledger_unavailable(view: &Value) -> bool {
    view["ledger_lines_for_effect"].is_null()
}

/// Status word and headline. Fixed vocabulary only, so a handoff can reuse both.
fn status_of(record: &PendingRecord, view: &Value) -> (&'static str, String) {
    let lines = view["ledger_lines_for_effect"].as_u64();
    let approved_before = record
        .decision_value()
        .is_some_and(|d| d["decision"] == "approved");
    let state = view["state"].as_str().unwrap_or("unknown");
    if state != "applied" && lines.is_some_and(|n| n > 0) {
        return (
            "unknown",
            "unknown — unverified: a mock ledger line exists without matching completion evidence"
                .into(),
        );
    }
    if ledger_unavailable(view) {
        let status = match state {
            "pending" => Some("pending"),
            "approved" => Some("approved"),
            "refused" => Some("refused"),
            "cancelled" => Some("cancelled"),
            "expired" => Some("expired"),
            "stale" => Some("stale"),
            _ => None,
        };
        if let Some(status) = status {
            return (
                status,
                format!("{status} — mock ledger unavailable; whether a simulated append happened CANNOT be confirmed"),
            );
        }
    }
    let never_applied = if approved_before {
        "; an earlier approval was never applied"
    } else {
        ""
    };
    match state {
        "pending" => ("pending", "pending — nothing sent; waiting for an operator decision".into()),
        "approved" => (
            "approved",
            "approved — NO completion evidence (approval alone sends nothing)".into(),
        ),
        "applied" => (
            "applied",
            "applied — VERIFIED one SIMULATED local append (nothing sent externally)".into(),
        ),
        "refused" => (
            "refused",
            format!("refused — nothing sent; local edits preserved{never_applied}"),
        ),
        "cancelled" => (
            "cancelled",
            format!("cancelled — nothing sent; local edits preserved{never_applied}"),
        ),
        "expired" => (
            "expired",
            format!("expired — the approval window closed; nothing sent{never_applied}"),
        ),
        "stale" if view["drift"] == "changed" => (
            "stale",
            format!("stale — the workspace changed after the hold; nothing sent{never_applied}"),
        ),
        "stale" => (
            "stale",
            format!("stale — the held proposal was replaced or invalidated; nothing sent{never_applied}"),
        ),
        _ => {
            let why = match view["recorded_state"].as_str() {
                Some("staged") => "the hold was never committed and cannot be approved",
                Some("applying") => "an effect was claimed but its completion is not recorded",
                _ => "incomplete or inconsistent evidence",
            };
            ("unknown", format!("unknown — unverified: {why}"))
        }
    }
}

fn needs_person(status: &str) -> bool {
    matches!(status, "pending" | "approved")
}

fn change_kind(edit: &Value) -> &'static str {
    match (edit["before"].is_null(), edit["after"].is_null()) {
        (true, _) => "added",
        (_, true) => "deleted",
        _ => "modified",
    }
}

fn item_provenance(p: &Value, audit: &AuditLog) -> Value {
    if let Some((session, decision)) = audit.linked_hold(p) {
        let sources: Vec<Value> = session
            .sources
            .iter()
            // Both are in audit order.
            .filter(|s| decision.source_seqs.binary_search(&s.seq).is_ok())
            .map(|s| s.to_json())
            .collect();
        return json!({
            "evidence": "VERIFIED audit chain with the linked hold", "scope": SCOPE_NOTE,
            "untrusted_sources": untrusted_only(&sources),
            "trusted_read_count": decision.trusted_reads,
            "observed_sources": sources, "decision": decision.to_json(),
            "policy_rule": decision.rule,
        });
    }
    let recorded = |source: Option<&str>, label: Option<String>| {
        json!({
            "surface": null, "source": source, "event_type": "recorded_in_pending_record",
            "timestamp": null, "audit_seq": null, "label": label,
        })
    };
    let last = str_at(p, "/taint/last_source");
    let labels: Vec<&str> = p
        .pointer("/taint/labels")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let untrusted = p
        .pointer("/taint/last_untrusted_source")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let sensitive = p
        .pointer("/taint/last_sensitive_source")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let mut sources = Vec::new();
    if let Some(source) = untrusted {
        sources.push(recorded(Some(source), Some(UNTRUSTED_READ.to_string())));
    }
    if let Some(source) = sensitive {
        sources.push(recorded(Some(source), Some(SENSITIVE_READ.to_string())));
    }
    let covered = |l: &&str| {
        (untrusted.is_some() && *l == UNTRUSTED_READ)
            || (sensitive.is_some() && *l == SENSITIVE_READ)
    };
    let remaining: Vec<&str> = labels.iter().copied().filter(|l| !covered(l)).collect();
    if untrusted.is_none() && sensitive.is_none() {
        if !last.is_empty() {
            if labels.len() <= 1 {
                sources.push(recorded(
                    Some(last),
                    labels.first().map(|l| (*l).to_string()),
                ));
            } else {
                // Pre-branch records with multiple labels do not say which label `last_source`
                // raised. Keep session labels unattributed and list `last_source` separately.
                for l in &labels {
                    sources.push(recorded(None, Some((*l).to_string())));
                }
                sources.push(recorded(Some(last), None));
            }
        }
    } else if !remaining.is_empty() {
        // Only attribute remaining labels to `last_source` when `last_source` is distinct from
        // already-attributed sources; otherwise keep session labels unattributed (`null`) so
        // an earlier sensitive mark is never misattributed to a later untrusted source.
        let distinct_last =
            (!last.is_empty() && untrusted != Some(last) && sensitive != Some(last))
                .then_some(last);
        if let Some(source) = distinct_last {
            if remaining.len() == 1 {
                sources.push(recorded(Some(source), Some(remaining[0].to_string())));
            } else {
                for l in &remaining {
                    sources.push(recorded(None, Some((*l).to_string())));
                }
                sources.push(recorded(Some(source), None));
            }
        } else {
            for l in &remaining {
                sources.push(recorded(None, Some((*l).to_string())));
            }
        }
    } else if !last.is_empty() && untrusted != Some(last) && sensitive != Some(last) {
        sources.push(recorded(Some(last), None));
    }
    json!({
        "evidence": "pending record only (last source at hold; no verified audit timeline)",
        "scope": SCOPE_NOTE, "untrusted_sources": untrusted_only(&sources),
        // The record keeps no trusted reads, so their number is unknown here, not zero.
        "trusted_read_count": null, "observed_sources": sources, "decision": null,
        "policy_rule": rule_for(HELD_EVENT_TYPE, "shell", None),
    })
}

fn item_answers(record: &PendingRecord, p: &Value, view: &Value, status: &str, now: u64) -> Value {
    let drift = view["drift"].as_str().unwrap_or("UNKNOWN");
    let audit = view["audit"].as_str().unwrap_or("UNKNOWN");
    let edits: Vec<Value> = view["edits"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            json!({
                "path": e["path"], "change": change_kind(e),
                "before_sha256": e["before"], "after_sha256": e["after"],
            })
        })
        .collect();
    let changed_text = format!(
        "{} file edit(s) saved between session start and the hold. Workspace since the hold: {drift}.",
        view["edits_total"].as_u64().unwrap_or(0)
    );

    let no_ledger = ledger_unavailable(view);
    let approval = record
        .decision_value()
        .filter(|d| d["decision"] == "approved");
    let decided_at = approval
        .as_ref()
        .and_then(|d| review::approved_at(record, d, p));
    let approved = match (&decided_at, &approval) {
        (Some(at), _) => format!("Approved at {at}. "),
        (None, Some(_)) => {
            "An approval is recorded, but it is incomplete or inconsistent. ".to_string()
        }
        (None, None) => "Not approved. ".to_string(),
    };
    let after_text = approved
        + match status {
            _ if no_ledger => "The mock ledger is unavailable, so whether a simulated append happened CANNOT be confirmed.",
            "applied" => "One SIMULATED line was appended to the local mock ledger and matches both receipts. No external tool ran.",
            "approved" => "NO completion evidence: no effect claim, no ledger line and no receipt was found. Approval alone sends nothing.",
            "unknown" => "Whether the simulated append happened CANNOT be confirmed from this evidence.",
            _ => "No simulated append was made and nothing was sent.",
        };

    let mut missing: Vec<String> = Vec::new();
    let mut add = |text: &str| missing.push(text.to_string());
    if no_ledger {
        add("Mock ledger: missing or unreadable, so whether a simulated append happened cannot be confirmed.");
    } else if status == "approved" {
        add("Completion: no effect claim, ledger line or receipt exists.");
    }
    if status == "unknown" {
        add("Completion: the decision, claim, ledger and receipt do not form one consistent record.");
    }
    if drift != "unchanged" && drift != "changed" {
        add(&format!("Workspace drift: {drift}."));
    }
    let audit_verified = audit.starts_with("VERIFIED");
    if !audit_verified {
        add(&format!("Audit timeline: {audit}."));
    }
    add("Not recorded by TaintLock: who decided, the policy file revision, and any external delivery.");

    let id = &record.id;
    let audit_failed = audit.starts_with("UNVERIFIED");
    let locked = view["next"].as_str().is_some_and(|n| n.starts_with("none"));
    let refuse = format!("Refuse: taintlock pending refuse {id} --pending-dir <STORE>");
    let mut next: Vec<String> = Vec::new();
    if no_ledger {
        next.push("Inspect the mock sink directory bound at hold and verify its ledger file, then re-run this review.".into());
    }
    match status {
        "pending" | "approved" if no_ledger => {
            next.push("Do not approve or apply this item while the mock ledger is unavailable.".into());
            next.push(refuse);
        }
        "pending" | "approved" if locked || audit_failed => {
            next.push("Do not approve or resume yet: supplied evidence did not verify. Resolve the missing evidence above first.".into());
            next.push(refuse);
        }
        "pending" | "approved" => {
            if drift != "unchanged" || !audit_verified {
                next.push("Safe first step: re-run this review with --workspace <PATH> and --audit <FILE> to check drift and the source timeline.".into());
            }
            if status == "approved" {
                next.push(format!("Apply the SIMULATED local append: taintlock pending resume {id} --pending-dir <STORE> --mock-sink-dir <SINK>"));
                next.push(format!("Revoke the approval: taintlock pending refuse {id} --pending-dir <STORE>"));
            } else {
                if presentable(p) {
                    next.push(format!(
                        "Approve (records a decision only): taintlock pending approve {id} --pending-dir <STORE> --mock-sink-dir <SINK> --proposal-sha256 {}",
                        str_at(p, "/proposal_sha256")
                    ));
                }
                next.push(refuse);
            }
        }
        "applied" => next.push("Nothing to do. This proves one local mock ledger line, not external delivery.".into()),
        "unknown" => next.push(format!(
            "Do not approve or resume. Inspect the record: taintlock pending show {id} --pending-dir <STORE>"
        )),
        _ => next.push("This record is closed to approval. Your local edits are still yours to keep; re-run the task if you still want the action.".into()),
    }

    let expires = u64_at(p, "/expires_unix_ms");
    let minutes_left = (!is_expired(p, now)).then(|| (expires - now) / 60_000);
    let why = match status {
        "pending" if no_ledger => "A Tier 1 action needs a decision, but the mock ledger is unavailable, so whether a simulated append happened cannot be confirmed. Verify the ledger or refuse the item. It was held because the session had recorded an untrusted read.",
        "approved" if no_ledger => "Approval is recorded, but the mock ledger is unavailable, so whether a simulated append happened cannot be confirmed. Verify the ledger or refuse the item. It was held because the session had recorded an untrusted read.",
        "pending" => "A Tier 1 action needs a decision. It was held because the session had recorded an untrusted read.",
        "approved" => "Approval is recorded, but the simulated append was not applied. Apply it or revoke it. It was held because the session had recorded an untrusted read.",
        "unknown" => "The outcome is unverified, so inspect the record before relying on it. It was held because the session had recorded an untrusted read.",
        _ => "This item was held because the session had recorded an untrusted read.",
    };
    json!({
        "what_changed": {
            "text": changed_text, "drift": drift, "digest_at_hold": view["digest_at_hold"],
            "edits": edits, "edits_total": view["edits_total"],
            "note": "Saved file edits do not show that the task was completed.",
        },
        "needs_review": {
            "needed": (status != "unknown").then(|| needs_person(status)), "text": why,
            "action": { "tool": view["tool"], "argv": view["argv"] },
            "action_sha256": p["action_sha256"], "proposal_sha256": p["proposal_sha256"],
            "expires_at": p["expires_at"], "window": view["window"], "minutes_left": minutes_left,
        },
        "after_approval": {
            "text": after_text, "approved_at": decided_at,
            "completion_evidence": status == "applied", "outcome": view["outcome"],
            "ledger_lines_for_effect": view["ledger_lines_for_effect"],
        },
        "missing_evidence": missing, "next_steps": next,
    })
}

/// Stable project label that does not show the path. It is a hash, so someone who already
/// guesses the exact path can confirm it.
fn project_ref(root: Option<&str>) -> String {
    match root.filter(|r| !r.is_empty()) {
        Some(root) => format!("project-{}", &sha256_hex(root.as_bytes())[..12]),
        None => "project-unknown".to_string(),
    }
}

fn envelope(kind: &str, status: &str, headline: String, answers: Value) -> Value {
    json!({
        "review_schema_version": REVIEW_SCHEMA_VERSION, "kind": "taintlock.review",
        "view": kind, "label": SIMULATED, "simulated": true, "read_only": true,
        "status": status, "headline": headline, "answers": answers,
        "pending_id": null, "session_id": null, "item": null, "provenance": null,
        "project_ref": project_ref(None),
    })
}

fn unverifiable_item(id: &str, reason: &str) -> Value {
    let mut v = envelope(
        "item",
        "unknown",
        format!("unknown — unverified: {reason}"),
        json!({
            "what_changed": { "text": "UNKNOWN: the record did not verify.", "drift": "UNKNOWN", "edits": [], "edits_total": null },
            "needs_review": { "needed": null, "text": "The record cannot be trusted, so its contents are not shown." },
            "after_approval": { "text": "UNKNOWN: no outcome can be derived from an unverified record.", "completion_evidence": false },
            "missing_evidence": [format!("Record integrity: {reason}.")],
            "next_steps": [format!("Do not approve or resume. Inspect the record: taintlock pending show {id} --pending-dir <STORE>")],
        }),
    );
    v["pending_id"] = json!(id);
    v
}

fn list_row(entry: &Entry, audit: &AuditLog) -> Value {
    match entry {
        Entry::Unverifiable { id, reason } => json!({
            "pending_id": id, "status": "unknown", "needs_person": false,
            "headline": format!("unknown — unverified: {reason}"),
        }),
        Entry::Verified {
            record,
            proposal,
            view,
        } => {
            let (status, headline) = status_of(record, view);
            let provenance = item_provenance(proposal, audit);
            json!({
                "pending_id": record.id, "status": status, "headline": headline,
                "needs_person": needs_person(status), "session_id": proposal["session_id"],
                "created_at": proposal["created_at"], "expires_at": proposal["expires_at"],
                "tool": view["tool"], "argv": view["argv"], "audit": view["audit"],
                "proposal_sha256": proposal["proposal_sha256"],
                "untrusted_sources": provenance["untrusted_sources"],
                "trusted_read_count": provenance["trusted_read_count"],
            })
        }
    }
}

/// Audit sessions matching the filters, newest first.
fn matching_sessions<'a>(audit: &'a AuditLog, req: &Request, now: u64) -> Vec<&'a SessionLog> {
    // Audit timestamps share one fixed-width UTC format, so text order is time order.
    let cutoff = req
        .minutes
        .map(|n| rfc3339_ms(now.saturating_sub(n.saturating_mul(60_000))));
    let mut sessions: Vec<&SessionLog> = audit
        .sessions()
        .iter()
        .filter(|s| req.session.as_ref().is_none_or(|id| id == &s.id))
        .filter(|s| cutoff.as_ref().is_none_or(|c| &s.last_at >= c))
        .collect();
    sessions.sort_by_key(|s| std::cmp::Reverse(s.last_seq));
    sessions
}

/// Holds named by the audit whose pending record is not in the store that was read.
fn absent_holds(sessions: &[&SessionLog], ids: &[String]) -> usize {
    sessions
        .iter()
        .flat_map(|s| &s.decisions)
        .filter_map(|d| d.pending_id.as_ref())
        .filter(|id| !ids.contains(id))
        .collect::<BTreeSet<_>>()
        .len()
}

/// Point from a selected item that needs nobody to others that do. `rows` are newest first.
fn items_waiting(rows: &[Value]) -> Option<Value> {
    let waiting: Vec<&Value> = rows.iter().filter(|r| r["needs_person"] == true).collect();
    if waiting.is_empty() {
        return None;
    }
    let n = waiting.len();
    let ids: Vec<&Value> = waiting
        .iter()
        .take(MAX_WAITING_IDS)
        .map(|r| &r["pending_id"])
        .collect();
    // Fixed-width UTC text, so text order is time order.
    let soonest = waiting
        .iter()
        .filter_map(|r| r["expires_at"].as_str())
        .min();
    Some(json!({
        "code": "items_waiting", "evidence": "pending_store", "simulated": true, "count": n,
        "session_id": null, "pending_ids": ids, "detail": null, "soonest_expires_at": soonest,
        "text": format!("SIMULATED: {n} other item(s) are waiting for you. Open one with --id."),
    }))
}

/// Attach the sessions of a view, and what they recorded outside the approval workflow.
fn attach_audit(v: &mut Value, audit: &AuditLog, sessions: &[&SessionLog], limit: usize) {
    v["attention"] = sessions
        .iter()
        .take(limit)
        .flat_map(|s| s.attention())
        .collect();
    v["audit"] = json!({
        "status": audit.chain_status(), "record_count": audit.records(),
        "sessions_total": sessions.len(),
        "sessions": sessions.iter().take(limit).map(|s| s.to_json()).collect::<Vec<_>>(),
        "note": "Chain checks cover internal consistency only, not authorship or a truncated tail.",
    });
}

/// Contents of a `review-bundle.json` naming a handoff by relative path.
pub(crate) fn snapshot_bundle(handoff: &str) -> Value {
    json!({ "mode": SNAPSHOT_MODE, "handoff": handoff })
}

/// Present a stored handoff. It is shown as recorded and never treated as local evidence.
fn snapshot_view(mut handoff: Value, req: &Request) -> Result<Value> {
    if req.workspace.is_some() || req.list || req.minutes.is_some() {
        return Err(perr(
            "a redacted snapshot holds one recorded item and no local records; omit --workspace, --list and --window-minutes",
        ));
    }
    let matches = |wanted: &Option<String>, key: &str| {
        wanted.as_ref().is_none_or(|w| handoff[key] == w.as_str())
    };
    if !matches(&req.id, "pending_id") || !matches(&req.session, "session_id") {
        return Err(perr("the redacted snapshot holds a different item"));
    }
    handoff["snapshot_note"] = json!(SNAPSHOT_NOTE);
    Ok(json!({
        "review_schema_version": REVIEW_SCHEMA_VERSION, "kind": "taintlock.review",
        "view": SNAPSHOT_MODE, "label": SIMULATED, "simulated": true, "read_only": true,
        "status": handoff["status"], "headline": handoff["headline"],
        "answers": {
            "what_changed": handoff["what_changed"], "needs_review": handoff["still_needs_review"],
            "after_approval": handoff["after_approval"],
            "missing_evidence": handoff["missing_evidence"], "next_steps": [handoff["next_step"]],
        },
        "pending_id": handoff["pending_id"], "session_id": handoff["session_id"],
        "item": null, "provenance": null, "project_ref": handoff["project_ref"],
        "pending_store": "none (redacted snapshot)", "snapshot_note": SNAPSHOT_NOTE,
        "snapshot": handoff,
    }))
}

/// Build the whole review. Every input is only read.
pub(crate) fn build(mut req: Request, op: &Operator<'_>) -> Result<Value> {
    if let Some(handoff) = req.locate()? {
        return snapshot_view(handoff, &req);
    }
    let now = op.clock.now_unix_ms();
    let audit = AuditLog::load(req.audit.as_deref());
    if req.store.is_none() && audit.records().is_none() {
        return Err(audit_error(&audit));
    }
    let store = match req.store.as_deref().map(PendingStore::open) {
        None => None,
        Some(Ok(store)) => Some(store),
        // An audit alone can still explain the session, so report the missing store there.
        Some(Err(_)) if audit.records().is_some() && req.id.is_none() => None,
        Some(Err(err)) => {
            return Err(perr(format!(
                "{}; pass the --pending-dir used by `taintlock run --non-interactive hold`, or --audit <FILE> alone to explain a session without held actions",
                fixed_reason(&err)
            )))
        }
    };
    let ids = match &store {
        Some(store) => store.list_ids()?,
        None => Vec::new(),
    };
    let sessions = matching_sessions(&audit, &req, now);
    let workspace = req.workspace.as_deref();

    if let Some(id) = &req.id {
        let store = store
            .as_ref()
            .ok_or_else(|| perr("--id needs --pending-store (or a --dir that contains one)"))?;
        // Surface a malformed or unknown id as an error, not as an unverified record.
        store.load(id)?;
    }

    let mut entries = Vec::new();
    let mut unverifiable = 0usize;
    for id in &ids {
        let Some(store) = &store else { break };
        let mut entry = load_entry(store, id, None, &audit, op);
        match &entry {
            Entry::Unverifiable { .. } => unverifiable += 1,
            Entry::Verified {
                proposal, record, ..
            } => {
                let created = u64_at(proposal, "/created_unix_ms");
                let session_ok = req
                    .session
                    .as_ref()
                    .is_none_or(|s| s == str_at(proposal, "/session_id"));
                let window_ok = req
                    .minutes
                    .is_none_or(|n| created <= now && now - created <= n.saturating_mul(60_000));
                if !(session_ok && window_ok) {
                    continue;
                }
                // Drift can only change the state of a record that is still open.
                let open = record.persisted_state().is_ok_and(PendingState::is_active);
                if workspace.is_some() && open {
                    entry = load_entry(store, id, workspace, &audit, op);
                }
            }
        }
        entries.push(entry);
    }
    // Newest first; the larger id wins a tie. Unverifiable records have no trusted time.
    entries.sort_by_key(|e| {
        std::cmp::Reverse(match e {
            Entry::Verified {
                record, proposal, ..
            } => (u64_at(proposal, "/created_unix_ms"), record.id.clone()),
            Entry::Unverifiable { id, .. } => (0, id.clone()),
        })
    });
    let rows: Vec<Value> = entries.iter().map(|e| list_row(e, &audit)).collect();
    let waiting = |rows: &[Value]| rows.iter().filter(|r| r["needs_person"] == true).count();

    let mut v = if req.list {
        let absent = absent_holds(&sessions, &ids);
        let mut headline = format!(
            "{} item(s), {} waiting for you, {unverifiable} unverified",
            rows.len(),
            waiting(&rows)
        );
        if absent > 0 {
            headline.push_str(&format!(
                "; the audit names {absent} held action(s) with no record here"
            ));
        }
        let status = if waiting(&rows) > 0 {
            "pending"
        } else if unverifiable + absent > 0 {
            "unknown"
        } else {
            "none"
        };
        let mut v = envelope("list", status, headline, Value::Null);
        v["items"] = json!(rows);
        attach_audit(&mut v, &audit, &sessions, MAX_JSON_SESSIONS);
        v
    } else {
        let selected = match &req.id {
            Some(id) => Some(id.clone()),
            None => rows
                .first()
                .and_then(|r| r["pending_id"].as_str().map(str::to_string)),
        };
        match (&store, selected) {
            (Some(store), Some(id)) => {
                let mut v = match load_entry(store, &id, workspace, &audit, op) {
                    Entry::Unverifiable { id, reason } => unverifiable_item(&id, &reason),
                    Entry::Verified {
                        record,
                        proposal,
                        view,
                    } => {
                        let (status, headline) = status_of(&record, &view);
                        let answers = item_answers(&record, &proposal, &view, status, now);
                        let mut v = envelope("item", status, headline, answers);
                        v["pending_id"] = json!(record.id);
                        v["session_id"] = proposal["session_id"].clone();
                        v["provenance"] = item_provenance(&proposal, &audit);
                        v["item"] = view;
                        v
                    }
                };
                let others: Vec<Value> = rows
                    .iter()
                    .filter(|r| r["pending_id"] != v["pending_id"])
                    .cloned()
                    .collect();
                v["other_items"] = json!({ "total": others.len(), "waiting_for_you": waiting(&others), "unverified": others.iter().filter(|r| r["status"] == "unknown").count() });
                let own: Vec<&SessionLog> = audit
                    .sessions()
                    .iter()
                    .filter(|s| v["session_id"] == s.id.as_str())
                    .collect();
                attach_audit(&mut v, &audit, &own, 1);
                if !v["status"].as_str().is_some_and(needs_person) {
                    if let (Some(waiting), Some(found)) =
                        (items_waiting(&others), v["attention"].as_array_mut())
                    {
                        found.insert(0, waiting);
                    }
                }
                v
            }
            _ => no_item(&req, &audit, &sessions, store.is_some(), &ids)?,
        }
    };
    let supplied = workspace.and_then(|w| fs::canonicalize(w).ok());
    let supplied = supplied.as_ref().map(|w| w.to_string_lossy());
    v["project_ref"] = json!(project_ref(
        v["item"]["project"].as_str().or(supplied.as_deref())
    ));
    v["pending_store"] = json!(match (&store, &req.store) {
        (Some(_), _) => "read",
        (None, Some(_)) => "not found",
        (None, None) => "not supplied",
    });
    Ok(v)
}

fn audit_error(audit: &AuditLog) -> TaintLockError {
    perr(format!(
        "no pending item was found and the audit did not verify: {}; no session is explained from it",
        audit.chain_status()
    ))
}

/// Useful empty state: explain the audited sessions without inventing a pending record.
fn no_item(
    req: &Request,
    audit: &AuditLog,
    sessions: &[&SessionLog],
    store_read: bool,
    ids: &[String],
) -> Result<Value> {
    if req.audit.is_some() && audit.records().is_none() {
        return Err(audit_error(audit));
    }
    // Holds are checked in every matching session; counts describe only the sessions shown.
    let limit = if req.latest { 1 } else { MAX_JSON_SESSIONS };
    let decisions = || sessions.iter().take(limit).flat_map(|s| &s.decisions);
    let count = |outcome: &str| decisions().filter(|d| d.outcome == outcome).count();
    let absent = absent_holds(sessions, ids);
    let (status, headline) = if absent > 0 {
        (
            "unknown",
            format!(
                "unknown — the audit records {} held action(s) whose pending record is {}",
                absent,
                if store_read {
                    "missing from this store"
                } else {
                    "not available here"
                }
            ),
        )
    } else if !store_read {
        (
            "none",
            "no pending item — no pending store was read; the audit records no held action"
                .to_string(),
        )
    } else if ids.is_empty() {
        (
            "none",
            "no pending item — this store is empty; nothing is waiting for your approval"
                .to_string(),
        )
    } else {
        (
            "none",
            format!(
                "no pending item matches these filters ({} in the store)",
                ids.len()
            ),
        )
    };
    let late = decisions()
        .filter(|d| d.event_type == LATE_APPROVAL_EVENT)
        .count();
    let refused = |category: &'static str| {
        decisions().filter(move |d| d.refuses_action() && d.category == category)
    };
    // How many other policy refusals carry this pre-human verdict on this basis.
    let refused_by = |basis: &str, value: &str| {
        refused(POLICY)
            .filter(|d| d.event_type != LATE_APPROVAL_EVENT)
            .filter(|d| d.rule["basis"] == basis && (value.is_empty() || d.rule["value"] == value))
            .count()
    };
    // The proxy's own record of a call that the supervisor judged under another record.
    let unnamed_rule = refused(POLICY)
        .filter(|d| d.event_type != LATE_APPROVAL_EVENT && d.rule.is_null())
        .count();
    let denial_text = |total: usize| {
        let mut text = format!(
            "{total} action(s) were denied. A denial is final; it is not waiting for approval."
        );
        for (n, why) in [
            (refused_by("recorded", "deny"), "refused outright by a deny rule."),
            (
                refused_by("recorded", "prompt"),
                "stopped by a prompt rule: the policy asked for a person, and no approval was given for them.",
            ),
            (
                late,
                "approved by a person only after the caller had stopped waiting, so that approval had no effect.",
            ),
            (
                refused_by("inferred", ""),
                "refused by a deny rule or an unapproved prompt; the audit does not record which.",
            ),
            (
                unnamed_rule,
                "refused by the MCP proxy; its record does not name the policy rule.",
            ),
            (
                refused(SESSION_INTEGRITY).count(),
                "refused because the session's gates were closed, or recorded because its hook evidence failed. No policy rule decided these.",
            ),
            (
                refused(MCP_UNSUPERVISED).count(),
                "refused because the MCP proxy had no decision from a supervisor.",
            ),
            (
                refused(BOUNDARY).count(),
                "refused at a network, secret, file, control or hook boundary, before any taint rule applied.",
            ),
            (
                refused(OTHER).count(),
                "refused for a reason this review does not classify.",
            ),
        ] {
            if n > 0 {
                text.push_str(&format!(" {n} of them: {why}"));
            }
        }
        text
    };
    let refusals = decisions().filter(|d| d.refuses_action()).count();
    let stops: u64 = sessions.iter().take(limit).map(|s| s.server_stops).sum();
    let stop_text = match stops {
        0 => String::new(),
        n => format!(" {n} MCP server stop(s) were recorded. A stop ends that server for the session; it is not an action waiting for approval."),
    };
    let approved_once = count("approved_once_in_session");
    let undelivered = match count("approval_not_delivered") {
        0 => String::new(),
        n => format!(" {n} of these approvals could not be delivered: the caller had gone, so it did not act on it."),
    };
    let mut missing = Vec::new();
    if audit.records().is_none() {
        missing.push("Audit timeline: not supplied, so no session can be explained.");
    } else if sessions.is_empty() {
        missing.push("Audit timeline: no session matches.");
    }
    if !store_read {
        missing.push("Pending store: not read, so current pending state is unknown.");
    }
    missing.push("Not recorded by TaintLock: file edits without a hold, the policy file revision, and any external delivery.");
    let next = if absent > 0 {
        "Supply the --pending-store that holds these records before deciding anything."
    } else if audit.records().is_none() {
        "Re-run with --audit <FILE> to see what the last session read and which actions were denied."
    } else {
        "Nothing to approve. Check your own diff (for example `git diff`) before you treat the task as done."
    };
    let mut v = envelope(
        "session",
        status,
        headline,
        json!({
            "what_changed": {
                "text": "UNKNOWN: without a hold TaintLock records no workspace digest or edit list.",
                "drift": "UNKNOWN", "edits": [], "edits_total": null,
                "note": "A command that exited does not show that the task was completed.",
            },
            "needs_review": {
                "needed": if absent > 0 { Value::Null } else { json!(false) },
                "text": match (absent > 0, sessions.is_empty(), refusals) {
                    (true, _, _) => "A held action may still be waiting. Its pending record was not found here.".to_string(),
                    (_, true, _) => "No held action was found.".to_string(),
                    (_, _, 0) => format!("No action was denied in the sessions shown.{stop_text}"),
                    (_, _, n) => format!("{}{stop_text}", denial_text(n)),
                },
            },
            "after_approval": {
                "text": if approved_once > 0 {
                    format!("{approved_once} action(s) were approved once during the session.{undelivered} The audit records that permission, not the result.")
                } else {
                    "No approval is recorded.".to_string()
                },
                "completion_evidence": false,
            },
            "missing_evidence": missing, "next_steps": [next],
        }),
    );
    attach_audit(&mut v, audit, sessions, limit);
    v["provenance"] = json!({ "scope": SCOPE_NOTE });
    Ok(v)
}

// ---------------------------------------------------------------------------------------
// Handoff: built field by field from an allow-list, never by filtering the full review
// ---------------------------------------------------------------------------------------

/// Opaque stand-in for a private name. Equal names in the same role share one alias.
fn alias(role: &str, name: &str) -> String {
    if name.is_empty() {
        return OMITTED.to_string();
    }
    format!("{role}-{}", &sha256_hex(name.as_bytes())[..8])
}

fn safe_source(s: &Value) -> String {
    let source = s["source"].as_str().unwrap_or_default();
    let role = match s["surface"].as_str() {
        Some("mcp") => "mcp:source",
        Some("http") => "http:source",
        _ if source.contains("://") => "http:source",
        _ => "source",
    };
    alias(role, source)
}

/// Event names TaintLock itself writes for reads and decisions.
fn safe_event(v: &Value) -> &'static str {
    const KNOWN: [&str; 33] = [
        HELD_EVENT_TYPE,
        "hook_call_conflict",
        "hook_orphan_completion",
        "hook_session_incomplete",
        "hook_session_invalidated",
        "hook_sink_refused",
        "hook_tool_denied",
        "egress_denied",
        "http_body_too_large",
        "http_upgrade_denied",
        "ipc_auth_denied",
        "mcp_malformed_message_killed",
        "mcp_oversized_response_killed",
        "mcp_rug_pull_killed",
        "mcp_schema_pin_denied",
        "mcp_sink_denied",
        "mcp_unsolicited_response_dropped",
        "mcp_unsupervised_no_protection",
        "mcp_untrusted_read",
        "plaintext_secret_denied",
        "recorded_in_pending_record",
        "secret_injection_denied",
        "source_read_observed",
        "taint_clear_denied",
        "taint_cleared_by_admin",
        "taint_cleared_by_human",
        "taint_marked_sensitive",
        "taint_marked_untrusted",
        "taint_sink_allowed",
        "taint_sink_approval_late",
        "taint_sink_approval_undelivered",
        "taint_sink_approved_once",
        "taint_sink_denied",
    ];
    KNOWN.into_iter().find(|k| v == k).unwrap_or("other_event")
}

fn safe_rule(rule: &Value) -> Value {
    if rule.is_null() {
        return Value::Null;
    }
    json!({
        "trigger": rule["trigger"], "rule": rule["rule"], "value": rule["value"],
        "policy_rule_id": rule["policy_rule_id"].as_str().filter(|id| RULE_IDS.contains(id)),
        "basis": rule["basis"],
    })
}

fn safe_hash(v: &Value) -> &str {
    v.as_str().filter(|s| is_hex64(s)).unwrap_or(OMITTED)
}

fn safe_time(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| {
        s.len() <= 40
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'T' | b'Z' | b':' | b'.' | b'+' | b'-'))
    })
}

fn safe_session(v: &Value) -> String {
    let id = v.as_str().unwrap_or_default();
    // Supervisor ids are random labels, not credentials.
    let minted = id
        .strip_prefix("sess_")
        .is_some_and(|x| x.len() == 16 && x.bytes().all(|b| b.is_ascii_hexdigit()));
    if minted {
        id.to_string()
    } else {
        alias("session", id)
    }
}

/// What a shell action would do, in words. Built from known subcommands only, because every
/// other argument may carry private text, and never spelled as a command someone could run.
fn safe_operation(tool: &str, args: &[&str]) -> String {
    let first = args.first().copied().unwrap_or_default();
    let fixed = match (tool, first) {
        ("gh", "api") => "call the GitHub API",
        ("gh", _) => return github_operation(first, args.get(1).copied().unwrap_or_default()),
        ("git", "push") => "push to a Git remote",
        ("git", "fetch") => "fetch from a Git remote",
        ("git", "pull") => "pull from a Git remote",
        ("git", "clone") => "clone a Git repository",
        ("git", "ls-remote") => "list references on a Git remote",
        ("git", "remote") => "manage Git remotes",
        ("git", "submodule") => "manage Git submodules",
        ("git", _) => "Git network operation",
        _ => "network shell operation",
    };
    fixed.to_string()
}

fn github_operation(noun: &str, verb: &str) -> String {
    let noun = match noun {
        "issue" => "GitHub issue",
        "pr" => "GitHub pull request",
        "release" => "GitHub release",
        "repo" => "GitHub repository",
        "workflow" => "GitHub workflow",
        "run" => "GitHub workflow run",
        "gist" => "GitHub gist",
        _ => return "GitHub network operation".to_string(),
    };
    let verb = match verb {
        "comment" => "comment on",
        "upload" => "upload files to",
        "create" | "edit" | "close" | "merge" | "delete" | "reopen" | "review" | "view" => verb,
        // A held event records only the first argument.
        _ => return format!("{noun} operation"),
    };
    format!("{verb} a {noun}")
}

fn safe_sources(sources: &Value) -> Vec<Value> {
    const LABELS: [&str; 5] = [
        UNTRUSTED_READ,
        "SENSITIVE_READ",
        TRUSTED_OBSERVED,
        UNTRUSTED_OBSERVED,
        UNCLASSIFIED_OBSERVED,
    ];
    sources
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let source = if s["source"].is_null() {
                Value::Null
            } else {
                Value::String(safe_source(s))
            };
            let mut row = json!({
                "surface": s["surface"], "source": source,
                "event_type": safe_event(&s["event_type"]),
                "timestamp": safe_time(&s["timestamp"]), "audit_seq": s["audit_seq"].as_u64(),
                "label": s["label"].as_str().filter(|l| l.split(", ").all(|x| LABELS.contains(&x))),
            });
            if s["evidence"] == READ_INTENT_LABEL {
                row["evidence"] = json!(READ_INTENT_LABEL);
            }
            if s["restored"] == true {
                row["restored"] = json!(true);
            }
            row
        })
        .collect()
}

fn safe_decision(d: &Value) -> Value {
    const HTTP_METHODS: [&str; 9] = [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
    ];
    let surface = d["surface"].as_str().unwrap_or_default();
    let (target, method) = (str_at(d, "/target"), str_at(d, "/method"));
    let (target, operation) = match surface {
        "shell" if SHIMMED_TOOLS.contains(&target) => {
            // A held event records only the first argument, as the method.
            let mut args: Vec<&str> = str_at(d, "/path").split_whitespace().collect();
            if args.is_empty() {
                args.push(method);
            }
            (target.to_string(), safe_operation(target, &args))
        }
        "mcp" => (alias("mcp:server", target), alias("tool", method)),
        "http" => (
            alias("http:host", target),
            if HTTP_METHODS.contains(&method) {
                method.to_string()
            } else {
                "[operation omitted]".to_string()
            },
        ),
        _ => (alias("target", target), "[operation omitted]".to_string()),
    };
    json!({
        "outcome": d["outcome"], "event_type": safe_event(&d["event_type"]),
        "surface": surface, "target": target, "operation": operation,
        "timestamp": safe_time(&d["timestamp"]), "audit_seq": d["audit_seq"],
        "policy_rule": safe_rule(&d["policy_rule"]), "observed_source_seqs": d["observed_source_seqs"],
        "pending_id": d["pending_id"].as_str().filter(|id| is_valid_pending_id(id)),
    })
}

/// Plain guidance for the reader. It names no command, option or location.
fn handoff_step(v: &Value) -> &'static str {
    let item = &v["item"];
    let status = v["status"].as_str().unwrap_or("unknown");
    if item.is_null() {
        return match status {
            "none" => "Nothing is waiting for a decision here. Check the local changes before treating the task as done.",
            _ => "Do not rely on this item yet. Ask the operator to find and verify the original record before anyone decides.",
        };
    }
    if ledger_unavailable(item) {
        return "Ask the operator to restore or verify the mock ledger before relying on any outcome. An open item should not be approved until then; refusing it is safe.";
    }
    let blocked = item["next"].as_str().is_some_and(|n| n.starts_with("none"))
        || item["audit"]
            .as_str()
            .is_some_and(|a| a.starts_with("UNVERIFIED"));
    match status {
        "pending" | "approved" if blocked => "Ask the operator to resolve the missing evidence first. Until then the item should not be approved or applied; refusing it is safe.",
        "pending" => "Ask the operator to review the exact proposal and its sources, then approve or refuse it before the window closes.",
        "approved" => "Ask the operator to either apply the simulated local append or revoke the approval. Approval alone has sent nothing.",
        "applied" => "Nothing is left to decide. The evidence covers one simulated local append, not external delivery.",
        "refused" | "cancelled" => "Nothing is left to decide. The local edits were kept; repeat the task only if the action is still wanted.",
        "expired" | "stale" => "This item can no longer be approved. Review the current local changes and repeat the task if the action is still wanted.",
        _ => "Do not approve or apply this item. Ask the operator to inspect the original record, because its outcome is unverified.",
    }
}

/// Minimal teammate summary. It carries no path to the store and no command to run.
pub(crate) fn handoff(v: &Value) -> Value {
    if v["view"] == SNAPSHOT_MODE {
        // An opened snapshot already passed the 1 MiB reader limit; preserve its evidence intact.
        // Only drop the reader-injected `snapshot_note` if adding it would push compact JSON over
        // `MAX_SNAPSHOT_BYTES`.
        let mut doc = v["snapshot"].clone();
        let limit = MAX_SNAPSHOT_BYTES as usize;
        if compact_json_len(&doc) > limit && doc["snapshot_note"] == SNAPSHOT_NOTE {
            if let Some(obj) = doc.as_object_mut() {
                obj.remove("snapshot_note");
            }
        }
        return doc;
    }
    let a = &v["answers"];
    let changed = &a["what_changed"];
    let needs = &a["needs_review"];
    let after = &a["after_approval"];
    let argv: Vec<&str> = needs["action"]["argv"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let action = needs["action"]["tool"].as_str().map(|tool| {
        json!({
            "tool": if SHIMMED_TOOLS.contains(&tool) { tool } else { OMITTED },
            "operation": safe_operation(tool, &argv),
            "argument_count": argv.len(), "arguments": "omitted",
        })
    });
    let edits: Vec<Value> = changed["edits"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, e)| json!({ "path": format!("file-{:02}", i + 1), "change": e["change"] }))
        .collect();
    // The detail of a failed check stays with the operator.
    let unverified = v["view"] == "item" && v["item"].is_null();
    let (headline, missing) = if unverified {
        (
            json!("unknown — unverified: the record did not verify"),
            json!(["Record integrity: the record did not verify."]),
        )
    } else {
        (v["headline"].clone(), a["missing_evidence"].clone())
    };
    let sessions: Vec<Value> = v["audit"]["sessions"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_TEXT_SESSIONS)
        .map(|s| {
            let sources = safe_sources(&s["observed_sources"]);
            json!({
                "session_id": safe_session(&s["session_id"]), "ended": s["ended"],
                "started_at": safe_time(&s["started_at"]), "last_event_at": safe_time(&s["last_event_at"]),
                "untrusted_sources": untrusted_only(&sources),
                "trusted_read_count": s["trusted_read_count"].as_u64(),
                "observed_sources": sources,
                "decisions": s["decisions"].as_array().into_iter().flatten().map(safe_decision).collect::<Vec<_>>(),
            })
        })
        .collect();
    let sources = safe_sources(&v["provenance"]["observed_sources"]);
    let mut doc = json!({
        "review_schema_version": REVIEW_SCHEMA_VERSION, "kind": HANDOFF_KIND,
        "label": SIMULATED, "simulated": true, "read_only": true, "execution_authority": "none",
        "notice": "Information only. This summary cannot approve, resume or send anything. Decisions belong to the operator who holds the pending store.",
        "project_ref": v["project_ref"], "status": v["status"], "headline": headline,
        "next_step": handoff_step(v), "pending_id": v["pending_id"],
        "session_id": v["session_id"].as_str().map(|_| safe_session(&v["session_id"])),
        "what_changed": {
            "text": changed["text"], "drift": changed["drift"], "note": changed["note"],
            "digest_at_hold": changed["digest_at_hold"].as_str().map(|_| safe_hash(&changed["digest_at_hold"])),
            "edited_paths": edits, "edits_total": changed["edits_total"],
        },
        "still_needs_review": {
            "needed": needs["needed"], "text": needs["text"], "action": action,
            "action_sha256": needs["action_sha256"].as_str().map(|_| safe_hash(&needs["action_sha256"])),
            "proposal_sha256": needs["proposal_sha256"].as_str().map(|_| safe_hash(&needs["proposal_sha256"])),
            "expires_at": safe_time(&needs["expires_at"]),
            "policy_rule": safe_rule(&v["provenance"]["policy_rule"]),
            "untrusted_sources": untrusted_only(&sources),
            "trusted_read_count": v["provenance"]["trusted_read_count"].as_u64(),
            "observed_sources": sources,
            "scope": v["provenance"]["scope"],
        },
        "after_approval": {
            "text": after["text"], "approved_at": after["approved_at"],
            "completion_evidence": after["completion_evidence"],
        },
        "missing_evidence": missing, "audit_status": v["audit"]["status"],
        "sessions": sessions,
        "omitted": "File names, file contents, command arguments, URLs, paths, and the names of sources, servers, tools and hosts are left out. Labels such as file-01, source-<hash> and project-<hash> stand in for them; a short hash can confirm a name the reader already guesses.",
    });
    bound_handoff_snapshot(&mut doc);
    doc
}

fn pretty_json_len(v: &Value) -> usize {
    serde_json::to_string_pretty(v)
        .map(|s| s.len() + 1)
        .unwrap_or(usize::MAX)
}

fn compact_json_len(v: &Value) -> usize {
    serde_json::to_string(v)
        .map(|s| s.len())
        .unwrap_or(usize::MAX)
}

/// Serialize a redacted handoff within `MAX_SNAPSHOT_BYTES` so `review --dir` can always reopen it.
/// Uses pretty JSON when it fits, falls back to compact JSON for near-limit re-exports, and fails
/// explicitly if even compact JSON would exceed the reader limit.
pub(crate) fn format_handoff_json(doc: &Value) -> Result<String> {
    let limit = MAX_SNAPSHOT_BYTES as usize;
    let pretty = serde_json::to_string_pretty(doc)
        .map(|s| format!("{s}\n"))
        .map_err(|_| perr("could not encode the redacted handoff"))?;
    if pretty.len() <= limit {
        return Ok(pretty);
    }
    let compact =
        serde_json::to_string(doc).map_err(|_| perr("could not encode the redacted handoff"))?;
    if compact.len() < limit {
        return Ok(format!("{compact}\n"));
    }
    if compact.len() <= limit {
        return Ok(compact);
    }
    Err(perr(format!(
        "redacted handoff is too large ({} bytes; maximum is {MAX_SNAPSHOT_BYTES} bytes)",
        compact.len()
    )))
}

fn append_missing_evidence(doc: &mut Value, note: String) {
    if let Some(missing) = doc["missing_evidence"].as_array_mut() {
        if !missing.iter().any(|v| v.as_str() == Some(note.as_str())) {
            missing.push(json!(note));
        }
    } else {
        doc["missing_evidence"] = json!([note]);
    }
}

/// Fold repeated `(event_type, source, label, restored)` rows in a redacted handoff so a noisy session
/// stays reopenable under `MAX_SNAPSHOT_BYTES` while keeping every distinct source and repeat count.
fn fold_handoff_sources(sources: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut index: BTreeMap<(String, String, String, bool), usize> = BTreeMap::new();
    for s in sources {
        let key = (
            s["event_type"].to_string(),
            s["source"].to_string(),
            s["label"].to_string(),
            s["restored"] == true,
        );
        if let Some(&at) = index.get(&key) {
            let extra = s["repeat_count"].as_u64().unwrap_or(0).saturating_add(1);
            let count = out[at]["repeat_count"]
                .as_u64()
                .unwrap_or(0)
                .saturating_add(extra);
            out[at]["repeat_count"] = json!(count);
            let last_seq = s["last_audit_seq"]
                .as_u64()
                .or_else(|| s["audit_seq"].as_u64());
            if let Some(seq) = last_seq {
                let prev = out[at]["last_audit_seq"]
                    .as_u64()
                    .or_else(|| out[at]["audit_seq"].as_u64())
                    .unwrap_or(0);
                out[at]["last_audit_seq"] = json!(prev.max(seq));
            }
        } else {
            index.insert(key, out.len());
            out.push(s.clone());
        }
    }
    out
}

/// Keep up to `cap` source rows while prioritizing distinct untrusted source names first, then
/// remaining untrusted rows, then other rows, and restoring original recorded order among kept rows.
fn cap_preserving_untrusted(rows: &[Value], cap: usize) -> Vec<Value> {
    if rows.len() <= cap {
        return rows.to_vec();
    }
    if cap == 0 {
        return Vec::new();
    }
    let mut chosen = vec![false; rows.len()];
    let mut picked = 0usize;

    let mut best_for_source: BTreeMap<String, (u8, usize)> = BTreeMap::new();
    let mut source_order: Vec<String> = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if !is_untrusted(row) {
            continue;
        }
        let name = row["source"].to_string();
        let rank = match row["event_type"].as_str() {
            Some("mcp_untrusted_read") => 0,
            Some("taint_marked_untrusted") => 1,
            _ => 2,
        };
        match best_for_source.get_mut(&name) {
            Some((best_rank, best_idx)) => {
                if rank < *best_rank {
                    *best_rank = rank;
                    *best_idx = i;
                }
            }
            None => {
                source_order.push(name.clone());
                best_for_source.insert(name, (rank, i));
            }
        }
    }
    for name in source_order {
        if picked >= cap {
            break;
        }
        let idx = best_for_source[&name].1;
        chosen[idx] = true;
        picked += 1;
    }

    for (i, row) in rows.iter().enumerate() {
        if picked >= cap {
            break;
        }
        if !chosen[i] && is_untrusted(row) {
            chosen[i] = true;
            picked += 1;
        }
    }

    for slot in &mut chosen {
        if picked >= cap {
            break;
        }
        if !*slot {
            *slot = true;
            picked += 1;
        }
    }

    rows.iter()
        .enumerate()
        .filter(|&(i, _)| chosen[i])
        .map(|(_, row)| row.clone())
        .collect()
}

fn rewrite_handoff_sources(container: &mut Value, transform: impl Fn(&[Value]) -> Vec<Value>) {
    if container
        .get("observed_sources")
        .and_then(Value::as_array)
        .is_none()
    {
        return;
    }
    let current = array(&container["observed_sources"]).to_vec();
    let updated = transform(&current);
    container["untrusted_sources"] = json!(untrusted_only(&updated));
    container["observed_sources"] = json!(updated);
}

/// Keep exported redacted handoffs within `MAX_SNAPSHOT_BYTES` so `review --dir` can reopen them.
fn bound_handoff_snapshot(doc: &mut Value) {
    let limit = MAX_SNAPSHOT_BYTES as usize;
    if pretty_json_len(doc) <= limit {
        return;
    }
    // 1. Fold repeated reads of the same redacted source/event/label.
    rewrite_handoff_sources(&mut doc["still_needs_review"], fold_handoff_sources);
    if let Some(sessions) = doc["sessions"].as_array_mut() {
        for s in sessions {
            rewrite_handoff_sources(s, fold_handoff_sources);
        }
    }
    if pretty_json_len(doc) <= limit {
        return;
    }
    // 2a. Drop listed trusted reads (totals remain in `trusted_read_count`) and disclose it.
    let mut dropped_trusted = 0usize;
    let mut drop_trusted_from = |c: &mut Value| {
        if c.get("observed_sources")
            .and_then(Value::as_array)
            .is_none()
            || !c["trusted_read_count"].is_u64()
        {
            return;
        }
        let current = array(&c["observed_sources"]).to_vec();
        let kept: Vec<Value> = current
            .iter()
            .filter(|s| s["label"] != TRUSTED_OBSERVED)
            .cloned()
            .collect();
        dropped_trusted += current.len() - kept.len();
        c["untrusted_sources"] = json!(untrusted_only(&kept));
        c["observed_sources"] = json!(kept);
    };
    drop_trusted_from(&mut doc["still_needs_review"]);
    if let Some(sessions) = doc["sessions"].as_array_mut() {
        for s in sessions {
            drop_trusted_from(s);
        }
    }
    if dropped_trusted > 0 {
        append_missing_evidence(
            doc,
            format!(
                "Snapshot size limit: omitted {dropped_trusted} listed trusted source row(s) (totals remain in trusted_read_count) so the redacted handoff fits within the {MAX_SNAPSHOT_BYTES}-byte limit."
            ),
        );
    }
    if pretty_json_len(doc) <= limit {
        return;
    }
    // 2b. Omit per-decision `observed_source_seqs` links if still over the limit, and disclose it.
    let mut omitted_decision_links = 0usize;
    if let Some(sessions) = doc["sessions"].as_array_mut() {
        for s in sessions {
            if let Some(decisions) = s["decisions"].as_array_mut() {
                for d in decisions {
                    if !array(&d["observed_source_seqs"]).is_empty() {
                        omitted_decision_links += 1;
                        d["observed_source_seqs"] = json!([]);
                    }
                }
            }
        }
    }
    if omitted_decision_links > 0 {
        append_missing_evidence(
            doc,
            format!(
                "Snapshot size limit: omitted per-decision source links (observed_source_seqs) on {omitted_decision_links} decision(s) so the redacted handoff fits within the {MAX_SNAPSHOT_BYTES}-byte limit."
            ),
        );
    }
    if pretty_json_len(doc) <= limit {
        return;
    }
    // 3. Final safety valve for thousands of distinct sources: cap arrays while prioritizing
    // distinct untrusted source names, restoring audit order, and disclosing the omission.
    let mut omitted = 0usize;
    let mut cap = 512usize;
    let safe_limit = limit.saturating_sub(1024);
    loop {
        let mut cut_container = |c: &mut Value| {
            if c.get("observed_sources")
                .and_then(Value::as_array)
                .is_none()
            {
                return;
            }
            let current = array(&c["observed_sources"]).to_vec();
            if current.len() > cap {
                omitted += current.len() - cap;
                let kept = cap_preserving_untrusted(&current, cap);
                c["untrusted_sources"] = json!(untrusted_only(&kept));
                c["observed_sources"] = json!(kept);
            }
        };
        cut_container(&mut doc["still_needs_review"]);
        if let Some(sessions) = doc["sessions"].as_array_mut() {
            for s in sessions {
                cut_container(s);
            }
        }
        if pretty_json_len(doc) <= safe_limit || cap == 0 {
            break;
        }
        cap /= 2;
    }
    if omitted > 0 {
        append_missing_evidence(
            doc,
            format!(
                "Snapshot size limit: omitted {omitted} additional source entry(ies) (retaining distinct untrusted sources first) so the redacted handoff fits within the {MAX_SNAPSHOT_BYTES}-byte limit."
            ),
        );
    }
}

// ---------------------------------------------------------------------------------------
// Plain text. No colour or cursor control is ever emitted.
// ---------------------------------------------------------------------------------------

fn shown(v: &Value) -> String {
    match v {
        Value::Null => "UNKNOWN".to_string(),
        Value::String(s) => display(s),
        other => display(&other.to_string()),
    }
}

/// The summary of what needs a person, escaped like any other value. It grows with each kind of
/// refusal, so the length limit of one value applies to each sentence, and `MAX_SUMMARY` to all.
fn summary(v: &Value) -> String {
    match v.as_str() {
        Some(text) if text.chars().count() <= MAX_SUMMARY => {
            text.split_inclusive(". ").map(display).collect()
        }
        _ => shown(v),
    }
}

fn command_text(tool: &Value, argv: &Value) -> String {
    let mut out = shown(tool);
    for arg in argv.as_array().into_iter().flatten() {
        out.push_str(&format!(" \"{}\"", shown(arg)));
    }
    out
}

fn yes_no(needed: &Value) -> &'static str {
    match needed.as_bool() {
        Some(true) => "YES.",
        Some(false) => "NO.",
        None => "UNKNOWN.",
    }
}

fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn push_more(out: &mut Vec<String>, total: usize) {
    if total > MAX_TEXT_ROWS {
        out.push(format!(
            "   ... {} more in the JSON output",
            total - MAX_TEXT_ROWS
        ));
    }
}

/// Print the sources of a value that carries `observed_sources`. Untrusted reads come first and
/// every distinct one is printed, because they are why a later action is gated. Trusted reads
/// next to them are only counted; on their own they are listed like any other row.
fn push_sources(out: &mut Vec<String>, v: &Value) {
    let sources = array(&v["observed_sources"]);
    // One untrusted MCP read is logged as an observation, as an untrusted read and as a mark
    // on the session; show it once.
    let key = |s: &Value| (s["event_type"].to_string(), s["source"].to_string());
    // A label that was raised again is no read, so it neither hides one nor counts as a repeat.
    let restored = |s: &Value| s["restored"] == true;
    let reads = sources.iter().filter(|s| !restored(s));
    let seen: BTreeSet<_> = reads.map(key).collect();
    let logged = |kind: &str, s: &Value| {
        seen.contains(&(Value::from(kind).to_string(), s["source"].to_string()))
    };
    let (trusted, others): (Vec<&Value>, Vec<&Value>) = sources
        .iter()
        .filter(|s| match s["event_type"].as_str() {
            _ if restored(s) => true,
            Some("taint_marked_untrusted") => !logged("mcp_untrusted_read", s),
            Some("source_read_observed") if s["label"] == UNTRUSTED_OBSERVED => {
                !logged("mcp_untrusted_read", s) && !logged("taint_marked_untrusted", s)
            }
            _ => true,
        })
        .partition(|s| s["label"] == TRUSTED_OBSERVED);

    // Repeated reads of one source share a row, so no other source is pushed out of view.
    let mut rows: Vec<(&Value, Vec<&Value>)> = Vec::new();
    let mut index = BTreeMap::new();
    for s in others {
        let at = *index
            .entry((key(s), s["label"].to_string(), restored(s)))
            .or_insert(rows.len());
        match rows.get_mut(at) {
            Some((_, repeats)) => repeats.push(s),
            None => rows.push((s, Vec::new())),
        }
    }
    rows.sort_by_key(|(s, _)| !is_untrusted(s));
    let only_trusted = rows.is_empty();
    if only_trusted {
        rows.extend(trusted.iter().take(MAX_TEXT_ROWS).map(|s| (*s, Vec::new())));
    }
    for (s, repeats) in &rows {
        let place = match s["audit_seq"].as_u64() {
            Some(seq) => format!("audit #{seq} at {}", shown(&s["timestamp"])),
            None => "no audit position".to_string(),
        };
        let mut repeat_total = s["repeat_count"].as_u64().unwrap_or(0);
        for r in repeats {
            let extra = r["repeat_count"].as_u64().unwrap_or(0).saturating_add(1);
            repeat_total = repeat_total.saturating_add(extra);
        }
        let last_seq = repeats
            .last()
            .map(|last| {
                if last["last_audit_seq"].is_u64() {
                    &last["last_audit_seq"]
                } else {
                    &last["audit_seq"]
                }
            })
            .or_else(|| {
                (repeat_total > 0 && !s["last_audit_seq"].is_null()).then(|| &s["last_audit_seq"])
            });
        let again = match (repeat_total, last_seq) {
            (n, Some(seq)) if n > 0 => {
                format!("; repeated {n} time(s), last at audit #{}", shown(seq))
            }
            (n, None) if n > 0 => format!("; repeated {n} time(s)"),
            _ => String::new(),
        };
        let attempted = if s["evidence"] == READ_INTENT_LABEL {
            format!("; {READ_INTENT_LABEL}, no evidence that bytes were read")
        } else {
            String::new()
        };
        out.push(format!(
            "   {}  {}: {} -> {} ({place}{again}{attempted})",
            if restored(s) { "Restored" } else { "Observed" },
            shown(&s["event_type"]),
            shown(&s["source"]),
            shown(&s["label"])
        ));
    }

    // Snapshots written before the count existed still list their trusted reads (possibly folded).
    let listed: u64 = trusted.iter().fold(0u64, |acc, s| {
        let represented = s["repeat_count"].as_u64().unwrap_or(0).saturating_add(1);
        acc.saturating_add(represented)
    });
    let total = v["trusted_read_count"].as_u64().unwrap_or(listed);
    if total
        > if only_trusted {
            MAX_TEXT_ROWS as u64
        } else {
            0
        }
    {
        let where_listed = if total > listed {
            format!("{listed} of them listed in the JSON output")
        } else {
            "listed in the JSON output".to_string()
        };
        out.push(format!(
            "   Trusted   {total} trusted read(s) observed ({where_listed})"
        ));
    }
}

/// Say so when a held action has no candidate for the untrusted read that gated it.
fn push_unnamed_source(out: &mut Vec<String>, v: &Value) {
    let named_untrusted = array(&v["observed_sources"])
        .iter()
        .any(|s| is_untrusted(s) && s["source"].as_str().is_some_and(|n| !n.is_empty()));
    if !named_untrusted {
        out.push("   This evidence does not name the untrusted source.".to_string());
    }
}

/// One line of the list view: distinct untrusted sources first, then the trusted reads as a
/// count. `None` when neither is known.
fn list_reads(v: &Value) -> Option<String> {
    let mut names: Vec<&Value> = Vec::new();
    let mut seen = BTreeSet::new();
    for s in array(&v["untrusted_sources"]) {
        if seen.insert(s["source"].to_string()) {
            names.push(&s["source"]);
        }
    }
    let mut parts = Vec::new();
    if !names.is_empty() {
        let first: Vec<String> = names
            .iter()
            .take(MAX_LIST_SOURCES)
            .map(|n| shown(n))
            .collect();
        let more = match names.len().saturating_sub(MAX_LIST_SOURCES) {
            0 => String::new(),
            n => format!(" and {n} more untrusted source(s)"),
        };
        parts.push(format!("untrusted: {}{more}", first.join(", ")));
    }
    if let Some(n) = v["trusted_read_count"].as_u64().filter(|n| *n > 0) {
        parts.push(format!("{n} trusted read(s)"));
    }
    (!parts.is_empty()).then(|| parts.join(" | "))
}

fn push_rule(out: &mut Vec<String>, rule: &Value) {
    if !rule.is_null() {
        let name = [&rule["rule"], &rule["policy_rule_id"]]
            .into_iter()
            .find(|v| v.is_string())
            .unwrap_or(&Value::Null);
        let detail = match rule["basis_detail"].as_str() {
            Some(detail) => format!(": {}", display(detail)),
            None => String::new(),
        };
        out.push(format!(
            "   Rule      {} = {} ({}{detail})",
            shown(name),
            shown(&rule["value"]),
            shown(&rule["basis"])
        ));
    }
}

/// Say why an action was refused when no policy rule explains it. Other rows get a line only for
/// a reason that was recorded.
fn push_why(out: &mut Vec<String>, d: &Value) {
    let refused = d["outcome"] == "denied" || d["outcome"] == "killed";
    let reason = d["reason"].as_str().filter(|r| !r.is_empty());
    if d["policy_rule"].is_null() && (refused || reason.is_some()) {
        out.push(format!(
            "   Why       {}: {}",
            shown(&d["category"]),
            reason.map_or_else(|| "reason not recorded".to_string(), display)
        ));
    }
}

fn push_sessions(out: &mut Vec<String>, audit: &Value) {
    let sessions = array(&audit["sessions"]);
    for s in sessions.iter().take(MAX_TEXT_SESSIONS) {
        out.push(format!(
            "SESSION  {} | {} | {} events | {} -> {}{}",
            shown(&s["session_id"]),
            shown(&s["ended"]),
            s["events"],
            shown(&s["started_at"]),
            shown(&s["last_event_at"]),
            match s["hook_evidence"].as_str() {
                None | Some("not recorded") => String::new(),
                Some(verdict) => format!(" | hooks {verdict}"),
            }
        ));
        push_sources(out, s);
        let decisions = array(&s["decisions"]);
        for d in decisions.iter().take(MAX_TEXT_ROWS) {
            out.push(format!(
                "   Decision  {} {} {}: {} (audit #{} at {})",
                shown(&d["outcome"]),
                shown(&d["target"]),
                if d["path"] == "" {
                    shown(&d["method"])
                } else {
                    shown(&d["path"])
                },
                shown(&d["event_type"]),
                d["audit_seq"],
                shown(&d["timestamp"])
            ));
            push_rule(out, &d["policy_rule"]);
            push_why(out, d);
        }
        push_more(out, decisions.len());
        if array(&s["observed_sources"])
            .iter()
            .all(|o| o["label"] == TRUSTED_OBSERVED)
        {
            out.push("   No untrusted or sensitive read was recorded.".to_string());
        }
        if decisions.is_empty() {
            out.push("   No held, denied or approved action was recorded.".to_string());
        }
    }
    let total = audit["sessions_total"].as_u64().unwrap_or(0) as usize;
    let printed = sessions.len().min(MAX_TEXT_SESSIONS);
    if total > printed {
        out.push(format!(
            "   ... {} older session(s) not shown",
            total - printed
        ));
    }
}

/// What the status line does not cover. Prints nothing when there is no finding.
fn push_attention(out: &mut Vec<String>, attention: &Value) {
    let found = array(attention);
    if found.is_empty() {
        return;
    }
    out.push(format!(
        "ATTENTION {} finding(s) the status line does not cover",
        found.len()
    ));
    for f in found.iter().take(MAX_TEXT_ROWS) {
        let text = f["text"].as_str().unwrap_or_default();
        if f["code"] == "items_waiting" {
            let ids = array(&f["pending_ids"]).iter();
            let ids: Vec<String> = ids.take(MAX_TEXT_WAITING_IDS).map(shown).collect();
            let more = match f["count"].as_u64().unwrap_or(0) as usize {
                n if n > ids.len() => format!(" and {} more (use --list)", n - ids.len()),
                _ => String::new(),
            };
            out.push(format!(
                " ! SIMULATED pending store: {} other item(s) are waiting for you. Soonest window closes {}. Open one with --id: {}{more}",
                f["count"],
                shown(&f["soonest_expires_at"]),
                ids.join(", ")
            ));
        } else {
            out.push(format!(
                " ! RECORDED audit, session {}: {}",
                shown(&f["session_id"]),
                display(text.strip_prefix("RECORDED: ").unwrap_or(text))
            ));
        }
    }
    push_more(out, found.len());
}

fn push_lines(out: &mut Vec<String>, lines: &Value) {
    for line in array(lines) {
        out.push(format!("   - {}", shown(line)));
    }
}

pub(crate) fn render_text(v: &Value) -> String {
    if v["view"] == SNAPSHOT_MODE {
        return render_handoff_text_with_note(&v["snapshot"], v["snapshot_note"].as_str());
    }
    let mut out = vec![
        "TAINTLOCK REVIEW | read-only | SIMULATED workflow".to_string(),
        format!("STATUS   {}", shown(&v["headline"])),
    ];
    let out = &mut out;
    if v["pending_store"] == "not found" {
        out.push("STORE    the supplied pending store was not found".to_string());
    }
    push_attention(out, &v["attention"]);
    if v["view"] == "list" {
        for row in array(&v["items"]) {
            out.push(format!(
                "{} {}  {}",
                if row["needs_person"] == true {
                    "*"
                } else {
                    " "
                },
                shown(&row["pending_id"]),
                shown(&row["headline"])
            ));
            if !row["session_id"].is_null() {
                out.push(format!(
                    "    session {} | created {} | {}",
                    shown(&row["session_id"]),
                    shown(&row["created_at"]),
                    command_text(&row["tool"], &row["argv"])
                ));
            }
            if let Some(reads) = list_reads(row) {
                out.push(format!("    {reads}"));
            }
        }
        for s in array(&v["audit"]["sessions"]) {
            let observed = array(&s["observed_sources"]).iter();
            let restored = match observed.filter(|o| o["restored"] == true).count() {
                0 => String::new(),
                n => format!(" ({n} restored)"),
            };
            out.push(format!(
                "  SESSION {} | {} | {} source event(s){restored}, {} decision(s)",
                shown(&s["session_id"]),
                shown(&s["ended"]),
                s["observed_sources_total"],
                s["decisions_total"]
            ));
            if let Some(reads) = list_reads(s) {
                out.push(format!("    {reads}"));
            }
        }
        out.push(format!("Audit    {}", shown(&v["audit"]["status"])));
        out.push("* = waiting for you. Inspect one item with --id <PENDING_ID>.".to_string());
        return out.join("\n") + "\n";
    }

    let a = &v["answers"];
    let item = &v["item"];
    if !v["pending_id"].is_null() {
        out.push(format!("ITEM     {}", shown(&v["pending_id"])));
    }
    if !item.is_null() {
        out.push(format!(
            "SESSION  {} | held {} | project {}",
            shown(&v["session_id"]),
            shown(&item["created_at"]),
            shown(&item["project"])
        ));
    }
    if let Some(audit) = item["audit"]
        .as_str()
        .filter(|a| a.starts_with("UNVERIFIED"))
    {
        out.push(format!(
            "WARNING  the supplied audit does not support this item: {}",
            display(audit)
        ));
    }
    if v["other_items"]["total"].as_u64().unwrap_or(0) > 0 {
        out.push(format!(
            "OTHERS   {} other item(s), {} waiting for you, {} unverified (use --list)",
            v["other_items"]["total"],
            v["other_items"]["waiting_for_you"],
            v["other_items"]["unverified"]
        ));
    }
    if item.is_null() {
        push_sessions(out, &v["audit"]);
    }

    out.push("\n1. What changed locally?".to_string());
    out.push(format!("   {}", shown(&a["what_changed"]["text"])));
    let edits = array(&a["what_changed"]["edits"]);
    for e in edits.iter().take(MAX_TEXT_ROWS) {
        out.push(format!(
            "   {:<9} {}",
            shown(&e["change"]),
            shown(&e["path"])
        ));
    }
    push_more(out, edits.len());
    if a["what_changed"]["digest_at_hold"].is_string() {
        out.push(format!(
            "   Digest at hold {}",
            shown(&a["what_changed"]["digest_at_hold"])
        ));
    }
    if a["what_changed"]["note"].is_string() {
        out.push(format!("   {}", shown(&a["what_changed"]["note"])));
    }

    let needs = &a["needs_review"];
    out.push("\n2. What still needs me, and why?".to_string());
    out.push(format!(
        "   {} {}",
        yes_no(&needs["needed"]),
        summary(&needs["text"])
    ));
    let findings = array(&v["attention"]).len();
    if findings > 0 {
        out.push(format!(
            "   See ATTENTION above: {findings} finding(s) outside the approval workflow."
        ));
    }
    if !item.is_null() {
        push_sources(out, &v["provenance"]);
        push_unnamed_source(out, &v["provenance"]);
        push_rule(out, &v["provenance"]["policy_rule"]);
        out.push(format!(
            "   Action    {}",
            command_text(&needs["action"]["tool"], &needs["action"]["argv"])
        ));
        out.push(format!(
            "   Proposal  sha256 {}",
            shown(&needs["proposal_sha256"])
        ));
        if needs["needed"] == true {
            out.push(format!(
                "   Window    {} until {}{}",
                shown(&needs["window"]),
                shown(&needs["expires_at"]),
                needs["minutes_left"]
                    .as_u64()
                    .map(|m| format!(" ({}h {}m left)", m / 60, m % 60))
                    .unwrap_or_default()
            ));
        }
        out.push(format!("   Scope     {SCOPE_NOTE}"));
    }

    out.push("\n3. What actually happened after approval?".to_string());
    out.push(format!("   {}", shown(&a["after_approval"]["text"])));

    out.push("\n4. What evidence is missing, and what can I safely do next?".to_string());
    out.push("   Missing".to_string());
    push_lines(out, &a["missing_evidence"]);
    out.push("   Next".to_string());
    push_lines(out, &a["next_steps"]);
    out.push(format!(
        "\nAudit    {}",
        shown(if item.is_null() {
            &v["audit"]["status"]
        } else {
            &item["audit"]
        })
    ));
    out.join("\n") + "\n"
}

pub(crate) fn render_handoff_text(h: &Value) -> String {
    render_handoff_text_with_note(h, h["snapshot_note"].as_str())
}

pub(crate) fn render_handoff_text_for_view(view: &Value, h: &Value) -> String {
    let note = if view["view"] == SNAPSHOT_MODE {
        view["snapshot_note"]
            .as_str()
            .or_else(|| h["snapshot_note"].as_str())
    } else {
        h["snapshot_note"].as_str()
    };
    render_handoff_text_with_note(h, note)
}

fn render_handoff_text_with_note(h: &Value, snapshot_note: Option<&str>) -> String {
    let changed = &h["what_changed"];
    let needs = &h["still_needs_review"];
    let mut out = vec![
        "TAINTLOCK HANDOFF | read-only | SIMULATED | no execution authority".to_string(),
        format!("STATUS   {}", shown(&h["headline"])),
    ];
    let out = &mut out;
    if let Some(note) = snapshot_note {
        out.push(format!("SNAPSHOT {}", display(note)));
    }
    out.push(format!("PROJECT  {}", shown(&h["project_ref"])));
    if !h["pending_id"].is_null() {
        out.push(format!(
            "ITEM     {} | session {}",
            shown(&h["pending_id"]),
            shown(&h["session_id"])
        ));
    }
    out.push("\nWhat changed".to_string());
    out.push(format!("   {}", shown(&changed["text"])));
    let edits = array(&changed["edited_paths"]);
    for e in edits.iter().take(MAX_TEXT_ROWS) {
        out.push(format!(
            "   {:<9} {}",
            shown(&e["change"]),
            shown(&e["path"])
        ));
    }
    push_more(out, edits.len());
    if changed["note"].is_string() {
        out.push(format!("   {}", shown(&changed["note"])));
    }
    out.push("\nWhat still needs review, and why".to_string());
    out.push(format!(
        "   {} {}",
        yes_no(&needs["needed"]),
        summary(&needs["text"])
    ));
    push_sources(out, needs);
    push_rule(out, &needs["policy_rule"]);
    if !needs["action"].is_null() {
        push_unnamed_source(out, needs);
        out.push(format!(
            "   Action    {} ({} arguments omitted)",
            shown(&needs["action"]["operation"]),
            shown(&needs["action"]["argument_count"])
        ));
        out.push(format!(
            "   Proposal  sha256 {}",
            shown(&needs["proposal_sha256"])
        ));
    }
    if h["pending_id"].is_null() {
        for s in array(&h["sessions"]) {
            out.push(format!(
                "   Session   {} | {}",
                shown(&s["session_id"]),
                shown(&s["ended"])
            ));
            push_sources(out, s);
            let decisions = array(&s["decisions"]);
            for d in decisions.iter().take(MAX_TEXT_ROWS) {
                // A shell operation already names its service. Printing the tool in front of
                // it would start to look like a command line.
                let action = match d["surface"].as_str() {
                    Some("shell") => shown(&d["operation"]),
                    _ => format!("{} {}", shown(&d["target"]), shown(&d["operation"])),
                };
                out.push(format!(
                    "   Decision  {}: {action} (audit #{})",
                    shown(&d["outcome"]),
                    shown(&d["audit_seq"])
                ));
            }
            push_more(out, decisions.len());
        }
    }
    if needs["scope"].is_string() {
        out.push(format!("   Scope     {}", shown(&needs["scope"])));
    }
    out.push("\nWhat happened after approval".to_string());
    out.push(format!("   {}", shown(&h["after_approval"]["text"])));
    out.push("\nMissing evidence".to_string());
    push_lines(out, &h["missing_evidence"]);
    out.push("\nNext step".to_string());
    out.push(format!("   {}", shown(&h["next_step"])));
    out.push(format!(
        "\n{}\n{}",
        shown(&h["notice"]),
        shown(&h["omitted"])
    ));
    out.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_pending_record_does_not_misattribute_sensitive_label() {
        let proposal = json!({
            "pending_id": "pend_00000000000000000000000000000001",
            "taint": {
                "labels": ["UNTRUSTED_READ", "SENSITIVE_READ"],
                "last_source": "workspace:untrusted.md",
                "last_untrusted_source": "workspace:untrusted.md"
            }
        });
        let prov = item_provenance(&proposal, &AuditLog::load(None));
        let sources = prov["observed_sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0]["source"], "workspace:untrusted.md");
        assert_eq!(sources[0]["label"], "UNTRUSTED_READ");
        assert_eq!(sources[1]["source"], Value::Null);
        assert_eq!(sources[1]["label"], "SENSITIVE_READ");
        assert_eq!(prov["untrusted_sources"].as_array().unwrap().len(), 1);

        let redacted = safe_sources(&prov["observed_sources"]);
        assert_eq!(redacted.len(), 2);
        assert!(redacted[0]["source"]
            .as_str()
            .is_some_and(|s| s.starts_with("source-")));
        assert_eq!(redacted[1]["source"], Value::Null);
        assert_eq!(redacted[1]["label"], "SENSITIVE_READ");
    }

    #[test]
    fn pre_branch_pending_record_with_two_labels_does_not_misattribute_last_source() {
        let proposal = json!({
            "pending_id": "pend_00000000000000000000000000000002",
            "taint": {
                "labels": ["UNTRUSTED_READ", "SENSITIVE_READ"],
                "last_source": "POST https://api.example.test/sensitive-only"
            }
        });
        let prov = item_provenance(&proposal, &AuditLog::load(None));
        let sources = prov["observed_sources"].as_array().unwrap();
        assert_eq!(sources.len(), 3);
        assert_eq!(sources[0]["source"], Value::Null);
        assert_eq!(sources[0]["label"], "UNTRUSTED_READ");
        assert_eq!(sources[1]["source"], Value::Null);
        assert_eq!(sources[1]["label"], "SENSITIVE_READ");
        assert_eq!(
            sources[2]["source"],
            "POST https://api.example.test/sensitive-only"
        );
        assert_eq!(sources[2]["label"], Value::Null);
        assert!(prov["untrusted_sources"].as_array().unwrap().is_empty());

        let redacted = safe_sources(&prov["observed_sources"]);
        assert_eq!(redacted[0]["source"], Value::Null);
        assert_eq!(redacted[0]["label"], "UNTRUSTED_READ");
        assert_eq!(redacted[1]["source"], Value::Null);
        assert_eq!(redacted[1]["label"], "SENSITIVE_READ");
        assert!(redacted[2]["source"]
            .as_str()
            .is_some_and(|s| s.starts_with("http:source-")));
        assert_eq!(redacted[2]["label"], Value::Null);

        let mut lines = Vec::new();
        push_unnamed_source(&mut lines, &prov);
        assert_eq!(
            lines,
            vec!["   This evidence does not name the untrusted source."]
        );
    }
}
