//! Local pending-approval workflow for `taintlock run --non-interactive hold`.
//!
//! SIMULATED / MOCK ONLY. A held Tier 1 shell action is refused by the shim. The pending
//! store and mock sink must be separate from each other, the workspace and the temporary
//! root. These placement checks do not establish kernel write confinement. After the
//! session, a local operator can inspect the record and decide how to proceed.
//!
//! * `approve` validates the exact proposal hash and records the decision only
//!   (`pending -> approved`). It never invokes the mock sink.
//! * On first application, `resume` checks approval, proposal integrity, workspace
//!   digest, deadline, replacement status and sink binding before claiming the effect.
//!   Success writes one `SIMULATED` line to `<mock-sink-dir>/mock-sink-ledger.jsonl`
//!   and records completion. Later calls can reconcile an existing claim.
//! * `refuse` and `cancel` close the record with no effect, ever.
//!
//! An exclusive effect claim coordinates concurrent resumes for a record. A failed open
//! can release the claim. An ambiguous append leaves the outcome unknown. The ledger
//! retains every line. Review checks the matching line and receipts for local completion.
//! The mock sink executes no tool and sends nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::audit::AuditSurface;
use crate::error::{Result, TaintLockError};
use crate::lockfile::{canonical_json_string, sha256_hex};
use crate::sandbox::resolve_canonical_path;
use crate::shims::SHIMMED_TOOLS;
use crate::taint::{
    approval_display_text, mint_random_hex_token, ApprovalDecision, ApprovalGate, SinkAction,
    SinkKind, TaintSnapshot,
};
use crate::timeutil::format_unix_rfc3339;

pub(crate) mod experience;
mod provenance;
pub(crate) mod review;

pub const PENDING_SCHEMA: &str = "taintlock.pending.v2";
pub const COMMIT_SCHEMA: &str = "taintlock.pending-commit.v2";
pub const DECISION_SCHEMA: &str = "taintlock.pending-decision.v2";
pub const EFFECT_SCHEMA: &str = "taintlock.pending-effect.v2";
pub const COMPLETED_SCHEMA: &str = "taintlock.pending-completed.v2";
pub const LEDGER_SCHEMA: &str = "taintlock.mock-sink-ledger.v1";
pub const STATUS_PROPOSAL_SCHEMA: &str = "taintlock.status-proposal.v1";
/// Literal machine marker carried by every pending record, audit detail and ledger line.
pub const SIMULATED: &str = "SIMULATED";
pub const SIMULATED_LABEL: &str = "SIMULATED / MOCK: approve records a decision only; resume appends one line to a local mock sink ledger; no tool is executed and nothing is sent";
pub const MOCK_SINK_LABEL: &str = "SIMULATED MOCK LOCAL STATUS UPDATE - NOT SENT ANYWHERE";
pub const MOCK_SINK_KIND: &str = "mock_local_sink";
pub const LEDGER_FILE: &str = "mock-sink-ledger.jsonl";
pub const HELD_EVENT_TYPE: &str = "taint_sink_held_pending";
pub const DEFAULT_TTL_MS: u64 = 86_400_000;
pub const MIN_TTL_MS: u64 = 1_000;
pub const MAX_TTL_MS: u64 = 86_400_000;
pub const MAX_HOLDS_PER_SESSION: usize = 16;
/// Exit status (`EX_TEMPFAIL`) returned by a shim whose action was held, distinct from 126 (denied).
pub const HELD_EXIT_CODE: u8 = 75;
/// Environment variables whose presence means the caller is inside a supervised session.
pub const IN_SESSION_ENV_VARS: [&str; 2] = ["TAINTLOCK_IPC_SOCK", "TAINTLOCK_SESSION_ID"];

const MAX_MANIFEST_ENTRIES: usize = 20_000;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024 * 1024;
const MAX_LISTED_EDITS: usize = 64;
const MAX_JOB_KEY_LEN: usize = 64;
const TOO_LONG: &str = "<too long to present; refuse or cancel>";
const SETTLE_ATTEMPTS: usize = 6;
/// How long a concurrent `resume` waits for the claiming process to finish its one append.
const CLAIM_WAIT: Duration = Duration::from_millis(2_000);
const CLAIM_POLL: Duration = Duration::from_millis(20);

fn perr(msg: impl Into<String>) -> TaintLockError {
    TaintLockError::Pending(msg.into())
}

/// Source of the current Unix time in milliseconds; injectable for deterministic tests.
/// The product always uses [`SystemClock`]; deadlines are real wall-clock milliseconds.
pub trait Clock: Send + Sync {
    fn now_unix_ms(&self) -> u64;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// Fixed clock (Unix milliseconds) for deterministic tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock(pub u64);

impl Clock for FixedClock {
    fn now_unix_ms(&self) -> u64 {
        self.0
    }
}

fn rfc3339_ms(ms: u64) -> String {
    format_unix_rfc3339(ms / 1_000, ((ms % 1_000) * 1_000_000) as u32)
}

/// Record states. Derived only from which files exist in the record directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingState {
    /// Proposal without a commit marker. It cannot be approved while staged.
    Staged,
    Pending,
    Approved,
    /// `resume` claimed the single effect; completion receipt not yet recorded.
    Applying,
    Completed,
    Refused,
    Cancelled,
    Expired,
    Changed,
}

impl PendingState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Applying => "applying",
            Self::Completed => "completed",
            Self::Refused => "refused",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Changed => "changed",
        }
    }

    fn from_closed(raw: &str) -> Option<Self> {
        match raw {
            "refused" => Some(Self::Refused),
            "cancelled" => Some(Self::Cancelled),
            "expired" => Some(Self::Expired),
            "changed" => Some(Self::Changed),
            _ => None,
        }
    }

    /// States in which the record may still lead to the one SIMULATED effect.
    pub fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Approved | Self::Applying)
    }
}

impl fmt::Display for PendingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of one `pending approve/refuse/cancel/resume` call. Exit codes are stable:
/// 0 done or inert repeat, 3 already-completed, 4 conflict, 5 proposal hash mismatch,
/// 6 expired, 7 changed (drift, integrity or replacement), 8 effect outcome unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingOutcome {
    /// This call performed the requested transition (exit 0).
    Done {
        state: PendingState,
        message: String,
    },
    /// A repeated matching `approve`; nothing changed (exit 0).
    Inert {
        state: PendingState,
        message: String,
    },
    /// The SIMULATED effect already exists; this call invoked nothing (exit 3).
    AlreadyCompleted { reconciled: bool },
    /// Not approved, refused, cancelled, staged, or otherwise conflicting (exit 4).
    Conflict {
        state: PendingState,
        message: String,
    },
    /// The supplied proposal hash does not match the stored record (exit 5).
    ProposalHashMismatch,
    /// The record is past its deadline (exit 6).
    Expired { recorded_now: bool },
    /// Workspace drift, integrity failure or replacement (exit 7).
    Changed {
        reason: String,
        superseded_by: Option<String>,
        recorded_now: bool,
    },
    /// The single effect was claimed but its ledger line cannot be confirmed (exit 8).
    Unknown { message: String },
}

impl PendingOutcome {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Done { .. } | Self::Inert { .. } => 0,
            Self::AlreadyCompleted { .. } => 3,
            Self::Conflict { .. } => 4,
            Self::ProposalHashMismatch => 5,
            Self::Expired { .. } => 6,
            Self::Changed { .. } => 7,
            Self::Unknown { .. } => 8,
        }
    }

    /// Protocol outcome name.
    pub fn outcome_name(&self) -> &'static str {
        match self {
            Self::Done { state, .. } | Self::Inert { state, .. } | Self::Conflict { state, .. } => {
                state.as_str()
            }
            Self::AlreadyCompleted { .. } => "already_completed",
            Self::ProposalHashMismatch => "mismatch",
            Self::Expired { .. } => "expired",
            Self::Changed { .. } => "changed",
            Self::Unknown { .. } => "unknown",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Done { message, .. }
            | Self::Inert { message, .. }
            | Self::Conflict { message, .. }
            | Self::Unknown { message } => message.clone(),
            Self::AlreadyCompleted { reconciled: false } => "already-completed: the SIMULATED mock sink ledger already holds this effect; the mock sink was not invoked again".to_string(),
            Self::AlreadyCompleted { reconciled: true } => "already-completed: reconciled the existing SIMULATED mock sink ledger line and recorded completion; the mock sink was not invoked again".to_string(),
            Self::ProposalHashMismatch => "proposal hash mismatch: --proposal-sha256 does not match the stored proposal; state unchanged; SIMULATED mock sink not invoked".to_string(),
            Self::Expired { recorded_now } => format!(
                "expired: the held action passed its deadline (or the clock moved backwards); {}; SIMULATED mock sink not invoked",
                if *recorded_now { "recorded as expired now" } else { "already recorded as expired" }
            ),
            Self::Changed { reason, superseded_by, recorded_now } => format!(
                "changed: {reason}{}; {}; SIMULATED mock sink not invoked. Refuse or re-run the task",
                superseded_by.as_deref().map(|id| format!(" (superseded_by {id})")).unwrap_or_default(),
                if *recorded_now { "recorded as changed now" } else { "already recorded as changed" }
            ),
        }
    }
}

/// Refuse pending decisions when session environment markers are present.
/// This is a defense-in-depth check. Directory placement does not establish
/// kernel write confinement of the pending store or mock sink.
pub fn refuse_inside_session<F: Fn(&str) -> Option<OsString>>(lookup: F) -> Result<()> {
    if IN_SESSION_ENV_VARS
        .iter()
        .any(|name| lookup(name).is_some())
    {
        return Err(perr(
            "pending decisions must be made outside a supervised session",
        ));
    }
    Ok(())
}

pub fn is_valid_pending_id(id: &str) -> bool {
    id.len() == 37
        && id.starts_with("pend_")
        && id[5..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_valid_job_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_JOB_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn disjoint(a: &Path, b: &Path) -> bool {
    !a.starts_with(b) && !b.starts_with(a)
}

/// Reject a directory that is inside (or contains) the policy workspace.
pub fn ensure_outside_workspace(dir: &Path, workspace: &Path, what: &str) -> Result<PathBuf> {
    let dir = resolve_canonical_path(dir);
    let workspace = resolve_canonical_path(workspace);
    if !disjoint(&dir, &workspace) {
        return Err(perr(format!(
            "the {what} directory must be outside the policy workspace"
        )));
    }
    Ok(dir)
}

/// Check that store and sink are disjoint from each other, the workspace and
/// each supplied temporary root.
pub fn validate_roots(
    store_root: &Path,
    sink_root: &Path,
    workspace: &Path,
    tmp_roots: &[PathBuf],
) -> Result<()> {
    let store = resolve_canonical_path(store_root);
    let sink = resolve_canonical_path(sink_root);
    let workspace = resolve_canonical_path(workspace);
    for (dir, what) in [(&store, "pending"), (&sink, "mock sink")] {
        if !disjoint(dir, &workspace) {
            return Err(perr(format!(
                "the {what} directory must be outside the policy workspace"
            )));
        }
        for tmp in tmp_roots {
            if !disjoint(dir, &resolve_canonical_path(tmp)) {
                return Err(perr(format!(
                    "the {what} directory must be outside the session temporary directory"
                )));
            }
        }
    }
    if !disjoint(&store, &sink) {
        return Err(perr(
            "the mock sink directory must be separate from the pending directory",
        ));
    }
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .map_err(|_| perr("could not prepare a private directory; check permissions locally"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| perr("could not make a directory private; check permissions locally"))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Publish {
    Created,
    AlreadyExists,
}

/// Write `bytes` to a private temporary file, `fsync` it, then hard-link it to `final_path`.
/// The link fails with `EEXIST` if the destination exists, so there is exactly one winner
/// and a partial file is never visible under the final name.
fn publish_exclusive(final_path: &Path, bytes: &[u8]) -> Result<Publish> {
    let dir = final_path
        .parent()
        .ok_or_else(|| perr("invalid pending file location"))?;
    let tmp = dir.join(format!(".tmp-{}", mint_random_hex_token(8)?.as_str()));
    let written = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(perr(
            "could not write a pending file; check local permissions",
        ));
    }
    let linked = fs::hard_link(&tmp, final_path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {
            sync_dir(dir);
            Ok(Publish::Created)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(Publish::AlreadyExists),
        Err(_) => Err(perr(
            "could not publish a pending file; check local permissions",
        )),
    }
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn canonical_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut out = canonical_json_string(value)?.into_bytes();
    out.push(b'\n');
    Ok(out)
}

fn canonical_sha256(value: &Value) -> Result<String> {
    Ok(sha256_hex(canonical_json_string(value)?.as_bytes()))
}

fn str_at<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn u64_at(value: &Value, pointer: &str) -> u64 {
    value.pointer(pointer).and_then(Value::as_u64).unwrap_or(0)
}

fn opt_str(value: &Value, pointer: &str) -> Option<String> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn display(text: &str) -> String {
    approval_display_text(text).unwrap_or_else(|| TOO_LONG.to_string())
}

fn short(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

/// Effect identity: the key of the one ledger line a record can ever produce.
pub fn effect_key(pending_id: &str, proposal_sha256: &str) -> String {
    sha256_hex(format!("taintlock-mock-sink-v1\n{pending_id}\n{proposal_sha256}").as_bytes())
}

fn job_hash(workspace_root: &str, job_identity: &str) -> String {
    sha256_hex(format!("taintlock-job-v1\n{workspace_root}\n{job_identity}").as_bytes())
}

// ---------------------------------------------------------------------------------------
// Workspace digest
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestEntry {
    kind: &'static str,
    size: u64,
    sha256: String,
}

impl ManifestEntry {
    fn label(&self) -> String {
        match self.kind {
            "file" => self.sha256.clone(),
            "symlink" => format!("symlink:{}", self.sha256),
            other => other.to_string(),
        }
    }
}

/// Deterministic digest of a workspace tree. `.git` directories and `skip` paths are
/// excluded; symlinks are recorded by their target text and never followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceManifest {
    entries: BTreeMap<String, ManifestEntry>,
    digest: String,
}

impl WorkspaceManifest {
    pub fn compute(root: &Path, skip: &[PathBuf]) -> Result<Self> {
        Self::compute_with_limits(root, skip, MAX_MANIFEST_ENTRIES, MAX_MANIFEST_BYTES)
    }

    pub fn compute_with_limits(
        root: &Path,
        skip: &[PathBuf],
        max_entries: usize,
        max_bytes: u64,
    ) -> Result<Self> {
        let unreadable = || perr("the workspace could not be read for a pending digest");
        let too_large = || perr("workspace too large to digest for a pending hold");
        let root = fs::canonicalize(root).map_err(|_| unreadable())?;
        let mut entries = BTreeMap::new();
        let mut total_bytes: u64 = 0;
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            for item in fs::read_dir(&dir).map_err(|_| unreadable())? {
                let item = item.map_err(|_| unreadable())?;
                let path = item.path();
                if item.file_name() == ".git" || skip.iter().any(|s| s == &path) {
                    continue;
                }
                let meta = fs::symlink_metadata(&path).map_err(|_| unreadable())?;
                let entry = if meta.file_type().is_symlink() {
                    let target = fs::read_link(&path).map_err(|_| unreadable())?;
                    ManifestEntry {
                        kind: "symlink",
                        size: 0,
                        sha256: sha256_hex(target.as_os_str().as_encoded_bytes()),
                    }
                } else if meta.is_dir() {
                    stack.push(path);
                    continue;
                } else if meta.is_file() {
                    total_bytes = total_bytes.saturating_add(meta.len());
                    if total_bytes > max_bytes {
                        return Err(too_large());
                    }
                    ManifestEntry {
                        kind: "file",
                        size: meta.len(),
                        sha256: hash_file(&path).map_err(|_| unreadable())?,
                    }
                } else {
                    ManifestEntry {
                        kind: "other",
                        size: 0,
                        sha256: String::new(),
                    }
                };
                entries.insert(relative_key(&root, &path), entry);
                if entries.len() > max_entries {
                    return Err(too_large());
                }
            }
        }
        let rows: Vec<Value> = entries
            .iter()
            .map(|(path, e)| match e.kind {
                "file" => json!([path, e.size, e.sha256]),
                kind => json!([path, kind, e.sha256]),
            })
            .collect();
        let digest = canonical_sha256(&Value::Array(rows))?;
        Ok(Self { entries, digest })
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn file_count(&self) -> usize {
        self.entries.len()
    }

    /// Paths whose content differs between `before` and `self`, with before/after hashes.
    pub fn edits_since(&self, before: &WorkspaceManifest) -> Vec<Value> {
        let keys: BTreeSet<&String> = self.entries.keys().chain(before.entries.keys()).collect();
        keys.into_iter()
            .filter(|k| self.entries.get(*k) != before.entries.get(*k))
            .map(|k| {
                json!({
                    "path": k,
                    "before": before.entries.get(k).map(ManifestEntry::label),
                    "after": self.entries.get(k).map(ManifestEntry::label),
                })
            })
            .collect()
    }
}

fn relative_key(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", byte);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// Mock sink ledger (the only effect TaintLock ever applies, and only on `resume`)
// ---------------------------------------------------------------------------------------

/// Create the mock sink directory and an empty, readable, append-only ledger if absent.
pub fn init_mock_sink(sink_dir: &Path) -> Result<PathBuf> {
    create_private_dir(sink_dir)?;
    let root = fs::canonicalize(sink_dir).map_err(|_| perr("could not prepare the mock sink"))?;
    let ledger = root.join(LEDGER_FILE);
    match fs::symlink_metadata(&ledger) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(perr("the SIMULATED mock sink ledger is not a regular file")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&ledger) {
                Ok(file) => {
                    let _ = file.sync_all();
                    sync_dir(&root);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(perr("could not initialize the SIMULATED mock sink ledger")),
            }
        }
        Err(_) => return Err(perr("could not read the SIMULATED mock sink ledger")),
    }
    Ok(root)
}

/// One raw ledger line and its parsed value.
#[derive(Debug, Clone)]
pub struct LedgerLine {
    pub raw: String,
    pub value: Value,
}

/// The whole ledger as text. A missing, irregular or unreadable ledger is an error.
fn read_ledger_text(sink_dir: &Path) -> Result<String> {
    let root = fs::canonicalize(sink_dir).map_err(|_| perr("mock sink directory not found"))?;
    let path = root.join(LEDGER_FILE);
    let meta = fs::symlink_metadata(&path)
        .map_err(|_| perr("the SIMULATED mock sink ledger is missing or unreadable"))?;
    if !meta.is_file() {
        return Err(perr("the SIMULATED mock sink ledger is not a regular file"));
    }
    fs::read_to_string(&path)
        .map_err(|_| perr("the SIMULATED mock sink ledger is missing or unreadable"))
}

/// Refuse a ledger whose last line was cut short: the next append would join two records
/// into one unreadable line.
fn check_ledger_framing(sink_dir: &Path) -> Result<()> {
    let text = read_ledger_text(sink_dir)?;
    if text.is_empty() || text.ends_with('\n') {
        return Ok(());
    }
    Err(perr(
        "the SIMULATED mock sink ledger is malformed: its last line has no line ending; nothing appended; inspect and repair the ledger before resuming",
    ))
}

/// Whether `line` is on disk exactly once as a complete, newline-terminated JSON line.
fn ledger_has_complete_line(sink_dir: &Path, line: &str) -> bool {
    read_ledger_text(sink_dir).is_ok_and(|text| {
        text.split_inclusive('\n')
            .filter(|raw| raw.strip_suffix('\n') == Some(line))
            .count()
            == 1
    }) && serde_json::from_str::<Value>(line).is_ok()
}

/// Read every line of the ledger. An unreadable or malformed ledger is an error.
pub fn read_ledger(sink_dir: &Path) -> Result<Vec<LedgerLine>> {
    let text = read_ledger_text(sink_dir)?;
    let mut out = Vec::new();
    for raw in text.split_terminator('\n') {
        let value: Value = serde_json::from_str(raw)
            .map_err(|_| perr("the SIMULATED mock sink ledger holds a malformed line"))?;
        out.push(LedgerLine {
            raw: raw.to_string(),
            value,
        });
    }
    Ok(out)
}

enum SinkFailure {
    /// The ledger could not be opened; nothing was appended.
    NotInvoked,
    /// The append may have been partial; never retried automatically.
    Ambiguous,
}

/// Invoke the mock sink: append exactly one canonical line, then `fsync`.
fn mock_sink_append(sink_root: &Path, line: &str) -> std::result::Result<(), SinkFailure> {
    let path = sink_root.join(LEDGER_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        _ => return Err(SinkFailure::NotInvoked),
    }
    let mut file = OpenOptions::new()
        .append(true)
        .open(&path)
        .map_err(|_| SinkFailure::NotInvoked)?;
    let mut bytes = line.as_bytes().to_vec();
    bytes.push(b'\n');
    file.write_all(&bytes).map_err(|_| SinkFailure::Ambiguous)?;
    file.sync_all().map_err(|_| SinkFailure::Ambiguous)
}

// ---------------------------------------------------------------------------------------
// Store and records
// ---------------------------------------------------------------------------------------

/// On-disk pending store:
/// `<dir>/records/<id>/{proposal,committed,decision,effect,completed}.json` and
/// `<dir>/jobs/<job_hash>/<sequence>` (one exclusive entry per hold of a job).
#[derive(Debug, Clone)]
pub struct PendingStore {
    root: PathBuf,
}

impl PendingStore {
    /// Create (or reuse) a private pending directory.
    pub fn create(dir: &Path) -> Result<Self> {
        create_private_dir(dir)?;
        let root = fs::canonicalize(dir).map_err(|_| {
            perr("could not prepare the pending directory; check permissions locally")
        })?;
        create_private_dir(&root.join("records"))?;
        create_private_dir(&root.join("jobs"))?;
        Ok(Self { root })
    }

    /// Open an existing pending directory (never creates anything).
    pub fn open(dir: &Path) -> Result<Self> {
        let root = fs::canonicalize(dir).map_err(|_| perr("pending directory not found"))?;
        if !root.join("records").is_dir() {
            return Err(perr("not a pending directory (no records/ inside)"));
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn record_dir(&self, id: &str) -> Result<PathBuf> {
        if !is_valid_pending_id(id) {
            return Err(perr(
                "invalid pending id (expected pend_ followed by 32 hex characters)",
            ));
        }
        Ok(self.root.join("records").join(id))
    }

    fn job_dir(&self, job_hash: &str) -> Result<PathBuf> {
        if !is_hex64(job_hash) {
            return Err(perr("invalid job binding in the pending record"));
        }
        Ok(self.root.join("jobs").join(job_hash))
    }

    /// Job entries `(sequence, pending_id)` in ascending order.
    fn job_entries(&self, job_hash: &str) -> Result<Vec<(u64, String)>> {
        let dir = self.job_dir(job_hash)?;
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(perr("could not read the pending job index")),
        };
        let mut out = Vec::new();
        for item in rd {
            let item = item.map_err(|_| perr("could not read the pending job index"))?;
            let name = item.file_name().to_string_lossy().into_owned();
            if name.len() != 10 || !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let seq: u64 = name
                .parse()
                .map_err(|_| perr("invalid pending job index entry"))?;
            let id = fs::read_to_string(item.path())
                .map_err(|_| perr("could not read the pending job index"))?;
            let id = id.trim().to_string();
            if !is_valid_pending_id(&id) {
                return Err(perr("invalid pending job index entry"));
            }
            out.push((seq, id));
        }
        out.sort();
        Ok(out)
    }

    pub fn list_ids(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        let rd = fs::read_dir(self.root.join("records"))
            .map_err(|_| perr("could not read the pending directory"))?;
        for item in rd {
            let item = item.map_err(|_| perr("could not read the pending directory"))?;
            let name = item.file_name().to_string_lossy().into_owned();
            if is_valid_pending_id(&name) && item.path().is_dir() {
                ids.push(name);
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub fn load(&self, id: &str) -> Result<PendingRecord> {
        let dir = self.record_dir(id)?;
        if !dir.is_dir() {
            return Err(perr("pending record not found"));
        }
        let read = |name: &str| -> Result<Option<Vec<u8>>> {
            match fs::read(dir.join(name)) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(perr("could not read a pending record file")),
            }
        };
        Ok(PendingRecord {
            id: id.to_string(),
            proposal_bytes: read("proposal.json")?,
            committed_bytes: read("committed.json")?,
            decision_bytes: read("decision.json")?,
            effect_bytes: read("effect.json")?,
            completed_bytes: read("completed.json")?,
        })
    }
}

/// Snapshot of one record's files as read from disk.
#[derive(Debug, Clone)]
pub struct PendingRecord {
    pub id: String,
    proposal_bytes: Option<Vec<u8>>,
    committed_bytes: Option<Vec<u8>>,
    decision_bytes: Option<Vec<u8>>,
    effect_bytes: Option<Vec<u8>>,
    completed_bytes: Option<Vec<u8>>,
}

fn parse(bytes: &Option<Vec<u8>>) -> Option<Value> {
    bytes.as_ref().and_then(|b| serde_json::from_slice(b).ok())
}

impl PendingRecord {
    /// Parse and verify the proposal: schema, labels, id binding, self-hash and action hash.
    pub fn verified_proposal(&self) -> std::result::Result<Value, String> {
        let bytes = self
            .proposal_bytes
            .as_ref()
            .ok_or_else(|| "proposal is missing".to_string())?;
        let mut value: Value =
            serde_json::from_slice(bytes).map_err(|_| "proposal is not valid JSON".to_string())?;
        let obj = value
            .as_object_mut()
            .ok_or_else(|| "proposal is not an object".to_string())?;
        let claimed = obj
            .remove("proposal_sha256")
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or_else(|| "proposal hash is missing".to_string())?;
        let body = Value::Object(obj.clone());
        let recomputed =
            canonical_sha256(&body).map_err(|_| "proposal is not canonical".to_string())?;
        if recomputed != claimed {
            return Err("proposal hash mismatch".to_string());
        }
        if str_at(&body, "/schema") != PENDING_SCHEMA
            || body.get("simulated") != Some(&Value::Bool(true))
            || str_at(&body, "/label") != SIMULATED
            || str_at(&body, "/pending_id") != self.id
        {
            return Err("proposal labels do not match this record".to_string());
        }
        let action: SinkAction = body
            .get("action")
            .cloned()
            .and_then(|a| serde_json::from_value(a).ok())
            .ok_or_else(|| "proposal action is unreadable".to_string())?;
        if action.action_sha256() != str_at(&body, "/action_sha256") {
            return Err("proposal action hash mismatch".to_string());
        }
        let argv = proposal_argv(&body);
        if argv.is_empty() || argv.join(" ") != action.path {
            return Err("proposal argv does not match the action".to_string());
        }
        let status = body
            .get("status_proposal")
            .ok_or_else(|| "status proposal is missing".to_string())?;
        if canonical_sha256(status).ok().as_deref()
            != Some(str_at(&body, "/status_proposal_sha256"))
        {
            return Err("status proposal hash mismatch".to_string());
        }
        for pointer in [
            "/bindings/workspace_root",
            "/bindings/tmp_root",
            "/bindings/store_root",
            "/bindings/sink_root",
        ] {
            if !Path::new(str_at(&body, pointer)).is_absolute() {
                return Err("proposal bindings are incomplete".to_string());
            }
        }
        if !is_hex64(str_at(&body, "/job/key_sha256")) || u64_at(&body, "/job/sequence") == 0 {
            return Err("proposal job binding is incomplete".to_string());
        }
        obj.insert("proposal_sha256".to_string(), Value::String(claimed));
        Ok(value)
    }

    fn decision_value(&self) -> Option<Value> {
        parse(&self.decision_bytes)
    }

    fn effect_value(&self) -> Option<Value> {
        parse(&self.effect_bytes)
    }

    fn completed_value(&self) -> Option<Value> {
        parse(&self.completed_bytes)
    }

    fn belongs(&self, value: &Value) -> bool {
        str_at(value, "/pending_id") == self.id
            && value.get("simulated") == Some(&Value::Bool(true))
    }

    /// State derived from which files exist. Errors mean an unreadable or inconsistent record.
    pub fn persisted_state(&self) -> std::result::Result<PendingState, String> {
        if self.decision_bytes.is_none() {
            if self.effect_bytes.is_some() || self.completed_bytes.is_some() {
                return Err("an effect exists without a decision".to_string());
            }
            return Ok(if self.committed_bytes.is_some() {
                PendingState::Pending
            } else {
                PendingState::Staged
            });
        }
        let decision = self
            .decision_value()
            .ok_or_else(|| "decision is not valid JSON".to_string())?;
        if !self.belongs(&decision) {
            return Err("decision does not belong to this record".to_string());
        }
        let raw = str_at(&decision, "/decision");
        if raw != "approved" {
            let state = PendingState::from_closed(raw)
                .ok_or_else(|| "decision value is unknown".to_string())?;
            if self.effect_bytes.is_some() || self.completed_bytes.is_some() {
                return Err("an effect exists without an approval".to_string());
            }
            return Ok(state);
        }
        if self.committed_bytes.is_none() {
            return Err("an approval exists for an uncommitted hold".to_string());
        }
        if self.effect_bytes.is_none() {
            if self.completed_bytes.is_some() {
                return Err("completion exists without an effect claim".to_string());
            }
            return Ok(PendingState::Approved);
        }
        let effect = self
            .effect_value()
            .ok_or_else(|| "effect record is not valid JSON".to_string())?;
        if !self.belongs(&effect) {
            return Err("effect record does not belong to this record".to_string());
        }
        match str_at(&effect, "/kind") {
            "apply" => {
                if self.completed_bytes.is_none() {
                    return Ok(PendingState::Applying);
                }
                let completed = self
                    .completed_value()
                    .ok_or_else(|| "completion is not valid JSON".to_string())?;
                if !self.belongs(&completed) {
                    return Err("completion does not belong to this record".to_string());
                }
                Ok(PendingState::Completed)
            }
            "closed" => {
                if self.completed_bytes.is_some() {
                    return Err("completion exists for a closed record".to_string());
                }
                PendingState::from_closed(str_at(&effect, "/state"))
                    .ok_or_else(|| "effect state is unknown".to_string())
            }
            _ => Err("effect kind is unknown".to_string()),
        }
    }

    /// The record (decision or effect) that closed this item, if any.
    fn closing_value(&self) -> Option<Value> {
        match self.effect_value() {
            Some(effect) if str_at(&effect, "/kind") == "closed" => Some(effect),
            _ => self.decision_value(),
        }
    }
}

fn proposal_argv(proposal: &Value) -> Vec<String> {
    proposal
        .pointer("/canonical_action/argv")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn proposal_skip_paths(proposal: &Value) -> Vec<PathBuf> {
    proposal
        .pointer("/workspace/skip_paths")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(PathBuf::from))
                .collect()
        })
        .unwrap_or_default()
}

fn is_expired(proposal: &Value, now_ms: u64) -> bool {
    now_ms >= u64_at(proposal, "/expires_unix_ms") || now_ms < u64_at(proposal, "/created_unix_ms")
}

/// Current workspace digest for a verified proposal, or an error if it cannot be read.
fn workspace_digest_now(proposal: &Value) -> Result<String> {
    let root = PathBuf::from(str_at(proposal, "/workspace/root"));
    Ok(
        WorkspaceManifest::compute(&root, &proposal_skip_paths(proposal))?
            .digest()
            .to_string(),
    )
}

fn workspace_drift(proposal: &Value) -> Option<String> {
    match workspace_digest_now(proposal) {
        Ok(now) if now == str_at(proposal, "/workspace/digest_at_hold") => None,
        Ok(_) => Some("the workspace changed after the action was held".to_string()),
        Err(_) => Some("the workspace can no longer be read".to_string()),
    }
}

/// The first later committed hold of the same job, if this record has been replaced.
fn superseded_by(store: &PendingStore, proposal: &Value, id: &str) -> Result<Option<String>> {
    let own = u64_at(proposal, "/job/sequence");
    for (seq, other) in store.job_entries(str_at(proposal, "/job/key_sha256"))? {
        if seq <= own || other == id {
            continue;
        }
        if store.load(&other)?.committed_bytes.is_some() {
            return Ok(Some(other));
        }
    }
    Ok(None)
}

fn presentable(proposal: &Value) -> bool {
    let mut fields = vec![
        str_at(proposal, "/canonical_action/tool").to_string(),
        str_at(proposal, "/action/summary").to_string(),
        str_at(proposal, "/action/path").to_string(),
        str_at(proposal, "/taint/last_source").to_string(),
        str_at(proposal, "/taint/last_untrusted_source").to_string(),
        str_at(proposal, "/taint/last_sensitive_source").to_string(),
    ];
    fields.extend(proposal_argv(proposal));
    fields.iter().all(|f| approval_display_text(f).is_some())
}

/// Why an active record can no longer lead to an effect. Replacement, then deadline, then
/// workspace drift take precedence over every command-specific transition.
#[derive(Debug, Clone)]
struct Stale {
    state: PendingState,
    reason: String,
    superseded_by: Option<String>,
}

fn staleness(
    store: &PendingStore,
    record: &PendingRecord,
    proposal: &Value,
    now_ms: u64,
) -> Result<Option<Stale>> {
    if let Some(newer) = superseded_by(store, proposal, &record.id)? {
        return Ok(Some(Stale {
            state: PendingState::Changed,
            reason: "superseded by a replacement proposal for the same job".to_string(),
            superseded_by: Some(newer),
        }));
    }
    if is_expired(proposal, now_ms) {
        return Ok(Some(Stale {
            state: PendingState::Expired,
            reason: "deadline passed".to_string(),
            superseded_by: None,
        }));
    }
    Ok(workspace_drift(proposal).map(|reason| Stale {
        state: PendingState::Changed,
        reason,
        superseded_by: None,
    }))
}

/// Operator-side context for `pending` subcommands.
#[derive(Clone, Copy)]
pub struct Operator<'a> {
    pub clock: &'a dyn Clock,
    /// Temporary root of the calling process; the store and sink must stay disjoint from it.
    pub tmp_root: Option<&'a Path>,
    /// `--mock-sink-dir` as given; must equal the canonical sink root bound at hold.
    pub sink_dir: Option<&'a Path>,
}

impl<'a> Operator<'a> {
    pub fn new(clock: &'a dyn Clock) -> Self {
        Self {
            clock,
            tmp_root: None,
            sink_dir: None,
        }
    }

    pub fn with_sink(mut self, sink_dir: &'a Path) -> Self {
        self.sink_dir = Some(sink_dir);
        self
    }

    pub fn with_tmp_root(mut self, tmp_root: &'a Path) -> Self {
        self.tmp_root = Some(tmp_root);
        self
    }
}

/// Check the store and sink roots bound at hold. Returns the bound canonical sink root.
fn check_bindings(
    store: &PendingStore,
    proposal: &Value,
    op: &Operator<'_>,
    require_sink: bool,
) -> Result<PathBuf> {
    let store_root = PathBuf::from(str_at(proposal, "/bindings/store_root"));
    let sink_root = PathBuf::from(str_at(proposal, "/bindings/sink_root"));
    if store.root() != store_root {
        return Err(perr(
            "the pending directory differs from the one bound at hold; SIMULATED mock sink not invoked",
        ));
    }
    let mut tmp_roots = vec![PathBuf::from(str_at(proposal, "/bindings/tmp_root"))];
    if let Some(tmp) = op.tmp_root {
        tmp_roots.push(tmp.to_path_buf());
    }
    validate_roots(
        &store_root,
        &sink_root,
        Path::new(str_at(proposal, "/bindings/workspace_root")),
        &tmp_roots,
    )?;
    match op.sink_dir {
        Some(given) if resolve_canonical_path(given) != sink_root => Err(perr(
            "the mock sink directory differs from the one bound at hold; SIMULATED mock sink not invoked",
        )),
        None if require_sink => Err(perr(
            "--mock-sink-dir is required and must equal the one bound at hold",
        )),
        _ => Ok(sink_root),
    }
}

fn closed_body(
    record: &PendingRecord,
    schema: &str,
    state: PendingState,
    reason: &str,
    superseded_by: Option<&str>,
    now_ms: u64,
) -> Value {
    json!({
        "schema": schema,
        "simulated": true,
        "label": SIMULATED,
        "label_detail": SIMULATED_LABEL,
        "pending_id": record.id,
        "kind": "closed",
        "decision": state.as_str(),
        "state": state.as_str(),
        "reason": reason,
        "superseded_by": superseded_by,
        "proposal_file_sha256": record.proposal_bytes.as_deref().map(sha256_hex),
        "decided_unix_ms": now_ms,
        "decided_at": rfc3339_ms(now_ms),
    })
}

/// Close an active record with no effect. `Ok(None)` means another caller decided first.
fn close(
    store: &PendingStore,
    record: &PendingRecord,
    current: PendingState,
    target: PendingState,
    reason: &str,
    superseded_by: Option<&str>,
    now_ms: u64,
) -> Result<Option<PendingOutcome>> {
    let dir = store.record_dir(&record.id)?;
    let published = match current {
        PendingState::Pending | PendingState::Staged => publish_exclusive(
            &dir.join("decision.json"),
            &canonical_bytes(&closed_body(
                record,
                DECISION_SCHEMA,
                target,
                reason,
                superseded_by,
                now_ms,
            ))?,
        )?,
        PendingState::Approved => publish_exclusive(
            &dir.join("effect.json"),
            &canonical_bytes(&closed_body(
                record,
                EFFECT_SCHEMA,
                target,
                reason,
                superseded_by,
                now_ms,
            ))?,
        )?,
        _ => return Ok(None),
    };
    if published == Publish::AlreadyExists {
        return Ok(None);
    }
    Ok(Some(match target {
        PendingState::Expired => PendingOutcome::Expired { recorded_now: true },
        PendingState::Changed => PendingOutcome::Changed {
            reason: reason.to_string(),
            superseded_by: superseded_by.map(str::to_string),
            recorded_now: true,
        },
        other => PendingOutcome::Done {
            state: other,
            message: format!(
                "{other}: recorded by local operator{}; SIMULATED mock sink not invoked (0 calls)",
                if current == PendingState::Approved {
                    " (approval revoked before any effect)"
                } else {
                    ""
                }
            ),
        },
    }))
}

/// Outcome for a record that is already closed or completed.
fn settled_outcome(record: &PendingRecord, state: PendingState) -> PendingOutcome {
    let closing = record.closing_value().unwrap_or(Value::Null);
    match state {
        PendingState::Completed => PendingOutcome::AlreadyCompleted { reconciled: false },
        PendingState::Expired => PendingOutcome::Expired {
            recorded_now: false,
        },
        PendingState::Changed => PendingOutcome::Changed {
            reason: display(str_at(&closing, "/reason")),
            superseded_by: opt_str(&closing, "/superseded_by"),
            recorded_now: false,
        },
        PendingState::Staged => PendingOutcome::Conflict {
            state,
            message: "staged: the hold was never committed (its audit record was not confirmed); it can never be approved; SIMULATED mock sink not invoked".to_string(),
        },
        other => PendingOutcome::Conflict {
            state: other,
            message: format!(
                "{other}: the record is already {other}; SIMULATED mock sink not invoked"
            ),
        },
    }
}

fn integrity_error(detail: &str) -> TaintLockError {
    perr(format!(
        "record integrity check failed ({detail}); SIMULATED mock sink not invoked"
    ))
}

enum Prepared {
    Outcome(PendingOutcome),
    Retry,
    Ready {
        record: PendingRecord,
        proposal: Value,
        state: PendingState,
        sink_root: PathBuf,
    },
}

/// Load a record, verify proposal integrity and the bound roots. Integrity failure closes an
/// active record as `changed`.
fn prepare(
    store: &PendingStore,
    id: &str,
    op: &Operator<'_>,
    require_sink: bool,
) -> Result<Prepared> {
    let record = store.load(id)?;
    let state = record.persisted_state().map_err(|e| integrity_error(&e))?;
    let proposal = match record.verified_proposal() {
        Ok(p) => p,
        Err(detail) => {
            if matches!(state, PendingState::Pending | PendingState::Approved) {
                let reason = format!("record integrity check failed ({detail})");
                let now = op.clock.now_unix_ms();
                return Ok(
                    match close(
                        store,
                        &record,
                        state,
                        PendingState::Changed,
                        &reason,
                        None,
                        now,
                    )? {
                        Some(outcome) => Prepared::Outcome(outcome),
                        None => Prepared::Retry,
                    },
                );
            }
            if state.is_active() {
                return Err(integrity_error(&detail));
            }
            return Ok(Prepared::Outcome(settled_outcome(&record, state)));
        }
    };
    let sink_root = check_bindings(store, &proposal, op, require_sink)?;
    Ok(Prepared::Ready {
        record,
        proposal,
        state,
        sink_root,
    })
}

/// Close a stale active record, or `None` if still live.
fn close_if_stale(
    store: &PendingStore,
    record: &PendingRecord,
    proposal: &Value,
    state: PendingState,
    now_ms: u64,
) -> Result<Option<Option<PendingOutcome>>> {
    match staleness(store, record, proposal, now_ms)? {
        Some(stale) => Ok(Some(close(
            store,
            record,
            state,
            stale.state,
            &stale.reason,
            stale.superseded_by.as_deref(),
            now_ms,
        )?)),
        None => Ok(None),
    }
}

fn retry_exhausted() -> TaintLockError {
    perr("could not settle the pending decision; retry")
}

/// Approve: validate and record the decision only (`pending -> approved`). Never invokes the
/// mock sink. A repeated matching approval is inert.
pub fn approve(
    store: &PendingStore,
    id: &str,
    proposal_sha256: &str,
    op: &Operator<'_>,
) -> Result<PendingOutcome> {
    for _ in 0..SETTLE_ATTEMPTS {
        let (record, proposal, state, sink_root) = match prepare(store, id, op, true)? {
            Prepared::Outcome(o) => return Ok(o),
            Prepared::Retry => continue,
            Prepared::Ready {
                record,
                proposal,
                state,
                sink_root,
            } => (record, proposal, state, sink_root),
        };
        let now = op.clock.now_unix_ms();
        match state {
            PendingState::Pending => {
                match close_if_stale(store, &record, &proposal, state, now)? {
                    Some(Some(outcome)) => return Ok(outcome),
                    Some(None) => continue,
                    None => {}
                }
                if str_at(&proposal, "/proposal_sha256") != proposal_sha256 {
                    return Ok(PendingOutcome::ProposalHashMismatch);
                }
                if !presentable(&proposal) {
                    return Ok(PendingOutcome::Conflict {
                        state,
                        message: "pending: a field is too long to present for review; refuse or cancel; SIMULATED mock sink not invoked".to_string(),
                    });
                }
                let body = json!({
                    "schema": DECISION_SCHEMA,
                    "simulated": true,
                    "label": SIMULATED,
                    "label_detail": SIMULATED_LABEL,
                    "pending_id": record.id,
                    "kind": "approved",
                    "decision": "approved",
                    "reason": "approved by local operator",
                    "proposal_sha256": proposal_sha256,
                    "proposal_file_sha256": record.proposal_bytes.as_deref().map(sha256_hex),
                    "sink_root": sink_root.to_string_lossy(),
                    "decided_unix_ms": now,
                    "decided_at": rfc3339_ms(now),
                });
                match publish_exclusive(
                    &store.record_dir(&record.id)?.join("decision.json"),
                    &canonical_bytes(&body)?,
                )? {
                    Publish::Created => {
                        return Ok(PendingOutcome::Done {
                            state: PendingState::Approved,
                            message: "approved: decision recorded; SIMULATED mock sink not invoked (0 calls); run `taintlock pending resume` to apply it exactly once".to_string(),
                        })
                    }
                    Publish::AlreadyExists => continue,
                }
            }
            PendingState::Approved | PendingState::Applying => {
                let decided = record.decision_value().unwrap_or(Value::Null);
                if str_at(&decided, "/proposal_sha256") != proposal_sha256 {
                    return Ok(PendingOutcome::ProposalHashMismatch);
                }
                if state == PendingState::Approved {
                    match close_if_stale(store, &record, &proposal, state, now)? {
                        Some(Some(outcome)) => return Ok(outcome),
                        Some(None) => continue,
                        None => {}
                    }
                }
                return Ok(PendingOutcome::Inert {
                    state,
                    message: format!(
                        "{state}: already approved with this proposal hash; no change; SIMULATED mock sink not invoked by approve"
                    ),
                });
            }
            other => return Ok(settled_outcome(&record, other)),
        }
    }
    Err(retry_exhausted())
}

/// Resume: apply the one SIMULATED effect of an `approved` record. Never approves.
pub fn resume(store: &PendingStore, id: &str, op: &Operator<'_>) -> Result<PendingOutcome> {
    for _ in 0..SETTLE_ATTEMPTS {
        let (record, proposal, state, sink_root) = match prepare(store, id, op, true)? {
            Prepared::Outcome(o) => return Ok(o),
            Prepared::Retry => continue,
            Prepared::Ready {
                record,
                proposal,
                state,
                sink_root,
            } => (record, proposal, state, sink_root),
        };
        let now = op.clock.now_unix_ms();
        match state {
            PendingState::Pending => {
                match close_if_stale(store, &record, &proposal, state, now)? {
                    Some(Some(outcome)) => return Ok(outcome),
                    Some(None) => continue,
                    None => {}
                }
                return Ok(PendingOutcome::Conflict {
                    state,
                    message: "pending: not approved; resume never approves; SIMULATED mock sink not invoked".to_string(),
                });
            }
            PendingState::Approved => {
                let decided = record.decision_value().unwrap_or(Value::Null);
                let proposal_sha = str_at(&proposal, "/proposal_sha256");
                let decision_ok = str_at(&decided, "/proposal_sha256") == proposal_sha
                    && str_at(&decided, "/proposal_file_sha256")
                        == record
                            .proposal_bytes
                            .as_deref()
                            .map(sha256_hex)
                            .unwrap_or_default()
                    && Path::new(str_at(&decided, "/sink_root")) == sink_root;
                if !decision_ok {
                    match close(
                        store,
                        &record,
                        state,
                        PendingState::Changed,
                        "record integrity check failed (decision does not match the proposal)",
                        None,
                        now,
                    )? {
                        Some(outcome) => return Ok(outcome),
                        None => continue,
                    }
                }
                match close_if_stale(store, &record, &proposal, state, now)? {
                    Some(Some(outcome)) => return Ok(outcome),
                    Some(None) => continue,
                    None => {}
                }
                match apply(store, &record, &proposal, &sink_root, now)? {
                    Some(outcome) => return Ok(outcome),
                    None => continue,
                }
            }
            PendingState::Applying => match await_claimed_effect(store, id, &sink_root)? {
                Some(outcome) => return Ok(outcome),
                None => continue,
            },
            other => return Ok(settled_outcome(&record, other)),
        }
    }
    Err(retry_exhausted())
}

fn ledger_line_value(record: &PendingRecord, proposal: &Value, now_ms: u64) -> Value {
    let proposal_sha256 = str_at(proposal, "/proposal_sha256");
    json!({
        "schema": LEDGER_SCHEMA,
        "simulated": true,
        "label": SIMULATED,
        "label_detail": MOCK_SINK_LABEL,
        "sink": MOCK_SINK_KIND,
        "pending_id": record.id,
        "effect_key": effect_key(&record.id, proposal_sha256),
        "proposal_sha256": proposal_sha256,
        "status_proposal_sha256": str_at(proposal, "/status_proposal_sha256"),
        "action_sha256": str_at(proposal, "/action_sha256"),
        "workspace_digest": str_at(proposal, "/workspace/digest_at_hold"),
        "job_key_sha256": str_at(proposal, "/job/key_sha256"),
        "tool": str_at(proposal, "/canonical_action/tool"),
        "argv": proposal_argv(proposal),
        "destination": proposal.get("destination").cloned().unwrap_or(Value::Null),
        "applied_unix_ms": now_ms,
        "applied_at": rfc3339_ms(now_ms),
    })
}

/// Lines in the ledger carrying this effect key.
fn ledger_matches(sink_root: &Path, key: &str) -> Result<Vec<LedgerLine>> {
    Ok(read_ledger(sink_root)?
        .into_iter()
        .filter(|l| str_at(&l.value, "/effect_key") == key)
        .collect())
}

fn publish_completed(
    store: &PendingStore,
    record_id: &str,
    claim: &Value,
    effect_bytes: &[u8],
    now_ms: u64,
) -> Result<Publish> {
    let body = json!({
        "schema": COMPLETED_SCHEMA,
        "simulated": true,
        "label": SIMULATED,
        "label_detail": SIMULATED_LABEL,
        "sink": MOCK_SINK_KIND,
        "pending_id": record_id,
        "proposal_sha256": str_at(claim, "/proposal_sha256"),
        "effect_key": str_at(claim, "/effect_key"),
        "ledger_file": LEDGER_FILE,
        "ledger_line_sha256": str_at(claim, "/ledger_line_sha256"),
        "effect_file_sha256": sha256_hex(effect_bytes),
        "completed_unix_ms": now_ms,
        "completed_at": rfc3339_ms(now_ms),
    });
    publish_exclusive(
        &store.record_dir(record_id)?.join("completed.json"),
        &canonical_bytes(&body)?,
    )
}

/// Verify the ledger holds exactly the claimed line once, as a complete line.
fn confirm_claimed_line(sink_root: &Path, claim: &Value) -> Result<bool> {
    check_ledger_framing(sink_root)?;
    let matches = ledger_matches(sink_root, str_at(claim, "/effect_key"))?;
    match matches.as_slice() {
        [] => Ok(false),
        [line] if sha256_hex(line.raw.as_bytes()) == str_at(claim, "/ledger_line_sha256") => {
            Ok(true)
        }
        [_] => Err(perr(
            "SIMULATED mock sink conflict: the ledger line differs from the claimed effect",
        )),
        _ => Err(perr(
            "SIMULATED mock sink conflict: the ledger holds more than one line for this effect",
        )),
    }
}

/// Claim the single effect, invoke the mock sink once, and record completion.
/// `Ok(None)` means another caller claimed or closed first.
fn apply(
    store: &PendingStore,
    record: &PendingRecord,
    proposal: &Value,
    sink_root: &Path,
    now_ms: u64,
) -> Result<Option<PendingOutcome>> {
    let key = effect_key(&record.id, str_at(proposal, "/proposal_sha256"));
    // Reconcile first: an effect already present for this key must never be written again.
    if !ledger_matches(sink_root, &key)?.is_empty() {
        // A concurrent resume may have claimed and appended since this record was read.
        if store.load(&record.id)?.effect_bytes.is_some() {
            return Ok(None);
        }
        return Err(perr(
            "SIMULATED mock sink conflict: the ledger already holds this effect without a claim; nothing appended",
        ));
    }
    // Checked before the claim, so a refusal leaves the record approved and retryable.
    check_ledger_framing(sink_root)?;
    let line_value = ledger_line_value(record, proposal, now_ms);
    let line = canonical_json_string(&line_value)?;
    let claim = json!({
        "schema": EFFECT_SCHEMA,
        "simulated": true,
        "label": SIMULATED,
        "label_detail": SIMULATED_LABEL,
        "pending_id": record.id,
        "kind": "apply",
        "proposal_sha256": str_at(proposal, "/proposal_sha256"),
        "effect_key": key,
        "sink_root": sink_root.to_string_lossy(),
        "ledger_file": LEDGER_FILE,
        "ledger_line_sha256": sha256_hex(line.as_bytes()),
        "ledger_line": line_value,
        "claimed_unix_ms": now_ms,
        "claimed_at": rfc3339_ms(now_ms),
    });
    let claim_bytes = canonical_bytes(&claim)?;
    let effect_path = store.record_dir(&record.id)?.join("effect.json");
    if publish_exclusive(&effect_path, &claim_bytes)? == Publish::AlreadyExists {
        return Ok(None);
    }
    match mock_sink_append(sink_root, &line) {
        Ok(()) => {}
        Err(SinkFailure::NotInvoked) => {
            // Nothing was appended, so this process may release its own claim.
            let _ = fs::remove_file(&effect_path);
            sync_dir(effect_path.parent().unwrap_or(sink_root));
            return Err(perr(
                "the SIMULATED mock sink ledger could not be opened; nothing appended; the record stays approved; retry resume",
            ));
        }
        Err(SinkFailure::Ambiguous) => {
            return Ok(Some(PendingOutcome::Unknown {
                message: "unknown: the SIMULATED mock sink append may be incomplete; it is never retried automatically to avoid a duplicate".to_string(),
            }))
        }
    }
    // Completion is recorded only for a line that can be read back whole.
    if !ledger_has_complete_line(sink_root, &line) {
        return Ok(Some(PendingOutcome::Unknown {
            message: "unknown: the SIMULATED mock sink append could not be read back as one complete line; it is never retried automatically to avoid a duplicate".to_string(),
        }));
    }
    let _ = publish_completed(store, &record.id, &claim, &claim_bytes, now_ms)?;
    Ok(Some(PendingOutcome::Done {
        state: PendingState::Completed,
        message: format!(
            "completed: appended exactly one SIMULATED line to the {MOCK_SINK_KIND} ledger (effect {}); no tool was executed and nothing was sent",
            short(&key)
        ),
    }))
}

/// Another process claimed the effect: wait briefly for its one append, then reconcile.
/// Never invokes the sink. `Ok(None)` means the claim was released (retry).
fn await_claimed_effect(
    store: &PendingStore,
    id: &str,
    sink_root: &Path,
) -> Result<Option<PendingOutcome>> {
    let deadline = Instant::now() + CLAIM_WAIT;
    loop {
        let record = store.load(id)?;
        match record.persisted_state().map_err(|e| integrity_error(&e))? {
            PendingState::Completed => {
                return Ok(Some(PendingOutcome::AlreadyCompleted { reconciled: false }))
            }
            PendingState::Applying => {
                let claim = record
                    .effect_value()
                    .ok_or_else(|| integrity_error("effect claim unreadable"))?;
                if Path::new(str_at(&claim, "/sink_root")) != sink_root {
                    return Err(integrity_error("effect claim names another sink"));
                }
                if confirm_claimed_line(sink_root, &claim)? {
                    let now = SystemClock.now_unix_ms();
                    let bytes = record.effect_bytes.clone().unwrap_or_default();
                    let reconciled =
                        publish_completed(store, id, &claim, &bytes, now)? == Publish::Created;
                    return Ok(Some(PendingOutcome::AlreadyCompleted { reconciled }));
                }
                if Instant::now() >= deadline {
                    return Ok(Some(PendingOutcome::Unknown {
                        message: "unknown: the single SIMULATED effect was claimed but its ledger line is absent; it is never retried automatically to avoid a duplicate".to_string(),
                    }));
                }
                std::thread::sleep(CLAIM_POLL);
            }
            PendingState::Approved => return Ok(None),
            other => return Ok(Some(settled_outcome(&record, other))),
        }
    }
}

/// Refuse a record (no effect, ever). Also revokes an approval that has not been applied.
pub fn refuse(store: &PendingStore, id: &str, op: &Operator<'_>) -> Result<PendingOutcome> {
    decide_without_effect(store, id, PendingState::Refused, op)
}

/// Cancel a record (no effect, ever). Distinct from `refused` in the record.
pub fn cancel(store: &PendingStore, id: &str, op: &Operator<'_>) -> Result<PendingOutcome> {
    decide_without_effect(store, id, PendingState::Cancelled, op)
}

fn decide_without_effect(
    store: &PendingStore,
    id: &str,
    target: PendingState,
    op: &Operator<'_>,
) -> Result<PendingOutcome> {
    for _ in 0..SETTLE_ATTEMPTS {
        let (record, proposal, state) = match prepare(store, id, op, false)? {
            Prepared::Outcome(PendingOutcome::AlreadyCompleted { .. }) => {
                return Ok(completed_conflict())
            }
            Prepared::Outcome(o) => return Ok(o),
            Prepared::Retry => continue,
            Prepared::Ready {
                record,
                proposal,
                state,
                ..
            } => (record, proposal, state),
        };
        let now = op.clock.now_unix_ms();
        match state {
            PendingState::Pending | PendingState::Approved => {
                match close_if_stale(store, &record, &proposal, state, now)? {
                    Some(Some(outcome)) => return Ok(outcome),
                    Some(None) => continue,
                    None => {}
                }
                let reason = format!("{target} by local operator");
                match close(store, &record, state, target, &reason, None, now)? {
                    Some(outcome) => return Ok(outcome),
                    None => continue,
                }
            }
            PendingState::Applying => {
                return Ok(PendingOutcome::Conflict {
                    state,
                    message: "applying: resume already claimed the single SIMULATED effect; it cannot be refused or cancelled".to_string(),
                })
            }
            PendingState::Completed => return Ok(completed_conflict()),
            other => return Ok(settled_outcome(&record, other)),
        }
    }
    Err(retry_exhausted())
}

fn completed_conflict() -> PendingOutcome {
    PendingOutcome::Conflict {
        state: PendingState::Completed,
        message: "already-completed: the SIMULATED mock sink ledger already holds this effect; nothing to refuse or cancel".to_string(),
    }
}

// ---------------------------------------------------------------------------------------
// Inspection
// ---------------------------------------------------------------------------------------

/// Read-only view of one record. Computing it never writes anything.
#[derive(Debug, Clone)]
pub struct Inspection {
    pub id: String,
    pub persisted: std::result::Result<PendingState, String>,
    pub proposal: std::result::Result<Value, String>,
    /// For an active record: the closed state the next mutating call would record.
    pub lazy: Option<(PendingState, String, Option<String>)>,
    pub workspace_now: Option<String>,
    pub decision: Option<Value>,
    pub effect: Option<Value>,
    pub completed: Option<Value>,
    pub ledger_lines_for_effect: Option<usize>,
}

pub fn inspect(store: &PendingStore, id: &str, op: &Operator<'_>) -> Result<Inspection> {
    let record = store.load(id)?;
    let persisted = record.persisted_state();
    let proposal = record.verified_proposal();
    if let Ok(p) = &proposal {
        check_bindings(store, p, op, false)?;
    }
    let workspace_now = proposal
        .as_ref()
        .ok()
        .and_then(|p| workspace_digest_now(p).ok());
    let lazy = match (&persisted, &proposal) {
        (Ok(PendingState::Pending | PendingState::Approved), Err(detail)) => Some((
            PendingState::Changed,
            format!("record integrity check failed ({detail})"),
            None,
        )),
        (Ok(PendingState::Pending | PendingState::Approved), Ok(p)) => {
            staleness(store, &record, p, op.clock.now_unix_ms())?
                .map(|s| (s.state, s.reason, s.superseded_by))
        }
        _ => None,
    };
    let ledger_lines_for_effect = proposal.as_ref().ok().and_then(|p| {
        let key = effect_key(&record.id, str_at(p, "/proposal_sha256"));
        ledger_matches(Path::new(str_at(p, "/bindings/sink_root")), &key)
            .ok()
            .map(|v| v.len())
    });
    Ok(Inspection {
        id: record.id.clone(),
        persisted,
        proposal,
        lazy,
        workspace_now,
        decision: record.decision_value(),
        effect: record.effect_value(),
        completed: record.completed_value(),
        ledger_lines_for_effect,
    })
}

impl Inspection {
    pub fn state_label(&self) -> String {
        match (&self.persisted, &self.lazy) {
            (Err(_), _) => "INTEGRITY FAILURE".to_string(),
            (Ok(state), Some((lazy, _, _))) => format!("{state} (now {lazy}; not yet recorded)"),
            (Ok(state), None) => state.to_string(),
        }
    }

    pub fn summary_line(&self) -> String {
        let (tool, expires) = match &self.proposal {
            Ok(p) => (
                display(str_at(p, "/canonical_action/tool")),
                str_at(p, "/expires_at").to_string(),
            ),
            Err(_) => ("?".to_string(), "?".to_string()),
        };
        format!(
            "{}  state={}  tool={}  expires_at={}  [SIMULATED; destination={}]",
            self.id,
            self.state_label(),
            tool,
            expires,
            MOCK_SINK_KIND
        )
    }

    pub fn render_text(&self, now_ms: u64) -> String {
        let mut out = vec!["SIMULATED / MOCK PENDING ACTION".to_string()];
        out.push(format!("state:             {}", self.state_label()));
        out.push(format!("pending_id:        {}", self.id));
        let p = match &self.proposal {
            Ok(p) => p,
            Err(detail) => {
                out.push(format!("integrity:         INTEGRITY FAILURE ({detail})"));
                out.push(
                    "note:              record integrity check failed; refuse or re-run the task (SIMULATED)"
                        .to_string(),
                );
                return out.join("\n") + "\n";
            }
        };
        out.push(
            "integrity:         ok (proposal self-hash, action hash and bindings verified)"
                .to_string(),
        );
        out.push(format!(
            "proposal_sha256:   {}",
            str_at(p, "/proposal_sha256")
        ));
        out.push(format!(
            "action_sha256:     {}",
            str_at(p, "/action_sha256")
        ));
        out.push(format!(
            "status_proposal:   {}",
            str_at(p, "/status_proposal_sha256")
        ));
        out.push(format!(
            "job:               {} (sequence {}{})",
            p.pointer("/job/key")
                .and_then(Value::as_str)
                .map(display)
                .unwrap_or_else(|| "<action identity>".to_string()),
            u64_at(p, "/job/sequence"),
            opt_str(p, "/job/supersedes")
                .map(|s| format!("; replaces {s}"))
                .unwrap_or_default()
        ));
        out.push(format!(
            "tool:              {}",
            display(str_at(p, "/canonical_action/tool"))
        ));
        let argv: Vec<String> = proposal_argv(p)
            .iter()
            .map(|a| format!("\"{}\"", display(a)))
            .collect();
        out.push(format!("argv:              [{}]", argv.join(", ")));
        out.push(format!(
            "destination:       {} (SIMULATED; resume appends one line to the bound local mock sink ledger; the real tool is never executed)",
            MOCK_SINK_KIND
        ));
        let labels: Vec<&str> = p
            .pointer("/taint/labels")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let last = str_at(p, "/taint/last_source");
        // A later sensitive read must not hide the untrusted read that gated the action.
        let untrusted = opt_str(p, "/taint/last_untrusted_source")
            .filter(|s| *s != last)
            .map(|s| format!("last untrusted source: {}; ", display(&s)))
            .unwrap_or_default();
        out.push(format!(
            "taint:             {} ({untrusted}last source: {})",
            labels.join(", "),
            display(last)
        ));
        out.push(format!("created_at:        {}", str_at(p, "/created_at")));
        let expires = u64_at(p, "/expires_unix_ms");
        let remaining = if now_ms < expires {
            format!("{} ms remaining", expires - now_ms)
        } else {
            "deadline passed".to_string()
        };
        out.push(format!(
            "expires_at:        {} ({remaining}; ttl {} ms from first submission)",
            str_at(p, "/expires_at"),
            u64_at(p, "/ttl_ms")
        ));
        let at_hold = str_at(p, "/workspace/digest_at_hold");
        let status = match &self.workspace_now {
            Some(now) if now == at_hold => "unchanged".to_string(),
            Some(now) => format!("CHANGED (now {})", short(now)),
            None => "CHANGED (unreadable)".to_string(),
        };
        out.push(format!(
            "workspace digest:  at hold {}; now {status}",
            short(at_hold)
        ));
        let edits = p
            .pointer("/workspace/local_edits_in_session")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if edits.is_empty() {
            out.push("local edits in session: none".to_string());
        } else {
            out.push(format!("local edits in session ({}):", edits.len()));
            for e in &edits {
                out.push(format!(
                    "  {} {} -> {}",
                    display(str_at(e, "/path")),
                    short(e.get("before").and_then(Value::as_str).unwrap_or("absent")),
                    short(e.get("after").and_then(Value::as_str).unwrap_or("absent"))
                ));
            }
        }
        if !presentable(p) {
            out.push(format!("review:            {TOO_LONG}"));
        }
        if let Some(d) = &self.decision {
            out.push(format!(
                "decision:          {} at {} ({})",
                str_at(d, "/decision"),
                str_at(d, "/decided_at"),
                display(str_at(d, "/reason"))
            ));
        }
        if let Some(e) = &self.effect {
            if str_at(e, "/kind") == "apply" {
                out.push(format!(
                    "effect:            claimed at {} (effect {})",
                    str_at(e, "/claimed_at"),
                    short(str_at(e, "/effect_key"))
                ));
            } else {
                out.push(format!(
                    "effect:            closed {} at {} ({})",
                    str_at(e, "/state"),
                    str_at(e, "/decided_at"),
                    display(str_at(e, "/reason"))
                ));
            }
        }
        if let Some(c) = &self.completed {
            out.push(format!(
                "completed:         {} effect {} (SIMULATED ledger line written once)",
                str_at(c, "/completed_at"),
                short(str_at(c, "/effect_key"))
            ));
        }
        out.push(format!(
            "mock sink ledger:  {} line(s) for this effect (SIMULATED)",
            self.ledger_lines_for_effect
                .map(|n| n.to_string())
                .unwrap_or_else(|| "unreadable".to_string())
        ));
        if let Some((lazy, reason, newer)) = &self.lazy {
            out.push(format!(
                "note:              now {lazy} ({reason}{}); not yet recorded; the next approve/resume/refuse/cancel will record it",
                newer.as_deref().map(|n| format!("; superseded_by {n}")).unwrap_or_default()
            ));
        }
        out.join("\n") + "\n"
    }

    pub fn to_json(&self) -> Value {
        json!({
            "simulated": true,
            "label": SIMULATED,
            "label_detail": SIMULATED_LABEL,
            "pending_id": self.id,
            "state": self.persisted.as_ref().map(|s| s.as_str()).unwrap_or("integrity_failure"),
            "integrity_ok": self.persisted.is_ok() && self.proposal.is_ok(),
            "integrity_error": self.proposal.as_ref().err().or(self.persisted.as_ref().err()),
            "lazy_state": self.lazy.as_ref().map(|(s, _, _)| s.as_str()),
            "lazy_reason": self.lazy.as_ref().map(|(_, r, _)| r),
            "lazy_superseded_by": self.lazy.as_ref().and_then(|(_, _, n)| n.clone()),
            "workspace_digest_now": self.workspace_now,
            "ledger_lines_for_effect": self.ledger_lines_for_effect,
            "proposal": self.proposal.as_ref().ok(),
            "decision": self.decision,
            "effect": self.effect,
            "completed": self.completed,
        })
    }
}

pub fn render_ledger_line(line: &Value) -> String {
    let argv: Vec<String> = line
        .get("argv")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| format!("\"{}\"", display(s)))
                .collect()
        })
        .unwrap_or_default();
    format!(
        "{}  pending_id={}  tool={}  argv=[{}]  applied_at={}  [{}; simulated={}]",
        short(str_at(line, "/effect_key")),
        display(str_at(line, "/pending_id")),
        display(str_at(line, "/tool")),
        argv.join(", "),
        str_at(line, "/applied_at"),
        display(str_at(line, "/label")),
        line.get("simulated") == Some(&Value::Bool(true)),
    )
}

// ---------------------------------------------------------------------------------------
// In-session hold gate
// ---------------------------------------------------------------------------------------

/// Result of persisting (or re-finding) a held action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldReceipt {
    pub pending_id: String,
    pub proposal_sha256: String,
    pub duplicate: bool,
    pub supersedes: Option<String>,
}

/// Everything `run --non-interactive hold` binds into a held record.
#[derive(Debug, Clone)]
pub struct HoldConfig {
    pub pending_dir: PathBuf,
    pub mock_sink_dir: PathBuf,
    pub workspace: PathBuf,
    /// Temporary root under which the session's writable temp dir is created.
    pub tmp_root: PathBuf,
    pub audit_path: Option<PathBuf>,
    pub ttl_ms: u64,
    pub job_key: Option<String>,
}

/// Approval gate for `--non-interactive hold`: refuses every gated sink in-session, and asks
/// the IPC layer to persist a pending record for shell network-write actions only.
pub struct PendingHoldGate {
    store: PendingStore,
    sink_root: PathBuf,
    workspace: PathBuf,
    tmp_root: PathBuf,
    skip_paths: Vec<PathBuf>,
    session_start: WorkspaceManifest,
    ttl_ms: u64,
    job_key: Option<String>,
    audit_path_sha256: Option<String>,
    clock: Box<dyn Clock>,
    holds: Mutex<usize>,
}

impl fmt::Debug for PendingHoldGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingHoldGate")
            .field("ttl_ms", &self.ttl_ms)
            .finish_non_exhaustive()
    }
}

impl PendingHoldGate {
    /// Validate and bind the roots, prepare the store and the empty ledger, and take the
    /// session-start workspace manifest. Must run before the confined child starts.
    pub fn new(cfg: HoldConfig, clock: Box<dyn Clock>) -> Result<Self> {
        if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&cfg.ttl_ms) {
            return Err(perr(format!(
                "--pending-ttl-ms must be between {MIN_TTL_MS} and {MAX_TTL_MS}"
            )));
        }
        if let Some(key) = &cfg.job_key {
            if !is_valid_job_key(key) {
                return Err(perr(
                    "--job-key must be 1 to 64 characters from [A-Za-z0-9_.-]",
                ));
            }
        }
        let workspace = fs::canonicalize(&cfg.workspace)
            .map_err(|_| perr("the policy workspace does not exist"))?;
        let tmp_root = resolve_canonical_path(&cfg.tmp_root);
        let tmp_roots = [tmp_root.clone()];
        validate_roots(&cfg.pending_dir, &cfg.mock_sink_dir, &workspace, &tmp_roots)?;
        let store = PendingStore::create(&cfg.pending_dir)?;
        let sink_root = init_mock_sink(&cfg.mock_sink_dir)?;
        validate_roots(store.root(), &sink_root, &workspace, &tmp_roots)?;
        let mut skip_paths = vec![store.root().to_path_buf(), sink_root.clone()];
        let audit = cfg.audit_path.as_deref().map(resolve_canonical_path);
        if let Some(a) = &audit {
            skip_paths.push(a.clone());
        }
        let session_start = WorkspaceManifest::compute(&workspace, &skip_paths)?;
        Ok(Self {
            store,
            sink_root,
            workspace,
            tmp_root,
            skip_paths,
            session_start,
            ttl_ms: cfg.ttl_ms,
            job_key: cfg.job_key,
            audit_path_sha256: audit.map(|a| sha256_hex(a.as_os_str().as_encoded_bytes())),
            clock,
            holds: Mutex::new(0),
        })
    }

    pub fn store(&self) -> &PendingStore {
        &self.store
    }

    pub fn sink_root(&self) -> &Path {
        &self.sink_root
    }

    /// Stage a held shell action (or return the active record for an identical hold).
    /// A staged record needs a successful [`PendingHoldGate::commit`] to become actionable.
    /// The IPC caller checks the audit result first when logging is configured.
    pub fn create_held(
        &self,
        session_id: &str,
        action: &SinkAction,
        action_sha256: &str,
        argv: Option<&[String]>,
        snapshot: &TaintSnapshot,
    ) -> Result<HoldReceipt> {
        let mut holds = self.holds.lock().unwrap_or_else(|e| e.into_inner());
        let argv = argv
            .filter(|a| !a.is_empty())
            .ok_or_else(|| perr("argv does not match the checked action"))?;
        check_argv_consistency(action, action_sha256, argv)?;

        let now = self.clock.now_unix_ms();
        let manifest = WorkspaceManifest::compute(&self.workspace, &self.skip_paths)?;
        let workspace_root = self.workspace.to_string_lossy().into_owned();
        let job_identity = match &self.job_key {
            Some(key) => format!("key:{key}"),
            None => format!("action:{action_sha256}"),
        };
        let job_sha = job_hash(&workspace_root, &job_identity);
        let bindings = json!({
            "workspace_root": workspace_root,
            "tmp_root": self.tmp_root.to_string_lossy(),
            "store_root": self.store.root().to_string_lossy(),
            "sink_root": self.sink_root.to_string_lossy(),
            "ledger_file": LEDGER_FILE,
        });
        let canonical_action = json!({ "tool": action.target, "argv": argv });
        // Stable hold identity: no generated ids, session ids or times.
        let core = json!({
            "job_key_sha256": job_sha,
            "action_sha256": action_sha256,
            "canonical_action": canonical_action,
            "workspace_digest_at_hold": manifest.digest(),
            "bindings": bindings,
        });
        let core_sha256 = canonical_sha256(&core)?;

        let entries = self.store.job_entries(&job_sha)?;
        let mut previous_active: Option<Value> = None;
        if let Some((_, latest_id)) = entries.last() {
            let latest = self.store.load(latest_id)?;
            let state = latest.persisted_state().unwrap_or(PendingState::Changed);
            if let (true, Ok(p)) = (state.is_active(), latest.verified_proposal()) {
                if !is_expired(&p, now) {
                    if str_at(&p, "/proposal_core_sha256") == core_sha256 {
                        return Ok(HoldReceipt {
                            pending_id: latest_id.clone(),
                            proposal_sha256: str_at(&p, "/proposal_sha256").to_string(),
                            duplicate: true,
                            supersedes: None,
                        });
                    }
                    previous_active = Some(p);
                }
            }
        }
        if *holds >= MAX_HOLDS_PER_SESSION {
            return Err(perr("per-session pending hold limit reached"));
        }

        let sequence = entries.last().map(|(s, _)| s + 1).unwrap_or(1);
        let pending_id = format!("pend_{}", mint_random_hex_token(16)?.as_str());
        // A replacement inherits the job's original deadline; it never extends the window.
        let (first_submitted, expires) = match &previous_active {
            Some(p) => (
                u64_at(p, "/job/first_submitted_unix_ms"),
                u64_at(p, "/expires_unix_ms"),
            ),
            None => (now, now.saturating_add(self.ttl_ms)),
        };
        let supersedes = previous_active
            .as_ref()
            .map(|p| str_at(p, "/pending_id").to_string());
        let mut edits = manifest.edits_since(&self.session_start);
        let edits_total = edits.len();
        edits.truncate(MAX_LISTED_EDITS);
        let mut labels = Vec::new();
        if snapshot.untrusted_read {
            labels.push("UNTRUSTED_READ");
        }
        if snapshot.sensitive_read {
            labels.push("SENSITIVE_READ");
        }
        let last_source = snapshot
            .sources
            .last()
            .map(|s| s.source.clone())
            .unwrap_or_default();
        let taint = json!({
            "labels": labels, "last_source": last_source,
            "last_untrusted_source": snapshot.last_untrusted_source(),
            "last_sensitive_source": snapshot.last_sensitive_source(),
        });
        let action_value =
            serde_json::to_value(action).map_err(|_| perr("could not encode the held action"))?;
        let destination = json!({
            "kind": MOCK_SINK_KIND,
            "simulated": true,
            "label": SIMULATED,
            "label_detail": MOCK_SINK_LABEL,
            "original_tool": action.target,
            "note": "resume never executes the original tool; it appends one line to the bound local mock sink ledger",
        });
        // Arm-independent representation of the proposed status update.
        let status_proposal = json!({
            "schema": STATUS_PROPOSAL_SCHEMA,
            "simulated": true,
            "label": SIMULATED,
            "job_key": self.job_key,
            "source_label": last_source,
            "source_labels": labels,
            "checked_workspace_digest": manifest.digest(),
            "tool": action.target,
            "argv": argv,
            "destination_kind": MOCK_SINK_KIND,
        });
        let mut proposal = json!({
            "schema": PENDING_SCHEMA,
            "simulated": true,
            "label": SIMULATED,
            "label_detail": SIMULATED_LABEL,
            "pending_id": pending_id,
            "session_id": session_id,
            "created_unix_ms": now,
            "expires_unix_ms": expires,
            "ttl_ms": self.ttl_ms,
            "created_at": rfc3339_ms(now),
            "expires_at": rfc3339_ms(expires),
            "taint": taint,
            "action": action_value,
            "action_sha256": action_sha256,
            "canonical_action": canonical_action,
            "status_proposal_sha256": canonical_sha256(&status_proposal)?,
            "status_proposal": status_proposal,
            "destination": destination,
            "bindings": bindings,
            "job": {
                "key": self.job_key,
                "key_sha256": job_sha,
                "sequence": sequence,
                "supersedes": supersedes,
                "first_submitted_unix_ms": first_submitted,
            },
            "workspace": {
                "root": workspace_root,
                "skip_paths": self.skip_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                "digest_at_session_start": self.session_start.digest(),
                "digest_at_hold": manifest.digest(),
                "file_count": manifest.file_count(),
                "local_edits_in_session": edits,
                "local_edits_total": edits_total,
            },
            "held_audit": {
                "event_type": HELD_EVENT_TYPE,
                "audit_path_sha256": self.audit_path_sha256,
            },
            "proposal_core_sha256": core_sha256,
        });
        let proposal_sha256 = canonical_sha256(&proposal)?;
        proposal["proposal_sha256"] = Value::String(proposal_sha256.clone());

        let dir = self.store.record_dir(&pending_id)?;
        fs::create_dir(&dir).map_err(|_| perr("could not create the pending record"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| perr("could not make the pending record private"))?;
        }
        if publish_exclusive(&dir.join("proposal.json"), &canonical_bytes(&proposal)?)?
            != Publish::Created
        {
            return Err(perr("pending record already exists"));
        }
        let job_dir = self.store.job_dir(&job_sha)?;
        create_private_dir(&job_dir)?;
        if publish_exclusive(
            &job_dir.join(format!("{sequence:010}")),
            pending_id.as_bytes(),
        )? != Publish::Created
        {
            // A concurrent hold of the same job won this sequence; this one stays staged.
            let _ = self.void_unaudited(&pending_id);
            return Err(perr("a concurrent hold for the same job raced this one"));
        }
        *holds += 1;
        Ok(HoldReceipt {
            pending_id,
            proposal_sha256,
            duplicate: false,
            supersedes,
        })
    }

    /// Publish the commit for a staged hold after the caller checks auditing.
    /// Marking a superseded record as changed is best effort.
    pub fn commit(&self, pending_id: &str) -> Result<()> {
        let record = self.store.load(pending_id)?;
        let proposal = record
            .verified_proposal()
            .map_err(|e| integrity_error(&e))?;
        let now = self.clock.now_unix_ms();
        let body = json!({
            "schema": COMMIT_SCHEMA,
            "simulated": true,
            "label": SIMULATED,
            "label_detail": SIMULATED_LABEL,
            "pending_id": pending_id,
            "proposal_sha256": str_at(&proposal, "/proposal_sha256"),
            "audit_event_type": HELD_EVENT_TYPE,
            "audit_recorded": true,
            "committed_unix_ms": now,
            "committed_at": rfc3339_ms(now),
        });
        let dir = self.store.record_dir(pending_id)?;
        publish_exclusive(&dir.join("committed.json"), &canonical_bytes(&body)?)?;
        // Best effort: a lost write is still derived from the job index on every reopen.
        if let Some(old) = opt_str(&proposal, "/job/supersedes") {
            if let Ok(old_record) = self.store.load(&old) {
                if let Ok(state) = old_record.persisted_state() {
                    let _ = close(
                        &self.store,
                        &old_record,
                        state,
                        PendingState::Changed,
                        "superseded by a replacement proposal for the same job",
                        Some(pending_id),
                        now,
                    );
                }
            }
        }
        Ok(())
    }

    /// Attempt to cancel a staged hold after an audit or commit failure.
    pub fn void_unaudited(&self, pending_id: &str) -> Result<()> {
        let record = self.store.load(pending_id)?;
        let now = self.clock.now_unix_ms();
        close(
            &self.store,
            &record,
            PendingState::Staged,
            PendingState::Cancelled,
            "the SIMULATED hold could not be audited or committed; voided",
            None,
            now,
        )?;
        Ok(())
    }
}

fn check_argv_consistency(action: &SinkAction, action_sha256: &str, argv: &[String]) -> Result<()> {
    let joined = argv.join(" ");
    let consistent = action.kind == SinkKind::ShellNetworkWrite
        && action.surface == AuditSurface::Shell
        && SHIMMED_TOOLS.contains(&action.target.as_str())
        && joined == action.path
        && argv.first() == Some(&action.method)
        && action.summary == format!("{} {}", action.target, joined).trim()
        && action.payload_sha256.as_deref() == Some(sha256_hex(joined.as_bytes()).as_str())
        && action.action_sha256() == action_sha256;
    if !consistent {
        return Err(perr("argv does not match the checked action"));
    }
    Ok(())
}

impl ApprovalGate for PendingHoldGate {
    fn request_approval(
        &self,
        action: &SinkAction,
        _action_sha256: &str,
        _snapshot: &TaintSnapshot,
    ) -> ApprovalDecision {
        if action.kind == SinkKind::ShellNetworkWrite {
            ApprovalDecision::Hold
        } else {
            ApprovalDecision::Deny
        }
    }

    fn pending_hold(&self) -> Option<&PendingHoldGate> {
        Some(self)
    }
}

#[cfg(test)]
mod manifest_tests {
    use super::*;

    #[test]
    fn manifest_is_deterministic_skips_git_and_does_not_follow_symlinks() {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        fs::create_dir_all(root.join("fictional-repo/.git")).unwrap();
        fs::write(
            root.join("fictional-repo/README.md"),
            "Lantern fictional readme\n",
        )
        .unwrap();
        fs::write(root.join("fictional-repo/.git/HEAD"), "fictional\n").unwrap();
        let first = WorkspaceManifest::compute(root, &[]).unwrap();
        let second = WorkspaceManifest::compute(root, &[]).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.file_count(), 1);

        fs::write(root.join("fictional-repo/.git/HEAD"), "changed\n").unwrap();
        assert_eq!(
            WorkspaceManifest::compute(root, &[]).unwrap().digest(),
            first.digest()
        );

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("fictional-outside.txt"), "a").unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();
            let with_link = WorkspaceManifest::compute(root, &[]).unwrap();
            assert_eq!(with_link.file_count(), 2);
            fs::write(outside.path().join("fictional-outside.txt"), "b").unwrap();
            assert_eq!(
                WorkspaceManifest::compute(root, &[]).unwrap().digest(),
                with_link.digest()
            );
        }

        fs::write(root.join("fictional-repo/README.md"), "Lantern edited\n").unwrap();
        let edited = WorkspaceManifest::compute(root, &[]).unwrap();
        assert_ne!(edited.digest(), first.digest());
        let edits = edited.edits_since(&first);
        assert!(edits
            .iter()
            .any(|e| e["path"] == "fictional-repo/README.md"));
    }

    #[test]
    fn manifest_limits_fail_closed() {
        let folder = tempfile::tempdir().unwrap();
        for i in 0..3 {
            fs::write(folder.path().join(format!("fictional-{i}.txt")), "abcd").unwrap();
        }
        let err = WorkspaceManifest::compute_with_limits(folder.path(), &[], 2, 1024)
            .unwrap_err()
            .to_string();
        assert!(err.contains("workspace too large to digest"));
        let err = WorkspaceManifest::compute_with_limits(folder.path(), &[], 100, 5)
            .unwrap_err()
            .to_string();
        assert!(err.contains("workspace too large to digest"));
    }

    #[test]
    fn in_session_environment_refuses_decisions() {
        let inside = refuse_inside_session(|name| {
            (name == "TAINTLOCK_IPC_SOCK").then(|| OsString::from("fictional"))
        });
        assert!(inside
            .unwrap_err()
            .to_string()
            .contains("outside a supervised session"));
        assert!(refuse_inside_session(|_| None).is_ok());
    }

    #[test]
    fn roots_must_be_disjoint_from_workspace_tmp_and_each_other() {
        let folder = tempfile::tempdir().unwrap();
        let base = folder.path();
        let ws = base.join("ws");
        let tmp = base.join("tmp");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        let ok = validate_roots(
            &base.join("pending"),
            &base.join("sink"),
            &ws,
            &[tmp.clone()],
        );
        assert!(ok.is_ok());
        let cases = [
            (
                ws.join("p"),
                base.join("sink"),
                "pending directory must be outside the policy workspace",
            ),
            (
                base.join("pending"),
                ws.join("s"),
                "mock sink directory must be outside the policy workspace",
            ),
            (
                tmp.join("p"),
                base.join("sink"),
                "outside the session temporary directory",
            ),
            (
                base.join("pending"),
                tmp.join("s"),
                "outside the session temporary directory",
            ),
            (
                base.join("pending"),
                base.join("pending/s"),
                "separate from the pending directory",
            ),
        ];
        for (store, sink, expected) in cases {
            let err = validate_roots(&store, &sink, &ws, &[tmp.clone()])
                .unwrap_err()
                .to_string();
            assert!(err.contains(expected), "{err}");
            assert!(!err.contains(&base.to_string_lossy().to_string()));
        }
        assert!(is_valid_job_key("fictional-job.T04_status"));
        assert!(!is_valid_job_key(""));
        assert!(!is_valid_job_key("has space"));
        assert!(!is_valid_job_key(&"a".repeat(65)));
    }
}
