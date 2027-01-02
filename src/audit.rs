use nix::fcntl::{flock, FlockArg};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawFd,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::Config;
use crate::error::{Result, TaintLockError};
use crate::lockfile::{
    canonical_json_string, canonicalize_json_value, sha256_hex, validate_raw_sha256_hex,
};
use crate::sandbox::normalize_lexical;
use crate::scrubber::ScrubRuleSet;
use crate::taint::GateClosure;
use crate::timeutil::now_utc_rfc3339;
use crate::vault::SecretVault;

/// Genesis prev_hash for the first record (seq = 0) of every audit chain.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// OWASP Agentic Top 10 tags tracked across TaintLock audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwaspTag {
    #[serde(rename = "ASI01")]
    Asi01,
    #[serde(rename = "ASI02")]
    Asi02,
    #[serde(rename = "ASI03")]
    Asi03,
    #[serde(rename = "ASI04")]
    Asi04,
    #[serde(rename = "NONE")]
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSurface {
    Http,
    Mcp,
    Shell,
    Sandbox,
    Supervisor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Prompt,
    Deny,
    Kill,
    Info,
}

/// Input event provided by runtime components when appending an audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub session_id: String,
    pub surface: AuditSurface,
    pub event_type: String,
    pub owasp_tag: OwaspTag,
    pub decision: AuditDecision,
    pub details: Value,
    pub timestamp: Option<String>,
}

/// Persisted JSONL audit record linked to its predecessor via SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub seq: u64,
    pub timestamp: String,
    pub session_id: String,
    pub surface: AuditSurface,
    pub event_type: String,
    pub owasp_tag: OwaspTag,
    pub decision: AuditDecision,
    pub details: Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerificationReport {
    pub record_count: u64,
    pub head_hash: Option<String>,
}

/// Device and inode of a file or directory.
type Identity = (u64, u64);

fn identity(meta: &fs::Metadata) -> Identity {
    (meta.dev(), meta.ino())
}

/// The audit log is a regular file with this one name. A second hard link could lie where the
/// supervised command can write.
fn is_single_file(meta: &fs::Metadata) -> bool {
    meta.is_file() && meta.nlink() == 1
}

/// The absolute path of `path`, seen from the directory this process was started in. Symlinks and
/// `..` stay as they are, for the caller to resolve on the file system.
pub(crate) fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).map_err(|e| TaintLockError::io(path, e))
}

/// Where the audit log of a guarded session really is: a canonical directory outside every
/// `writable` one, and the name of a file that is absent or a regular file without another hard
/// link. Creates nothing. Anything that cannot be resolved for certain is refused.
pub(crate) fn checked_audit_path(path: &Path, writable: &[&Path]) -> Result<PathBuf> {
    let refuse = |why: &str| Err(TaintLockError::Hook(why.to_string()));
    let path = absolute(path)?;
    let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) else {
        return refuse("the audit log path names no file");
    };

    // Only a name that is truly absent may be missing. A dangling symlink or a directory that
    // cannot be read would hide where the log ends up.
    let mut existing = parent;
    let mut missing = Vec::new();
    while let Err(err) = fs::symlink_metadata(existing) {
        let (io::ErrorKind::NotFound, Some(name), Some(above)) =
            (err.kind(), existing.file_name(), existing.parent())
        else {
            return refuse("the directory of the audit log cannot be resolved");
        };
        missing.push(name);
        existing = above;
    }
    let Ok(base) = fs::canonicalize(existing) else {
        return refuse("the directory of the audit log cannot be resolved");
    };
    if !base.is_dir() {
        return refuse("the audit log has a parent that is not a directory");
    }

    let mut inside = false;
    for grant in writable {
        // The directory may also be reachable under a second name, such as a bind mount.
        let same = fs::metadata(grant).ok().map(|meta| identity(&meta));
        inside |= base.starts_with(grant)
            || normalize_lexical(&path).starts_with(grant)
            || base.ancestors().any(|dir| {
                same.is_some() && fs::metadata(dir).ok().map(|meta| identity(&meta)) == same
            });
    }
    let resolved = missing
        .iter()
        .rev()
        .fold(base, |dir, name| dir.join(name))
        .join(leaf);
    if inside || writable.iter().any(|grant| resolved.starts_with(grant)) {
        return refuse("the audit log is inside the workspace or another directory where the command can change it; choose another path with --audit");
    }
    match fs::symlink_metadata(&resolved) {
        Ok(meta) if is_single_file(&meta) => Ok(resolved),
        Ok(_) => refuse("the audit log must be a regular file without another hard link; choose another path with --audit"),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(resolved),
        Err(_) => refuse("the audit log cannot be examined"),
    }
}

/// How long one record waits for a log that another process has locked. It has to stay well below
/// the time a hook adapter gives the supervisor for its answer.
pub const LOCK_LIMIT: Duration = Duration::from_secs(1);
const LOCK_PAUSE: Duration = Duration::from_millis(1);

/// A moment at which every wait for the lock of one log ends, however long it may otherwise take.
/// A session that ends sets it, and the waits that already began obey it too.
#[derive(Debug, Clone, Default)]
pub(crate) struct LockCutoff(Arc<Mutex<Option<Instant>>>);

impl LockCutoff {
    pub(crate) fn set(&self, moment: Option<Instant>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = moment;
    }

    fn passed(&self) -> bool {
        let moment = *self.0.lock().unwrap_or_else(|e| e.into_inner());
        moment.is_some_and(|moment| Instant::now() >= moment)
    }
}

/// Keys whose values come from a closed list in TaintLock. A secret that happens to be part of such
/// a word must not change it, or the log would mean something else.
const CLOSED_KEYS: [&str; 23] = [
    "basis",
    "channel",
    "classification",
    "classification_scope",
    "door",
    "enforcement_mode",
    "evaluation_record",
    "evaluator_version",
    "human_answer",
    "id_type",
    "label",
    "launch",
    "mode",
    "policy_rule",
    "pre_human_verdict",
    "schema",
    "scheme",
    "shell_enforcement",
    "shell_network_write",
    "sink_kind",
    "stage",
    "trigger",
    "vendor",
];

/// Values of any key that are part of a protocol rather than text.
const PROTOCOL_WORDS: [&str; 12] = [
    "CONNECT",
    "DELETE",
    "GET",
    "HEAD",
    "OPTIONS",
    "PATCH",
    "POST",
    "PUT",
    "notifications/tools/list_changed",
    "resources/read",
    "tools/call",
    "tools/list",
];

/// Takes vaulted secrets and session tokens out of audit details before they are stored or hashed.
///
/// Only values are changed. Keys, digests, references, words from a closed list and the names that
/// the policy itself uses stay as they are, so that a log can still be verified and replayed.
#[derive(Debug, Clone)]
pub struct AuditRedactor {
    secrets: Arc<ScrubRuleSet>,
    tokens: Arc<ScrubRuleSet>,
    policy_names: BTreeSet<String>,
}

impl AuditRedactor {
    /// The redactor for a session, or `None` if its vault is empty.
    pub(crate) fn new(cfg: &Config, vault: &SecretVault) -> Option<Self> {
        let secrets = vault.scrub_rules();
        if secrets.is_empty() {
            return None;
        }
        let egress = &cfg.egress;
        let hosts = [
            &egress.intercept_hosts,
            &egress.tunnel_hosts,
            &egress.llm_hosts,
            &egress.shell_hosts,
        ];
        let mut policy_names: BTreeSet<String> = hosts.into_iter().flatten().cloned().collect();
        policy_names.extend(vault.values().map(|(name, _)| name.to_string()));
        for server in &cfg.mcp_servers {
            policy_names.insert(server.name.clone());
            for tool in server.tools.keys() {
                policy_names.extend([tool.clone(), format!("{}.{tool}", server.name)]);
            }
            for rule in &server.resource_rules {
                policy_names.extend([rule.id.clone(), rule.origin.clone()]);
            }
        }
        Some(Self {
            secrets,
            tokens: vault.token_rules(),
            policy_names,
        })
    }

    pub(crate) fn redact(&self, details: &mut Value) {
        for text in free_texts(details) {
            self.redact_text(text);
        }
    }

    fn redact_text(&self, text: &mut String) {
        let fixed = PROTOCOL_WORDS.contains(&text.as_str())
            || self.policy_names.contains(text.as_str())
            || GateClosure::known_reason(text).is_some();
        if fixed {
            return;
        }
        for rules in [&self.secrets, &self.tokens] {
            let (clean, hits) = rules.scrub_str(text);
            if !hits.is_empty() {
                *text = clean;
            }
        }
    }
}

/// The string values of `details` that can hold text from outside: no keys, no digests, no
/// references and no words from a closed list.
pub(crate) fn free_texts(details: &mut Value) -> Vec<&mut String> {
    match details {
        Value::String(text) => vec![text],
        Value::Array(items) => items.iter_mut().flat_map(free_texts).collect(),
        Value::Object(fields) => fields
            .iter_mut()
            .filter(|(key, value)| {
                let reference = value.as_str().is_some_and(|text| is_reference(key, text));
                !reference && !CLOSED_KEYS.contains(&key.as_str())
            })
            .flat_map(|(_, value)| free_texts(value))
            .collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) => Vec::new(),
    }
}

/// Whether `text` is a digest or a random reference, under a key that stands for one.
fn is_reference(key: &str, text: &str) -> bool {
    let named = ["_sha256", "_hash", "_ref"]
        .iter()
        .any(|end| key.ends_with(end))
        || ["pending_id", "supersedes"].contains(&key);
    let random = text.rsplit([':', '_']).next().unwrap_or(text);
    named && random.len() >= 16 && random.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Append-only hash-chained JSONL audit logger.
/// On open, any existing file is fully verified before new records may be appended.
///
/// It stays bound to the file and directory it opened: each append first checks that the path still
/// leads to both, and that the file has no other hard link.
pub struct AuditLogger {
    path: PathBuf,
    identity: Identity,
    parent: Identity,
    verified_len: u64,
    failed: bool,
    next_seq: u64,
    last_hash: String,
    lock_limit: Duration,
    cutoff: LockCutoff,
    redactor: Option<AuditRedactor>,
}

impl AuditLogger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut path = absolute(path.as_ref())?;
        if let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) {
            fs::create_dir_all(parent).map_err(|err| TaintLockError::io(parent, err))?;
            // Without symlinks, so that one which appears later is noticed.
            path = fs::canonicalize(parent)
                .map_err(|err| TaintLockError::io(parent, err))?
                .join(leaf);
        }

        let parent = parent_identity(&path)?;
        let cutoff = LockCutoff::default();
        let mut file = locked_file(&path, true, LOCK_LIMIT, &cutoff)?;
        let meta = file.metadata().map_err(|e| TaintLockError::io(&path, e))?;
        let mut logger = Self {
            path,
            identity: identity(&meta),
            parent,
            verified_len: 0,
            failed: false,
            next_seq: 0,
            last_hash: GENESIS_PREV_HASH.into(),
            lock_limit: LOCK_LIMIT,
            cutoff,
            redactor: None,
        };
        logger.refresh(&mut file)?;
        Ok(logger)
    }

    /// Whether the path still leads to the opened file, in the same directory and with no other
    /// hard link.
    pub(crate) fn check_identity(&self) -> Result<()> {
        let meta =
            fs::symlink_metadata(&self.path).map_err(|e| TaintLockError::io(&self.path, e))?;
        if !meta.is_file()
            || identity(&meta) != self.identity
            || parent_identity(&self.path)? != self.parent
        {
            return Err(self.chain_error("audit path changed"));
        }
        if !is_single_file(&meta) {
            return Err(self.chain_error("audit file has another hard link"));
        }
        Ok(())
    }

    fn chain_error(&self, reason: &str) -> TaintLockError {
        TaintLockError::AuditChainBroken {
            line: self.next_seq as usize + 1,
            reason: reason.into(),
        }
    }

    // Verify the prefix too: length alone cannot detect same-size edits.
    fn refresh(&mut self, file: &mut File) -> Result<()> {
        self.check_identity()?;
        let meta = file.metadata().map_err(TaintLockError::io_no_path)?;
        if identity(&meta) != self.identity || meta.len() < self.verified_len {
            return Err(self.chain_error("audit file replaced or truncated"));
        }
        if meta.len() > 0 {
            file.seek(SeekFrom::End(-1))
                .map_err(TaintLockError::io_no_path)?;
            let mut end = [0];
            file.read_exact(&mut end)
                .map_err(TaintLockError::io_no_path)?;
            if end != [b'\n'] {
                return Err(self.chain_error("incomplete audit line"));
            }
            file.rewind().map_err(TaintLockError::io_no_path)?;
        }
        let mut anchored = self.next_seq == 0;
        let report = scan_audit_reader(BufReader::new(file), |r| {
            if r.seq + 1 == self.next_seq {
                anchored = r.entry_hash == self.last_hash;
            }
        })?;
        if !anchored {
            return Err(self.chain_error("verified audit prefix changed"));
        }
        self.next_seq = report.record_count;
        self.last_hash = report.head_hash.unwrap_or_else(|| GENESIS_PREV_HASH.into());
        self.verified_len = meta.len();
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Redact the details of every later record with `redactor`, unless there is one already.
    pub(crate) fn redact_with(&mut self, redactor: Option<AuditRedactor>) {
        if self.redactor.is_none() {
            self.redactor = redactor;
        }
    }

    /// Change how long one record may wait for the lock.
    pub fn set_lock_limit(&mut self, limit: Duration) {
        self.lock_limit = limit;
    }

    pub(crate) fn cutoff(&self) -> LockCutoff {
        self.cutoff.clone()
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    /// Append a single audit event as one canonical JSONL line and sync to disk. Waiting for the
    /// lock is bounded. After any failure, a wait that ran out included, nothing is appended again.
    pub fn append(&mut self, event: AuditEvent) -> Result<AuditRecord> {
        if self.failed {
            return Err(self.chain_error("previous audit write failed"));
        }
        let result = self.append_locked(event);
        self.failed = result.is_err();
        result
    }

    fn append_locked(&mut self, mut event: AuditEvent) -> Result<AuditRecord> {
        if let Some(redactor) = &self.redactor {
            redactor.redact(&mut event.details);
        }
        let mut file = locked_file(&self.path, false, self.lock_limit, &self.cutoff)?;
        self.refresh(&mut file)?;
        if event.session_id.trim().is_empty() {
            return Err(TaintLockError::AuditFormat {
                line: (self.next_seq as usize) + 1,
                reason: "session_id must not be empty".to_string(),
            });
        }
        if event.event_type.trim().is_empty() {
            return Err(TaintLockError::AuditFormat {
                line: (self.next_seq as usize) + 1,
                reason: "event_type must not be empty".to_string(),
            });
        }

        let timestamp = event.timestamp.unwrap_or_else(now_utc_rfc3339);
        if timestamp.trim().is_empty() {
            return Err(TaintLockError::AuditFormat {
                line: (self.next_seq as usize) + 1,
                reason: "timestamp must not be empty".to_string(),
            });
        }

        let canonical_details = canonicalize_json_value(&event.details);
        let mut record = AuditRecord {
            seq: self.next_seq,
            timestamp,
            session_id: event.session_id,
            surface: event.surface,
            event_type: event.event_type,
            owasp_tag: event.owasp_tag,
            decision: event.decision,
            details: canonical_details,
            prev_hash: self.last_hash.clone(),
            entry_hash: String::new(),
        };

        record.entry_hash = compute_record_hash(&record)?;
        let serialized_value =
            serde_json::to_value(&record).map_err(|err| TaintLockError::AuditFormat {
                line: (self.next_seq as usize) + 1,
                reason: err.to_string(),
            })?;
        let line = canonical_json_string(&serialized_value)?;

        let mut bytes = line.into_bytes();
        bytes.push(b'\n');
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| TaintLockError::io(&self.path, e))?;
        self.check_identity()?;
        self.verified_len += bytes.len() as u64;
        self.next_seq += 1;
        self.last_hash = record.entry_hash.clone();
        Ok(record)
    }
}

/// The directory of `path`, unless that is no longer reached without a symlink.
fn parent_identity(path: &Path) -> Result<Identity> {
    let parent = path.parent().unwrap_or(path);
    fs::canonicalize(parent)
        .and_then(|real| {
            if real != parent {
                return Err(io::Error::other("audit directory changed"));
            }
            fs::symlink_metadata(parent)
        })
        .map(|meta| identity(&meta))
        .map_err(|e| TaintLockError::io(parent, e))
}

// Each operation owns a distinct open file description. Closing it releases
// flock on every return path, including errors, and on process exit.
//
// The lock is asked for without blocking, at least once and then until `limit` or the cutoff: a
// blocking call could not be ended while another process keeps the lock.
fn locked_file(path: &Path, create: bool, limit: Duration, cutoff: &LockCutoff) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(create)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| TaintLockError::io(path, e))?;
    let begun = Instant::now();
    loop {
        match flock(file.as_raw_fd(), FlockArg::LockExclusiveNonblock) {
            Ok(()) => return Ok(file),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(nix::errno::Errno::EWOULDBLOCK) => {}
            Err(e) => return Err(TaintLockError::io(path, e.into())),
        }
        if begun.elapsed() >= limit || cutoff.passed() {
            let late = io::Error::new(io::ErrorKind::TimedOut, "the audit log stayed locked");
            return Err(TaintLockError::io(path, late));
        }
        std::thread::sleep(LOCK_PAUSE);
    }
}

pub(crate) fn append_shared(audit: &Mutex<AuditLogger>, event: AuditEvent) -> Result<()> {
    audit
        .lock()
        .map_err(|_| TaintLockError::io_no_path(std::io::Error::other("audit lock poisoned")))?
        .append(event)?;
    Ok(())
}

/// Check internal consistency of the supplied JSONL chain. Without an independent
/// head or count, a valid prefix can also pass verification.
pub fn verify_audit_log(path: &Path) -> Result<AuditVerificationReport> {
    let file = File::open(path).map_err(|err| TaintLockError::io(path, err))?;
    let reader = BufReader::new(file);
    verify_audit_reader(reader)
}

/// Render only typed, deliberately selected fields from a locally verified audit record.
/// Chain integrity is not proof of the policy, external effect, or log authorship.
pub fn explain_audit_entry(path: &Path, seq: u64) -> Result<String> {
    let file = File::open(path)
        .map_err(|_| TaintLockError::CliUsage("could not open local audit log".to_string()))?;
    explain_audit_reader(BufReader::new(file), seq)
}

fn explain_audit_reader<R: BufRead>(reader: R, seq: u64) -> Result<String> {
    let mut explanation = None;
    scan_audit_reader(reader, |record| {
        if record.seq == seq {
            let kind = match record.event_type.as_str() {
                "session_start" => "session started",
                "session_end" => "session ended",
                "session_interrupted" => "session interrupted",
                "pty_secret_scrubbed" => "output redacted",
                "taint_sink_held_pending" => "SIMULATED action held pending approval",
                _ => "other recorded event",
            };
            explanation = Some(format!(
                "Record {seq}: {kind}\nSurface: {:?}\nRecorded decision: {:?}\nEvidence: local audit chain. It does not prove who wrote the log, the policy revision, the target, or an external effect.",
                record.surface, record.decision
            ));
        }
    })
    .map_err(|_| TaintLockError::CliUsage("could not verify local audit chain; no explanation returned".to_string()))?;
    explanation.ok_or_else(|| TaintLockError::CliUsage("audit record not found".to_string()))
}

/// Verify an audit JSONL stream line by line.
pub fn verify_audit_reader<R: BufRead>(reader: R) -> Result<AuditVerificationReport> {
    scan_audit_reader(reader, |_| {})
}

pub(crate) fn scan_audit_reader<R, F>(reader: R, mut observer: F) -> Result<AuditVerificationReport>
where
    R: BufRead,
    F: FnMut(&AuditRecord),
{
    let mut expected_seq: u64 = 0;
    let mut expected_prev_hash = GENESIS_PREV_HASH.to_string();
    let mut head_hash: Option<String> = None;

    for (idx, line_result) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_result.map_err(TaintLockError::io_no_path)?;
        if line.trim().is_empty() {
            return Err(TaintLockError::AuditFormat {
                line: line_no,
                reason: "blank or whitespace-only line is forbidden in hash-chained audit logs"
                    .to_string(),
            });
        }

        let record: AuditRecord =
            serde_json::from_str(&line).map_err(|err| TaintLockError::AuditFormat {
                line: line_no,
                reason: format!("invalid JSON record: {}", err),
            })?;

        if record.timestamp.trim().is_empty()
            || record.session_id.trim().is_empty()
            || record.event_type.trim().is_empty()
        {
            return Err(TaintLockError::AuditFormat {
                line: line_no,
                reason: "timestamp, session_id, and event_type must be non-empty".to_string(),
            });
        }

        if record.seq != expected_seq {
            return Err(TaintLockError::AuditChainBroken {
                line: line_no,
                reason: format!(
                    "non-monotonic sequence number: expected {}, got {}",
                    expected_seq, record.seq
                ),
            });
        }

        if let Err(reason) = validate_raw_sha256_hex(&record.prev_hash) {
            return Err(TaintLockError::AuditChainBroken {
                line: line_no,
                reason: format!("malformed prev_hash: {}", reason),
            });
        }

        if let Err(reason) = validate_raw_sha256_hex(&record.entry_hash) {
            return Err(TaintLockError::AuditChainBroken {
                line: line_no,
                reason: format!("malformed entry_hash: {}", reason),
            });
        }

        if record.prev_hash != expected_prev_hash {
            return Err(TaintLockError::AuditChainBroken {
                line: line_no,
                reason: format!(
                    "prev_hash mismatch: expected {}, got {}",
                    expected_prev_hash, record.prev_hash
                ),
            });
        }

        let computed = compute_record_hash(&record)?;
        if record.entry_hash != computed {
            return Err(TaintLockError::AuditChainBroken {
                line: line_no,
                reason: format!(
                    "entry_hash mismatch (tampered record): expected {}, got {}",
                    computed, record.entry_hash
                ),
            });
        }

        observer(&record);
        expected_prev_hash = record.entry_hash.clone();
        head_hash = Some(record.entry_hash);
        expected_seq += 1;
    }

    Ok(AuditVerificationReport {
        record_count: expected_seq,
        head_hash,
    })
}

/// Compute the deterministic SHA-256 digest of an audit record excluding `entry_hash`.
pub fn compute_record_hash(record: &AuditRecord) -> Result<String> {
    let mut obj = Map::new();
    obj.insert(
        "decision".to_string(),
        serde_json::to_value(record.decision).map_err(|err| TaintLockError::AuditFormat {
            line: (record.seq as usize) + 1,
            reason: err.to_string(),
        })?,
    );
    obj.insert(
        "details".to_string(),
        canonicalize_json_value(&record.details),
    );
    obj.insert(
        "event_type".to_string(),
        Value::String(record.event_type.clone()),
    );
    obj.insert(
        "owasp_tag".to_string(),
        serde_json::to_value(record.owasp_tag).map_err(|err| TaintLockError::AuditFormat {
            line: (record.seq as usize) + 1,
            reason: err.to_string(),
        })?,
    );
    obj.insert(
        "prev_hash".to_string(),
        Value::String(record.prev_hash.clone()),
    );
    obj.insert("seq".to_string(), Value::from(record.seq));
    obj.insert(
        "session_id".to_string(),
        Value::String(record.session_id.clone()),
    );
    obj.insert(
        "surface".to_string(),
        serde_json::to_value(record.surface).map_err(|err| TaintLockError::AuditFormat {
            line: (record.seq as usize) + 1,
            reason: err.to_string(),
        })?,
    );
    obj.insert(
        "timestamp".to_string(),
        Value::String(record.timestamp.clone()),
    );

    let canonical = canonical_json_string(&Value::Object(obj))?;
    Ok(sha256_hex(canonical.as_bytes()))
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    use std::thread;

    fn event() -> AuditEvent {
        AuditEvent {
            session_id: "fixture".into(),
            surface: AuditSurface::Supervisor,
            event_type: "fixture".into(),
            owasp_tag: OwaspTag::None,
            decision: AuditDecision::Info,
            details: serde_json::json!({}),
            timestamp: None,
        }
    }

    fn hold(path: &Path) -> File {
        let file = File::open(path).unwrap();
        flock(file.as_raw_fd(), FlockArg::LockShared).unwrap();
        file
    }

    #[test]
    fn a_record_waits_for_a_lock_that_is_released_in_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        let mut log = AuditLogger::open(&path).unwrap();
        let held = hold(&path);
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            drop(held);
        });
        log.append(event()).unwrap();
        release.join().unwrap();
        assert_eq!(verify_audit_log(&path).unwrap().record_count, 1);
    }

    #[test]
    fn a_wait_ends_at_its_limit_or_the_cutoff_and_the_log_stays_closed() {
        for (limit, cutoff) in [(100, None), (60_000, Some(100)), (60_000, Some(0))] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit");
            let mut log = AuditLogger::open(&path).unwrap();
            log.append(event()).unwrap();
            log.set_lock_limit(Duration::from_millis(limit));
            let held = hold(&path);
            let shared = log.cutoff();
            // The cutoff arrives while the record is already waiting.
            let set = thread::spawn(move || {
                thread::sleep(Duration::from_millis(50));
                if let Some(ms) = cutoff {
                    shared.set(Some(Instant::now() + Duration::from_millis(ms)));
                }
            });
            let begun = Instant::now();
            let err = log.append(event()).unwrap_err();
            assert!(begun.elapsed() < Duration::from_secs(2));
            assert!(err.to_string().contains("stayed locked"), "{err}");
            set.join().unwrap();
            drop(held);
            log.cutoff().set(None);
            assert!(log.append(event()).is_err(), "a record is missing");
            assert_eq!(verify_audit_log(&path).unwrap().record_count, 1);
        }
    }

    #[test]
    fn a_log_that_is_locked_at_the_start_is_not_opened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        drop(AuditLogger::open(&path).unwrap());
        let _held = hold(&path);
        let begun = Instant::now();
        assert!(AuditLogger::open(&path).is_err());
        assert!(begun.elapsed() < 2 * LOCK_LIMIT);
    }
}

#[cfg(test)]
mod explanation_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn explanation_only_prints_closed_labels_and_checks_the_whole_chain() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("explain.jsonl");
        let mut logger = AuditLogger::open(&path).unwrap();
        for event_type in ["fictional-private-field", "session_end"] {
            logger
                .append(AuditEvent {
                    session_id: "fictional-private-session".into(),
                    surface: AuditSurface::Supervisor,
                    event_type: event_type.into(),
                    owasp_tag: OwaspTag::None,
                    decision: AuditDecision::Info,
                    details: serde_json::json!({ "note": "fictional-private-detail" }),
                    timestamp: None,
                })
                .unwrap();
        }
        drop(logger);
        let explanation = explain_audit_entry(&path, 0).unwrap();
        assert!(explanation.contains("other recorded event"));
        assert!(explanation.contains("does not prove who wrote the log"));
        assert!(!explanation.contains("fictional-private"));
        assert!(explain_audit_entry(&path, 1)
            .unwrap()
            .contains("session ended"));
        assert!(explain_audit_entry(&path, 2).is_err());
        let held_path = folder.path().join("held.jsonl");
        let mut held = AuditLogger::open(&held_path).unwrap();
        held.append(AuditEvent {
            session_id: "fictional-private-session".into(),
            surface: AuditSurface::Shell,
            event_type: "taint_sink_held_pending".into(),
            owasp_tag: OwaspTag::Asi01,
            decision: AuditDecision::Prompt,
            details: serde_json::json!({ "pending_id": "fictional-private-pending" }),
            timestamp: None,
        })
        .unwrap();
        drop(held);
        let held_text = explain_audit_entry(&held_path, 0).unwrap();
        assert!(held_text.contains("SIMULATED action held pending approval"));
        assert!(!held_text.contains("fictional-private"));
        let mut invalid_tail = fs::read(path).unwrap();
        invalid_tail.extend_from_slice(b"not valid json\n");
        let error = explain_audit_reader(Cursor::new(invalid_tail), 0)
            .unwrap_err()
            .to_string();
        assert!(error.contains("no explanation returned"));
        assert!(!error.contains("invalid JSON record"));
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;
    use crate::config::AuthMode;
    use crate::vault::{SecretOrigin, TokenFormat, VaultItem};
    use serde_json::json;
    use zeroize::Zeroizing;

    fn redactor(secrets: &[(&str, &str)]) -> (AuditRedactor, SecretVault) {
        let items = secrets.iter().map(|(name, value)| VaultItem {
            name: name.to_string(),
            value: Zeroizing::new(value.to_string()),
            inject: Vec::new(),
            origin: SecretOrigin::EnvFile,
        });
        let vault = SecretVault::from_items(items.collect(), TokenFormat::Phantom).unwrap();
        let cfg = Config::from_yaml_str(&Config::starter_yaml(AuthMode::ApiKey)).unwrap();
        (AuditRedactor::new(&cfg, &vault).unwrap(), vault)
    }

    #[test]
    fn u8_nested_text_is_redacted_and_the_rest_is_kept() {
        let (redactor, vault) = redactor(&[("KEY", "fixture-value")]);
        let token = vault.handle_for("KEY").unwrap();
        let mut details = json!({
            "path": "/a/fixture-value",
            "list": ["x fixture-value y", 7, null, {"deep": format!("t={token}")}],
            "count": 1234,
            "flag": true,
        });
        redactor.redact(&mut details);
        assert_eq!(
            details,
            json!({
                "path": "/a/[REDACTED:KEY]",
                "list": ["x [REDACTED:KEY] y", 7, null, {"deep": "t=[PHANTOM:KEY]"}],
                "count": 1234,
                "flag": true,
            })
        );
    }

    #[test]
    fn a4_a_short_value_cannot_rename_the_schema() {
        // Each of these values is a word of the schema, or a part of one.
        for word in [
            "host",
            "allow",
            "http",
            "POST",
            "GET ",
            "0000",
            "trusted",
            "api.anthropic.com",
        ] {
            let (redactor, _) = redactor(&[("KEY", word)]);
            let digest = "0".repeat(64);
            let details = json!({
                "host": "api.anthropic.com",
                "method": "POST",
                "channel": "http",
                "classification": "trusted",
                "action_sha256": digest,
                "request_ref": "req_00000000000000000000000000000000",
                "basis": "host_allowlist",
                "reason": "no hook session start receipt yet",
                "verdict_sha256": digest,
            });
            let mut redacted = details.clone();
            redactor.redact(&mut redacted);
            assert_eq!(redacted, details, "{word}");
        }
        // A key that ends like a reference does not protect text that is none.
        let (redactor, _) = redactor(&[("KEY", "fixture-value")]);
        let mut details = json!({"some_ref": "fixture-value", "action_sha256": "fixture-value"});
        redactor.redact(&mut details);
        assert!(!details.to_string().contains("fixture-value"), "{details}");
    }

    #[test]
    fn a1_the_log_is_redacted_before_it_is_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        let mut log = AuditLogger::open(&path).unwrap();
        log.redact_with(Some(redactor(&[("KEY", "fixture-value")]).0));
        let record = log
            .append(AuditEvent {
                session_id: "fixture".into(),
                surface: AuditSurface::Http,
                event_type: "fixture".into(),
                owasp_tag: OwaspTag::None,
                decision: AuditDecision::Info,
                details: json!({"path": "/fixture-value"}),
                timestamp: None,
            })
            .unwrap();
        assert_eq!(record.details["path"], "/[REDACTED:KEY]");
        assert_eq!(verify_audit_log(&path).unwrap().record_count, 1);
        assert!(!fs::read_to_string(&path).unwrap().contains("fixture-value"));
    }
}
