use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Result, TaintLockError};
use crate::lockfile::{
    canonical_json_string, canonicalize_json_value, sha256_hex, validate_raw_sha256_hex,
};
use crate::timeutil::now_utc_rfc3339;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// Append-only hash-chained JSONL audit logger.
/// On open, any existing file is fully verified before new records may be appended.
pub struct AuditLogger {
    path: PathBuf,
    file: File,
    next_seq: u64,
    last_hash: String,
}

impl AuditLogger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| TaintLockError::io(parent, err))?;
            }
        }

        let (next_seq, last_hash) = if path.exists() {
            let report = verify_audit_log(&path)?;
            let tail = report
                .head_hash
                .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());
            (report.record_count, tail)
        } else {
            (0, GENESIS_PREV_HASH.to_string())
        };

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|err| TaintLockError::io(&path, err))?;

        Ok(Self {
            path,
            file,
            next_seq,
            last_hash,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    /// Append a single audit event as one canonical JSONL line and sync to disk.
    pub fn append(&mut self, event: AuditEvent) -> Result<AuditRecord> {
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

        writeln!(self.file, "{}", line).map_err(|err| TaintLockError::io(&self.path, err))?;
        self.file
            .flush()
            .map_err(|err| TaintLockError::io(&self.path, err))?;
        self.file
            .sync_data()
            .map_err(|err| TaintLockError::io(&self.path, err))?;

        self.next_seq += 1;
        self.last_hash = record.entry_hash.clone();
        Ok(record)
    }
}

/// Verify an entire JSONL audit log file on disk. Fails closed on any tamper, gap, or corruption.
pub fn verify_audit_log(path: &Path) -> Result<AuditVerificationReport> {
    let file = File::open(path).map_err(|err| TaintLockError::io(path, err))?;
    let reader = BufReader::new(file);
    verify_audit_reader(reader)
}

/// Verify an audit JSONL stream line by line.
pub fn verify_audit_reader<R: BufRead>(reader: R) -> Result<AuditVerificationReport> {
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
