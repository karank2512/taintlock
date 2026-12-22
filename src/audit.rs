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
