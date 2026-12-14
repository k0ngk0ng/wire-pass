use crate::error::DaemonError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Default)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
}

impl AuditLog {
    pub fn record(&mut self, actor: &str, action: &str, target: &str, outcome: &str) -> AuditEvent {
        let seq = (self.events.len() as u64) + 1;
        let prev_hash = self
            .events
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let timestamp = Utc::now();
        let entry_hash = compute_hash(seq, &timestamp, actor, action, target, outcome, &prev_hash);
        let event = AuditEvent {
            seq,
            timestamp,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            outcome: outcome.to_string(),
            prev_hash,
            entry_hash,
        };
        self.events.push(event.clone());
        event
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn verify_chain(&self) -> Result<(), DaemonError> {
        let mut expected_prev = "0".repeat(64);
        for (idx, event) in self.events.iter().enumerate() {
            if event.prev_hash != expected_prev {
                return Err(DaemonError::AuditTampered(idx));
            }
            let recomputed = compute_hash(
                event.seq,
                &event.timestamp,
                &event.actor,
                &event.action,
                &event.target,
                &event.outcome,
                &event.prev_hash,
            );
            if recomputed != event.entry_hash {
                return Err(DaemonError::AuditTampered(idx));
            }
            expected_prev = event.entry_hash.clone();
        }
        Ok(())
    }
}

fn compute_hash(
    seq: u64,
    timestamp: &DateTime<Utc>,
    actor: &str,
    action: &str,
    target: &str,
    outcome: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_le_bytes());
    hasher.update(timestamp.to_rfc3339().as_bytes());
    hasher.update(actor.as_bytes());
    hasher.update(action.as_bytes());
    hasher.update(target.as_bytes());
    hasher.update(outcome.as_bytes());
    hasher.update(prev_hash.as_bytes());
    hex::encode(hasher.finalize())
}
