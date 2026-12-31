use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionKind {
    ApproveOnce,
    ApproveLease,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApproval {
    pub request_id: String,
    pub version: u32,
    pub challenge_nonce: String,
    pub caller: String,
    pub action: String,
    pub target: String,
    pub entry_uuids: Vec<Uuid>,
    pub entry_titles: Vec<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub reason: Option<String>,
    pub require_biometric: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct PendingApprovalCreate {
    pub caller: String,
    pub action: String,
    pub target: String,
    pub entry_uuids: Vec<Uuid>,
    pub entry_titles: Vec<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub reason: Option<String>,
    pub require_biometric: bool,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecisionInput {
    pub decision: ApprovalDecisionKind,
    pub version: u32,
    pub challenge_nonce: String,
    pub ttl_secs: Option<u64>,
    pub max_uses: Option<u32>,
    pub allowed_methods: Option<Vec<String>>,
    pub allowed_path_prefixes: Option<Vec<String>>,
    pub approver_device: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalResolution {
    pub request_id: String,
    pub decision: ApprovalDecisionKind,
    pub ttl_secs: Option<u64>,
    pub max_uses: Option<u32>,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    pub approver_device: String,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalHistoryItem {
    pub request_id: String,
    pub caller: String,
    pub action: String,
    pub target: String,
    pub entry_titles: Vec<String>,
    pub outcome: String,
    pub approver_device: String,
    pub decided_at: DateTime<Utc>,
}

struct PendingEntry {
    item: PendingApproval,
    sender: oneshot::Sender<ApprovalResolution>,
}

#[derive(Default)]
struct QueueInner {
    pending: BTreeMap<String, PendingEntry>,
    history: VecDeque<ApprovalHistoryItem>,
}

#[derive(Clone, Default)]
pub struct ApprovalQueue {
    inner: Arc<Mutex<QueueInner>>,
}

impl ApprovalQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn submit(
        &self,
        req: PendingApprovalCreate,
    ) -> (PendingApproval, oneshot::Receiver<ApprovalResolution>) {
        let mut nonce_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let now = Utc::now();
        let timeout = req.timeout_secs.clamp(5, 300) as i64;
        let item = PendingApproval {
            request_id: Uuid::new_v4().to_string(),
            version: 1,
            challenge_nonce: hex::encode(nonce_bytes),
            caller: req.caller,
            action: req.action,
            target: req.target,
            entry_uuids: req.entry_uuids,
            entry_titles: req.entry_titles,
            method: req.method,
            path: req.path,
            reason: req.reason,
            require_biometric: req.require_biometric,
            created_at: now,
            expires_at: now + ChronoDuration::seconds(timeout),
        };
        let (tx, rx) = oneshot::channel();
        if let Ok(mut guard) = self.inner.lock() {
            purge_expired(&mut guard);
            guard.pending.insert(
                item.request_id.clone(),
                PendingEntry {
                    item: item.clone(),
                    sender: tx,
                },
            );
        }
        (item, rx)
    }

    pub fn list_pending(&self) -> Vec<PendingApproval> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        purge_expired(&mut guard);
        guard.pending.values().map(|e| e.item.clone()).collect()
    }

    pub fn list_history(&self) -> Vec<ApprovalHistoryItem> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        purge_expired(&mut guard);
        guard.history.iter().cloned().collect()
    }

    pub fn decide(
        &self,
        request_id: &str,
        input: ApprovalDecisionInput,
    ) -> Result<ApprovalResolution, String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "approval queue lock poisoned".to_string())?;
        purge_expired(&mut guard);
        let Some(existing) = guard.pending.get(request_id) else {
            return Err("pending approval not found or expired".to_string());
        };
        if existing.item.version != input.version {
            return Err("approval version mismatch".to_string());
        }
        if existing.item.challenge_nonce != input.challenge_nonce {
            return Err("approval challenge nonce mismatch".to_string());
        }
        let Some(entry) = guard.pending.remove(request_id) else {
            return Err("pending approval not found".to_string());
        };
        let approver = input
            .approver_device
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("desktop")
            .to_string();
        let outcome = match input.decision {
            ApprovalDecisionKind::ApproveOnce => "approved_once",
            ApprovalDecisionKind::ApproveLease => "approved_lease",
            ApprovalDecisionKind::Deny => "denied",
        }
        .to_string();
        let resolution = ApprovalResolution {
            request_id: entry.item.request_id.clone(),
            decision: input.decision,
            ttl_secs: input.ttl_secs.map(|v| v.clamp(10, 3600)),
            max_uses: input.max_uses.map(|v| v.clamp(1, 50)),
            allowed_methods: normalize_methods(input.allowed_methods.unwrap_or_default()),
            allowed_path_prefixes: normalize_prefixes(
                input.allowed_path_prefixes.unwrap_or_default(),
            ),
            approver_device: approver.clone(),
            outcome: outcome.clone(),
        };
        push_history(
            &mut guard.history,
            ApprovalHistoryItem {
                request_id: entry.item.request_id,
                caller: entry.item.caller,
                action: entry.item.action,
                target: entry.item.target,
                entry_titles: entry.item.entry_titles,
                outcome,
                approver_device: approver,
                decided_at: Utc::now(),
            },
        );
        let _ = entry.sender.send(resolution.clone());
        Ok(resolution)
    }

    pub fn cancel_request(&self, request_id: &str, reason: &str) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        let Some(entry) = guard.pending.remove(request_id) else {
            return false;
        };
        let outcome = reason.to_string();
        push_history(
            &mut guard.history,
            ApprovalHistoryItem {
                request_id: entry.item.request_id.clone(),
                caller: entry.item.caller,
                action: entry.item.action,
                target: entry.item.target,
                entry_titles: entry.item.entry_titles,
                outcome: outcome.clone(),
                approver_device: "system".to_string(),
                decided_at: Utc::now(),
            },
        );
        let _ = entry.sender.send(ApprovalResolution {
            request_id: entry.item.request_id,
            decision: ApprovalDecisionKind::Deny,
            ttl_secs: None,
            max_uses: None,
            allowed_methods: Vec::new(),
            allowed_path_prefixes: Vec::new(),
            approver_device: "system".to_string(),
            outcome,
        });
        true
    }

    pub fn cancel_all(&self, reason: &str) -> usize {
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        let keys: Vec<String> = guard.pending.keys().cloned().collect();
        let mut count = 0usize;
        for id in keys {
            if let Some(entry) = guard.pending.remove(&id) {
                count += 1;
                let outcome = reason.to_string();
                push_history(
                    &mut guard.history,
                    ApprovalHistoryItem {
                        request_id: entry.item.request_id.clone(),
                        caller: entry.item.caller,
                        action: entry.item.action,
                        target: entry.item.target,
                        entry_titles: entry.item.entry_titles,
                        outcome: outcome.clone(),
                        approver_device: "system".to_string(),
                        decided_at: Utc::now(),
                    },
                );
                let _ = entry.sender.send(ApprovalResolution {
                    request_id: entry.item.request_id,
                    decision: ApprovalDecisionKind::Deny,
                    ttl_secs: None,
                    max_uses: None,
                    allowed_methods: Vec::new(),
                    allowed_path_prefixes: Vec::new(),
                    approver_device: "system".to_string(),
                    outcome,
                });
            }
        }
        count
    }
}

fn purge_expired(inner: &mut QueueInner) {
    let now = Utc::now();
    let expired_ids: Vec<String> = inner
        .pending
        .iter()
        .filter(|(_, e)| e.item.expires_at <= now)
        .map(|(k, _)| k.clone())
        .collect();
    for id in expired_ids {
        if let Some(entry) = inner.pending.remove(&id) {
            push_history(
                &mut inner.history,
                ApprovalHistoryItem {
                    request_id: entry.item.request_id.clone(),
                    caller: entry.item.caller,
                    action: entry.item.action,
                    target: entry.item.target,
                    entry_titles: entry.item.entry_titles,
                    outcome: "expired".to_string(),
                    approver_device: "system".to_string(),
                    decided_at: now,
                },
            );
            let _ = entry.sender.send(ApprovalResolution {
                request_id: entry.item.request_id,
                decision: ApprovalDecisionKind::Deny,
                ttl_secs: None,
                max_uses: None,
                allowed_methods: Vec::new(),
                allowed_path_prefixes: Vec::new(),
                approver_device: "system".to_string(),
                outcome: "expired".to_string(),
            });
        }
    }
}

fn push_history(history: &mut VecDeque<ApprovalHistoryItem>, item: ApprovalHistoryItem) {
    history.push_front(item);
    while history.len() > 200 {
        history.pop_back();
    }
}

fn normalize_methods(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let up = item.trim().to_ascii_uppercase();
        if !up.is_empty() && !out.contains(&up) {
            out.push(up);
        }
    }
    out
}

fn normalize_prefixes(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        };
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    out
}
