use crate::crypto::extract_exact_origin;
use crate::error::CoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const ATTR_AI_ALLOW_RUN: &str = "WirePass.AI.AllowRun";
pub const ATTR_AI_ALLOW_PROXY: &str = "WirePass.AI.AllowProxy";
pub const ATTR_AI_ALLOWED_HOSTS: &str = "WirePass.AI.AllowedHosts";
pub const ATTR_AI_INJECT_HEADER: &str = "WirePass.AI.InjectHeader";
pub const ATTR_REQUIRE_BIO: &str = "WirePass.Security.RequireBio";
pub const ATTR_SSH_PRIVATE_KEY: &str = "WirePass.SSH.PrivateKey";

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CompositeKey([u8; 32]);

impl CompositeKey {
    pub fn from_credentials(
        password: Option<&str>,
        keyfile_32: Option<&[u8; 32]>,
    ) -> Result<Self, CoreError> {
        let has_pw = password.is_some();
        let has_kf = keyfile_32.is_some();
        if !has_pw && !has_kf {
            return Err(CoreError::AuthFailed);
        }
        let mut hasher = Sha256::new();
        if let Some(pw) = password {
            let pw_hash = Zeroizing::new(Sha256::digest(pw.as_bytes()).to_vec());
            hasher.update(&pw_hash[..]);
        }
        if let Some(kf) = keyfile_32 {
            hasher.update(kf);
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(Self(out))
    }

    pub fn from_raw(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KdbxCipher {
    Aes256Cbc,
    ChaCha20,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KdbxKdfAlgo {
    Argon2id,
    Argon2d,
    Aes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdbxKdfParams {
    pub algo: KdbxKdfAlgo,
    pub memory_bytes: u64,
    pub iterations: u64,
    pub parallelism: u32,
}

impl KdbxKdfParams {
    pub fn standard() -> Self {
        Self {
            algo: KdbxKdfAlgo::Argon2id,
            memory_bytes: 64 * 1024 * 1024,
            iterations: 3,
            parallelism: 2,
        }
    }

    pub fn fast_for_tests() -> Self {
        Self {
            algo: KdbxKdfAlgo::Argon2id,
            memory_bytes: 1024 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdbxTimes {
    pub creation_time: DateTime<Utc>,
    pub last_modification_time: DateTime<Utc>,
    pub last_access_time: DateTime<Utc>,
    pub expiry_time: DateTime<Utc>,
    pub expires: bool,
    pub usage_count: u64,
    pub location_changed: DateTime<Utc>,
}

impl Default for KdbxTimes {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            creation_time: now,
            last_modification_time: now,
            last_access_time: now,
            expiry_time: now,
            expires: false,
            usage_count: 0,
            location_changed: now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxValue {
    pub value: Zeroizing<String>,
    pub protected: bool,
}

impl KdbxValue {
    pub fn plain(value: impl Into<String>) -> Self {
        Self {
            value: Zeroizing::new(value.into()),
            protected: false,
        }
    }

    pub fn protected(value: impl Into<String>) -> Self {
        Self {
            value: Zeroizing::new(value.into()),
            protected: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiEntryPolicy {
    pub allow_run: bool,
    pub allow_proxy: bool,
    pub allowed_hosts: Vec<String>,
    pub inject_header: Option<String>,
    pub require_biometric: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxEntry {
    pub uuid: Uuid,
    pub icon_id: u32,
    pub tags: String,
    pub foreground_color: String,
    pub background_color: String,
    pub override_url: String,
    pub times: KdbxTimes,
    pub strings: BTreeMap<String, KdbxValue>,
    pub binary_refs: BTreeMap<String, usize>,
    pub custom_data: BTreeMap<String, String>,
    pub custom_data_mtime: BTreeMap<String, DateTime<Utc>>,
    pub extra_xml: Vec<String>,
    pub history: Vec<KdbxEntry>,
}

impl KdbxEntry {
    pub fn new(title: impl Into<String>) -> Self {
        let mut strings = BTreeMap::new();
        strings.insert("Title".to_string(), KdbxValue::plain(title));
        strings.insert("UserName".to_string(), KdbxValue::plain(""));
        strings.insert("Password".to_string(), KdbxValue::protected(""));
        strings.insert("URL".to_string(), KdbxValue::plain(""));
        strings.insert("Notes".to_string(), KdbxValue::plain(""));
        Self {
            uuid: Uuid::new_v4(),
            icon_id: 0,
            tags: String::new(),
            foreground_color: String::new(),
            background_color: String::new(),
            override_url: String::new(),
            times: KdbxTimes::default(),
            strings,
            binary_refs: BTreeMap::new(),
            custom_data: BTreeMap::new(),
            custom_data_mtime: BTreeMap::new(),
            extra_xml: Vec::new(),
            history: Vec::new(),
        }
    }

    pub fn get_str(&self, key: &str) -> &str {
        self.strings
            .get(key)
            .map(|v| v.value.as_str())
            .unwrap_or("")
    }

    pub fn set_str(&mut self, key: impl Into<String>, value: impl Into<String>, protected: bool) {
        self.strings.insert(
            key.into(),
            if protected {
                KdbxValue::protected(value)
            } else {
                KdbxValue::plain(value)
            },
        );
    }

    pub fn title(&self) -> &str {
        self.get_str("Title")
    }

    pub fn username(&self) -> &str {
        self.get_str("UserName")
    }

    pub fn password(&self) -> &str {
        self.get_str("Password")
    }

    pub fn url(&self) -> &str {
        self.get_str("URL")
    }

    pub fn notes(&self) -> &str {
        self.get_str("Notes")
    }

    pub fn totp_secret(&self) -> Option<String> {
        if let Some(otp) = self.strings.get("otp") {
            let v = otp.value.trim();
            if let Some(sec) = extract_otpauth_secret(v) {
                return Some(sec);
            }
            if !v.is_empty() && !v.starts_with("otpauth://") {
                return Some(v.to_string());
            }
        }
        if let Some(s) = self.strings.get("TimeOtp-Secret-Base32") {
            let v = s.value.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
        None
    }

    pub fn set_totp_secret(&mut self, secret: Option<&str>) {
        match secret.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sec) => {
                let uri = if sec.starts_with("otpauth://") {
                    sec.to_string()
                } else {
                    let label = if self.title().is_empty() {
                        "WirePass"
                    } else {
                        self.title()
                    };
                    format!("otpauth://totp/{label}?secret={sec}")
                };
                self.set_str("otp", uri, true);
            }
            None => {
                self.strings.remove("otp");
                self.strings.remove("TimeOtp-Secret-Base32");
            }
        }
    }

    pub fn ai_policy(&self) -> AiEntryPolicy {
        let allow_run = self.get_str(ATTR_AI_ALLOW_RUN).eq_ignore_ascii_case("true");
        let allow_proxy = self
            .get_str(ATTR_AI_ALLOW_PROXY)
            .eq_ignore_ascii_case("true");
        let require_biometric = self.get_str(ATTR_REQUIRE_BIO).eq_ignore_ascii_case("true");
        let mut allowed_hosts: Vec<String> = self
            .get_str(ATTR_AI_ALLOWED_HOSTS)
            .split([',', ';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if allowed_hosts.is_empty() && allow_proxy {
            for candidate in self.all_urls() {
                if let Some(origin) = extract_exact_origin(&candidate) {
                    if !allowed_hosts.contains(&origin) {
                        allowed_hosts.push(origin);
                    }
                }
            }
        }
        let inject_header = {
            let h = self.get_str(ATTR_AI_INJECT_HEADER).trim();
            if h.is_empty() {
                None
            } else {
                Some(h.to_string())
            }
        };
        AiEntryPolicy {
            allow_run,
            allow_proxy,
            allowed_hosts,
            inject_header,
            require_biometric,
        }
    }

    pub fn set_ai_policy(&mut self, policy: &AiEntryPolicy) {
        if policy.allow_run {
            self.set_str(ATTR_AI_ALLOW_RUN, "true", false);
        } else {
            self.strings.remove(ATTR_AI_ALLOW_RUN);
        }
        if policy.allow_proxy {
            self.set_str(ATTR_AI_ALLOW_PROXY, "true", false);
        } else {
            self.strings.remove(ATTR_AI_ALLOW_PROXY);
        }
        if !policy.allowed_hosts.is_empty() {
            self.set_str(
                ATTR_AI_ALLOWED_HOSTS,
                policy.allowed_hosts.join(", "),
                false,
            );
        } else {
            self.strings.remove(ATTR_AI_ALLOWED_HOSTS);
        }
        if let Some(hdr) = policy
            .inject_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.set_str(ATTR_AI_INJECT_HEADER, hdr, false);
        } else {
            self.strings.remove(ATTR_AI_INJECT_HEADER);
        }
        if policy.require_biometric {
            self.set_str(ATTR_REQUIRE_BIO, "true", false);
        } else {
            self.strings.remove(ATTR_REQUIRE_BIO);
        }
    }

    pub fn ssh_private_key(&self) -> Option<&str> {
        let v = self.get_str(ATTR_SSH_PRIVATE_KEY).trim();
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    }

    pub fn set_ssh_private_key(&mut self, seed_b64: Option<&str>) {
        match seed_b64.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => self.set_str(ATTR_SSH_PRIVATE_KEY, s, true),
            None => {
                self.strings.remove(ATTR_SSH_PRIVATE_KEY);
            }
        }
    }

    pub fn is_additional_url_key(key: &str) -> bool {
        key.starts_with("KP2A_URL_")
    }

    pub fn additional_urls(&self) -> Vec<String> {
        let primary = self.url().trim();
        let mut extras: Vec<(u32, &str, String)> = self
            .strings
            .iter()
            .filter_map(|(k, v)| {
                let suffix = k.strip_prefix("KP2A_URL_")?;
                let val = v.value.trim();
                if val.is_empty() {
                    return None;
                }
                let idx = suffix.parse::<u32>().unwrap_or(u32::MAX);
                Some((idx, k.as_str(), val.to_string()))
            })
            .collect();
        extras.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        let mut out = Vec::new();
        for (_, _, u) in extras {
            if u != primary && !out.contains(&u) {
                out.push(u);
            }
        }
        out
    }

    pub fn all_urls(&self) -> Vec<String> {
        let mut urls = Vec::new();
        let primary = self.url().trim();
        if !primary.is_empty() {
            urls.push(primary.to_string());
        }
        for extra in self.additional_urls() {
            if !urls.contains(&extra) {
                urls.push(extra);
            }
        }
        urls
    }

    pub fn set_urls(&mut self, urls: &[String]) {
        let mut cleaned = Vec::new();
        for raw in urls {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !cleaned.iter().any(|u: &String| u == trimmed) {
                cleaned.push(trimmed.to_string());
            }
        }
        let primary = cleaned.first().map(String::as_str).unwrap_or("");
        self.set_str("URL", primary, false);
        let stale_keys: Vec<String> = self
            .strings
            .keys()
            .filter(|k| Self::is_additional_url_key(k))
            .cloned()
            .collect();
        for k in stale_keys {
            self.strings.remove(&k);
        }
        for (idx, extra) in cleaned.iter().skip(1).enumerate() {
            let key = format!("KP2A_URL_{}", idx + 1);
            self.set_str(key, extra, false);
        }
    }

    pub fn matches_origin(&self, origin: &str) -> bool {
        let Some(target) = extract_exact_origin(origin) else {
            return false;
        };
        self.all_urls()
            .iter()
            .filter_map(|u| extract_exact_origin(u))
            .any(|candidate| candidate == target)
    }

    pub fn matches_query(&self, query: &str, group_path: &str) -> bool {
        let tokens: Vec<String> = query
            .split_whitespace()
            .map(str::to_lowercase)
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return true;
        }
        let mut hay = String::new();
        hay.push_str(&group_path.to_lowercase());
        hay.push(' ');
        hay.push_str(&self.tags.to_lowercase());
        hay.push(' ');
        for (k, v) in &self.strings {
            if !is_searchable_field(k, v.protected) {
                continue;
            }
            if !matches!(k.as_str(), "Title" | "UserName" | "URL" | "Notes") {
                hay.push_str(&k.to_lowercase());
                hay.push(' ');
            }
            hay.push_str(&v.value.to_lowercase());
            hay.push(' ');
        }
        for att_name in self.binary_refs.keys() {
            if !att_name.eq_ignore_ascii_case("KeeAgent.settings") {
                hay.push_str(&att_name.to_lowercase());
                hay.push(' ');
            }
        }
        tokens.iter().all(|tok| hay.contains(tok.as_str()))
    }

    pub fn search_snippet(&self, query: &str) -> Option<String> {
        let tokens: Vec<String> = query
            .split_whitespace()
            .map(str::to_lowercase)
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return None;
        }
        let primary = format!(
            "{} {} {}",
            self.title().to_lowercase(),
            self.username().to_lowercase(),
            self.url().to_lowercase()
        );
        let note_tok = tokens.iter().find(|t| !primary.contains(t.as_str()));
        let needle = note_tok.map(String::as_str)?;
        for line in self.notes().lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && trimmed.to_lowercase().contains(needle) {
                return Some(truncate_chars(trimmed, 80));
            }
        }
        for (k, v) in &self.strings {
            if !is_searchable_field(k, v.protected)
                || matches!(k.as_str(), "Title" | "UserName" | "URL" | "Notes")
            {
                continue;
            }
            let val = v.value.trim();
            if k.to_lowercase().contains(needle) || val.to_lowercase().contains(needle) {
                return Some(truncate_chars(&format!("{k}: {val}"), 80));
            }
        }
        for att_name in self.binary_refs.keys() {
            if !att_name.eq_ignore_ascii_case("KeeAgent.settings")
                && att_name.to_lowercase().contains(needle)
            {
                return Some(truncate_chars(att_name, 80));
            }
        }
        None
    }

    pub fn push_history_snapshot(&mut self, max_items: usize) {
        if max_items == 0 {
            return;
        }
        let mut snap = self.clone();
        snap.history.clear();
        self.history.push(snap);
        while self.history.len() > max_items {
            self.history.remove(0);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxGroup {
    pub uuid: Uuid,
    pub name: String,
    pub notes: String,
    pub tags: String,
    pub icon_id: u32,
    pub is_expanded: bool,
    pub times: KdbxTimes,
    pub custom_data: BTreeMap<String, String>,
    pub custom_data_mtime: BTreeMap<String, DateTime<Utc>>,
    pub extra_xml: Vec<String>,
    pub entries: Vec<KdbxEntry>,
    pub groups: Vec<KdbxGroup>,
}

impl KdbxGroup {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            uuid: Uuid::new_v4(),
            name: name.into(),
            notes: String::new(),
            tags: String::new(),
            icon_id: 48,
            is_expanded: true,
            times: KdbxTimes::default(),
            custom_data: BTreeMap::new(),
            custom_data_mtime: BTreeMap::new(),
            extra_xml: Vec::new(),
            entries: Vec::new(),
            groups: Vec::new(),
        }
    }

    pub fn find_group(&self, uuid: Uuid) -> Option<&KdbxGroup> {
        if self.uuid == uuid {
            return Some(self);
        }
        for child in &self.groups {
            if let Some(found) = child.find_group(uuid) {
                return Some(found);
            }
        }
        None
    }

    pub fn find_group_with_path(&self, uuid: Uuid) -> Option<(&KdbxGroup, String)> {
        self.find_group_path_inner(uuid, "")
    }

    fn find_group_path_inner(&self, uuid: Uuid, prefix: &str) -> Option<(&KdbxGroup, String)> {
        let cur = if prefix.is_empty() {
            self.name.clone()
        } else {
            format!("{prefix}/{}", self.name)
        };
        if self.uuid == uuid {
            return Some((self, cur));
        }
        for child in &self.groups {
            if let Some(found) = child.find_group_path_inner(uuid, &cur) {
                return Some(found);
            }
        }
        None
    }

    pub fn find_group_mut(&mut self, uuid: Uuid) -> Option<&mut KdbxGroup> {
        if self.uuid == uuid {
            return Some(self);
        }
        for child in &mut self.groups {
            if let Some(found) = child.find_group_mut(uuid) {
                return Some(found);
            }
        }
        None
    }

    pub fn find_group_by_name_mut(&mut self, name: &str) -> Option<&mut KdbxGroup> {
        if self.name.eq_ignore_ascii_case(name) {
            return Some(self);
        }
        for child in &mut self.groups {
            if let Some(found) = child.find_group_by_name_mut(name) {
                return Some(found);
            }
        }
        None
    }

    pub fn find_entry(&self, uuid: Uuid) -> Option<(&KdbxEntry, Uuid, String)> {
        self.find_entry_with_path(uuid, "")
    }

    fn find_entry_with_path(&self, uuid: Uuid, prefix: &str) -> Option<(&KdbxEntry, Uuid, String)> {
        let cur_path = if prefix.is_empty() {
            self.name.clone()
        } else {
            format!("{prefix}/{}", self.name)
        };
        for entry in &self.entries {
            if entry.uuid == uuid {
                return Some((entry, self.uuid, cur_path));
            }
        }
        for child in &self.groups {
            if let Some(found) = child.find_entry_with_path(uuid, &cur_path) {
                return Some(found);
            }
        }
        None
    }

    pub fn find_entry_mut(&mut self, uuid: Uuid) -> Option<&mut KdbxEntry> {
        for entry in &mut self.entries {
            if entry.uuid == uuid {
                return Some(entry);
            }
        }
        for child in &mut self.groups {
            if let Some(found) = child.find_entry_mut(uuid) {
                return Some(found);
            }
        }
        None
    }

    pub fn remove_entry(&mut self, uuid: Uuid) -> Option<KdbxEntry> {
        if let Some(pos) = self.entries.iter().position(|e| e.uuid == uuid) {
            return Some(self.entries.remove(pos));
        }
        for child in &mut self.groups {
            if let Some(removed) = child.remove_entry(uuid) {
                return Some(removed);
            }
        }
        None
    }

    pub fn collect_entries<'a>(
        &'a self,
        recycle_bin_uuid: Option<Uuid>,
        include_recycle_bin: bool,
        prefix: &str,
        out: &mut Vec<(&'a KdbxEntry, Uuid, String)>,
    ) {
        if !include_recycle_bin && recycle_bin_uuid == Some(self.uuid) {
            return;
        }
        let path = if prefix.is_empty() {
            self.name.clone()
        } else {
            format!("{prefix}/{}", self.name)
        };
        for entry in &self.entries {
            out.push((entry, self.uuid, path.clone()));
        }
        for child in &self.groups {
            child.collect_entries(recycle_bin_uuid, include_recycle_bin, &path, out);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxBinary {
    pub data: Zeroizing<Vec<u8>>,
    pub memory_protected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxDeletedObject {
    pub uuid: Uuid,
    pub deletion_time: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxMeta {
    pub generator: String,
    pub database_name: String,
    pub database_description: String,
    pub default_username: String,
    pub recycle_bin_enabled: bool,
    pub recycle_bin_uuid: Uuid,
    pub history_max_items: usize,
    pub history_max_size: usize,
    pub protect_title: bool,
    pub protect_username: bool,
    pub protect_password: bool,
    pub protect_url: bool,
    pub protect_notes: bool,
    pub custom_data: BTreeMap<String, String>,
    pub custom_data_mtime: BTreeMap<String, DateTime<Utc>>,
    pub extra_xml: Vec<String>,
    pub settings_changed: DateTime<Utc>,
}

impl Default for KdbxMeta {
    fn default() -> Self {
        Self {
            generator: "WirePass".to_string(),
            database_name: "WirePass".to_string(),
            database_description: String::new(),
            default_username: String::new(),
            recycle_bin_enabled: true,
            recycle_bin_uuid: Uuid::nil(),
            history_max_items: 10,
            history_max_size: 6 * 1024 * 1024,
            protect_title: false,
            protect_username: false,
            protect_password: true,
            protect_url: false,
            protect_notes: false,
            custom_data: BTreeMap::new(),
            custom_data_mtime: BTreeMap::new(),
            extra_xml: Vec::new(),
            settings_changed: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MergeReport {
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_deleted: usize,
    pub groups_added: usize,
}

#[derive(Debug, Clone)]
pub struct KdbxDatabase {
    pub minor_version: u16,
    pub cipher: KdbxCipher,
    pub kdf: KdbxKdfParams,
    pub compression_gzip: bool,
    pub meta: KdbxMeta,
    pub root: KdbxGroup,
    pub deleted_objects: Vec<KdbxDeletedObject>,
    pub binaries: BTreeMap<usize, KdbxBinary>,
    pub extra_outer_fields: Vec<(u8, Vec<u8>)>,
    pub extra_inner_fields: Vec<(u8, Vec<u8>)>,
}

impl KdbxDatabase {
    pub fn new(name: impl Into<String>, kdf: KdbxKdfParams) -> Self {
        let db_name = name.into();
        let mut root = KdbxGroup::new(&db_name);
        root.groups.push(KdbxGroup::new("日常网站"));
        root.groups.push(KdbxGroup::new("AI 凭证"));
        root.groups.push(KdbxGroup::new("核心保密"));
        let meta = KdbxMeta {
            database_name: db_name,
            ..KdbxMeta::default()
        };
        Self {
            minor_version: 0,
            cipher: KdbxCipher::Aes256Cbc,
            kdf,
            compression_gzip: true,
            meta,
            root,
            deleted_objects: Vec::new(),
            binaries: BTreeMap::new(),
            extra_outer_fields: Vec::new(),
            extra_inner_fields: Vec::new(),
        }
    }

    pub fn active_recycle_bin(&self) -> Option<Uuid> {
        if self.meta.recycle_bin_enabled && !self.meta.recycle_bin_uuid.is_nil() {
            Some(self.meta.recycle_bin_uuid)
        } else {
            None
        }
    }

    pub fn ensure_recycle_bin(&mut self) -> Uuid {
        if !self.meta.recycle_bin_uuid.is_nil()
            && self.root.find_group(self.meta.recycle_bin_uuid).is_some()
        {
            return self.meta.recycle_bin_uuid;
        }
        let mut bin = KdbxGroup::new("回收站");
        bin.icon_id = 43;
        let id = bin.uuid;
        self.meta.recycle_bin_enabled = true;
        self.meta.recycle_bin_uuid = id;
        self.root.groups.push(bin);
        id
    }

    pub fn ensure_group_by_name(&mut self, name: &str) -> Uuid {
        if let Some(existing) = self.root.find_group_by_name_mut(name) {
            return existing.uuid;
        }
        let g = KdbxGroup::new(name);
        let id = g.uuid;
        self.root.groups.push(g);
        id
    }

    pub fn all_entries(&self, include_recycle_bin: bool) -> Vec<(&KdbxEntry, Uuid, String)> {
        let mut out = Vec::new();
        self.root
            .collect_entries(self.active_recycle_bin(), include_recycle_bin, "", &mut out);
        out
    }

    pub fn resolve_reference(&self, reference: &str) -> Option<(&KdbxEntry, Uuid, String)> {
        let trimmed = reference.trim();
        let stripped = trimmed
            .strip_prefix("wp://")
            .or_else(|| trimmed.strip_prefix("vault://"))
            .unwrap_or(trimmed);
        if let Ok(uuid) = Uuid::parse_str(stripped) {
            return self.root.find_entry(uuid);
        }
        let all = self.all_entries(false);
        for (entry, gid, group_path) in &all {
            let full = format!("{group_path}/{}", entry.title());
            let short = group_path
                .split('/')
                .next_back()
                .map(|g| format!("{g}/{}", entry.title()))
                .unwrap_or_else(|| entry.title().to_string());
            if full.eq_ignore_ascii_case(stripped)
                || short.eq_ignore_ascii_case(stripped)
                || entry.title().eq_ignore_ascii_case(stripped)
            {
                return Some((*entry, *gid, group_path.clone()));
            }
        }
        None
    }

    pub fn delete_entry(&mut self, uuid: Uuid, permanent: bool) -> Result<(), CoreError> {
        let recycle_id = self.active_recycle_bin();
        let in_bin = recycle_id
            .and_then(|bin_id| self.root.find_group(bin_id))
            .and_then(|bin| bin.find_entry(uuid))
            .is_some();

        let Some(mut entry) = self.root.remove_entry(uuid) else {
            return Err(CoreError::NotFound(uuid.to_string()));
        };

        if permanent || in_bin || !self.meta.recycle_bin_enabled {
            self.deleted_objects.push(KdbxDeletedObject {
                uuid,
                deletion_time: Utc::now(),
            });
            return Ok(());
        }

        let bin_id = self.ensure_recycle_bin();
        entry.times.location_changed = Utc::now();
        if let Some(bin) = self.root.find_group_mut(bin_id) {
            bin.entries.push(entry);
        }
        Ok(())
    }

    pub fn add_binary_dedup(&mut self, data: Vec<u8>, memory_protected: bool) -> usize {
        if let Some((&existing_id, _)) = self
            .binaries
            .iter()
            .find(|(_, b)| b.data.as_slice() == data.as_slice())
        {
            return existing_id;
        }
        let next_id = self.binaries.keys().next_back().map(|k| k + 1).unwrap_or(0);
        self.binaries.insert(
            next_id,
            KdbxBinary {
                data: Zeroizing::new(data),
                memory_protected,
            },
        );
        next_id
    }

    pub fn prune_unused_binaries(&mut self) {
        let mut used = BTreeSet::new();
        collect_used_binary_refs(&self.root, &mut used);
        self.binaries.retain(|id, _| used.contains(id));
    }

    pub fn get_entry_attachment(&self, entry_id: Uuid, name: &str) -> Option<&KdbxBinary> {
        let (entry, _, _) = self.root.find_entry(entry_id)?;
        let bin_id = entry.binary_refs.get(name)?;
        self.binaries.get(bin_id)
    }

    pub fn get_entry_history_attachment(
        &self,
        entry_id: Uuid,
        history_index: usize,
        name: &str,
    ) -> Option<&KdbxBinary> {
        let (entry, _, _) = self.root.find_entry(entry_id)?;
        let snap = entry.history.get(history_index)?;
        let bin_id = snap.binary_refs.get(name)?;
        self.binaries.get(bin_id)
    }

    pub fn set_entry_attachment(&mut self, entry_id: Uuid, name: String, data: Vec<u8>) -> bool {
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() || self.root.find_entry(entry_id).is_none() {
            return false;
        }
        let bin_id = self.add_binary_dedup(data, true);
        let max_hist = self.meta.history_max_items;
        if let Some(entry) = self.root.find_entry_mut(entry_id) {
            entry.push_history_snapshot(max_hist);
            entry.binary_refs.insert(trimmed, bin_id);
            entry.times.last_modification_time = Utc::now();
            self.prune_unused_binaries();
            true
        } else {
            false
        }
    }

    pub fn set_entry_attachment_silent(
        &mut self,
        entry_id: Uuid,
        name: String,
        data: Vec<u8>,
        memory_protected: bool,
    ) -> bool {
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() || self.root.find_entry(entry_id).is_none() {
            return false;
        }
        let bin_id = self.add_binary_dedup(data, memory_protected);
        if let Some(entry) = self.root.find_entry_mut(entry_id) {
            entry.binary_refs.insert(trimmed, bin_id);
            entry.times.last_modification_time = Utc::now();
            self.prune_unused_binaries();
            true
        } else {
            false
        }
    }

    pub fn remove_entry_attachment(&mut self, entry_id: Uuid, name: &str) -> bool {
        let max_hist = self.meta.history_max_items;
        let removed = if let Some(entry) = self.root.find_entry_mut(entry_id) {
            if entry.binary_refs.contains_key(name) {
                entry.push_history_snapshot(max_hist);
                entry.binary_refs.remove(name);
                entry.times.last_modification_time = Utc::now();
                true
            } else {
                false
            }
        } else {
            false
        };
        if removed {
            self.prune_unused_binaries();
        }
        removed
    }

    pub fn remove_entry_attachment_silent(&mut self, entry_id: Uuid, name: &str) -> bool {
        let removed = if let Some(entry) = self.root.find_entry_mut(entry_id) {
            if entry.binary_refs.remove(name).is_some() {
                entry.times.last_modification_time = Utc::now();
                true
            } else {
                false
            }
        } else {
            false
        };
        if removed {
            self.prune_unused_binaries();
        }
        removed
    }

    pub fn restore_entry_history(&mut self, entry_id: Uuid, history_index: usize) -> bool {
        let max_hist = self.meta.history_max_items;
        let restored = if let Some(entry) = self.root.find_entry_mut(entry_id) {
            let Some(snap) = entry.history.get(history_index).cloned() else {
                return false;
            };
            entry.push_history_snapshot(max_hist);
            entry.icon_id = snap.icon_id;
            entry.tags = snap.tags;
            entry.foreground_color = snap.foreground_color;
            entry.background_color = snap.background_color;
            entry.override_url = snap.override_url;
            entry.strings = snap.strings;
            entry.binary_refs = snap.binary_refs;
            entry.custom_data = snap.custom_data;
            entry.custom_data_mtime = snap.custom_data_mtime;
            entry.extra_xml = snap.extra_xml;
            entry.times.last_modification_time = Utc::now();
            true
        } else {
            false
        };
        if restored {
            self.prune_unused_binaries();
        }
        restored
    }

    pub fn delete_entry_history(&mut self, entry_id: Uuid, history_index: usize) -> bool {
        let removed = if let Some(entry) = self.root.find_entry_mut(entry_id) {
            if history_index < entry.history.len() {
                entry.history.remove(history_index);
                entry.times.last_modification_time = Utc::now();
                true
            } else {
                false
            }
        } else {
            false
        };
        if removed {
            self.prune_unused_binaries();
        }
        removed
    }

    fn import_remote_entry(&mut self, remote: &KdbxDatabase, entry: &KdbxEntry) -> KdbxEntry {
        let mut cloned = entry.clone();
        remap_entry_binaries(self, &remote.binaries, &mut cloned);
        cloned
    }

    pub fn merge_from(&mut self, remote: &KdbxDatabase) -> MergeReport {
        let mut report = MergeReport::default();
        let mut deleted_map: BTreeMap<Uuid, DateTime<Utc>> = self
            .deleted_objects
            .iter()
            .map(|d| (d.uuid, d.deletion_time))
            .collect();
        for d in &remote.deleted_objects {
            let cur = deleted_map.entry(d.uuid).or_insert(d.deletion_time);
            if d.deletion_time > *cur {
                *cur = d.deletion_time;
            }
        }

        let remote_entries = remote.all_entries(true);
        let mut seen_remote_ids = BTreeSet::new();
        for (r_entry, _r_gid, r_path) in remote_entries {
            seen_remote_ids.insert(r_entry.uuid);
            if let Some(&del_time) = deleted_map.get(&r_entry.uuid) {
                if del_time >= r_entry.times.last_modification_time {
                    continue;
                }
            }
            let local_needs_update = self.root.find_entry(r_entry.uuid).map(|(le, _, _)| {
                r_entry.times.last_modification_time > le.times.last_modification_time
            });
            match local_needs_update {
                Some(true) => {
                    let imported = self.import_remote_entry(remote, r_entry);
                    let max_hist = self.meta.history_max_items;
                    if let Some(local_entry) = self.root.find_entry_mut(r_entry.uuid) {
                        local_entry.push_history_snapshot(max_hist);
                        let hist = local_entry.history.clone();
                        *local_entry = imported;
                        for h in hist {
                            if !local_entry.history.iter().any(|x| {
                                x.times.last_modification_time == h.times.last_modification_time
                            }) {
                                local_entry.history.push(h);
                            }
                        }
                        report.entries_updated += 1;
                    }
                }
                Some(false) => {}
                None => {
                    let imported = self.import_remote_entry(remote, r_entry);
                    let target_name = r_path
                        .split('/')
                        .next_back()
                        .filter(|s| !s.is_empty() && *s != self.root.name)
                        .unwrap_or("");
                    let target_gid = if target_name.is_empty() {
                        self.root.uuid
                    } else {
                        if self.root.find_group_by_name_mut(target_name).is_none() {
                            report.groups_added += 1;
                        }
                        self.ensure_group_by_name(target_name)
                    };
                    if let Some(group) = self.root.find_group_mut(target_gid) {
                        group.entries.push(imported);
                        report.entries_added += 1;
                    }
                }
            }
        }

        let local_ids: Vec<(Uuid, DateTime<Utc>)> = self
            .all_entries(true)
            .into_iter()
            .map(|(e, _, _)| (e.uuid, e.times.last_modification_time))
            .collect();
        for (id, mtime) in local_ids {
            if !seen_remote_ids.contains(&id) {
                if let Some(&del_time) = deleted_map.get(&id) {
                    if del_time > mtime {
                        let _ = self.root.remove_entry(id);
                        report.entries_deleted += 1;
                    }
                }
            }
        }

        self.deleted_objects = deleted_map
            .into_iter()
            .map(|(uuid, deletion_time)| KdbxDeletedObject {
                uuid,
                deletion_time,
            })
            .collect();

        self.prune_unused_binaries();
        report
    }
}

pub fn guess_attachment_mime_and_preview(name: &str, data: &[u8]) -> (&'static str, &'static str) {
    let ext = name
        .rsplit('.')
        .next()
        .filter(|e| name.contains('.') && !e.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "png" => return ("image/png", "image"),
        "jpg" | "jpeg" => return ("image/jpeg", "image"),
        "gif" => return ("image/gif", "image"),
        "webp" => return ("image/webp", "image"),
        "svg" => return ("image/svg+xml", "image"),
        "bmp" => return ("image/bmp", "image"),
        "ico" => return ("image/x-icon", "image"),
        "pdf" => return ("application/pdf", "pdf"),
        "json" => return ("application/json", "text"),
        "xml" | "plist" | "keyx" | "settings" => return ("application/xml", "text"),
        "yaml" | "yml" => return ("text/yaml", "text"),
        "md" | "markdown" => return ("text/markdown", "text"),
        "csv" => return ("text/csv", "text"),
        "html" | "htm" => return ("text/html", "text"),
        "txt" | "log" | "ini" | "cfg" | "conf" | "toml" | "env" | "sh" | "bash" | "zsh" | "pem"
        | "key" | "crt" | "cer" | "csr" | "pub" | "ppk" | "ovpn" | "asc" | "gpg" | "sql" | "py"
        | "js" | "ts" | "rs" | "go" | "java" | "kt" | "swift" | "c" | "h" => {
            return ("text/plain", "text");
        }
        "zip" => return ("application/zip", "none"),
        "gz" | "tgz" => return ("application/gzip", "none"),
        "tar" => return ("application/x-tar", "none"),
        "p12" | "pfx" => return ("application/x-pkcs12", "none"),
        "der" => return ("application/pkix-cert", "none"),
        _ => {}
    }
    if data.len() <= 512 * 1024 && !data.contains(&0) && std::str::from_utf8(data).is_ok() {
        ("text/plain", "text")
    } else {
        ("application/octet-stream", "none")
    }
}

fn collect_used_binary_refs(group: &KdbxGroup, used: &mut BTreeSet<usize>) {
    for entry in &group.entries {
        for &id in entry.binary_refs.values() {
            used.insert(id);
        }
        for snap in &entry.history {
            for &id in snap.binary_refs.values() {
                used.insert(id);
            }
        }
    }
    for child in &group.groups {
        collect_used_binary_refs(child, used);
    }
}

fn remap_entry_binaries(
    target_db: &mut KdbxDatabase,
    remote_binaries: &BTreeMap<usize, KdbxBinary>,
    entry: &mut KdbxEntry,
) {
    let old_refs = std::mem::take(&mut entry.binary_refs);
    for (name, old_id) in old_refs {
        if let Some(bin) = remote_binaries.get(&old_id) {
            let new_id = target_db.add_binary_dedup(bin.data.to_vec(), bin.memory_protected);
            entry.binary_refs.insert(name, new_id);
        }
    }
    for snap in &mut entry.history {
        remap_entry_binaries(target_db, remote_binaries, snap);
    }
}

fn is_searchable_field(key: &str, protected: bool) -> bool {
    if protected {
        return false;
    }
    if matches!(
        key,
        "Password" | "otp" | "TimeOtp-Secret-Base32" | ATTR_SSH_PRIVATE_KEY
    ) {
        return false;
    }
    !key.starts_with("WirePass.")
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn extract_otpauth_secret(uri: &str) -> Option<String> {
    if !uri.starts_with("otpauth://") {
        return None;
    }
    let query = uri.split('?').nth(1)?;
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if k.eq_ignore_ascii_case("secret") && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}
