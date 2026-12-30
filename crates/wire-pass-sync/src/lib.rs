pub mod backup;
pub mod discovery;
pub mod providers;
pub mod s3;
pub mod updater;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;
use url::Url;
use wire_pass_core::error::CoreError;
use wire_pass_core::kdbx::{file_sha256, read_kdbx_bytes, save_kdbx4_atomic};
use wire_pass_core::kdbx_model::CompositeKey;

pub use discovery::{
    discover_cloud_databases, discover_cloud_folders, CloudFolderInfo, DiscoveredDatabase,
};

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("invalid sync configuration: {0}")]
    InvalidConfig(String),
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("remote conflict detected")]
    Conflict,
    #[error("network request failed: {0}")]
    Network(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Core(#[from] CoreError),
    #[error("unsupported on this platform: {0}")]
    Unsupported(String),
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SyncTarget {
    #[default]
    None,
    LocalMirror {
        path: String,
    },
    #[serde(rename = "webdav")]
    WebDav {
        url: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        bearer_token: String,
        #[serde(default)]
        allow_insecure_http: bool,
    },
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        key: String,
        access_key_id: String,
        secret_access_key: String,
        #[serde(default)]
        session_token: String,
        #[serde(default = "default_true")]
        path_style: bool,
        #[serde(default)]
        allow_insecure_http: bool,
    },
    #[serde(rename = "onedrive")]
    OneDrive {
        remote_path: String,
        #[serde(default)]
        client_id: String,
        #[serde(default)]
        access_token: String,
        #[serde(default)]
        refresh_token: String,
        #[serde(default)]
        api_base_url: String,
    },
    GoogleDrive {
        file_name: String,
        #[serde(default)]
        folder_id: String,
        #[serde(default)]
        client_id: String,
        #[serde(default)]
        access_token: String,
        #[serde(default)]
        refresh_token: String,
        #[serde(default)]
        api_base_url: String,
    },
    Dropbox {
        remote_path: String,
        #[serde(default)]
        client_id: String,
        #[serde(default)]
        access_token: String,
        #[serde(default)]
        refresh_token: String,
        #[serde(default)]
        content_base_url: String,
        #[serde(default)]
        api_base_url: String,
    },
    Sftp {
        host: String,
        #[serde(default = "default_sftp_port")]
        port: u16,
        username: String,
        remote_path: String,
        #[serde(default)]
        identity_file: String,
    },
}

fn default_true() -> bool {
    true
}

fn default_sftp_port() -> u16 {
    22
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncAction {
    Disabled,
    UpToDate,
    Uploaded,
    Downloaded,
    Merged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteSyncResult {
    pub action: SyncAction,
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_deleted: usize,
    pub groups_added: usize,
    pub etag: Option<String>,
    pub updated_access_token: Option<String>,
    pub synced_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionProbe {
    pub reachable: bool,
    pub remote_exists: bool,
    pub etag: Option<String>,
    pub size_bytes: Option<u64>,
    pub updated_access_token: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct RemoteBlob {
    pub bytes: Vec<u8>,
    pub etag: Option<String>,
    pub updated_access_token: Option<String>,
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower == "127.0.0.1"
        || lower == "::1"
        || lower == "[::1]"
        || lower.starts_with("127.")
}

pub(crate) fn validate_http_url(raw: &str, allow_insecure_http: bool) -> Result<Url, SyncError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SyncError::InvalidConfig("url is empty".to_string()));
    }
    let parsed =
        Url::parse(trimmed).map_err(|e| SyncError::InvalidConfig(format!("invalid url: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SyncError::InvalidConfig("url missing host".to_string()))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if allow_insecure_http || is_loopback_host(host) {
                Ok(parsed)
            } else {
                Err(SyncError::InvalidConfig(
                    "plaintext http requires explicit allow_insecure_http for non-loopback hosts"
                        .to_string(),
                ))
            }
        }
        other => Err(SyncError::InvalidConfig(format!(
            "unsupported url scheme '{other}'"
        ))),
    }
}

fn validate_safe_token(value: &str, field: &str, allow_slash: bool) -> Result<(), SyncError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(SyncError::InvalidConfig(format!("{field} is empty")));
    }
    if trimmed.starts_with('-') {
        return Err(SyncError::InvalidConfig(format!(
            "{field} must not start with '-'"
        )));
    }
    for ch in trimmed.chars() {
        if ch.is_control()
            || matches!(
                ch,
                ';' | '&'
                    | '|'
                    | '`'
                    | '$'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
                    | '\\'
                    | '\n'
                    | '\r'
            )
        {
            return Err(SyncError::InvalidConfig(format!(
                "{field} contains forbidden character"
            )));
        }
        if !allow_slash && (ch == '/' || ch.is_whitespace()) {
            return Err(SyncError::InvalidConfig(format!(
                "{field} contains invalid character"
            )));
        }
    }
    Ok(())
}

impl SyncTarget {
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn validate(&self) -> Result<(), SyncError> {
        match self {
            Self::None => Ok(()),
            Self::LocalMirror { path } => {
                if path.trim().is_empty() {
                    return Err(SyncError::InvalidConfig("mirror path is empty".to_string()));
                }
                Ok(())
            }
            Self::WebDav {
                url,
                allow_insecure_http,
                ..
            } => {
                let _ = validate_http_url(url, *allow_insecure_http)?;
                Ok(())
            }
            Self::S3 {
                endpoint,
                region,
                bucket,
                key,
                access_key_id,
                secret_access_key,
                allow_insecure_http,
                ..
            } => {
                let _ = validate_http_url(endpoint, *allow_insecure_http)?;
                if region.trim().is_empty()
                    || bucket.trim().is_empty()
                    || key.trim().is_empty()
                    || access_key_id.trim().is_empty()
                    || secret_access_key.trim().is_empty()
                {
                    return Err(SyncError::InvalidConfig(
                        "s3 endpoint, region, bucket, key, access_key_id and secret_access_key are required"
                            .to_string(),
                    ));
                }
                Ok(())
            }
            Self::OneDrive {
                remote_path,
                access_token,
                refresh_token,
                api_base_url,
                ..
            } => {
                if remote_path.trim().is_empty() {
                    return Err(SyncError::InvalidConfig("remote_path is empty".to_string()));
                }
                if access_token.trim().is_empty() && refresh_token.trim().is_empty() {
                    return Err(SyncError::InvalidConfig(
                        "access_token or refresh_token is required".to_string(),
                    ));
                }
                if !api_base_url.trim().is_empty() {
                    let _ = validate_http_url(api_base_url, true)?;
                }
                Ok(())
            }
            Self::GoogleDrive {
                file_name,
                access_token,
                refresh_token,
                api_base_url,
                ..
            } => {
                if file_name.trim().is_empty() {
                    return Err(SyncError::InvalidConfig("file_name is empty".to_string()));
                }
                if access_token.trim().is_empty() && refresh_token.trim().is_empty() {
                    return Err(SyncError::InvalidConfig(
                        "access_token or refresh_token is required".to_string(),
                    ));
                }
                if !api_base_url.trim().is_empty() {
                    let _ = validate_http_url(api_base_url, true)?;
                }
                Ok(())
            }
            Self::Dropbox {
                remote_path,
                access_token,
                refresh_token,
                content_base_url,
                api_base_url,
                ..
            } => {
                if !remote_path.trim().starts_with('/') {
                    return Err(SyncError::InvalidConfig(
                        "dropbox remote_path must start with '/'".to_string(),
                    ));
                }
                if access_token.trim().is_empty() && refresh_token.trim().is_empty() {
                    return Err(SyncError::InvalidConfig(
                        "access_token or refresh_token is required".to_string(),
                    ));
                }
                if !content_base_url.trim().is_empty() {
                    let _ = validate_http_url(content_base_url, true)?;
                }
                if !api_base_url.trim().is_empty() {
                    let _ = validate_http_url(api_base_url, true)?;
                }
                Ok(())
            }
            Self::Sftp {
                host,
                port,
                username,
                remote_path,
                identity_file,
            } => {
                if *port == 0 {
                    return Err(SyncError::InvalidConfig("invalid sftp port".to_string()));
                }
                validate_safe_token(host, "host", false)?;
                validate_safe_token(username, "username", false)?;
                validate_safe_token(remote_path, "remote_path", true)?;
                if !identity_file.trim().is_empty() {
                    validate_safe_token(identity_file, "identity_file", true)?;
                }
                Ok(())
            }
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::LocalMirror { .. } => "local_mirror",
            Self::WebDav { .. } => "webdav",
            Self::S3 { .. } => "s3",
            Self::OneDrive { .. } => "onedrive",
            Self::GoogleDrive { .. } => "google_drive",
            Self::Dropbox { .. } => "dropbox",
            Self::Sftp { .. } => "sftp",
        }
    }

    pub fn redacted_summary(&self) -> String {
        match self {
            Self::None => String::new(),
            Self::LocalMirror { path } => path.clone(),
            Self::WebDav { url, .. } => url.clone(),
            Self::S3 {
                endpoint,
                bucket,
                key,
                ..
            } => format!("{}/{}/{}", endpoint.trim_end_matches('/'), bucket, key),
            Self::OneDrive { remote_path, .. } => format!("onedrive://{remote_path}"),
            Self::GoogleDrive { file_name, .. } => format!("gdrive://{file_name}"),
            Self::Dropbox { remote_path, .. } => format!("dropbox://{remote_path}"),
            Self::Sftp {
                username,
                host,
                port,
                remote_path,
                ..
            } => format!("sftp://{username}@{host}:{port}{remote_path}"),
        }
    }
}

pub(crate) fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), SyncError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("kdbx.sync.tmp");
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if path.exists() {
        #[cfg(windows)]
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub async fn test_sync_connection(target: &SyncTarget) -> Result<ConnectionProbe, SyncError> {
    target.validate()?;
    providers::probe(target).await
}

pub async fn sync_database_with_remote(
    local_path: &Path,
    target: &SyncTarget,
    composite: &CompositeKey,
    _last_etag: Option<&str>,
    backup_before_save: bool,
) -> Result<RemoteSyncResult, SyncError> {
    target.validate()?;
    if !target.is_enabled() {
        return Ok(RemoteSyncResult {
            action: SyncAction::Disabled,
            entries_added: 0,
            entries_updated: 0,
            entries_deleted: 0,
            groups_added: 0,
            etag: None,
            updated_access_token: None,
            synced_at: Utc::now().to_rfc3339(),
        });
    }

    for attempt in 0..2 {
        let pulled = providers::download(target).await?;
        let local_exists = local_path.exists();
        match (local_exists, pulled) {
            (false, None) => {
                return Err(SyncError::InvalidConfig(
                    "neither local nor remote database exists".to_string(),
                ));
            }
            (true, None) => {
                let bytes = fs::read(local_path)?;
                let (etag, tok) = providers::upload(target, &bytes, None).await?;
                return Ok(RemoteSyncResult {
                    action: SyncAction::Uploaded,
                    entries_added: 0,
                    entries_updated: 0,
                    entries_deleted: 0,
                    groups_added: 0,
                    etag,
                    updated_access_token: tok,
                    synced_at: Utc::now().to_rfc3339(),
                });
            }
            (false, Some(remote)) => {
                let _ = read_kdbx_bytes(&remote.bytes, composite)?;
                write_bytes_atomic(local_path, &remote.bytes)?;
                return Ok(RemoteSyncResult {
                    action: SyncAction::Downloaded,
                    entries_added: 0,
                    entries_updated: 0,
                    entries_deleted: 0,
                    groups_added: 0,
                    etag: remote.etag,
                    updated_access_token: remote.updated_access_token,
                    synced_at: Utc::now().to_rfc3339(),
                });
            }
            (true, Some(remote)) => {
                let local_bytes = fs::read(local_path)?;
                if file_sha256(&local_bytes) == file_sha256(&remote.bytes) {
                    return Ok(RemoteSyncResult {
                        action: SyncAction::UpToDate,
                        entries_added: 0,
                        entries_updated: 0,
                        entries_deleted: 0,
                        groups_added: 0,
                        etag: remote.etag,
                        updated_access_token: remote.updated_access_token,
                        synced_at: Utc::now().to_rfc3339(),
                    });
                }
                let mut local_db = read_kdbx_bytes(&local_bytes, composite)?;
                let remote_db = read_kdbx_bytes(&remote.bytes, composite)?;
                let report = local_db.merge_from(&remote_db);
                save_kdbx4_atomic(local_path, &local_db, composite, backup_before_save)?;
                let merged_bytes = fs::read(local_path)?;
                match providers::upload(target, &merged_bytes, remote.etag.as_deref()).await {
                    Ok((etag, tok)) => {
                        return Ok(RemoteSyncResult {
                            action: SyncAction::Merged,
                            entries_added: report.entries_added,
                            entries_updated: report.entries_updated,
                            entries_deleted: report.entries_deleted,
                            groups_added: report.groups_added,
                            etag,
                            updated_access_token: tok.or(remote.updated_access_token),
                            synced_at: Utc::now().to_rfc3339(),
                        });
                    }
                    Err(SyncError::Conflict) if attempt == 0 => continue,
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Err(SyncError::Conflict)
}
