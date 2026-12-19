use crate::SyncError;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

pub const DEFAULT_GITHUB_REPO_BASE: &str = "https://github.com/k0ngk0ng/wire-pass";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub assets: BTreeMap<String, UpdateAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub release_url: String,
    pub download_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_sha256: Option<String>,
    pub notes: String,
    pub published_at: String,
}

pub fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-arm64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "macos-x64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x64"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "windows-arm64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-arm64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64")
    )))]
    {
        "unknown"
    }
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(next)) => next > cur,
        _ => false,
    }
}

pub fn parse_release_tag_from_location(location: &str) -> Option<String> {
    let marker = "/releases/tag/";
    let idx = location.find(marker)?;
    let rest = &location[idx + marker.len()..];
    let tag = rest
        .split(['?', '#', '/'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(tag.to_string())
}

pub fn validate_download_url(raw_url: &str, allow_local_test: bool) -> Result<Url, SyncError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| SyncError::InvalidConfig(format!("invalid update url: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SyncError::InvalidConfig("update url missing host".to_string()))?
        .to_ascii_lowercase();
    if host == "api.github.com" {
        return Err(SyncError::InvalidConfig(
            "github api url is disallowed".to_string(),
        ));
    }
    if allow_local_test
        && (host == "127.0.0.1" || host == "localhost")
        && (parsed.scheme() == "http" || parsed.scheme() == "https")
    {
        return Ok(parsed);
    }
    if parsed.scheme() != "https" {
        return Err(SyncError::InvalidConfig(
            "update download must use https".to_string(),
        ));
    }
    let allowed = host == "github.com" || host.ends_with(".githubusercontent.com");
    if !allowed {
        return Err(SyncError::InvalidConfig(format!(
            "untrusted update host: {host}"
        )));
    }
    Ok(parsed)
}

pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), SyncError> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SyncError::InvalidConfig(
            "invalid expected sha256 checksum".to_string(),
        ));
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        return Err(SyncError::InvalidConfig(format!(
            "sha256 mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

fn build_http_client(
    current_version: &str,
    redirect_policy: Policy,
    allow_local_test: bool,
    timeout_secs: u64,
) -> Result<reqwest::Client, SyncError> {
    let mut builder = reqwest::Client::builder()
        .redirect(redirect_policy)
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(format!("WirePass/{current_version}"));
    if allow_local_test {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| SyncError::Network(e.to_string()))
}

pub async fn check_for_update(current_version: &str) -> Result<UpdateCheckResult, SyncError> {
    check_for_update_with_base(current_version, DEFAULT_GITHUB_REPO_BASE, false).await
}

pub async fn check_for_update_with_base(
    current_version: &str,
    repo_base: &str,
    allow_local_test: bool,
) -> Result<UpdateCheckResult, SyncError> {
    let base = repo_base.trim_end_matches('/');
    let manifest_url = format!("{base}/releases/latest/download/latest.json");
    let _ = validate_download_url(&manifest_url, allow_local_test)?;

    let client = build_http_client(current_version, Policy::limited(10), allow_local_test, 15)?;
    if let Ok(resp) = client.get(&manifest_url).send().await {
        if resp.status().is_success() {
            if let Ok(manifest) = resp.json::<UpdateManifest>().await {
                let latest_ver = manifest
                    .version
                    .trim()
                    .trim_start_matches('v')
                    .trim_start_matches('V')
                    .to_string();
                if parse_semver(&latest_ver).is_some() {
                    let latest_tag = if manifest.tag.trim().is_empty() {
                        format!("v{latest_ver}")
                    } else {
                        manifest.tag.trim().to_string()
                    };
                    let release_url = format!("{base}/releases/tag/{latest_tag}");
                    let asset = manifest.assets.get(current_platform_key());
                    let (download_url, asset_name, asset_sha256) = match asset {
                        Some(a) if validate_download_url(&a.url, allow_local_test).is_ok() => (
                            Some(a.url.clone()),
                            Some(a.name.clone()),
                            (!a.sha256.trim().is_empty()).then(|| a.sha256.trim().to_string()),
                        ),
                        _ => (None, None, None),
                    };
                    return Ok(UpdateCheckResult {
                        current_version: current_version.to_string(),
                        update_available: is_newer_version(current_version, &latest_ver),
                        latest_version: latest_ver,
                        latest_tag,
                        release_url,
                        download_url,
                        asset_name,
                        asset_sha256,
                        notes: manifest.notes,
                        published_at: manifest.published_at,
                    });
                }
            }
        }
    }

    let latest_url = format!("{base}/releases/latest");
    let no_redirect_client =
        build_http_client(current_version, Policy::none(), allow_local_test, 15)?;
    let resp = match no_redirect_client.head(&latest_url).send().await {
        Ok(r) if r.status().as_u16() == 405 => no_redirect_client
            .get(&latest_url)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?,
        Ok(r) => r,
        Err(e) => return Err(SyncError::Network(e.to_string())),
    };
    let loc = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| SyncError::Network("no release redirect location found".to_string()))?;
    let latest_tag = parse_release_tag_from_location(loc)
        .ok_or_else(|| SyncError::Network(format!("unexpected release redirect: {loc}")))?;
    let latest_ver = latest_tag
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_string();
    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        update_available: is_newer_version(current_version, &latest_ver),
        latest_version: latest_ver,
        release_url: format!("{base}/releases/tag/{latest_tag}"),
        latest_tag,
        download_url: None,
        asset_name: None,
        asset_sha256: None,
        notes: String::new(),
        published_at: String::new(),
    })
}

pub async fn download_and_verify_update(
    url: &str,
    expected_sha256: Option<&str>,
    dest_path: &Path,
    allow_local_test: bool,
) -> Result<PathBuf, SyncError> {
    let validated = validate_download_url(url, allow_local_test)?;
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let client = build_http_client("updater", Policy::limited(10), allow_local_test, 300)?;
    let resp = client
        .get(validated)
        .send()
        .await
        .map_err(|e| SyncError::Network(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(SyncError::Network(format!(
            "download failed with HTTP {}",
            resp.status()
        )));
    }
    let final_url = resp.url().as_str();
    validate_download_url(final_url, allow_local_test)?;

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| SyncError::Network(e.to_string()))?;
    {
        let mut out = File::create(dest_path)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
    }

    if let Some(expected) = expected_sha256 {
        if let Err(err) = verify_file_sha256(dest_path, expected) {
            let _ = fs::remove_file(dest_path);
            return Err(err);
        }
    }

    Ok(dest_path.to_path_buf())
}
