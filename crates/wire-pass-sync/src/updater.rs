use crate::SyncError;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateDownloadProgress {
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<u8>,
    pub speed_bytes_per_sec: u64,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemProxyConfig {
    pub http: Option<String>,
    pub https: Option<String>,
}

pub fn parse_macos_scutil_proxy(raw: &str) -> SystemProxyConfig {
    let mut map = BTreeMap::<String, String>::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let http = if map.get("HTTPEnable").map(String::as_str) == Some("1") {
        match (map.get("HTTPProxy"), map.get("HTTPPort")) {
            (Some(host), Some(port)) if !host.is_empty() && !port.is_empty() => {
                Some(format!("http://{host}:{port}"))
            }
            _ => None,
        }
    } else {
        None
    };
    let https = if map.get("HTTPSEnable").map(String::as_str) == Some("1") {
        match (map.get("HTTPSProxy"), map.get("HTTPSPort")) {
            (Some(host), Some(port)) if !host.is_empty() && !port.is_empty() => {
                Some(format!("http://{host}:{port}"))
            }
            _ => None,
        }
    } else {
        None
    };
    SystemProxyConfig { http, https }
}

fn detect_system_proxy() -> SystemProxyConfig {
    let has_env_proxy = [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()));
    if has_env_proxy {
        return SystemProxyConfig::default();
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("scutil")
            .arg("--proxy")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|text| parse_macos_scutil_proxy(&text))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        SystemProxyConfig::default()
    }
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

pub fn direct_release_download_asset(
    repo_base: &str,
    tag: &str,
    version: &str,
    platform_key: &str,
) -> Option<UpdateAsset> {
    let base = repo_base.trim_end_matches('/');
    let clean_tag = tag.trim();
    let clean_ver = version
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V');
    if base.is_empty() || clean_tag.is_empty() || clean_ver.is_empty() {
        return None;
    }
    let name = match platform_key {
        "macos-arm64" => format!("WirePass_{clean_ver}_aarch64.dmg"),
        "macos-x64" => format!("WirePass_{clean_ver}_x64.dmg"),
        "windows-x64" => format!("WirePass_{clean_ver}_x64-setup.exe"),
        "linux-x64" => format!("WirePass_{clean_ver}_amd64.AppImage"),
        _ => return None,
    };
    Some(UpdateAsset {
        url: format!("{base}/releases/download/{clean_tag}/{name}"),
        name,
        sha256: String::new(),
    })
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
    connect_timeout_secs: u64,
    read_timeout_secs: u64,
) -> Result<reqwest::Client, SyncError> {
    let mut builder = reqwest::Client::builder()
        .redirect(redirect_policy)
        .connect_timeout(Duration::from_secs(connect_timeout_secs))
        .read_timeout(Duration::from_secs(read_timeout_secs))
        .user_agent(format!("WirePass/{current_version}"));
    if allow_local_test {
        builder = builder.no_proxy();
    } else {
        let sys_proxy = detect_system_proxy();
        if let Some(https_url) = sys_proxy.https {
            if let Ok(p) = reqwest::Proxy::https(&https_url) {
                builder = builder.proxy(p);
            }
        }
        if let Some(http_url) = sys_proxy.http {
            if let Ok(p) = reqwest::Proxy::http(&http_url) {
                builder = builder.proxy(p);
            }
        }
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

    let client = build_http_client(
        current_version,
        Policy::limited(10),
        allow_local_test,
        10,
        15,
    )?;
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
                    let platform_key = current_platform_key();
                    let asset = manifest.assets.get(platform_key);
                    let (download_url, asset_name, asset_sha256) = match asset {
                        Some(a) if validate_download_url(&a.url, allow_local_test).is_ok() => (
                            Some(a.url.clone()),
                            Some(a.name.clone()),
                            (!a.sha256.trim().is_empty()).then(|| a.sha256.trim().to_string()),
                        ),
                        _ => match direct_release_download_asset(
                            base,
                            &latest_tag,
                            &latest_ver,
                            platform_key,
                        ) {
                            Some(direct) => (Some(direct.url), Some(direct.name), None),
                            None => (None, None, None),
                        },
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
        build_http_client(current_version, Policy::none(), allow_local_test, 10, 15)?;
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
    let direct =
        direct_release_download_asset(base, &latest_tag, &latest_ver, current_platform_key());
    let (download_url, asset_name) = match direct {
        Some(a) => (Some(a.url), Some(a.name)),
        None => (None, None),
    };
    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        update_available: is_newer_version(current_version, &latest_ver),
        latest_version: latest_ver,
        release_url: format!("{base}/releases/tag/{latest_tag}"),
        latest_tag,
        download_url,
        asset_name,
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
    let never = AtomicBool::new(false);
    download_and_verify_update_with_progress(
        url,
        expected_sha256,
        dest_path,
        allow_local_test,
        &never,
        |_| {},
    )
    .await
}

pub async fn download_and_verify_update_with_progress<F>(
    url: &str,
    expected_sha256: Option<&str>,
    dest_path: &Path,
    allow_local_test: bool,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<PathBuf, SyncError>
where
    F: FnMut(UpdateDownloadProgress),
{
    if cancel.load(Ordering::Acquire) {
        return Err(SyncError::Cancelled);
    }
    let validated = validate_download_url(url, allow_local_test)?;
    if let Some(expected) = expected_sha256 {
        let clean = expected.trim();
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SyncError::InvalidConfig(
                "invalid expected sha256 checksum".to_string(),
            ));
        }
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }

    on_progress(UpdateDownloadProgress {
        stage: "connecting".to_string(),
        downloaded_bytes: 0,
        total_bytes: None,
        percent: None,
        speed_bytes_per_sec: 0,
        message: None,
    });

    let client = build_http_client("updater", Policy::limited(10), allow_local_test, 15, 30)?;
    let mut resp = client
        .get(validated)
        .send()
        .await
        .map_err(|e| SyncError::Network(e.to_string()))?;
    if cancel.load(Ordering::Acquire) {
        return Err(SyncError::Cancelled);
    }
    if !resp.status().is_success() {
        return Err(SyncError::Network(format!(
            "download failed with HTTP {}",
            resp.status()
        )));
    }
    let final_url = resp.url().as_str();
    validate_download_url(final_url, allow_local_test)?;

    let total_bytes = resp.content_length();
    let part_name = format!(
        "{}.part",
        dest_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("WirePass-update.bin")
    );
    let part_path = dest_path.with_file_name(part_name);
    let _ = fs::remove_file(&part_path);

    let mut out = File::create(&part_path)?;
    let mut hasher = Sha256::new();
    let started = Instant::now();
    let mut last_emit = Instant::now();
    let mut downloaded_bytes: u64 = 0;
    let mut emitted_first_chunk = false;

    on_progress(UpdateDownloadProgress {
        stage: "downloading".to_string(),
        downloaded_bytes: 0,
        total_bytes,
        percent: total_bytes.map(|_| 0),
        speed_bytes_per_sec: 0,
        message: None,
    });

    loop {
        if cancel.load(Ordering::Acquire) {
            drop(out);
            let _ = fs::remove_file(&part_path);
            return Err(SyncError::Cancelled);
        }
        let next_chunk = resp
            .chunk()
            .await
            .map_err(|e| SyncError::Network(e.to_string()));
        let chunk_opt = match next_chunk {
            Ok(c) => c,
            Err(err) => {
                drop(out);
                let _ = fs::remove_file(&part_path);
                return Err(err);
            }
        };
        let Some(chunk) = chunk_opt else {
            break;
        };
        if cancel.load(Ordering::Acquire) {
            drop(out);
            let _ = fs::remove_file(&part_path);
            return Err(SyncError::Cancelled);
        }
        if let Err(io_err) = out.write_all(&chunk) {
            drop(out);
            let _ = fs::remove_file(&part_path);
            return Err(SyncError::Io(io_err));
        }
        hasher.update(&chunk);
        downloaded_bytes = downloaded_bytes.saturating_add(chunk.len() as u64);

        let should_emit = !emitted_first_chunk
            || last_emit.elapsed() >= Duration::from_millis(80)
            || total_bytes.is_some_and(|t| downloaded_bytes >= t);
        if should_emit {
            emitted_first_chunk = true;
            last_emit = Instant::now();
            let elapsed_secs = started.elapsed().as_secs_f64().max(0.001);
            let speed_bytes_per_sec = (downloaded_bytes as f64 / elapsed_secs) as u64;
            let percent = total_bytes
                .filter(|&t| t > 0)
                .map(|t| (downloaded_bytes.saturating_mul(100) / t).min(100) as u8);
            on_progress(UpdateDownloadProgress {
                stage: "downloading".to_string(),
                downloaded_bytes,
                total_bytes,
                percent,
                speed_bytes_per_sec,
                message: None,
            });
        }
    }

    if let Err(io_err) = out.sync_all() {
        drop(out);
        let _ = fs::remove_file(&part_path);
        return Err(SyncError::Io(io_err));
    }
    drop(out);

    let elapsed_secs = started.elapsed().as_secs_f64().max(0.001);
    let final_speed = (downloaded_bytes as f64 / elapsed_secs) as u64;
    on_progress(UpdateDownloadProgress {
        stage: "downloading".to_string(),
        downloaded_bytes,
        total_bytes: total_bytes.or(Some(downloaded_bytes)),
        percent: Some(100),
        speed_bytes_per_sec: final_speed,
        message: None,
    });

    if let Some(expected) = expected_sha256 {
        on_progress(UpdateDownloadProgress {
            stage: "verifying".to_string(),
            downloaded_bytes,
            total_bytes: total_bytes.or(Some(downloaded_bytes)),
            percent: Some(100),
            speed_bytes_per_sec: 0,
            message: None,
        });
        let actual = hex::encode(hasher.finalize());
        let expected_clean = expected.trim().to_ascii_lowercase();
        if actual != expected_clean {
            let _ = fs::remove_file(&part_path);
            return Err(SyncError::InvalidConfig(format!(
                "sha256 mismatch: expected {expected_clean}, got {actual}"
            )));
        }
    }

    let _ = fs::remove_file(dest_path);
    fs::rename(&part_path, dest_path)?;

    Ok(dest_path.to_path_buf())
}
