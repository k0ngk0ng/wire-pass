use crate::s3::{build_s3_object_url, sign_s3_headers};
use crate::{
    is_loopback_host, write_bytes_atomic, ConnectionProbe, RemoteBlob, SyncError, SyncTarget,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use url::Url;

fn build_client(url_str: &str) -> Result<reqwest::Client, SyncError> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent("WirePass/0.2");
    if let Ok(parsed) = Url::parse(url_str) {
        if parsed.host_str().is_some_and(is_loopback_host) {
            builder = builder.no_proxy();
        }
    }
    builder
        .build()
        .map_err(|e| SyncError::Network(e.to_string()))
}

fn extract_etag(headers: &HeaderMap) -> Option<String> {
    headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn extract_content_len(headers: &HeaderMap) -> Option<u64> {
    headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
}

fn map_status(code: u16, body: &str) -> SyncError {
    match code {
        401 | 403 => SyncError::AuthFailed(format!("HTTP {code}")),
        409 | 412 => SyncError::Conflict,
        _ => SyncError::Network(format!(
            "HTTP {code}: {}",
            body.chars().take(200).collect::<String>()
        )),
    }
}

fn apply_webdav_auth(
    req: reqwest::RequestBuilder,
    username: &str,
    password: &str,
    bearer_token: &str,
) -> reqwest::RequestBuilder {
    if !bearer_token.trim().is_empty() {
        req.header("Authorization", format!("Bearer {}", bearer_token.trim()))
    } else if !username.is_empty() || !password.is_empty() {
        let encoded = B64.encode(format!("{username}:{password}"));
        req.header("Authorization", format!("Basic {encoded}"))
    } else {
        req
    }
}

async fn refresh_oauth2_token(
    token_url: &str,
    client_id: &str,
    refresh_token: &str,
    extra_scope: Option<&str>,
) -> Result<String, SyncError> {
    if client_id.trim().is_empty() || refresh_token.trim().is_empty() {
        return Err(SyncError::AuthFailed(
            "oauth token expired and refresh credentials are missing".to_string(),
        ));
    }
    let client = build_client(token_url)?;
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("client_id", client_id.trim()),
        ("refresh_token", refresh_token.trim()),
    ];
    if let Some(scope) = extra_scope {
        form.push(("scope", scope));
    }
    let resp = client
        .post(token_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| SyncError::Network(e.to_string()))?;
    let status = resp.status().as_u16();
    let val: Value = resp
        .json()
        .await
        .map_err(|e| SyncError::Network(e.to_string()))?;
    if status != 200 {
        return Err(SyncError::AuthFailed(format!(
            "token refresh HTTP {status}"
        )));
    }
    val.get("access_token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| SyncError::AuthFailed("token refresh missing access_token".to_string()))
}

fn onedrive_base(override_url: &str) -> &str {
    if override_url.trim().is_empty() {
        "https://graph.microsoft.com"
    } else {
        override_url.trim().trim_end_matches('/')
    }
}

fn gdrive_base(override_url: &str) -> &str {
    if override_url.trim().is_empty() {
        "https://www.googleapis.com"
    } else {
        override_url.trim().trim_end_matches('/')
    }
}

fn dropbox_api_base(override_url: &str) -> &str {
    if override_url.trim().is_empty() {
        "https://api.dropboxapi.com"
    } else {
        override_url.trim().trim_end_matches('/')
    }
}

fn dropbox_content_base(override_url: &str) -> &str {
    if override_url.trim().is_empty() {
        "https://content.dropboxapi.com"
    } else {
        override_url.trim().trim_end_matches('/')
    }
}

fn escape_gdrive_query(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

async fn resolve_bearer(
    access: &str,
    refresh: &str,
    client_id: &str,
    token_url: &str,
    scope: Option<&str>,
) -> Result<(String, Option<String>), SyncError> {
    if !access.trim().is_empty() {
        Ok((access.trim().to_string(), None))
    } else {
        let fresh = refresh_oauth2_token(token_url, client_id, refresh, scope).await?;
        Ok((fresh.clone(), Some(fresh)))
    }
}

async fn gdrive_find_file(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    file_name: &str,
    folder_id: &str,
) -> Result<Option<(String, Option<String>, Option<u64>)>, SyncError> {
    let mut q = format!(
        "name='{}' and trashed=false",
        escape_gdrive_query(file_name.trim())
    );
    if !folder_id.trim().is_empty() {
        q.push_str(&format!(
            " and '{}' in parents",
            escape_gdrive_query(folder_id.trim())
        ));
    }
    let encoded_q: String = url::form_urlencoded::byte_serialize(q.as_bytes()).collect();
    let url =
        format!("{base}/drive/v3/files?q={encoded_q}&fields=files(id,version,size)&pageSize=1");
    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| SyncError::Network(e.to_string()))?;
    let code = resp.status().as_u16();
    if code != 200 {
        let text = resp.text().await.unwrap_or_default();
        return Err(map_status(code, &text));
    }
    let val: Value = resp
        .json()
        .await
        .map_err(|e| SyncError::Network(e.to_string()))?;
    let Some(file) = val
        .get("files")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    else {
        return Ok(None);
    };
    let id = file
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if id.is_empty() {
        return Ok(None);
    }
    let ver = file
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_string);
    let size = file
        .get("size")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok());
    Ok(Some((id, ver, size)))
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn run_sftp_batch(
    host: &str,
    port: u16,
    username: &str,
    identity_file: &str,
    batch_lines: &str,
) -> Result<std::process::Output, SyncError> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut cmd = Command::new("sftp");
    cmd.args([
        "-q",
        "-P",
        &port.to_string(),
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=15",
    ]);
    if !identity_file.trim().is_empty() {
        cmd.args(["-i", identity_file.trim()]);
    }
    cmd.args(["-b", "-", &format!("{}@{}", username.trim(), host.trim())]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| SyncError::Network(format!("failed to invoke sftp: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(batch_lines.as_bytes())?;
    }
    child
        .wait_with_output()
        .map_err(|e| SyncError::Network(e.to_string()))
}

pub(crate) async fn probe(target: &SyncTarget) -> Result<ConnectionProbe, SyncError> {
    match target {
        SyncTarget::None => Ok(ConnectionProbe {
            reachable: false,
            remote_exists: false,
            etag: None,
            size_bytes: None,
            updated_access_token: None,
        }),
        SyncTarget::LocalMirror { path } => {
            let p = Path::new(path);
            let exists = p.exists();
            let size = fs::metadata(p).ok().map(|m| m.len());
            let parent_ok = p
                .parent()
                .is_none_or(|d| d.as_os_str().is_empty() || d.exists());
            Ok(ConnectionProbe {
                reachable: exists || parent_ok,
                remote_exists: exists,
                etag: None,
                size_bytes: size,
                updated_access_token: None,
            })
        }
        SyncTarget::WebDav {
            url,
            username,
            password,
            bearer_token,
            ..
        } => {
            let client = build_client(url)?;
            let req = apply_webdav_auth(client.head(url.trim()), username, password, bearer_token);
            let resp = req
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if code == 404 {
                return Ok(ConnectionProbe {
                    reachable: true,
                    remote_exists: false,
                    etag: None,
                    size_bytes: None,
                    updated_access_token: None,
                });
            }
            if (200..300).contains(&code) {
                return Ok(ConnectionProbe {
                    reachable: true,
                    remote_exists: true,
                    etag: extract_etag(resp.headers()),
                    size_bytes: extract_content_len(resp.headers()),
                    updated_access_token: None,
                });
            }
            let text = resp.text().await.unwrap_or_default();
            Err(map_status(code, &text))
        }
        SyncTarget::S3 {
            endpoint,
            region,
            bucket,
            key,
            access_key_id,
            secret_access_key,
            session_token,
            path_style,
            ..
        } => {
            let obj_url = build_s3_object_url(endpoint, bucket, key, *path_style)?;
            let signed = sign_s3_headers(
                "HEAD",
                &obj_url,
                region,
                access_key_id,
                secret_access_key,
                session_token,
                &[],
                Utc::now(),
            )?;
            let client = build_client(&obj_url)?;
            let mut req = client.head(&obj_url);
            for (k, v) in signed {
                req = req.header(k, v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if code == 404 {
                return Ok(ConnectionProbe {
                    reachable: true,
                    remote_exists: false,
                    etag: None,
                    size_bytes: None,
                    updated_access_token: None,
                });
            }
            if (200..300).contains(&code) {
                return Ok(ConnectionProbe {
                    reachable: true,
                    remote_exists: true,
                    etag: extract_etag(resp.headers()),
                    size_bytes: extract_content_len(resp.headers()),
                    updated_access_token: None,
                });
            }
            let text = resp.text().await.unwrap_or_default();
            Err(map_status(code, &text))
        }
        SyncTarget::OneDrive {
            remote_path,
            client_id,
            access_token,
            refresh_token,
            api_base_url,
        } => {
            let (mut tok, mut updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                Some("files.readwrite offline_access"),
            )
            .await?;
            let base = onedrive_base(api_base_url);
            let clean = remote_path.trim().trim_start_matches('/');
            let url = format!("{base}/v1.0/me/drive/root:/{clean}");
            let client = build_client(&url)?;
            let mut resp = client
                .get(&url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            if resp.status().as_u16() == 401 && !refresh_token.is_empty() && !client_id.is_empty() {
                tok = refresh_oauth2_token(
                    "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                    client_id,
                    refresh_token,
                    Some("files.readwrite offline_access"),
                )
                .await?;
                updated = Some(tok.clone());
                resp = client
                    .get(&url)
                    .bearer_auth(&tok)
                    .send()
                    .await
                    .map_err(|e| SyncError::Network(e.to_string()))?;
            }
            let code = resp.status().as_u16();
            if code == 404 {
                return Ok(ConnectionProbe {
                    reachable: true,
                    remote_exists: false,
                    etag: None,
                    size_bytes: None,
                    updated_access_token: updated,
                });
            }
            if code != 200 {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let val: Value = resp
                .json()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            Ok(ConnectionProbe {
                reachable: true,
                remote_exists: true,
                etag: val.get("eTag").and_then(Value::as_str).map(str::to_string),
                size_bytes: val.get("size").and_then(Value::as_u64),
                updated_access_token: updated,
            })
        }
        SyncTarget::GoogleDrive {
            file_name,
            folder_id,
            client_id,
            access_token,
            refresh_token,
            api_base_url,
        } => {
            let (tok, updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://oauth2.googleapis.com/token",
                None,
            )
            .await?;
            let base = gdrive_base(api_base_url);
            let client = build_client(base)?;
            match gdrive_find_file(&client, base, &tok, file_name, folder_id).await? {
                Some((_, ver, size)) => Ok(ConnectionProbe {
                    reachable: true,
                    remote_exists: true,
                    etag: ver,
                    size_bytes: size,
                    updated_access_token: updated,
                }),
                None => Ok(ConnectionProbe {
                    reachable: true,
                    remote_exists: false,
                    etag: None,
                    size_bytes: None,
                    updated_access_token: updated,
                }),
            }
        }
        SyncTarget::Dropbox {
            remote_path,
            client_id,
            access_token,
            refresh_token,
            api_base_url,
            ..
        } => {
            let (tok, updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://api.dropboxapi.com/oauth2/token",
                None,
            )
            .await?;
            let url = format!("{}/2/files/get_metadata", dropbox_api_base(api_base_url));
            let client = build_client(&url)?;
            let resp = client
                .post(&url)
                .bearer_auth(&tok)
                .json(&json!({ "path": remote_path.trim() }))
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if code == 409 {
                return Ok(ConnectionProbe {
                    reachable: true,
                    remote_exists: false,
                    etag: None,
                    size_bytes: None,
                    updated_access_token: updated,
                });
            }
            if code != 200 {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let val: Value = resp
                .json()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            Ok(ConnectionProbe {
                reachable: true,
                remote_exists: true,
                etag: val.get("rev").and_then(Value::as_str).map(str::to_string),
                size_bytes: val.get("size").and_then(Value::as_u64),
                updated_access_token: updated,
            })
        }
        SyncTarget::Sftp {
            host,
            port,
            username,
            remote_path,
            identity_file,
        } => {
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            {
                let batch = format!("ls -l {}\n", remote_path.trim());
                let out = run_sftp_batch(host, *port, username, identity_file, &batch)?;
                Ok(ConnectionProbe {
                    reachable: out.status.success(),
                    remote_exists: out.status.success(),
                    etag: None,
                    size_bytes: None,
                    updated_access_token: None,
                })
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                let _ = (host, port, username, remote_path, identity_file);
                Err(SyncError::Unsupported(
                    "direct sftp batch requires desktop openssh".to_string(),
                ))
            }
        }
    }
}

pub(crate) async fn download(target: &SyncTarget) -> Result<Option<RemoteBlob>, SyncError> {
    match target {
        SyncTarget::None => Ok(None),
        SyncTarget::LocalMirror { path } => {
            let p = Path::new(path);
            if !p.exists() {
                return Ok(None);
            }
            Ok(Some(RemoteBlob {
                bytes: fs::read(p)?,
                etag: None,
                updated_access_token: None,
            }))
        }
        SyncTarget::WebDav {
            url,
            username,
            password,
            bearer_token,
            ..
        } => {
            let client = build_client(url)?;
            let req = apply_webdav_auth(client.get(url.trim()), username, password, bearer_token);
            let resp = req
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if code == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&code) {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let etag = extract_etag(resp.headers());
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?
                .to_vec();
            Ok(Some(RemoteBlob {
                bytes,
                etag,
                updated_access_token: None,
            }))
        }
        SyncTarget::S3 {
            endpoint,
            region,
            bucket,
            key,
            access_key_id,
            secret_access_key,
            session_token,
            path_style,
            ..
        } => {
            let obj_url = build_s3_object_url(endpoint, bucket, key, *path_style)?;
            let signed = sign_s3_headers(
                "GET",
                &obj_url,
                region,
                access_key_id,
                secret_access_key,
                session_token,
                &[],
                Utc::now(),
            )?;
            let client = build_client(&obj_url)?;
            let mut req = client.get(&obj_url);
            for (k, v) in signed {
                req = req.header(k, v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if code == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&code) {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let etag = extract_etag(resp.headers());
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?
                .to_vec();
            Ok(Some(RemoteBlob {
                bytes,
                etag,
                updated_access_token: None,
            }))
        }
        SyncTarget::OneDrive {
            remote_path,
            client_id,
            access_token,
            refresh_token,
            api_base_url,
        } => {
            let (mut tok, mut updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                Some("files.readwrite offline_access"),
            )
            .await?;
            let base = onedrive_base(api_base_url);
            let clean = remote_path.trim().trim_start_matches('/');
            let url = format!("{base}/v1.0/me/drive/root:/{clean}:/content");
            let client = build_client(&url)?;
            let mut resp = client
                .get(&url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            if resp.status().as_u16() == 401 && !refresh_token.is_empty() && !client_id.is_empty() {
                tok = refresh_oauth2_token(
                    "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                    client_id,
                    refresh_token,
                    Some("files.readwrite offline_access"),
                )
                .await?;
                updated = Some(tok.clone());
                resp = client
                    .get(&url)
                    .bearer_auth(&tok)
                    .send()
                    .await
                    .map_err(|e| SyncError::Network(e.to_string()))?;
            }
            let code = resp.status().as_u16();
            if code == 404 {
                return Ok(None);
            }
            if !(200..300).contains(&code) {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let etag = extract_etag(resp.headers());
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?
                .to_vec();
            Ok(Some(RemoteBlob {
                bytes,
                etag,
                updated_access_token: updated,
            }))
        }
        SyncTarget::GoogleDrive {
            file_name,
            folder_id,
            client_id,
            access_token,
            refresh_token,
            api_base_url,
        } => {
            let (tok, updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://oauth2.googleapis.com/token",
                None,
            )
            .await?;
            let base = gdrive_base(api_base_url);
            let client = build_client(base)?;
            let Some((file_id, ver, _)) =
                gdrive_find_file(&client, base, &tok, file_name, folder_id).await?
            else {
                return Ok(None);
            };
            let url = format!("{base}/drive/v3/files/{file_id}?alt=media");
            let resp = client
                .get(&url)
                .bearer_auth(&tok)
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if code != 200 {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?
                .to_vec();
            Ok(Some(RemoteBlob {
                bytes,
                etag: ver,
                updated_access_token: updated,
            }))
        }
        SyncTarget::Dropbox {
            remote_path,
            client_id,
            access_token,
            refresh_token,
            content_base_url,
            ..
        } => {
            let (tok, updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://api.dropboxapi.com/oauth2/token",
                None,
            )
            .await?;
            let url = format!(
                "{}/2/files/download",
                dropbox_content_base(content_base_url)
            );
            let client = build_client(&url)?;
            let arg = json!({ "path": remote_path.trim() }).to_string();
            let resp = client
                .post(&url)
                .bearer_auth(&tok)
                .header("Dropbox-API-Arg", arg)
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if code == 409 {
                return Ok(None);
            }
            if code != 200 {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let rev = resp
                .headers()
                .get("dropbox-api-result")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| v.get("rev").and_then(Value::as_str).map(str::to_string));
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?
                .to_vec();
            Ok(Some(RemoteBlob {
                bytes,
                etag: rev,
                updated_access_token: updated,
            }))
        }
        SyncTarget::Sftp {
            host,
            port,
            username,
            remote_path,
            identity_file,
        } => {
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            {
                let tmp = std::env::temp_dir().join(format!(
                    "wirepass-sftp-dl-{}.kdbx",
                    Utc::now().timestamp_nanos_opt().unwrap_or(0)
                ));
                let batch = format!("get {} {}\n", remote_path.trim(), tmp.display());
                let out = run_sftp_batch(host, *port, username, identity_file, &batch)?;
                if !out.status.success() {
                    let _ = fs::remove_file(&tmp);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if stderr.to_ascii_lowercase().contains("not found")
                        || stderr.to_ascii_lowercase().contains("no such file")
                    {
                        return Ok(None);
                    }
                    return Err(SyncError::Network(stderr.trim().to_string()));
                }
                let bytes = fs::read(&tmp)?;
                let _ = fs::remove_file(&tmp);
                Ok(Some(RemoteBlob {
                    bytes,
                    etag: None,
                    updated_access_token: None,
                }))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                let _ = (host, port, username, remote_path, identity_file);
                Err(SyncError::Unsupported(
                    "direct sftp batch requires desktop openssh".to_string(),
                ))
            }
        }
    }
}

pub(crate) async fn upload(
    target: &SyncTarget,
    bytes: &[u8],
    if_match_etag: Option<&str>,
) -> Result<(Option<String>, Option<String>), SyncError> {
    match target {
        SyncTarget::None => Ok((None, None)),
        SyncTarget::LocalMirror { path } => {
            write_bytes_atomic(Path::new(path), bytes)?;
            Ok((None, None))
        }
        SyncTarget::WebDav {
            url,
            username,
            password,
            bearer_token,
            ..
        } => {
            let client = build_client(url)?;
            let mut req =
                apply_webdav_auth(client.put(url.trim()), username, password, bearer_token)
                    .header("Content-Type", "application/octet-stream")
                    .body(bytes.to_vec());
            if let Some(etag) = if_match_etag {
                req = req.header("If-Match", etag);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if !(200..300).contains(&code) {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            Ok((extract_etag(resp.headers()), None))
        }
        SyncTarget::S3 {
            endpoint,
            region,
            bucket,
            key,
            access_key_id,
            secret_access_key,
            session_token,
            path_style,
            ..
        } => {
            let obj_url = build_s3_object_url(endpoint, bucket, key, *path_style)?;
            let signed = sign_s3_headers(
                "PUT",
                &obj_url,
                region,
                access_key_id,
                secret_access_key,
                session_token,
                bytes,
                Utc::now(),
            )?;
            let client = build_client(&obj_url)?;
            let mut req = client
                .put(&obj_url)
                .header("Content-Type", "application/octet-stream")
                .body(bytes.to_vec());
            for (k, v) in signed {
                req = req.header(k, v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if !(200..300).contains(&code) {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            Ok((extract_etag(resp.headers()), None))
        }
        SyncTarget::OneDrive {
            remote_path,
            client_id,
            access_token,
            refresh_token,
            api_base_url,
        } => {
            let (tok, updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                Some("files.readwrite offline_access"),
            )
            .await?;
            let base = onedrive_base(api_base_url);
            let clean = remote_path.trim().trim_start_matches('/');
            let url = format!("{base}/v1.0/me/drive/root:/{clean}:/content");
            let client = build_client(&url)?;
            let mut req = client
                .put(&url)
                .bearer_auth(&tok)
                .header("Content-Type", "application/octet-stream")
                .body(bytes.to_vec());
            if let Some(etag) = if_match_etag {
                req = req.header("If-Match", etag);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if !(200..300).contains(&code) {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let val: Value = resp.json().await.unwrap_or(Value::Null);
            let etag = val.get("eTag").and_then(Value::as_str).map(str::to_string);
            Ok((etag, updated))
        }
        SyncTarget::GoogleDrive {
            file_name,
            folder_id,
            client_id,
            access_token,
            refresh_token,
            api_base_url,
        } => {
            let (tok, updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://oauth2.googleapis.com/token",
                None,
            )
            .await?;
            let base = gdrive_base(api_base_url);
            let client = build_client(base)?;
            if let Some((file_id, _, _)) =
                gdrive_find_file(&client, base, &tok, file_name, folder_id).await?
            {
                let url = format!(
                    "{base}/upload/drive/v3/files/{file_id}?uploadType=media&fields=id,version"
                );
                let resp = client
                    .patch(&url)
                    .bearer_auth(&tok)
                    .header("Content-Type", "application/octet-stream")
                    .body(bytes.to_vec())
                    .send()
                    .await
                    .map_err(|e| SyncError::Network(e.to_string()))?;
                let code = resp.status().as_u16();
                if !(200..300).contains(&code) {
                    let text = resp.text().await.unwrap_or_default();
                    return Err(map_status(code, &text));
                }
                let val: Value = resp.json().await.unwrap_or(Value::Null);
                let ver = val
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                return Ok((ver, updated));
            }
            let boundary = "wirepass_kdbx_boundary";
            let mut meta = json!({ "name": file_name.trim() });
            if !folder_id.trim().is_empty() {
                meta["parents"] = json!([folder_id.trim()]);
            }
            let mut multipart = Vec::new();
            multipart.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n",
                    meta
                )
                .as_bytes(),
            );
            multipart.extend_from_slice(bytes);
            multipart.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            let url =
                format!("{base}/upload/drive/v3/files?uploadType=multipart&fields=id,version");
            let resp = client
                .post(&url)
                .bearer_auth(&tok)
                .header(
                    "Content-Type",
                    format!("multipart/related; boundary={boundary}"),
                )
                .body(multipart)
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if !(200..300).contains(&code) {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let val: Value = resp.json().await.unwrap_or(Value::Null);
            let ver = val
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_string);
            Ok((ver, updated))
        }
        SyncTarget::Dropbox {
            remote_path,
            client_id,
            access_token,
            refresh_token,
            content_base_url,
            ..
        } => {
            let (tok, updated) = resolve_bearer(
                access_token,
                refresh_token,
                client_id,
                "https://api.dropboxapi.com/oauth2/token",
                None,
            )
            .await?;
            let url = format!("{}/2/files/upload", dropbox_content_base(content_base_url));
            let client = build_client(&url)?;
            let mode = match if_match_etag {
                Some(rev) => json!({ ".tag": "update", "update": rev }),
                None => json!("overwrite"),
            };
            let arg = json!({
                "path": remote_path.trim(),
                "mode": mode,
                "autorename": false,
                "mute": true
            })
            .to_string();
            let resp = client
                .post(&url)
                .bearer_auth(&tok)
                .header("Dropbox-API-Arg", arg)
                .header("Content-Type", "application/octet-stream")
                .body(bytes.to_vec())
                .send()
                .await
                .map_err(|e| SyncError::Network(e.to_string()))?;
            let code = resp.status().as_u16();
            if !(200..300).contains(&code) {
                let text = resp.text().await.unwrap_or_default();
                return Err(map_status(code, &text));
            }
            let val: Value = resp.json().await.unwrap_or(Value::Null);
            let rev = val.get("rev").and_then(Value::as_str).map(str::to_string);
            Ok((rev, updated))
        }
        SyncTarget::Sftp {
            host,
            port,
            username,
            remote_path,
            identity_file,
        } => {
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            {
                let tmp = std::env::temp_dir().join(format!(
                    "wirepass-sftp-ul-{}.kdbx",
                    Utc::now().timestamp_nanos_opt().unwrap_or(0)
                ));
                write_bytes_atomic(&tmp, bytes)?;
                let remote_tmp = format!("{}.tmp", remote_path.trim());
                let batch = format!(
                    "put {} {}\n-rm {}\nrename {} {}\n",
                    tmp.display(),
                    remote_tmp,
                    remote_path.trim(),
                    remote_tmp,
                    remote_path.trim()
                );
                let out = run_sftp_batch(host, *port, username, identity_file, &batch)?;
                let _ = fs::remove_file(&tmp);
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(SyncError::Network(stderr.trim().to_string()));
                }
                Ok((None, None))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                let _ = (
                    host,
                    port,
                    username,
                    remote_path,
                    identity_file,
                    bytes,
                    if_match_etag,
                );
                Err(SyncError::Unsupported(
                    "direct sftp batch requires desktop openssh".to_string(),
                ))
            }
        }
    }
}
