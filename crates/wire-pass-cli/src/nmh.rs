use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::PathBuf;

const MAX_NMH_LEN: usize = 1024 * 1024;
pub const NMH_HOST_NAME: &str = "com.k0ngk0ng.wire_pass";
pub const SUPPORTED_BROWSERS: [&str; 6] =
    ["chrome", "edge", "firefox", "brave", "vivaldi", "chromium"];

pub fn default_nmh_manifest_path(browser: &str) -> Result<PathBuf, String> {
    let home = dirs::home_dir().ok_or_else(|| "unable to resolve home directory".to_string())?;
    let filename = format!("{NMH_HOST_NAME}.json");
    match browser.to_ascii_lowercase().as_str() {
        "chrome" => {
            #[cfg(target_os = "macos")]
            {
                Ok(home
                    .join("Library/Application Support/Google/Chrome/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "linux")]
            {
                Ok(home
                    .join(".config/google-chrome/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "windows")]
            {
                Ok(dirs::data_local_dir()
                    .unwrap_or(home)
                    .join("wire-pass/nmh/chrome")
                    .join(filename))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                Ok(home.join(".wire-pass/nmh/chrome").join(filename))
            }
        }
        "chromium" => {
            #[cfg(target_os = "macos")]
            {
                Ok(home
                    .join("Library/Application Support/Chromium/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "linux")]
            {
                Ok(home
                    .join(".config/chromium/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "windows")]
            {
                Ok(dirs::data_local_dir()
                    .unwrap_or(home)
                    .join("wire-pass/nmh/chromium")
                    .join(filename))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                Ok(home.join(".wire-pass/nmh/chromium").join(filename))
            }
        }
        "edge" => {
            #[cfg(target_os = "macos")]
            {
                Ok(home
                    .join("Library/Application Support/Microsoft Edge/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "linux")]
            {
                Ok(home
                    .join(".config/microsoft-edge/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "windows")]
            {
                Ok(dirs::data_local_dir()
                    .unwrap_or(home)
                    .join("wire-pass/nmh/edge")
                    .join(filename))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                Ok(home.join(".wire-pass/nmh/edge").join(filename))
            }
        }
        "brave" => {
            #[cfg(target_os = "macos")]
            {
                Ok(home
                    .join("Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "linux")]
            {
                Ok(home
                    .join(".config/BraveSoftware/Brave-Browser/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "windows")]
            {
                Ok(dirs::data_local_dir()
                    .unwrap_or(home)
                    .join("wire-pass/nmh/brave")
                    .join(filename))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                Ok(home.join(".wire-pass/nmh/brave").join(filename))
            }
        }
        "vivaldi" => {
            #[cfg(target_os = "macos")]
            {
                Ok(home
                    .join("Library/Application Support/Vivaldi/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "linux")]
            {
                Ok(home
                    .join(".config/vivaldi/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "windows")]
            {
                Ok(dirs::data_local_dir()
                    .unwrap_or(home)
                    .join("wire-pass/nmh/vivaldi")
                    .join(filename))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                Ok(home.join(".wire-pass/nmh/vivaldi").join(filename))
            }
        }
        "firefox" => {
            #[cfg(target_os = "macos")]
            {
                Ok(home
                    .join("Library/Application Support/Mozilla/NativeMessagingHosts")
                    .join(filename))
            }
            #[cfg(target_os = "linux")]
            {
                Ok(home.join(".mozilla/native-messaging-hosts").join(filename))
            }
            #[cfg(target_os = "windows")]
            {
                Ok(dirs::data_local_dir()
                    .unwrap_or(home)
                    .join("wire-pass/nmh/firefox")
                    .join(filename))
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            {
                Ok(home.join(".wire-pass/nmh/firefox").join(filename))
            }
        }
        other => Err(format!("unsupported browser target: {other}")),
    }
}

pub fn encode_native_message(value: &Value) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    let len = u32::try_from(body.len()).map_err(|_| "message too large".to_string())?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_native_message<R: Read>(reader: &mut R) -> Result<Value, String> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).map_err(|e| e.to_string())?;
    let len = u32::from_le_bytes(header) as usize;
    if len > MAX_NMH_LEN {
        return Err(format!("native message exceeds limit: {len}"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

pub fn build_nmh_manifest(
    browser: &str,
    binary_path: &str,
    extension_id: &str,
) -> Result<Value, String> {
    build_nmh_manifest_multi(browser, binary_path, &[extension_id])
}

pub fn build_nmh_manifest_multi(
    browser: &str,
    binary_path: &str,
    extension_ids: &[&str],
) -> Result<Value, String> {
    let mut ids: Vec<String> = Vec::new();
    for raw in extension_ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !ids.iter().any(|existing| existing == trimmed) {
            ids.push(trimmed.to_string());
        }
    }
    if ids.is_empty() {
        return Err("at least one extension id is required".to_string());
    }
    match browser.to_ascii_lowercase().as_str() {
        "chrome" | "edge" | "chromium" | "brave" | "vivaldi" => {
            let origins: Vec<String> = ids
                .into_iter()
                .map(|id| format!("chrome-extension://{id}/"))
                .collect();
            Ok(json!({
                "name": NMH_HOST_NAME,
                "description": "WirePass zero-trust browser native messaging bridge",
                "path": binary_path,
                "type": "stdio",
                "allowed_origins": origins
            }))
        }
        "firefox" => Ok(json!({
            "name": NMH_HOST_NAME,
            "description": "WirePass zero-trust browser native messaging bridge",
            "path": binary_path,
            "type": "stdio",
            "allowed_extensions": ids
        })),
        other => Err(format!("unsupported browser target: {other}")),
    }
}

pub async fn run_nmh_loop(daemon_url: &str, bearer_token: &str) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let endpoint = format!("{}/v1/browser", daemon_url.trim_end_matches('/'));
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    while let Ok(req_val) = decode_native_message(&mut reader) {
        let resp_val = match client
            .post(&endpoint)
            .bearer_auth(bearer_token)
            .json(&req_val)
            .send()
            .await
        {
            Ok(resp) => resp.json::<Value>().await.unwrap_or_else(
                |e| json!({ "status": "error", "code": "bad_response", "message": e.to_string() }),
            ),
            Err(err) => {
                json!({ "status": "error", "code": "daemon_unreachable", "message": err.to_string() })
            }
        };
        let encoded = encode_native_message(&resp_val)?;
        writer.write_all(&encoded).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}
