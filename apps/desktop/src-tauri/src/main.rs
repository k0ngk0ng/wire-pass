#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::Mutex;
use wire_pass_core::crypto::SecretKey;
use wire_pass_core::device::EmergencyKit;
use wire_pass_core::schema::KdfParams;
use wire_pass_core::storage::VaultStore;
use wire_pass_daemon::hitl::NativeOsHitlApprover;
use wire_pass_daemon::server::{build_router, AppState};
use wire_pass_daemon::state::{DaemonConfig, DaemonCore};

const DAEMON_BIND: &str = "127.0.0.1:47891";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DesktopPrefs {
    vault_dir: String,
}

#[derive(Default)]
struct EmbeddedDaemonHolder {
    running_url: Option<String>,
    bearer_token: Option<String>,
    vault_dir: Option<String>,
}

struct ManagedDesktopState {
    holder: StdMutex<EmbeddedDaemonHolder>,
}

#[derive(Serialize)]
struct BootstrapResponse {
    mode: String,
    daemon_url: String,
    token: String,
    vault_dir: String,
    default_vault_dir: String,
    suggested_dirs: Vec<String>,
    secret_key_path: String,
    has_local_secret_key: bool,
    hostname: String,
}

#[derive(Serialize)]
struct InitVaultResponse {
    daemon_url: String,
    token: String,
    vault_dir: String,
    secret_key_path: String,
    emergency_kit: EmergencyKit,
}

fn config_dir() -> PathBuf {
    dirs::config_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join("wire-pass")
}

fn prefs_path() -> PathBuf {
    config_dir().join("desktop.json")
}

fn local_secret_key_path() -> PathBuf {
    config_dir().join("local-secret.key")
}

fn daemon_token_path() -> PathBuf {
    dirs::runtime_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join("wire-pass")
        .join("daemon.token")
}

fn detect_hostname() -> String {
    Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().trim_end_matches(".local").to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "my-desktop".to_string())
}

fn collect_suggested_vault_dirs() -> Vec<String> {
    let mut dirs_found = Vec::new();
    if let Some(home) = dirs::home_dir() {
        let cloud_dir = home.join("Library/CloudStorage");
        if let Ok(entries) = fs::read_dir(&cloud_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("OneDrive") {
                    dirs_found.push(entry.path().join("WirePass").to_string_lossy().into_owned());
                }
            }
        }
        let onedrive = home.join("OneDrive");
        if onedrive.exists() {
            dirs_found.push(onedrive.join("WirePass").to_string_lossy().into_owned());
        }
    }
    let local_fallback = dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("wire-pass")
        .join("vault")
        .to_string_lossy()
        .into_owned();
    if !dirs_found.contains(&local_fallback) {
        dirs_found.push(local_fallback);
    }
    dirs_found
}

fn write_restricted(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, content).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn save_prefs(vault_dir: &str) -> Result<(), String> {
    let prefs = DesktopPrefs {
        vault_dir: vault_dir.to_string(),
    };
    let text = serde_json::to_string_pretty(&prefs).map_err(|e| e.to_string())?;
    write_restricted(&prefs_path(), &text)
}

fn load_prefs() -> Option<DesktopPrefs> {
    let raw = fs::read_to_string(prefs_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

fn start_embedded_daemon(
    state: &ManagedDesktopState,
    vault_dir: PathBuf,
    initial_unlock: Option<(String, SecretKey)>,
) -> Result<(String, String), String> {
    let mut guard = state
        .holder
        .lock()
        .map_err(|_| "state lock poisoned".to_string())?;
    if let (Some(url), Some(tok)) = (&guard.running_url, &guard.bearer_token) {
        if guard.vault_dir.as_deref() == Some(vault_dir.to_string_lossy().as_ref()) {
            return Ok((url.clone(), tok.clone()));
        }
    }

    let mut core = DaemonCore::new(
        vault_dir.clone(),
        DaemonConfig::default(),
        Arc::new(NativeOsHitlApprover),
    )
    .map_err(|e| e.to_string())?;

    if let Some((pw, sk)) = initial_unlock {
        core.unlock_warm(&pw, &sk, None)
            .map_err(|e| e.to_string())?;
    }

    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let bearer_token = hex::encode(token_bytes);
    write_restricted(&daemon_token_path(), &bearer_token)?;

    let daemon_arc = Arc::new(Mutex::new(core));
    let sweep_arc = Arc::clone(&daemon_arc);
    let app_state = AppState {
        daemon: daemon_arc,
        bearer_token: Arc::new(bearer_token.clone()),
    };
    let router = build_router(app_state);

    let (tx, rx) = std::sync::mpsc::channel::<Result<SocketAddr, String>>();
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Runtime::new() else {
            let _ = tx.send(Err("failed to create tokio runtime".to_string()));
            return;
        };
        rt.block_on(async move {
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(5));
                loop {
                    ticker.tick().await;
                    let mut d = sweep_arc.lock().await;
                    d.check_idle_timeout();
                }
            });

            let listener = match tokio::net::TcpListener::bind(DAEMON_BIND).await {
                Ok(l) => l,
                Err(_) => match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                    Ok(l) => l,
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        return;
                    }
                },
            };
            let local_addr = match listener.local_addr() {
                Ok(a) => a,
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                    return;
                }
            };
            let _ = tx.send(Ok(local_addr));
            let _ = axum::serve(listener, router).await;
        });
    });

    let addr = rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| "embedded daemon startup timed out".to_string())??;
    let url = format!("http://{addr}");
    guard.running_url = Some(url.clone());
    guard.bearer_token = Some(bearer_token.clone());
    guard.vault_dir = Some(vault_dir.to_string_lossy().into_owned());
    Ok((url, bearer_token))
}

#[tauri::command]
fn bootstrap_desktop(
    state: tauri::State<'_, ManagedDesktopState>,
) -> Result<BootstrapResponse, String> {
    let suggested_dirs = collect_suggested_vault_dirs();
    let default_vault_dir = suggested_dirs
        .first()
        .cloned()
        .unwrap_or_else(|| "~/OneDrive/WirePass".to_string());
    let sk_path = local_secret_key_path();
    let has_local_secret_key = sk_path.exists();
    let hostname = detect_hostname();

    if let Some(prefs) = load_prefs() {
        let path = PathBuf::from(&prefs.vault_dir);
        if path.join("manifest.json").exists() {
            let (daemon_url, token) = start_embedded_daemon(&state, path, None)?;
            return Ok(BootstrapResponse {
                mode: "ready".to_string(),
                daemon_url,
                token,
                vault_dir: prefs.vault_dir,
                default_vault_dir,
                suggested_dirs,
                secret_key_path: sk_path.to_string_lossy().into_owned(),
                has_local_secret_key,
                hostname,
            });
        }
    }

    if let Ok(existing_tok) = fs::read_to_string(daemon_token_path()) {
        let trimmed = existing_tok.trim().to_string();
        if !trimmed.is_empty() && std::net::TcpStream::connect(DAEMON_BIND).is_ok() {
            return Ok(BootstrapResponse {
                mode: "ready".to_string(),
                daemon_url: format!("http://{DAEMON_BIND}"),
                token: trimmed,
                vault_dir: default_vault_dir.clone(),
                default_vault_dir,
                suggested_dirs,
                secret_key_path: sk_path.to_string_lossy().into_owned(),
                has_local_secret_key,
                hostname,
            });
        }
    }

    Ok(BootstrapResponse {
        mode: "needs_setup".to_string(),
        daemon_url: format!("http://{DAEMON_BIND}"),
        token: String::new(),
        vault_dir: default_vault_dir.clone(),
        default_vault_dir,
        suggested_dirs,
        secret_key_path: sk_path.to_string_lossy().into_owned(),
        has_local_secret_key,
        hostname,
    })
}

#[tauri::command]
fn pick_directory() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("osascript")
            .args([
                "-e",
                "POSIX path of (choose folder with prompt \"选择 WirePass 同步目录（如 OneDrive 文件夹）\")",
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(chosen.trim_end_matches('/').to_string()))
        }
    }
    #[cfg(target_os = "windows")]
    {
        let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.SelectedPath }";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .map_err(|e| e.to_string())?;
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(chosen))
        }
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("zenity")
            .args(["--file-selection", "--directory", "--title=WirePass"])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(chosen))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Ok(None)
    }
}

#[tauri::command]
fn init_and_start_vault(
    state: tauri::State<'_, ManagedDesktopState>,
    vault_dir: String,
    master_password: String,
    device_label: String,
) -> Result<InitVaultResponse, String> {
    if master_password.len() < 8 {
        return Err("主密码至少需要 8 位字符".to_string());
    }
    let path = PathBuf::from(vault_dir.trim());
    let (_store, _session, kit) = VaultStore::init(
        &path,
        &master_password,
        if device_label.trim().is_empty() {
            "desktop"
        } else {
            device_label.trim()
        },
        KdfParams::standard(),
        None,
    )
    .map_err(|e| e.to_string())?;

    let sk_path = local_secret_key_path();
    write_restricted(&sk_path, &kit.secret_key_formatted)?;
    save_prefs(&path.to_string_lossy())?;

    let sk = SecretKey::parse_formatted(&kit.secret_key_formatted).map_err(|e| e.to_string())?;
    let (daemon_url, token) =
        start_embedded_daemon(&state, path.clone(), Some((master_password, sk)))?;

    Ok(InitVaultResponse {
        daemon_url,
        token,
        vault_dir: path.to_string_lossy().into_owned(),
        secret_key_path: sk_path.to_string_lossy().into_owned(),
        emergency_kit: kit,
    })
}

#[tauri::command]
fn open_and_start_vault(
    state: tauri::State<'_, ManagedDesktopState>,
    vault_dir: String,
    secret_key: Option<String>,
) -> Result<BootstrapResponse, String> {
    let path = PathBuf::from(vault_dir.trim());
    if !path.join("manifest.json").exists() {
        return Err(format!(
            "该目录中没有找到 WirePass 保险库 (manifest.json): {}",
            path.display()
        ));
    }
    let sk_path = local_secret_key_path();
    if let Some(sk_str) = secret_key.filter(|s| !s.trim().is_empty()) {
        SecretKey::parse_formatted(&sk_str)
            .map_err(|_| "离线安全密钥格式无效，应以 WP- 开头".to_string())?;
        write_restricted(&sk_path, sk_str.trim())?;
    }
    save_prefs(&path.to_string_lossy())?;
    let (daemon_url, token) = start_embedded_daemon(&state, path.clone(), None)?;
    Ok(BootstrapResponse {
        mode: "ready".to_string(),
        daemon_url,
        token,
        vault_dir: path.to_string_lossy().into_owned(),
        default_vault_dir: path.to_string_lossy().into_owned(),
        suggested_dirs: collect_suggested_vault_dirs(),
        secret_key_path: sk_path.to_string_lossy().into_owned(),
        has_local_secret_key: sk_path.exists(),
        hostname: detect_hostname(),
    })
}

#[tauri::command]
fn read_local_secret_key() -> Result<String, String> {
    fs::read_to_string(local_secret_key_path())
        .map(|s| s.trim().to_string())
        .map_err(|e| e.to_string())
}

fn main() {
    let _ = tauri::Builder::default()
        .manage(ManagedDesktopState {
            holder: StdMutex::new(EmbeddedDaemonHolder::default()),
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap_desktop,
            pick_directory,
            init_and_start_vault,
            open_and_start_vault,
            read_local_secret_key
        ])
        .run(tauri::generate_context!());
}
