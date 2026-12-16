#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime};
use tauri::menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem, SubmenuBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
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
#[serde(default)]
struct DesktopSettings {
    global_summon_shortcut: String,
    quick_pick_shortcut: String,
    lock_shortcut: String,
    new_entry_shortcut: String,
    auto_lock_secs: u64,
    clipboard_clear_secs: u64,
    lock_on_screen_lock: bool,
    lock_on_minimize: bool,
    max_domains_per_5s: usize,
    launch_at_login: bool,
    minimize_to_tray_on_close: bool,
    start_minimized: bool,
    gen_password_length: usize,
    gen_include_symbols: bool,
    gen_passphrase_words: usize,
    gen_passphrase_separator: String,
    ssh_agent_enabled: bool,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            global_summon_shortcut: "CommandOrControl+Shift+Space".to_string(),
            quick_pick_shortcut: "CommandOrControl+K".to_string(),
            lock_shortcut: "CommandOrControl+Shift+L".to_string(),
            new_entry_shortcut: "CommandOrControl+N".to_string(),
            auto_lock_secs: 900,
            clipboard_clear_secs: 20,
            lock_on_screen_lock: true,
            lock_on_minimize: false,
            max_domains_per_5s: 3,
            launch_at_login: false,
            minimize_to_tray_on_close: true,
            start_minimized: false,
            gen_password_length: 24,
            gen_include_symbols: true,
            gen_passphrase_words: 6,
            gen_passphrase_separator: "-".to_string(),
            ssh_agent_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct DesktopPrefs {
    vault_dir: String,
    settings: DesktopSettings,
}

#[derive(Default)]
struct EmbeddedDaemonHolder {
    running_url: Option<String>,
    bearer_token: Option<String>,
    vault_dir: Option<String>,
    ssh_agent_socket: Option<String>,
    daemon: Option<Arc<Mutex<DaemonCore>>>,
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
    ssh_agent_socket: String,
    settings: DesktopSettings,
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

fn runtime_dir() -> PathBuf {
    dirs::runtime_dir()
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
    runtime_dir().join("daemon.token")
}

fn ssh_agent_socket_path() -> PathBuf {
    runtime_dir().join("ssh-agent.sock")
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

fn load_prefs() -> DesktopPrefs {
    fs::read_to_string(prefs_path())
        .ok()
        .and_then(|raw| serde_json::from_str::<DesktopPrefs>(&raw).ok())
        .unwrap_or_default()
}

fn write_prefs(prefs: &DesktopPrefs) -> Result<(), String> {
    let text = serde_json::to_string_pretty(prefs).map_err(|e| e.to_string())?;
    write_restricted(&prefs_path(), &text)
}

fn save_vault_dir_pref(vault_dir: &str) -> Result<(), String> {
    let mut prefs = load_prefs();
    prefs.vault_dir = vault_dir.to_string();
    write_prefs(&prefs)
}

fn dispatch_window_event(app: &tauri::AppHandle, event_name: &str, focus_window: bool) {
    if let Some(win) = app.get_webview_window("main") {
        if focus_window {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
        }
        let script = format!("window.dispatchEvent(new CustomEvent('{event_name}'));");
        let _ = win.eval(&script);
    }
}

fn lock_embedded_daemon(app: &tauri::AppHandle, reason: &str) {
    let state = app.state::<ManagedDesktopState>();
    let maybe_daemon = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.daemon.clone());
    if let Some(daemon) = maybe_daemon {
        if let Ok(mut d) = daemon.try_lock() {
            d.lock(reason);
        }
        dispatch_window_event(app, "wirepass-state-changed", false);
    }
}

fn apply_global_shortcut(app: &tauri::AppHandle, shortcut_str: &str) -> Result<(), String> {
    let mgr = app.global_shortcut();
    let _ = mgr.unregister_all();
    let trimmed = shortcut_str.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed: Shortcut = trimmed
        .parse()
        .map_err(|_| format!("快捷键格式无效：{trimmed}"))?;
    mgr.register(parsed)
        .map_err(|e| format!("无法注册全局快捷键（可能已被其他应用占用）：{e}"))
}

fn apply_launch_at_login(enabled: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    {
        let home = dirs::home_dir().ok_or_else(|| "无法定位用户目录".to_string())?;
        let plist = home.join("Library/LaunchAgents/com.k0ngk0ng.wirepass.plist");
        if !enabled {
            if plist.exists() {
                let _ = fs::remove_file(&plist);
            }
            return Ok(());
        }
        let program_path = exe
            .ancestors()
            .find(|p| p.extension().is_some_and(|e| e == "app"))
            .map(|app_bundle| {
                app_bundle
                    .join("Contents/MacOS/wire-pass-desktop")
                    .to_string_lossy()
                    .into_owned()
            })
            .unwrap_or_else(|| exe.to_string_lossy().into_owned());
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key>\n  <string>com.k0ngk0ng.wirepass</string>\n  <key>ProgramArguments</key>\n  <array>\n    <string>{program_path}</string>\n  </array>\n  <key>RunAtLoad</key>\n  <true/>\n</dict>\n</plist>\n"
        );
        if let Some(parent) = plist.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&plist, xml).map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        if enabled {
            let val = format!("\"{}\"", exe.to_string_lossy());
            let _ = Command::new("reg")
                .args([
                    "add", key, "/v", "WirePass", "/t", "REG_SZ", "/d", &val, "/f",
                ])
                .output();
        } else {
            let _ = Command::new("reg")
                .args(["delete", key, "/v", "WirePass", "/f"])
                .output();
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let home = dirs::home_dir().ok_or_else(|| "无法定位用户目录".to_string())?;
        let desktop_file = home.join(".config/autostart/wirepass.desktop");
        if !enabled {
            if desktop_file.exists() {
                let _ = fs::remove_file(&desktop_file);
            }
            return Ok(());
        }
        let body = format!(
            "[Desktop Entry]\nType=Application\nName=WirePass\nExec={}\nX-GNOME-Autostart-enabled=true\n",
            exe.to_string_lossy()
        );
        if let Some(parent) = desktop_file.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&desktop_file, body).map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (enabled, exe);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn is_macos_screen_locked() -> bool {
    Command::new("ioreg")
        .args(["-n", "Root", "-d1"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|text| text.contains("CGSSessionScreenIsLocked\" = Yes"))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_screen_locked() -> bool {
    false
}

fn spawn_screen_lock_watcher(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let mut last_wall = SystemTime::now();
        let mut was_locked = false;
        loop {
            std::thread::sleep(Duration::from_secs(3));
            let now = SystemTime::now();
            let jumped = now
                .duration_since(last_wall)
                .map(|d| d > Duration::from_secs(15))
                .unwrap_or(false);
            last_wall = now;

            let prefs = load_prefs();
            if !prefs.settings.lock_on_screen_lock {
                was_locked = false;
                continue;
            }

            let screen_locked = is_macos_screen_locked();
            if jumped || (screen_locked && !was_locked) {
                lock_embedded_daemon(&app, "screen_lock_or_sleep");
            }
            was_locked = screen_locked;
        }
    });
}

#[cfg(unix)]
fn spawn_embedded_ssh_agent(socket_path: PathBuf, daemon: Arc<Mutex<DaemonCore>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let Ok(listener) = tokio::net::UnixListener::bind(&socket_path) else {
        return;
    };
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
    }
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let d_ref = Arc::clone(&daemon);
            tokio::spawn(async move {
                let mut len_buf = [0u8; 4];
                while stream.read_exact(&mut len_buf).await.is_ok() {
                    let msg_len = u32::from_be_bytes(len_buf) as usize;
                    if msg_len == 0 || msg_len > 262_144 {
                        break;
                    }
                    let mut body = vec![0u8; msg_len];
                    if stream.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let reply = {
                        let mut d = d_ref.lock().await;
                        wire_pass_daemon::ssh_agent::handle_ssh_agent_message(&mut d, &body)
                            .unwrap_or_else(|_| {
                                vec![wire_pass_daemon::ssh_agent::SSH_AGENT_FAILURE]
                            })
                    };
                    let reply_len = (reply.len() as u32).to_be_bytes();
                    if stream.write_all(&reply_len).await.is_err()
                        || stream.write_all(&reply).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
}

fn start_embedded_daemon(
    state: &ManagedDesktopState,
    vault_dir: PathBuf,
    initial_unlock: Option<(String, SecretKey)>,
) -> Result<(String, String, String), String> {
    let mut guard = state
        .holder
        .lock()
        .map_err(|_| "state lock poisoned".to_string())?;
    if let (Some(url), Some(tok)) = (&guard.running_url, &guard.bearer_token) {
        if guard.vault_dir.as_deref() == Some(vault_dir.to_string_lossy().as_ref()) {
            return Ok((
                url.clone(),
                tok.clone(),
                guard.ssh_agent_socket.clone().unwrap_or_default(),
            ));
        }
    }

    let prefs = load_prefs();
    let config = DaemonConfig {
        warm_ttl_secs: prefs.settings.auto_lock_secs.clamp(30, 86_400),
        max_distinct_domains_in_window: prefs.settings.max_domains_per_5s.clamp(2, 50),
        ..DaemonConfig::default()
    };

    let mut core = DaemonCore::new(vault_dir.clone(), config, Arc::new(NativeOsHitlApprover))
        .map_err(|e| e.to_string())?;

    if let Some((pw, sk)) = initial_unlock {
        core.unlock_warm(&pw, &sk, None)
            .map_err(|e| e.to_string())?;
    }

    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let bearer_token = hex::encode(token_bytes);
    write_restricted(&daemon_token_path(), &bearer_token)?;

    let ssh_sock_path = ssh_agent_socket_path();
    let ssh_enabled = prefs.settings.ssh_agent_enabled;
    let ssh_sock_str = if cfg!(unix) && ssh_enabled {
        ssh_sock_path.to_string_lossy().into_owned()
    } else {
        String::new()
    };

    let daemon_arc = Arc::new(Mutex::new(core));
    let sweep_arc = Arc::clone(&daemon_arc);
    let ssh_arc = Arc::clone(&daemon_arc);
    let state_arc = Arc::clone(&daemon_arc);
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

            #[cfg(unix)]
            if ssh_enabled {
                spawn_embedded_ssh_agent(ssh_sock_path, ssh_arc);
            }
            #[cfg(not(unix))]
            let _ = (ssh_sock_path, ssh_arc, ssh_enabled);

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
    guard.ssh_agent_socket = Some(ssh_sock_str.clone());
    guard.daemon = Some(state_arc);
    Ok((url, bearer_token, ssh_sock_str))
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
    let prefs = load_prefs();

    if !prefs.vault_dir.trim().is_empty() {
        let path = PathBuf::from(&prefs.vault_dir);
        if path.join("manifest.json").exists() {
            let (daemon_url, token, ssh_agent_socket) = start_embedded_daemon(&state, path, None)?;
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
                ssh_agent_socket,
                settings: prefs.settings,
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
                ssh_agent_socket: ssh_agent_socket_path().to_string_lossy().into_owned(),
                settings: prefs.settings,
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
        ssh_agent_socket: ssh_agent_socket_path().to_string_lossy().into_owned(),
        settings: prefs.settings,
    })
}

#[tauri::command]
fn get_desktop_settings() -> DesktopSettings {
    load_prefs().settings
}

#[tauri::command]
fn save_desktop_settings(
    app: tauri::AppHandle,
    state: tauri::State<'_, ManagedDesktopState>,
    mut settings: DesktopSettings,
) -> Result<DesktopSettings, String> {
    settings.auto_lock_secs = settings.auto_lock_secs.clamp(30, 86_400);
    settings.clipboard_clear_secs = settings.clipboard_clear_secs.clamp(5, 300);
    settings.max_domains_per_5s = settings.max_domains_per_5s.clamp(2, 50);
    settings.gen_password_length = settings.gen_password_length.clamp(12, 64);
    settings.gen_passphrase_words = settings.gen_passphrase_words.clamp(4, 10);

    let prev = load_prefs();
    if prev.settings.global_summon_shortcut != settings.global_summon_shortcut {
        if let Err(err) = apply_global_shortcut(&app, &settings.global_summon_shortcut) {
            let _ = apply_global_shortcut(&app, &prev.settings.global_summon_shortcut);
            return Err(err);
        }
    }
    if prev.settings.launch_at_login != settings.launch_at_login {
        apply_launch_at_login(settings.launch_at_login)?;
    }

    let mut next_prefs = prev;
    next_prefs.settings = settings.clone();
    write_prefs(&next_prefs)?;

    if let Ok(menu) = build_app_menu(&app, &settings) {
        let _ = app.set_menu(menu);
    }

    if let Ok(guard) = state.holder.lock() {
        if let Some(daemon) = &guard.daemon {
            if let Ok(mut d) = daemon.try_lock() {
                d.update_config(
                    Some(settings.auto_lock_secs),
                    Some(settings.max_domains_per_5s),
                    false,
                );
            }
        }
    }

    Ok(settings)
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
    save_vault_dir_pref(&path.to_string_lossy())?;

    let sk = SecretKey::parse_formatted(&kit.secret_key_formatted).map_err(|e| e.to_string())?;
    let (daemon_url, token, _ssh) =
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
    save_vault_dir_pref(&path.to_string_lossy())?;
    let (daemon_url, token, ssh_agent_socket) = start_embedded_daemon(&state, path.clone(), None)?;
    let prefs = load_prefs();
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
        ssh_agent_socket,
        settings: prefs.settings,
    })
}

#[tauri::command]
fn read_local_secret_key() -> Result<String, String> {
    fs::read_to_string(local_secret_key_path())
        .map(|s| s.trim().to_string())
        .map_err(|e| e.to_string())
}

fn build_app_menu(
    app: &tauri::AppHandle,
    settings: &DesktopSettings,
) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let open_settings = MenuItemBuilder::with_id("open-settings", "设置…")
        .accelerator("CmdOrCtrl+,")
        .build(app)?;
    let mut qp_builder = MenuItemBuilder::with_id("quick-pick", "快速搜索复制");
    if !settings.quick_pick_shortcut.trim().is_empty() {
        qp_builder = qp_builder.accelerator(settings.quick_pick_shortcut.trim());
    }
    let open_quick_pick = qp_builder.build(app)?;

    let mut new_builder = MenuItemBuilder::with_id("new-entry", "新建密码条目");
    if !settings.new_entry_shortcut.trim().is_empty() {
        new_builder = new_builder.accelerator(settings.new_entry_shortcut.trim());
    }
    let new_entry = new_builder.build(app)?;

    let mut lock_builder = MenuItemBuilder::with_id("lock-vault", "锁定保险库");
    if !settings.lock_shortcut.trim().is_empty() {
        lock_builder = lock_builder.accelerator(settings.lock_shortcut.trim());
    }
    let lock_vault = lock_builder.build(app)?;

    let app_submenu = SubmenuBuilder::new(app, "WirePass")
        .item(&open_settings)
        .separator()
        .item(&open_quick_pick)
        .item(&new_entry)
        .item(&lock_vault)
        .separator()
        .item(&PredefinedMenuItem::hide(app, Some("隐藏 WirePass"))?)
        .item(&PredefinedMenuItem::quit(app, Some("退出 WirePass"))?)
        .build()?;

    let edit_submenu = SubmenuBuilder::new(app, "编辑")
        .item(&PredefinedMenuItem::undo(app, Some("撤销"))?)
        .item(&PredefinedMenuItem::redo(app, Some("重做"))?)
        .separator()
        .item(&PredefinedMenuItem::cut(app, Some("剪切"))?)
        .item(&PredefinedMenuItem::copy(app, Some("拷贝"))?)
        .item(&PredefinedMenuItem::paste(app, Some("粘贴"))?)
        .item(&PredefinedMenuItem::select_all(app, Some("全选"))?)
        .build()?;

    MenuBuilder::new(app)
        .item(&app_submenu)
        .item(&edit_submenu)
        .build()
}

fn setup_tray(app: &tauri::AppHandle) -> tauri::Result<()> {
    let show_item = MenuItemBuilder::with_id("tray-show", "打开 WirePass").build(app)?;
    let quick_item = MenuItemBuilder::with_id("tray-quick-pick", "快速搜索复制").build(app)?;
    let lock_item = MenuItemBuilder::with_id("tray-lock", "锁定保险库").build(app)?;
    let settings_item = MenuItemBuilder::with_id("tray-settings", "设置…").build(app)?;
    let quit_item = MenuItemBuilder::with_id("tray-quit", "退出 WirePass").build(app)?;

    let tray_menu = MenuBuilder::new(app)
        .item(&show_item)
        .item(&quick_item)
        .item(&lock_item)
        .separator()
        .item(&settings_item)
        .separator()
        .item(&quit_item)
        .build()?;

    let mut builder = TrayIconBuilder::new()
        .menu(&tray_menu)
        .tooltip("WirePass")
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray-show" => {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.unminimize();
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }
            "tray-quick-pick" => dispatch_window_event(app, "wirepass-summon", true),
            "tray-lock" => lock_embedded_daemon(app, "tray_lock"),
            "tray-settings" => dispatch_window_event(app, "wirepass-open-settings", true),
            "tray-quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.unminimize();
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn main() {
    let _ = tauri::Builder::default()
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state == ShortcutState::Pressed {
                        dispatch_window_event(app, "wirepass-summon", true);
                    }
                })
                .build(),
        )
        .manage(ManagedDesktopState {
            holder: StdMutex::new(EmbeddedDaemonHolder::default()),
        })
        .setup(|app| {
            let handle = app.handle();
            let prefs = load_prefs();
            if let Ok(menu) = build_app_menu(handle, &prefs.settings) {
                let _ = app.set_menu(menu);
            }
            let _ = setup_tray(handle);
            let _ = apply_global_shortcut(handle, &prefs.settings.global_summon_shortcut);
            if prefs.settings.start_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }
            spawn_screen_lock_watcher(handle.clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let prefs = load_prefs();
                if prefs.settings.minimize_to_tray_on_close {
                    api.prevent_close();
                    let _ = window.hide();
                    if prefs.settings.lock_on_minimize {
                        lock_embedded_daemon(window.app_handle(), "window_hidden");
                    }
                }
            }
        })
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open-settings" => dispatch_window_event(app, "wirepass-open-settings", true),
            "quick-pick" => dispatch_window_event(app, "wirepass-quick-pick", true),
            "new-entry" => dispatch_window_event(app, "wirepass-new-entry", true),
            "lock-vault" => dispatch_window_event(app, "wirepass-lock", false),
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap_desktop,
            get_desktop_settings,
            save_desktop_settings,
            pick_directory,
            init_and_start_vault,
            open_and_start_vault,
            read_local_secret_key
        ])
        .run(tauri::generate_context!());
}
