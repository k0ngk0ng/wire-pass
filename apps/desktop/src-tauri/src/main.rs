#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
mod macos_dialog;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tauri::menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem, SubmenuBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
use tokio::sync::Mutex;
use wire_pass_cli::commands::{parse_cli, run_cli, BUILTIN_SKILL_MD};
#[cfg(target_os = "windows")]
use wire_pass_cli::nmh::NMH_HOST_NAME;
use wire_pass_cli::nmh::{build_nmh_manifest_multi, default_nmh_manifest_path, SUPPORTED_BROWSERS};
use wire_pass_core::kdbx::save_kdbx4_atomic;
use wire_pass_core::kdbx_model::{CompositeKey, KdbxDatabase, KdbxKdfParams};
use wire_pass_core::keyfile::{load_keyfile, write_keyfile_v2};
use wire_pass_core::locale::{
    detect_system_locale, normalize_language_pref, resolve_locale, AppLocale,
};
use wire_pass_core::memory::{harden_process, ZeroingSystemAlloc};
use wire_pass_daemon::hitl::NativeOsHitlApprover;
use wire_pass_daemon::server::{build_router, AppState};
use wire_pass_daemon::state::{DaemonConfig, DaemonCore};
use wire_pass_sync::backup::BackupTargetConfig;
use wire_pass_sync::updater::{
    check_for_update, download_and_verify_update_with_progress, validate_download_url,
    UpdateCheckResult, UpdateDownloadProgress,
};
use wire_pass_sync::{discover_cloud_databases, SyncError, SyncTarget};

#[global_allocator]
static ALLOC: ZeroingSystemAlloc = ZeroingSystemAlloc;

const DAEMON_BIND: &str = "127.0.0.1:47891";
const DEFAULT_CHROME_EXT_ID: &str = "ebfhgagjkfgagmlbeljhnemameiddeof";
const DEFAULT_FIREFOX_EXT_ID: &str = "wire-pass@k0ngk0ng.dev";
const STORE_CHROME_EXT_ID: Option<&str> = None;
const STORE_CHROME_URL: Option<&str> = None;
const STORE_EDGE_EXT_ID: Option<&str> = None;
const STORE_EDGE_URL: Option<&str> = None;
const STORE_FIREFOX_AMO_URL: Option<&str> = None;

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
    prevent_screen_capture: bool,
    backup_before_save: bool,
    max_domains_per_5s: usize,
    launch_at_login: bool,
    minimize_to_tray_on_close: bool,
    start_minimized: bool,
    gen_password_length: usize,
    gen_include_symbols: bool,
    gen_passphrase_words: usize,
    gen_passphrase_separator: String,
    ssh_agent_enabled: bool,
    ssh_agent_sync_system: bool,
    ssh_agent_clear_on_lock: bool,
    auto_check_updates: bool,
    language: String,
}

fn cached_system_locale() -> Option<&'static str> {
    static SYS_LOCALE: OnceLock<Option<String>> = OnceLock::new();
    SYS_LOCALE.get_or_init(detect_system_locale).as_deref()
}

fn locale_for_pref(pref: &str) -> AppLocale {
    resolve_locale(pref, cached_system_locale())
}

fn current_locale() -> AppLocale {
    let prefs = load_prefs();
    locale_for_pref(&prefs.settings.language)
}

#[cfg(target_os = "macos")]
fn default_global_summon_shortcut() -> String {
    "Control+Super+K".to_string()
}

#[cfg(not(target_os = "macos"))]
fn default_global_summon_shortcut() -> String {
    "Control+Alt+K".to_string()
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            global_summon_shortcut: default_global_summon_shortcut(),
            quick_pick_shortcut: "CommandOrControl+K".to_string(),
            lock_shortcut: "CommandOrControl+Shift+L".to_string(),
            new_entry_shortcut: "CommandOrControl+N".to_string(),
            auto_lock_secs: 300,
            clipboard_clear_secs: 20,
            lock_on_screen_lock: true,
            lock_on_minimize: false,
            prevent_screen_capture: true,
            backup_before_save: true,
            max_domains_per_5s: 3,
            launch_at_login: false,
            minimize_to_tray_on_close: true,
            start_minimized: false,
            gen_password_length: 24,
            gen_include_symbols: true,
            gen_passphrase_words: 6,
            gen_passphrase_separator: "-".to_string(),
            ssh_agent_enabled: true,
            ssh_agent_sync_system: true,
            ssh_agent_clear_on_lock: true,
            auto_check_updates: true,
            language: "system".to_string(),
        }
    }
}

fn default_backup_interval_mins() -> u64 {
    30
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct DesktopPrefs {
    prefs_version: u32,
    db_path: String,
    keyfile_path: Option<String>,
    settings: DesktopSettings,
    #[serde(default)]
    sync_target: SyncTarget,
    #[serde(default)]
    backup_targets: Vec<BackupTargetConfig>,
    #[serde(default = "default_backup_interval_mins")]
    backup_interval_mins: u64,
}

#[derive(Default)]
struct EmbeddedDaemonHolder {
    running_url: Option<String>,
    bearer_token: Option<String>,
    db_path: Option<String>,
    ssh_agent_socket: Option<String>,
    shortcut_conflict: Option<String>,
    daemon: Option<Arc<Mutex<DaemonCore>>>,
    pending_browser_unlock_since: Option<Instant>,
    update_cancel: Option<Arc<AtomicBool>>,
}

struct ManagedDesktopState {
    holder: StdMutex<EmbeddedDaemonHolder>,
}

#[derive(Serialize)]
struct BootstrapResponse {
    mode: String,
    daemon_url: String,
    token: String,
    db_path: String,
    keyfile_path: Option<String>,
    default_db_path: String,
    suggested_kdbx_files: Vec<String>,
    ssh_agent_socket: String,
    shortcut_conflict: Option<String>,
    permission_error: Option<String>,
    system_locale: Option<String>,
    settings: DesktopSettings,
}

#[derive(Serialize)]
struct BrowserIntegrationStatus {
    id: String,
    name: String,
    enabled: bool,
    manifest_path: String,
}

#[derive(Serialize)]
struct CliAndSkillStatus {
    cli_installed: bool,
    cli_path: String,
    cli_in_path: bool,
    bundled_exe: String,
    skill_installed: bool,
    skill_paths: Vec<String>,
    skill_content: String,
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
    config_dir().join("desktop-v2.json")
}

fn daemon_token_path() -> PathBuf {
    runtime_dir().join("daemon.token")
}

fn ssh_agent_socket_path() -> PathBuf {
    runtime_dir().join("ssh-agent.sock")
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
    let mut prefs = fs::read_to_string(prefs_path())
        .ok()
        .and_then(|raw| serde_json::from_str::<DesktopPrefs>(&raw).ok())
        .unwrap_or_default();
    if prefs.prefs_version < 2 {
        if prefs.settings.global_summon_shortcut == "CommandOrControl+Shift+Space" {
            prefs.settings.global_summon_shortcut = default_global_summon_shortcut();
        }
        prefs.prefs_version = 2;
        if prefs_path().exists() {
            let _ = write_prefs(&prefs);
        }
    }
    prefs
}

fn write_prefs(prefs: &DesktopPrefs) -> Result<(), String> {
    let text = serde_json::to_string_pretty(prefs).map_err(|e| e.to_string())?;
    write_restricted(&prefs_path(), &text)
}

fn default_local_db_path() -> String {
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("wire-pass")
        .join("WirePass.kdbx")
        .to_string_lossy()
        .into_owned()
}

#[tauri::command]
fn discover_cloud_kdbx_files() -> Vec<String> {
    discover_cloud_databases()
        .into_iter()
        .map(|d| d.path)
        .collect()
}

fn focus_main_window(app: &tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.show();
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        #[cfg(target_os = "macos")]
        {
            macos_dialog::activate_and_focus_window(app, &win);
        }
        let _ = win.set_focus();
        let _ = win.eval("window.dispatchEvent(new CustomEvent('wirepass-window-shown'));");
        #[cfg(target_os = "macos")]
        {
            let app_followup = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                if let Some(win_again) = app_followup.get_webview_window("main") {
                    if win_again.is_visible().unwrap_or(false) {
                        macos_dialog::activate_and_focus_window(&app_followup, &win_again);
                        let _ = win_again.set_focus();
                        let _ = win_again.eval(
                            "window.dispatchEvent(new CustomEvent('wirepass-window-shown'));",
                        );
                    }
                }
            });
        }
    }
}

fn hide_main_window_and_return_focus(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }
    #[cfg(target_os = "macos")]
    let _ = app.hide();
}

fn handle_window_close_action(app: &tauri::AppHandle) {
    clear_pending_browser_unlock(app);
    let prefs = load_prefs();
    if prefs.settings.minimize_to_tray_on_close {
        hide_main_window_and_return_focus(app);
        if prefs.settings.lock_on_minimize {
            lock_embedded_daemon(app, "window_hidden");
        }
    } else if let Some(win) = app.get_webview_window("main") {
        let _ = win.close();
    }
}

#[tauri::command]
fn hide_or_close_window(app: tauri::AppHandle) {
    handle_window_close_action(&app);
}

fn mark_pending_browser_unlock(app: &tauri::AppHandle) {
    if let Ok(mut guard) = app.state::<ManagedDesktopState>().holder.lock() {
        guard.pending_browser_unlock_since = Some(Instant::now());
    }
}

fn clear_pending_browser_unlock(app: &tauri::AppHandle) {
    if let Ok(mut guard) = app.state::<ManagedDesktopState>().holder.lock() {
        guard.pending_browser_unlock_since = None;
    }
}

fn take_pending_browser_unlock(app: &tauri::AppHandle) -> bool {
    if let Ok(mut guard) = app.state::<ManagedDesktopState>().holder.lock() {
        if let Some(since) = guard.pending_browser_unlock_since.take() {
            return since.elapsed() <= Duration::from_secs(120);
        }
    }
    false
}

fn dispatch_window_event(app: &tauri::AppHandle, event_name: &str, focus_window: bool) {
    if focus_window {
        focus_main_window(app);
    }
    if let Some(win) = app.get_webview_window("main") {
        let script = format!("window.dispatchEvent(new CustomEvent('{event_name}'));");
        let _ = win.eval(&script);
    }
}

fn lock_embedded_daemon(app: &tauri::AppHandle, reason: &str) {
    lock_embedded_daemon_with_options(app, reason, None);
}

fn lock_embedded_daemon_with_options(
    app: &tauri::AppHandle,
    reason: &str,
    clear_ssh_override: Option<bool>,
) {
    let state = app.state::<ManagedDesktopState>();
    let maybe_daemon = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.daemon.clone());
    if let Some(daemon) = maybe_daemon {
        if let Ok(mut d) = daemon.try_lock() {
            d.lock_with_options(reason, clear_ssh_override);
        }
        update_tray_lock_icon(app, true);
        dispatch_window_event(app, "wirepass-state-changed", false);
    }
}

fn clear_embedded_daemon_ssh_keys(app: &tauri::AppHandle) {
    let state = app.state::<ManagedDesktopState>();
    let maybe_daemon = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.daemon.clone());
    if let Some(daemon) = maybe_daemon {
        if let Ok(mut d) = daemon.try_lock() {
            d.clear_ssh_agent_keys();
        }
        dispatch_window_event(app, "wirepass-state-changed", false);
    }
}

fn lock_embedded_daemon_sync(app: &tauri::AppHandle, reason: &str) {
    let state = app.state::<ManagedDesktopState>();
    let maybe_daemon = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.daemon.clone());
    if let Some(daemon) = maybe_daemon {
        if let Ok(mut d) = daemon.try_lock() {
            d.lock_with_options(reason, Some(true));
        } else if tokio::runtime::Handle::try_current().is_err() {
            let mut d = daemon.blocking_lock();
            d.lock_with_options(reason, Some(true));
        }
    }
}

async fn lock_embedded_daemon_async(app: &tauri::AppHandle, reason: &str) {
    let state = app.state::<ManagedDesktopState>();
    let maybe_daemon = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.daemon.clone());
    if let Some(daemon) = maybe_daemon {
        let mut d = daemon.lock().await;
        d.lock_with_options(reason, Some(true));
    }
}

fn format_shortcut_label(shortcut_str: &str) -> String {
    shortcut_str
        .split('+')
        .map(|part| match part.trim() {
            "CommandOrControl" | "CmdOrCtrl" => {
                if cfg!(target_os = "macos") {
                    "⌘"
                } else {
                    "Ctrl"
                }
            }
            "Control" | "Ctrl" => {
                if cfg!(target_os = "macos") {
                    "⌃"
                } else {
                    "Ctrl"
                }
            }
            "Super" | "Meta" => {
                if cfg!(target_os = "macos") {
                    "⌘"
                } else {
                    "Win"
                }
            }
            "Alt" | "Option" => {
                if cfg!(target_os = "macos") {
                    "⌥"
                } else {
                    "Alt"
                }
            }
            "Shift" => {
                if cfg!(target_os = "macos") {
                    "⇧"
                } else {
                    "Shift"
                }
            }
            other => other,
        })
        .collect::<Vec<_>>()
        .join(if cfg!(target_os = "macos") { " " } else { "+" })
}

fn apply_global_shortcut(app: &tauri::AppHandle, shortcut_str: &str) -> Result<(), String> {
    let mgr = app.global_shortcut();
    let _ = mgr.unregister_all();
    let trimmed = shortcut_str.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let label = format_shortcut_label(trimmed);
    let loc = current_locale();
    let parsed: Shortcut = trimmed.parse().map_err(|_| {
        loc.pick(
            &format!("快捷键格式无效：{label}"),
            &format!("Invalid shortcut format: {label}"),
        )
        .to_string()
    })?;
    mgr.register(parsed).map_err(|_| {
        loc.pick(
            &format!("全局快捷键 {label} 已被其他应用占用，请在设置中更改"),
            &format!(
                "Global shortcut {label} is already in use by another app. Change it in Settings."
            ),
        )
        .to_string()
    })
}

fn apply_launch_at_login(enabled: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let loc = current_locale();
    #[cfg(target_os = "macos")]
    {
        let home = dirs::home_dir().ok_or_else(|| {
            loc.pick("无法定位用户目录", "Cannot locate home directory")
                .to_string()
        })?;
        let plist = home.join("Library/LaunchAgents/com.k0ngk0ng.wirepass.plist");
        if !enabled {
            if plist.exists() {
                let _ = fs::remove_file(&plist);
            }
            return Ok(());
        }
        let program_path = exe.to_string_lossy().into_owned();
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
        let home = dirs::home_dir().ok_or_else(|| {
            loc.pick("无法定位用户目录", "Cannot locate home directory")
                .to_string()
        })?;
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

#[cfg(target_os = "macos")]
fn os_idle_secs() -> Option<u64> {
    let out = Command::new("ioreg")
        .args(["-c", "IOHIDSystem", "-d4"])
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    for line in text.lines() {
        if let Some(pos) = line.find("\"HIDIdleTime\" = ") {
            let num_part = line[pos + 16..].trim();
            if let Ok(ns) = num_part.parse::<u64>() {
                return Some(ns / 1_000_000_000);
            }
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn os_idle_secs() -> Option<u64> {
    None
}

fn spawn_security_watcher(app: tauri::AppHandle) {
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
            if prefs.settings.lock_on_screen_lock {
                let screen_locked = is_macos_screen_locked();
                if jumped || (screen_locked && !was_locked) {
                    lock_embedded_daemon(&app, "screen_lock_or_sleep");
                }
                was_locked = screen_locked;
            } else {
                was_locked = false;
            }

            if let Some(idle) = os_idle_secs() {
                if idle >= prefs.settings.auto_lock_secs {
                    lock_embedded_daemon(&app, "os_idle_timeout");
                }
            }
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
    app: &tauri::AppHandle,
    state: &ManagedDesktopState,
    db_path: PathBuf,
    keyfile_path: Option<PathBuf>,
    initial_password: Option<String>,
) -> Result<(String, String, String), String> {
    let mut guard = state
        .holder
        .lock()
        .map_err(|_| "state lock poisoned".to_string())?;
    if let (Some(url), Some(tok)) = (&guard.running_url, &guard.bearer_token) {
        if guard.db_path.as_deref() == Some(db_path.to_string_lossy().as_ref()) {
            return Ok((
                url.clone(),
                tok.clone(),
                guard.ssh_agent_socket.clone().unwrap_or_default(),
            ));
        }
    }

    let prefs = load_prefs();
    let ssh_sock_path = ssh_agent_socket_path();
    let ssh_enabled = prefs.settings.ssh_agent_enabled;
    let config = DaemonConfig {
        warm_ttl_secs: prefs.settings.auto_lock_secs.clamp(30, 86_400),
        max_distinct_domains_in_window: prefs.settings.max_domains_per_5s.clamp(2, 50),
        backup_before_save: prefs.settings.backup_before_save,
        sync_system_ssh_agent: prefs.settings.ssh_agent_sync_system,
        clear_ssh_agent_on_lock: prefs.settings.ssh_agent_clear_on_lock,
        own_ssh_agent_socket: (cfg!(unix) && ssh_enabled).then(|| ssh_sock_path.clone()),
        ..DaemonConfig::default()
    };

    let mut core = DaemonCore::new(
        db_path.clone(),
        keyfile_path,
        config,
        Arc::new(NativeOsHitlApprover),
    )
    .map_err(|e| e.to_string())?;

    if prefs.sync_target.is_enabled() {
        let _ = core.set_sync_target(prefs.sync_target.clone());
    }
    if !prefs.backup_targets.is_empty() || prefs.backup_interval_mins != 30 {
        let _ = core.set_backup_config(
            prefs.backup_targets.clone(),
            Some(prefs.backup_interval_mins),
        );
    }

    if let Some(pw) = initial_password {
        core.unlock(Some(&pw), None, true)
            .map_err(|e| e.to_string())?;
    }
    let initial_locked = core.is_locked();
    update_tray_lock_icon(app, initial_locked);

    let mut admin_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut admin_bytes);
    let bearer_token = hex::encode(admin_bytes);

    let mut client_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_bytes);
    let client_token = hex::encode(client_bytes);
    write_restricted(&daemon_token_path(), &client_token)?;

    let ssh_sock_str = if cfg!(unix) && ssh_enabled {
        ssh_sock_path.to_string_lossy().into_owned()
    } else {
        String::new()
    };

    let daemon_arc = Arc::new(Mutex::new(core));
    let sweep_arc = Arc::clone(&daemon_arc);
    let ssh_arc = Arc::clone(&daemon_arc);
    let state_arc = Arc::clone(&daemon_arc);
    let summon_app = app.clone();
    let unlocked_app = app.clone();
    let approval_app = app.clone();
    let app_state = AppState::new_with_roles(
        daemon_arc,
        Arc::new(bearer_token.clone()),
        Arc::new(client_token),
    )
    .with_async_approval_queue(true)
    .with_approval_callback(move || {
        let app_for_main = approval_app.clone();
        let _ = approval_app.run_on_main_thread(move || {
            dispatch_window_event(&app_for_main, "wirepass-approval-requested", true);
        });
    })
        .with_unlock_callback(move || {
            mark_pending_browser_unlock(&summon_app);
            let app_for_main = summon_app.clone();
            let _ = summon_app.run_on_main_thread(move || {
                dispatch_window_event(&app_for_main, "wirepass-summon", true);
            });
        })
        .with_unlocked_callback(move || {
            if !take_pending_browser_unlock(&unlocked_app) {
                return;
            }
            let app_for_main = unlocked_app.clone();
            let _ = unlocked_app.run_on_main_thread(move || {
                update_tray_lock_icon(&app_for_main, false);
                hide_main_window_and_return_focus(&app_for_main);
                dispatch_window_event(&app_for_main, "wirepass-state-changed", false);
            });
        });
    let router = build_router(app_state);

    let (tx, rx) = std::sync::mpsc::channel::<Result<SocketAddr, String>>();
    let ticker_app = app.clone();
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Runtime::new() else {
            let _ = tx.send(Err("failed to create tokio runtime".to_string()));
            return;
        };
        rt.block_on(async move {
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                let mut last_locked = initial_locked;
                loop {
                    ticker.tick().await;
                    let locked = {
                        let mut d = sweep_arc.lock().await;
                        d.check_idle_timeout();
                        d.check_scheduled_backup();
                        d.is_locked()
                    };
                    if locked != last_locked {
                        last_locked = locked;
                        update_tray_lock_icon(&ticker_app, locked);
                        dispatch_window_event(&ticker_app, "wirepass-state-changed", false);
                    }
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
    let url_path = runtime_dir().join("daemon.url");
    if let Some(parent) = url_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&url_path, &url);
    guard.running_url = Some(url.clone());
    guard.bearer_token = Some(bearer_token.clone());
    guard.db_path = Some(db_path.to_string_lossy().into_owned());
    guard.ssh_agent_socket = Some(ssh_sock_str.clone());
    guard.daemon = Some(state_arc);
    Ok((url, bearer_token, ssh_sock_str))
}

#[tauri::command]
fn bootstrap_desktop(
    app: tauri::AppHandle,
    state: tauri::State<'_, ManagedDesktopState>,
) -> Result<BootstrapResponse, String> {
    let default_db_path = default_local_db_path();
    let suggested_kdbx_files = Vec::new();
    let prefs = load_prefs();
    let shortcut_conflict = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.shortcut_conflict.clone());

    if !prefs.db_path.trim().is_empty() {
        let path = PathBuf::from(&prefs.db_path);
        let (should_start, permission_error) = match path.try_exists() {
            Ok(true) => (true, None),
            Ok(false) => (false, None),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                (true, Some(e.to_string()))
            }
            Err(_) => (false, None),
        };
        if should_start {
            let kf = prefs
                .keyfile_path
                .as_ref()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            let (daemon_url, token, ssh_agent_socket) =
                start_embedded_daemon(&app, &state, path, kf, None)?;
            return Ok(BootstrapResponse {
                mode: "ready".to_string(),
                daemon_url,
                token,
                db_path: prefs.db_path,
                keyfile_path: prefs.keyfile_path,
                default_db_path,
                suggested_kdbx_files,
                ssh_agent_socket,
                shortcut_conflict,
                permission_error,
                system_locale: cached_system_locale().map(str::to_string),
                settings: prefs.settings,
            });
        }
    }

    Ok(BootstrapResponse {
        mode: "needs_setup".to_string(),
        daemon_url: format!("http://{DAEMON_BIND}"),
        token: String::new(),
        db_path: suggested_kdbx_files
            .first()
            .cloned()
            .unwrap_or_else(|| default_db_path.clone()),
        keyfile_path: None,
        default_db_path,
        suggested_kdbx_files,
        ssh_agent_socket: ssh_agent_socket_path().to_string_lossy().into_owned(),
        shortcut_conflict,
        permission_error: None,
        system_locale: cached_system_locale().map(str::to_string),
        settings: prefs.settings,
    })
}

#[tauri::command]
fn create_and_start_kdbx(
    app: tauri::AppHandle,
    state: tauri::State<'_, ManagedDesktopState>,
    db_path: String,
    keyfile_path: Option<String>,
    master_password: String,
    db_name: String,
) -> Result<BootstrapResponse, String> {
    if master_password.len() < 8 {
        return Err(current_locale()
            .pick(
                "主密码至少需要 8 位字符",
                "Master password must be at least 8 characters",
            )
            .to_string());
    }
    let path = PathBuf::from(db_path.trim());
    let kf_opt = keyfile_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let kf_bytes = match &kf_opt {
        Some(kf) => {
            let kf_p = PathBuf::from(kf);
            if !kf_p.exists() {
                write_keyfile_v2(&kf_p).map_err(|e| e.to_string())?;
            }
            Some(load_keyfile(&kf_p).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    let composite = CompositeKey::from_credentials(Some(&master_password), kf_bytes.as_deref())
        .map_err(|e| e.to_string())?;
    let name = if db_name.trim().is_empty() {
        "WirePass"
    } else {
        db_name.trim()
    };
    let db = KdbxDatabase::new(name, KdbxKdfParams::standard());
    save_kdbx4_atomic(&path, &db, &composite, false).map_err(|e| e.to_string())?;

    let mut prefs = load_prefs();
    prefs.db_path = path.to_string_lossy().into_owned();
    prefs.keyfile_path = kf_opt.clone();
    write_prefs(&prefs)?;

    let (daemon_url, token, ssh_agent_socket) = start_embedded_daemon(
        &app,
        &state,
        path.clone(),
        kf_opt.as_ref().map(PathBuf::from),
        Some(master_password),
    )?;
    let default_db_path = default_local_db_path();
    let suggested_kdbx_files = Vec::new();
    let shortcut_conflict = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.shortcut_conflict.clone());
    Ok(BootstrapResponse {
        mode: "ready".to_string(),
        daemon_url,
        token,
        db_path: path.to_string_lossy().into_owned(),
        keyfile_path: kf_opt,
        default_db_path,
        suggested_kdbx_files,
        ssh_agent_socket,
        shortcut_conflict,
        permission_error: None,
        system_locale: cached_system_locale().map(str::to_string),
        settings: prefs.settings,
    })
}

#[tauri::command]
fn open_and_start_kdbx(
    app: tauri::AppHandle,
    state: tauri::State<'_, ManagedDesktopState>,
    db_path: String,
    keyfile_path: Option<String>,
) -> Result<BootstrapResponse, String> {
    let path = PathBuf::from(db_path.trim());
    let permission_error = match path.try_exists() {
        Ok(true) => None,
        Ok(false) => {
            let loc = current_locale();
            return Err(loc
                .pick(
                    &format!("找不到数据库文件：{}", path.display()),
                    &format!("Database file not found: {}", path.display()),
                )
                .to_string());
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Some(e.to_string()),
        Err(e) => return Err(e.to_string()),
    };
    let kf_opt = keyfile_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut prefs = load_prefs();
    prefs.db_path = path.to_string_lossy().into_owned();
    prefs.keyfile_path = kf_opt.clone();
    write_prefs(&prefs)?;

    let (daemon_url, token, ssh_agent_socket) = start_embedded_daemon(
        &app,
        &state,
        path.clone(),
        kf_opt.as_ref().map(PathBuf::from),
        None,
    )?;
    let default_db_path = default_local_db_path();
    let suggested_kdbx_files = Vec::new();
    let shortcut_conflict = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.shortcut_conflict.clone());
    Ok(BootstrapResponse {
        mode: "ready".to_string(),
        daemon_url,
        token,
        db_path: path.to_string_lossy().into_owned(),
        keyfile_path: kf_opt,
        default_db_path,
        suggested_kdbx_files,
        ssh_agent_socket,
        shortcut_conflict,
        permission_error,
        system_locale: cached_system_locale().map(str::to_string),
        settings: prefs.settings,
    })
}

#[tauri::command]
async fn reauthorize_vault_access(
    app: tauri::AppHandle,
    state: tauri::State<'_, ManagedDesktopState>,
    current_db_path: Option<String>,
) -> Result<Option<BootstrapResponse>, String> {
    let loc = current_locale();
    let mut prefs = load_prefs();
    let existing = current_db_path
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| prefs.db_path.clone());
    let existing_path = PathBuf::from(existing.trim());
    let initial_dir = existing_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);

    let chosen: Option<String> = {
        #[cfg(target_os = "macos")]
        {
            macos_dialog::pick_open_path(
                &app,
                macos_dialog::OpenPanelOptions {
                    title: loc
                        .pick("授权访问数据库", "Authorize Vault Access")
                        .to_string(),
                    message: Some(
                        loc.pick(
                            "请选择数据库所在文件夹或 .kdbx 文件以授予 WirePass 访问权限",
                            "Select the vault folder or .kdbx file to grant WirePass access",
                        )
                        .to_string(),
                    ),
                    prompt: Some(loc.pick("授权访问", "Grant Access").to_string()),
                    choose_files: true,
                    choose_directories: true,
                    show_hidden: false,
                    initial_dir,
                },
            )
            .await?
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = initial_dir;
            pick_kdbx_file(app.clone()).await?
        }
    };

    let Some(chosen_str) = chosen else {
        return Ok(None);
    };
    let chosen_path = PathBuf::from(chosen_str.trim());
    let target_path = if chosen_path.is_dir() {
        if !existing.trim().is_empty() && existing_path.starts_with(&chosen_path) {
            existing_path.clone()
        } else if let Some(name) = existing_path.file_name() {
            let candidate = chosen_path.join(name);
            if candidate.is_file() {
                candidate
            } else {
                fs::read_dir(&chosen_path)
                    .ok()
                    .and_then(|rd| {
                        rd.flatten().map(|e| e.path()).find(|p| {
                            p.is_file()
                                && p.extension()
                                    .and_then(|s| s.to_str())
                                    .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
                        })
                    })
                    .unwrap_or(existing_path.clone())
            }
        } else {
            existing_path.clone()
        }
    } else {
        chosen_path
    };

    let target_str = target_path.to_string_lossy().into_owned();
    if target_str.trim().is_empty() {
        return Ok(None);
    }
    if prefs.db_path != target_str {
        prefs.db_path = target_str.clone();
        write_prefs(&prefs)?;
    }

    let kf_opt = prefs
        .keyfile_path
        .as_ref()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let (daemon_url, token, ssh_agent_socket) =
        start_embedded_daemon(&app, &state, target_path, kf_opt, None)?;
    let default_db_path = default_local_db_path();
    let shortcut_conflict = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.shortcut_conflict.clone());
    Ok(Some(BootstrapResponse {
        mode: "ready".to_string(),
        daemon_url,
        token,
        db_path: target_str,
        keyfile_path: prefs.keyfile_path,
        default_db_path,
        suggested_kdbx_files: Vec::new(),
        ssh_agent_socket,
        shortcut_conflict,
        permission_error: None,
        system_locale: cached_system_locale().map(str::to_string),
        settings: prefs.settings,
    }))
}

#[tauri::command]
fn open_macos_privacy_settings() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders")
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(())
    }
}

#[tauri::command]
fn generate_local_keyfile(target_path: Option<String>) -> Result<String, String> {
    let path = match target_path.filter(|s| !s.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => config_dir().join("wirepass-local.keyx"),
    };
    write_keyfile_v2(&path).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
fn get_desktop_settings() -> DesktopSettings {
    load_prefs().settings
}

#[tauri::command]
fn save_sync_target_pref(target: SyncTarget) -> Result<(), String> {
    target.validate().map_err(|e| e.to_string())?;
    let mut prefs = load_prefs();
    prefs.sync_target = target;
    write_prefs(&prefs)
}

#[tauri::command]
fn save_backup_config_pref(
    targets: Vec<BackupTargetConfig>,
    interval_mins: u64,
) -> Result<(), String> {
    let mut prefs = load_prefs();
    prefs.backup_targets = targets;
    prefs.backup_interval_mins = interval_mins.min(1440);
    write_prefs(&prefs)
}

#[tauri::command]
async fn pick_backup_folder(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let _ = &app;
    let loc = current_locale();
    let title = loc.pick("选择多云备份目录", "Choose Backup Folder");
    #[cfg(target_os = "macos")]
    {
        let chosen = macos_dialog::pick_open_path(
            &app,
            macos_dialog::OpenPanelOptions {
                title: title.to_string(),
                message: None,
                prompt: None,
                choose_files: false,
                choose_directories: true,
                show_hidden: false,
                initial_dir: None,
            },
        )
        .await?;
        Ok(chosen
            .map(|s| s.trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty()))
    }
    #[cfg(target_os = "windows")]
    {
        let _ = title;
        let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.SelectedPath }";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .map_err(|e| e.to_string())?;
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!chosen.is_empty()).then_some(chosen))
    }
    #[cfg(target_os = "linux")]
    {
        let title_arg = format!("--title={title}");
        let out = Command::new("zenity")
            .args(["--file-selection", "--directory", &title_arg])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!chosen.is_empty()).then_some(chosen))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = title;
        Ok(None)
    }
}

fn run_embedded_daemon_backup(app: &tauri::AppHandle) {
    let state = app.state::<ManagedDesktopState>();
    let maybe_daemon = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.daemon.clone());
    if let Some(daemon) = maybe_daemon {
        if let Ok(mut d) = daemon.try_lock() {
            let _ = d.run_multi_cloud_backups("tray_backup");
        }
        dispatch_window_event(app, "wirepass-state-changed", false);
    }
}

#[tauri::command]
fn mount_network_share(url: String) -> Result<(), String> {
    let loc = current_locale();
    let trimmed = url.trim();
    if !(trimmed.starts_with("smb://")
        || trimmed.starts_with("afp://")
        || trimmed.starts_with("nfs://")
        || trimmed.starts_with("sftp://")
        || trimmed.starts_with("davs://")
        || trimmed.starts_with("dav://"))
    {
        return Err(loc
            .pick(
                "仅支持 smb / nfs / sftp / dav / davs / afp 协议地址",
                "Only smb / nfs / sftp / dav / davs / afp URLs are supported",
            )
            .to_string());
    }
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("open")
            .arg(trimmed)
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(loc
                .pick("无法发起系统挂载", "Failed to start system mount")
                .to_string())
        }
    }
    #[cfg(target_os = "linux")]
    {
        let status = Command::new("gio")
            .args(["mount", trimmed])
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(loc
                .pick("无法发起系统挂载", "Failed to start system mount")
                .to_string())
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = trimmed;
        Err(loc
            .pick(
                "请在系统文件管理器中映射网络驱动器",
                "Map the network drive in your system file manager",
            )
            .to_string())
    }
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
    settings.language = normalize_language_pref(&settings.language);

    let prev = load_prefs();
    let had_conflict = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.shortcut_conflict.clone())
        .is_some();
    if prev.settings.global_summon_shortcut != settings.global_summon_shortcut || had_conflict {
        if let Err(err) = apply_global_shortcut(&app, &settings.global_summon_shortcut) {
            let _ = apply_global_shortcut(&app, &prev.settings.global_summon_shortcut);
            return Err(err);
        }
        if let Ok(mut guard) = state.holder.lock() {
            guard.shortcut_conflict = None;
        }
    }
    if prev.settings.launch_at_login != settings.launch_at_login {
        apply_launch_at_login(settings.launch_at_login)?;
    }

    let mut next_prefs = prev;
    next_prefs.settings = settings.clone();
    write_prefs(&next_prefs)?;

    if let Some(win) = app.get_webview_window("main") {
        let _ = win.set_content_protected(settings.prevent_screen_capture);
    }
    if let Ok(menu) = build_app_menu(&app, &settings) {
        let _ = app.set_menu(menu);
    }
    refresh_tray_locale(&app, &state, &settings.language);
    if let Ok(guard) = state.holder.lock() {
        if let Some(daemon) = &guard.daemon {
            if let Ok(mut d) = daemon.try_lock() {
                d.update_config(
                    Some(settings.auto_lock_secs),
                    Some(settings.max_domains_per_5s),
                    Some(settings.backup_before_save),
                    Some(settings.ssh_agent_sync_system),
                    Some(settings.ssh_agent_clear_on_lock),
                    false,
                );
            }
        }
    }

    Ok(settings)
}

fn ensure_nmh_wrapper_script() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        let wrapper = config_dir().join("wirepass-nmh.sh");
        let content = format!("#!/bin/sh\nexec \"{}\" nmh \"$@\"\n", exe.to_string_lossy());
        if let Some(parent) = wrapper.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&wrapper, content).map_err(|e| e.to_string())?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        Ok(wrapper.to_string_lossy().into_owned())
    }
    #[cfg(windows)]
    {
        let wrapper = config_dir().join("wirepass-nmh.cmd");
        let content = format!("@echo off\r\n\"{}\" nmh %*\r\n", exe.to_string_lossy());
        if let Some(parent) = wrapper.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&wrapper, content).map_err(|e| e.to_string())?;
        Ok(wrapper.to_string_lossy().into_owned())
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(exe.to_string_lossy().into_owned())
    }
}

fn browser_display_name(id: &str) -> &'static str {
    match id {
        "chrome" => "Google Chrome",
        "edge" => "Microsoft Edge",
        "firefox" => "Mozilla Firefox",
        "brave" => "Brave",
        "vivaldi" => "Vivaldi",
        "chromium" => "Chromium",
        _ => "Browser",
    }
}

#[tauri::command]
fn get_browser_integrations() -> Vec<BrowserIntegrationStatus> {
    SUPPORTED_BROWSERS
        .iter()
        .filter_map(|id| {
            let path = default_nmh_manifest_path(id).ok()?;
            Some(BrowserIntegrationStatus {
                id: (*id).to_string(),
                name: browser_display_name(id).to_string(),
                enabled: path.exists(),
                manifest_path: path.to_string_lossy().into_owned(),
            })
        })
        .collect()
}

#[derive(Serialize)]
struct BrowserExtensionInstallResult {
    mode: String,
    browser: String,
    browser_name: String,
    extension_id: String,
    extension_dir: String,
    extensions_page_url: String,
    store_url: Option<String>,
    browsers: Vec<BrowserIntegrationStatus>,
}

fn browser_extension_folder_name(browser: &str) -> &'static str {
    match browser.to_ascii_lowercase().as_str() {
        "firefox" => "WirePass-Firefox",
        "edge" => "WirePass-Edge",
        "safari" => "WirePass-Safari",
        _ => "WirePass-Chrome",
    }
}

fn browser_store_url(browser: &str) -> Option<&'static str> {
    match browser.to_ascii_lowercase().as_str() {
        "firefox" => STORE_FIREFOX_AMO_URL,
        "edge" => STORE_EDGE_URL.or(STORE_CHROME_URL),
        _ => STORE_CHROME_URL,
    }
}

fn resolve_bundled_signed_firefox_xpi(app: &tauri::AppHandle) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join("browser-extension/signed/wirepass-firefox.xpi"));
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest_dir.join("../../browser-extension/signed/wirepass-firefox.xpi"));
    candidates.into_iter().find(|p| p.exists())
}

fn browser_extension_bundle_target(browser: &str) -> &'static str {
    match browser.to_ascii_lowercase().as_str() {
        "firefox" => "firefox",
        "edge" => "edge",
        "safari" => "safari",
        _ => "chrome",
    }
}

fn browser_extensions_page_url(browser: &str) -> &'static str {
    match browser.to_ascii_lowercase().as_str() {
        "edge" => "edge://extensions",
        "brave" => "brave://extensions",
        "vivaldi" => "vivaldi://extensions",
        "firefox" => "about:debugging#/runtime/this-firefox",
        _ => "chrome://extensions",
    }
}

fn resolve_bundled_extension_source(
    app: &tauri::AppHandle,
    target: &str,
) -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join("browser-extension").join(target));
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(
        manifest_dir
            .join("../../browser-extension/dist")
            .join(target),
    );
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().take(7) {
            candidates.push(anc.join("apps/browser-extension/dist").join(target));
            candidates.push(anc.join("Resources/browser-extension").join(target));
        }
    }
    for cand in candidates {
        if cand.join("manifest.json").exists() {
            return Ok(cand);
        }
    }
    Err(current_locale()
        .pick(
            "未找到内置浏览器扩展包，请重新构建或更新 WirePass",
            "Bundled browser extension files not found. Rebuild or reinstall WirePass.",
        )
        .to_string())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        let dest_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dest_path)?;
        } else {
            fs::copy(entry.path(), &dest_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn sync_installed_unpacked_extensions(app: &tauri::AppHandle) {
    let base = config_dir().join("extensions");
    for (target, folder) in [
        ("chrome", "WirePass-Chrome"),
        ("edge", "WirePass-Edge"),
        ("firefox", "WirePass-Firefox"),
        ("safari", "WirePass-Safari"),
    ] {
        let dest = base.join(folder);
        if !dest.is_dir() {
            continue;
        }
        let Ok(src) = resolve_bundled_extension_source(app, target) else {
            continue;
        };
        let src_manifest = fs::read(src.join("manifest.json")).ok();
        let dst_manifest = fs::read(dest.join("manifest.json")).ok();
        let src_content = fs::read(src.join("content.js")).ok();
        let dst_content = fs::read(dest.join("content.js")).ok();
        if src_manifest == dst_manifest && src_content == dst_content {
            continue;
        }
        let _ = copy_dir_recursive(&src, &dest);
    }
}

fn reveal_path_in_file_manager(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .args(["-R", &path.to_string_lossy()])
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(format!("/select,{}", path.to_string_lossy()))
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let target = path.parent().unwrap_or(path);
        Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = path;
        Err("unsupported platform".to_string())
    }
}

fn launch_browser_url(browser: &str, url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let (app_name, bin_path) = match browser.to_ascii_lowercase().as_str() {
            "edge" => (
                "Microsoft Edge",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ),
            "brave" => (
                "Brave Browser",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            ),
            "vivaldi" => (
                "Vivaldi",
                "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi",
            ),
            "firefox" => (
                "Firefox",
                "/Applications/Firefox.app/Contents/MacOS/firefox",
            ),
            "chromium" => (
                "Chromium",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
            ),
            _ => (
                "Google Chrome",
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ),
        };
        if Path::new(bin_path).exists() {
            Command::new(bin_path)
                .arg(url)
                .spawn()
                .map_err(|e| e.to_string())?;
            let _ = Command::new("open").args(["-a", app_name]).spawn();
            return Ok(());
        }
        let status = Command::new("open")
            .args(["-a", app_name, url])
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(current_locale()
                .pick(
                    "无法自动拉起浏览器，请复制地址在浏览器地址栏打开",
                    "Could not open browser automatically. Copy the URL and open it in your browser.",
                )
                .to_string());
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let exe = match browser.to_ascii_lowercase().as_str() {
            "edge" => "msedge",
            "brave" => "brave",
            "vivaldi" => "vivaldi",
            "firefox" => "firefox",
            _ => "chrome",
        };
        Command::new("cmd")
            .args(["/C", "start", "", exe, url])
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let bin = match browser.to_ascii_lowercase().as_str() {
            "edge" => "microsoft-edge",
            "brave" => "brave-browser",
            "vivaldi" => "vivaldi",
            "firefox" => "firefox",
            "chromium" => "chromium",
            _ => "google-chrome",
        };
        Command::new(bin)
            .arg(url)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (browser, url);
        Err("unsupported platform".to_string())
    }
}

#[tauri::command]
fn install_browser_extension(
    app: tauri::AppHandle,
    browser: String,
    extension_id: Option<String>,
) -> Result<BrowserExtensionInstallResult, String> {
    let target = browser_extension_bundle_target(&browser);
    let src = resolve_bundled_extension_source(&app, target)?;
    let dest = config_dir()
        .join("extensions")
        .join(browser_extension_folder_name(&browser));
    if dest.exists() {
        let _ = fs::remove_dir_all(&dest);
    }
    copy_dir_recursive(&src, &dest)?;

    let ext_id = extension_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if browser.eq_ignore_ascii_case("firefox") {
                DEFAULT_FIREFOX_EXT_ID.to_string()
            } else {
                DEFAULT_CHROME_EXT_ID.to_string()
            }
        });
    let browsers = set_browser_integration(browser.clone(), true, Some(ext_id.clone()))?;

    if browser.eq_ignore_ascii_case("firefox") {
        if let Some(signed_xpi) = resolve_bundled_signed_firefox_xpi(&app) {
            let _ = launch_browser_url("firefox", &signed_xpi.to_string_lossy());
            return Ok(BrowserExtensionInstallResult {
                mode: "store".to_string(),
                browser: browser.clone(),
                browser_name: browser_display_name(&browser).to_string(),
                extension_id: ext_id,
                extension_dir: dest.to_string_lossy().into_owned(),
                extensions_page_url: browser_extensions_page_url(&browser).to_string(),
                store_url: None,
                browsers,
            });
        }
    }

    if let Some(store_url) = browser_store_url(&browser) {
        let _ = launch_browser_url(&browser, store_url);
        return Ok(BrowserExtensionInstallResult {
            mode: "store".to_string(),
            browser: browser.clone(),
            browser_name: browser_display_name(&browser).to_string(),
            extension_id: ext_id,
            extension_dir: dest.to_string_lossy().into_owned(),
            extensions_page_url: browser_extensions_page_url(&browser).to_string(),
            store_url: Some(store_url.to_string()),
            browsers,
        });
    }

    Ok(BrowserExtensionInstallResult {
        mode: "local_unpacked".to_string(),
        browser: browser.clone(),
        browser_name: browser_display_name(&browser).to_string(),
        extension_id: ext_id,
        extension_dir: dest.to_string_lossy().into_owned(),
        extensions_page_url: browser_extensions_page_url(&browser).to_string(),
        store_url: None,
        browsers,
    })
}

#[tauri::command]
fn open_folder_in_file_manager(path: String) -> Result<(), String> {
    let p = PathBuf::from(path);
    if !p.exists() {
        return Err(current_locale()
            .pick("目录不存在", "Folder does not exist")
            .to_string());
    }
    reveal_path_in_file_manager(&p)
}

#[tauri::command]
fn open_browser_extensions_page(browser: String) -> Result<(), String> {
    let url = browser_extensions_page_url(&browser);
    launch_browser_url(&browser, url)
}

#[tauri::command]
fn set_browser_integration(
    browser: String,
    enabled: bool,
    extension_id: Option<String>,
) -> Result<Vec<BrowserIntegrationStatus>, String> {
    let manifest_path = default_nmh_manifest_path(&browser)?;
    if !enabled {
        if manifest_path.exists() {
            fs::remove_file(&manifest_path).map_err(|e| e.to_string())?;
        }
        #[cfg(target_os = "windows")]
        remove_windows_nmh_reg(&browser);
        return Ok(get_browser_integrations());
    }

    let proxy_path = ensure_nmh_wrapper_script()?;
    let mut allowed_ids: Vec<String> = Vec::new();
    if browser.eq_ignore_ascii_case("firefox") {
        allowed_ids.push(DEFAULT_FIREFOX_EXT_ID.to_string());
    } else {
        allowed_ids.push(DEFAULT_CHROME_EXT_ID.to_string());
        if let Some(store_id) = STORE_CHROME_EXT_ID {
            allowed_ids.push(store_id.to_string());
        }
        if browser.eq_ignore_ascii_case("edge") {
            if let Some(edge_id) = STORE_EDGE_EXT_ID {
                allowed_ids.push(edge_id.to_string());
            }
        }
    }
    if let Some(custom) = extension_id.filter(|s| !s.trim().is_empty()) {
        allowed_ids.push(custom);
    }
    let id_refs: Vec<&str> = allowed_ids.iter().map(String::as_str).collect();
    let manifest = build_nmh_manifest_multi(&browser, &proxy_path, &id_refs)?;
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    fs::write(&manifest_path, body).map_err(|e| e.to_string())?;

    #[cfg(target_os = "windows")]
    write_windows_nmh_reg(&browser, &manifest_path);

    Ok(get_browser_integrations())
}

#[cfg(target_os = "windows")]
fn windows_nmh_reg_key(browser: &str) -> String {
    match browser.to_ascii_lowercase().as_str() {
        "firefox" => format!("HKCU\\Software\\Mozilla\\NativeMessagingHosts\\{NMH_HOST_NAME}"),
        "edge" => format!("HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\{NMH_HOST_NAME}"),
        _ => format!("HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\{NMH_HOST_NAME}"),
    }
}

#[cfg(target_os = "windows")]
fn write_windows_nmh_reg(browser: &str, manifest_path: &Path) {
    let key = windows_nmh_reg_key(browser);
    let val = manifest_path.to_string_lossy().into_owned();
    let _ = Command::new("reg")
        .args(["add", &key, "/ve", "/t", "REG_SZ", "/d", &val, "/f"])
        .output();
}

#[cfg(target_os = "windows")]
fn remove_windows_nmh_reg(browser: &str) {
    let key = windows_nmh_reg_key(browser);
    let _ = Command::new("reg").args(["delete", &key, "/f"]).output();
}

fn preferred_cli_install_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(unix)]
    {
        out.push(PathBuf::from("/usr/local/bin/wirepass"));
        if let Some(home) = dirs::home_dir() {
            out.push(home.join(".local/bin/wirepass"));
        }
    }
    #[cfg(windows)]
    {
        if let Some(local) = dirs::data_local_dir() {
            out.push(local.join("WirePass\\bin\\wirepass.cmd"));
        }
    }
    out
}

fn default_skill_target_paths() -> Vec<PathBuf> {
    let mut targets = Vec::new();
    if let Some(home) = dirs::home_dir() {
        targets.push(home.join(".agents/skills/wirepass/SKILL.md"));
        let claude_dir = home.join(".claude");
        if claude_dir.exists() {
            targets.push(claude_dir.join("skills/wirepass/SKILL.md"));
        }
    }
    targets
}

#[tauri::command]
fn get_cli_and_skill_status() -> CliAndSkillStatus {
    let bundled = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let candidates = preferred_cli_install_paths();
    let existing = candidates.iter().find(|p| p.exists());
    let cli_path = existing
        .or_else(|| candidates.last())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let path_env = std::env::var("PATH").unwrap_or_default();
    let cli_in_path = existing
        .and_then(|p| p.parent())
        .and_then(|d| d.to_str())
        .is_some_and(|dir| {
            path_env
                .split(if cfg!(windows) { ';' } else { ':' })
                .any(|p| p == dir)
        });

    let skill_targets = default_skill_target_paths();
    let skill_installed = !skill_targets.is_empty() && skill_targets.iter().all(|p| p.exists());
    CliAndSkillStatus {
        cli_installed: existing.is_some(),
        cli_path,
        cli_in_path,
        bundled_exe: bundled,
        skill_installed,
        skill_paths: skill_targets
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        skill_content: BUILTIN_SKILL_MD.to_string(),
    }
}

#[tauri::command]
fn install_cli_to_path() -> Result<CliAndSkillStatus, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        for target in preferred_cli_install_paths() {
            if let Some(parent) = target.parent() {
                if fs::create_dir_all(parent).is_err() {
                    continue;
                }
            }
            if target.exists() || target.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&target);
            }
            if std::os::unix::fs::symlink(&exe, &target).is_ok() {
                return Ok(get_cli_and_skill_status());
            }
        }
        Err(current_locale()
            .pick(
                "无法写入 /usr/local/bin 或 ~/.local/bin，请检查目录权限",
                "Cannot write to /usr/local/bin or ~/.local/bin. Check directory permissions.",
            )
            .to_string())
    }
    #[cfg(windows)]
    {
        let target = preferred_cli_install_paths()
            .into_iter()
            .next()
            .ok_or_else(|| {
                current_locale()
                    .pick("无法定位安装目录", "Cannot locate installation directory")
                    .to_string()
            })?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = format!("@echo off\r\n\"{}\" %*\r\n", exe.to_string_lossy());
        fs::write(&target, body).map_err(|e| e.to_string())?;
        Ok(get_cli_and_skill_status())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = exe;
        Err("unsupported platform".to_string())
    }
}

#[tauri::command]
fn uninstall_cli() -> Result<CliAndSkillStatus, String> {
    for target in preferred_cli_install_paths() {
        if target.exists() || target.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&target);
        }
    }
    Ok(get_cli_and_skill_status())
}

#[tauri::command]
fn install_ai_skill() -> Result<CliAndSkillStatus, String> {
    let targets = default_skill_target_paths();
    if targets.is_empty() {
        return Err(current_locale()
            .pick("无法定位用户主目录", "Cannot locate home directory")
            .to_string());
    }
    for target in targets {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&target, BUILTIN_SKILL_MD).map_err(|e| e.to_string())?;
    }
    Ok(get_cli_and_skill_status())
}

#[tauri::command]
async fn pick_kdbx_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let _ = &app;
    let title = current_locale().pick("选择数据库文件", "Choose Database File");
    #[cfg(target_os = "macos")]
    {
        let initial_dir = load_prefs().db_path.trim().to_string();
        let start_dir = if initial_dir.is_empty() {
            None
        } else {
            Path::new(&initial_dir).parent().map(Path::to_path_buf)
        };
        macos_dialog::pick_open_path(
            &app,
            macos_dialog::OpenPanelOptions {
                title: title.to_string(),
                message: None,
                prompt: None,
                choose_files: true,
                choose_directories: false,
                show_hidden: false,
                initial_dir: start_dir,
            },
        )
        .await
    }
    #[cfg(target_os = "windows")]
    {
        let _ = title;
        let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'WirePass (*.kdbx)|*.kdbx|All (*.*)|*.*'; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .map_err(|e| e.to_string())?;
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!chosen.is_empty()).then_some(chosen))
    }
    #[cfg(target_os = "linux")]
    {
        let title_arg = format!("--title={title}");
        let out = Command::new("zenity")
            .args(["--file-selection", "--file-filter=*.kdbx", &title_arg])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!chosen.is_empty()).then_some(chosen))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = title;
        Ok(None)
    }
}

#[tauri::command]
async fn save_kdbx_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let _ = &app;
    let title = current_locale().pick("新建数据库", "Create Database");
    #[cfg(target_os = "macos")]
    {
        let chosen = macos_dialog::pick_save_path(
            &app,
            macos_dialog::SavePanelOptions {
                title: title.to_string(),
                message: None,
                default_name: "WirePass.kdbx".to_string(),
                initial_dir: None,
            },
        )
        .await?;
        Ok(chosen.map(|mut s| {
            if !s.to_ascii_lowercase().ends_with(".kdbx") {
                s.push_str(".kdbx");
            }
            s
        }))
    }
    #[cfg(target_os = "windows")]
    {
        let _ = title;
        let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.SaveFileDialog; $d.Filter = 'WirePass (*.kdbx)|*.kdbx'; $d.FileName = 'WirePass.kdbx'; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .map_err(|e| e.to_string())?;
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!chosen.is_empty()).then_some(chosen))
    }
    #[cfg(target_os = "linux")]
    {
        let title_arg = format!("--title={title}");
        let out = Command::new("zenity")
            .args([
                "--file-selection",
                "--save",
                "--filename=WirePass.kdbx",
                &title_arg,
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!chosen.is_empty()).then_some(chosen))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = title;
        Ok(None)
    }
}

#[tauri::command]
async fn pick_keyfile(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let _ = &app;
    let title = current_locale().pick("选择密钥文件", "Choose Key File");
    #[cfg(target_os = "macos")]
    {
        macos_dialog::pick_open_path(
            &app,
            macos_dialog::OpenPanelOptions {
                title: title.to_string(),
                message: None,
                prompt: None,
                choose_files: true,
                choose_directories: false,
                show_hidden: false,
                initial_dir: None,
            },
        )
        .await
    }
    #[cfg(target_os = "windows")]
    {
        let _ = title;
        let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'Key File (*.keyx;*.key)|*.keyx;*.key|All (*.*)|*.*'; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }";
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .map_err(|e| e.to_string())?;
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!chosen.is_empty()).then_some(chosen))
    }
    #[cfg(target_os = "linux")]
    {
        let title_arg = format!("--title={title}");
        let out = Command::new("zenity")
            .args(["--file-selection", &title_arg])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!chosen.is_empty()).then_some(chosen))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = title;
        Ok(None)
    }
}

#[tauri::command]
async fn pick_ssh_key_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let _ = &app;
    let loc = current_locale();
    let title = loc.pick("选择 SSH 私钥文件", "Choose SSH Private Key");
    let chosen: Option<String> = {
        #[cfg(target_os = "macos")]
        {
            let ssh_dir = dirs::home_dir()
                .map(|h| h.join(".ssh"))
                .filter(|p| p.is_dir());
            macos_dialog::pick_open_path(
                &app,
                macos_dialog::OpenPanelOptions {
                    title: title.to_string(),
                    message: None,
                    prompt: None,
                    choose_files: true,
                    choose_directories: false,
                    show_hidden: true,
                    initial_dir: ssh_dir,
                },
            )
            .await?
        }
        #[cfg(target_os = "windows")]
        {
            let _ = title;
            let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'All (*.*)|*.*'; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }";
            let out = Command::new("powershell")
                .args(["-NoProfile", "-Command", script])
                .output()
                .map_err(|e| e.to_string())?;
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!s.is_empty()).then_some(s)
        }
        #[cfg(target_os = "linux")]
        {
            let title_arg = format!("--title={title}");
            let out = Command::new("zenity")
                .args(["--file-selection", &title_arg])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                None
            } else {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                (!s.is_empty()).then_some(s)
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = title;
            None
        }
    };

    let Some(path) = chosen else {
        return Ok(None);
    };
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    if bytes.len() > 65_536 {
        return Err(loc
            .pick("私钥文件过大", "Private key file is too large")
            .to_string());
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        loc.pick(
            "文件不是有效的文本格式私钥",
            "File is not a valid text private key",
        )
        .to_string()
    })?;
    Ok(Some(text))
}

#[derive(Serialize)]
struct PickedAttachmentFile {
    name: String,
    size_bytes: usize,
    data_b64: String,
}

#[tauri::command]
async fn pick_attachment_file(
    app: tauri::AppHandle,
) -> Result<Option<PickedAttachmentFile>, String> {
    let _ = &app;
    let loc = current_locale();
    let title = loc.pick("选择要导入的附件文件", "Choose Attachment File");
    let chosen: Option<String> = {
        #[cfg(target_os = "macos")]
        {
            macos_dialog::pick_open_path(
                &app,
                macos_dialog::OpenPanelOptions {
                    title: title.to_string(),
                    message: None,
                    prompt: None,
                    choose_files: true,
                    choose_directories: false,
                    show_hidden: false,
                    initial_dir: None,
                },
            )
            .await?
        }
        #[cfg(target_os = "windows")]
        {
            let _ = title;
            let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'All (*.*)|*.*'; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }";
            let out = Command::new("powershell")
                .args(["-NoProfile", "-Command", script])
                .output()
                .map_err(|e| e.to_string())?;
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!s.is_empty()).then_some(s)
        }
        #[cfg(target_os = "linux")]
        {
            let title_arg = format!("--title={title}");
            let out = Command::new("zenity")
                .args(["--file-selection", &title_arg])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                None
            } else {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                (!s.is_empty()).then_some(s)
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = title;
            None
        }
    };
    let Some(path_str) = chosen else {
        return Ok(None);
    };
    let path = PathBuf::from(&path_str);
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    if bytes.len() > 50 * 1024 * 1024 {
        return Err(loc
            .pick("附件文件超过 50 MB 上限", "Attachment exceeds 50 MB limit")
            .to_string());
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("attachment.bin")
        .to_string();
    Ok(Some(PickedAttachmentFile {
        name,
        size_bytes: bytes.len(),
        data_b64: B64.encode(&bytes),
    }))
}

#[tauri::command]
async fn save_attachment_file(
    app: tauri::AppHandle,
    suggested_name: String,
    data_b64: String,
) -> Result<Option<String>, String> {
    let _ = &app;
    let loc = current_locale();
    let title = loc.pick("保存附件", "Save Attachment");
    let clean_name = Path::new(&suggested_name)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("attachment.bin")
        .replace(['"', '\''], "");
    let bytes = B64
        .decode(data_b64.trim())
        .map_err(|e| format!("invalid base64: {e}"))?;
    let dest: Option<String> = {
        #[cfg(target_os = "macos")]
        {
            macos_dialog::pick_save_path(
                &app,
                macos_dialog::SavePanelOptions {
                    title: title.to_string(),
                    message: None,
                    default_name: clean_name.clone(),
                    initial_dir: None,
                },
            )
            .await?
        }
        #[cfg(target_os = "windows")]
        {
            let _ = title;
            let script = format!(
                "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.SaveFileDialog; $d.FileName = '{clean_name}'; if ($d.ShowDialog() -eq 'OK') {{ Write-Output $d.FileName }}"
            );
            let out = Command::new("powershell")
                .args(["-NoProfile", "-Command", &script])
                .output()
                .map_err(|e| e.to_string())?;
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!s.is_empty()).then_some(s)
        }
        #[cfg(target_os = "linux")]
        {
            let title_arg = format!("--title={title}");
            let name_arg = format!("--filename={clean_name}");
            let out = Command::new("zenity")
                .args(["--file-selection", "--save", &name_arg, &title_arg])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                None
            } else {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                (!s.is_empty()).then_some(s)
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (title, clean_name);
            None
        }
    };
    let Some(dest_str) = dest else {
        return Ok(None);
    };
    fs::write(&dest_str, &bytes).map_err(|e| e.to_string())?;
    Ok(Some(dest_str))
}

#[cfg(target_os = "macos")]
fn build_macos_tray_template_icon(locked: bool) -> tauri::image::Image<'static> {
    let size: u32 = 44;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let samples: u32 = 8;
    let inv_total = 1.0f32 / (samples * samples) as f32;

    for py in 0..size {
        for px in 0..size {
            let mut hits = 0u32;
            for sy in 0..samples {
                for sx in 0..samples {
                    let x = (px as f32 + (sx as f32 + 0.5) / samples as f32) * 0.5;
                    let y = (py as f32 + (sy as f32 + 0.5) / samples as f32) * 0.5;

                    let dx = (x - 11.0).abs();
                    let shackle_sdf = if locked {
                        if y <= 7.75 {
                            (dx.hypot(y - 7.75) - 3.5).abs() - 1.15
                        } else {
                            (dx - 3.5).hypot((y - 11.0).max(0.0)) - 1.15
                        }
                    } else {
                        let cy = 6.2f32;
                        if y <= cy {
                            (dx.hypot(y - cy) - 3.5).abs() - 1.15
                        } else {
                            let left_leg = (x - 7.5).hypot((y - 11.0).max(0.0)) - 1.15;
                            let right_cap = (x - 14.5).hypot(y - cy) - 1.15;
                            left_leg.min(right_cap)
                        }
                    };

                    let qx = dx - 4.0;
                    let qy = (y - 14.3).abs() - 2.7;
                    let body_sdf = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - 2.2;

                    let hole_head = dx.hypot(y - 13.4) - 1.35;
                    let hole_stem = dx.hypot((y - 13.4).clamp(0.0, 2.9) - (y - 13.4)) - 0.62;
                    let hole_sdf = hole_head.min(hole_stem);

                    if shackle_sdf.min(body_sdf) <= 0.0 && hole_sdf > 0.0 {
                        hits += 1;
                    }
                }
            }
            let alpha = (hits as f32 * inv_total * 255.0).round().clamp(0.0, 255.0) as u8;
            let idx = ((py * size + px) * 4) as usize;
            rgba[idx + 3] = alpha;
        }
    }

    tauri::image::Image::new_owned(rgba, size, size)
}

fn tray_tooltip_text(loc: AppLocale, locked: bool) -> &'static str {
    if locked {
        loc.pick("WirePass · 已锁定", "WirePass · Locked")
    } else {
        loc.pick("WirePass · 已解锁", "WirePass · Unlocked")
    }
}

fn update_tray_lock_icon(app: &tauri::AppHandle, locked: bool) {
    let Some(tray) = app.tray_by_id("wirepass-tray") else {
        return;
    };
    #[cfg(target_os = "macos")]
    {
        let _ = tray.set_icon_templated(Some(build_macos_tray_template_icon(locked)));
    }
    let _ = tray.set_tooltip(Some(tray_tooltip_text(current_locale(), locked)));
}

#[tauri::command]
fn sync_tray_lock_state(app: tauri::AppHandle, locked: bool) {
    update_tray_lock_icon(&app, locked);
}

#[tauri::command]
async fn check_app_update() -> Result<UpdateCheckResult, String> {
    check_for_update(env!("CARGO_PKG_VERSION"))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    validate_download_url(&url, false).map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&url)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("cmd")
            .args(["/C", "start", "", &url])
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open")
            .arg(&url)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = url;
        Err("unsupported platform".to_string())
    }
}

#[cfg(target_os = "macos")]
fn find_current_macos_app_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mut cur = exe.as_path();
    while let Some(parent) = cur.parent() {
        if parent
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            return Some(parent.to_path_buf());
        }
        cur = parent;
    }
    None
}

#[cfg(target_os = "macos")]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn emit_update_progress(app: &tauri::AppHandle, progress: &UpdateDownloadProgress) {
    let Ok(payload) = serde_json::to_string(progress) else {
        return;
    };
    let Some(win) = app.get_webview_window("main") else {
        return;
    };
    let js = format!(
        "window.dispatchEvent(new CustomEvent('wirepass-update-progress',{{detail:{payload}}}));"
    );
    let _ = win.eval(&js);
}

#[tauri::command]
fn cancel_app_update(state: tauri::State<'_, ManagedDesktopState>) -> bool {
    if let Ok(guard) = state.holder.lock() {
        if let Some(flag) = guard.update_cancel.as_ref() {
            flag.store(true, Ordering::Release);
            return true;
        }
    }
    false
}

#[tauri::command]
async fn install_app_update(
    app: tauri::AppHandle,
    state: tauri::State<'_, ManagedDesktopState>,
    download_url: String,
    asset_name: Option<String>,
    expected_sha256: Option<String>,
) -> Result<String, String> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut guard = state
            .holder
            .lock()
            .map_err(|_| "state lock poisoned".to_string())?;
        if let Some(prev) = guard.update_cancel.as_ref() {
            if !prev.load(Ordering::Acquire) {
                return Err(current_locale()
                    .pick("已有更新任务正在进行", "An update is already in progress")
                    .to_string());
            }
        }
        guard.update_cancel = Some(Arc::clone(&cancel_flag));
    }

    let file_name = asset_name
        .as_deref()
        .and_then(|n| Path::new(n).file_name())
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("WirePass-update.bin")
        .to_string();
    let update_dir = std::env::temp_dir().join("wire-pass-update");
    let dest_path = update_dir.join(&file_name);

    let progress_app = app.clone();
    let dl_res = download_and_verify_update_with_progress(
        &download_url,
        expected_sha256.as_deref(),
        &dest_path,
        false,
        &cancel_flag,
        move |p| {
            emit_update_progress(&progress_app, &p);
        },
    )
    .await;

    if let Ok(mut guard) = state.holder.lock() {
        if guard
            .update_cancel
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, &cancel_flag))
        {
            guard.update_cancel = None;
        }
    }

    match dl_res {
        Ok(_) => {}
        Err(SyncError::Cancelled) => {
            emit_update_progress(
                &app,
                &UpdateDownloadProgress {
                    stage: "cancelled".to_string(),
                    downloaded_bytes: 0,
                    total_bytes: None,
                    percent: None,
                    speed_bytes_per_sec: 0,
                    message: None,
                },
            );
            return Err("update_cancelled".to_string());
        }
        Err(err) => {
            let msg = err.to_string();
            emit_update_progress(
                &app,
                &UpdateDownloadProgress {
                    stage: "error".to_string(),
                    downloaded_bytes: 0,
                    total_bytes: None,
                    percent: None,
                    speed_bytes_per_sec: 0,
                    message: Some(msg.clone()),
                },
            );
            return Err(msg);
        }
    }

    emit_update_progress(
        &app,
        &UpdateDownloadProgress {
            stage: "installing".to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            percent: Some(100),
            speed_bytes_per_sec: 0,
            message: None,
        },
    );

    #[cfg(target_os = "macos")]
    {
        let is_dmg = dest_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("dmg"));
        if is_dmg {
            if let Some(target_app) = find_current_macos_app_bundle() {
                let parent_writable = target_app
                    .parent()
                    .and_then(|p| fs::metadata(p).ok())
                    .is_some_and(|m| !m.permissions().readonly());
                if parent_writable {
                    let update_dir_bg = update_dir.clone();
                    let dest_path_bg = dest_path.clone();
                    let staged_res =
                        tokio::task::spawn_blocking(move || -> Result<Option<PathBuf>, String> {
                            let mount_point = update_dir_bg.join("mnt");
                            let _ = Command::new("hdiutil")
                                .args([
                                    "detach",
                                    "-force",
                                    "-quiet",
                                    &mount_point.to_string_lossy(),
                                ])
                                .status();
                            let _ = fs::create_dir_all(&mount_point);
                            let attach = Command::new("hdiutil")
                                .args([
                                    "attach",
                                    "-nobrowse",
                                    "-readonly",
                                    "-noverify",
                                    "-mountpoint",
                                    &mount_point.to_string_lossy(),
                                    &dest_path_bg.to_string_lossy(),
                                ])
                                .output()
                                .map_err(|e| e.to_string())?;
                            let mounted_app = mount_point.join("WirePass.app");
                            if attach.status.success() && mounted_app.is_dir() {
                                let staged_app = update_dir_bg.join("WirePass.new.app");
                                let _ = fs::remove_dir_all(&staged_app);
                                let copied = Command::new("ditto")
                                    .args([
                                        mounted_app.to_string_lossy().as_ref(),
                                        staged_app.to_string_lossy().as_ref(),
                                    ])
                                    .status()
                                    .map(|s| s.success())
                                    .unwrap_or(false);
                                let _ = Command::new("hdiutil")
                                    .args([
                                        "detach",
                                        "-force",
                                        "-quiet",
                                        &mount_point.to_string_lossy(),
                                    ])
                                    .status();
                                if copied {
                                    return Ok(Some(staged_app));
                                }
                            } else {
                                let _ = Command::new("hdiutil")
                                    .args([
                                        "detach",
                                        "-force",
                                        "-quiet",
                                        &mount_point.to_string_lossy(),
                                    ])
                                    .status();
                            }
                            Ok(None)
                        })
                        .await
                        .map_err(|e| e.to_string())??;

                    if let Some(staged_app) = staged_res {
                        let pid = std::process::id();
                        let script_path = update_dir.join("apply-update.sh");
                        let target_q = shell_quote(&target_app.to_string_lossy());
                        let staged_q = shell_quote(&staged_app.to_string_lossy());
                        let dmg_q = shell_quote(&dest_path.to_string_lossy());
                        let script = format!(
                            "#!/bin/sh\nwhile kill -0 {pid} 2>/dev/null; do sleep 0.2; done\nrm -rf {target_q}\nmv {staged_q} {target_q}\nxattr -dr com.apple.quarantine {target_q} 2>/dev/null || true\nrm -f {dmg_q}\nopen -n {target_q}\n"
                        );
                        fs::write(&script_path, script).map_err(|e| e.to_string())?;
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700));
                        emit_update_progress(
                            &app,
                            &UpdateDownloadProgress {
                                stage: "done".to_string(),
                                downloaded_bytes: 0,
                                total_bytes: None,
                                percent: Some(100),
                                speed_bytes_per_sec: 0,
                                message: None,
                            },
                        );
                        lock_embedded_daemon_async(&app, "app_update").await;
                        Command::new("/bin/sh")
                            .arg(&script_path)
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn()
                            .map_err(|e| format!("failed to launch updater script: {e}"))?;
                        let exit_app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            exit_app.exit(0);
                        });
                        return Ok(current_locale()
                            .pick(
                                "正在替换并重启 WirePass",
                                "Replacing and restarting WirePass",
                            )
                            .to_string());
                    }
                }
            }
        }
        emit_update_progress(
            &app,
            &UpdateDownloadProgress {
                stage: "done".to_string(),
                downloaded_bytes: 0,
                total_bytes: None,
                percent: Some(100),
                speed_bytes_per_sec: 0,
                message: None,
            },
        );
        let _ = Command::new("open").arg(&dest_path).spawn();
        Ok(current_locale()
            .pick(
                "已完成下载校验，请安装打开的镜像",
                "Verified download. Install from the opened image.",
            )
            .to_string())
    }

    #[cfg(target_os = "windows")]
    {
        lock_embedded_daemon_async(&app, "app_update").await;
        Command::new("cmd")
            .args(["/C", "start", "", &dest_path.to_string_lossy()])
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(current_locale()
            .pick("已启动新版安装程序", "Launched updated installer")
            .to_string())
    }

    #[cfg(target_os = "linux")]
    {
        let _ = app;
        if let Some(parent) = dest_path.parent() {
            let _ = Command::new("xdg-open").arg(parent).spawn();
        }
        let path_str = dest_path.display();
        Ok(current_locale()
            .pick(
                &format!("已下载并校验：{path_str}"),
                &format!("Downloaded and verified: {path_str}"),
            )
            .to_string())
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = app;
        let path_str = dest_path.display();
        Ok(current_locale()
            .pick(
                &format!("已下载：{path_str}"),
                &format!("Downloaded: {path_str}"),
            )
            .to_string())
    }
}

fn build_app_menu(
    app: &tauri::AppHandle,
    settings: &DesktopSettings,
) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let loc = locale_for_pref(&settings.language);
    let open_settings = MenuItemBuilder::with_id("open-settings", loc.pick("设置…", "Settings…"))
        .accelerator("CmdOrCtrl+,")
        .build(app)?;
    let mut qp_builder =
        MenuItemBuilder::with_id("quick-pick", loc.pick("快速搜索复制", "Quick Pick"));
    if !settings.quick_pick_shortcut.trim().is_empty() {
        qp_builder = qp_builder.accelerator(settings.quick_pick_shortcut.trim());
    }
    let open_quick_pick = qp_builder.build(app)?;

    let mut new_builder =
        MenuItemBuilder::with_id("new-entry", loc.pick("新建密码条目", "New Entry"));
    if !settings.new_entry_shortcut.trim().is_empty() {
        new_builder = new_builder.accelerator(settings.new_entry_shortcut.trim());
    }
    let new_entry = new_builder.build(app)?;

    let mut lock_builder =
        MenuItemBuilder::with_id("lock-vault-all", loc.pick("锁定全部", "Lock All"));
    if !settings.lock_shortcut.trim().is_empty() {
        lock_builder = lock_builder.accelerator(settings.lock_shortcut.trim());
    }
    let lock_all = lock_builder.build(app)?;
    let lock_db_only = MenuItemBuilder::with_id(
        "lock-vault-keep-ssh",
        loc.pick("仅锁数据库", "Lock Vault Only"),
    )
    .build(app)?;

    let open_generator = MenuItemBuilder::with_id(
        "open-password-generator",
        loc.pick("密码生成器…", "Password Generator…"),
    )
    .accelerator("CmdOrCtrl+Shift+G")
    .build(app)?;
    let close_window =
        MenuItemBuilder::with_id("close-window", loc.pick("关闭窗口", "Close Window"))
            .accelerator("CmdOrCtrl+W")
            .build(app)?;

    let app_submenu = SubmenuBuilder::new(app, "WirePass")
        .item(&open_settings)
        .item(&open_generator)
        .separator()
        .item(&open_quick_pick)
        .item(&new_entry)
        .item(&lock_all)
        .item(&lock_db_only)
        .separator()
        .item(&close_window)
        .item(&PredefinedMenuItem::hide(
            app,
            Some(loc.pick("隐藏 WirePass", "Hide WirePass")),
        )?)
        .item(&PredefinedMenuItem::quit(
            app,
            Some(loc.pick("退出 WirePass", "Quit WirePass")),
        )?)
        .build()?;

    let edit_submenu = SubmenuBuilder::new(app, loc.pick("编辑", "Edit"))
        .item(&PredefinedMenuItem::undo(
            app,
            Some(loc.pick("撤销", "Undo")),
        )?)
        .item(&PredefinedMenuItem::redo(
            app,
            Some(loc.pick("重做", "Redo")),
        )?)
        .separator()
        .item(&PredefinedMenuItem::cut(
            app,
            Some(loc.pick("剪切", "Cut")),
        )?)
        .item(&PredefinedMenuItem::copy(
            app,
            Some(loc.pick("拷贝", "Copy")),
        )?)
        .item(&PredefinedMenuItem::paste(
            app,
            Some(loc.pick("粘贴", "Paste")),
        )?)
        .item(&PredefinedMenuItem::select_all(
            app,
            Some(loc.pick("全选", "Select All")),
        )?)
        .build()?;

    let entry_copy_password =
        MenuItemBuilder::with_id("entry-copy-password", loc.pick("复制密码", "Copy Password"))
            .build(app)?;
    let entry_copy_username =
        MenuItemBuilder::with_id("entry-copy-username", loc.pick("复制账号", "Copy Username"))
            .accelerator("CmdOrCtrl+B")
            .build(app)?;
    let entry_copy_totp =
        MenuItemBuilder::with_id("entry-copy-totp", loc.pick("复制验证码", "Copy TOTP"))
            .accelerator("CmdOrCtrl+T")
            .build(app)?;
    let entry_copy_url =
        MenuItemBuilder::with_id("entry-copy-url", loc.pick("复制网址", "Copy URL"))
            .accelerator("CmdOrCtrl+U")
            .build(app)?;
    let entry_open_url =
        MenuItemBuilder::with_id("entry-open-url", loc.pick("打开网址", "Open URL"))
            .accelerator("CmdOrCtrl+Shift+U")
            .build(app)?;
    let entry_edit = MenuItemBuilder::with_id("entry-edit", loc.pick("编辑条目", "Edit Entry"))
        .accelerator("CmdOrCtrl+E")
        .build(app)?;
    let entry_clone = MenuItemBuilder::with_id("entry-clone", loc.pick("克隆条目", "Clone Entry"))
        .accelerator("CmdOrCtrl+D")
        .build(app)?;

    let entry_submenu = SubmenuBuilder::new(app, loc.pick("条目", "Entry"))
        .item(&entry_copy_password)
        .item(&entry_copy_username)
        .item(&entry_copy_totp)
        .item(&entry_copy_url)
        .item(&entry_open_url)
        .separator()
        .item(&entry_edit)
        .item(&entry_clone)
        .build()?;

    MenuBuilder::new(app)
        .item(&app_submenu)
        .item(&edit_submenu)
        .item(&entry_submenu)
        .build()
}

fn build_tray_menu(
    app: &tauri::AppHandle,
    loc: AppLocale,
) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let show_item =
        MenuItemBuilder::with_id("tray-show", loc.pick("打开 WirePass", "Open WirePass"))
            .build(app)?;
    let quick_item =
        MenuItemBuilder::with_id("tray-quick-pick", loc.pick("快速搜索复制", "Quick Pick"))
            .build(app)?;
    let lock_item =
        MenuItemBuilder::with_id("tray-lock-all", loc.pick("锁定全部", "Lock All")).build(app)?;
    let lock_keep_ssh_item = MenuItemBuilder::with_id(
        "tray-lock-keep-ssh",
        loc.pick("仅锁数据库", "Lock Vault Only"),
    )
    .build(app)?;
    let clear_ssh_item = MenuItemBuilder::with_id(
        "tray-ssh-clear",
        loc.pick("清理 SSH 密钥", "Clear SSH Keys"),
    )
    .build(app)?;
    let backup_item =
        MenuItemBuilder::with_id("tray-backup", loc.pick("立即多云备份", "Back Up Now"))
            .build(app)?;
    let settings_item =
        MenuItemBuilder::with_id("tray-settings", loc.pick("设置…", "Settings…")).build(app)?;
    let quit_item =
        MenuItemBuilder::with_id("tray-quit", loc.pick("退出 WirePass", "Quit WirePass"))
            .build(app)?;

    MenuBuilder::new(app)
        .item(&show_item)
        .item(&quick_item)
        .item(&lock_item)
        .item(&lock_keep_ssh_item)
        .item(&clear_ssh_item)
        .separator()
        .item(&backup_item)
        .item(&settings_item)
        .separator()
        .item(&quit_item)
        .build()
}

fn refresh_tray_locale(
    app: &tauri::AppHandle,
    state: &tauri::State<'_, ManagedDesktopState>,
    language_pref: &str,
) {
    let loc = locale_for_pref(language_pref);
    let Some(tray) = app.tray_by_id("wirepass-tray") else {
        return;
    };
    if let Ok(menu) = build_tray_menu(app, loc) {
        let _ = tray.set_menu(Some(menu));
    }
    let locked = state
        .holder
        .lock()
        .ok()
        .and_then(|guard| guard.daemon.clone())
        .and_then(|daemon| daemon.try_lock().ok().map(|d| d.is_locked()))
        .unwrap_or(true);
    let _ = tray.set_tooltip(Some(tray_tooltip_text(loc, locked)));
}

fn setup_tray(app: &tauri::AppHandle) -> tauri::Result<()> {
    let loc = current_locale();
    let tray_menu = build_tray_menu(app, loc)?;

    let mut builder = TrayIconBuilder::with_id("wirepass-tray")
        .menu(&tray_menu)
        .tooltip(tray_tooltip_text(loc, true))
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray-show" => {
                clear_pending_browser_unlock(app);
                focus_main_window(app);
            }
            "tray-quick-pick" => {
                clear_pending_browser_unlock(app);
                dispatch_window_event(app, "wirepass-summon", true);
            }
            "tray-lock-all" => {
                clear_pending_browser_unlock(app);
                lock_embedded_daemon_with_options(app, "tray_lock_all", Some(true));
            }
            "tray-lock-keep-ssh" => {
                clear_pending_browser_unlock(app);
                lock_embedded_daemon_with_options(app, "tray_lock_keep_ssh", Some(false));
            }
            "tray-ssh-clear" => clear_embedded_daemon_ssh_keys(app),
            "tray-backup" => run_embedded_daemon_backup(app),
            "tray-settings" => {
                clear_pending_browser_unlock(app);
                dispatch_window_event(app, "wirepass-open-settings", true);
            }
            "tray-quit" => {
                clear_pending_browser_unlock(app);
                lock_embedded_daemon_sync(app, "tray_quit");
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                clear_pending_browser_unlock(tray.app_handle());
                focus_main_window(tray.app_handle());
            }
        });

    #[cfg(target_os = "macos")]
    {
        builder = builder.icon_templated(build_macos_tray_template_icon(true));
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(icon) = app.default_window_icon() {
            builder = builder.icon(icon.clone());
        }
    }
    builder.build(app)?;
    Ok(())
}

fn should_run_cli_mode() -> bool {
    let args: Vec<String> = std::env::args().collect();
    if let Some(arg0) = args.first() {
        let bin_name = Path::new(arg0)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if bin_name.eq_ignore_ascii_case("wirepass") {
            return true;
        }
    }
    let Some(first) = args.get(1) else {
        return false;
    };
    !first.starts_with("-psn_")
}

fn main() {
    if should_run_cli_mode() {
        let cli = parse_cli();
        let Ok(rt) = tokio::runtime::Runtime::new() else {
            eprintln!("wirepass error: failed to initialize runtime");
            std::process::exit(1);
        };
        if let Err(err) = rt.block_on(run_cli(cli)) {
            eprintln!("wirepass error: {err}");
            std::process::exit(1);
        }
        return;
    }

    let _ = harden_process();

    let app = tauri::Builder::default()
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state == ShortcutState::Pressed {
                        clear_pending_browser_unlock(app);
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
            sync_installed_unpacked_extensions(handle);
            if let Err(err) = apply_global_shortcut(handle, &prefs.settings.global_summon_shortcut)
            {
                if let Ok(mut guard) = handle.state::<ManagedDesktopState>().holder.lock() {
                    guard.shortcut_conflict = Some(err);
                }
            }
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.set_content_protected(prefs.settings.prevent_screen_capture);
                if prefs.settings.start_minimized {
                    let _ = win.hide();
                }
            }
            spawn_security_watcher(handle.clone());
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                clear_pending_browser_unlock(window.app_handle());
                let prefs = load_prefs();
                if prefs.settings.minimize_to_tray_on_close {
                    api.prevent_close();
                    let _ = window.hide();
                    if prefs.settings.lock_on_minimize {
                        lock_embedded_daemon(window.app_handle(), "window_hidden");
                    }
                }
            }
            WindowEvent::Focused(true) => {
                if let Some(win) = window.app_handle().get_webview_window("main") {
                    let _ = win
                        .eval("window.dispatchEvent(new CustomEvent('wirepass-window-focused'));");
                }
            }
            _ => {}
        })
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open-settings" => {
                clear_pending_browser_unlock(app);
                dispatch_window_event(app, "wirepass-open-settings", true);
            }
            "open-password-generator" => {
                clear_pending_browser_unlock(app);
                dispatch_window_event(app, "wirepass-open-generator", true);
            }
            "close-window" => {
                handle_window_close_action(app);
            }
            "quick-pick" => {
                clear_pending_browser_unlock(app);
                dispatch_window_event(app, "wirepass-quick-pick", true);
            }
            "new-entry" => {
                clear_pending_browser_unlock(app);
                dispatch_window_event(app, "wirepass-new-entry", true);
            }
            "lock-vault-all" => {
                lock_embedded_daemon_with_options(app, "menu_lock_all", Some(true));
            }
            "lock-vault-keep-ssh" => {
                lock_embedded_daemon_with_options(app, "menu_lock_keep_ssh", Some(false));
            }
            "entry-copy-password" => {
                dispatch_window_event(app, "wirepass-entry-copy-password", false);
            }
            "entry-copy-username" => {
                dispatch_window_event(app, "wirepass-entry-copy-username", false);
            }
            "entry-copy-totp" => {
                dispatch_window_event(app, "wirepass-entry-copy-totp", false);
            }
            "entry-copy-url" => {
                dispatch_window_event(app, "wirepass-entry-copy-url", false);
            }
            "entry-open-url" => {
                dispatch_window_event(app, "wirepass-entry-open-url", false);
            }
            "entry-edit" => {
                dispatch_window_event(app, "wirepass-entry-edit", false);
            }
            "entry-clone" => {
                dispatch_window_event(app, "wirepass-entry-clone", false);
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap_desktop,
            discover_cloud_kdbx_files,
            create_and_start_kdbx,
            open_and_start_kdbx,
            reauthorize_vault_access,
            open_macos_privacy_settings,
            generate_local_keyfile,
            get_desktop_settings,
            save_sync_target_pref,
            save_backup_config_pref,
            pick_backup_folder,
            mount_network_share,
            save_desktop_settings,
            get_browser_integrations,
            set_browser_integration,
            install_browser_extension,
            open_folder_in_file_manager,
            open_browser_extensions_page,
            get_cli_and_skill_status,
            install_cli_to_path,
            uninstall_cli,
            install_ai_skill,
            pick_kdbx_file,
            save_kdbx_file,
            pick_keyfile,
            pick_ssh_key_file,
            pick_attachment_file,
            save_attachment_file,
            sync_tray_lock_state,
            hide_or_close_window,
            check_app_update,
            install_app_update,
            cancel_app_update,
            open_external_url
        ])
        .build(tauri::generate_context!());

    if let Ok(built) = app {
        built.run(|handle, event| match event {
            tauri::RunEvent::Exit => {
                lock_embedded_daemon_sync(handle, "app_exit");
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => {
                clear_pending_browser_unlock(handle);
                focus_main_window(handle);
            }
            _ => {}
        });
    }
}
