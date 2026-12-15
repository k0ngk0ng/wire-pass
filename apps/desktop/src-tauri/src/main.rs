#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::fs;

#[derive(Serialize)]
struct LocalDaemonConfig {
    daemon_url: String,
    token: String,
}

#[tauri::command]
fn read_local_daemon_config() -> Result<LocalDaemonConfig, String> {
    let token_path = dirs::runtime_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join("wire-pass")
        .join("daemon.token");
    let token = fs::read_to_string(&token_path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("unable to read {}: {e}", token_path.display()))?;
    Ok(LocalDaemonConfig {
        daemon_url: "http://127.0.0.1:47891".to_string(),
        token,
    })
}

fn main() {
    let _ = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![read_local_daemon_config])
        .run(tauri::generate_context!());
}
