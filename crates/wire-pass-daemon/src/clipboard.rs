use crate::error::DaemonError;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

pub fn copy_concealed_with_auto_clear(
    secret: &str,
    clear_after_secs: u64,
) -> Result<(), DaemonError> {
    write_clipboard_text(secret)?;
    let expected = secret.to_string();
    let delay = clear_after_secs.clamp(5, 120);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        if read_clipboard_text().ok().as_deref() == Some(expected.as_str()) {
            let _ = write_clipboard_text("");
        }
    });
    Ok(())
}

fn write_clipboard_text(text: &str) -> Result<(), DaemonError> {
    #[cfg(target_os = "macos")]
    let mut child = Command::new("pbcopy")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| DaemonError::ExecFailed(format!("pbcopy failed: {e}")))?;

    #[cfg(target_os = "windows")]
    let mut child = Command::new("cmd")
        .args(["/C", "clip"])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| DaemonError::ExecFailed(format!("clip failed: {e}")))?;

    #[cfg(target_os = "linux")]
    let mut child = Command::new("xclip")
        .args(["-selection", "clipboard"])
        .stdin(Stdio::piped())
        .spawn()
        .or_else(|_| Command::new("wl-copy").stdin(Stdio::piped()).spawn())
        .map_err(|e| DaemonError::ExecFailed(format!("clipboard tool unavailable: {e}")))?;

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    return Err(DaemonError::ExecFailed(
        "unsupported clipboard platform".to_string(),
    ));

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| DaemonError::ExecFailed(format!("clipboard write failed: {e}")))?;
        }
        let _ = child.wait();
        Ok(())
    }
}

fn read_clipboard_text() -> Result<String, DaemonError> {
    #[cfg(target_os = "macos")]
    let out = Command::new("pbpaste")
        .output()
        .map_err(|e| DaemonError::ExecFailed(e.to_string()))?;

    #[cfg(target_os = "windows")]
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", "Get-Clipboard"])
        .output()
        .map_err(|e| DaemonError::ExecFailed(e.to_string()))?;

    #[cfg(target_os = "linux")]
    let out = Command::new("xclip")
        .args(["-o", "-selection", "clipboard"])
        .output()
        .or_else(|_| Command::new("wl-paste").output())
        .map_err(|e| DaemonError::ExecFailed(e.to_string()))?;

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    return Err(DaemonError::ExecFailed("unsupported platform".to_string()));

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
