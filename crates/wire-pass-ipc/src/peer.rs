use crate::error::IpcError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub uid: u32,
    pub pid: Option<u32>,
    pub exe_path: Option<String>,
}

pub fn inspect_current_process_identity() -> PeerIdentity {
    let pid = std::process::id();
    let exe_path = resolve_process_exe(pid);
    PeerIdentity {
        uid: current_uid(),
        pid: Some(pid),
        exe_path,
    }
}

pub fn verify_same_user(peer: &PeerIdentity) -> Result<(), IpcError> {
    let my_uid = current_uid();
    if peer.uid != my_uid {
        return Err(IpcError::PeerRejected(format!(
            "peer uid {} does not match daemon uid {}",
            peer.uid, my_uid
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub fn inspect_unix_peer(stream: &tokio::net::UnixStream) -> Result<PeerIdentity, IpcError> {
    let cred = stream.peer_cred()?;
    let pid = cred.pid().and_then(|p| u32::try_from(p).ok());
    let exe_path = pid.and_then(resolve_process_exe);
    Ok(PeerIdentity {
        uid: cred.uid(),
        pid,
        exe_path,
    })
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn current_uid() -> u32 {
    0
}

#[cfg(target_os = "linux")]
fn resolve_process_exe(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(target_os = "macos")]
fn resolve_process_exe(pid: u32) -> Option<String> {
    std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn resolve_process_exe(_pid: u32) -> Option<String> {
    std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}
