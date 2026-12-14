#[allow(unsafe_code)]
pub fn apply_process_hardening() -> bool {
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        rc == 0
    }
    #[cfg(target_os = "macos")]
    {
        const PT_DENY_ATTACH: libc::c_int = 31;
        let rc = unsafe { libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        rc == 0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        true
    }
}
