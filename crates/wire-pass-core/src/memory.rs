use std::alloc::{GlobalAlloc, Layout, System};
use zeroize::Zeroize;

pub struct ZeroingSystemAlloc;

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for ZeroingSystemAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !ptr.is_null() && layout.size() > 0 {
            let slice = unsafe { std::slice::from_raw_parts_mut(ptr, layout.size()) };
            slice.zeroize();
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ptr.is_null() {
            return unsafe {
                System.alloc(Layout::from_size_align_unchecked(new_size, layout.align()))
            };
        }
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let new_ptr = unsafe { System.alloc(new_layout) };
        if !new_ptr.is_null() {
            let copy_len = layout.size().min(new_size);
            if copy_len > 0 {
                unsafe { std::ptr::copy_nonoverlapping(ptr, new_ptr, copy_len) };
            }
            unsafe { self.dealloc(ptr, layout) };
        }
        new_ptr
    }
}

#[allow(unsafe_code)]
pub fn mlock_slice(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::mlock(data.as_ptr().cast::<libc::c_void>(), data.len()) };
        rc == 0
    }
    #[cfg(not(unix))]
    {
        let _ = data;
        false
    }
}

#[allow(unsafe_code)]
pub fn munlock_slice(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::munlock(data.as_ptr().cast::<libc::c_void>(), data.len()) };
        rc == 0
    }
    #[cfg(not(unix))]
    {
        let _ = data;
        false
    }
}

#[allow(unsafe_code)]
pub fn harden_process() -> bool {
    #[cfg(target_os = "linux")]
    {
        let dump_rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let rlim_rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) };
        dump_rc == 0 && rlim_rc == 0
    }
    #[cfg(target_os = "macos")]
    {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let rlim_rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) };
        if cfg!(debug_assertions) {
            return rlim_rc == 0;
        }
        const PT_DENY_ATTACH: libc::c_int = 31;
        let ptr_rc = unsafe { libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        rlim_rc == 0 && ptr_rc == 0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        true
    }
}
