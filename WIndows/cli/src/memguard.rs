//! Keeping secrets in RAM: the keys and the password are locked into memory
//! (never written to swap or the page file), and in privacy mode the process
//! leaves no core dump and cannot be inspected by other processes of the same
//! user (Linux). Best effort: a lock the system refuses (its limit for locked
//! memory) is reported once, and the program carries on.

use std::sync::atomic::{AtomicBool, Ordering};

static WARNED: AtomicBool = AtomicBool::new(false);

/// Locks the memory a value lies in; false if the system refused.
pub(crate) fn lock<T: ?Sized>(value: &T) -> bool {
    let (ptr, len) = (value as *const T as *const u8, std::mem::size_of_val(value));
    lock_bytes(ptr, len)
}

/// Locks `len` bytes at `ptr` (the system rounds to whole pages).
pub(crate) fn lock_bytes(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    #[cfg(unix)]
    // SAFETY: mlock only pins pages that belong to this process; it reads nothing.
    let ok = unsafe { libc::mlock(ptr.cast(), len) == 0 };
    #[cfg(windows)]
    // SAFETY: VirtualLock only pins pages that belong to this process.
    let ok = unsafe { windows_sys::Win32::System::Memory::VirtualLock(ptr as _, len) != 0 };
    #[cfg(not(any(unix, windows)))]
    let ok = false;
    if !ok && !WARNED.swap(true, Ordering::Relaxed) {
        eprintln!("note: the keys could not be locked into RAM (the system's limit for locked memory); they may reach swap");
    }
    ok
}

/// Privacy mode: no core dump with secrets in it, and (Linux) no inspection
/// by other processes of the same user (ptrace, /proc/<pid>/mem).
pub(crate) fn harden_process() {
    #[cfg(unix)]
    // SAFETY: setrlimit and prctl only change limits and flags of this process.
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_locked_into_ram() {
        let key = Box::new([7u8; 32]);
        assert!(lock(&*key), "a small lock is within every system's limit");
        #[cfg(target_os = "linux")]
        {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let locked: u64 = status.lines().find_map(|l| l.strip_prefix("VmLck:")).and_then(|v| v.split_whitespace().next()).and_then(|v| v.parse().ok()).unwrap();
            assert!(locked > 0, "VmLck shows the locked page");
        }
    }

    #[test]
    fn hardening_turns_core_dumps_off() {
        harden_process();
        #[cfg(unix)]
        {
            let mut r = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
            // SAFETY: reads this process's limit into a local struct.
            unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) };
            assert_eq!(r.rlim_cur, 0);
        }
    }
}
