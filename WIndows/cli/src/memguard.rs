//! Keeping secrets in RAM. In privacy mode the whole process is locked into
//! memory when the system allows enough locked memory for it; otherwise (and
//! in the other modes) the secrets are locked one by one: keys, password,
//! locator, the decrypted database. Locked memory is never written to swap or
//! the page file. In privacy mode the process also leaves no core dump and
//! cannot be inspected by other processes of the same user (Linux). Best
//! effort: a lock the system refuses is reported once.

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

/// What MistARCs may lock at most beyond its transfer buffers (program,
/// plugin compiler, catalog).
#[cfg(unix)]
const OVERHEAD: u64 = 512 * 1024 * 1024;

/// How the process is protected (for the note in privacy mode).
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum Locked {
    /// every page, now and later (`mlockall`)
    Everything,
    /// only the secrets; the system allows this much locked memory
    SecretsOnly { limit: u64 },
}

/// Privacy mode: locks every page of the process, now and later, if the
/// system allows enough locked memory for the transfer buffers (`budget`)
/// and the rest; otherwise the secrets stay locked one by one.
// rlim_t is not 64 bits wide on every Unix
#[allow(clippy::unnecessary_cast)]
pub(crate) fn lock_everything_if_allowed(budget: usize) -> Locked {
    #[cfg(unix)]
    {
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: reads this process's limit into a local struct.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut r) } != 0 {
            return Locked::SecretsOnly { limit: 0 };
        }
        let enough = r.rlim_cur == libc::RLIM_INFINITY || r.rlim_cur as u64 >= budget as u64 + OVERHEAD;
        // SAFETY: mlockall only pins this process's own pages.
        if enough && unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } == 0 {
            return Locked::Everything;
        }
        Locked::SecretsOnly { limit: if r.rlim_cur == libc::RLIM_INFINITY { u64::MAX } else { r.rlim_cur as u64 } }
    }
    #[cfg(not(unix))]
    {
        let _ = budget;
        Locked::SecretsOnly { limit: 0 }
    }
}

/// Whether the system swaps to a disk (Linux: a swap partition or file that
/// is not compressed RAM like zram).
pub(crate) fn swaps_to_disk() -> bool {
    std::fs::read_to_string("/proc/swaps").is_ok_and(|t| swaps_to_disk_in(&t))
}

fn swaps_to_disk_in(swaps: &str) -> bool {
    swaps.lines().skip(1).filter_map(|l| l.split_whitespace().next()).any(|dev| !dev.starts_with("/dev/zram"))
}

/// A worker's arena: locks `len` bytes without the note about keys (the
/// main process reports an arena that is not locked). On Windows the
/// process's minimum working set is raised first: Windows locks only that
/// many pages.
pub(crate) fn lock_arena(ptr: *const u8, len: usize) -> bool {
    #[cfg(windows)]
    // SAFETY: only this process's working set limits change.
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize};
        let (mut min, mut max) = (0usize, 0usize);
        if GetProcessWorkingSetSize(GetCurrentProcess(), &mut min, &mut max) != 0 {
            let want = min + len + 1024 * 1024;
            SetProcessWorkingSetSize(GetCurrentProcess(), want, max.max(want + 1024 * 1024));
        }
    }
    if len == 0 {
        return true;
    }
    #[cfg(unix)]
    // SAFETY: mlock only pins pages that belong to this process.
    let ok = unsafe { libc::mlock(ptr.cast(), len) == 0 };
    #[cfg(windows)]
    // SAFETY: VirtualLock only pins pages that belong to this process.
    let ok = unsafe { windows_sys::Win32::System::Memory::VirtualLock(ptr as _, len) != 0 };
    #[cfg(not(any(unix, windows)))]
    let ok = false;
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
    fn a_worker_arena_is_locked_into_ram() {
        let arena = vec![0u8; 6 * 1024 * 1024];
        // within the usual limits: 8 MB locked memory (Linux), the raised
        // working set (Windows)
        assert!(lock_arena(arena.as_ptr(), arena.len()));
    }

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
    fn disk_swap_is_told_from_compressed_ram() {
        let header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
        assert!(!swaps_to_disk_in(header), "no swap at all");
        assert!(!swaps_to_disk_in(&format!("{header}/dev/zram0  partition\t4015924\t274432\t100\n")), "Tails: compressed RAM only");
        assert!(swaps_to_disk_in(&format!("{header}/dev/sda2  partition\t8388604\t0\t-2\n")));
        assert!(swaps_to_disk_in(&format!("{header}/swap.img  file\t2097148\t0\t-2\n")));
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
