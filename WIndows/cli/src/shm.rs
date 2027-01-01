//! Shared memory between the main process and a worker, for the fragments
//! of a segment: ciphertext only, so it is neither locked nor secret. It
//! spares the copies through the pipe (into the kernel and out again); the
//! pipe still carries the jobs and tells when a side may read.
//!
//! The main process creates a region under a random name, the worker opens it
//! by that name; on Unix the name is removed as soon as the worker has it.

use anyhow::{Result, bail};

/// A mapped region.
pub(crate) struct Region {
    ptr: *mut u8,
    len: usize,
    name: String,
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: the region is plain memory; whoever holds `&mut Region` alone
// reads or writes it (one job at a time per worker).
unsafe impl Send for Region {}
unsafe impl Sync for Region {}

impl Region {
    /// A new region of `len` bytes under a fresh random name.
    pub(crate) fn create(len: usize) -> Result<Self> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        // macOS allows at most 31 characters
        #[cfg(unix)]
        let name = format!("/mstw-{}", &id[..24]);
        #[cfg(windows)]
        let name = format!("Local\\mistarcs-worker-{id}");
        #[cfg(not(any(unix, windows)))]
        let name = id;
        Self::map(name, len, true)
    }

    /// Opens the region the main process made.
    pub(crate) fn open(name: &str, len: usize) -> Result<Self> {
        Self::map(name.to_string(), len, false)
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Removes the name (Unix), once the worker has opened the region: the
    /// memory lives on while it is mapped, nobody else can open it.
    pub(crate) fn unlink(&self) {
        #[cfg(unix)]
        if let Ok(c) = std::ffi::CString::new(self.name.as_str()) {
            // SAFETY: shm_unlink only removes a name.
            unsafe { libc::shm_unlink(c.as_ptr()) };
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: ptr/len describe the mapping, valid until drop.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above; &mut self gives exclusive access in this process.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    #[cfg(unix)]
    fn map(name: String, len: usize, create: bool) -> Result<Self> {
        let c = std::ffi::CString::new(name.as_str())?;
        // SAFETY: plain POSIX calls; every result is checked, the descriptor
        // is closed again (the mapping keeps the memory).
        unsafe {
            let flags = if create { libc::O_CREAT | libc::O_EXCL | libc::O_RDWR } else { libc::O_RDWR };
            let fd = libc::shm_open(c.as_ptr(), flags, 0o600);
            if fd < 0 {
                bail!("shared memory {name}: {}", std::io::Error::last_os_error());
            }
            if create && libc::ftruncate(fd, len as libc::off_t) != 0 {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                libc::shm_unlink(c.as_ptr());
                bail!("shared memory {name}: {e}");
            }
            let ptr = libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0);
            libc::close(fd);
            if ptr == libc::MAP_FAILED {
                let e = std::io::Error::last_os_error();
                if create {
                    libc::shm_unlink(c.as_ptr());
                }
                bail!("shared memory {name}: {e}");
            }
            Ok(Self { ptr: ptr.cast(), len, name })
        }
    }

    #[cfg(windows)]
    fn map(name: String, len: usize, create: bool) -> Result<Self> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Memory::{CreateFileMappingW, FILE_MAP_ALL_ACCESS, MapViewOfFile, OpenFileMappingW, PAGE_READWRITE};
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: Win32 calls with a NUL-terminated name; results are checked
        // and the handle is closed on failure.
        unsafe {
            windows_sys::Win32::Foundation::SetLastError(0);
            let handle = if create {
                let size = len as u64;
                CreateFileMappingW(INVALID_HANDLE_VALUE, std::ptr::null(), PAGE_READWRITE, (size >> 32) as u32, size as u32, wide.as_ptr())
            } else {
                OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, wide.as_ptr())
            };
            if handle.is_null() {
                bail!("shared memory {name}: {}", std::io::Error::last_os_error());
            }
            if create && std::io::Error::last_os_error().raw_os_error() == Some(183) {
                // ERROR_ALREADY_EXISTS: somebody else's region under this name
                CloseHandle(handle);
                bail!("shared memory {name} exists already");
            }
            let view = MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, len);
            if view.Value.is_null() {
                let e = std::io::Error::last_os_error();
                CloseHandle(handle);
                bail!("shared memory {name}: {e}");
            }
            Ok(Self { ptr: view.Value.cast(), len, name, handle })
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn map(name: String, _len: usize, _create: bool) -> Result<Self> {
        bail!("no shared memory on this system ({name})")
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: undoes exactly what map() did.
        #[cfg(unix)]
        unsafe {
            libc::munmap(self.ptr.cast(), self.len);
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Memory::{MEMORY_MAPPED_VIEW_ADDRESS, UnmapViewOfFile};
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: self.ptr.cast() });
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_see_the_same_bytes() {
        let mut a = Region::create(1 << 20).unwrap();
        let b = Region::open(a.name(), a.len()).unwrap();
        a.unlink();
        a.bytes_mut()[..5].copy_from_slice(b"hello");
        a.bytes_mut()[(1 << 20) - 1] = 7;
        assert_eq!(&b.bytes()[..5], b"hello");
        assert_eq!(b.bytes()[(1 << 20) - 1], 7);
    }
}
