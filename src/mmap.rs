//! Zero-dependency POSIX `mmap` wrappers for zero-copy input reading and direct output writing.

use std::fs::{File, OpenOptions};
use std::io;
use std::ops::Deref;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::ptr::NonNull;

const PROT_READ: i32 = 0x01;
const PROT_WRITE: i32 = 0x02;
const MAP_SHARED: i32 = 0x0001;
const MAP_PRIVATE: i32 = 0x0002;
const MAP_FAILED: *mut u8 = usize::MAX as *mut u8;

extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}

/// Read-only `MAP_PRIVATE` memory-mapped file.
pub struct MappedFile {
    ptr: *const u8,
    len: usize,
}

unsafe impl Send for MappedFile {}
unsafe impl Sync for MappedFile {}

impl MappedFile {
    /// Open `path` and map it read-only (`MAP_PRIVATE`).
    /// Safely handles 0-byte files without invoking `mmap` with length 0.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len() as usize;
        if len == 0 {
            return Ok(Self {
                ptr: NonNull::<u8>::dangling().as_ptr(),
                len: 0,
            });
        }
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ,
                MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // `file` is dropped/closed here; the kernel keeps the mapping alive until `munmap`.
        Ok(Self { ptr, len })
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Deref for MappedFile {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for MappedFile {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        if self.len > 0 {
            unsafe {
                let _ = munmap(self.ptr as *mut u8, self.len);
            }
        }
    }
}

/// Read-write `MAP_SHARED` memory-mapped output file.
pub struct MappedOutFile {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for MappedOutFile {}
unsafe impl Sync for MappedOutFile {}

impl MappedOutFile {
    /// Unlink any existing file at `path` (ensuring a fresh macOS vnode for code-signing),
    /// create a new file with permissions `mode`, resize it to `len`, and map it `MAP_SHARED`.
    pub fn create(path: impl AsRef<Path>, len: usize, mode: u32) -> io::Result<Self> {
        let path = path.as_ref();
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)?;

        file.set_len(len as u64)?;

        if len == 0 {
            return Ok(Self {
                ptr: NonNull::<u8>::dangling().as_ptr(),
                len: 0,
            });
        }

        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr, len })
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Skip `munmap` on fast CLI exit (kernel flushes `MAP_SHARED` pages automatically).
    #[inline]
    pub fn forget_unmap(self) {
        std::mem::forget(self);
    }
}

impl Drop for MappedOutFile {
    fn drop(&mut self) {
        if self.len > 0 {
            unsafe {
                let _ = munmap(self.ptr, self.len);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn mapped_out_and_in_roundtrip() {
        let path = std::env::temp_dir().join(format!("mac_mold_mmap_test_{}", std::process::id()));
        {
            let mut out = MappedOutFile::create(&path, 8192, 0o755).unwrap();
            assert_eq!(out.len(), 8192);
            let slice = out.as_mut_slice();
            slice[0..5].copy_from_slice(b"hello");
            slice[8187..8192].copy_from_slice(b"world");
        }

        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), 8192);
        assert_ne!(meta.permissions().mode() & 0o100, 0);

        let mapped = MappedFile::open(&path).unwrap();
        assert_eq!(mapped.len(), 8192);
        assert_eq!(&mapped[0..5], b"hello");
        assert_eq!(&mapped[8187..8192], b"world");
        drop(mapped);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mapped_zero_byte_file() {
        let path =
            std::env::temp_dir().join(format!("mac_mold_mmap_empty_{}", std::process::id()));
        {
            let out = MappedOutFile::create(&path, 0, 0o644).unwrap();
            assert!(out.is_empty());
            assert_eq!(out.as_slice(), &[]);
        }
        let mapped = MappedFile::open(&path).unwrap();
        assert!(mapped.is_empty());
        assert_eq!(&*mapped, &[]);
        drop(mapped);

        let _ = std::fs::remove_file(&path);
    }
}
