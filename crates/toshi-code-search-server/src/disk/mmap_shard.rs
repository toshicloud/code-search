//! Read-only mappings of immutable, atomically published cache shards.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::ptr::{self, NonNull};

use super::MAX_SHARD_BYTES;

pub(super) struct MmapShard {
    ptr: NonNull<libc::c_void>,
    len: usize,
}

// SAFETY: the mapping is process-wide and can be unmapped on any thread.
unsafe impl Send for MmapShard {}
// SAFETY: only shared reads are exposed. Neither readers nor the cache writer
// modify a published inode; renaming or unlinking it leaves its mapping intact.
unsafe impl Sync for MmapShard {}

impl MmapShard {
    /// Only called for the store's no-follow opens under `shards/`, never source
    /// files. Legacy writable shards and multiply linked files use pread instead.
    pub(super) fn map(file: &File, len: usize) -> Option<Self> {
        let meta = file.metadata().ok()?;
        if !meta.is_file()
            || len == 0
            || len as u64 > MAX_SHARD_BYTES
            || len as u64 != meta.len()
            || meta.mode() & 0o777 != 0o444
            || meta.nlink() != 1
        {
            return None;
        }
        // SAFETY: map exactly the checked file range from a live descriptor.
        // Publication closes the only writer before rename; the store never
        // truncates or overwrites that inode, even while replacing the key.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return None;
        }
        let Some(ptr) = NonNull::new(raw) else {
            // SAFETY: a successful mapping at address zero cannot back a Rust slice.
            unsafe { libc::munmap(raw, len) };
            return None;
        };
        // SAFETY: the entire page-aligned mapping is live. Advice is best effort.
        unsafe { libc::madvise(raw, len, libc::MADV_RANDOM) };
        Some(Self { ptr, len })
    }

    pub(crate) fn advise_dontneed(&self) {
        if self.len > 0 {
            // SAFETY: self pins the entire mapping. Discarding clean pages of
            // this immutable file only makes later reads fault them back in.
            unsafe { libc::madvise(self.ptr.as_ptr(), self.len, libc::MADV_DONTNEED) };
        }
    }

    /// Best-effort hint demoting clean shard pages on Linux so cold shards are
    /// reclaimed before hot ones; older kernels return `EINVAL`, which is ignored.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn advise_cold(&self) {
        #[cfg(target_os = "linux")]
        if self.len > 0 {
            // SAFETY: self pins the entire mapping; `MADV_COLD` only demotes
            // clean pages in the kernel LRU and never invalidates reads.
            unsafe { libc::madvise(self.ptr.as_ptr(), self.len, libc::MADV_COLD) };
        }
    }
}

impl AsRef<[u8]> for MmapShard {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: one non-null, readable, immutable region, bounded below
        // isize::MAX by MAX_SHARD_BYTES. The borrow prevents Drop throughout.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().cast(), self.len) }
    }
}

impl Drop for MmapShard {
    fn drop(&mut self) {
        // SAFETY: the sole owner unmaps the original range after all borrows end.
        unsafe { libc::munmap(self.ptr.as_ptr(), self.len) };
    }
}
