//! Opt-in Linux allocator support for standalone search binaries.

#[cfg(all(target_os = "linux", feature = "jemalloc"))]
pub use tikv_jemallocator;

/// Install the tuned global allocator in a binary. Invoke once at module scope.
/// The feature is selected on the server dependency, not on the calling crate.
#[cfg(all(target_os = "linux", feature = "jemalloc"))]
#[macro_export]
macro_rules! install_linux_jemalloc {
    () => {
        #[global_allocator]
        static GLOBAL: $crate::allocator::tikv_jemallocator::Jemalloc =
            $crate::allocator::tikv_jemallocator::Jemalloc;

        #[used]
        #[unsafe(export_name = "_rjem_malloc_conf")]
        static MALLOC_CONF: $crate::allocator::Conf = $crate::allocator::MALLOC_CONF;
    };
}

#[cfg(all(target_os = "linux", feature = "jemalloc"))]
#[doc(hidden)]
pub use linux::{Conf, MALLOC_CONF};
#[cfg(all(target_os = "linux", feature = "jemalloc"))]
pub use linux::{init_allocator, purge_allocator, purge_thread_idle};

#[cfg(all(target_os = "linux", feature = "jemalloc"))]
mod linux {
    use std::ffi::{CStr, c_char, c_int, c_void};

    #[repr(transparent)]
    pub struct Conf(*const c_char);

    // SAFETY: the pointer only refers to the immutable, process-lifetime C string below.
    unsafe impl Sync for Conf {}

    pub const MALLOC_CONF: Conf = Conf(
        c"narenas:2,background_thread:false,dirty_decay_ms:0,muzzy_decay_ms:0,oversize_threshold:4194304,thp:never,metadata_thp:disabled,tcache_max:4096"
            .as_ptr(),
    );

    /// Call at process startup before starting workers or making any tree-sitter allocations.
    pub fn init_allocator() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            route_tree_sitter();
            crate::set_allocator_purge_hook(purge_allocator);
            crate::set_thread_idle_hook(|| {
                let _ = purge_thread_idle();
            });
        });
    }

    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut c_void;
        fn _rjem_calloc(count: usize, size: usize) -> *mut c_void;
        fn _rjem_realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        fn _rjem_free(ptr: *mut c_void);
        fn _rjem_mallctl(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
        fn ts_set_allocator(
            malloc: Option<unsafe extern "C" fn(usize) -> *mut c_void>,
            calloc: Option<unsafe extern "C" fn(usize, usize) -> *mut c_void>,
            realloc: Option<unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void>,
            free: Option<unsafe extern "C" fn(*mut c_void)>,
        );
    }

    /// Route tree-sitter's C allocations, which bypass the Rust global allocator, to jemalloc.
    fn route_tree_sitter() {
        // SAFETY: runs before any tree-sitter allocation; the jemalloc entry points have C signatures.
        unsafe {
            ts_set_allocator(
                Some(_rjem_malloc),
                Some(_rjem_calloc),
                Some(_rjem_realloc),
                Some(_rjem_free),
            );
        }
    }

    /// Release jemalloc's cached free pages: purge every arena, then hint that this thread is idle.
    pub fn purge_allocator() {
        let _ = purge_control(c"arena.4096.purge");
        let _ = purge_control(c"thread.idle");
    }

    /// Flush only the calling thread's tcache cleanly, with no cross-arena lock contention.
    pub fn purge_thread_idle() -> i32 {
        purge_control(c"thread.idle")
    }

    /// Run one void jemalloc `mallctl` control, returning jemalloc's status code.
    fn purge_control(name: &CStr) -> c_int {
        let none = std::ptr::null_mut::<c_void>();
        // SAFETY: `name` is NUL-terminated, 4096 is jemalloc's MALLCTL_ARENAS_ALL, and both controls
        // read and write no value.
        unsafe { _rjem_mallctl(name.as_ptr(), none, std::ptr::null_mut(), none, 0) }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn purge_allocator_links_and_succeeds() {
            assert_eq!(purge_control(c"arena.4096.purge"), 0, "arena.4096.purge");
            assert_eq!(purge_control(c"thread.idle"), 0, "thread.idle");
            purge_allocator();
        }

        #[test]
        fn purge_thread_idle_links_and_succeeds() {
            assert_eq!(purge_thread_idle(), 0, "thread.idle");
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "jemalloc")))]
#[macro_export]
macro_rules! install_linux_jemalloc {
    () => {};
}

#[cfg(not(all(target_os = "linux", feature = "jemalloc")))]
pub fn init_allocator() {}

#[cfg(not(all(target_os = "linux", feature = "jemalloc")))]
pub fn purge_allocator() {}

#[cfg(not(all(target_os = "linux", feature = "jemalloc")))]
pub fn purge_thread_idle() -> i32 {
    0
}
