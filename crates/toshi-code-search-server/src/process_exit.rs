//! What keeps a `serve` process from outliving its client: a deadline its own shutdown can't overrun and, on macOS, a
//! watch on the client's process. Only [`crate::run`] sets either up, so a library caller's process is never exited.

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// How long a stopping `serve` process has before it is exited as it stands. Longer than the bounded joins of
/// [`crate::disk::shutdown_if_started`], so only a shutdown that is itself stuck is cut off.
pub(crate) const HARD_EXIT_AFTER: Duration = Duration::from_secs(2);
/// The status of a process whose shutdown was cut off.
const HARD_EXIT_STATUS: i32 = 1;

/// Blocks until the process that started this one is gone.
pub(crate) type ParentGone = Box<dyn FnOnce() + Send>;

/// Exits the process a fixed time after it is first armed, whatever its other threads wait for.
#[derive(Clone)]
pub(crate) struct ExitDeadline(Option<mpsc::Sender<()>>);

impl ExitDeadline {
    /// A deadline that never exits the process.
    pub(crate) fn disabled() -> Self {
        Self(None)
    }

    /// A deadline of `limit`. Its thread starts now, so arming it needs nothing a stuck process may lack.
    pub(crate) fn after(limit: Duration) -> Self {
        let (arm, armed) = mpsc::channel();
        thread::spawn(move || {
            if armed.recv().is_err() {
                return;
            }
            thread::sleep(limit);
            // SAFETY: `_exit` takes no pointers. It runs no exit handler, which could wait for whatever is stuck.
            unsafe { libc::_exit(HARD_EXIT_STATUS) }
        });
        Self(Some(arm))
    }

    /// Start the countdown; arming it again changes nothing.
    pub(crate) fn arm(&self) {
        if let Some(arm) = &self.0 {
            let _ = arm.send(());
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use macos::ParentWatch;

#[cfg(target_os = "macos")]
mod macos {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::ptr::{null, null_mut};
    use std::thread;
    use std::time::Duration;

    /// How often the parent is looked at where the kernel won't report its exit.
    const POLL: Duration = Duration::from_secs(1);

    /// A watch on the parent process, which is only ever observed, never signalled.
    pub(crate) struct ParentWatch {
        pid: libc::pid_t,
        /// Reports the parent's exit; `None` where that was refused, as a sandbox may.
        queue: Option<OwnedFd>,
    }

    impl ParentWatch {
        /// Watch `pid`, or `None` where it isn't the parent of this process (any more).
        pub(crate) fn new(pid: u32) -> Option<Self> {
            let pid = libc::pid_t::try_from(pid).ok()?;
            if !is_parent(pid) {
                return None;
            }
            let queue = match register(pid) {
                Ok(queue) => Some(queue),
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return None,
                Err(error) => {
                    eprintln!("toshi-code-search: parent watch: {error}; polling instead");
                    None
                }
            };
            // The parent may have died, and its pid gone to another process, before the watch was in place.
            is_parent(pid).then_some(Self { pid, queue })
        }

        /// Block until the parent is gone.
        pub(crate) fn wait(self) {
            if self.queue.is_some_and(|queue| exit_reported(&queue)) {
                return;
            }
            while is_parent(self.pid) {
                thread::sleep(POLL);
            }
        }
    }

    fn is_parent(pid: libc::pid_t) -> bool {
        // SAFETY: `getppid` takes no arguments and can't fail.
        unsafe { libc::getppid() == pid }
    }

    fn register(pid: libc::pid_t) -> io::Result<OwnedFd> {
        // SAFETY: `kqueue` takes no arguments; its result is checked before use.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and has no other owner.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        let change = libc::kevent {
            ident: pid as libc::uintptr_t,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: null_mut(),
        };
        loop {
            // SAFETY: `change` is one valid entry that outlives the call, and no events are asked for.
            let done =
                unsafe { libc::kevent(queue.as_raw_fd(), &change, 1, null_mut(), 0, null()) };
            if done >= 0 {
                return Ok(queue);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    /// Block until `queue` reports the exit; `false` where it fails instead.
    fn exit_reported(queue: &OwnedFd) -> bool {
        let mut event = libc::kevent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: null_mut(),
        };
        loop {
            // SAFETY: `event` has room for the one entry asked for; a null timeout waits for it.
            let got = unsafe { libc::kevent(queue.as_raw_fd(), null(), 0, &mut event, 1, null()) };
            if got > 0 {
                return event.flags & libc::EV_ERROR == 0;
            }
            if got == 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return false;
            }
        }
    }
}
