//! Command line, stdio and Unix domain socket entry point for the warm code-search service.

use std::path::PathBuf;

pub use toshi_code_search_workspace as workspace;

pub mod allocator;
mod cli;
pub mod disk;
pub mod outline;
mod process_exit;
pub mod protocol;
pub mod server;
#[cfg(unix)]
mod socket;

pub use server::ServeConfig;

static ALLOCATOR_PURGE: std::sync::RwLock<Option<fn()>> = std::sync::RwLock::new(None);
static THREAD_IDLE_HOOK: std::sync::RwLock<Option<fn()>> = std::sync::RwLock::new(None);

#[cfg(test)]
pub(crate) static THREAD_IDLE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Replace the platform allocator trim with a host-provided purge routine.
/// The hook may be called concurrently from walk workers and the idle reaper.
pub fn set_allocator_purge_hook(hook: fn()) {
    *ALLOCATOR_PURGE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
}

/// Register a host-provided per-thread idle flush hook (for example jemalloc `thread.idle`).
/// Worker threads invoke it when transitioning from busy to idle and before retiring.
pub fn set_thread_idle_hook(hook: fn()) {
    *THREAD_IDLE_HOOK
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
}

/// Notify the host that the calling worker thread has transitioned to idle.
pub(crate) fn notify_worker_thread_idle() {
    let hook = *THREAD_IDLE_HOOK
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(flush) = hook {
        flush();
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve(ServeConfig),
    /// Serve the process with this pid, which started this one.
    ServeParent(ServeConfig, u32),
    /// Serve multiple local same-UID clients over a Unix domain socket.
    ServeSocket(ServeConfig, PathBuf),
    Version,
}

fn strip_socket_equals(arg: &std::ffi::OsStr) -> Option<std::ffi::OsString> {
    const PREFIX: &[u8] = b"--socket=";
    let rest = arg.as_encoded_bytes().strip_prefix(PREFIX)?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(std::ffi::OsStr::from_bytes(rest).to_os_string())
    }
    #[cfg(not(unix))]
    {
        let _ = rest;
        arg.to_str()?
            .strip_prefix("--socket=")
            .map(std::ffi::OsString::from)
    }
}

fn valid_socket_os_value(value: &std::ffi::OsStr) -> bool {
    let bytes = value.as_encoded_bytes();
    !bytes.is_empty() && !bytes.contains(&0)
}

fn parse_args_with_env<I>(
    args: I,
    pool_capacity_env: Option<&str>,
    prewarm_max_bytes_env: Option<&str>,
) -> Option<Command>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut args = args.into_iter();
    let first = args.next()?;
    if first == "--version" || first == "-V" {
        return args.next().is_none().then_some(Command::Version);
    }
    if first != "serve" {
        return None;
    }
    let mut idle_secs = server::DEFAULT_IDLE_SECS;
    let mut pool_capacity: Option<usize> = None;
    let mut prewarm_max_bytes: Option<usize> = None;
    let mut parent_pid: Option<u32> = None;
    let mut socket_path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        if arg == "--socket" {
            let value = args.next()?;
            if !valid_socket_os_value(&value) {
                return None;
            }
            socket_path = Some(PathBuf::from(value));
            continue;
        }
        if let Some(value) = strip_socket_equals(&arg) {
            if !valid_socket_os_value(&value) {
                return None;
            }
            socket_path = Some(PathBuf::from(value));
            continue;
        }
        let flag = arg.to_str()?;
        let (name, inline) = flag
            .split_once('=')
            .map_or((flag, None), |(k, v)| (k, Some(v)));
        let next_arg;
        let value = match inline {
            Some(val) => val,
            None => {
                next_arg = args.next()?;
                next_arg.to_str()?
            }
        };
        match name {
            "--idle-secs" => idle_secs = value.parse().ok()?,
            "--pool-capacity" => {
                let parsed = value.parse().ok()?;
                pool_capacity = Some(disk::code_search_prewarm::normalize_pool_capacity(parsed));
            }
            "--prewarm-max-bytes" => {
                let parsed = value.parse().ok()?;
                prewarm_max_bytes = Some(disk::code_search_prewarm::normalize_prewarm_max_bytes(
                    parsed,
                ));
            }
            "--parent-pid" => {
                let pid: u32 = value.parse().ok()?;
                if pid == 0 || libc::pid_t::try_from(pid).is_err() {
                    return None;
                }
                parent_pid = Some(pid);
            }
            _ => return None,
        }
    }
    if parent_pid.is_some() && socket_path.is_some() {
        return None;
    }
    let config = ServeConfig {
        idle_secs,
        pool_capacity: pool_capacity.unwrap_or_else(|| {
            disk::code_search_prewarm::parse_pool_capacity_env(pool_capacity_env)
        }),
        prewarm_max_bytes: prewarm_max_bytes.unwrap_or_else(|| {
            disk::code_search_prewarm::parse_prewarm_max_bytes_env(prewarm_max_bytes_env)
        }),
    };
    Some(match (parent_pid, socket_path) {
        (Some(pid), None) => Command::ServeParent(config, pid),
        (None, Some(path)) => Command::ServeSocket(config, path),
        (None, None) => Command::Serve(config),
        (Some(_), Some(_)) => return None,
    })
}

fn parse_args<I>(args: I) -> Option<Command>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    parse_args_with_env(
        args,
        std::env::var(disk::code_search_prewarm::POOL_CAPACITY_ENV)
            .ok()
            .as_deref(),
        std::env::var(disk::code_search_prewarm::PREWARM_MAX_BYTES_ENV)
            .ok()
            .as_deref(),
    )
}

#[cfg(target_os = "linux")]
fn install_parent_death_signal() -> bool {
    // SAFETY: these syscalls take no pointers; prctl takes the signal as an unsigned long.
    unsafe {
        let orig_ppid = libc::getppid();
        if libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGTERM as libc::c_ulong,
            0,
            0,
            0,
        ) != 0
        {
            eprintln!(
                "toshi-code-search: parent death signal: {}",
                std::io::Error::last_os_error()
            );
        }
        // Close the race between observing our parent and arming the signal.
        libc::getppid() != orig_ppid
    }
}

/// Run the command line of this process and answer its exit status.
///
/// This is a process's whole `main`: once `serve` is told to stop, the process is exited within a fixed time even where
/// a thread is stuck. Use [`server::serve_with_config`] to serve inside a process that goes on.
pub fn run() -> i32 {
    let mut args = std::env::args_os().skip(1).peekable();
    let first = args.peek().and_then(|arg| arg.to_str());
    if !matches!(first, None | Some("serve" | "--version" | "-V")) {
        return cli::run(args);
    }
    let (config, parent_pid) = match parse_args(args) {
        Some(Command::Version) => {
            println!("toshi-code-search {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Some(Command::ServeSocket(config, socket_path)) => {
            // Do not install PR_SET_PDEATHSIG in socket mode: the shared daemon outlives
            // whichever client auto-spawned it.
            #[cfg(unix)]
            {
                return server::serve_socket_process(config, &socket_path);
            }
            #[cfg(not(unix))]
            {
                let _ = (config, socket_path);
                eprintln!("toshi-code-search: --socket is only supported on Unix platforms");
                return 2;
            }
        }
        Some(Command::Serve(config)) => (config, None),
        Some(Command::ServeParent(config, pid)) => (config, Some(pid)),
        None => {
            eprintln!(
                "usage: toshi-code-search serve [--idle-secs N] [--pool-capacity N] [--prewarm-max-bytes BYTES] [--parent-pid PID | --socket PATH]"
            );
            return 2;
        }
    };
    #[cfg(target_os = "linux")]
    if install_parent_death_signal() {
        return 0;
    }
    #[cfg(target_os = "macos")]
    let parent_gone = match parent_pid.map(process_exit::ParentWatch::new) {
        Some(Some(watch)) => Some(Box::new(move || watch.wait()) as process_exit::ParentGone),
        Some(None) => {
            eprintln!("toshi-code-search: --parent-pid does not name this process's parent");
            return 0;
        }
        None => None,
    };
    // Linux has the death signal above, and a pid from another namespace would not match here.
    #[cfg(not(target_os = "macos"))]
    let parent_gone = {
        let _ = parent_pid;
        None
    };
    server::serve_process(config, parent_gone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::code_search_prewarm::{
        DEFAULT_PREWARM_MAX_BYTES, DEFAULT_SHARED_POOL_CAPACITY, MAX_PREWARM_MAX_BYTES,
        MAX_SHARED_POOL_CAPACITY, MIN_PREWARM_MAX_BYTES, MIN_SHARED_POOL_CAPACITY,
    };
    use std::ffi::OsString;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn version_flags_are_single_arg_commands() {
        assert_eq!(
            parse_args_with_env(args(&["--version"]), None, None),
            Some(Command::Version)
        );
        assert_eq!(
            parse_args_with_env(args(&["-V"]), None, None),
            Some(Command::Version)
        );
        assert_eq!(
            parse_args_with_env(args(&["--version", "extra"]), None, None),
            None
        );
        assert_eq!(
            parse_args_with_env(args(&["-V", "serve"]), None, None),
            None
        );
    }

    #[test]
    fn serve_args_and_default_idle_timeout_are_unchanged() {
        assert_eq!(
            parse_args_with_env(args(&["serve"]), None, None),
            Some(Command::Serve(ServeConfig {
                idle_secs: 300,
                pool_capacity: DEFAULT_SHARED_POOL_CAPACITY,
                prewarm_max_bytes: DEFAULT_PREWARM_MAX_BYTES,
            }))
        );
        assert_eq!(
            parse_args_with_env(args(&["serve", "--idle-secs", "15"]), None, None),
            Some(Command::Serve(ServeConfig {
                idle_secs: 15,
                pool_capacity: DEFAULT_SHARED_POOL_CAPACITY,
                prewarm_max_bytes: DEFAULT_PREWARM_MAX_BYTES,
            }))
        );
        assert_eq!(
            parse_args_with_env(args(&["serve", "--idle-secs", "0"]), None, None),
            Some(Command::Serve(ServeConfig {
                idle_secs: 0,
                pool_capacity: DEFAULT_SHARED_POOL_CAPACITY,
                prewarm_max_bytes: DEFAULT_PREWARM_MAX_BYTES,
            }))
        );
    }

    #[test]
    fn pool_capacity_and_prewarm_max_bytes_cli_flags_and_env_precedence() {
        // Env vars apply when CLI flags are omitted.
        assert_eq!(
            parse_args_with_env(args(&["serve"]), Some("6"), Some("33554432")),
            Some(Command::Serve(ServeConfig {
                idle_secs: 300,
                pool_capacity: 6,
                prewarm_max_bytes: 32 * 1024 * 1024,
            }))
        );
        // CLI flags override env vars and work in any order (both space and `=` forms).
        assert_eq!(
            parse_args_with_env(
                args(&[
                    "serve",
                    "--prewarm-max-bytes",
                    "16777216",
                    "--idle-secs=180",
                    "--pool-capacity",
                    "4",
                ]),
                Some("12"),
                Some("134217728"),
            ),
            Some(Command::Serve(ServeConfig {
                idle_secs: 180,
                pool_capacity: 4,
                prewarm_max_bytes: 16 * 1024 * 1024,
            }))
        );
        assert_eq!(
            parse_args_with_env(
                args(&["serve", "--pool-capacity=3", "--prewarm-max-bytes=2097152"]),
                Some("8"),
                Some("67108864"),
            ),
            Some(Command::Serve(ServeConfig {
                idle_secs: 300,
                pool_capacity: 3,
                prewarm_max_bytes: 2 * 1024 * 1024,
            }))
        );
        // Repeated valid flags are last-wins.
        assert_eq!(
            parse_args_with_env(
                args(&[
                    "serve",
                    "--idle-secs",
                    "60",
                    "--idle-secs",
                    "120",
                    "--pool-capacity",
                    "4",
                    "--pool-capacity",
                    "6",
                    "--prewarm-max-bytes",
                    "2097152",
                    "--prewarm-max-bytes",
                    "4194304",
                ]),
                None,
                None,
            ),
            Some(Command::Serve(ServeConfig {
                idle_secs: 120,
                pool_capacity: 6,
                prewarm_max_bytes: 4 * 1024 * 1024,
            }))
        );
    }

    #[test]
    fn zero_invalid_and_out_of_bounds_values_fallback_or_clamp() {
        // Invalid, empty, overflowing, or zero env values fall back to defaults.
        for bad in [
            "",
            "   ",
            "0",
            "-1",
            "nope",
            "99999999999999999999999999999",
        ] {
            assert_eq!(
                parse_args_with_env(args(&["serve"]), Some(bad), Some(bad)),
                Some(Command::Serve(ServeConfig::default())),
                "env={bad:?}"
            );
        }
        // Env values clamp cleanly to bounds (using 32-bit-safe usize literals).
        assert_eq!(
            parse_args_with_env(args(&["serve"]), Some("1"), Some("1")),
            Some(Command::Serve(ServeConfig {
                idle_secs: 300,
                pool_capacity: MIN_SHARED_POOL_CAPACITY,
                prewarm_max_bytes: MIN_PREWARM_MAX_BYTES,
            }))
        );
        assert_eq!(
            parse_args_with_env(args(&["serve"]), Some("1000"), Some("1000000000")),
            Some(Command::Serve(ServeConfig {
                idle_secs: 300,
                pool_capacity: MAX_SHARED_POOL_CAPACITY,
                prewarm_max_bytes: MAX_PREWARM_MAX_BYTES,
            }))
        );
        // CLI `0` overrides env and resets to defaults.
        assert_eq!(
            parse_args_with_env(
                args(&["serve", "--pool-capacity", "0", "--prewarm-max-bytes", "0"]),
                Some("10"),
                Some("134217728"),
            ),
            Some(Command::Serve(ServeConfig::default()))
        );
        // CLI values below min or above max clamp cleanly (32-bit-safe usize literals).
        assert_eq!(
            parse_args_with_env(
                args(&[
                    "serve",
                    "--pool-capacity",
                    "1000",
                    "--prewarm-max-bytes",
                    "512",
                ]),
                None,
                None,
            ),
            Some(Command::Serve(ServeConfig {
                idle_secs: 300,
                pool_capacity: MAX_SHARED_POOL_CAPACITY,
                prewarm_max_bytes: MIN_PREWARM_MAX_BYTES,
            }))
        );
        assert_eq!(
            parse_args_with_env(
                args(&[
                    "serve",
                    "--pool-capacity",
                    "1",
                    "--prewarm-max-bytes",
                    "1000000000",
                ]),
                None,
                None,
            ),
            Some(Command::Serve(ServeConfig {
                idle_secs: 300,
                pool_capacity: MIN_SHARED_POOL_CAPACITY,
                prewarm_max_bytes: MAX_PREWARM_MAX_BYTES,
            }))
        );
    }

    #[test]
    fn parent_pid_is_kept_beside_the_serve_config() {
        for form in [
            &["serve", "--parent-pid", "4321"][..],
            &["serve", "--parent-pid=1", "--parent-pid=4321"][..],
        ] {
            assert_eq!(
                parse_args_with_env(args(form), None, None),
                Some(Command::ServeParent(ServeConfig::default(), 4321)),
                "{form:?}"
            );
        }
    }

    #[test]
    fn socket_flag_is_parsed_in_space_and_equals_forms() {
        for form in [
            &["serve", "--socket", "/run/user/1000/toshi/v1.sock"][..],
            &["serve", "--socket=/run/user/1000/toshi/v1.sock"][..],
            &[
                "serve",
                "--socket",
                "/tmp/first.sock",
                "--socket=/run/user/1000/toshi/v1.sock",
            ][..],
        ] {
            assert_eq!(
                parse_args_with_env(args(form), None, None),
                Some(Command::ServeSocket(
                    ServeConfig::default(),
                    PathBuf::from("/run/user/1000/toshi/v1.sock"),
                )),
                "{form:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_flag_preserves_non_utf8_unix_paths() {
        use std::os::unix::ffi::OsStrExt;
        let raw_path = std::ffi::OsStr::from_bytes(b"/tmp/dir-\xff/v1.sock");
        let expected = Some(Command::ServeSocket(
            ServeConfig::default(),
            PathBuf::from(raw_path),
        ));
        assert_eq!(
            parse_args_with_env(
                vec![
                    OsString::from("serve"),
                    OsString::from("--socket"),
                    raw_path.to_os_string(),
                ],
                None,
                None,
            ),
            expected
        );
        let inline = std::ffi::OsStr::from_bytes(b"--socket=/tmp/dir-\xff/v1.sock").to_os_string();
        assert_eq!(
            parse_args_with_env(vec![OsString::from("serve"), inline], None, None),
            expected
        );
    }

    #[test]
    fn invalid_arguments_are_rejected() {
        for bad in [
            &[][..],
            &["--unknown"][..],
            &["serve", "--unknown"][..],
            &["serve", "--idle-secs"][..],
            &["serve", "--idle-secs", "nope"][..],
            &["serve", "--idle-secs", "99999999999999999999999999999"][..],
            &["serve", "--idle-secs="][..],
            &["serve", "--idle-secs", "5", "extra"][..],
            &["serve", "--pool-capacity"][..],
            &["serve", "--pool-capacity", "nope"][..],
            &["serve", "--pool-capacity", "-1"][..],
            &["serve", "--pool-capacity", "99999999999999999999999999999"][..],
            &["serve", "--pool-capacity="][..],
            &["serve", "--prewarm-max-bytes"][..],
            &["serve", "--prewarm-max-bytes", "nope"][..],
            &["serve", "--prewarm-max-bytes", "-5"][..],
            &[
                "serve",
                "--prewarm-max-bytes",
                "99999999999999999999999999999",
            ][..],
            &["serve", "--prewarm-max-bytes="][..],
            &["serve", "--parent-pid"][..],
            &["serve", "--parent-pid="][..],
            &["serve", "--parent-pid", "nope"][..],
            &["serve", "--parent-pid", "-1"][..],
            &["serve", "--parent-pid", "0"][..],
            &["serve", "--parent-pid", "4294967295"][..],
            &["serve", "--socket"][..],
            &["serve", "--socket="][..],
            &["serve", "--socket", ""][..],
            &["serve", "--socket", "/tmp/bad\0.sock"][..],
            &["serve", "--socket=/tmp/bad\0.sock"][..],
            &["serve", "--socket", "/tmp/a.sock", "--parent-pid", "42"][..],
            &["serve", "--parent-pid=42", "--socket=/tmp/a.sock"][..],
        ] {
            assert_eq!(
                parse_args_with_env(args(bad), None, None),
                None,
                "expected rejection for {bad:?}"
            );
        }
    }
}
