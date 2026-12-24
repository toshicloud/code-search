//! Stdio entry point for the warm code-search service.

pub use toshi_code_search_workspace as workspace;

pub mod disk;
pub mod outline;
pub mod protocol;
pub mod server;

pub use server::ServeConfig;

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve(ServeConfig),
    Version,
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
    while let Some(arg) = args.next() {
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
            _ => return None,
        }
    }
    Some(Command::Serve(ServeConfig {
        idle_secs,
        pool_capacity: pool_capacity.unwrap_or_else(|| {
            disk::code_search_prewarm::parse_pool_capacity_env(pool_capacity_env)
        }),
        prewarm_max_bytes: prewarm_max_bytes.unwrap_or_else(|| {
            disk::code_search_prewarm::parse_prewarm_max_bytes_env(prewarm_max_bytes_env)
        }),
    }))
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

pub fn run() -> i32 {
    let config = match parse_args(std::env::args_os().skip(1)) {
        Some(Command::Version) => {
            println!("toshi-code-search {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Some(Command::Serve(config)) => config,
        None => {
            eprintln!(
                "usage: toshi-code-search serve [--idle-secs N] [--pool-capacity N] [--prewarm-max-bytes BYTES]"
            );
            return 2;
        }
    };
    #[cfg(target_os = "linux")]
    if install_parent_death_signal() {
        return 0;
    }
    server::serve_with_config(config)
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
            &["serve", "--prewarm-max-bytes", "99999999999999999999999999999"][..],
            &["serve", "--prewarm-max-bytes="][..],
        ] {
            assert_eq!(
                parse_args_with_env(args(bad), None, None),
                None,
                "expected rejection for {bad:?}"
            );
        }
    }
}
