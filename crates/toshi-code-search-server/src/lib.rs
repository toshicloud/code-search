//! Stdio entry point for the warm code-search service.

pub use toshi_code_search_workspace as workspace;

pub mod disk;
pub mod outline;
pub mod protocol;
pub mod server;

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve(u64),
    Version,
}

fn parse_args<I>(args: I) -> Option<Command>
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
    match args.next() {
        None => Some(Command::Serve(300)),
        Some(flag) if flag == "--idle-secs" => {
            let secs = args.next()?.to_str()?.parse().ok()?;
            args.next().is_none().then_some(Command::Serve(secs))
        }
        _ => None,
    }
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
    let idle_secs = match parse_args(std::env::args_os().skip(1)) {
        Some(Command::Version) => {
            println!("toshi-code-search {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Some(Command::Serve(secs)) => secs,
        None => {
            eprintln!("usage: toshi-code-search serve [--idle-secs N]");
            return 2;
        }
    };
    #[cfg(target_os = "linux")]
    if install_parent_death_signal() {
        return 0;
    }
    server::serve(idle_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn version_flags_are_single_arg_commands() {
        assert_eq!(
            parse_args(args(&["--version"])),
            Some(Command::Version)
        );
        assert_eq!(parse_args(args(&["-V"])), Some(Command::Version));
        assert_eq!(parse_args(args(&["--version", "extra"])), None);
        assert_eq!(parse_args(args(&["-V", "serve"])), None);
    }

    #[test]
    fn serve_args_and_default_idle_timeout_are_unchanged() {
        assert_eq!(parse_args(args(&["serve"])), Some(Command::Serve(300)));
        assert_eq!(
            parse_args(args(&["serve", "--idle-secs", "15"])),
            Some(Command::Serve(15))
        );
    }

    #[test]
    fn invalid_arguments_are_rejected() {
        assert_eq!(parse_args(args(&[])), None);
        assert_eq!(parse_args(args(&["--unknown"])), None);
        assert_eq!(parse_args(args(&["serve", "--idle-secs"])), None);
        assert_eq!(parse_args(args(&["serve", "--idle-secs", "nope"])), None);
        assert_eq!(
            parse_args(args(&["serve", "--idle-secs", "5", "extra"])),
            None
        );
    }
}
