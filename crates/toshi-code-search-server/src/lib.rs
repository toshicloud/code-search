//! Stdio entry point for the warm code-search service.

pub use toshi_code_search_workspace as workspace;

pub mod disk;
pub mod outline;
pub mod protocol;
pub mod server;

fn parse_args() -> Option<u64> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != "serve" {
        return None;
    }
    match args.next() {
        None => Some(300),
        Some(flag) if flag == "--idle-secs" => {
            let secs = args.next()?.to_str()?.parse().ok()?;
            args.next().is_none().then_some(secs)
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
    #[cfg(target_os = "linux")]
    if install_parent_death_signal() {
        return 0;
    }
    let Some(idle_secs) = parse_args() else {
        eprintln!("usage: toshi-code-search serve [--idle-secs N]");
        return 2;
    };
    server::serve(idle_secs)
}
