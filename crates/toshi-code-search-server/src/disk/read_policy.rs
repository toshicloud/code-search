//! A request's read policy as the paths on this disk spell it.

use std::path::Path;

use super::code_search_prewarm::resolve_existing_prefix;
use crate::protocol::SandboxReadPolicyWire;
use crate::workspace::{PolicyRoots, ReadPolicy};

/// `wire` anchored to the workspace the request names `workspace` and that is really at `real`, with `~` this process's
/// home and every deny also covering where its folder really is ([`ReadPolicy::effective`]). `Err` where an entry can't
/// be placed: a deny that can't be told is never dropped.
pub(crate) fn effective_policy(
    wire: &SandboxReadPolicyWire,
    workspace: &str,
    real: &Path,
) -> Result<ReadPolicy, String> {
    let real = real
        .to_str()
        .ok_or_else(|| "non-UTF-8 workspace root".to_owned())?;
    let home = std::env::var("HOME").ok().filter(|h| h.starts_with('/'));
    let policy = ReadPolicy {
        read_denies: wire.read_denies.clone(),
        read_exceptions: wire.read_exceptions.clone(),
    };
    policy.effective(
        PolicyRoots {
            workspace,
            real_workspace: real,
            home: home.as_deref(),
        },
        &|path| {
            resolve_existing_prefix(Path::new(path))?
                .to_str()
                .map(str::to_owned)
        },
    )
}
