//! Workspace search over host-provided files, history and storage.
#![forbid(unsafe_code)]

pub mod code_search;
mod error;
pub mod git_history;
mod glob;
mod outline;
pub mod pack;
pub mod parse_cache;
mod policy;
pub mod test_reports;

pub use error::{FsError, FsErrorKind};
pub use outline::render_ast_outline;
pub use pack::code_search_spec::{ToolCall, ToolCallRequest};
pub use pack::sandbox_fs::{
    MatchMode, PolicyRoots, ReadPolicy, check_read, policy_may_withhold_below, policy_partition,
    policy_read_digest,
};
pub use toshi_code_search::shard_store;

#[cfg(any(test, feature = "test-support"))]
pub use git_history::InMemoryGitHistory;
#[cfg(any(test, feature = "test-support"))]
pub use pack::fs::test_fs::MemFs;

/// Whether `c` is an invisible format character or variation selector that can hide or reorder text: the soft
/// hyphen (`U+00AD`), the Arabic letter mark (`U+061C`), zero-width and directional marks (`U+200B..=U+200F`),
/// line/paragraph separators and bidi embeddings/overrides (`U+2028..=U+202E`), word joiners and bidi isolates
/// (`U+2060..=U+206F`), variation selectors (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`), the byte-order mark
/// (`U+FEFF`), and the Unicode Tags block (`U+E0000..=U+E007F`), which can spell hidden ASCII.
pub fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}
