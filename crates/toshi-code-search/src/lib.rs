#![forbid(unsafe_code)]

//! Pure-Rust, zero-filesystem incremental AST, call-graph, trigram, SCIP, and immutable-shard
//! code search engine.

pub mod engine;
pub mod sha256;
pub mod shard_store;
mod trigram_grep;

pub use engine::{
    AstLang, clear_caller_parse_cache, clear_shared_caller_check_cache, clear_shared_content_cache, clear_thread_parsers,
};
pub use engine::shard::ImmutableShard;
pub use engine::shard::trigram::{TrigramQuery, extract_trigram_query};
pub use trigram_grep::ShardTrigramSnapshot;

/// The grammar used by the index for this source language.
pub fn ts_language(lang: AstLang) -> tree_sitter::Language {
    lang.grammar()
}
