#![forbid(unsafe_code)]

//! Pure-Rust, zero-filesystem incremental AST, call-graph, trigram, SCIP, and immutable-shard
//! code search engine.

pub mod engine;
#[allow(dead_code)]
pub(crate) mod sha256;
pub mod shard_store;
mod trigram_grep;

pub use engine::AstLang;
pub use engine::shard::ImmutableShard;
pub use engine::shard::trigram::{TrigramQuery, extract_trigram_query};
pub use trigram_grep::ShardTrigramSnapshot;

/// The grammar used by the index for this source language.
pub fn ts_language(lang: AstLang) -> tree_sitter::Language {
    lang.grammar()
}
