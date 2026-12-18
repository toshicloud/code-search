//! A content-addressed parse cache for `code_search`: a pure-Rust SHA-256 and a Merkle manifest of a workspace's
//! files ([`merkle`]), and a store of per-file parses keyed by language, parser version and content hash
//! ([`shared_blobs`]). Two worktrees holding the same bytes share one parse, whatever their roots.
//!
//! Nothing here reads the file system or the environment: the bytes a hash is made of are read through `Fs` by
//! the index, and a store is whatever the caller supplies ([`InMemoryParseBlobStore`] is the one kept here).

pub mod merkle;
pub mod shared_blobs;

pub use merkle::{
    MerkleDiff, MerkleManifest, content_hash, content_hash_hex, hex_encode, is_valid_hex64,
};
pub use shared_blobs::{
    BlobKey, BoundedMemoryParseBlobStore, DEFAULT_MAX_MEM_BYTES, DEFAULT_MAX_MEM_ENTRIES,
    InMemoryParseBlobStore, LayeredParseBlobStore, PARSE_SCHEMA_VERSION, ParseBlobStore,
    ParsedFileBlob,
};

#[cfg(test)]
mod tests;
