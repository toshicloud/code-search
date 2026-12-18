//! The Merkle manifest, built on SHA-256: a sorted `path -> content hash` map with
//! one root hash over all of it, and the diff of two manifests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::shared_blobs::PARSE_SCHEMA_VERSION;

/// Domain separator of a manifest's root hash.
const ROOT_DOMAIN: &[u8] = b"toshi-merkle-v1\0";

/// The SHA-256 digest of `bytes`.
pub fn content_hash(bytes: &[u8]) -> [u8; 32] {
    toshi_code_search::sha256::sha256_bytes(bytes)
}

/// `bytes` as 64 lowercase hex characters.
pub fn hex_encode(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// The SHA-256 digest of `bytes` as 64 lowercase hex characters.
pub fn content_hash_hex(bytes: &[u8]) -> String {
    toshi_code_search::sha256::sha256_hex(bytes)
}

/// Whether `s` is exactly 64 lowercase hex characters, so it is safe in a file name and as a shard folder.
pub fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A workspace's files as a sorted `relative path -> content hash` map, with one root hash over all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleManifest {
    pub schema_version: u32,
    pub root_hash: String,
    pub files: BTreeMap<String, String>,
}

fn root_of(files: &BTreeMap<String, String>) -> String {
    let mut buf = ROOT_DOMAIN.to_vec();
    for (path, hash) in files {
        buf.extend_from_slice(&(path.len() as u64).to_be_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(b"\0");
        buf.extend_from_slice(hash.as_bytes());
        buf.extend_from_slice(b"\n");
    }
    content_hash_hex(&buf)
}

impl MerkleManifest {
    /// The manifest of `entries`, each a relative path and its content hash; a path given twice keeps its last hash.
    pub fn from_entries(entries: impl IntoIterator<Item = (String, String)>) -> Self {
        let files: BTreeMap<String, String> = entries.into_iter().collect();
        Self {
            schema_version: PARSE_SCHEMA_VERSION,
            root_hash: root_of(&files),
            files,
        }
    }

    /// Whether `root_hash` is the root of `files`, so a manifest read back from a store was not tampered with.
    pub fn verify_root_hash(&self) -> bool {
        self.root_hash == root_of(&self.files)
    }

    /// How `other` differs from this manifest: see [`MerkleDiff::diff`].
    pub fn diff(&self, other: &MerkleManifest) -> MerkleDiff {
        MerkleDiff::diff(self, other)
    }
}

/// What changed between two manifests, each list sorted by path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MerkleDiff {
    /// In both, with the same hash.
    pub unchanged: Vec<String>,
    /// In both, with another hash.
    pub changed: Vec<String>,
    /// Only in the new manifest.
    pub added: Vec<String>,
    /// Only in the old manifest.
    pub removed: Vec<String>,
}

impl MerkleDiff {
    /// The diff from `old` to `new`.
    pub fn diff(old: &MerkleManifest, new: &MerkleManifest) -> MerkleDiff {
        let mut diff = MerkleDiff::default();
        for (path, hash) in &new.files {
            match old.files.get(path) {
                Some(before) if before == hash => diff.unchanged.push(path.clone()),
                Some(_) => diff.changed.push(path.clone()),
                None => diff.added.push(path.clone()),
            }
        }
        diff.removed = old
            .files
            .keys()
            .filter(|path| !new.files.contains_key(*path))
            .cloned()
            .collect();
        diff
    }
}
