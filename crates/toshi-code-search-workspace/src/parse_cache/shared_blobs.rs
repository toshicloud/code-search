//! Parses kept by content: a [`BlobKey`] names a language, a parser version and the hash of the bytes parsed, never
//! a path or a root, so every worktree holding those bytes reads the same blob.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use super::merkle::{MerkleManifest, is_valid_hex64};
use crate::code_search::{
    AstFileAnalysis, AstLang, CompactAstAnalysis, ImportEntry, IndexedSymbol, RefSite, SymbolDef,
    SymbolKind, is_c_header, is_test_path,
};
use toshi_code_search::engine::ast_arena::CompactAstBuilder;

/// The version of what a parse holds and how it is keyed; a blob of another version is never read.
/// v8 uses compact caller records and reserves a zero tag for AST-only parses.
pub const PARSE_SCHEMA_VERSION: u32 = 8;

/// What one parse is stored under. The parse reads two things of the path besides the bytes (whether the file is
/// test code, and whether a C file is a header), so those are part of the key: the same bytes at `src/a.rs` and
/// `tests/a.rs`, or as `a.c` and `a.h`, are two parses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlobKey {
    pub parser_version: u32,
    pub lang: AstLang,
    pub content_sha256: String,
    /// The path names test code as a whole.
    #[serde(default)]
    pub is_test: bool,
    /// The path is a C header.
    #[serde(default)]
    pub is_header: bool,
}

impl BlobKey {
    /// The key of the `lang` parse of the bytes hashing to `content_sha256`, at the current parser version.
    pub fn new(lang: AstLang, content_sha256: impl Into<String>) -> Self {
        Self {
            parser_version: PARSE_SCHEMA_VERSION,
            lang,
            content_sha256: content_sha256.into(),
            is_test: false,
            is_header: false,
        }
    }

    /// [`BlobKey::new`] for the file at `path`, with the two modes its path gives the parse.
    pub fn for_path(path: &str, lang: AstLang, content_sha256: impl Into<String>) -> Self {
        Self {
            is_test: is_test_path(lang, path),
            is_header: is_c_header(lang, path),
            ..Self::new(lang, content_sha256)
        }
    }

    /// The file name a disk store gives the blob; `None` where the hash isn't 64 lowercase hex characters, so no
    /// key can name a path outside its store.
    pub fn disk_filename(&self) -> Option<String> {
        is_valid_hex64(&self.content_sha256).then(|| {
            format!(
                "v{}-{}-{}{}-{}.json",
                self.parser_version,
                self.lang.as_str(),
                if self.is_test { 't' } else { 's' },
                if self.is_header { 'h' } else { 'b' },
                self.content_sha256
            )
        })
    }

    /// The shard folder (the hash's first two characters) a disk store puts the blob in; `None` where the hash
    /// isn't 64 lowercase hex characters.
    pub fn shard(&self) -> Option<&str> {
        is_valid_hex64(&self.content_sha256).then(|| &self.content_sha256[..2])
    }
}

/// One stored parse and the schema it was made under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedFileBlob {
    pub schema_version: u32,
    pub analysis: AstFileAnalysis,
}

/// Compact parse framing, independent of the parser schema version.
pub const PARSED_BLOB_BINARY_MAGIC: &[u8; 4] = b"TPB1";
#[path = "binary.rs"]
mod binary;

/// A store of parses by content and of the last manifest of each workspace. Every method is fail-soft: a store that
/// can't answer misses, one that can't write drops the write.
pub trait ParseBlobStore: Send + Sync {
    /// The parse stored under `key`, if any, of the current schema.
    fn get_blob(&self, key: &BlobKey) -> Option<AstFileAnalysis>;
    /// Like [`Self::get_blob`], returning a flat arena-backed analysis to avoid per-item `String` allocations.
    fn get_compact_blob(&self, key: &BlobKey) -> Option<CompactAstAnalysis> {
        self.get_blob(key)
            .map(|analysis| CompactAstAnalysis::from_analysis(&analysis))
    }
    /// Store `analysis` under `key`.
    fn put_blob(&self, key: &BlobKey, analysis: &AstFileAnalysis);
    /// The manifest last saved for `workspace_id`, if any.
    fn load_manifest(&self, workspace_id: &str) -> Option<MerkleManifest>;
    /// Save `manifest` as `workspace_id`'s.
    fn save_manifest(&self, workspace_id: &str, manifest: &MerkleManifest);
    /// Drop whatever the store holds in RAM, keeping anything it persists. A store with no RAM layer keeps the
    /// default, which does nothing.
    fn clear_memory(&self) {}
}

/// A [`ParseBlobStore`] in memory, counting its hits and misses.
#[derive(Debug, Default)]
pub struct InMemoryParseBlobStore {
    blobs: Mutex<HashMap<BlobKey, ParsedFileBlob>>,
    manifests: Mutex<HashMap<String, MerkleManifest>>,
    hits: AtomicUsize,
    misses: AtomicUsize,
}

impl InMemoryParseBlobStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store `blob` under `key` as given, whatever its schema version.
    pub fn put_raw_blob(&self, key: &BlobKey, blob: ParsedFileBlob) {
        self.blobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), blob);
    }

    /// How many reads found a blob.
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    /// How many reads found no usable blob.
    pub fn misses(&self) -> usize {
        self.misses.load(Ordering::Relaxed)
    }

    /// How many blobs are held.
    pub fn blob_count(&self) -> usize {
        self.blobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn reset_counters(&self) {
        self.hits.store(0, Ordering::Relaxed);
        self.misses.store(0, Ordering::Relaxed);
    }
}

impl ParseBlobStore for InMemoryParseBlobStore {
    fn get_blob(&self, key: &BlobKey) -> Option<AstFileAnalysis> {
        let found = {
            let blobs = self.blobs.lock().unwrap_or_else(PoisonError::into_inner);
            blobs
                .get(key)
                .filter(|blob| {
                    blob.schema_version == PARSE_SCHEMA_VERSION
                        && key.parser_version == PARSE_SCHEMA_VERSION
                })
                .map(|blob| blob.analysis.clone())
        };
        let counter = if found.is_some() {
            &self.hits
        } else {
            &self.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        found
    }

    fn put_blob(&self, key: &BlobKey, analysis: &AstFileAnalysis) {
        self.put_raw_blob(
            key,
            ParsedFileBlob {
                schema_version: PARSE_SCHEMA_VERSION,
                analysis: analysis.clone(),
            },
        );
    }

    fn load_manifest(&self, workspace_id: &str) -> Option<MerkleManifest> {
        let manifests = self
            .manifests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        manifests
            .get(workspace_id)
            .filter(|manifest| {
                manifest.schema_version == PARSE_SCHEMA_VERSION && manifest.verify_root_hash()
            })
            .cloned()
    }

    fn save_manifest(&self, workspace_id: &str, manifest: &MerkleManifest) {
        self.manifests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(workspace_id.to_owned(), manifest.clone());
    }
}

/// Default cap on blobs held by a [`BoundedMemoryParseBlobStore`].
pub const DEFAULT_MAX_MEM_ENTRIES: usize = 512;

/// Default approximate byte budget for a [`BoundedMemoryParseBlobStore`].
pub const DEFAULT_MAX_MEM_BYTES: usize = 4 * 1024 * 1024;

/// Approximate heap bytes of a stored parse: a base for the key and blob, plus per-entry struct and string
/// costs (`.len() + 16` overhead for each non-empty optional string), so eviction tracks real RAM.
fn estimate_compact_blob_bytes(key: &BlobKey, analysis: &CompactAstAnalysis) -> usize {
    let mut total = 128usize.saturating_add(key.content_sha256.len()).saturating_add(analysis.mentions.len());
    for sym in &analysis.symbols {
        total = total
            .saturating_add(112)
            .saturating_add(analysis.str(sym.name).len())
            .saturating_add(
                analysis
                    .opt_str(sym.container)
                    .map_or(0, |s| s.len().saturating_add(16)),
            );
    }
    for imp in &analysis.imports {
        total = total
            .saturating_add(96)
            .saturating_add(analysis.str(imp.local_name).len())
            .saturating_add(analysis.str(imp.imported_name).len())
            .saturating_add(analysis.str(imp.module_path).len())
            .saturating_add(48);
    }
    for r in &analysis.refs {
        total = total
            .saturating_add(128)
            .saturating_add(analysis.str(r.target_name).len())
            .saturating_add(
                analysis
                    .opt_str(r.receiver)
                    .map_or(0, |s| s.len().saturating_add(16)),
            );
    }
    total.max(128)
}

#[derive(Debug)]
struct MemEntry {
    compact: CompactAstAnalysis,
    bytes: usize,
    seq: u64,
}

#[derive(Debug, Default)]
struct MemState {
    entries: HashMap<BlobKey, MemEntry>,
    order: VecDeque<(BlobKey, u64)>,
    next_seq: u64,
    approx_bytes: usize,
}

impl MemState {
    fn touch(&mut self, key: &BlobKey) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        let seq = self.next_seq;
        self.order.push_back((key.clone(), seq));
        seq
    }
    fn compact_if_needed(&mut self) {
        let limit = self.entries.len().saturating_mul(4).max(64);
        if self.order.len() > limit {
            let entries = &self.entries;
            self.order
                .retain(|(k, seq)| entries.get(k).is_some_and(|e| e.seq == *seq));
        }
    }
    fn evict(&mut self, max_entries: usize, max_bytes: usize) {
        while !self.entries.is_empty()
            && (self.entries.len() > max_entries || self.approx_bytes > max_bytes)
        {
            let Some((key, seq)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&key).is_none_or(|e| e.seq != seq) {
                continue;
            }
            if let Some(old) = self.entries.remove(&key) {
                self.approx_bytes = self.approx_bytes.saturating_sub(old.bytes);
            }
        }
    }
}

/// A strictly RAM-bounded [`ParseBlobStore`] with LRU eviction by entry count and approximate bytes.
/// Manifests are not kept here (`None` / no-op), so RAM stays within the configured bounds.
#[derive(Debug)]
pub struct BoundedMemoryParseBlobStore {
    max_entries: usize,
    max_bytes: usize,
    state: Mutex<MemState>,
    hits: AtomicUsize,
    misses: AtomicUsize,
}

impl BoundedMemoryParseBlobStore {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            state: Mutex::new(MemState::default()),
            hits: AtomicUsize::new(0),
            misses: AtomicUsize::new(0),
        }
    }
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
    pub fn misses(&self) -> usize {
        self.misses.load(Ordering::Relaxed)
    }
    pub fn blob_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }
    pub fn approx_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .approx_bytes
    }

    fn put_compact_blob(&self, key: &BlobKey, compact: CompactAstAnalysis) {
        if key.parser_version != PARSE_SCHEMA_VERSION
            || self.max_entries == 0
            || self.max_bytes == 0
        {
            return;
        }
        let est_bytes = estimate_compact_blob_bytes(key, &compact);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if est_bytes > self.max_bytes {
            if let Some(old) = state.entries.remove(key) {
                state.approx_bytes = state.approx_bytes.saturating_sub(old.bytes);
            }
            return;
        }
        let seq = state.touch(key);
        if let Some(old) = state.entries.insert(
            key.clone(),
            MemEntry {
                compact,
                bytes: est_bytes,
                seq,
            },
        ) {
            state.approx_bytes = state
                .approx_bytes
                .saturating_sub(old.bytes)
                .saturating_add(est_bytes);
        } else {
            state.approx_bytes = state.approx_bytes.saturating_add(est_bytes);
        }
        state.evict(self.max_entries, self.max_bytes);
        state.compact_if_needed();
    }
}

impl Default for BoundedMemoryParseBlobStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MEM_ENTRIES, DEFAULT_MAX_MEM_BYTES)
    }
}

impl ParseBlobStore for BoundedMemoryParseBlobStore {
    fn get_blob(&self, key: &BlobKey) -> Option<AstFileAnalysis> {
        self.get_compact_blob(key).map(|compact| compact.to_analysis())
    }

    fn get_compact_blob(&self, key: &BlobKey) -> Option<CompactAstAnalysis> {
        if key.parser_version != PARSE_SCHEMA_VERSION {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let found = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.entries.contains_key(key) {
                let seq = state.touch(key);
                let entry = state.entries.get_mut(key).expect("present");
                entry.seq = seq;
                let out = Some(entry.compact.clone());
                state.compact_if_needed();
                out
            } else {
                None
            }
        };
        let counter = if found.is_some() {
            &self.hits
        } else {
            &self.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        found
    }

    fn put_blob(&self, key: &BlobKey, analysis: &AstFileAnalysis) {
        if key.parser_version != PARSE_SCHEMA_VERSION
            || self.max_entries == 0
            || self.max_bytes == 0
        {
            return;
        }
        self.put_compact_blob(key, CompactAstAnalysis::from_analysis(analysis));
    }

    fn load_manifest(&self, _workspace_id: &str) -> Option<MerkleManifest> {
        None
    }
    fn save_manifest(&self, _workspace_id: &str, _manifest: &MerkleManifest) {}

    fn clear_memory(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.entries.clear();
        state.order.clear();
        state.approx_bytes = 0;
        state.entries.shrink_to_fit();
        state.order.shrink_to_fit();
    }
}

/// A [`ParseBlobStore`] that checks a bounded RAM store first, then an optional backing store,
/// promoting backing hits into RAM. Writes go to both; manifests delegate to the backing store.
pub struct LayeredParseBlobStore {
    memory: BoundedMemoryParseBlobStore,
    backing: Option<Arc<dyn ParseBlobStore>>,
}

impl LayeredParseBlobStore {
    pub fn new(backing: Option<Arc<dyn ParseBlobStore>>) -> Self {
        Self::with_memory_limits(backing, DEFAULT_MAX_MEM_ENTRIES, DEFAULT_MAX_MEM_BYTES)
    }
    pub fn with_memory_limits(
        backing: Option<Arc<dyn ParseBlobStore>>,
        max_entries: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            memory: BoundedMemoryParseBlobStore::new(max_entries, max_bytes),
            backing,
        }
    }
    pub fn memory(&self) -> &BoundedMemoryParseBlobStore {
        &self.memory
    }
}

impl ParseBlobStore for LayeredParseBlobStore {
    fn get_blob(&self, key: &BlobKey) -> Option<AstFileAnalysis> {
        if let Some(analysis) = self.memory.get_blob(key) {
            return Some(analysis);
        }
        let analysis = self.backing.as_ref().and_then(|b| b.get_blob(key))?;
        self.memory.put_blob(key, &analysis);
        Some(analysis)
    }
    fn get_compact_blob(&self, key: &BlobKey) -> Option<CompactAstAnalysis> {
        if let Some(compact) = self.memory.get_compact_blob(key) {
            return Some(compact);
        }
        let compact = self.backing.as_ref().and_then(|b| b.get_compact_blob(key))?;
        self.memory.put_compact_blob(key, compact.clone());
        Some(compact)
    }
    fn put_blob(&self, key: &BlobKey, analysis: &AstFileAnalysis) {
        self.memory.put_blob(key, analysis);
        if let Some(b) = &self.backing {
            b.put_blob(key, analysis);
        }
    }
    fn load_manifest(&self, workspace_id: &str) -> Option<MerkleManifest> {
        self.backing
            .as_ref()
            .and_then(|b| b.load_manifest(workspace_id))
    }
    fn save_manifest(&self, workspace_id: &str, manifest: &MerkleManifest) {
        if let Some(b) = &self.backing {
            b.save_manifest(workspace_id, manifest);
        }
    }
    /// Release RAM at both layers without dropping persisted parses or manifests.
    fn clear_memory(&self) {
        self.memory.clear_memory();
        if let Some(backing) = &self.backing {
            backing.clear_memory();
        }
    }
}
