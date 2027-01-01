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
/// v5 marks the references that declare a supertype (`impl Trait for Type`, `implements`, `extends`).
pub const PARSE_SCHEMA_VERSION: u32 = 5;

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
const MAX_BINARY_BYTES: usize = 4 * 1024 * 1024;
const MAX_BINARY_ITEMS: usize = 262_144;

impl ParsedFileBlob {
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PARSED_BLOB_BINARY_MAGIC);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        put_uint(&mut out, self.analysis.symbols.len());
        for sym in &self.analysis.symbols {
            put_str(&mut out, &sym.def.name);
            out.push(kind_tag(sym.def.kind));
            put_uint(&mut out, sym.def.start_line);
            put_uint(&mut out, sym.def.end_line);
            out.push(u8::from(sym.is_test) | (u8::from(sym.container.is_some()) << 1));
            if let Some(container) = &sym.container {
                put_str(&mut out, container);
            }
        }
        put_uint(&mut out, self.analysis.imports.len());
        for import in &self.analysis.imports {
            put_str(&mut out, &import.local_name);
            put_str(&mut out, &import.imported_name);
            put_str(&mut out, &import.module_path);
            out.push(u8::from(import.is_reexport));
            put_uint(&mut out, import.line);
        }
        put_uint(&mut out, self.analysis.refs.len());
        for site in &self.analysis.refs {
            put_str(&mut out, &site.target_name);
            out.push(
                u8::from(site.is_call)
                    | (u8::from(site.is_in_test) << 1)
                    | (u8::from(site.receiver.is_some()) << 2)
                    | (u8::from(site.enclosing_symbol.is_some()) << 3)
                    | (u8::from(site.is_implements) << 4),
            );
            if let Some(receiver) = &site.receiver {
                put_str(&mut out, receiver);
            }
            if let Some(index) = site.enclosing_symbol {
                put_uint(&mut out, index);
            }
            put_uint(&mut out, site.line);
        }
        out
    }

    /// Decode one complete frame. The store checks the schema against the requested key.
    pub fn decode_binary(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BINARY_BYTES {
            return None;
        }
        let (version, rest) = bytes
            .strip_prefix(PARSED_BLOB_BINARY_MAGIC)?
            .split_first_chunk()?;
        let schema_version = u32::from_le_bytes(*version);
        let mut input = BlobReader(rest);
        let symbols = input.items(5, |r| {
            let def = SymbolDef {
                name: r.string()?,
                kind: *SYMBOL_KINDS.get(usize::from(r.byte()?))?,
                start_line: r.uint()?,
                end_line: r.uint()?,
            };
            let flags = r.flags(0b11)?;
            let container = if flags & 2 != 0 {
                Some(r.string()?)
            } else {
                None
            };
            Some(IndexedSymbol {
                def,
                container,
                is_test: flags & 1 != 0,
            })
        })?;
        let imports = input.items(5, |r| {
            Some(ImportEntry {
                local_name: r.string()?,
                imported_name: r.string()?,
                module_path: r.string()?,
                is_reexport: r.flags(1)? != 0,
                line: r.uint()?,
            })
        })?;
        let refs = input.items(3, |r| {
            let target_name = r.string()?;
            let flags = r.flags(0b1_1111)?;
            Some(RefSite {
                target_name,
                is_call: flags & 1 != 0,
                is_in_test: flags & 2 != 0,
                is_implements: flags & 16 != 0,
                receiver: if flags & 4 != 0 {
                    Some(r.string()?)
                } else {
                    None
                },
                enclosing_symbol: if flags & 8 != 0 {
                    Some(r.uint()?)
                } else {
                    None
                },
                line: r.uint()?,
            })
        })?;
        input.0.is_empty().then_some(Self {
            schema_version,
            analysis: AstFileAnalysis {
                symbols,
                imports,
                refs,
            },
        })
    }

    /// Decode a TPB1 frame directly into a flat arena with zero per-item `String` allocations.
    pub fn decode_binary_compact(bytes: &[u8]) -> Option<(u32, CompactAstAnalysis)> {
        if bytes.len() > MAX_BINARY_BYTES {
            return None;
        }
        let (version, rest) = bytes
            .strip_prefix(PARSED_BLOB_BINARY_MAGIC)?
            .split_first_chunk()?;
        let schema_version = u32::from_le_bytes(*version);
        let mut input = BlobReader(rest);
        let sym_count = input.count(5)?;
        let mut builder = CompactAstBuilder::with_capacity(sym_count, 0, 0);
        for _ in 0..sym_count {
            let name = input.str_ref()?;
            let kind = *SYMBOL_KINDS.get(usize::from(input.byte()?))?;
            let start_line = input.uint()?;
            let end_line = input.uint()?;
            let flags = input.flags(0b11)?;
            let container = if flags & 2 != 0 {
                Some(input.str_ref()?)
            } else {
                None
            };
            if !builder.push_symbol(name, kind, start_line, end_line, container, flags & 1 != 0) {
                return None;
            }
        }
        let imp_count = input.count(5)?;
        for _ in 0..imp_count {
            let local_name = input.str_ref()?;
            let imported_name = input.str_ref()?;
            let module_path = input.str_ref()?;
            let is_reexport = input.flags(1)? != 0;
            let line = input.uint()?;
            if !builder.push_import(local_name, imported_name, module_path, is_reexport, line) {
                return None;
            }
        }
        let ref_count = input.count(3)?;
        for _ in 0..ref_count {
            let target_name = input.str_ref()?;
            let flags = input.flags(0b1_1111)?;
            let receiver = if flags & 4 != 0 {
                Some(input.str_ref()?)
            } else {
                None
            };
            let enclosing_symbol = if flags & 8 != 0 {
                Some(input.uint()?)
            } else {
                None
            };
            let line = input.uint()?;
            if !builder.push_ref(
                target_name,
                receiver,
                enclosing_symbol,
                line,
                flags & 1 != 0,
                flags & 2 != 0,
                flags & 16 != 0,
            ) {
                return None;
            }
        }
        input.0.is_empty().then(|| (schema_version, builder.finish()))
    }

    /// Read either a TPB1 frame or a legacy JSON parse.
    pub fn decode_any(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(PARSED_BLOB_BINARY_MAGIC) {
            Self::decode_binary(bytes)
        } else {
            serde_json::from_slice(bytes).ok()
        }
    }

    /// Read either a TPB1 frame or a legacy JSON parse directly into a flat arena.
    pub fn decode_any_compact(bytes: &[u8]) -> Option<(u32, CompactAstAnalysis)> {
        if bytes.starts_with(PARSED_BLOB_BINARY_MAGIC) {
            Self::decode_binary_compact(bytes)
        } else {
            let blob: Self = serde_json::from_slice(bytes).ok()?;
            Some((
                blob.schema_version,
                CompactAstAnalysis::from_analysis(&blob.analysis),
            ))
        }
    }
}

// TPB1 tags are fixed independently of the declaration order of SymbolKind.
fn kind_tag(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Function => 0,
        SymbolKind::Struct => 1,
        SymbolKind::Enum => 2,
        SymbolKind::Trait => 3,
        SymbolKind::Impl => 4,
        SymbolKind::Type => 5,
        SymbolKind::Const => 6,
        SymbolKind::Module => 7,
        SymbolKind::Class => 8,
        SymbolKind::Interface => 9,
        SymbolKind::Message => 10,
        SymbolKind::Service => 11,
        SymbolKind::Rpc => 12,
        SymbolKind::Variant => 13,
    }
}

const SYMBOL_KINDS: [SymbolKind; 14] = [
    SymbolKind::Function,
    SymbolKind::Struct,
    SymbolKind::Enum,
    SymbolKind::Trait,
    SymbolKind::Impl,
    SymbolKind::Type,
    SymbolKind::Const,
    SymbolKind::Module,
    SymbolKind::Class,
    SymbolKind::Interface,
    SymbolKind::Message,
    SymbolKind::Service,
    SymbolKind::Rpc,
    SymbolKind::Variant,
];

fn put_uint(out: &mut Vec<u8>, mut n: usize) {
    while n >= 128 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_uint(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

struct BlobReader<'a>(&'a [u8]);

impl<'a> BlobReader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(byte)
    }

    fn flags(&mut self, mask: u8) -> Option<u8> {
        let byte = self.byte()?;
        (byte & !mask == 0).then_some(byte)
    }

    fn uint(&mut self) -> Option<usize> {
        let mut n = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            // Only bit 63 remains in the tenth byte. Reject redundant high zero groups too.
            if (shift == 63 && byte > 1) || (shift != 0 && byte == 0) {
                return None;
            }
            n |= u64::from(byte & 0x7f) << shift;
            if byte < 128 {
                return usize::try_from(n).ok();
            }
        }
        None
    }

    fn str_ref(&mut self) -> Option<&'a str> {
        let len = self.uint()?;
        let (bytes, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        std::str::from_utf8(bytes).ok()
    }

    fn string(&mut self) -> Option<String> {
        Some(self.str_ref()?.to_owned())
    }

    fn count(&mut self, min_bytes: usize) -> Option<usize> {
        let count = self.uint()?;
        if count > MAX_BINARY_ITEMS || count > self.0.len() / min_bytes {
            return None;
        }
        Some(count)
    }

    fn items<T>(
        &mut self,
        min_bytes: usize,
        mut read: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let count = self.count(min_bytes)?;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(read(self)?);
        }
        Some(values)
    }
}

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
pub const DEFAULT_MAX_MEM_ENTRIES: usize = 4_096;

/// Default approximate byte budget for a [`BoundedMemoryParseBlobStore`].
pub const DEFAULT_MAX_MEM_BYTES: usize = 32 * 1024 * 1024;

/// Approximate heap bytes of a stored parse: a base for the key and blob, plus per-entry struct and string
/// costs (`.len() + 16` overhead for each non-empty optional string), so eviction tracks real RAM.
fn estimate_compact_blob_bytes(key: &BlobKey, analysis: &CompactAstAnalysis) -> usize {
    let mut total = 128usize.saturating_add(key.content_sha256.len());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ParsedFileBlob {
        let symbols = SYMBOL_KINDS
            .iter()
            .enumerate()
            .map(|(i, &kind)| IndexedSymbol {
                def: SymbolDef {
                    name: format!("名{i}"),
                    kind,
                    start_line: 127,
                    end_line: 16_384,
                },
                container: (i % 2 == 0).then(|| "Outer".into()),
                is_test: i % 3 == 0,
            })
            .collect();
        let imports = vec![ImportEntry {
            local_name: "alias".into(),
            imported_name: "thing".into(),
            module_path: "a".repeat(128),
            is_reexport: true,
            line: 128,
        }];
        let refs = (0..32)
            .map(|bits| RefSite {
                target_name: "alias".into(),
                receiver: (bits & 4 != 0).then(|| "self".into()),
                enclosing_symbol: (bits & 8 != 0).then_some(0),
                is_call: bits & 1 != 0,
                is_in_test: bits & 2 != 0,
                is_implements: bits & 16 != 0,
                line: usize::MAX,
            })
            .collect();
        ParsedFileBlob {
            schema_version: PARSE_SCHEMA_VERSION,
            analysis: AstFileAnalysis {
                symbols,
                imports,
                refs,
            },
        }
    }

    #[test]
    fn binary_round_trip_all_kinds_flags_and_legacy_json() {
        let blob = sample();
        let frame = blob.encode_binary();
        assert_eq!(&frame[..4], b"TPB1");
        assert_eq!(&frame[4..8], &PARSE_SCHEMA_VERSION.to_le_bytes());
        assert_eq!(ParsedFileBlob::decode_binary(&frame).as_ref(), Some(&blob));
        assert_eq!(ParsedFileBlob::decode_any(&frame).as_ref(), Some(&blob));
        let json = serde_json::to_vec(&blob).unwrap();
        assert_eq!(ParsedFileBlob::decode_any(&json), Some(blob));
    }

    #[test]
    fn binary_rejects_truncation_corrupt_fields_and_trailing_bytes() {
        let mut frame = sample().encode_binary();
        for end in 0..frame.len() {
            assert!(
                ParsedFileBlob::decode_binary(&frame[..end]).is_none(),
                "{end}"
            );
        }
        frame.push(0);
        assert!(ParsedFileBlob::decode_any(&frame).is_none());
        // One one-byte symbol, no imports or references.
        let mut small = *b"TPB1\x04\0\0\0\x01\x01x\0\x01\x01\0\0\0";
        assert!(ParsedFileBlob::decode_binary(&small).is_some());
        for pos in [0, 10, 11, 14] {
            // magic, UTF-8, kind, flags
            let saved = small[pos];
            small[pos] = 0xff;
            assert!(ParsedFileBlob::decode_binary(&small).is_none());
            small[pos] = saved;
        }
        for last in [0, 2, 0x80] {
            let mut bad = small[..12].to_vec();
            bad.extend([0x80; 9]);
            bad.extend([last, 1, 0, 0, 0]);
            assert!(ParsedFileBlob::decode_binary(&bad).is_none());
        }
    }

    #[test]
    fn binary_bounds_frames_and_vector_counts() {
        let mut bytes = b"TPB1\x04\0\0\0\0\0".to_vec();
        put_uint(&mut bytes, MAX_BINARY_ITEMS + 1);
        bytes.resize(bytes.len() + (MAX_BINARY_ITEMS + 1) * 3, 0);
        assert!(ParsedFileBlob::decode_binary(&bytes).is_none());
        let mut blob = sample();
        blob.analysis.imports[0].module_path = "x".repeat(MAX_BINARY_BYTES);
        assert!(ParsedFileBlob::decode_binary(&blob.encode_binary()).is_none());
    }

    #[test]
    fn clear_memory_reaches_front_and_backing_ram() {
        let backing = Arc::new(BoundedMemoryParseBlobStore::default());
        let store = LayeredParseBlobStore::new(Some(backing.clone()));
        let key = BlobKey::new(AstLang::Rust, "0".repeat(64));
        store.put_blob(&key, &sample().analysis);
        assert_eq!((store.memory().blob_count(), backing.blob_count()), (1, 1));
        store.clear_memory();
        assert_eq!((store.memory().blob_count(), backing.blob_count()), (0, 0));
    }

    #[test]
    fn decode_binary_compact_matches_legacy_decode() {
        let blob = sample();
        let frame = blob.encode_binary();
        let (version, compact) = ParsedFileBlob::decode_binary_compact(&frame).expect("compact decode");
        assert_eq!(version, blob.schema_version);
        assert_eq!(compact.to_analysis(), blob.analysis);
        assert!(ParsedFileBlob::decode_binary_compact(&frame[..frame.len() - 1]).is_none());
        let (json_ver, json_compact) = ParsedFileBlob::decode_any_compact(&serde_json::to_vec(&blob).unwrap()).expect("json compact");
        assert_eq!(json_ver, blob.schema_version);
        assert_eq!(json_compact.to_analysis(), blob.analysis);
    }
}
