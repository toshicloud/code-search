//! `TSHCS001`, the immutable base shard of a code search index: one sectioned, little-endian binary a store keeps
//! by key ([`crate::shard_store::IndexShardStore`]). [`ImmutableShard`] reads all search sections in place.
//!
//! The layout, every integer little-endian:
//!
//! - Header: the magic `TSHCS001`, the version `17` (`u32`), the doc count (`u32`), the section count (`u32`) and a
//!   directory of `(section id: u32, offset: u64, len: u64)`, one per section; each section starts 8-aligned.
//!   Section ids have no compression flags.
//! - [`SEC_PATHS`]: the paths sorted ascending, so a doc's base id is its rank: `offsets: [u32; N + 1]`, then the
//!   UTF-8 bytes.
//! - [`SEC_DOCS`]: one fixed record of [`DOC_RECORD_LEN`] bytes per base id: the raw digest, the content's
//!   offset and length in [`SEC_CONTENT`], raw length, line count, five field lengths, fallback symbols' start
//!   and count, and `FLAG_*` bits. For a custom hash the digest slot holds a zero-padded (offset, length)
//!   pair of u32s relative to the hash text tail immediately following the records.
//! - [`SEC_FALLBACK_SYMS`]: `count: u32`, `buf_len: u32`, one record per symbol of a file no AST parse covers
//!   (`name_off: u32, name_len: u32, kind: u8, is_test: u8, 0u16, start_line: u64, end_line: u64`), then the names.
//! - [`SEC_CONTENT`]: raw UTF-8 or deflated text, omitted for [`FLAG_CONTENT_EXTERNAL`] docs (zero offset and length).
//! - [`SEC_TERMS`]: `count: u32`, one `u32` restart offset per 16 strings, then sorted front-coded blocks.
//!   A restart stores length and UTF-8; other entries store shared bytes, suffix length and UTF-8 suffix (LEB128 lengths).
//! - [`SEC_FIELDS`]: five field headers (`total_tokens: u64, doc_count: u32, entry_count: u32, entries_off: u64,
//!   postings_off: u64, postings_len: u64`, offsets from the section's start), then a split index and blocks
//!   of 32 delta-coded terms with a posting base, packed frequency/codec and length (inline tf and doc
//!   for singletons). Posting payloads use LEB128, adaptive PEF/BP128 with block maxima, or bitmaps with frequencies.
//! - [`SEC_GRAPH`]: the call graph ([`graph_write`]): [`GRAPH_PARTS`] `(offset: u64, len: u64)` pairs from the
//!   section's start, then the hot parts back to back: the symbol pool laid out as [`SEC_TERMS`] is (ids 1-based, `0`
//!   none), a bit per doc the graph holds, per symbols, imports and refs byte offsets and their variable-width
//!   records, then per definitions, reference sites and re-exports a by-name index ascending by id and its rows.
//!   For refs and sites the data part is a block directory; both frame streams share a page-aligned cold range.
//!   The ref offsets are followed by a u32 count per doc so site bounds need no ref decode.
//! - [`SEC_TRIGRAMS`]: a 40-byte header, sorted (ASCII-folded and uppercase exact-case trigram, meta) entries,
//!   then postings and one bit per doc to search even on a miss. Both codec bits set omit ubiquitous lists.
//!   Bit 31 marks bitmaps; bit 30 marks adaptive PEF/BP128 blocks with skip headers.
//!   other entries use inline singletons or LEB128 deltas. Large directories split every 512 keys.
//! - [`SEC_COMPILER_EDGES`]: a CE01 compiler-edge store, or zero bytes when empty.
//! - [`SEC_MENTIONS`]: per-doc Blooms, block offsets and SHA-256 digests, independently deflated
//!   caller blocks and a front-coded table of names not already in the graph pool.
//! - Trailer: the SHA-256 of the preceding bytes except the separately sealed caller blocks and cold graph range.

#![cfg_attr(not(test), allow(dead_code, reason = "the index writes and reads base shards from the next stage on"))]

mod adaptive;
mod blocks;
mod graph_blocks;
pub(super) mod cold;
mod splits;
mod bp128;
mod pef;
mod delta;
#[cfg(test)]
mod delta_tests;
#[cfg(test)]
mod v17_tests;
pub(super) mod content_cache;
mod field_dir;
mod front;
pub(super) mod mentions;
pub(super) use front::terms_section as mention_table;
pub(crate) mod graph_read;
pub(crate) mod graph_write;
pub(super) mod postings;
mod read;
pub(crate) mod scratch;
pub(crate) mod trigram;
mod write;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v9;
#[cfg(test)]
mod trigram_tests;

#[allow(unused_imports, reason = "the index names the shard's types from the next stage on")]
pub use read::{ImmutableShard, ShardDoc};
#[allow(unused_imports, reason = "the index names the shard's types from the next stage on")]
pub(crate) use write::{
    EncodedShard, ShardDocInput, ShardFieldInput, ShardInput, encode_shard,
};
#[cfg(test)]
pub(crate) use write::{write_shard, write_shard_file_sliced, write_shard_with_compiler_edges};
#[allow(unused_imports, reason = "the index names the shard's types from the next stage on")]
pub(crate) use graph_read::GraphView;
#[allow(unused_imports, reason = "the index names the shard's types from the next stage on")]
pub(crate) use graph_write::{
    GraphDefInput, GraphImportInput, GraphRefInput, GraphRefSiteInput, GraphReexportInput, GraphSymbolInput,
    ShardGraphFileInput, ShardGraphInput,
};

use super::symbols::SymbolKind;

/// The first eight bytes of every shard.
pub(crate) const MAGIC: &[u8; 8] = b"TSHCS001";
/// v16 independently seals graph blocks and omits redundant exact-case postings.
/// v17 tags Elias-Fano partitions and packs the final partial block.
pub(crate) const VERSION: u32 = 17;
// Both codec bits together are reserved for directory-only trigrams.
const FLAG_OMITTED_ALL: u64 = FLAG_BITSET | FLAG_BP128;
const FLAG_BITSET: u64 = 1 << 31;
/// Bit 30 of `meta`: safe scalar BP128 delta-packed blocks with skip headers (`df >= 128`, non-bitset).
const FLAG_BP128: u64 = 1 << 30;
/// Mask of the 30-bit document frequency stored in the low word of `meta`.
const META_DF_MASK: u64 = 0x3FFF_FFFF;

pub(crate) const SEC_PATHS: u32 = 1;
pub(crate) const SEC_DOCS: u32 = 2;
pub(crate) const SEC_FALLBACK_SYMS: u32 = 3;
pub(crate) const SEC_CONTENT: u32 = 4;
pub(crate) const SEC_TERMS: u32 = 5;
pub(crate) const SEC_FIELDS: u32 = 6;
pub(crate) const SEC_GRAPH: u32 = 7;
pub(crate) const SEC_TRIGRAMS: u32 = 8;
pub(crate) const SEC_COMPILER_EDGES: u32 = 9;
pub(crate) const SEC_MENTIONS: u32 = 10;
/// Every section, in the order the writer lays them out; a shard holds each exactly once.
const SECTIONS: [u32; 10] = [
    SEC_PATHS, SEC_DOCS, SEC_FALLBACK_SYMS, SEC_CONTENT, SEC_TERMS, SEC_FIELDS, SEC_GRAPH, SEC_TRIGRAMS,
    SEC_COMPILER_EDGES, SEC_MENTIONS,
];

/// Magic, version, doc count and section count.
const HEADER_FIXED_LEN: usize = 8 + 4 + 4 + 4;
/// One directory entry: section id, offset, length.
const DIR_ENTRY_LEN: usize = 4 + 8 + 8;
/// The header with its full directory.
const HEADER_LEN: usize = HEADER_FIXED_LEN + DIR_ENTRY_LEN * SECTIONS.len();
/// The trailing SHA-256.
const DIGEST_LEN: usize = 32;
/// Every section starts at a multiple of this.
const SECTION_ALIGN: usize = 8;

/// The five fields, in their order in [`SEC_FIELDS`] and in a doc's field lengths.
pub(crate) const FIELD_COUNT: usize = 5;
pub(crate) const FIELD_PROD_SYMBOL: usize = 0;
pub(crate) const FIELD_TEST_SYMBOL: usize = 1;
pub(crate) const FIELD_PATH: usize = 2;
pub(crate) const FIELD_DOC_HEADER: usize = 3;
pub(crate) const FIELD_BODY: usize = 4;

/// Bound on caller-supplied non-hex hash text in the optional tail.
const MAX_CUSTOM_HASH_LEN: usize = 71;
/// One [`SEC_DOCS`] record.
const DOC_RECORD_LEN: usize = 32 + 8 + 4 + 4 + 4 + 4 * FIELD_COUNT + 4 + 4 + 4;

pub(crate) const FLAG_IS_TEST_FILE: u32 = 1;
pub(crate) const FLAG_BODY_TRUNCATED: u32 = 1 << 1;
pub(crate) const FLAG_CONTENT_DEFLATED: u32 = 1 << 2;
pub(crate) const FLAG_HAS_SHA256: u32 = 1 << 3;
pub(crate) const FLAG_HAS_SHA256_ASCII: u32 = 1 << 4;
const FLAG_CONTENT_EXTERNAL: u32 = 1 << 5;
const FLAG_IS_GENERATED: u32 = 1 << 6;
const FLAG_IS_FIXTURE: u32 = 1 << 7;
const KNOWN_FLAGS: u32 = FLAG_IS_TEST_FILE | FLAG_BODY_TRUNCATED | FLAG_CONTENT_DEFLATED
    | FLAG_HAS_SHA256 | FLAG_HAS_SHA256_ASCII | FLAG_CONTENT_EXTERNAL | FLAG_IS_GENERATED | FLAG_IS_FIXTURE;

/// One [`SEC_FALLBACK_SYMS`] record.
const SYM_RECORD_LEN: usize = 4 + 4 + 1 + 1 + 2 + 8 + 8;
/// One [`SEC_FIELDS`] field header.
const FIELD_HEADER_LEN: usize = 8 + 4 + 4 + 8 + 8 + 8;
/// One `(term_id, meta)` entry.
const ENTRY_LEN: usize = 4 + 8;
/// A `meta` holding its one doc inline.
const META_INLINE: u64 = 1 << 63;
/// The 31 bits of a `meta`'s high half that hold a doc or a byte offset.
const META_HIGH_MASK: u64 = 0x7FFF_FFFF;
/// The most docs, and the most posting bytes per field, a shard holds: what 31 bits name.
const MAX_ADDRESS: usize = 0x7FFF_FFFF;

/// The parts of [`SEC_GRAPH`], in their order: the symbol pool, the docs-with-a-graph bits, the symbol offsets and
/// records, the import offsets and records, the ref offsets and records, then the index and rows of definitions,
/// reference sites and re-exports by name.
const GRAPH_PAGE: usize = 4096;
const GRAPH_PARTS: usize = 16;
const GP_REF_FRAMES: usize = 14;
const GP_SITE_FRAMES: usize = 15;
const GP_POOL: usize = 0;
const GP_HAS_GRAPH: usize = 1;
const GP_SYM_OFFSETS: usize = 2;
const GP_IMP_OFFSETS: usize = 4;
const GP_REF_OFFSETS: usize = 6;
const GP_DEFS_INDEX: usize = 8;
const GP_REFS_INDEX: usize = 10;
const GP_REEXPORTS_INDEX: usize = 12;
/// The `(offset, len)` pairs that open [`SEC_GRAPH`].
const GRAPH_HEADER_LEN: usize = 16 * GRAPH_PARTS;
/// A by-name index entry: `(sym_id, byte_start)` over its rows.
const GRAPH_INDEX_LEN: usize = 8;
const GRAPH_SKIP_STRIDE: usize = 64;

/// Inline move-to-front state, local to one restart block. Zero is a
/// literal; positive codes are one-based slots (never an unfilled slot).
struct Recent<T, const N: usize>([Option<T>; N]);

impl<T: Copy, const N: usize> Default for Recent<T, N> {
    fn default() -> Self { Self([None; N]) }
}

impl<T: Copy + PartialEq, const N: usize> Recent<T, N> {
    fn encode(&mut self, value: T) -> u8 {
        if let Some(i) = self.0.iter().position(|v| *v == Some(value)) {
            self.0[..=i].rotate_right(1);
            return i as u8 + 1;
        }
        self.insert(value);
        0
    }

    fn insert(&mut self, value: T) -> T {
        self.0.rotate_right(1);
        self.0[0] = Some(value);
        value
    }

    fn recall(&mut self, code: u8) -> Option<T> {
        let n = code as usize;
        let value = self.0.get(n.checked_sub(1)?)?.as_ref().copied()?;
        self.0[..n].rotate_right(1);
        Some(value)
    }
}
const ROW_STRIDE: usize = 128;
/// A ref's `enclosing_idx` naming no symbol.
const NO_ENCLOSING: u32 = u32::MAX;

/// A [`SymbolKind`]'s code in [`SEC_FALLBACK_SYMS`] and [`SEC_GRAPH`]; a new kind fails to compile here until it has one.
fn kind_code(kind: SymbolKind) -> u8 {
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

/// The [`SymbolKind`] `code` names, where it names one.
fn kind_from_code(code: u8) -> Option<SymbolKind> {
    const KINDS: [SymbolKind; 14] = [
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
    KINDS.get(usize::from(code)).copied()
}


/// `len` bytes of `bytes` at `off`, where they are all there.
fn slice_at(bytes: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    bytes.get(off..off.checked_add(len)?)
}

fn u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(slice_at(bytes, off, 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(slice_at(bytes, off, 8)?.try_into().ok()?))
}

/// A `u64` offset or length as a `usize`, where it fits.
fn usize_at(bytes: &[u8], off: usize) -> Option<usize> {
    usize::try_from(u64_at(bytes, off)?).ok()
}

/// Appends `value` as an unsigned LEB128 varint.
pub(super) fn push_varint(out: &mut Vec<u8>, value: u32) {
    push_varint_u64(out, u64::from(value));
}

fn push_varint_u64(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7F) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn zigzag_encode(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

/// The unsigned LEB128 `u32` at `*pos`, advancing past it; `None` past the end or for more than 32 bits.
pub(super) fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut value = 0u32;
    for shift in [0u32, 7, 14, 21, 28] {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        let low = u32::from(byte & 0x7F);
        if shift == 28 && low > 0x0F {
            return None;
        }
        value |= low << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}
