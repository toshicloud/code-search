# Shard Format (v17), `.tshdelta` Overlays & Memory Tuning

To keep startup fast and resident memory minimal across multiple git worktrees, `toshi-code-search` persists sealed repositories as read-only, zero-copy memory-mapped binary shards (`TSHCS001` **v17**) paired with lightweight delta segments (`TSHCD001` **`.tshdelta`**).

## `TSHCS001` v17 Immutable Shard Layout

Every `.tshidx` file is little-endian, 8-byte section-aligned, and verified by a trailing 32-byte SHA-256 seal (`DIGEST_LEN = 32`).

```text
+-------------------------------------------------------------------+
| Fixed Header (20 B):                                              |
|   magic = "TSHCS001" (8 B) | version = 17 (u32)                   |
|   doc_count (u32)          | section_count = 10 (u32)             |
+-------------------------------------------------------------------+
| Section Directory (10 × 20 B = 200 B):                            |
|   [section_id: u32, offset: u64, length: u64] × 10                |
+-------------------------------------------------------------------+
| Sections (each 8-byte aligned, non-overlapping):                  |
|   1  SEC_PATHS          Sorted paths (base_id = rank)             |
|   2  SEC_DOCS           Fixed per-doc metadata records            |
|   3  SEC_FALLBACK_SYMS  Symbols for non-AST files                 |
|   4  SEC_CONTENT        Optional inline UTF-8/deflated content    |
|   5  SEC_TERMS          Front-coded sorted term dictionary        |
|   6  SEC_FIELDS         5 BM25F inverted indexes (PEF/BP128/...)  |
|   7  SEC_GRAPH          Symbol pool, defs, imports, lazy frames   |
|   8  SEC_TRIGRAMS       Pruned ASCII/exact trigram postings       |
|   9  SEC_COMPILER_EDGES Optional SCIP compiler call edges         |
|  10  SEC_MENTIONS       Per-doc Bloom filters + sealed frames     |
+-------------------------------------------------------------------+
| Trailing SHA-256 Seal (32 B)                                      |
+-------------------------------------------------------------------+
```

### Adaptive Per-Block `PEF` / `BP128` Postings (`SEC_FIELDS` & `SEC_TRIGRAMS`)

Each posting list selects the tightest representation for its document frequency (`df`):

| Regime | Encoding | Notes |
| --- | --- | --- |
| `df == 1` | **Inline** (`META_INLINE`) | Single `(doc_id, tf)` stored directly inside the 64-bit directory metadata word — 0 posting bytes. |
| `2 <= df < 16` | **VByte** | Delta-encoded varints (`doc_id`, `tf`). |
| `16 <= df <= docs / 8` | **Adaptive `PEF` / `BP128` blocks** (`FLAG_BP128`) | Partitioned into blocks of up to `128` docs with skip headers `(last_doc, max_tf, byte_len)` for Block-Max WAND pruning. Each block uses bit 7 (`0x80`) of its header byte to choose **whichever is strictly smaller**: **Partitioned Elias-Fano (`PEF`)** (`0x80 \| low_bits`) or **scalar `BP128`** (`doc_width <= 32`). Because path-ordered doc IDs cluster tightly within crates/directories with occasional inter-crate jumps, PEF saves ~10–21% over unpatched BP128 without breaking `SEC_PATHS` binary search. |
| `df > docs / 8` | **Bitset** (`FLAG_BITSET`) | Dense `ceil(docs / 8)` bitmap (+ TF stream for `SEC_FIELDS`). |
| Trigrams `df > docs / 3` | **Omitted** (`FLAG_OMITTED_ALL`) | Directory-only marker for ubiquitous trigrams; folded fallback handles rare exact-case variants cleanly. |

### Lazy SHA-256 Frames & Bounded LRU Caches (`SEC_GRAPH` & `SEC_MENTIONS`)

- Both `SEC_GRAPH` (`GP_REF_FRAMES`, `GP_SITE_FRAMES`) and `SEC_MENTIONS` store independently deflated frames (`miniz_oxide`, pure Rust) committed by per-frame SHA-256 digests in their block directories, placed at the tail of the section so hot `search` traffic never faults cold graph or mention pages into RSS.
- `ImmutableShard` maintains shared, bounded **64-block / 2 MiB LRU caches** per stream (`refs`, `sites`, and `mentions`) so repeated `trace` and `caller_check` calls avoid redundant inflate + SHA-256 work.
- `ImmutableShard::clear_decoded_caches(&self)` drops all cached decoded frames back to 0 B; `DiskShardStore::advise_idle_shards()` invokes it alongside `madvise(MADV_DONTNEED)` on idle sweeps.

### Bounded Cold Builder (SPIMI)

Cold builds stream shard sections through a 64 KiB `BufWriter` using a bounded SPIMI spill budget (`12 MiB` run cap, parallel block compression) and external-content mode (`FLAG_CONTENT_EXTERNAL`, zero bytes in `SEC_CONTENT`) backed by SHA-256-verified on-disk reads (`DiskContentBacking`) with a racy-safe verified snippet cache (`128` files / `4 MiB`).

## Nearest-Shard Partial Reopen & `TSHCD001` `.tshdelta` Segments

When opening a workspace or linked git worktree:

1. **Exact `.tshdelta` match**: If `<shard_key>.tshdelta` exists and validates (magic `TSHCD001`, version `1`, trailing SHA-256 seal), and its referenced `base_key` shard opens cleanly from the shard store, `CodeSearchIndex::reopen_delta_in` mounts the mmap'd base shard, applies tombstones for `removed_paths`, and replays the tiny embedded v17 `delta_shard` directly — **zero source file reads and zero Tree-sitter re-parses**.
2. **Nearest-shard partial reopen (`>= 70%` overlap)**: Otherwise, `walk_reopen` scores candidate shards from the workspace manifest and repository lineage using only `SEC_PATHS` and `SEC_DOCS`. When overlap is `>= 70%`, unchanged files mount directly from the shared base shard and only modified/added files are read and parsed.
3. **Persisting small overlays**: When a partial reopen produces a small live delta (`0 < delta_files <= max(64, base_docs / 10)`), the server persists a compact `<exact_key>.tshdelta` (capped at `4 MiB`) instead of rewriting the full `.tshidx` shard. Corrupt/truncated delta files or missing base shards fail closed and fall back to a normal walk.

## Memory & Linux `jemalloc` Tuning

`toshi-code-search-server` provides an opt-in `jemalloc` feature on Linux (`crates/toshi-code-search-server/src/allocator.rs`) that routes **both Rust allocations and Tree-sitter's C allocations** (`ts_set_allocator`) through a tightly tuned `tikv-jemallocator` configuration:

```text
narenas:2,background_thread:false,dirty_decay_ms:0,muzzy_decay_ms:0,
oversize_threshold:4194304,thp:never,metadata_thp:disabled,tcache_max:4096
```

### Embedding in a Custom Wrapper Binary

Downstream Rust binaries wrapping `toshi-code-search-server` get identical allocator behavior in two lines (with zero direct `tikv-jemallocator` dependency):

```rust,ignore
// Cargo.toml:
// [features]
// jemalloc = ["toshi-code-search-server/jemalloc"]

toshi_code_search_server::install_linux_jemalloc!();

fn main() {
    toshi_code_search_server::allocator::init_allocator();
    std::process::exit(toshi_code_search_server::run());
}
```

- `install_linux_jemalloc!()` defines `#[global_allocator]` and `_rjem_malloc_conf` on Linux when `feature = "jemalloc"` is enabled (and expands to nothing otherwise).
- `allocator::init_allocator()` routes Tree-sitter's C allocator (`ts_set_allocator`), registers `set_allocator_purge_hook(purge_allocator)` (`arena.4096.purge` + `thread.idle`), and registers `set_thread_idle_hook(purge_thread_idle)` (`thread.idle` on worker retirement and idle transitions).