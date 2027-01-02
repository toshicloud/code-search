# Architecture & Ranking

`toshicloud/code-search` is structured as a five-crate workspace with strict dependency and `unsafe` boundaries so host applications (CLI tools, editors, or coding agents) can embed the lightweight client or pure-Rust core without pulling Tree-sitter grammars or OS I/O into unrelated binaries.

## Five-Crate Layering

```text
toshi-code-search-outline (std only, #![forbid(unsafe_code)])
        ▲
        │
toshi-code-search-client  (globset + serde + serde_json, #![forbid(unsafe_code)])
        ▲                         ▲
        │                         │
        │                 toshi-code-search  (14 tree-sitter grammars, BM25F, graph, v17 shards, #![forbid(unsafe_code)])
        │                         ▲
        └────────────┬────────────┘
                     │
         toshi-code-search-workspace  (Fs trait, Lazy-AST, trace/skeleton/atlas/slice, #![forbid(unsafe_code)])
                     ▲
                     │
         toshi-code-search-server  (CLI, UDS/stdio JSON-RPC v2, DiskFs/dirfd, inotify, mmap shards, opt-in jemalloc)
```

- **`toshi-code-search-outline`**: Zero-dependency outline extractors for non-AST structured files (`.proto`, `.wgsl`, `.md`, `.toml`, `.yaml`, `.json`, `.sh`, `.html`, `.css`) plus shared bounded-header formatting helpers.
- **`toshi-code-search`**: Pure-memory engine operating strictly on `(path, bytes)`. Owns AST extraction across 14 Tree-sitter grammars, incremental field-weighted BM25F + Block-Max WAND scoring, AST & SCIP call graphs, lexical `caller_check` mention facts, `TSHCS001` v17 immutable shards, and `TSHCD001` `.tshdelta` overlay segments.
- **`toshi-code-search-client`**: Minimal dependency footprint (`globset`, `serde`, `serde_json` — zero `tree-sitter`/`ignore`/`regex`). Holds the supervised JSON-RPC v2 client (`CodeSearchClient`), sidecar environment configuration (`ClientConfig::from_env`, `SpawnLimits::from_env`), and the canonical shared `spec` and `git_history` request/diff types re-exported by `toshi-code-search-workspace`.
- **`toshi-code-search-workspace`**: Orchestrates walks, Merkle manifests, content-addressed parse caches, read-policy enforcement, streaming Lazy-AST cold search, `trace`/`skeleton`/`atlas`/`slice` formatters, time-budgeted git co-change, and generation-cached verification command discovery over an abstract `Fs` trait.
- **`toshi-code-search-server`**: Concrete local runtime implementing pinned `openat`/`O_NOFOLLOW` filesystem traversal (`DiskFs`), isolated foreground/background `BatchPool`s, Linux `inotify` freshness watching, mmap'd shard & `.tshdelta` storage, shared multi-workspace LRU pooling, UDS/stdio RPC server, CLI, and opt-in Linux `jemalloc` routing.

## Cold-to-Warm Query Lifecycle

1. **Zero-wait cold `search` / `auto` (Lazy-AST)**:
   - On an unindexed workspace (or cold `path_prefix` subtree), `search` and `auto` run a zero-hash streaming **Lazy-AST** pass (`scan_raw_batch` with parent-directory grouped FD caching and SIMD ASCII-lowercase prefiltering) that parses only the top-ranked candidate files (up to `32`) instead of blocking on a full repository build.
   - For policy-scoped full-workspace requests, a deduplicated background prewarm walk runs concurrently on the isolated low-priority `BG_POOL` so foreground queries are never starved and subsequent calls promote seamlessly to the warm shard.
2. **Warm mmap'd index + live overlay**:
   - Once indexed, the workspace mounts a read-only zero-copy mmap'd `ImmutableShard` (`BaseLayer`) underneath a small in-memory `Overlay` holding post-seal edits and tombstones.
   - Sibling git worktrees sharing the same repository lineage mount the same `Arc<ImmutableShard>` (`Weak`-cached by content key) and reuse `>= 70%` overlapping base shards + `.tshdelta` segments without re-parsing unchanged files.
3. **Event-driven freshness (`inotify` + racy-safe checks)**:
   - On Linux, `WorkspaceWatcher` tracks directory trees in a compact sorted `WatchMap` (`Vec<(RawFd, Arc<str>)>`). Clean watch-hit requests skip `.git/index` loading and re-statting entirely; dirty paths are incrementally re-indexed in milliseconds.
   - `CompactPathMap` interns identical sorted path slices across sibling worktrees via a `Weak`-backed table, and `FileSig` packs stat signatures into 32 bytes.
4. **Idle reclamation**:
   - Burst worker threads in `BatchPool` retire after `3 s` idle, flushing thread-local Tree-sitter parsers, scan buffers, and jemalloc tcaches (`set_thread_idle_hook`).
   - Idle sweeps run `advise_idle_shards()` (`clear_decoded_caches()` + `MADV_DONTNEED`), clear transient caches (`verify` manifest LRU, snippet cache, interned dead path tables, L1 parse blobs), and invoke the allocator purge hook (`arena.4096.purge` + `thread.idle`).

## Search Ranking Pipeline

`CodeSearchIndex` combines five BM25F fields with exact Block-Max WAND pruning:

| Field | Weight / Role |
| --- | --- |
| `prod_symbol` | Production symbol declarations (`fn`, `struct`, `enum`, `trait`, `class`, `interface`, `impl`, etc.). |
| `test_symbol` | Declarations inside test files/modules (attenuated by default unless query/glob asks for tests). |
| `path` | Workspace-relative path & filename segments. |
| `doc_header` | Leading doc comments and file/module doc headers. |
| `body` | Code identifiers, camelCase/snake_case sub-tokens, and body text. |

Additional ranking signals applied deterministically before truncation:

- **Exact & primary declaration boost**: Prefers primary definitions over incidental references or re-exports, using call-graph authority to break ties among homonymous definitions.
- **IDF-weighted multi-concept coverage & morphological matching**: On conceptual multi-term queries (3+ concepts), rewards files covering all/most distinct query concepts (including morphological stem variants) so a production file matching every concept beats shorter files matching only a subset via filename overlap.
- **Scope- and query-aware `DocClass` attenuation**: Generated files (`.pb.*`, `.generated.*`, generated headers), fixtures (`testdata/`, `fixtures/`, `*.golden`), historical changelogs (`spec/changes/`, `CHANGELOG*`), specification prose (`spec/chapters/`, `rfcs/`), and static lint/check scripts (`tools/spec/checks/`) rank below production source on conceptual queries unless the query, `path_prefix`, or positive `glob` explicitly targets them (never applied to single-symbol lookups).
- **Explicit glob intent**: Positive test globs (e.g. `-g '*test*'`) automatically disable test attenuation.

## Call-Graph Tracing, `caller_check` & Verification Commands

- **Hybrid AST + SCIP graph**: Tree-sitter extracts per-file symbols, imports, re-exports, call sites, and type references across all 14 languages; optional SCIP payloads (`ingest_scip_bytes`) merge compiler-resolved edges on top.
- **Lexical caller census (`caller_check`)**: Every indexed file records compact lexical mention facts (`SEC_MENTIONS`) with per-doc 64-bit Bloom filters and scope-aware shadow tracking. Clean indexed shards certify callers directly from `SEC_MENTIONS` without opening or re-parsing source files; only open-frontier macro/dynamic sites fall back to targeted AST inspection.
- **Time-budgeted git co-change**: `CochangeIndex` builds lazily on the first `trace` query using at most 250 commits (`ProcessGitHistory`), waiting up to `80 ms` synchronously before finishing in the background so large repositories never stall first-trace latency.
- **Cached verification commands**: `verify` discovers workspace test runners (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`) and caches parsed manifest metadata keyed by `(workspace_root, index_generation, policy_digest)` in a bounded LRU.

## Read-Policy & Ingest Safety

- **Policy-partitioned state**: Indexes, Merkle manifests, shards, and repo lineages are partitioned by the caller's read-policy digest (`sandbox`). Denied paths are rejected *before* any read, parse, cache lookup, or git diff output.
- **Built-in secret/noise hygiene**: Dotenv files (`.env`, `.env.*`, `*.env`, `*.env.*` — preserving `.env.example`, `.env.sample`, `.env.template`), private key files, and credential rc files are refused at ingest; minified/pathological AST inputs are skipped; invisible Unicode format/bidi control characters are stripped before tokenization.