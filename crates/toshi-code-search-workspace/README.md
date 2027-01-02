# toshi-code-search-workspace

Pure-Rust, `#![forbid(unsafe_code)]` workspace indexer, Lazy-AST cold searcher,
call-graph tracer, and structural outliner built over a caller-provided `pack::fs::Fs`
abstraction.

## Capabilities

- **Modes**: `search`, `auto`, `trace` (1-hop, transitive, diff-impact, co-change,
  `caller_check`, and cached `verify` command inference), `skeleton` (indexless AST
  & structural outlines), `atlas`, and `slice` (intra-function def-use dataflow).
- **Zero-wait cold starts**: Streaming SIMD-prefiltered Lazy-AST handles cold
  whole-workspace and `path_prefix` subtree searches without building a full index up
  front.
- **Shard reopen & `.tshdelta` overlays**: Reuses exact `.tshdelta` segments and
  `>= 70%` overlapping base shards from repository lineage without re-parsing unchanged
  files.
- **Strict read-policy enforcement**: Partitioned manifests, shards, and caches keyed by
  `ReadPolicy` digest; denied paths are refused before reading or parsing.
- **Re-exported contracts**: Re-exports canonical `spec` (`CodeSearchArgs`,
  `CompiledGlobFilter`, `TraceOptions`, `SearchMode`) and `git_history` (`DiffSpec`,
  `CommitRecord`, `GitHistoryProvider`) types from `toshi-code-search-client`.
- **Single-buffer outline**: Call `render_ast_outline(path, content, max_bytes)` to
  outline one source buffer without constructing an index.

## Feature flags

| Feature | Use |
| --- | --- |
| default (empty) | Workspace search, navigation, read policy, and AST outlines. |
| `test-support` | Exposes `MemFs`, `InMemoryGitHistory`, and core engine test hooks. |

See [`docs/architecture.md`](../../docs/architecture.md) for the full design.

Dual-licensed under Apache-2.0 or MIT.