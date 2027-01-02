# Toshi Code Search

Fast, local-first, incremental code search, AST symbol navigation, call-graph tracing, and structural outlining written in Rust.

Designed for both **human developers** and **coding agents**, `toshi-code-search` pairs zero-wait streaming cold searches with memory-mapped immutable shards (`TSHCS001` v17), incremental overlay deltas (`.tshdelta`), 14 Tree-sitter grammars, SCIP compiler-edge import, and a shared per-user Unix-socket daemon that keeps warm workspaces under low single-digit MiB idle anonymous RAM.

## Highlights

- **11-command CLI + warm daemon**: `search`, `auto`, `trace`, `skeleton`, `atlas`, `slice`, `status`, `prewarm`, `ping`, `serve`, and `help` — auto-dials (and lazily spawns) a shared per-user Unix domain socket daemon, or runs in-process with `--standalone`.
- **14 Tree-sitter languages + 11 structural formats**: Rust, TypeScript, TSX, JavaScript, Python, Go, C, C++, C#, Java, PHP, Ruby, Kotlin, and Swift — plus zero-dependency outlines for Protobuf, WGSL, Markdown/MDX, TOML, YAML, JSON/JSONC, Shell, HTML, and CSS/SCSS.
- **Zero-wait cold starts & fast warm queries**: Cold `search`/`auto` (including `path_prefix` subtrees) answers immediately via SIMD-prefiltered streaming Lazy-AST while background indexing builds a zero-copy mmap'd shard.
- **Call-graph & caller verification (`trace`)**: 1-hop and transitive callers/callees, test discovery, diff-impact tracing (`--diff working|staged|<ref>|<range>`), time-budgeted git co-change peers, AST caller census (`caller_check`), and cached verification-command inference.
- **Compact v17 shards + `.tshdelta` overlays**: Adaptive per-block Partitioned Elias-Fano (`PEF`) vs `BP128` postings, Block-Max WAND exact top-K, independently SHA-256-sealed `SEC_GRAPH`/`SEC_MENTIONS` frames with bounded 64-block LRU caches, and persistent `.tshdelta` segments for fast worktree/branch reopens.
- **Strict safety & memory posture**: `#![forbid(unsafe_code)]` across `toshi-code-search`, `toshi-code-search-workspace`, `toshi-code-search-client`, and `toshi-code-search-outline`, plus opt-in Linux `jemalloc` + `ts_set_allocator` routing and idle page purging in `toshi-code-search-server`.

## Quick Start

### Install

```sh
# Linux (recommended: enables tuned jemalloc + tree-sitter allocator routing + idle page purge)
cargo install toshi-code-search-server --features jemalloc

# macOS / other targets
cargo install toshi-code-search-server
```

### Run from the CLI

```sh
# Ranked lexical + symbol search
toshi-code-search search -g '*.rs' prompt cache prefix

# Auto-select best mode from query or git diff
toshi-code-search auto --diff working

# Trace definitions, callers, callees, tests, and co-change peers
toshi-code-search trace evaluate_call --depth 2 --direction callers

# Compact AST outline of a file or diff
toshi-code-search skeleton -C path/to/repo src/lib.rs

# High-level workspace architecture map
toshi-code-search atlas -p crates/engine

# Intra-function def-use dataflow slice
toshi-code-search slice evaluate_call verdict

# Git workspace snapshot (or raw JSON output / standalone mode)
toshi-code-search status --json
toshi-code-search search --standalone TranscriptLayout

# Check or warm the shared daemon
toshi-code-search ping --no-spawn
toshi-code-search prewarm
```

## Workspace Crates

| Crate | `unsafe` | Purpose |
| --- | --- | --- |
| [`toshi-code-search-outline`](crates/toshi-code-search-outline) | Forbidden | Zero-dependency structural outline extractors (Protobuf, WGSL, Markdown, TOML, YAML, JSON, Shell, HTML, CSS) and bounded preview formatting. |
| [`toshi-code-search`](crates/toshi-code-search) | Forbidden | Zero-filesystem core engine: 14 Tree-sitter grammars, BM25F + Block-Max WAND, AST/SCIP call graphs, `caller_check`, `TSHCS001` v17 shards, and `TSHCD001` `.tshdelta` overlays. |
| [`toshi-code-search-client`](crates/toshi-code-search-client) | Forbidden | Lightweight (`globset` + `serde` + `serde_json` only — no `tree-sitter`) JSON-RPC v2 client, shared request/diff/git-history contracts, and sidecar environment configuration. |
| [`toshi-code-search-workspace`](crates/toshi-code-search-workspace) | Forbidden | Workspace indexing, Lazy-AST cold search, read-policy enforcement, `trace`/`skeleton`/`atlas`/`slice`, git co-change, and verification command inference over a caller-provided `Fs`. |
| [`toshi-code-search-server`](crates/toshi-code-search-server) | Allocator + `dirfd`/`mmap` only | `toshi-code-search` CLI, shared UDS & stdio JSON-RPC v2 server, Linux `inotify` freshness watcher, disk shard/delta/parse caches, prewarming, and opt-in Linux `jemalloc` tuning. |

## Documentation

- [**CLI Reference**](docs/cli.md) — Subcommands, flags, daemon discovery, `--standalone`, `--json`, environment variables, and examples.
- [**Architecture & Ranking**](docs/architecture.md) — 5-crate layering, cold-to-warm indexing pipeline, BM25F + Block-Max WAND + conceptual coverage scoring, call-graph tracing, and read-policy isolation.
- [**Shard Format (v17), `.tshdelta` & Memory Tuning**](docs/shard-format.md) — `TSHCS001` v17 binary layout, adaptive `PEF`/`BP128` postings, `TSHCD001` delta segments, LRU block caches, and Linux `jemalloc` configuration.
- [**JSON-RPC v2 Protocol & Embedding**](docs/protocol.md) — Wire framing (`stdio` and Unix sockets), authentication handshake, RPC methods, structured provenance verification, and Rust client embedding.

## Development & Verification

```sh
# Test all five crates (with and without optional features such as Linux jemalloc)
cargo test --workspace --no-default-features
cargo test --workspace --all-features

# Strict lint and documentation checks
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 (`LICENSE-APACHE`)
- MIT License (`LICENSE-MIT`)

at your option (`Apache-2.0 OR MIT`).