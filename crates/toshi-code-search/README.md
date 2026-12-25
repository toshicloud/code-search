# toshicloud/code-search (`toshi-code-search`)

Pure-Rust, `#![forbid(unsafe_code)]`, zero-filesystem incremental AST, call-graph,
trigram, SCIP, and immutable-shard code search engine.

## Features

- **Zero-filesystem, `#![forbid(unsafe_code)]` core**: operates strictly on in-memory
  paths and source buffers (`&str` / `&[u8]`) with no direct filesystem, network, or
  process access. Host integrations plug in storage through `IndexShardStore` and
  `ContentBacking`.
- **14 Tree-sitter language grammars**: Rust, TypeScript, TSX, JavaScript, Python, Go,
  C, C++, C#, Java, PHP, Ruby, Kotlin, and Swift — plus structural extraction for
  Protobuf, WGSL, and single-file components (SFC).
- **Incremental BM25 + AST symbol & call-graph indexing**: field-weighted BM25 across
  symbols, paths, doc headers, and bodies with exact document-frequency updates, 1-hop
  and transitive caller/callee queries, file-impact analysis, removed-symbol checks,
  and lexical caller census verification.
- **Trigram prefiltering**: ASCII-folded trigram posting lists for fast candidate
  narrowing over sealed shards (`extract_trigram_query`, `trigram_prefilter_snapshot`).
- **SCIP import**: ingests SCIP compiler-edge graphs (`ingest_scip_bytes`) and merges
  them with static AST call edges.
- **Immutable `TSHCS001` binary shards**: sectioned, little-endian, SHA-256-verified
  base shards with optional deflated content or external verified content backing and
  an overlay delta layer (`seal_to_shard_in`, `reopen_shard`).
- **Ingest-time sanitization guard**: denies secret/credential paths (dotenv files such as
  `.env`, `.env.*`, `foo.env` and `foo.env.local`, private keys, and credential rc files,
  while keeping `.env.example`, `.env.sample` and `.env.template` templates),
  skips minified/pathological AST inputs, and strips invisible Unicode format and bidi
  control characters before tokenization.

## Usage

```rust
use toshi_code_search::engine::{CodeSearchIndex, GraphCaps};
use toshi_code_search::shard_store::InMemoryShardStore;

let mut index = CodeSearchIndex::new();
index.upsert_file(
    "src/math.rs",
    "pub fn add_pair(a: i32, b: i32) -> i32 { a + b }\n",
);
index.upsert_file(
    "src/app.rs",
    "use crate::math::add_pair;\npub fn run() -> i32 { add_pair(2, 3) }\n",
);

// Field-weighted BM25 search
let hits = index.search("add_pair", 10);
assert_eq!(hits[0].path, "src/math.rs");

// 1-hop AST call graph
let defs = index.find_defs("add_pair", |_| true);
let graph = index.symbol_graph(&defs[0].path, &defs[0].def, GraphCaps::SEARCH, |_| true);
assert_eq!(graph.callers[0].path, "src/app.rs");

// Seal to an immutable TSHCS001 shard
let store = InMemoryShardStore::new();
assert!(index.seal_to_shard_in(&store, "head", None));
```

## Feature flags

| Feature | Use |
|---|---|
| default (empty) | Core pure-Rust indexing, search, call-graph, SCIP, and shard engine. |
| `test-support` | Exposes deterministic test hooks (such as forced parse-timeout markers). |

```sh
cargo test --no-default-features
cargo test --all-features
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 (`LICENSE-APACHE`)
- MIT License (`LICENSE-MIT`)

at your option (`Apache-2.0 OR MIT`).
