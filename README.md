# Toshi Code Search

| Crate | Purpose |
| --- | --- |
| [toshi-code-search](crates/toshi-code-search) | In-memory search engine, syntax trees, call graphs and immutable shards. |
| [toshi-code-search-workspace](crates/toshi-code-search-workspace) | Workspace indexing, search and outlines over host-provided files. |
| [toshi-code-search-server](crates/toshi-code-search-server) | Disk caches, prewarming and the `toshi-code-search` stdio service. |

Run the server with `cargo run --bin toshi-code-search -- serve` or test all three crates with
`cargo test --workspace --all-features`.

Dual-licensed under Apache-2.0 or MIT.
