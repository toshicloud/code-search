# Toshi Code Search

| Crate | Purpose |
| --- | --- |
| [toshi-code-search-outline](crates/toshi-code-search-outline) | Zero-dependency structural outline extractors and bounded preview formatting. |
| [toshi-code-search](crates/toshi-code-search) | In-memory search engine, syntax trees, call graphs and immutable shards. |
| [toshi-code-search-workspace](crates/toshi-code-search-workspace) | Workspace indexing, search and outlines over host-provided files. |
| [toshi-code-search-server](crates/toshi-code-search-server) | Disk caches, prewarming and the `toshi-code-search` stdio service. |
| [toshi-code-search-client](crates/toshi-code-search-client) | Lazy, supervised stdio JSON-RPC client with request validation and sidecar configuration. |

Run the server with
`cargo run --bin toshi-code-search -- serve [--idle-secs N] [--pool-capacity N] [--prewarm-max-bytes BYTES]`
(defaults: `300` s server idle timeout, `180` s client default `--idle-secs`, `2` pooled
workspaces bounded to `1..=16`, `64 MiB` prewarm byte cap bounded to `1 MiB..=512 MiB`;
overridable via `TOSHI_CODE_SEARCH_POOL_CAPACITY` and `TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES`,
with CLI flags taking precedence) or test all five crates with
`cargo test --workspace --all-features`.

Dual-licensed under Apache-2.0 or MIT.
