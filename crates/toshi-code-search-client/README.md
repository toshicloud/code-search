# toshi-code-search-client

Lightweight, `#![forbid(unsafe_code)]` JSON-RPC v2 client, shared request/git-history
contracts, and sidecar environment configuration for `toshi-code-search`.

This crate depends only on `globset`, `serde`, and `serde_json`. It does **not** depend
on the search engine, workspace indexer, `ignore`, `regex`, or Tree-sitter grammars.

## Usage

```no_run
use std::path::PathBuf;
use toshi_code_search_client::{ClientConfig, CodeSearchClient, SearchRequest, SpawnLimits};

let client = CodeSearchClient::with_config_and_limits(
    ClientConfig::from_env("toshi-code-search", "toshi-code-search binary not found"),
    SpawnLimits::from_env(),
    || Some(PathBuf::from("toshi-code-search")),
);

let request = SearchRequest {
    args: serde_json::json!({"query": "parse_args"}),
    cwd: Some(".".into()),
    session_id: "default".into(),
    sandbox: None,
};

let reply = client.search(&request, &|| false)?;
println!("{}", reply.text);
client.shutdown();
# Ok::<(), toshi_code_search_client::ClientError>(())
```

## Modules & Features

- **Supervised JSON-RPC v2 client (`CodeSearchClient`)**:
  - Bounded streaming serialization and capped newline-delimited reading (16 MiB frame limit).
  - Lazy child process spawning (`serve --idle-secs <N>`, optional `--pool-capacity` /
    `--prewarm-max-bytes`, and `--parent-pid` on macOS) plus shared Unix-socket support.
  - `ping` handshake validating `protocol == 2` (accepting older `protocol == 1` / absent
    servers) with bounded 4 KiB stderr diagnostics.
  - Rolling restart cap (at most 3 restarts per 10 seconds), single transparent retry on
    disconnect, strict FIFO `invalidate`, non-blocking `prewarm_scoped`, cooperative
    `cancel` polling, and structured provenance verification (`SearchReply::verify_provenance`).
- **Canonical request specification (`spec`)**: `CodeSearchArgs`, `GlobFilter`,
  `CompiledGlobFilter`, `TraceDirection`, `TraceOptions`, `SearchMode`, `DiffKind`,
  `DiffSource`, `SpecError`, `clamp_max_bytes_json`, and request bounds.
- **Canonical git-history contracts (`git_history`)**: `DiffSpec`, `CommitRecord`,
  `CommitSummary`, `GitHistoryProvider`, `InMemoryGitHistory`, and policy-filtered diff
  helpers.
- **Environment configuration (`env`)**: `ClientConfig::from_env`, `SpawnLimits::from_env`,
  `prewarm_enabled_from_env`, `shared_socket_path_from_env`, and deterministic `*_for(...)`
  parsers for `TOSHI_CODE_SEARCH_*` environment variables.

See [`docs/protocol.md`](../../docs/protocol.md) for the wire protocol specification.

Dual-licensed under Apache-2.0 or MIT.