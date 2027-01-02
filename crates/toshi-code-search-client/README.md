# toshi-code-search-client

Lazy, supervised stdio JSON-RPC client for the `toshi-code-search` server.

This crate depends only on `globset`, `serde` and `serde_json`. It does not depend on
the search engine, workspace indexer, or tree-sitter grammars.

## Usage

```no_run
use std::path::PathBuf;
use toshi_code_search_client::{ClientConfig, CodeSearchClient, SearchRequest};

let client = CodeSearchClient::with_config(
    ClientConfig::default(),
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

## Features

- Bounded streaming serialization and capped newline-delimited reading (16 MiB frame limit, excluding delimiter).
- Lazy child process spawning (`serve --idle-secs <N>`, default `180` seconds) on first
  `search`, `outline`, or `prewarm`, with optional `--pool-capacity <N>` and
  `--prewarm-max-bytes <BYTES>` forwarding via `CodeSearchClient::with_config_and_limits` and
  `SpawnLimits` (`None` omits the flag so the server resolves env/defaults; `Some(0)` forwards
  `0` to select the server's built-in default over environment variables).
- On macOS the child is also given `--parent-pid <PID>`, so it exits when this process dies. That needs a
  server that knows the flag; older ones refuse to start.
- `ping` handshake validating `protocol == 1` (or absent for older servers) with bounded 4 KiB stderr tail diagnostics.
- Rolling restart cap (initial launch plus at most 3 restarts per 10 seconds) and single transparent retry on disconnect.
- Replies that don't prove which files their text names (`SearchReply::verify_provenance`),
  as those of servers without structured provenance, are refused with `ClientError::Internal`.
- `prewarm_scoped` carries the read policy the walk runs under; the server walks nothing for a
  `prewarm` without one.
- Strict FIFO blocking `invalidate`, non-blocking `prewarm`, and cooperative cancellation polling with `cancel` notifications.
- Graceful `shutdown` with a 1-second wait before kill/reap on `Drop`.

Dual-licensed under Apache-2.0 or MIT.
