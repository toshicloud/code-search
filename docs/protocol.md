# JSON-RPC v2 Protocol & Client Embedding

`toshi-code-search serve` speaks newline-delimited JSON-RPC (**`PROTOCOL_VERSION = 2`**) over **stdio** or a **peer-UID-checked Unix domain socket** (`--socket PATH`).

## Framing & Transport

- **Line-delimited JSON**: One UTF-8 JSON object per line (`\n`-terminated).
- **Maximum frame size**: `16 MiB` (excluding the trailing newline).
- **Request envelope**:
  ```json
  {"id": 1, "method": "search", "params": { ... }}
  ```
- **Response envelope**:
  ```json
  {"id": 1, "result": { ... }, "error": null}
  ```
  On failure, `"result"` is `null` and `"error"` is `{"code": "<kind>", "message": "..."}` where `code` is one of `invalid_argument`, `permission_denied`, `unavailable`, `cancelled`, or `internal`.
- **Unix domain socket security**:
  - Socket directory must be owned by the current UID and mode `0700`.
  - Connections are verified with peer-UID checks (`SO_PEERCRED` / `getpeereid`) and a per-daemon session token returned by `ping` (`token`) and compared against the private token file beside the socket.

## RPC Methods

| Method | Behavior | Key `params` | Key `result` fields |
| --- | --- | --- | --- |
| `ping` | Liveness & handshake | `{}` | `{"ok": true, "mode": "stdio"\|"socket", "protocol": 2, "version": "...", "token"?: "..."}` |
| `search` | Execute `search`, `auto`, `trace`, `skeleton`, `atlas`, or `slice` | `{"args": {...}, "cwd": "...", "session_id": "...", "sandbox"?: {...}}` | `{"text": "...", "referenced_paths": [...], "hits": [...], "provenance": {...}, "truncated": bool, "is_error": bool, "error_code"?: "..."}` |
| `outline` | Indexless structural/AST outline of one source buffer | `{"path": "lib.rs", "content": "...", "max_bytes": 1024}` | `{"outline": "..." \| null}` |
| `prewarm` | Queue non-blocking background index walk (requires `sandbox`) | `{"cwd": "...", "sandbox"?: {...}}` | `{"ok": true, "queued"?: bool, "skipped"?: "no_policy"}` |
| `git_snapshot` | Git status/branch/ahead-behind/recent-commits snapshot | `{"cwd": "...", "sandbox"?: {...}}` | `{"branch": ..., "ahead_behind": ..., "dirty": [...], "commits": [...]}` |
| `invalidate` | Strict FIFO workspace refresh/eviction after external mutations | `{"roots": [...], "session_id": "..."}` | `{"ok": true}` |
| `cancel` | Cooperative cancellation of an in-flight request | `{"request_id": 42}` | Notification / `{"ok": true}` |
| `shutdown` | Graceful server shutdown | `{}` | `{"ok": true}` |

### Structured Provenance (`PROVENANCE_VERSION = 1`)

Every `search` reply includes:
- `provenance.blocks`: exact byte ranges `[start, end)` in `text` together with the `primary`, `via`, `evidence`, and `metadata` file paths contributing to that block.
- `referenced_paths`: sorted union of every file named across all kept blocks (capped at `64` files).
- `toshi-code-search-client` validates `SearchReply::verify_provenance()` on every response and rejects replies whose text does not match their structured provenance.

### Read Policy (`sandbox`)

`search`, `prewarm`, and `git_snapshot` accept an optional `sandbox` object:

```json
{
  "read_denies": ["secrets/**", "**/.env"],
  "read_exceptions": ["**/.env.example"]
}
```

- Entries may be absolute paths, `~/`-rooted paths, workspace-relative paths, or `**/` globs.
- Denied files are excluded before reading, parsing, caching, or appearing in `git diff` / `git_snapshot`.
- Indexes, manifests, and shards are partitioned by policy digest so sessions only share warm indexes when they carry the exact same read policy.
- Without `sandbox`, `prewarm` is a no-op (`{"ok": true, "skipped": "no_policy"}`) and `search` uses an unshared session index.

## Embedding via `toshi-code-search-client`

`toshi-code-search-client` depends only on `globset`, `serde`, and `serde_json` (no `tree-sitter`, `ignore`, or `regex`), making it safe to embed inside lightweight binaries:

```rust,no_run
use std::path::PathBuf;
use toshi_code_search_client::{
    ClientConfig, CodeSearchClient, SearchRequest, SpawnLimits,
    shared_socket_path_from_env,
};

let config = ClientConfig::from_env(
    "toshi-code-search",
    "install toshi-code-search-server or set TOSHI_CODE_SEARCH_BIN",
);
let limits = SpawnLimits::from_env();
let socket = shared_socket_path_from_env();

let client = CodeSearchClient::with_config_and_limits(
    config,
    limits,
    || Some(PathBuf::from("toshi-code-search")),
);

let reply = client.search(
    &SearchRequest {
        args: serde_json::json!({"query": "ImmutableShard", "limit": 5}),
        cwd: Some(".".into()),
        session_id: "cli".into(),
        sandbox: None,
    },
    &|| false,
)?;
println!("{}", reply.text);
let _ = socket;
client.shutdown();
# Ok::<(), toshi_code_search_client::ClientError>(())
```

### Shared Contracts in `toshi-code-search-client`

- **`toshi_code_search_client::spec`**: Canonical `CodeSearchArgs`, `GlobFilter`, `CompiledGlobFilter`, `TraceDirection`, `TraceOptions`, `SearchMode`, `DiffKind`, `DiffSource`, `SpecError`, `clamp_max_bytes_json`, and request bounds (`MAX_LIMIT`, `DEFAULT_LIMIT`, `MAX_TRANSITIVE_DEPTH`, `MIN_MAX_BYTES`, `MAX_MAX_BYTES`).
- **`toshi_code_search_client::git_history`**: Canonical `DiffSpec`, `CommitRecord`, `CommitSummary`, `GitHistoryProvider`, `InMemoryGitHistory`, and policy-filtered diff helpers.
- **Environment helpers**: `ClientConfig::from_env`, `SpawnLimits::from_env`, `prewarm_enabled_from_env`, `shared_socket_path_from_env`, plus pure `*_for(...)` parsers for deterministic unit tests.