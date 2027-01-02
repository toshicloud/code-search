# CLI Reference

The `toshi-code-search` binary (shipped by `toshi-code-search-server`) provides both an interactive/scriptable CLI and the background RPC daemon (`serve`).

## Installation

```sh
# Linux (recommended: enables tuned jemalloc + tree-sitter C heap routing + idle page purging)
cargo install toshi-code-search-server --features jemalloc

# macOS or default system allocator
cargo install toshi-code-search-server
```

When run inside a workspace checkout:

```sh
cargo run --release --features jemalloc --bin toshi-code-search -- help
```

## Daemon Discovery vs `--standalone`

On Unix, CLI commands automatically reuse a shared warm daemon so repeat queries finish in milliseconds without re-walking the repository:

1. If `--standalone` (alias `--no-daemon`) is passed or `TOSHI_CODE_SEARCH_SHARED_DAEMON=0`, the command runs in-process without contacting any daemon.
2. Otherwise, the socket path is resolved in priority order:
   - `--socket PATH` (explicit: never silently falls back to local execution on error)
   - `TOSHI_CODE_SEARCH_SOCKET` (explicit: never silently falls back)
   - `$XDG_RUNTIME_DIR/toshi-index/v1.sock` (default: falls back to in-process execution if `XDG_RUNTIME_DIR` is unset or the directory cannot be secured at mode `0700`).
3. If no daemon is listening on the resolved socket, the CLI spawns `serve --socket <PATH> --idle-secs 600` in the background, authenticates via the peer-UID-checked socket and session token, and issues the request.

## Commands

| Command | Usage | Description |
| --- | --- | --- |
| `search` | `toshi-code-search search [OPTIONS] [--] QUERY...` | Field-weighted BM25 + AST symbol search across code, identifiers, paths, and doc headers. |
| `auto` | `toshi-code-search auto [OPTIONS] [--] [QUERY...]` | Automatically picks `search`, `trace`, `skeleton`, or `atlas` from query shape or `--diff`. |
| `trace` | `toshi-code-search trace [OPTIONS] [--] [QUERY...]` | Resolves symbol definitions, 1-hop and transitive callers/callees, test sites, git co-change peers, AST `caller_check` status, and ranked verification commands. Supports `--diff`. |
| `skeleton` | `toshi-code-search skeleton [OPTIONS] [--] [TARGET...]` | Emits compact AST/structural outlines for files, globs, symbols, or `--diff` changed files (indexless and cached per file). |
| `atlas` | `toshi-code-search atlas [OPTIONS] [--] [QUERY...]` | Summarizes workspace/crate layout, entry points, and key modules. |
| `slice` | `toshi-code-search slice [OPTIONS] SYMBOL [VAR]` | Computes an intra-function def-use dataflow slice for `VAR` (or `--to VAR`) inside `SYMBOL`. |
| `status` | `toshi-code-search status [OPTIONS]` | Returns the Git workspace snapshot (branch, ahead/behind, modified/untracked files, recent commits). |
| `prewarm` | `toshi-code-search prewarm [OPTIONS]` | Queues a background index walk on the daemon (or waits for the walk under `--standalone`). |
| `ping` | `toshi-code-search ping [--no-spawn] [--socket PATH] [--json]` | Probes daemon liveness, protocol version, and binary version (`--no-spawn` checks without starting one). |
| `serve` | `toshi-code-search serve [SERVER OPTIONS]` | Starts the JSON-RPC v2 server over stdio (default) or `--socket PATH`. |
| `help` | `toshi-code-search help [COMMAND]` | Prints general or command-specific usage (`-h`, `--help`). |
| `-V, --version` | `toshi-code-search --version` | Prints binary name and crate version. |

## Query & Output Options

| Flag | Applies to | Description |
| --- | --- | --- |
| `-C, --root, --dir PATH` | All workspace commands | Workspace directory (default: current working directory). |
| `-p, --path-prefix DIR` | `search`, `auto`, `trace`, `skeleton`, `atlas`, `slice` | Restrict search/indexing to a workspace-relative subtree without walking siblings. |
| `-g, --glob PATTERN` | `search`, `auto`, `trace`, `skeleton`, `atlas` | Repeatable glob filter; supports `!` negation (e.g. `-g '*.rs' -g '!**/tests/**'`). |
| `-n, --limit N` | `search`, `auto`, `trace`, `skeleton`, `atlas` | Maximum hits returned (`1..=25`, default `10`). |
| `--max-bytes N` | `search`, `auto`, `trace`, `skeleton`, `atlas`, `slice` | Output byte budget (`256..=32768`; values above `32768` are clamped). |
| `--diff SPEC` | `auto`, `trace`, `skeleton` | Git diff target: `working`, `staged`, a commit/ref, or a range such as `origin/main...HEAD`. |
| `--depth N` | `trace` | Transitive traversal depth (`1..=10`). |
| `--direction DIR` | `trace` | Graph direction: `callers`, `callees`, or `both`. |
| `--to TARGET` | `trace`, `slice` | Path-finding destination symbol (`trace`) or target variable (`slice`). |
| `--socket PATH` | All commands except `help` | Explicit Unix domain socket path. |
| `--standalone`, `--no-daemon` | All query commands | Execute locally in-process without contacting or spawning a daemon. |
| `--json` | All query commands & `ping` | Emit structured JSON (including `provenance`, `referenced_paths`, `hits`, and `truncated`). |
| `--` | All query commands | Stop option parsing; treat all remaining arguments as query text. |

## Server (`serve`) Options

```sh
toshi-code-search serve \
  [--idle-secs N] \
  [--pool-capacity N] \
  [--prewarm-max-bytes BYTES] \
  [--parent-pid PID | --socket PATH]
```

- `--idle-secs N`: Auto-exit after `N` idle seconds (`0` disables idle exit; server default `300`, CLI-spawned UDS daemon `600`).
- `--pool-capacity N`: Maximum warm workspaces retained in the shared LRU pool (`1..=16`; built-in server default `2`, client `SpawnLimits::from_env()` default `8`).
- `--prewarm-max-bytes BYTES`: Byte cap per background prewarm walk (`1 MiB..=512 MiB`; built-in server default `64 MiB`, client `SpawnLimits::from_env()` default `256 MiB`).
- `--parent-pid PID`: On macOS, exit immediately when the supervising parent process dies (Linux uses `PR_SET_PDEATHSIG` automatically on stdio mode).
- `--socket PATH`: Listen on a peer-UID-authenticated Unix domain socket instead of stdio.

## Environment Variables

Precedence is always **CLI flag > environment variable > built-in default**.

| Variable | Default | Description |
| --- | --- | --- |
| `TOSHI_CODE_SEARCH_SHARED_DAEMON` | `1` (enabled) | Set to `0`, `false`, `no`, or `off` to disable shared UDS daemon discovery and run standalone / stdio. |
| `TOSHI_CODE_SEARCH_SOCKET` | `$XDG_RUNTIME_DIR/toshi-index/v1.sock` | Override the shared UDS daemon socket path. |
| `TOSHI_CODE_SEARCH_IDLE_TTL_SECS` | `600` (client) / `300` (server) | Idle exit timeout in seconds for spawned sidecars. |
| `TOSHI_CODE_SEARCH_POOL_CAPACITY` | `8` (client) / `2` (server) | Warm workspace LRU slot cap (`1..=16`). |
| `TOSHI_CODE_SEARCH_POOL_MAX_BYTES` | `128 MiB` | Byte budget across all pooled workspaces (deduplicating shared shard mappings). |
| `TOSHI_CODE_SEARCH_PREWARM` | `1` (enabled) | Set to `0`/`false`/`no`/`off` to disable automatic background prewarming in host integrations. |
| `TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES` | `256 MiB` (client) / `64 MiB` (server) | Per-workspace byte cap for background prewarm walks (`1 MiB..=512 MiB`). |
| `TOSHI_CODE_SEARCH_DISABLE_GIT_HISTORY` | unset | Disable git subprocess calls for co-change and diff features. |
| `XDG_CACHE_HOME` | `~/.cache` | Base directory for persistent shards, `.tshdelta` segments, and parse caches (`<cache>/toshi-agent/code-search/`). |
| `XDG_RUNTIME_DIR` | — | Base directory for the default per-user Unix socket (`$XDG_RUNTIME_DIR/toshi-index/v1.sock`). |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Runtime, I/O, daemon connection, or execution error |
| `2` | Usage error, unknown flag, or invalid argument |

## Practical Recipes

```sh
# 1. Inspect impact of uncommitted working-tree changes
toshi-code-search trace --diff working

# 2. Review impact of a PR branch against main
toshi-code-search trace --diff origin/main...HEAD --direction callers

# 3. Search production Rust code only, excluding tests
toshi-code-search search -g '**/*.rs' -g '!**/*test*' block max wand

# 4. Outline a large file before reading specific line ranges
toshi-code-search skeleton crates/toshi-code-search/src/engine/overlay.rs

# 5. Query a sibling git worktree without changing directories
toshi-code-search search -C ../my-repo-wt-feature SessionPrewarmer

# 6. Machine-readable output for scripts or tooling
toshi-code-search trace -C . ImmutableShard --json | jq '.referenced_paths'
```