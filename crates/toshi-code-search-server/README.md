# toshi-code-search-server

CLI binary (`toshi-code-search`), shared Unix-socket / stdio JSON-RPC v2 daemon,
disk-backed shard/delta/parse caches, Linux `inotify` freshness watcher, and opt-in
Linux `jemalloc` allocator tuning.

## Install & CLI

```sh
# Linux (recommended: enables tuned jemalloc + tree-sitter C heap routing + idle page purging)
cargo install toshi-code-search-server --features jemalloc

# macOS / other targets
cargo install toshi-code-search-server
```

Use `toshi-code-search help` for all 11 commands and options (`search`, `auto`, `trace`,
`skeleton`, `atlas`, `slice`, `status`, `prewarm`, `ping`, `serve`, `help`). Examples:

```sh
toshi-code-search search -g '*.rs' prompt cache prefix
toshi-code-search trace --diff working --direction callers
toshi-code-search skeleton -C project src/lib.rs --json
toshi-code-search atlas -p src/engine
toshi-code-search slice evaluate_call verdict
toshi-code-search status --standalone
toshi-code-search ping --no-spawn
```

On Unix, the CLI connects to `--socket PATH`, `TOSHI_CODE_SEARCH_SOCKET`, or
`$XDG_RUNTIME_DIR/toshi-index/v1.sock`, starting a daemon with a 600-second idle
timeout as needed. Use a private socket directory (`0700`). Without a usable default
socket, commands run locally. Use `--standalone` or set
`TOSHI_CODE_SEARCH_SHARED_DAEMON=0` to skip automatic discovery. An explicit socket
never silently falls back.

`--json` prints the RPC result (including the session token for `ping`).
`status` uses `git_snapshot`. Exit codes: `0` success, `1` execution error, `2` usage
or invalid arguments.

## Feature Flags & Allocator Tuning

| Feature | Use |
| --- | --- |
| default (empty) | CLI, UDS/stdio JSON-RPC v2 daemon, mmap v17 shards + `.tshdelta` overlays, `inotify` freshness watcher. |
| `jemalloc` | On Linux, links `tikv-jemallocator` with tuned `_rjem_malloc_conf`, routes Tree-sitter's C allocator (`ts_set_allocator`), and wires `arena.4096.purge` + `thread.idle` purge hooks via `install_linux_jemalloc!()` and `allocator::init_allocator()`. |

Wrapper binaries embedding `toshi-code-search-server` can reuse the exact same tuning:

```rust,ignore
toshi_code_search_server::install_linux_jemalloc!();

fn main() {
    toshi_code_search_server::allocator::init_allocator();
    std::process::exit(toshi_code_search_server::run());
}
```

## Service (`serve`) & Memory Bounds

Run `toshi-code-search serve [--idle-secs N] [--pool-capacity N] [--prewarm-max-bytes BYTES] [--parent-pid PID | --socket PATH]`
to keep workspace indexes warm. Built-in server defaults: `300` s idle timeout (`0` disables idle exit),
`2` pooled workspaces (`1..=16`), `64 MiB` prewarm byte cap (`1 MiB..=512 MiB`), and `128 MiB`
deduplicated pool byte budget (`TOSHI_CODE_SEARCH_POOL_MAX_BYTES`).

Precedence is **CLI flag > environment variable > built-in default** (`0` on the CLI overrides env vars
and selects the built-in default). On idle sweeps, `advise_idle_shards()` clears decoded `SEC_GRAPH` /
`SEC_MENTIONS` LRU frame caches (`clear_decoded_caches()`), runs `MADV_DONTNEED`, clears transient
caches (`verify` manifests, snippets, L1 parse blobs), and triggers the allocator purge hook.

## Protocol, Provenance & Read Policy

Speaks newline-delimited JSON-RPC v2 (`PROTOCOL_VERSION = 2`, 16 MiB frame cap) for
`ping`, `search`, `outline`, `prewarm`, `git_snapshot`, `invalidate`, `cancel`, and
`shutdown`, with structured provenance (`PROVENANCE_VERSION = 1`) and policy-partitioned
`sandbox` read enforcement.

See the full guides in the repository:
- [`docs/cli.md`](../../docs/cli.md)
- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/shard-format.md`](../../docs/shard-format.md)
- [`docs/protocol.md`](../../docs/protocol.md)

Dual-licensed under Apache-2.0 or MIT.