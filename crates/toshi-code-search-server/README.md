# toshi-code-search-server

Run `toshi-code-search serve [--idle-secs N] [--pool-capacity N] [--prewarm-max-bytes BYTES]
[--parent-pid PID]` to keep a workspace index warm. The default idle timeout is `300` seconds (`0` disables idle
exit). The library exposes the same entry point as `toshi_code_search_server::run()`,
programmatic configuration via `server::serve_with_config(ServeConfig)`, and disk-backed
indexing in `disk`.

Memory caps take precedence in order **CLI flag > environment variable > built-in default**
(repeated valid CLI flags are last-wins, and `--idle-secs 0` continues to disable idle exit):

- **Shared workspace pool capacity** (`--pool-capacity <N>` / `TOSHI_CODE_SEARCH_POOL_CAPACITY`):
  built-in default `2`, bounded to `1..=16`. Positive values above `16` clamp to `16`.
- **Background prewarm byte ceiling** (`--prewarm-max-bytes <BYTES>` / `TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES`):
  built-in default `64 MiB` (`67108864`), bounded to `1 MiB..=512 MiB`. Positive values below
  `1 MiB` clamp to `1 MiB` and values above `512 MiB` clamp to `512 MiB`.
- **Environment vs CLI validation**:
  - Environment variables: missing, empty, invalid, overflowing, or `0` values fall back to
    the built-in default.
  - CLI flags: missing, malformed, negative, or overflowing values (and unknown flags) exit
    with status `2`. Passing `0` on the CLI overrides any environment variable and selects the
    built-in default (including when forwarded via `Some(0)` in `toshi-code-search-client`'s
    `SpawnLimits`); omitting a flag leaves environment-variable and default resolution to the
    server.

The service stops when stdin closes, on `shutdown`, or when its parent process dies: Linux
signals it, and on macOS it watches the parent named by `--parent-pid` (it exits at once if that
is not its parent; other systems accept the flag and ignore it). It waits about a second for
background work, and `run()` exits the process with status `1` if stopping takes over 2 seconds.

Send one JSON request per line on stdin and match stdout replies by `id`.
Frames are limited to 16 MiB, excluding the newline. For example:

```json
{"id":1,"method":"outline","params":{"path":"lib.rs","content":"pub fn add() {}","max_bytes":1024}}
```

The `protocol` module defines the request and response types for `search`, `outline`,
`prewarm`, `invalidate`, `cancel` and `shutdown`. Run the service only for a trusted
caller: it reads local files under the permissions of its process.

## Read policy

`search`, `prewarm` and `git_snapshot` take `sandbox`, the asking session's
`read_denies` and `read_exceptions`. Entries are absolute paths, `~/`-rooted paths,
workspace-relative paths or `**/` globs, and hold under the workspace's spelled and
resolved names. A denied file is refused before it is read, parsed, cached or shown to
`git diff`, and an answer is the same as if the file did not exist.

- Indexes, manifests and on-disk shards are kept apart by policy, so only sessions with the
  same policy share one.
- Without `sandbox`, `prewarm` walks nothing (`{"ok":true,"skipped":"no_policy"}`) and
  `search` answers from an index private to its session.
- `caller_check` stays `partial` wherever a deny could hide a caller, whether or not a
  file is there. Narrow with `path_prefix` to a folder no deny reaches to certify it.
- Dotenv files, private keys and credential files are never read, under any policy. Only
  `.env.example`, `.env.sample`, `.env.template` and `<name>.env.` with those endings are.

## Provenance

A `search` reply lists in `provenance.blocks` the byte range of each part of `text` and
every file that part names, and in `referenced_paths` their union, at most 64 files. Past
that, or past `max_bytes`, whole blocks are dropped and `truncated` is set; a file is never
left out for text that is kept.

Dual-licensed under Apache-2.0 or MIT.
