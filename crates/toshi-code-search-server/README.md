# toshi-code-search-server

Run `toshi-code-search serve [--idle-secs N] [--pool-capacity N] [--prewarm-max-bytes BYTES]`
to keep a workspace index warm. The default idle timeout is `300` seconds (`0` disables idle
exit). The library exposes the same entry point as `toshi_code_search_server::run()`,
programmatic configuration via `server::serve_with_config(ServeConfig)`, and disk-backed
indexing in `disk`.

Memory caps take precedence in order **CLI flag > environment variable > default**:

- **Shared workspace pool capacity** (`--pool-capacity <N>` / `TOSHI_CODE_SEARCH_POOL_CAPACITY`):
  default `2`, bounded to `1..=16`. Missing, empty, invalid, or `0` values fall back to `2`;
  values above `16` clamp to `16`.
- **Background prewarm byte ceiling** (`--prewarm-max-bytes <BYTES>` / `TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES`):
  default `64 MiB` (`67108864`), bounded to `1 MiB..=512 MiB`. Missing, empty, invalid, or `0`
  values fall back to `64 MiB`; positive values below `1 MiB` clamp to `1 MiB` and values above
  `512 MiB` clamp to `512 MiB`.

Send one JSON request per line on stdin and match stdout replies by `id`.
Frames are limited to 16 MiB, excluding the newline. For example:

```json
{"id":1,"method":"outline","params":{"path":"lib.rs","content":"pub fn add() {}","max_bytes":1024}}
```

The `protocol` module defines the request and response types for `search`, `outline`,
`prewarm`, `invalidate`, `cancel` and `shutdown`. Run the service only for a trusted
caller: it reads local files under the permissions of its process.

Dual-licensed under Apache-2.0 or MIT.
