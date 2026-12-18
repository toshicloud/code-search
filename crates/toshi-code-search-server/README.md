# toshi-code-search-server

Run `toshi-code-search serve [--idle-secs N]` to keep a workspace index warm.
The default idle timeout is 300 seconds. The library exposes the same entry point
as `toshi_code_search_server::run()` and provides disk-backed indexing in `disk`.

Send one JSON request per line on stdin and match stdout replies by `id`.
Frames are limited to 16 MiB, excluding the newline. For example:

```json
{"id":1,"method":"outline","params":{"path":"lib.rs","content":"pub fn add() {}","max_bytes":1024}}
```

The `protocol` module defines the request and response types for `search`, `outline`,
`prewarm`, `invalidate`, `cancel` and `shutdown`. Run the service only for a trusted
caller: it reads local files under the permissions of its process.

Dual-licensed under Apache-2.0 or MIT.
