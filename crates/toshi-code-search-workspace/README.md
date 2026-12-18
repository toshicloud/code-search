# toshi-code-search-workspace

Index and search a workspace without opening files directly. Implement `pack::fs::Fs`
to supply file contents and listings, and pass a `ReadPolicy` to restrict reads.
Use `render_ast_outline(path, content, max_bytes)` to outline a single source buffer
without constructing an index.

The `test-support` feature exposes `MemFs` and `InMemoryGitHistory` for in-memory tests.

Dual-licensed under Apache-2.0 or MIT.
