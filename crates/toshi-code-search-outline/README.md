# toshi-code-search-outline

Zero-dependency structural outline extractors and bounded preview formatting.

This crate uses only the Rust standard library (`std`) and enforces
`#![forbid(unsafe_code)]`. It has no tree-sitter, C, or external crate
dependencies.

## Supported Formats

- Protocol Buffers (`.proto`)
- WGSL (`.wgsl`)
- Markdown and MDX (`.md`, `.mdx`)
- TOML (`.toml`)
- YAML (`.yaml`, `.yml`)
- JSON and JSONC (`.json`, `.jsonc`)
- Shell scripts (`.sh`, `.bash`, `.zsh`)
- HTML (`.html`, `.htm`)
- CSS and SCSS (`.css`, `.scss`)

It also exposes shared bounded-header formatting helpers (`begin_outline`,
`capped`, `lines_iter`, `is_ast_source_ext`) and `render_with`, which lets
callers route AST source extensions to a syntax-tree outliner and fall back to
these extractors for everything else.

Dual-licensed under Apache-2.0 or MIT.
