use super::{
    MAX_RETAINED_ITEMS, OUTLINE_MAX_BYTES, PREVIEW_LINES, begin_outline, capped, extract_fallback,
    is_ast_source_ext, lines_iter, render_fallback, render_with,
};

fn render(path: &str, text: &str, lines: usize, bytes: usize) -> Option<String> {
    render_with(path, text, lines, bytes, |_| None)
}

/// Return just the structural outline section (after the 25-line preview and blank separator).
fn outline_of(path: &str, text: &str) -> String {
    let lines = text.lines().count();
    let full =
        render(path, text, lines, text.len()).unwrap_or_else(|| panic!("expected outline for {path}"));
    assert!(full.starts_with(&format!("[outline of {path}")), "{full}");
    assert!(full.len() <= OUTLINE_MAX_BYTES, "{full}");
    assert!(
        full.ends_with(&format!("(showing outline of {lines} lines)]")),
        "{full}"
    );
    full.split_once("\n\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or(full)
}

#[test]
fn render_with_routes_ast_extensions_and_falls_back_when_none() {
    assert!(is_ast_source_ext("/w/lib.rs"));
    assert!(is_ast_source_ext("src/app.TSX"));
    assert!(is_ast_source_ext("a.cc"));
    assert!(!is_ast_source_ext("/w/guide.md"));
    assert!(!is_ast_source_ext("/w/.gitignore"));
    assert!(!is_ast_source_ext("/w/Makefile"));

    let mut called = false;
    let out = render_with("/w/lib.rs", "fn a() {}\nfn b() {}\n", 2, 20, |max| {
        called = true;
        assert_eq!(max, OUTLINE_MAX_BYTES);
        Some("mock-ast-outline".to_owned())
    });
    assert!(called);
    assert_eq!(out.as_deref(), Some("mock-ast-outline"));

    let mut fallback_called = false;
    let md = "# Title\n\n## Sub\nBody\n";
    let md_out = render_with("/w/doc.md", md, 4, md.len(), |_| {
        fallback_called = true;
        Some("should-not-be-used".to_owned())
    })
    .expect("markdown outline");
    assert!(!fallback_called);
    assert!(md_out.contains("# Title [L1-4]\n"), "{md_out}");
}

#[test]
fn begin_outline_and_capped_handle_long_utf8_and_tiny_budgets() {
    let mut text = format!("//{}\n", "界".repeat(300)).repeat(PREVIEW_LINES);
    text.push_str("line 26\n");
    let long_path = format!("/w/{}.proto", "🚀界".repeat(200));
    let (mut out, budget, footer) = begin_outline(&long_path, &text, 26, text.len(), OUTLINE_MAX_BYTES, 300);
    assert!(out.starts_with("[outline of /w/"));
    assert!(out.len() <= budget);
    out.push_str(&footer);
    assert!(out.len() <= OUTLINE_MAX_BYTES);

    assert_eq!(capped("界界", 4), "界");
    assert_eq!(lines_iter("").collect::<Vec<_>>(), Vec::<&str>::new());
    assert_eq!(lines_iter("a\r\nb\n").collect::<Vec<_>>(), vec!["a", "b"]);
    assert_eq!(lines_iter("a\n\n").collect::<Vec<_>>(), vec!["a", ""]);

    let proto = "syntax = \"proto3\";\nmessage A {\n  string x = 1;\n}\n";
    assert!(render_fallback("/w/a.proto", proto, 4, proto.len(), 0).is_none());
    let tiny = render_fallback("/w/a.proto", proto, 4, proto.len(), 24).expect("tiny bounded");
    assert!(tiny.len() <= 24);
}

#[test]
fn proto_extracts_syntax_edition_package_messages_nested_types_and_rpcs() {
    let text = r#"syntax = "proto3";
package demo.service.v1;

// message CommentedOut { string x = 1; }
/*
service BlockCommented {
  rpc Ignored(A) returns (B);
}
*/

message Outer {
  message Inner {
    string id = 1;
  }
  enum State {
    STATE_UNSPECIFIED = 0;
  }
  oneof payload {
    string text = 2;
  }
}

service SessionService {
  rpc List(ListReq) returns (ListRes);
  rpc Stream(StreamReq) returns (stream StreamRes) {
    option (custom.opt) = true;
  }
}
"#;
    let out = outline_of("/w/session.proto", text);
    assert!(out.contains("syntax = \"proto3\" [L1-1]\n"), "{out}");
    assert!(out.contains("package demo.service.v1 [L2-2]\n"), "{out}");
    assert!(out.contains("message Outer [L11-21]\n"), "{out}");
    assert!(out.contains("  message Inner [L12-14]\n"), "{out}");
    assert!(out.contains("  enum State [L15-17]\n"), "{out}");
    assert!(out.contains("  oneof payload [L18-20]\n"), "{out}");
    assert!(out.contains("service SessionService [L23-28]\n"), "{out}");
    assert!(out.contains("  rpc List(ListReq) returns (ListRes) [L24-24]\n"), "{out}");
    assert!(out.contains("  rpc Stream(StreamReq) returns (stream StreamRes) [L25-27]\n"), "{out}");
    assert!(!out.contains("CommentedOut"), "{out}");
    assert!(!out.contains("BlockCommented"), "{out}");

    let edition_proto = "edition = \"2023\";\nmessage Ping {\n  int32 id = 1;\n}\n";
    let out2 = outline_of("/w/ping.proto", edition_proto);
    assert!(out2.contains("edition = \"2023\" [L1-1]\n"), "{out2}");
    assert!(out2.contains("message Ping [L2-4]\n"), "{out2}");
}

#[test]
fn wgsl_extracts_structs_functions_consts_vars_overrides_and_aliases() {
    let text = r#"/* outer /* nested block comment
fn fake_commented() {}
*/ still commented */
alias Scalar = f32;
const SCALE: f32 = 2.0;
override WORKGROUP_SIZE: u32 = 64u;

@group(0) @binding(0)
var<storage, read_write> data: array<f32>;

struct Uniforms {
    mvp: mat4x4<f32>,
}

@compute
@workgroup_size(64)
fn main(@builtin(global_invocation_id) id: vec3<u32>) {
    data[id.x] = data[id.x] * SCALE;
}
"#;
    let out = outline_of("/w/shader.wgsl", text);
    assert!(out.contains("alias Scalar = f32 [L4-4]\n"), "{out}");
    assert!(out.contains("const SCALE: f32 = 2.0 [L5-5]\n"), "{out}");
    assert!(out.contains("override WORKGROUP_SIZE: u32 = 64u [L6-6]\n"), "{out}");
    assert!(
        out.contains("@group(0) @binding(0) var<storage, read_write> data: array<f32> [L8-9]\n"),
        "{out}"
    );
    assert!(out.contains("struct Uniforms [L11-13]\n"), "{out}");
    assert!(
        out.contains("@compute @workgroup_size(64) fn main(@builtin(global_invocation_id) id: vec3<u32>) [L15-19]\n"),
        "{out}"
    );
    assert!(!out.contains("fake_commented"), "{out}");
}

#[test]
fn markdown_extracts_nested_headings_and_ignores_frontmatter_and_fences() {
    let text = r#"---
title: Guide
# comment inside frontmatter
---
# Architecture
Intro text.

```bash
# Not a heading inside backtick fence
## Also ignored
```

## Components ##
Details here.

~~~markdown
### Ignored inside tilde fence
~~~

### Storage
Stored in SQLite.

## Testing
All green.
"#;
    for path in ["/w/guide.md", "/w/guide.mdx"] {
        let out = outline_of(path, text);
        assert!(out.contains("# Architecture [L5-24]\n"), "{out}");
        assert!(out.contains("  ## Components [L13-22]\n"), "{out}");
        assert!(out.contains("    ### Storage [L20-22]\n"), "{out}");
        assert!(out.contains("  ## Testing [L23-24]\n"), "{out}");
        assert!(!out.contains("comment inside frontmatter"), "{out}");
        assert!(!out.contains("Not a heading"), "{out}");
        assert!(!out.contains("Ignored inside tilde"), "{out}");
    }
}

#[test]
fn toml_extracts_tables_and_arrays_and_ignores_comments_and_multiline_strings() {
    let text = r#"# [commented_out]
[package] # inline comment
name = "demo"
desc = """
[not_a_table]
[[also_not_a_table]]
""""
raw = '''
[not_literal_table]
'''
items = [
  "[array_element]"
]

[[bin]]
name = "cli"

[dependencies]
serde = "1"
"#;
    let out = outline_of("/w/Cargo.toml", text);
    assert!(out.contains("[package] [L2-14]\n"), "{out}");
    assert!(out.contains("[[bin]] [L15-17]\n"), "{out}");
    assert!(out.contains("[dependencies] [L18-19]\n"), "{out}");
    assert!(!out.contains("commented_out"), "{out}");
    assert!(!out.contains("not_a_table"), "{out}");
    assert!(!out.contains("also_not_a_table"), "{out}");
    assert!(!out.contains("not_literal_table"), "{out}");
    assert!(!out.contains("array_element"), "{out}");

    // Table-less TOML still outlines top-level keys.
    let flat = "channel = \"1.93.0\"\nprofile = \"minimal\"\n";
    let flat_out = outline_of("/w/rust-toolchain.toml", flat);
    assert!(flat_out.contains("channel = ... [L1-1]\n"), "{flat_out}");
    assert!(flat_out.contains("profile = ... [L2-2]\n"), "{flat_out}");
}

#[test]
fn yaml_extracts_top_and_nested_keys_and_skips_comments_and_block_scalars() {
    let text = r#"---
# top comment
name: CI
on:
  push:
    branches: [main]
  pull_request:
stages:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          fake_key: should_be_ignored
          another: ignored
  test:
    runs-on: ubuntu-latest
notes: >
  indented_fake: ignored
footer: true
"#;
    for path in ["/w/.github/workflows/ci.yml", "/w/config.yaml"] {
        let out = outline_of(path, text);
        assert!(out.contains("name: [L3-3]\n"), "{out}");
        assert!(out.contains("on: [L4-7]\n"), "{out}");
        assert!(out.contains("  push: [L5-6]\n"), "{out}");
        assert!(out.contains("  pull_request: [L7-7]\n"), "{out}");
        assert!(out.contains("stages: [L8-16]\n"), "{out}");
        assert!(out.contains("  build: [L9-14]\n"), "{out}");
        assert!(out.contains("  test: [L15-16]\n"), "{out}");
        assert!(out.contains("notes: [L17-18]\n"), "{out}");
        assert!(out.contains("footer: [L19-19]\n"), "{out}");
        assert!(!out.contains("fake_key"), "{out}");
        assert!(!out.contains("indented_fake"), "{out}");
    }
}

#[test]
fn json_and_jsonc_extract_two_levels_and_skip_comments_and_strings() {
    let text = r#"{
  // line comment with "fake": 1
  /* block comment
     "ignored": true
  */
  "name": "app",
  "scripts": {
    "build": "echo \"{\\\"nested\\\":1}\"",
    "test": "cargo test"
  },
  "日本語キー": {
    "sub": [
      1,
      2
    ]
  }
}
"#;
    for path in ["/w/tsconfig.jsonc", "/w/package.json"] {
        let out = outline_of(path, text);
        assert!(out.contains("\"name\" [L6-6]\n"), "{out}");
        assert!(out.contains("\"scripts\" [L7-10]\n"), "{out}");
        assert!(out.contains("  \"build\" [L8-8]\n"), "{out}");
        assert!(out.contains("  \"test\" [L9-9]\n"), "{out}");
        assert!(out.contains("\"日本語キー\" [L11-16]\n"), "{out}");
        assert!(out.contains("  \"sub\" [L12-15]\n"), "{out}");
        assert!(!out.contains("\"fake\""), "{out}");
        assert!(!out.contains("\"ignored\""), "{out}");
        assert!(!out.contains("\"nested\""), "{out}");
    }
}

#[test]
fn shell_extracts_functions_sections_and_ignores_heredocs_and_param_expansions() {
    let text = r#"#!/usr/bin/env bash

set -euo pipefail

# === Setup ===
export APP_ENV=prod

build_all() {
  local val="${FOO:-${BAR}}"
  cat <<'EOF'
fake_fn() {
  echo hi
}
EOF
  echo "$val"
}

## Deployment
function deploy {
  cat <<< 'hello'
  local mask=$((1 << 2))
  local nested=$(((flags & (MASK | EXTRA)) << 2))
  local ml=$((
    flags << SHIFT
  ))
  cat <<'EOF.txt'
fake_in_dotted_heredoc() {
  echo nope
}
EOF.txt
  echo "deploying $mask $nested $ml"
}

after_herestring() {
  echo "still visible"
}
"#;
    for path in ["/w/deploy.sh", "/w/run.bash", "/w/env.zsh"] {
        let out = outline_of(path, text);
        assert!(out.contains("# Setup [L5-5]\n"), "{out}");
        assert!(out.contains("export APP_ENV [L6-6]\n"), "{out}");
        assert!(out.contains("build_all() [L8-16]\n"), "{out}");
        assert!(out.contains("# Deployment [L18-18]\n"), "{out}");
        assert!(out.contains("function deploy() [L19-32]\n"), "{out}");
        assert!(out.contains("after_herestring() [L34-36]\n"), "{out}");
        assert!(!out.contains("fake_fn"), "{out}");
        assert!(!out.contains("fake_in_dotted_heredoc"), "{out}");
        assert!(!out.contains("usr/bin/env"), "{out}");
    }
}

#[test]
fn html_and_css_extract_landmarks_rules_and_at_rules() {
    let html = r#"<!DOCTYPE html>
<html>
  <head>
    <title>Demo</title>
    <style>
      /* <section id="fake_style"> */
      body { color: red; }
    </style>
  </head>
  <body>
    <!-- <section id="fake_comment"></section> -->
    <main>
      <section id="hero">
        <h1>Welcome</h1>
      </section>
      <div id="app" />
    </main>
    <script src="app.js">
      const html = "<section id='fake_script'></section>";
    </script>
  </body>
</html>
"#;
    for path in ["/w/index.html", "/w/page.htm"] {
        let out = outline_of(path, html);
        assert!(out.contains("<html> [L2-22]\n"), "{out}");
        assert!(out.contains("  <head> [L3-9]\n"), "{out}");
        assert!(out.contains("    <style> [L5-8]\n"), "{out}");
        assert!(out.contains("    <main> [L12-17]\n"), "{out}");
        assert!(out.contains("      <section id=\"hero\"> [L13-15]\n"), "{out}");
        assert!(out.contains("      <div id=\"app\"> [L16-16]\n"), "{out}");
        assert!(out.contains("    <script src=\"app.js\"> [L18-20]\n"), "{out}");
        assert!(!out.contains("fake_style"), "{out}");
        assert!(!out.contains("fake_comment"), "{out}");
        assert!(!out.contains("fake_script"), "{out}");
    }

    let css = r#"/* .commented { color: blue; } */
@layer base, components;

.hero { background: url(https://example.com/bg.png); }

.card::before {
  content: "{ not a rule }";
}

@media (min-width: 768px) {
  .card {
    display: grid;
  }
}

@keyframes fade-in {
  from { opacity: 0; }
  to { opacity: 1; }
}
"#;
    for path in ["/w/styles.css", "/w/theme.scss"] {
        let out = outline_of(path, css);
        assert!(out.contains("@layer base, components [L2-2]\n"), "{out}");
        assert!(out.contains(".hero [L4-4]\n"), "{out}");
        assert!(out.contains(".card::before [L6-8]\n"), "{out}");
        assert!(out.contains("@media (min-width: 768px) [L10-14]\n"), "{out}");
        assert!(out.contains("  .card [L11-13]\n"), "{out}");
        assert!(out.contains("@keyframes fade-in [L16-19]\n"), "{out}");
        assert!(!out.contains("commented"), "{out}");
        assert!(!out.contains("not a rule"), "{out}");
    }

    let scss = concat!(
        "// .scss_commented { color: green; }\n",
        ".hero { background: url(//cdn.example/a.png); }\n",
        ".card { background: url(https://example.com/b.png); }\n",
        ".unclosed {\n",
        "  color: red;\n",
    );
    let scss_out = outline_of("/w/theme.scss", scss);
    assert!(scss_out.contains(".hero [L2-2]\n"), "{scss_out}");
    assert!(scss_out.contains(".card [L3-3]\n"), "{scss_out}");
    assert!(scss_out.contains(".unclosed [L4-5]\n"), "{scss_out}");
    assert!(!scss_out.contains("scss_commented"), "{scss_out}");
}

#[test]
fn minified_empty_comments_only_and_unsupported_files_return_none() {
    let minified_json = format!(
        "{{{}}}",
        (0..500)
            .map(|i| format!("\"k{i}\":{i}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(render("/w/min.json", &minified_json, 1, minified_json.len()).is_none());

    let minified_css = ".a{color:red}.b{color:blue}".repeat(400);
    assert!(render("/w/min.css", &minified_css, 1, minified_css.len()).is_none());

    let big_minified_json = format!(
        "{{{}}}",
        (0..1000)
            .map(|i| format!("\"key_{i}\":{i}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let two_line = format!("/* banner */\n{big_minified_json}\n");
    assert!(render("/w/bundle.json", &two_line, 2, two_line.len()).is_none());

    assert!(render("/w/empty.proto", "", 0, 0).is_none());
    assert!(render("/w/comments.toml", "# only comments\n# line 2\n", 2, 26).is_none());
    assert!(render("/w/notes.txt", "# Heading\nBody\n", 2, 15).is_none());
}

#[test]
fn deeply_nested_and_multibyte_non_ast_inputs_stay_bounded_and_panic_free() {
    let mut html = String::new();
    for _ in 0..1_500 {
        html.push_str("<section>\n");
    }
    for _ in 0..1_500 {
        html.push_str("</div>\n");
    }
    let html_lines = html.lines().count();
    let html_out = render("/w/deep.html", &html, html_lines, html.len()).expect("deep html outline");
    assert!(html_out.len() <= OUTLINE_MAX_BYTES);
    assert!(html_out.contains(" more symbols)\n[truncated;"));
    assert!(html_out.ends_with(&format!("(showing outline of {html_lines} lines)]")));

    let mut proto = format!("// {}\n", "🚀界".repeat(200)).repeat(PREVIEW_LINES);
    for i in 0..300 {
        proto.push_str(&format!("message Msg_{i}_界 {{\n  string field = 1;\n}}\n"));
    }
    let proto_lines = proto.lines().count();
    let proto_out = render("/w/big.proto", &proto, proto_lines, proto.len()).expect("big proto outline");
    assert!(proto_out.len() <= OUTLINE_MAX_BYTES);
    assert!(proto_out.contains("message Msg_0_界 [L26-28]\n"), "{proto_out}");
    assert!(proto_out.contains(" more symbols)\n[truncated;"));
    assert!(proto_out.ends_with(&format!("(showing outline of {proto_lines} lines)]")));

    let malformed = "<html>\n  <main / >\n  <section / = \"x\" id=\"ok\">\n    <h1>Hi</h1>\n  </section>\n</html>\n";
    let malformed_out = outline_of("/w/malformed.html", malformed);
    assert!(malformed_out.contains("<html> [L1-6]\n"), "{malformed_out}");
    assert!(malformed_out.contains("  <main> [L2-2]\n"), "{malformed_out}");
    assert!(malformed_out.contains("  <section id=\"ok\"> [L3-5]\n"), "{malformed_out}");

    let mut big_json = String::from("{\n");
    for i in 0..1_500 {
        let comma = if i + 1 < 1_500 { "," } else { "" };
        big_json.push_str(&format!("  \"k{i}\": {i}{comma}\n"));
    }
    big_json.push_str("}\n");
    let extracted = extract_fallback("/w/big.json", &big_json, 1_502, big_json.len()).expect("extracted");
    assert_eq!(extracted.retained, MAX_RETAINED_ITEMS);
    assert_eq!(extracted.total_items, 1_500);
    let json_out = render("/w/big.json", &big_json, 1_502, big_json.len()).expect("big json outline");
    assert!(json_out.len() <= OUTLINE_MAX_BYTES);
    assert!(json_out.contains(" more symbols)\n[truncated;"));

    let mut big_sh = String::from("export");
    for i in 0..1_500 {
        big_sh.push_str(&format!(" V{i}"));
    }
    big_sh.push_str(&"\n".repeat(10));
    let sh_extracted = extract_fallback("/w/big.sh", &big_sh, 10, big_sh.len()).expect("sh extracted");
    assert_eq!(sh_extracted.retained, MAX_RETAINED_ITEMS);
    assert_eq!(sh_extracted.total_items, 1_500);

    let long_key = "k".repeat(4_000);
    let big_yaml = format!("\"{long_key}\": 1\nnext: 2\n{}", "\n".repeat(10));
    let yaml_out = outline_of("/w/big.yaml", &big_yaml);
    assert!(yaml_out.contains("…: [L1-1]\n"), "{yaml_out}");
    assert!(yaml_out.contains("next: [L2-12]\n"), "{yaml_out}");

    let big_toml = format!("[\"{long_key}\"]\nval = 1\n{}", "\n".repeat(10));
    let toml_out = outline_of("/w/big.toml", &big_toml);
    assert!(toml_out.contains("…] [L1-12]\n"), "{toml_out}");
}