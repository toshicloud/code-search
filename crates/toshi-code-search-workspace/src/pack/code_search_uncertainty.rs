//! Bounded, single-line 0-hit `uncertainty:` diagnostics for `code_search`.
//!
//! Design invariants:
//! - Invoked ONLY when a `code_search` answer has 0 hits (zero hot-path cost on non-empty results).
//! - Every rendered line (`uncertainty: <note>`) is strictly `<= MAX_UNCERTAINTY_CHARS` (140)
//!   Unicode scalar values, single-line, and stripped of control and invisible format characters.
//! - Uses only in-scope state and `Scope`/`ReadPolicy`-filtered lookups; never names or leaks
//!   any path denied by `ReadPolicy` or outside `scope.prefix`, and never performs `Fs` I/O.

use crate::is_invisible_format_char;

use super::super::CodeSearchArgs;
use super::super::trace::Scope;
use crate::code_search::{AstLang, WorkspaceCodeSearch};

/// Hard character budget for the complete rendered uncertainty line (`"uncertainty: " + message`).
pub(crate) const MAX_UNCERTAINTY_CHARS: usize = 140;
/// Prefix prepended to every rendered uncertainty line.
pub(crate) const LINE_PREFIX: &str = "uncertainty: ";
/// Maximum characters allowed in [`UncertaintyNote::message`].
pub(crate) const MAX_NOTE_CHARS: usize = MAX_UNCERTAINTY_CHARS - LINE_PREFIX.len();

/// Category of a 0-hit uncertainty diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UncertaintyKind {
    /// `path_prefix` excluded allowed workspace matches.
    PrefixNarrowed,
    /// Query uses regex, punctuation, or literal code syntax better suited to `grep`.
    SyntaxQuery,
    /// Index is empty/capped, or query names a binary/excluded/non-AST path or extension.
    UnindexedOrExcluded,
    /// Query has multiple unmatched rare tokens or a compound casing style (`camelCase`/`snake_case`).
    TokenMismatch,
}

/// One classified, sanitized, length-bounded uncertainty diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UncertaintyNote {
    pub(crate) kind: UncertaintyKind,
    pub(crate) message: String,
}

impl UncertaintyNote {
    pub(crate) fn new(kind: UncertaintyKind, raw: &str) -> Self {
        Self {
            kind,
            message: bounded(raw),
        }
    }

    /// Complete single-line text representation, guaranteed `<= MAX_UNCERTAINTY_CHARS` chars.
    pub(crate) fn rendered_line(&self) -> String {
        format!("{LINE_PREFIX}{}", self.message)
    }
}

/// Diagnoses the most concrete reason a `code_search` query returned 0 hits, or `None` when no
/// specific cause applies so clean misses carry no extra noise.
///
/// Order: syntax/regex and in-scope index/extension checks run first so explicit query/file
/// causes take precedence over the generic non-confirming `path_prefix` broadening hint;
/// `check_prefix_narrowed` never queries index state outside the caller's lease so it cannot act
/// as a cross-backend, cross-workspace, or policy existence oracle.
pub(crate) fn zero_hit_note(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    scope: &Scope<'_>,
) -> Option<UncertaintyNote> {
    if looks_like_regex_or_code_syntax(&args.query) {
        return Some(UncertaintyNote::new(
            UncertaintyKind::SyntaxQuery,
            "query uses regex or literal code syntax; code_search is token-based — use grep for exact patterns",
        ));
    }
    if let Some(note) = check_unindexed_or_excluded(search, args, scope) {
        return Some(note);
    }
    if let Some(note) = check_prefix_narrowed(args, scope) {
        return Some(note);
    }
    check_token_mismatch(&args.query)
}

/// Non-confirming broadening suggestion when the caller explicitly narrowed the search with
/// `path_prefix`. Never inspects index entries outside the caller's lease (`scope.prefix`), so
/// the output is identical whether or not any other workspace, backend, or policy-denied file
/// contains a match.
fn check_prefix_narrowed(args: &CodeSearchArgs, scope: &Scope<'_>) -> Option<UncertaintyNote> {
    let effective = scope.prefix.filter(|p| !p.is_empty())?;
    let raw = args
        .path_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if raw == "." || raw == "./" {
        return None;
    }
    // If `effective == session_ws_rel`, the caller did not narrow below their `cwd` (their `cwd`
    // simply sits below a shared index root).
    if super::session_workspace_rel(args, scope).as_deref() == Some(effective) {
        return None;
    }
    Some(UncertaintyNote::new(
        UncertaintyKind::PrefixNarrowed,
        "search was restricted to path_prefix; omit or broaden path_prefix to widen scope",
    ))
}

/// 2. True when `query` looks like a regex, quoted string literal, or operator-heavy code
///    snippet better suited to `grep` than identifier-token search.
pub(crate) fn looks_like_regex_or_code_syntax(query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Pure punctuation / non-alphanumeric query yields no searchable tokens.
    if !trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
        return true;
    }
    // Quoted literal (`"..."` or `'...'`).
    if trimmed.len() >= 3
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return true;
    }
    // Regex escapes, wildcards, and non-capturing/flag groups.
    const REGEX_SEQ: &[&str] = &[
        ".*", ".+", ".?", "\\|", "\\(", "\\)", "\\[", "\\]", "\\{", "\\}", "\\d", "\\w", "\\s",
        "\\b", "\\D", "\\W", "\\S", "\\.", "\\+", "\\*", "\\?", "(?",
    ];
    if REGEX_SEQ.iter().any(|seq| trimmed.contains(seq)) {
        return true;
    }
    // Regex character class like `[a-z]`, `[0-9]`, `[^x]` or quantifier `{1,3}`.
    if has_regex_char_class(trimmed) || has_regex_quantifier(trimmed) {
        return true;
    }
    // Regex anchors (`^foo` or `foo$`).
    if trimmed.len() >= 2 && (trimmed.starts_with('^') || trimmed.ends_with('$')) {
        return true;
    }
    // Code operators and alternation (`foo|bar`, `->`, `=>`, `==`, `!=`, `&&`, `||`, etc.).
    const OPERATORS: &[&str] = &[
        "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "<<", ">>",
        "??", "?.",
    ];
    if OPERATORS.iter().any(|op| trimmed.contains(op)) || has_alternation_pipe(trimmed) {
        return true;
    }
    // `::` combined with syntax operators or non-empty call/generic arguments (not bare `Foo::bar`).
    if trimmed.contains("::") && has_syntax_with_colons(trimmed) {
        return true;
    }
    false
}

fn has_regex_char_class(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let start = i + 1;
            if let Some(rel_end) = bytes[start..].iter().position(|&b| b == b']') {
                let inner = &s[start..start + rel_end];
                if !inner.is_empty() && (inner.contains('-') || inner.starts_with('^')) {
                    return true;
                }
                i = start + rel_end + 1;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn has_regex_quantifier(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let start = i + 1;
            if let Some(rel_end) = bytes[start..].iter().position(|&b| b == b'}') {
                let inner = &bytes[start..start + rel_end];
                if !inner.is_empty()
                    && inner.contains(&b',')
                    && inner.iter().all(|b| b.is_ascii_digit() || *b == b',')
                    && inner.iter().any(u8::is_ascii_digit)
                {
                    return true;
                }
                i = start + rel_end + 1;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn has_alternation_pipe(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.windows(3).any(|w| {
        w[1] == b'|'
            && !w[0].is_ascii_whitespace()
            && !w[2].is_ascii_whitespace()
            && w[0] != b'|'
            && w[2] != b'|'
    })
}

fn has_syntax_with_colons(s: &str) -> bool {
    let stripped = s.trim_end_matches("()");
    stripped.chars().any(|c| {
        matches!(
            c,
            '<' | '>' | '=' | '&' | '*' | '!' | '?' | ';' | '{' | '}' | '+' | '%' | '|' | '(' | ')'
        )
    })
}

/// Batch size when probing `scope.admitted_paths` via `scope.confirm` to verify that at least one
/// in-lease indexed file is readable through the caller's backend.
const EMPTY_PROBE_BATCH: usize = 16;

/// 3. In-lease empty scope or query naming an excluded/binary/non-AST path or extension.
///
/// Uses only paths admitted by `scope` (within `scope.prefix` and `scope.policy`) and verified
/// against the caller's backend via `scope.confirm`, so files outside the lease or refused by the
/// current backend never alter the diagnostic (never reads unverified global or admitted counts).
fn check_unindexed_or_excluded(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    scope: &Scope<'_>,
) -> Option<UncertaintyNote> {
    let admitted = scope.admitted_paths(search);
    if !has_readable_in_scope_file(search, scope, admitted) {
        return Some(UncertaintyNote::new(
            UncertaintyKind::UnindexedOrExcluded,
            "no files are indexed in scope (empty, gitignored, or excluded); check path_prefix or use grep",
        ));
    }

    let mut saw_non_ast = false;
    for raw in args.query.split_whitespace() {
        let token = raw.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';'
            )
        });
        if token.is_empty() || token.contains("://") {
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if is_excluded_path_or_binary_ext(&lower) {
            return Some(UncertaintyNote::new(
                UncertaintyKind::UnindexedOrExcluded,
                "named path/extension is binary, lock, or typically excluded from indexing; use glob or grep",
            ));
        }
        if is_non_ast_file_token(&lower, token) {
            saw_non_ast = true;
        }
    }
    if saw_non_ast {
        let msg = if args.is_trace() {
            "named file/extension is not AST-parsed for symbol trace; use grep or read_file"
        } else {
            "named non-AST file/extension matched nothing in the index (may be excluded); try glob or grep"
        };
        return Some(UncertaintyNote::new(
            UncertaintyKind::UnindexedOrExcluded,
            msg,
        ));
    }
    None
}

/// Returns `true` if and only if at least one path in `admitted` (already restricted to
/// `scope.prefix` and `scope.policy`) reads back as indexed through `scope.fs`.
///
/// Probing proceeds in small digest batches and short-circuits on the first readable file (one
/// batch on normal non-empty scopes) without any arbitrary prefix cap, so any number of
/// backend-refused entries from another session's shared index can never crowd out a readable
/// file or alter the empty-scope decision.
fn has_readable_in_scope_file(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    admitted: &[String],
) -> bool {
    for chunk in admitted.chunks(EMPTY_PROBE_BATCH) {
        scope.confirm(search, chunk.iter().map(String::as_str));
        if chunk.iter().any(|rel| scope.read_back_ok(rel)) {
            return true;
        }
    }
    false
}

const EXCLUDED_DIRS: &[&str] = &[
    "node_modules/",
    "target/",
    "dist/",
    "build/",
    ".git/",
    "vendor/",
    "__pycache__/",
    ".venv/",
    ".next/",
    "coverage/",
];

const BINARY_OR_BULK_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "svg", "pdf", "zip", "tar", "gz", "bz2",
    "xz", "7z", "wasm", "exe", "dll", "so", "dylib", "a", "o", "obj", "class", "jar", "pyc", "pyo",
    "ttf", "otf", "woff", "woff2", "mp3", "mp4", "mov", "avi", "sqlite", "db", "bin", "dat",
    "lock", "map", "snap", "parquet", "avro",
];

const NON_AST_EXTS: &[&str] = &[
    "md", "txt", "rst", "adoc", "json", "jsonc", "jsonl", "yaml", "yml", "toml", "ini", "cfg",
    "conf", "xml", "html", "htm", "css", "scss", "less", "sql", "graphql", "gql", "sh", "bash",
    "zsh", "fish", "ps1", "bat", "cmd", "csv", "tsv", "env", "mk", "cmake", "nix", "tf", "tfvars",
    "hcl", "vue", "svelte", "astro", "rb", "php", "swift", "kt", "kts", "scala", "ex", "exs",
    "erl", "hs", "lua", "r", "dart", "zig", "nim", "jl", "pl", "pm", "tex", "log", "diff", "patch",
];

fn is_excluded_path_or_binary_ext(lower: &str) -> bool {
    let norm = lower.replace('\\', "/");
    let stripped = norm.trim_start_matches("./");
    if EXCLUDED_DIRS
        .iter()
        .any(|dir| stripped.starts_with(dir) || stripped.contains(&format!("/{dir}")))
    {
        return true;
    }
    let file_name = stripped.rsplit('/').next().unwrap_or(stripped);
    if file_name == ".gitignore" || file_name == ".env" || file_name.starts_with(".env.") {
        return true;
    }
    if file_name.ends_with(".min.js")
        || file_name.ends_with(".min.css")
        || file_name.ends_with(".d.ts.map")
        || file_name.ends_with(".tar.gz")
    {
        return true;
    }
    if let Some((stem, ext)) = file_name.rsplit_once('.')
        && !stem.is_empty()
        && BINARY_OR_BULK_EXTS.contains(&ext)
    {
        return true;
    }
    false
}

fn is_non_ast_file_token(lower: &str, original: &str) -> bool {
    let norm = lower.replace('\\', "/");
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() || stem.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    NON_AST_EXTS.contains(&ext) && AstLang::from_path(original).is_none()
}

/// 4. Multiple rare unmatched tokens or compound identifier casing (`camelCase`/`snake_case`).
fn check_token_mismatch(query: &str) -> Option<UncertaintyNote> {
    let mut words: Vec<&str> = Vec::new();
    let mut has_compound_case = false;
    for raw in query.split_whitespace() {
        let token = raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
        if token.len() < 2 || !token.chars().any(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        if is_compound_identifier(token) {
            has_compound_case = true;
        }
        if !words.iter().any(|w| w.eq_ignore_ascii_case(token)) {
            words.push(token);
        }
    }
    if has_compound_case {
        return Some(UncertaintyNote::new(
            UncertaintyKind::TokenMismatch,
            "no match for compound identifier; try shorter keywords, alternate casing, or grep",
        ));
    }
    if words.len() >= 2 {
        return Some(UncertaintyNote::new(
            UncertaintyKind::TokenMismatch,
            "multiple unmatched tokens; try fewer/shorter keywords or grep",
        ));
    }
    None
}

fn is_compound_identifier(token: &str) -> bool {
    let has_alpha = token.chars().any(|c| c.is_ascii_alphabetic());
    if !has_alpha {
        return false;
    }
    if token.contains('_') || token.contains('-') {
        return token
            .split(['_', '-'])
            .filter(|seg| !seg.is_empty())
            .count()
            >= 2;
    }
    let has_lower = token.chars().any(|c| c.is_ascii_lowercase());
    let has_internal_upper = token.chars().skip(1).any(|c| c.is_ascii_uppercase());
    has_lower && has_internal_upper
}

/// Strip control and invisible Unicode characters and collapse whitespace to single ASCII spaces.
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_UNCERTAINTY_CHARS * 2));
    let mut prev_space = true;
    for ch in text.chars() {
        if is_invisible_format_char(ch) {
            continue;
        }
        if matches!(ch, '\n' | '\r' | '\t') || ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else if !ch.is_control() {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Truncate `text` to at most `limit` Unicode scalar values, marking cuts with `~`.
fn clip_chars(text: &str, limit: usize) -> String {
    let limit = limit.max(1);
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let keep = limit.saturating_sub(1);
    let mut out: String = text.chars().take(keep).collect();
    out.push('~');
    out
}

fn bounded(raw: &str) -> String {
    clip_chars(&clean(raw), MAX_NOTE_CHARS)
}

#[cfg(test)]
mod tests {
    use crate::ReadPolicy;

    use super::*;
    use crate::pack::fs::test_fs::MemFs;

    fn indexed(files: &[(&str, &str)]) -> (MemFs, WorkspaceCodeSearch) {
        let fs = MemFs::new(files);
        let mut search = WorkspaceCodeSearch::new("/w").expect("root");
        search.index_workspace(&fs, None).expect("indexed");
        (fs, search)
    }

    #[test]
    fn sanitization_enforces_single_line_and_140_char_utf8_cap() {
        let hostile = "foo\nforged: line\r\t\x1b[31m\0\u{200B}\u{202E}\u{E0001}bar";
        let note = UncertaintyNote::new(UncertaintyKind::SyntaxQuery, hostile);
        let line = note.rendered_line();
        assert!(!line.contains('\n') && !line.contains('\r') && !line.contains('\0'));
        assert!(!line.chars().any(char::is_control));
        assert!(!line.chars().any(is_invisible_format_char));
        assert!(line.chars().count() <= MAX_UNCERTAINTY_CHARS, "{line}");

        let wide = "日本語の検索クエリエラーメッセージ".repeat(20);
        let clipped = UncertaintyNote::new(UncertaintyKind::TokenMismatch, &wide);
        let line = clipped.rendered_line();
        assert!(
            line.chars().count() <= MAX_UNCERTAINTY_CHARS,
            "len={}",
            line.chars().count()
        );
        assert!(line.ends_with('~'), "{line}");
    }

    #[test]
    fn prefix_narrowing_is_non_confirming_and_indistinguishable_across_backends_and_policies() {
        let (fs_a, search) = indexed(&[
            ("/w/src/a.rs", "pub fn alpha() {}\n"),
            ("/w/other/b.rs", "pub fn beta() {}\n"),
            ("/w/secret/c.rs", "pub fn secretneedle() {}\n"),
        ]);
        let fs_b = fs_a.refusing("/w/other/b.rs");
        let policy = ReadPolicy {
            read_denies: vec!["/w/secret".into()],
            ..Default::default()
        };
        let scope = Scope::new(Some("src"), &[], Some(&policy), &fs_b);
        let ask = |q: &str| {
            zero_hit_note(
                &search,
                &CodeSearchArgs {
                    query: q.into(),
                    path_prefix: Some("src".into()),
                    ..CodeSearchArgs::default()
                },
                &scope,
            )
            .expect(q)
        };
        let (refused_backend_hit, denied_policy_hit, totally_absent) =
            (ask("beta"), ask("secretneedle"), ask("absentneedle"));
        assert_eq!(refused_backend_hit.kind, UncertaintyKind::PrefixNarrowed);
        assert_eq!(refused_backend_hit, denied_policy_hit);
        assert_eq!(refused_backend_hit, totally_absent);
        let line = refused_backend_hit.rendered_line();
        assert!(
            line.contains("path_prefix")
                && !line.contains("other/b.rs")
                && !line.contains("secret")
                && line.chars().count() <= MAX_UNCERTAINTY_CHARS,
            "{line}"
        );
    }

    #[test]
    fn diagnoses_regex_excluded_non_ast_compound_and_stays_clean_on_simple_miss() {
        let (fs, search) = indexed(&[("/w/src/lib.rs", "pub fn existing() {}\n")]);
        let scope = Scope::new(None, &[], None, &fs);
        for q in [
            "foo.*bar",
            r"foo\|bar",
            r"\(foo\)",
            "[a-z]+_id",
            "fn f() -> u32",
            "Foo::bar && baz",
            "\"exact lit\"",
        ] {
            let note = zero_hit_note(
                &search,
                &CodeSearchArgs {
                    query: q.into(),
                    ..CodeSearchArgs::default()
                },
                &scope,
            )
            .expect(q);
            assert_eq!(note.kind, UncertaintyKind::SyntaxQuery, "{q}: {note:?}");
            assert!(note.rendered_line().chars().count() <= MAX_UNCERTAINTY_CHARS);
        }
        for q in [
            "Cargo.lock",
            "assets/logo.png",
            "node_modules/pkg/a.js",
            "schema.sql",
        ] {
            let note = zero_hit_note(
                &search,
                &CodeSearchArgs {
                    query: q.into(),
                    ..CodeSearchArgs::default()
                },
                &scope,
            )
            .expect(q);
            assert_eq!(
                note.kind,
                UncertaintyKind::UnindexedOrExcluded,
                "{q}: {note:?}"
            );
        }
        for q in [
            "parseAuthPayload",
            "parse_auth_payload",
            "quantum flux capacitor",
        ] {
            let note = zero_hit_note(
                &search,
                &CodeSearchArgs {
                    query: q.into(),
                    ..CodeSearchArgs::default()
                },
                &scope,
            )
            .expect(q);
            assert_eq!(note.kind, UncertaintyKind::TokenMismatch, "{q}: {note:?}");
        }
        assert_eq!(
            zero_hit_note(
                &search,
                &CodeSearchArgs {
                    query: "frobnicate".into(),
                    ..CodeSearchArgs::default()
                },
                &scope
            ),
            None
        );
    }

    #[test]
    fn shared_index_session_cwd_and_refused_in_lease_files_do_not_leak_cross_backend_state() {
        let (fs_a, search) = indexed(&[
            ("/w/app/src/a.rs", "pub fn app_alpha() {}\n"),
            ("/w/app/other/b.rs", "pub fn app_other() {}\n"),
            ("/w/sibling/c.rs", "pub fn siblingonly() {}\n"),
        ]);
        // Session cwd = /w/app with NO path_prefix (`scope.prefix = Some("app")`): clean miss.
        let cwd_scope = Scope::new(Some("app"), &[], None, &fs_a);
        assert_eq!(
            zero_hit_note(
                &search,
                &CodeSearchArgs {
                    query: "siblingonly".into(),
                    ..CodeSearchArgs::default()
                },
                &cwd_scope
            ),
            None
        );

        // Session cwd = /w/app with explicit `path_prefix = "src"`: identical non-confirming note.
        let sub_scope = Scope::new(Some("app/src"), &[], None, &fs_a);
        let ask = |q: &str| {
            zero_hit_note(
                &search,
                &CodeSearchArgs {
                    query: q.into(),
                    path_prefix: Some("src".into()),
                    ..CodeSearchArgs::default()
                },
                &sub_scope,
            )
            .expect(q)
        };
        let (for_sibling, for_in_ws, for_absent) =
            (ask("siblingonly"), ask("app_other"), ask("totallyabsent"));
        assert_eq!(for_sibling.kind, UncertaintyKind::PrefixNarrowed);
        assert_eq!(for_sibling, for_in_ws);
        assert_eq!(for_sibling, for_absent);

        // Backend B refuses the only file under `/w/app/src`: matches empty-scope diagnostic identically.
        let fs_b = fs_a.refusing("/w/app/src/a.rs");
        let refused_scope = Scope::new(Some("app/src"), &[], None, &fs_b);
        let args = CodeSearchArgs {
            query: "frobnicate".into(),
            path_prefix: Some("src".into()),
            ..CodeSearchArgs::default()
        };
        let refused_note = zero_hit_note(&search, &args, &refused_scope).expect("empty scope");
        let (fs_empty, empty_src) = indexed(&[("/w/app/other/b.rs", "pub fn app_other() {}\n")]);
        let empty_note = zero_hit_note(
            &empty_src,
            &args,
            &Scope::new(Some("app/src"), &[], None, &fs_empty),
        )
        .expect("empty scope");
        assert_eq!(refused_note.kind, UncertaintyKind::UnindexedOrExcluded);
        assert_eq!(refused_note, empty_note);

        // Even 70 earlier-sorting refused files in a shared index cannot crowd out a readable file.
        let mut crowded: Vec<(String, String)> = (0..70)
            .map(|i| {
                (
                    format!("/w/src/a{i:02}.rs"),
                    "pub fn hidden() {}\n".to_owned(),
                )
            })
            .collect();
        crowded.push((
            "/w/src/z_visible.rs".to_owned(),
            "pub fn visible() {}\n".to_owned(),
        ));
        let fs_all = MemFs::from_owned(&crowded);
        let mut crowded_index = WorkspaceCodeSearch::new("/w").expect("root");
        crowded_index
            .index_workspace(&fs_all, None)
            .expect("indexed");
        let denied_paths: Vec<&str> = crowded[..70].iter().map(|(p, _)| p.as_str()).collect();
        let fs_crowded_b = fs_all.refusing_paths(&denied_paths);
        let crowded_scope = Scope::new(None, &[], None, &fs_crowded_b);
        assert_eq!(
            zero_hit_note(
                &crowded_index,
                &CodeSearchArgs {
                    query: "frobnicate".into(),
                    ..CodeSearchArgs::default()
                },
                &crowded_scope
            ),
            None
        );
    }
}
