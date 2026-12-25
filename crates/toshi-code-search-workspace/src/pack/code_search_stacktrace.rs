//! `code_search`'s stack trace view: a pasted Rust panic or backtrace, Python traceback, Go panic or JS/TS (V8)
//! stack is parsed ([`parse_trace`]) and, where [`looks_like_stacktrace`] says the query is one, each frame in a
//! file the answer may name is shown as the narrowest indexed symbol enclosing its line, folded around the crash
//! line ([`body_fold::fold_symbol_body`]), with that symbol's 1-hop `callers:` and `tests:` ([`trace::footer`]).
//!
//! Every other frame is dropped and only counted by reason: stdlib, vendor and registry frames, frames outside the
//! workspace, the call's prefix or the session's policy, unindexed or ambiguous files, and files that don't read
//! back through the asking session's backend as indexed ([`Scope::confirm`]). A dropped frame's path is never
//! shown, and the trace's message is shown only with every path-like word in it redacted. Where no frame resolves,
//! [`format_stacktrace`] answers `None` and the query is searched as any other.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::code_search::{GraphCaps, SymbolDef, WorkspaceCodeSearch};

use super::body_fold::{self, FoldOptions};
use super::trace::{self, Scope};
use super::{LINE_BYTES, TOP_HIT_BODY_BYTES, bounded_to, clip};
use crate::pack::provenance::{Answer, PathRole};

/// Frames parsed before the parser stops reading: a longer trace is not a report.
const MAX_PARSED_FRAMES: usize = 200;
/// Most frames one answer resolves and shows; the rest are counted as omitted.
const MAX_RESOLVED_FRAMES: usize = 25;
/// Lines shown either side of a frame's crash line.
const CONTEXT_LINES: usize = 8;
/// Text that marks a query as a runtime's crash report.
const HEADERS: [&str; 5] = [
    "panicked at",
    "Traceback (most recent call last):",
    "stack backtrace:",
    "goroutine ",
    "UnhandledPromiseRejection",
];
/// Path fragments of a toolchain's, a registry's or a vendored dependency's file: never the workspace's own code.
const VENDOR: [&str; 11] = [
    "node_modules/",
    "node:internal/",
    "site-packages/",
    "dist-packages/",
    "vendor/",
    "third_party/",
    ".cargo/registry/",
    "/rustc/",
    "/usr/lib/",
    "/usr/local/lib/",
    "pkg/mod/",
];
/// Why a frame is dropped, in the order the answer counts them.
const VENDOR_OR_STDLIB: &str = "vendor/stdlib";
const NO_FILE: &str = "no file";
const OUTSIDE_SCOPE: &str = "outside scope";
const UNREADABLE: &str = "unreadable";
const REASONS: [&str; 4] = [VENDOR_OR_STDLIB, NO_FILE, OUTSIDE_SCOPE, UNREADABLE];

/// One frame as a runtime printed it: the file as written and its 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StackFrame {
    pub path: String,
    pub line: usize,
}

/// A parsed trace: its frames in the order printed, and its panic or error message where it has one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ParsedTrace {
    pub frames: Vec<StackFrame>,
    pub message: Option<String>,
}

/// The frames of `input` in Rust (`panicked at`, numbered backtraces' `at path:line:col`), Python
/// (`File "path", line N`), Go (an indented `path.go:N +0x..`) and JS/TS (`at fn (path:line:col)`, `at path:line:col`)
/// shapes, at most [`MAX_PARSED_FRAMES`] of them, and the first panic or error message.
pub(super) fn parse_trace(input: &str) -> ParsedTrace {
    let lines: Vec<&str> = input.lines().collect();
    let mut trace = ParsedTrace::default();
    let mut i = 0;
    while i < lines.len() && trace.frames.len() < MAX_PARSED_FRAMES {
        let raw = lines[i];
        let line = raw.trim();
        i += 1;
        if let Some((_, rest)) = line.split_once("panicked at ")
            && let Some((frame, inline)) = rust_panic(rest)
        {
            trace.frames.push(frame);
            if trace.message.is_none() {
                trace.message = inline.or_else(|| message_after(&lines[i..]));
            }
            continue;
        }
        let frame = python_frame(line)
            .or_else(|| at_location(line))
            .or_else(|| go_location(raw))
            .or_else(|| js_frame(line));
        if let Some(frame) = frame {
            trace.frames.push(frame);
        } else if trace.message.is_none() && is_error_line(line) {
            trace.message = Some(line.to_owned());
        }
    }
    trace
}

/// Whether `query` is a pasted crash report rather than a search: two frames or more, or one under a panic,
/// traceback or error header.
pub(super) fn looks_like_stacktrace(query: &str) -> bool {
    let frames = parse_trace(query).frames.len();
    frames >= 2 || (frames == 1 && has_header(query))
}

fn has_header(query: &str) -> bool {
    HEADERS.iter().any(|header| query.contains(header))
        || query.lines().any(|line| is_error_line(line.trim()))
}

/// `TypeError: x`, `Uncaught ValueError: x`, `panic: x`, `module.CustomException: x`: a runtime's error line.
fn is_error_line(line: &str) -> bool {
    if line.contains("UnhandledPromiseRejection") {
        return true;
    }
    let Some((head, _)) = line.split_once(':') else {
        return false;
    };
    let name = head.trim().rsplit(' ').next().unwrap_or_default();
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        && (name.ends_with("Error")
            || name.ends_with("Exception")
            || name.ends_with("Panic")
            || name == "panic")
}

/// The location after `panicked at `: `src/x.rs:1:2:` (Rust 1.73+) or `'msg', src/x.rs:1:2` (older), with the
/// older form's message.
fn rust_panic(rest: &str) -> Option<(StackFrame, Option<String>)> {
    let rest = rest.trim().trim_end_matches(':');
    let (inline, location) = match rest.strip_prefix(['\'', '"']) {
        Some(quoted) => {
            let (message, location) = quoted.rsplit_once(", ")?;
            (
                Some(message.trim_end_matches(['\'', '"']).to_owned()),
                location,
            )
        }
        None => (None, rest),
    };
    let frame = location_parts(location)?;
    looks_like_source(&frame.path).then_some((frame, inline))
}

/// The message lines a Rust 1.73+ panic prints below its header, at most three of them joined.
fn message_after(lines: &[&str]) -> Option<String> {
    let mut message = Vec::new();
    for line in lines.iter().map(|line| line.trim()) {
        let ends = ["stack backtrace", "note:", "at ", "File \""]
            .iter()
            .any(|end| line.starts_with(end));
        if line.is_empty() || ends || message.len() >= 3 {
            break;
        }
        message.push(line);
    }
    (!message.is_empty()).then(|| message.join(" "))
}

/// `File "path", line N, in fn` or `File "path", line N`.
fn python_frame(line: &str) -> Option<StackFrame> {
    let rest = line.strip_prefix("File \"")?;
    let (path, rest) = rest.split_once('"')?;
    let rest = rest.trim_start().strip_prefix(", line ")?;
    let line = rest.split(',').next()?.trim().parse().ok()?;
    Some(StackFrame {
        path: clean_path(path),
        line,
    })
}

/// `at src/x.rs:1:2`, `at ./x.rs:1`, `at file:///x.js:1:2`: a Rust backtrace's location line, or a JS frame with no
/// function.
fn at_location(line: &str) -> Option<StackFrame> {
    let rest = line
        .strip_prefix("at ")
        .or_else(|| line.strip_prefix("at\t"))?
        .trim();
    if rest.starts_with('<') || rest.ends_with(')') {
        return None;
    }
    location_parts(rest)
}

/// Go's location line: an indented `path.go:N +0x1d` (tab or spaces, as a terminal pastes it).
fn go_location(raw: &str) -> Option<StackFrame> {
    if !raw.starts_with(['\t', ' ']) {
        return None;
    }
    let (path, tail) = raw.trim().rsplit_once(':')?;
    let line = tail.split_whitespace().next()?.parse().ok()?;
    (path.ends_with(".go") || path.ends_with(".s")).then(|| StackFrame {
        path: clean_path(path),
        line,
    })
}

/// `at fn (path:line:col)`, `at async fn (...)`, `at new Foo (...)`, `at Object.fn [as x] (...)`.
fn js_frame(line: &str) -> Option<StackFrame> {
    let rest = line.strip_prefix("at ")?.trim();
    let (_, location) = rest.strip_suffix(')')?.rsplit_once(" (")?;
    location_parts(location)
}

/// `path:line[:col]`, read right to left so a drive letter or `node:` scheme stays in the path.
fn location_parts(text: &str) -> Option<StackFrame> {
    let (head, last) = text.trim().rsplit_once(':')?;
    let last = last.trim().parse().ok()?;
    let (path, line) = match head
        .rsplit_once(':')
        .and_then(|(path, line)| Some((path, line.trim().parse().ok()?)))
    {
        Some((path, line)) => (path, line),
        None => (head, last),
    };
    let path = clean_path(path);
    (!path.is_empty() && (path.contains('/') || path.contains('.')))
        .then_some(StackFrame { path, line })
}

/// `path` without a `file://` scheme or leading `./`, with `/` separators.
fn clean_path(path: &str) -> String {
    let path = path.trim();
    let path = path
        .strip_prefix("file://")
        .unwrap_or(path)
        .replace('\\', "/");
    let mut path = path.as_str();
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    path.to_owned()
}

fn looks_like_source(path: &str) -> bool {
    let extension = path
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .unwrap_or_default();
    matches!(
        extension,
        "rs" | "py"
            | "pyi"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "mts"
            | "cts"
            | "go"
            | "java"
            | "c"
            | "h"
    )
}

/// Why a frame at `path` is dropped before it is looked up, where it is: a toolchain's, registry's or vendored
/// file, or no file at all (`<anonymous>`).
pub(super) fn drop_reason(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if VENDOR.iter().any(|marker| lower.contains(marker)) {
        Some(VENDOR_OR_STDLIB)
    } else if path.is_empty() || path.starts_with('<') {
        Some(NO_FILE)
    } else {
        None
    }
}

/// The workspace-relative file of `allowed` a frame's `raw` path names. A path below the workspace root, or one the
/// index holds as written, names that file or none; any other names the one file of `allowed` it ends with (at
/// least its last two parts, or a file at the root), where exactly one does. A `..` part names none.
fn repo_path(search: &WorkspaceCodeSearch, raw: &str, allowed: &HashSet<String>) -> Option<String> {
    let path = clean_path(raw);
    if path.split('/').any(|part| part == "..") {
        return None;
    }
    let root = search.workspace_root().trim_end_matches('/');
    let exact = match path
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
    {
        Some(rel) => Some(rel),
        None if allowed.contains(&path) || search.has_file(&path) => Some(path.as_str()),
        None => None,
    };
    if let Some(rel) = exact {
        return allowed.contains(rel).then(|| rel.to_owned());
    }
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    for take in (1..=parts.len()).rev() {
        let suffix = parts[parts.len() - take..].join("/");
        let below = format!("/{suffix}");
        let mut matches = allowed.iter().filter(|file| {
            (take >= 2 || !file.contains('/')) && (**file == suffix || file.ends_with(&below))
        });
        if let Some(first) = matches.next() {
            return matches.next().is_none().then(|| first.clone());
        }
    }
    None
}

/// The frames dropped, by reason.
#[derive(Default)]
struct Dropped([usize; REASONS.len()]);

impl Dropped {
    fn add(&mut self, reason: &str) {
        if let Some(at) = REASONS.iter().position(|known| *known == reason) {
            self.0[at] += 1;
        }
    }

    /// `2 vendor/stdlib, 1 outside scope`; empty where none was dropped.
    fn summary(&self) -> String {
        let counted = REASONS.iter().zip(self.0).filter(|(_, count)| *count > 0);
        counted
            .map(|(reason, count)| format!("{count} {reason}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// What the first block of a stack trace's answer says, kept apart from the frames it counts.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TraceHeader {
    /// The frames that resolve, shown or not.
    found: usize,
    dropped: String,
    message: Option<String>,
}

impl TraceHeader {
    fn text(&self, shown: usize) -> String {
        let mut text = format!("stacktrace: {shown} resolved frame(s)");
        if !self.dropped.is_empty() {
            text.push_str(&format!(", dropped: {}", self.dropped));
        }
        if self.found > shown {
            text.push_str(&format!(", {} omitted", self.found - shown));
        }
        text.push('\n');
        if let Some(message) = &self.message {
            text.push_str(&format!("message: {}\n", clip(message, LINE_BYTES)));
        }
        text
    }

    /// Make the header of `answer` count the frames that are left once it is held to `max_bytes`; those that won't be
    /// go now, with all after them. `after` is how many blocks follow the frames.
    pub(super) fn recount(&self, answer: &mut Answer, after: usize, max_bytes: Option<usize>) {
        let mut shown = answer.blocks.len().saturating_sub(1 + after);
        loop {
            let Some(header) = answer.blocks.first_mut() else {
                return;
            };
            header.text = self.text(shown);
            // The header's own length moves with its counts, so what fits is asked again of each.
            let mut held = answer.clone();
            held.enforce(max_bytes);
            let left = held.blocks.len().saturating_sub(1).min(shown);
            if left == shown {
                return;
            }
            answer.blocks.truncate(1 + left);
            answer.truncated = true;
            shown = left;
        }
    }
}

/// The answer to `query` as a stack trace: a `stacktrace:` header with the frames resolved, dropped (by reason) and
/// omitted past `limit` (at most [`MAX_RESOLVED_FRAMES`]), the trace's redacted message, then each frame that
/// resolves to a file `scope` admits and reads back as indexed. `None` where no frame does. A caller that then cuts
/// the answer has the header count again ([`TraceHeader::recount`]).
pub(super) fn format_stacktrace(
    search: &WorkspaceCodeSearch,
    query: &str,
    limit: usize,
    under: &str,
    scope: &Scope<'_>,
) -> Option<(Answer, TraceHeader)> {
    let parsed = parse_trace(query);
    if parsed.frames.is_empty() {
        return None;
    }
    let allowed: HashSet<String> = search
        .indexed_paths(|rel| scope.allows(search, rel))
        .into_iter()
        .collect();
    let mut dropped = Dropped::default();
    let mut candidates = Vec::new();
    for frame in &parsed.frames {
        if let Some(reason) = drop_reason(&frame.path) {
            dropped.add(reason);
        } else if let Some(rel) = repo_path(search, &frame.path, &allowed) {
            candidates.push((rel, frame.line));
        } else {
            dropped.add(OUTSIDE_SCOPE);
        }
    }
    scope.confirm(search, candidates.iter().map(|(rel, _)| rel.as_str()));
    let mut seen = HashSet::new();
    let mut kept = Vec::new();
    for (rel, line) in candidates {
        if !(scope.allows(search, &rel) && scope.read_back_ok(&rel)) {
            dropped.add(UNREADABLE);
        } else if seen.insert((rel.clone(), line)) {
            kept.push((rel, line));
        }
    }
    if kept.is_empty() {
        return None;
    }
    let cap = limit.clamp(1, MAX_RESOLVED_FRAMES);
    let found = kept.len();
    kept.truncate(cap);
    // Rendered first, so the header counts the frames the path budget leaves.
    let mut frames = Answer::default();
    for (idx, (rel, line)) in kept.iter().enumerate() {
        let (text, provenance) = scope.capture(|| {
            let frame = format_frame(search, idx + 1, rel, *line, under, scope);
            format!("\n{frame}")
        });
        if !frames.try_append(Answer::of(text, provenance)) {
            break;
        }
    }
    let header = TraceHeader {
        found,
        dropped: dropped.summary(),
        message: parsed
            .message
            .as_deref()
            .map(redact)
            .filter(|message| !message.is_empty()),
    };
    let mut answer = Answer::plain(header.text(frames.blocks.len()));
    answer.append(frames);
    Some((answer, header))
}

/// One resolved frame: `#n path:line [kind name]`, the crash line's context, and the enclosing symbol's footer.
fn format_frame(
    search: &WorkspaceCodeSearch,
    n: usize,
    rel: &str,
    line: usize,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    let shown = scope.shown(PathRole::Primary, under, rel);
    let symbol = enclosing_symbol(search, rel, line);
    let mut text = match &symbol {
        Some(symbol) => format!(
            "#{n} {shown}:{line} [{} {}]\n",
            format!("{:?}", symbol.kind).to_lowercase(),
            symbol.name
        ),
        None => format!("#{n} {shown}:{line}\n"),
    };
    let body = frame_body(search, rel, line, symbol.as_ref());
    if !body.is_empty() {
        text.push_str(&body);
        text.push('\n');
    }
    if let Some(symbol) = &symbol {
        let graph = trace::graph_of(search, rel, symbol, GraphCaps::SEARCH, scope);
        text.push_str(&trace::footer(search, &graph, under, scope));
    }
    text
}

/// The narrowest indexed symbol of `rel` whose lines hold `line`; of equal spans, the one starting last.
fn enclosing_symbol(search: &WorkspaceCodeSearch, rel: &str, line: usize) -> Option<SymbolDef> {
    search
        .symbols_in(rel)
        .iter()
        .filter(|symbol| symbol.start_line <= line && line <= symbol.end_line)
        .min_by_key(|symbol| {
            (
                symbol.end_line - symbol.start_line,
                std::cmp::Reverse(symbol.start_line),
            )
        })
        .cloned()
}

/// The lines around `line` in the indexed `rel`: `symbol` folded around it with [`CONTEXT_LINES`] either side where
/// it spans at most [`body_fold::FOLD_MAX_LINES`], else those lines alone, in [`TOP_HIT_BODY_BYTES`].
fn frame_body(
    search: &WorkspaceCodeSearch,
    rel: &str,
    line: usize,
    symbol: Option<&SymbolDef>,
) -> String {
    let Some(content) = search.file_content(rel) else {
        return String::new();
    };
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    if let Some(symbol) =
        symbol.filter(|symbol| symbol.end_line - symbol.start_line < body_fold::FOLD_MAX_LINES)
    {
        let line_start = symbol.start_line.clamp(1, lines.len());
        let opts = FoldOptions {
            line_start,
            line_end: symbol.end_line.clamp(line_start, lines.len()),
            focus_lines: &[line],
            keywords: &[],
            focus_radius: CONTEXT_LINES,
            verbatim_threshold: body_fold::VERBATIM_LINE_THRESHOLD,
            max_bytes: Some(TOP_HIT_BODY_BYTES),
            max_line_bytes: LINE_BYTES,
            line_numbers: false,
        };
        return body_fold::fold_symbol_body(rel, &content, &opts).text;
    }
    let line = line.clamp(1, lines.len());
    let start = line.saturating_sub(CONTEXT_LINES).max(1);
    let end = (line + CONTEXT_LINES).min(lines.len());
    bounded_to(&lines[start - 1..end], TOP_HIT_BODY_BYTES).1
}

/// `message` with each word that names a path or a source file (`/etc/x`, `C:\x`, `main.rs:4`) as `<path>`, so no
/// dropped frame's file is shown through it.
fn redact(message: &str) -> String {
    let words = message.split_whitespace().map(|word| {
        let bare = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_');
        let file = bare.split(':').next().unwrap_or_default();
        if word.contains(['/', '\\']) || looks_like_source(file) {
            "<path>"
        } else {
            word
        }
    });
    words.collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(trace: &ParsedTrace) -> Vec<(&str, usize)> {
        trace
            .frames
            .iter()
            .map(|frame| (frame.path.as_str(), frame.line))
            .collect()
    }

    #[test]
    fn rust_panics_of_both_shapes_and_backtrace_frames_parse() {
        let trace = parse_trace(
            "thread 'main' panicked at src/loader.rs:42:5:\nindex out of bounds\nstack backtrace:\n   0: rust_begin_unwind\n             at /rustc/abc/library/std/src/panicking.rs:665:5\n   2: mycrate::loader::load\n             at ./src/loader.rs:42:5\n   3: mycrate::main\n             at src/main.rs:10:1\nnote: details omitted",
        );
        assert_eq!(trace.message.as_deref(), Some("index out of bounds"));
        assert_eq!(
            paths(&trace),
            [
                ("src/loader.rs", 42),
                ("/rustc/abc/library/std/src/panicking.rs", 665),
                ("src/loader.rs", 42),
                ("src/main.rs", 10)
            ]
        );
        let old = parse_trace(
            "thread 'main' panicked at 'called `Option::unwrap()` on a `None` value', src/lib.rs:7:13",
        );
        assert_eq!(paths(&old), [("src/lib.rs", 7)]);
        assert_eq!(
            old.message.as_deref(),
            Some("called `Option::unwrap()` on a `None` value")
        );
    }

    #[test]
    fn python_frames_parse_with_and_without_a_function() {
        let trace = parse_trace(
            "Traceback (most recent call last):\n  File \"/app/server.py\", line 12, in handler\n    value = load()\n  File \"app/store.py\", line 88\nRuntimeError: boom",
        );
        assert_eq!(
            paths(&trace),
            [("/app/server.py", 12), ("app/store.py", 88)]
        );
        assert_eq!(trace.message.as_deref(), Some("RuntimeError: boom"));
    }

    #[test]
    fn go_frames_parse_indented_by_tabs_or_spaces() {
        let trace = parse_trace(
            "panic: nil map\n\ngoroutine 1 [running]:\nmain.(*Server).handle(0x1, 0x2)\n\t/app/main.go:12 +0x1d\nmain.main()\n    /app/main.go:20 +0x10",
        );
        assert_eq!(paths(&trace), [("/app/main.go", 12), ("/app/main.go", 20)]);
        assert_eq!(trace.message.as_deref(), Some("panic: nil map"));
    }

    #[test]
    fn js_frames_parse_in_each_v8_shape() {
        let trace = parse_trace(
            "TypeError: x is undefined\n    at loadUser (/app/src/user.ts:12:3)\n    at async main (src/main.ts:5:9)\n    at new Foo (src/foo.ts:2:1)\n    at src/boot.js:1:1\n    at node:internal/process/task_queues:95:5\n    at <anonymous>",
        );
        assert_eq!(
            paths(&trace),
            [
                ("/app/src/user.ts", 12),
                ("src/main.ts", 5),
                ("src/foo.ts", 2),
                ("src/boot.js", 1),
                ("node:internal/process/task_queues", 95)
            ]
        );
    }

    #[test]
    fn only_a_trace_is_taken_for_one() {
        for query in [
            "parse_config",
            "src/foo.rs:42",
            "at src/foo.rs:42",
            "fn foo() -> Bar",
            "impl From<io::Error> for E",
        ] {
            assert!(!looks_like_stacktrace(query), "{query}");
        }
        for query in [
            "at src/a.rs:1:1\nat src/b.rs:2:2",
            "thread 'main' panicked at src/foo.rs:42:13:\nboom",
            "ValueError: bad\n  File \"a.py\", line 3, in f",
            "TypeError: x\n    at f (src/a.ts:1:2)",
        ] {
            assert!(looks_like_stacktrace(query), "{query}");
        }
    }

    #[test]
    fn toolchain_registry_and_vendored_frames_are_dropped_by_reason() {
        for path in [
            "/app/node_modules/x/index.js",
            "/rustc/abc/core.rs",
            "/opt/u/.cargo/registry/src/x.rs",
            "vendor/x.go",
        ] {
            assert_eq!(drop_reason(path), Some(VENDOR_OR_STDLIB), "{path}");
        }
        assert_eq!(drop_reason("<anonymous>"), Some(NO_FILE));
        assert_eq!(drop_reason("src/main.rs"), None);
    }

    #[test]
    fn a_message_never_names_a_path() {
        assert_eq!(
            redact("cannot open /etc/secret.rs: denied at secret.rs:4"),
            "cannot open <path> denied at <path>"
        );
        assert_eq!(
            redact("index out of bounds: len is 3"),
            "index out of bounds: len is 3"
        );
    }
}
