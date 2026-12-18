//! Deterministic, AST-aware folding of one long symbol body for `code_search`: [`fold_symbol_body`] keeps the
//! signature, the closing line, every focus or keyword line with [`FoldOptions::focus_radius`] lines either side, and
//! the control-flow headers (`match`, `if`, `switch`, ...) enclosing one. Long blocks and arms that hold none of these
//! collapse into one marker line, `// ... N lines (summary)` (`# ...` in Python); a symbol of at most
//! [`FoldOptions::verbatim_threshold`] lines is returned as is. The grammars are the eight the code index pins; a
//! file that names none, or fails to parse, is folded by line gaps alone. No model is asked, nothing is read.

#![forbid(unsafe_code)]

use toshi_code_search::{AstLang, ts_language};
use tree_sitter::{Node, Parser};

use super::{LINE_BYTES, TOP_HIT_BODY_BYTES, clip};

/// Symbols of at most this many lines are shown whole.
pub(super) const VERBATIM_LINE_THRESHOLD: usize = 45;
/// Most lines of a symbol that are folded; a longer symbol is shown another way.
pub(super) const FOLD_MAX_LINES: usize = 500;
/// Lines kept either side of every focus or keyword line.
pub(super) const DEFAULT_FOCUS_RADIUS: usize = 5;
/// Most levels of syntax tree the fold walks down; below that a node is left unfolded.
const MAX_AST_DEPTH: usize = 256;
/// Largest source parsed; a larger file is folded by line gaps alone.
const MAX_PARSE_BYTES: usize = 2 * 1024 * 1024;
/// Fewest lines a block or arm must span to fold, and fewest unkept lines outside one to collapse.
const MIN_FOLD_SPAN_LINES: usize = 5;
const MIN_GAP_FOLD_LINES: usize = 6;
/// Most characters of a node's header a marker repeats, and most columns of indent it keeps.
const MAX_SUMMARY_CHARS: usize = 48;
const MAX_FOLD_INDENT: usize = 12;
/// Bytes kept free for the trailing omission marker where the byte ceiling cuts the text.
const OMISSION_RESERVE: usize = 64;
/// Least bytes a line is clipped to, so that [`clip`] always has room for its cut mark.
const MIN_LINE_BYTES: usize = 8;

/// How to fold one symbol: its lines in the file, what to keep, and the output limits.
#[derive(Debug, Clone)]
pub(super) struct FoldOptions<'a> {
    /// The symbol's first and last line, 1-based and inclusive.
    pub line_start: usize,
    pub line_end: usize,
    /// Lines (the hit's, a call site's) kept with [`Self::focus_radius`] lines either side.
    pub focus_lines: &'a [usize],
    /// Words whose lines (matched ignoring case) are kept like focus lines.
    pub keywords: &'a [String],
    pub focus_radius: usize,
    /// Symbols of at most this many lines are shown whole.
    pub verbatim_threshold: usize,
    /// Most bytes of text: a hard ceiling, cut at a line with an omission marker.
    pub max_bytes: Option<usize>,
    /// Most bytes of one line, cut as [`clip`] cuts.
    pub max_line_bytes: usize,
    /// Prefix each source line with `{no}: `.
    pub line_numbers: bool,
}

impl FoldOptions<'_> {
    pub(super) fn new(line_start: usize, line_end: usize) -> Self {
        Self {
            line_start,
            line_end,
            focus_lines: &[],
            keywords: &[],
            focus_radius: DEFAULT_FOCUS_RADIUS,
            verbatim_threshold: VERBATIM_LINE_THRESHOLD,
            max_bytes: Some(TOP_HIT_BODY_BYTES),
            max_line_bytes: LINE_BYTES,
            line_numbers: false,
        }
    }
}

/// One symbol's folded text and how much of its source it shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "the line counts are reported to callers that want them; the tests read them"
)]
pub(super) struct FoldedBody {
    pub text: String,
    /// Lines of the symbol, of them shown in `text`, and collapsed into a marker or omitted at the byte ceiling.
    pub original_lines: usize,
    pub shown_lines: usize,
    pub folded_lines: usize,
    pub folded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FoldLang {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Go,
    C,
    Java,
}

impl FoldLang {
    fn from_path(path: &str) -> Option<Self> {
        let name = path.rsplit('/').next().unwrap_or(path);
        let (_, ext) = name.rsplit_once('.')?;
        Some(match ext.to_ascii_lowercase().as_str() {
            "rs" => Self::Rust,
            "ts" | "mts" | "cts" => Self::TypeScript,
            "tsx" => Self::Tsx,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "py" | "pyi" => Self::Python,
            "go" => Self::Go,
            "c" | "h" => Self::C,
            "java" => Self::Java,
            _ => return None,
        })
    }

    fn ast_lang(self) -> AstLang {
        match self {
            Self::Rust => AstLang::Rust,
            Self::TypeScript => AstLang::TypeScript,
            Self::Tsx => AstLang::Tsx,
            Self::JavaScript => AstLang::JavaScript,
            Self::Python => AstLang::Python,
            Self::Go => AstLang::Go,
            Self::C => AstLang::C,
            Self::Java => AstLang::Java,
        }
    }

    fn comment_prefix(self) -> &'static str {
        if self == Self::Python { "#" } else { "//" }
    }

    fn kinds(self) -> &'static Kinds {
        match self {
            Self::Rust => &RUST,
            Self::Python => &PYTHON,
            Self::Go => &GO,
            Self::C => &C,
            Self::Java => &JAVA,
            Self::TypeScript | Self::Tsx | Self::JavaScript => &JS,
        }
    }

    /// A node that heads a block: kept as a header where a focus line is inside it, folded whole where none is.
    fn is_control_flow_header(self, kind: &str) -> bool {
        self.kinds().flow.contains(&kind)
    }

    fn is_foldable_node(self, kind: &str) -> bool {
        self.is_control_flow_header(kind) || self.kinds().foldable.contains(&kind)
    }
}

/// The syntax node kinds of one grammar the fold reads.
struct Kinds {
    dispatch: &'static [&'static str],
    arms: &'static [&'static str],
    containers: &'static [&'static str],
    flow: &'static [&'static str],
    /// Nodes besides `flow` that fold whole.
    foldable: &'static [&'static str],
}

const RUST: Kinds = Kinds {
    dispatch: &["match_expression"],
    arms: &["match_arm"],
    containers: &["match_block", "block"],
    flow: &[
        "if_expression",
        "else_clause",
        "match_expression",
        "match_arm",
        "for_expression",
        "while_expression",
        "loop_expression",
        "closure_expression",
        "function_item",
        "impl_item",
    ],
    foldable: &["async_block", "unsafe_block", "struct_item", "enum_item"],
};
const PYTHON: Kinds = Kinds {
    dispatch: &["match_statement"],
    arms: &["case_clause"],
    containers: &["match_block", "block"],
    flow: &[
        "if_statement",
        "elif_clause",
        "else_clause",
        "match_statement",
        "case_clause",
        "for_statement",
        "while_statement",
        "try_statement",
        "except_clause",
        "finally_clause",
        "with_statement",
        "function_definition",
        "class_definition",
    ],
    foldable: &[],
};
const GO: Kinds = Kinds {
    dispatch: &[
        "expression_switch_statement",
        "type_switch_statement",
        "select_statement",
    ],
    arms: &[
        "expression_case",
        "type_case",
        "default_case",
        "communication_case",
    ],
    containers: &["match_block", "block"],
    flow: &[
        "if_statement",
        "expression_switch_statement",
        "type_switch_statement",
        "select_statement",
        "expression_case",
        "type_case",
        "default_case",
        "communication_case",
        "for_statement",
        "func_literal",
    ],
    foldable: &["block"],
};
const C: Kinds = Kinds {
    dispatch: &["switch_statement"],
    arms: &["case_statement"],
    containers: &["compound_statement"],
    flow: &[
        "if_statement",
        "else_clause",
        "switch_statement",
        "case_statement",
        "for_statement",
        "while_statement",
        "do_statement",
    ],
    foldable: &[],
};
const JAVA: Kinds = Kinds {
    dispatch: &["switch_expression", "switch_statement"],
    arms: &["switch_block_statement_group", "switch_rule"],
    containers: &["switch_block", "block"],
    flow: &[
        "if_statement",
        "switch_expression",
        "switch_statement",
        "switch_block_statement_group",
        "switch_rule",
        "for_statement",
        "enhanced_for_statement",
        "while_statement",
        "do_statement",
        "try_statement",
        "try_with_resources_statement",
        "catch_clause",
        "finally_clause",
        "synchronized_statement",
        "lambda_expression",
        "method_declaration",
        "constructor_declaration",
    ],
    foldable: &[],
};
const JS: Kinds = Kinds {
    dispatch: &["switch_statement"],
    arms: &["switch_case", "switch_default"],
    containers: &["switch_body", "block"],
    flow: &[
        "if_statement",
        "else_clause",
        "switch_statement",
        "switch_case",
        "switch_default",
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
        "try_statement",
        "catch_clause",
        "finally_clause",
        "arrow_function",
        "function_declaration",
        "function_expression",
        "method_definition",
    ],
    foldable: &[],
};

/// The lowercase words of `queries` that name something in code: at least three characters and not a common
/// English or keyword stopword, each once, in order of appearance.
pub(super) fn extract_keywords(queries: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for query in queries {
        for raw in query.split(|ch: char| !ch.is_alphanumeric() && ch != '_') {
            let word = raw.to_lowercase();
            if word.chars().count() < 3 || STOPWORDS.contains(&word.as_str()) || out.contains(&word)
            {
                continue;
            }
            out.push(word);
        }
    }
    out
}

/// Words that name nothing in code, from English and from keywords.
const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "from", "into", "are", "was", "were", "what", "where", "when",
    "which", "how", "does", "this", "that", "these", "those", "find", "show", "code", "function",
    "method", "return", "all", "can", "you", "who", "why", "not", "but", "has", "have", "its",
    "pub", "let", "mut", "self", "true", "false", "none", "some", "def", "func", "const", "var",
];

/// One shown unit of the folded text, before it is rendered.
enum Piece {
    /// A source line, 1-based.
    Line(usize),
    /// Source lines `start..=end`, collapsed into one marker.
    Fold {
        start: usize,
        end: usize,
        summary: String,
    },
}

/// A block or arm that folds, with the header summary its marker shows.
struct FoldRegion {
    start: usize,
    end: usize,
    summary: String,
}

/// `opts.line_start..=opts.line_end` of `source`, the file at `file_path`, folded as the module doc says. A symbol of
/// at most `opts.verbatim_threshold` lines is shown whole, each line cut to `opts.max_line_bytes`; the text is cut
/// at `opts.max_bytes` in any case, at a line and with a marker saying how many lines it omits.
pub(super) fn fold_symbol_body(
    file_path: &str,
    source: &str,
    opts: &FoldOptions<'_>,
) -> FoldedBody {
    let all_lines: Vec<&str> = source.lines().collect();
    if all_lines.is_empty() || opts.line_start > all_lines.len() {
        return FoldedBody::default();
    }
    let start = opts.line_start.max(1);
    let end = opts.line_end.max(start).min(all_lines.len());
    let orig_len = end - start + 1;
    let lang = FoldLang::from_path(file_path);
    let comment_prefix = lang.map_or("//", FoldLang::comment_prefix);
    let shape = Shape {
        all_lines: &all_lines,
        opts,
        comment_prefix,
        sym_end: end,
        orig_len,
    };

    if orig_len <= opts.verbatim_threshold {
        let whole: Vec<Piece> = (start..=end).map(Piece::Line).collect();
        // Over the ceiling with a focus line to keep, fold around it rather than cut from the top.
        let over = opts.max_bytes.is_some_and(|cap| {
            whole
                .iter()
                .map(|piece| shape.text_of(piece).len() + 1)
                .sum::<usize>()
                > cap
        });
        if !(over && !opts.focus_lines.is_empty()) {
            return shape.render(whole);
        }
    }

    // Focus: the lines asked for and the lines naming a keyword, each with its radius.
    let keywords = extract_keywords(&opts.keywords.iter().map(String::as_str).collect::<Vec<_>>());
    let named = |line_no: usize| {
        let lower = all_lines[line_no - 1].to_lowercase();
        keywords
            .iter()
            .any(|keyword| lower.contains(keyword.as_str()))
    };
    let focus_mask: Vec<bool> = (start..=end)
        .map(|no| opts.focus_lines.contains(&no) || (!keywords.is_empty() && named(no)))
        .collect();
    let has_focus = focus_mask.contains(&true);
    let mut focus_keep = vec![false; orig_len];
    for idx in (0..orig_len).filter(|&idx| focus_mask[idx]) {
        let lo = idx.saturating_sub(opts.focus_radius);
        let hi = (idx + opts.focus_radius).min(orig_len - 1);
        focus_keep[lo..=hi].fill(true);
    }

    // The syntax tree locates the signature, the headers and the blocks that fold.
    let tree = lang
        .filter(|_| source.len() <= MAX_PARSE_BYTES)
        .and_then(|language| parse_source(language, source));
    let sig_end = tree
        .as_ref()
        .and_then(|tree| find_signature_end_line(tree.root_node(), start, end))
        .unwrap_or_else(|| heuristic_signature_end(&all_lines, start, end));

    // What always shows: the signature, a focus window, the closing lines and, without focus, a short entry.
    let mut keep = focus_keep.clone();
    keep[..=sig_end.min(end) - start].fill(true);
    let tail_keep_start = end.saturating_sub(if has_focus { 1 } else { 2 }).max(start);
    keep[tail_keep_start - start..].fill(true);
    if !has_focus {
        keep[..=(sig_end + 4).min(end) - start].fill(true);
    }

    let mut regions: Vec<FoldRegion> = Vec::new();
    if let (Some(language), Some(tree)) = (lang, &tree) {
        let root =
            find_symbol_node(tree.root_node(), start, end).unwrap_or_else(|| tree.root_node());
        let mut collector = Collector {
            language,
            all_lines: &all_lines,
            sym_start: start,
            sym_end: end,
            sig_end,
            focus_keep: &focus_keep,
            keep: &mut keep,
            folds: &mut regions,
        };
        collector.collect(root, 0);
    }

    // Folds that nest or overlap keep the outermost; none folds a signature, the closing line or a focus line.
    regions.sort_by_key(|region| (region.start, std::cmp::Reverse(region.end)));
    let mut disjoint: Vec<FoldRegion> = Vec::new();
    for region in regions {
        let short =
            region.end < region.start || region.end - region.start + 1 < MIN_FOLD_SPAN_LINES;
        let nested = disjoint.last().is_some_and(|prev| region.start <= prev.end);
        if region.start <= sig_end || region.end >= end || short || nested {
            continue;
        }
        if !(region.start..=region.end).any(|line| focus_keep[line - start]) {
            disjoint.push(region);
        }
    }

    let mut pieces: Vec<Piece> = Vec::new();
    let mut line_no = start;
    let mut fold_idx = 0usize;
    while line_no <= end {
        while fold_idx < disjoint.len() && disjoint[fold_idx].end < line_no {
            fold_idx += 1;
        }
        if let Some(region) = disjoint
            .get(fold_idx)
            .filter(|region| region.start == line_no)
        {
            pieces.push(Piece::Fold {
                start: region.start,
                end: region.end,
                summary: region.summary.clone(),
            });
            line_no = region.end + 1;
            fold_idx += 1;
            continue;
        }
        if keep[line_no - start] {
            pieces.push(Piece::Line(line_no));
            line_no += 1;
            continue;
        }
        // A run of unkept lines up to the next kept line or fold.
        let next_fold_start = disjoint
            .get(fold_idx)
            .map_or(end + 1, |region| region.start);
        let mut run_end = line_no;
        while run_end < end && run_end + 1 < next_fold_start && !keep[run_end + 1 - start] {
            run_end += 1;
        }
        if run_end - line_no + 1 >= MIN_GAP_FOLD_LINES {
            pieces.push(Piece::Fold {
                start: line_no,
                end: run_end,
                summary: summarize_gap(&all_lines, line_no, run_end),
            });
        } else {
            pieces.extend((line_no..=run_end).map(Piece::Line));
        }
        line_no = run_end + 1;
    }
    shape.render(pieces)
}

/// What [`Shape::render`] needs of the symbol to turn pieces into text.
struct Shape<'a> {
    all_lines: &'a [&'a str],
    opts: &'a FoldOptions<'a>,
    comment_prefix: &'a str,
    sym_end: usize,
    orig_len: usize,
}

impl Shape<'_> {
    fn text_of(&self, piece: &Piece) -> String {
        let max = self.opts.max_line_bytes;
        match piece {
            Piece::Line(no) => {
                let prefix = if self.opts.line_numbers {
                    format!("{no}: ")
                } else {
                    String::new()
                };
                let room = max.saturating_sub(prefix.len()).max(MIN_LINE_BYTES);
                format!("{prefix}{}", clip(self.all_lines[no - 1], room))
            }
            Piece::Fold {
                start,
                end,
                summary,
            } => {
                let indent = clamped_indent(self.all_lines[start - 1]);
                let marker = format!(
                    "{indent}{} ... {} lines ({summary})",
                    self.comment_prefix,
                    end - start + 1
                );
                clip(&marker, max.max(MIN_LINE_BYTES)).into_owned()
            }
        }
    }

    /// The pieces as lines, cut at `opts.max_bytes` where they would pass it.
    fn render(&self, pieces: Vec<Piece>) -> FoldedBody {
        let rendered: Vec<String> = pieces.iter().map(|piece| self.text_of(piece)).collect();
        let total =
            rendered.iter().map(String::len).sum::<usize>() + rendered.len().saturating_sub(1);
        let source_lines = |kept: &[Piece]| {
            kept.iter()
                .filter(|piece| matches!(piece, Piece::Line(_)))
                .count()
        };
        let cap = match self.opts.max_bytes {
            Some(cap) if total > cap => cap,
            _ => {
                let shown = source_lines(&pieces);
                let folded = self.orig_len - shown;
                return FoldedBody {
                    text: rendered.join("\n"),
                    original_lines: self.orig_len,
                    shown_lines: shown,
                    folded_lines: folded,
                    folded: folded > 0,
                };
            }
        };

        // Over the ceiling: keep whole lines up to it, less room for the omission marker.
        let body_cap = cap.saturating_sub(OMISSION_RESERVE);
        let fill = |mut text: String, from: usize| {
            let mut kept = from;
            for line in &rendered[from..] {
                if !text.is_empty() && text.len() + 1 + line.len() > body_cap {
                    break;
                }
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(line);
                kept += 1;
            }
            (text, kept)
        };
        let (mut text, mut kept) = fill(String::new(), 0);
        let mut head = 0;
        // The earliest focus line past the cut: show the signature line, a marker and a window ending at it.
        let focus_at = pieces
            .iter()
            .position(|p| matches!(p, Piece::Line(no) if self.opts.focus_lines.contains(no)));
        if let Some(at) = focus_at.filter(|&at| at >= kept && at > 0) {
            head = at.saturating_sub(self.opts.focus_radius).max(1);
            loop {
                let lead = format!(
                    "{}\n{} ... {} lines omitted",
                    rendered[0],
                    self.comment_prefix,
                    source_lines(&pieces[1..head])
                );
                (text, kept) = fill(lead, head);
                if kept > at || head >= at {
                    break;
                }
                head += 1;
            }
        }
        let shown = source_lines(&pieces[..kept.min(usize::from(head > 0))])
            + source_lines(&pieces[head..kept]);
        let remaining = self.orig_len - shown;
        let reached = pieces[..kept].last().map_or(0, |piece| match piece {
            Piece::Line(no) => *no,
            Piece::Fold { end, .. } => *end,
        });
        let tail = if reached > 0 && reached < self.sym_end {
            format!("L{}-{}", reached + 1, self.sym_end)
        } else {
            format!("up to L{}", self.sym_end)
        };
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&format!(
            "{} ... {remaining} lines omitted ({tail})",
            self.comment_prefix
        ));
        if text.len() > cap {
            let mut at = cap;
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            text.truncate(at);
        }
        FoldedBody {
            text,
            original_lines: self.orig_len,
            shown_lines: shown,
            folded_lines: remaining,
            folded: true,
        }
    }
}

fn parse_source(language: FoldLang, source: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&ts_language(language.ast_lang()))
        .ok()?;
    parser.parse(source, None)
}

/// The tightest node whose lines cover `start..=end` (1-based, `1 <= start <= end`), walking down iteratively;
/// `None` where `node` itself doesn't cover them.
fn find_symbol_node(node: Node<'_>, start: usize, end: usize) -> Option<Node<'_>> {
    let covers = |node: &Node<'_>| {
        let (first, last) = node_lines(node);
        first <= start && last >= end
    };
    if !covers(&node) {
        return None;
    }
    let mut current = node;
    'down: loop {
        let mut cursor = current.walk();
        for child in current.named_children(&mut cursor) {
            if covers(&child) {
                current = child;
                continue 'down;
            }
        }
        return Some(current);
    }
}

/// The 1-based first and last line of `node`. A node that ends at the start of a line (as a Go case does, taking in the
/// newline) ends on the line before.
fn node_lines(node: &Node<'_>) -> (usize, usize) {
    let (from, to) = (node.start_position(), node.end_position());
    let last = if to.column == 0 && to.row > from.row {
        to.row
    } else {
        to.row + 1
    };
    (from.row + 1, last)
}

/// The 1-based line the symbol's body opens on, so the signature is every line before it and that one.
fn find_signature_end_line(root: Node<'_>, start: usize, end: usize) -> Option<usize> {
    let symbol = find_symbol_node(root, start, end)?;
    let within = |body: Node<'_>| {
        let at = body.start_position().row + 1;
        (start..=end).contains(&at).then_some(at)
    };
    if let Some(at) = symbol.child_by_field_name("body").and_then(within) {
        return Some(at);
    }
    let mut cursor = symbol.walk();
    symbol
        .named_children(&mut cursor)
        .filter(|child| {
            matches!(
                child.kind(),
                "block" | "statement_block" | "declaration_list" | "field_declaration_list"
            )
        })
        .find_map(within)
}

/// Without a syntax tree: the first line within eight of `start` that ends in `{` or `:`, else the third line.
fn heuristic_signature_end(all_lines: &[&str], start: usize, end: usize) -> usize {
    let limit = (start + 8).min(end);
    (start..=limit)
        .find(|line_no| {
            let line = all_lines[line_no - 1].trim_end();
            line.ends_with('{') || line.ends_with(':')
        })
        .unwrap_or_else(|| (start + 2).min(end))
}

/// The walk over a symbol's syntax tree that marks the lines to keep and collects the blocks to fold.
struct Collector<'a> {
    language: FoldLang,
    all_lines: &'a [&'a str],
    sym_start: usize,
    sym_end: usize,
    sig_end: usize,
    focus_keep: &'a [bool],
    keep: &'a mut [bool],
    folds: &'a mut Vec<FoldRegion>,
}

impl Collector<'_> {
    /// Keeps the line a node starts on, and the line it ends on where the language closes blocks with a brace.
    fn keep_header(&mut self, c_start: usize, c_end: usize) {
        self.keep[c_start - self.sym_start] = true;
        if self.language != FoldLang::Python && c_end <= self.sym_end {
            self.keep[c_end - self.sym_start] = true;
        }
    }

    /// Walks the named children of `node`, `depth` levels below the symbol and no deeper than [`MAX_AST_DEPTH`]: a
    /// node of the body that holds no focus line folds whole; one that does keeps its header and its children are
    /// walked in turn, so the branches around a focus line still fold.
    fn collect(&mut self, node: Node<'_>, depth: usize) {
        if depth >= MAX_AST_DEPTH {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            let (c_start, c_end) = node_lines(&child);
            if c_end < self.sym_start || c_start > self.sym_end {
                continue;
            }
            let span = c_end.saturating_sub(c_start) + 1;
            let kind = child.kind();
            let in_body = c_start > self.sig_end && c_end < self.sym_end;
            let contains_focus = (c_start.max(self.sym_start)..=c_end.min(self.sym_end))
                .any(|line| self.focus_keep[line - self.sym_start]);

            if in_body && self.language.is_foldable_node(kind) && span >= MIN_FOLD_SPAN_LINES {
                if contains_focus {
                    self.keep_header(c_start, c_end);
                    self.collect(child, depth + 1);
                    continue;
                }
                // A `match` or `switch` of several long arms keeps its header and folds each arm.
                if self.language.kinds().dispatch.contains(&kind)
                    && has_long_arms(child, self.language)
                {
                    self.keep_header(c_start, c_end);
                    self.collect(child, depth + 1);
                    continue;
                }
                self.folds.push(FoldRegion {
                    start: c_start,
                    end: c_end,
                    summary: summarize_node_header(self.all_lines, c_start, c_end, kind),
                });
                continue;
            }

            // A header enclosing a focus line stays even where its block is too short to fold.
            if (self.sym_start..=self.sym_end).contains(&c_start)
                && contains_focus
                && self.language.is_control_flow_header(kind)
            {
                self.keep_header(c_start, c_end);
            }
            self.collect(child, depth + 1);
        }
    }
}

/// Whether the `match` or `switch` `node` has two or more arms of at least [`MIN_FOLD_SPAN_LINES`] lines among at
/// most eight.
fn has_long_arms(node: Node<'_>, language: FoldLang) -> bool {
    let mut arms = 0usize;
    let mut long_arms = 0usize;
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        let mut cursor = current.walk();
        for child in current.named_children(&mut cursor) {
            if language.kinds().arms.contains(&child.kind()) {
                arms += 1;
                let (first, last) = node_lines(&child);
                if last - first + 1 >= MIN_FOLD_SPAN_LINES {
                    long_arms += 1;
                }
            } else if language.kinds().containers.contains(&child.kind()) {
                stack.push(child);
            }
        }
    }
    arms <= 8 && long_arms >= 2
}

fn summarize_node_header(all_lines: &[&str], start: usize, end: usize, kind: &str) -> String {
    let compact = collapse_summary(
        all_lines
            .get(start.saturating_sub(1))
            .copied()
            .unwrap_or_default(),
    );
    if compact.is_empty() {
        format!("{kind} L{start}-{end}")
    } else {
        compact
    }
}

fn summarize_gap(all_lines: &[&str], start: usize, end: usize) -> String {
    let first = collapse_summary(
        all_lines
            .get(start.saturating_sub(1))
            .copied()
            .unwrap_or_default(),
    );
    if first.is_empty() {
        format!("L{start}-{end}")
    } else {
        format!("L{start}-{end}: {first}")
    }
}

fn collapse_summary(raw: &str) -> String {
    let words = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = words.trim_end_matches('{').trim_end_matches(':').trim();
    if trimmed.chars().count() <= MAX_SUMMARY_CHARS {
        return trimmed.to_owned();
    }
    let prefix: String = trimmed.chars().take(MAX_SUMMARY_CHARS).collect();
    format!("{}…", prefix.trim_end())
}

/// The leading blanks of `line` as spaces (a tab as four), at most [`MAX_FOLD_INDENT`].
fn clamped_indent(line: &str) -> String {
    let columns = line
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum::<usize>()
        .min(MAX_FOLD_INDENT);
    " ".repeat(columns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts_with<'a>(start: usize, end: usize, keywords: &'a [String]) -> FoldOptions<'a> {
        FoldOptions {
            keywords,
            ..FoldOptions::new(start, end)
        }
    }

    /// `head`, `arms` copies of `arm` (each `@` its index), `tail`: one line each.
    fn long_source(head: &str, arm: &str, tail: &str, arms: usize) -> String {
        let body: Vec<String> = (0..arms)
            .map(|idx| arm.replace('@', &idx.to_string()))
            .collect();
        format!("{head}\n{}\n{tail}\n", body.join("\n"))
    }

    #[test]
    fn short_symbol_stays_verbatim_byte_for_byte() {
        let mut source = String::from("fn small(x: u32) -> u32 {\n");
        for idx in 0..30 {
            source.push_str(&format!("    let v{idx} = x + {idx}; // café\n"));
        }
        source.push_str("    x\n}\n");
        let total = source.lines().count();
        let folded = fold_symbol_body("src/lib.rs", &source, &FoldOptions::new(1, total));
        assert_eq!(folded.text, source.lines().collect::<Vec<_>>().join("\n"));
        assert!(!folded.folded);
        assert_eq!(
            (
                folded.original_lines,
                folded.shown_lines,
                folded.folded_lines
            ),
            (total, total, 0)
        );
    }

    #[test]
    fn long_functions_fold_other_branches_and_keep_signature_headers_and_focus() {
        let rust = (
            "src/d.rs",
            "fn dispatch(kind: Kind, ctx: &mut Ctx) -> Result<(), Error> {\n    match kind {",
        );
        let rust_arm = "        Kind::K@ => {\n            step_@_a();\n            step_@_b();\n            step_@_c();\n            step_@_d();\n            needle_@()?;\n        }";
        let ts = (
            "src/r.ts",
            "export function route(kind: string, ctx: Ctx): void {\n  switch (kind) {",
        );
        let ts_arm = "    case @: {\n      step_@_a(ctx);\n      step_@_b(ctx);\n      step_@_c(ctx);\n      needle_@(ctx);\n      break;\n    }";
        let py = ("pkg/r.py", "def route(kind, ctx):\n    started = ctx.now()");
        let py_arm = "    if kind == @:\n        step_@_a(ctx)\n        step_@_b(ctx)\n        step_@_c(ctx)\n        needle_@(ctx)\n        step_@_d(ctx)";
        let go = (
            "cmd/r.go",
            "func route(kind int, ctx *Ctx) error {\n\tswitch kind {",
        );
        let go_arm = "\tcase @:\n\t\tstep_@_a(ctx)\n\t\tstep_@_b(ctx)\n\t\tstep_@_c(ctx)\n\t\tneedle_@(ctx)\n\t\tstep_@_d(ctx)";
        let c = ("src/r.c", "int route(int kind) {\n    switch (kind) {");
        let c_arm = "    case @:\n        step_@_a();\n        step_@_b();\n        step_@_c();\n        needle_@();\n        break;";
        let java = (
            "A.java",
            "class A {\n  int route(int kind) {\n    switch (kind) {",
        );
        let java_arm = "      case @:\n        step_@_a();\n        step_@_b();\n        step_@_c();\n        needle_@();\n        break;";
        let tails = [
            "    }\n}",
            "  }\n}",
            "    return 1\n",
            "\t}\n\treturn nil\n}",
            "    }\n}",
            "    }\n  }\n}",
        ];
        let cases = [
            (rust, rust_arm),
            (ts, ts_arm),
            (py, py_arm),
            (go, go_arm),
            (c, c_arm),
            (java, java_arm),
        ];
        let keywords = extract_keywords(&["where is needle_9 called"]);
        assert_eq!(
            keywords,
            ["needle_9", "called"],
            "stopwords, short words and duplicates are dropped"
        );
        for (((path, head), arm), tail) in cases.into_iter().zip(tails) {
            let source = long_source(head, arm, tail, 14);
            let total = source.lines().count();
            assert!(total > 80, "{path}: {total}");
            let folded = fold_symbol_body(path, &source, &opts_with(1, total, &keywords));
            let text = &folded.text;
            let marker = if path.ends_with(".py") {
                "# ... "
            } else {
                "// ... "
            };
            assert!(
                text.starts_with(head.lines().next().unwrap()),
                "{path}: {text}"
            );
            assert!(
                text.contains(head.lines().last().unwrap()),
                "{path}: {text}"
            );
            assert!(text.contains("needle_9("), "{path}: {text}");
            assert!(
                text.contains(marker) && !text.contains("step_1_a"),
                "{path}: {text}"
            );
            assert!(
                folded.folded && text.len() < TOP_HIT_BODY_BYTES,
                "{path}: {}",
                text.len()
            );
            assert_eq!(
                folded.shown_lines + folded.folded_lines,
                folded.original_lines,
                "{path}"
            );
        }
    }

    #[test]
    fn focus_lines_keep_their_window_without_keywords() {
        let arm = "        Kind::K@ => {\n            step_@_a();\n            step_@_b();\n            step_@_c();\n        }";
        let source = long_source(
            "fn dispatch(kind: Kind) {\n    match kind {",
            arm,
            "    }\n}",
            16,
        );
        let total = source.lines().count();
        let focus = [source
            .lines()
            .position(|line| line.contains("step_9_c"))
            .unwrap()
            + 1];
        let opts = FoldOptions {
            focus_lines: &focus,
            ..FoldOptions::new(1, total)
        };
        let text = fold_symbol_body("a/b.rs", &source, &opts).text;
        assert!(
            text.contains("step_9_c") && text.contains("match kind {"),
            "{text}"
        );
        assert!(
            !text.contains("step_2_c") && text.contains("// ... 5 lines (Kind::K2 =>)"),
            "{text}"
        );
    }

    #[test]
    fn unknown_language_folds_by_gaps_and_line_numbers_prefix_source_lines() {
        let source = long_source("proc main {", "  set v@ @", "}", 120);
        let opts = FoldOptions {
            line_numbers: true,
            ..FoldOptions::new(1, 122)
        };
        let folded = fold_symbol_body("examples/run.tcl", &source, &opts);
        assert!(folded.text.starts_with("1: proc main {"), "{}", folded.text);
        assert!(
            folded.text.contains("// ... 114 lines (L6-119: set v4 4)"),
            "{}",
            folded.text
        );
    }

    #[test]
    fn byte_and_line_ceilings_hold() {
        let line = format!("    let value = \"{}\";", "é".repeat(150));
        let source = long_source("fn wide() {", &line, "}", 200);
        let keywords = vec!["value".to_owned()];
        let folded = fold_symbol_body("w.rs", &source, &opts_with(1, 202, &keywords));
        assert!(
            folded.text.len() <= TOP_HIT_BODY_BYTES,
            "{}",
            folded.text.len()
        );
        assert!(folded.text.lines().all(|line| line.len() <= LINE_BYTES));
        assert!(folded.text.contains("lines omitted"), "{}", folded.text);
        let tiny = FoldOptions {
            max_bytes: Some(10),
            ..opts_with(1, 202, &keywords)
        };
        assert!(fold_symbol_body("w.rs", &source, &tiny).text.len() <= 10);
    }

    #[test]
    fn malformed_multibyte_and_deeply_nested_sources_never_panic() {
        let broken = long_source("fn broken( {", "    if ((( @ { \"日本語@\" ]]", "", 100);
        for path in [
            "x.rs", "x.ts", "x.tsx", "x.js", "x.py", "x.go", "x.c", "X.java", "x.txt",
        ] {
            assert!(
                fold_symbol_body(path, &broken, &FoldOptions::new(1, 101))
                    .text
                    .len()
                    <= TOP_HIT_BODY_BYTES
            );
        }
        assert_eq!(
            fold_symbol_body("a.rs", "", &FoldOptions::new(1, 10)),
            FoldedBody::default()
        );
        assert_eq!(
            fold_symbol_body("a.rs", "fn a() {}\n", &FoldOptions::new(50, 60)),
            FoldedBody::default()
        );
        assert_eq!(
            fold_symbol_body("a.rs", "a\nb\nc\nd\n", &FoldOptions::new(3, 1)).text,
            "c"
        );

        // Blocks nested far deeper than MAX_AST_DEPTH.
        let nested = format!(
            "fn deep() {{\n{}    needle();\n{}}}\n",
            "{\n".repeat(400),
            "}\n".repeat(400)
        );
        let keywords = vec!["needle".to_owned()];
        let folded = fold_symbol_body("deep.rs", &nested, &opts_with(1, 803, &keywords));
        assert!(folded.text.len() <= TOP_HIT_BODY_BYTES && folded.text.contains("needle();"));
    }
}
