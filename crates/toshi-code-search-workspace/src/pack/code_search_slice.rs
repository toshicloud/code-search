//! A name-based, intra-function slice of one confirmed source file.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use toshi_code_search::ts_language;
use tree_sitter::{Node, ParseOptions, ParseState, Parser, Tree};

use super::trace::TRACE_MAX_BYTES;
use super::{
    CodeSearchArgs, Scope, SearchHit, WorkspaceCodeSearch, clip, cut_to_lines, sanitize_owned,
};
use crate::code_search::AstLang;
use crate::pack::provenance::PathRole;

const UNRESOLVED: &str = "slice: target unresolved or unavailable in this scope.";
const TOO_COMPLEX: &str = "slice: function exceeds the analysis limit.";
const MAX_AST_BYTES: usize = 1_048_576;
const PARSE_TIMEOUT_MICROS: u64 = 250_000;

pub(super) fn format_slice_outcome(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    _hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> (String, bool) {
    let mut parts = args.query.split_whitespace();
    let target = parts.next().unwrap_or_default().trim_start_matches("./");
    let var = parts.next();
    if target.is_empty() || parts.next().is_some() {
        return (
            "slice: expected path:line or [file::]symbol, optionally followed by a variable."
                .into(),
            false,
        );
    }
    let target = if under.is_empty() {
        target
    } else {
        target
            .strip_prefix(under.trim_end_matches('/'))
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(target)
    };
    let allowed = |path: &str| scope.allows(search, path);
    let (path, line, symbol) = if let Some((path, line)) = target.rsplit_once(':')
        && !path.ends_with(':')
        && let Ok(line) = line.parse::<usize>()
    {
        (path.to_owned(), line, None)
    } else {
        let (file, name) = target
            .rsplit_once("::")
            .map_or((None, target), |(file, name)| (Some(file), name));
        let defs = search.find_defs(name, |path| {
            file.is_none_or(|f| {
                path.strip_suffix(f)
                    .is_some_and(|p| p.is_empty() || p.ends_with('/'))
            }) && allowed(path)
        });
        let Some(loc) = defs.into_iter().next() else {
            return (UNRESOLVED.into(), false);
        };
        (loc.path, loc.def.start_line, Some(loc.def.name))
    };
    if !allowed(&path) || !search.has_file(&path) {
        return (UNRESOLVED.into(), false);
    }
    scope.confirm(search, [path.as_str()]);
    if !scope.read_back_ok(&path) {
        return (UNRESOLVED.into(), false);
    }
    let Some(lang) = AstLang::from_path(&path) else {
        return ("slice: no AST grammar for this file.".into(), false);
    };
    let Some(source) = search.file_content(&path) else {
        return (UNRESOLVED.into(), false);
    };
    let Some(tree) = parse(lang, &source) else {
        return (
            "slice: file too large or could not parse within the time limit.".into(),
            false,
        );
    };
    let Some(function) = enclosing(tree.root_node(), line, symbol.as_deref(), &source) else {
        return (
            "slice: no enclosing function at this location.".into(),
            false,
        );
    };
    let anchor = symbol.is_none().then_some(line);
    let name = function_name(function, &source)
        .or(symbol.as_deref())
        .unwrap_or("anonymous");
    let result = model(function, &source).and_then(|statements| {
        let (seed, lines) = select(&statements, anchor, var)?;
        let path = scope.shown(PathRole::Primary, under, &path);
        Ok(render(&source, &path, function, name, &seed, &lines))
    });
    let (text, truncated) = result.unwrap_or_else(|err| (err.to_owned(), false));
    (sanitize_owned(text), truncated)
}

fn parse(lang: AstLang, source: &str) -> Option<Tree> {
    if source.len() > MAX_AST_BYTES {
        return None;
    }
    let mut parser = Parser::new();
    parser.set_language(&ts_language(lang)).ok()?;
    let start = Instant::now();
    let mut check = |_: &ParseState| {
        if start.elapsed() < Duration::from_micros(PARSE_TIMEOUT_MICROS) {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    };
    parser.parse_with_options(
        &mut |offset, _| source.as_bytes().get(offset..).unwrap_or_default(),
        None,
        Some(ParseOptions::new().progress_callback(&mut check)),
    )
}

fn callable(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_definition"
            | "function_expression"
            | "method_declaration"
            | "constructor_declaration"
            | "method"
            | "singleton_method"
            | "init_declaration"
            | "closure_expression"
            | "func_literal"
    )
}

fn function_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let name = node.child_by_field_name("name").or_else(|| {
        let parent = node.parent()?;
        parent
            .child_by_field_name("name")
            .or_else(|| parent.child_by_field_name("pattern"))
    })?;
    source.get(name.byte_range())
}

fn first(node: Node<'_>) -> usize {
    node.start_position().row + 1
}

fn last(node: Node<'_>) -> usize {
    node.end_position().row + 1
}

fn enclosing<'t>(
    root: Node<'t>,
    line: usize,
    symbol: Option<&str>,
    source: &str,
) -> Option<Node<'t>> {
    let mut stack = vec![(root, 0)];
    let mut found = None;
    let mut deepest = 0;
    while let Some((node, depth)) = stack.pop() {
        if callable(node.kind()) && depth > deepest {
            if symbol.is_some() && function_name(node, source) == symbol {
                return Some(node);
            }
            found = Some(node);
            deepest = depth;
        }
        let mut cursor = node.walk();
        stack.extend(
            node.named_children(&mut cursor)
                .filter(|&n| first(n) <= line && line <= last(n))
                .map(|child| (child, depth + 1)),
        );
    }
    found
}

// Match the indexer's opaque syntax, also dropping type-only subtrees.
fn ignored(kind: &str) -> bool {
    kind.contains("comment")
        || kind.contains("string")
        || kind.ends_with("_type")
        || matches!(
            kind,
            "char_literal"
                | "character_literal"
                | "rune_literal"
                | "text_block"
                | "regex"
                | "heredoc"
                | "nowdoc"
                | "heredoc_body"
                | "subshell"
                | "attribute_item"
                | "inner_attribute_item"
                | "type"
                | "type_annotation"
                | "type_arguments"
                | "type_parameters"
                | "type_identifier"
                | "class_declaration"
                | "class_definition"
                | "struct_item"
                | "enum_item"
                | "impl_item"
        )
}

fn block(kind: &str) -> bool {
    matches!(
        kind,
        "block"
            | "statement_block"
            | "compound_statement"
            | "match_block"
            | "switch_body"
            | "switch_block"
            | "statement_list"
            | "body_statement"
            | "class_body"
            | "function_body"
            | "statements"
    )
}

fn control(kind: &str) -> bool {
    is_loop(kind)
        || matches!(
            kind,
            "if_expression"
                | "if_statement"
                | "else_clause"
                | "elif_clause"
                | "match_expression"
                | "match_statement"
                | "match_arm"
                | "case_clause"
                | "switch_statement"
                | "switch_expression"
                | "switch_case"
                | "switch_default"
        )
}

fn is_loop(kind: &str) -> bool {
    matches!(
        kind,
        "for_statement"
            | "for_in_statement"
            | "for_expression"
            | "while_statement"
            | "while_expression"
            | "loop_expression"
            | "do_statement"
            | "do_while_statement"
            | "enhanced_for_statement"
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Read,
    Bind,
    Write,
    Update,
}

fn role(kind: &str, field: &str, inherited: Role) -> Role {
    match (kind, field) {
        (
            "let_declaration" | "let_condition" | "for_expression" | "match_arm" | "parameter",
            "pattern",
        )
        | (
            "variable_declarator"
            | "var_spec"
            | "const_spec"
            | "formal_parameter"
            | "enhanced_for_statement",
            "name",
        )
        | (
            "short_var_declaration" | "for_statement" | "for_in_statement" | "range_clause",
            "left",
        )
        | ("init_declarator" | "parameter_declaration", "declarator") => Role::Bind,
        ("assignment" | "assignment_expression" | "assignment_statement", "left") => Role::Write,
        (
            "compound_assignment_expr" | "augmented_assignment" | "augmented_assignment_expression",
            "left",
        )
        | ("update_expression" | "inc_statement" | "dec_statement", _) => Role::Update,
        ("subscript" | "subscript_expression" | "index_expression", "index")
        | (_, "value" | "default_value" | "condition") => Role::Read,
        ("member_expression" | "field_expression" | "attribute" | "selector_expression", _)
            if inherited != Role::Read =>
        {
            Role::Update
        }
        _ => inherited,
    }
}

#[derive(Default)]
struct Statement<'a> {
    start: usize,
    end: usize,
    parent: Option<usize>,
    binding: Option<usize>,
    loop_id: Option<usize>,
    defs: HashSet<&'a str>,
    uses: HashSet<&'a str>,
    output: bool,
    mutated: bool,
}

impl<'a> Statement<'a> {
    fn new(node: Node<'_>, parent: Option<usize>) -> Self {
        Self {
            start: first(node),
            end: last(node),
            parent,
            ..Self::default()
        }
    }

    fn header_before(&mut self, body: Node<'_>, source: &str) {
        let brace = source
            .get(body.start_byte()..)
            .is_some_and(|s| s.starts_with('{'));
        self.end = self
            .end
            .min((first(body) - usize::from(!brace)).max(self.start));
    }

    fn loop_vars<'b>(
        &self,
        names: &'b HashSet<&'a str>,
    ) -> impl Iterator<Item = (usize, &'a str)> + 'b {
        self.loop_id
            .into_iter()
            .flat_map(move |id| names.iter().map(move |&name| (id, name)))
    }
}

struct Builder<'a> {
    source: &'a str,
    statements: Vec<Statement<'a>>,
    remaining: usize,
}

fn model<'a>(function: Node<'_>, source: &'a str) -> Result<Vec<Statement<'a>>, &'static str> {
    let body = function
        .child_by_field_name("body")
        .or_else(|| {
            function
                .named_children(&mut function.walk())
                .find(|n| block(n.kind()))
        })
        .ok_or("slice: no function body at this location.")?;
    let mut builder = Builder {
        source,
        statements: vec![Statement::new(function, None)],
        remaining: 100_000,
    };
    builder.statements[0].header_before(body, source);
    for field in ["receiver", "parameters", "parameter"] {
        if let Some(params) = function.child_by_field_name(field) {
            builder.walk(params, 0, Role::Bind, 0)?;
        }
    }
    if block(body.kind()) {
        builder.walk(body, 0, Role::Read, 0)?;
    } else {
        builder.statement(body, 0, 0, true)?;
    }
    Ok(builder.statements)
}

impl Builder<'_> {
    fn statement(
        &mut self,
        node: Node<'_>,
        parent: usize,
        depth: usize,
        tail: bool,
    ) -> Result<(), &'static str> {
        if ignored(node.kind()) || callable(node.kind()) {
            return Ok(());
        }
        let id = self.statements.len();
        let mut stmt = Statement::new(node, Some(parent));
        stmt.output = (parent == 0 && tail) || node.kind() == "return_statement";
        stmt.loop_id = self.statements[parent].loop_id;
        if tail {
            stmt.binding = self.statements[parent].binding;
        }
        self.statements.push(stmt);
        self.walk(node, id, Role::Read, depth)
    }

    fn walk(
        &mut self,
        node: Node<'_>,
        id: usize,
        mode: Role,
        depth: usize,
    ) -> Result<(), &'static str> {
        if depth > 96 || self.remaining == 0 || self.statements.len() > 8192 {
            return Err(TOO_COMPLEX);
        }
        self.remaining -= 1;
        let kind = node.kind();
        if ignored(kind) || callable(kind) {
            return Ok(());
        }
        let stmt = &mut self.statements[id];
        match kind {
            "return_expression" => stmt.output = true,
            "let_declaration" | "assignment_expression" | "assignment" | "variable_declarator" => {
                stmt.binding = Some(id)
            }
            // Sharing any loop is equivalent to sharing the outermost one.
            _ if is_loop(kind) => stmt.loop_id = stmt.loop_id.or(Some(id)),
            _ => {}
        }
        if matches!(
            kind,
            "identifier"
                | "self"
                | "this"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
                | "shorthand_field_identifier"
                | "simple_identifier"
        ) {
            if let Some(name) = self
                .source
                .get(node.byte_range())
                .filter(|s| !s.is_empty() && *s != "_")
            {
                if mode != Role::Read {
                    stmt.defs.insert(name);
                    stmt.mutated |= mode != Role::Bind;
                }
                if matches!(mode, Role::Read | Role::Update) {
                    stmt.uses.insert(name);
                }
            }
            return Ok(());
        }
        let mut cursor = node.walk();
        if !cursor.goto_first_child() {
            return Ok(());
        }
        loop {
            let child = cursor.node();
            let field = cursor.field_name().unwrap_or_default();
            if child.is_named()
                && !matches!(
                    field,
                    "type" | "return_type" | "attribute" | "property" | "field"
                )
            {
                if block(kind) {
                    // A binding consumes every match arm, but only the tail of each block.
                    let tail = kind == "match_block"
                        || (child.next_named_sibling().is_none()
                            && !child.kind().ends_with("statement")
                            && !child.kind().ends_with("declaration"));
                    self.statement(child, id, depth + 1, tail)?;
                } else if block(child.kind())
                    || (control(kind)
                        && (matches!(field, "body" | "consequence" | "alternative")
                            || matches!(child.kind(), "else_clause" | "elif_clause")
                            || (kind == "match_arm" && field == "value")))
                {
                    self.statements[id].header_before(child, self.source);
                    if block(child.kind()) {
                        self.walk(child, id, Role::Read, depth + 1)?;
                    } else {
                        let value = matches!(kind, "if_expression" | "else_clause" | "match_arm");
                        self.statement(child, id, depth + 1, value)?;
                    }
                } else {
                    let mut child_role = role(kind, field, mode);
                    if child_role == Role::Write
                        && field == "left"
                        && node
                            .child_by_field_name("operator")
                            .is_some_and(|op| op.kind() != "=")
                    {
                        child_role = Role::Update;
                    }
                    self.walk(child, id, child_role, depth + 1)?;
                }
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
        Ok(())
    }
}

fn select(
    statements: &[Statement<'_>],
    anchor: Option<usize>,
    var: Option<&str>,
) -> Result<(String, BTreeSet<usize>), &'static str> {
    let mut seeds = BTreeSet::new();
    let mut kept = vec![false; statements.len()];
    for (id, stmt) in statements.iter().enumerate() {
        if anchor.is_some_and(|line| !(stmt.start..=stmt.end).contains(&line)) {
            continue;
        }
        if let Some(name) = var {
            if !stmt.defs.contains(name) && !stmt.uses.contains(name) {
                continue;
            }
            seeds.insert(name);
        } else if anchor.is_some() {
            let names = if stmt.defs.is_empty() {
                &stmt.uses
            } else {
                &stmt.defs
            };
            seeds.extend(names);
        } else {
            if id == 0 || stmt.mutated {
                seeds.extend(&stmt.defs);
            }
            if stmt.output {
                seeds.extend(&stmt.uses);
            }
            if id != 0 && !stmt.mutated && !stmt.output {
                continue;
            }
        }
        kept[id] = true;
    }
    if seeds.is_empty() {
        return Err("slice: no matching variable at this location.");
    }

    // Reverse order brings in reaching definitions and enclosing guards. Forward
    // order carries their results to consumers; repeat for newly exposed inputs.
    let mut loop_reads = HashSet::new();
    let mut loop_writes = HashSet::new();
    for _ in 0..16 {
        let mut changed = false;
        let mut needed = HashSet::new();
        for (id, stmt) in statements.iter().enumerate().rev() {
            let carried = stmt
                .loop_vars(&stmt.defs)
                .any(|key| loop_reads.contains(&key));
            if !kept[id] && (carried || !stmt.defs.is_disjoint(&needed)) {
                kept[id] = true;
                changed = true;
            }
            if kept[id] {
                // A straight-line replacement hides an older definition. A
                // conditional write, on the other hand, might not execute.
                if stmt.parent == Some(0) {
                    for name in &stmt.defs {
                        needed.remove(name);
                    }
                }
                needed.extend(&stmt.uses);
                for key in stmt.loop_vars(&stmt.uses) {
                    changed |= loop_reads.insert(key);
                }
                if let Some(parent) = stmt.parent {
                    kept[parent] = true;
                }
            }
        }
        let mut live = HashSet::new();
        let mut seeded = false;
        for (id, stmt) in statements.iter().enumerate().skip(1) {
            if !seeded && anchor.is_none_or(|line| stmt.end >= line) {
                live.extend(seeds.iter().copied());
                seeded = true;
            }
            let carried = stmt
                .loop_vars(&stmt.uses)
                .any(|key| loop_writes.contains(&key));
            if !kept[id]
                && (carried
                    || stmt.binding.is_some_and(|b| kept[b])
                    || !stmt.uses.is_disjoint(&live))
            {
                kept[id] = true;
                changed = true;
            }
            if kept[id] {
                live.extend(&stmt.defs);
                for key in stmt.loop_vars(&stmt.defs) {
                    changed |= loop_writes.insert(key);
                }
            } else if stmt.parent == Some(0) {
                for name in &stmt.defs {
                    live.remove(name);
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut lines = BTreeSet::new();
    for (id, stmt) in statements.iter().enumerate().rev() {
        if kept[id] {
            lines.extend(stmt.start..=stmt.end);
            if let Some(parent) = stmt.parent {
                kept[parent] = true;
            }
        }
    }
    Ok((seeds.into_iter().collect::<Vec<_>>().join(","), lines))
}

fn render(
    source: &str,
    path: &str,
    function: Node<'_>,
    name: &str,
    seed: &str,
    kept: &BTreeSet<usize>,
) -> (String, bool) {
    let (start, end) = (first(function), last(function));
    let mut out = format!(
        "slice: {path}:{start}-{end} [{}] seed={} ({}/{} lines)\n",
        clip(name, 256),
        clip(seed, 512),
        kept.len(),
        end - start + 1
    );
    let mut previous = start - 1;
    for (index, line) in source.lines().enumerate().take(end).skip(previous) {
        let n = index + 1;
        if !kept.contains(&n) {
            continue;
        }
        if n > previous + 1 {
            let _ = writeln!(out, "... ({} lines omitted)", n - previous - 1);
        }
        let _ = writeln!(out, "L{n}: {line}");
        previous = n;
        if out.len() > TRACE_MAX_BYTES {
            break;
        }
    }
    let mut truncated = false;
    if out.len() > TRACE_MAX_BYTES {
        const MARKER: &str = "... (slice truncated)\n";
        cut_to_lines(&mut out, TRACE_MAX_BYTES - MARKER.len());
        out.push_str(MARKER);
        truncated = true;
    }
    (out, truncated)
}

#[cfg(test)]
#[path = "code_search_slice_tests.rs"]
mod slice_tests;
