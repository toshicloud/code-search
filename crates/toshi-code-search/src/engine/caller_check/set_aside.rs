//! Sound, fail-open set-aside rules for [`super::census`].
//!
//! Each rule sets a mention aside only when the syntax tree proves it cannot invoke or reference the
//! target symbol. Any ambiguity, parse error, rewriting attribute/decorator, spread/splat argument,
//! conditional binding, or inner `use`/`import` bails out and leaves the mention open.

#[path = "set_aside/scope.rs"]
pub(super) mod scope;

use std::sync::{Condvar, Mutex};

use tree_sitter::{Node, Tree};
#[cfg(test)]
use tree_sitter::Parser;

use super::super::ast::{AstLang, Ctx, start_line};
use super::super::ast_langs;
use super::super::symbols::{SymbolDef, SymbolKind};
use super::Access;
#[cfg(test)]
use super::MAX_PARSE_BYTES;

/// Outcome of classifying a single lexical mention of a target symbol or alias.
pub(super) enum MentionStatus { Accounted, SetAside, Open(super::FrontierReason) }

/// Parsed signature metadata of the target symbol under audit, extracted once from its defining file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct TargetSig {
    pub(super) lang: Option<AstLang>,
    /// True for a method requiring a receiver (`self`, `self`/`cls`, Go receiver, class method).
    pub(super) is_method: bool,
    pub(super) signature_known: bool,
    /// True for a free function (no receiver and not inside a type/impl/class container).
    pub(super) is_free_fn: bool,
    /// `(min_args, max_args)` excluding implicit receiver (`max_args = None` when variadic).
    pub(super) arity: Option<(usize, Option<usize>)>,
    pub(super) is_classmethod: bool,
}
impl TargetSig {
    fn known(lang: AstLang, is_method: bool, is_free_fn: bool, arity: Option<(usize, Option<usize>)>) -> Self {
        Self { lang: Some(lang), is_method, signature_known: true, is_free_fn, arity, is_classmethod: false }
    }
}
struct ArityAcc { min: usize, max: Option<usize> }
impl ArityAcc {
    fn new() -> Self { Self { min: 0, max: Some(0) } }
    fn req(&mut self, n: usize) { self.min += n; if let Some(m) = &mut self.max { *m += n; } }
    fn opt(&mut self) { if let Some(m) = &mut self.max { *m += 1; } }
    fn finish(self) -> (usize, Option<usize>) { (self.min, self.max) }
}

const RUST_INERT_ATTRS: &[&str] = &[
    "allow", "warn", "deny", "forbid", "expect", "deprecated", "must_use", "doc", "inline", "cold",
    "track_caller", "test", "cfg", "repr", "non_exhaustive", "macro_export", "macro_use", "no_mangle",
    "export_name", "link_section", "used", "target_feature", "automatically_derived", "derive",
];
const RUST_TOOL_PREFIXES: &[&str] = &["rustfmt::", "clippy::", "diagnostic::"];
const PY_INERT_DECORATORS: &[&str] = &["staticmethod", "classmethod", "override", "final"];
const JAVA_INERT_ANNOS: &[&str] = &[
    "Override", "Deprecated", "SuppressWarnings", "SafeVarargs", "FunctionalInterface",
    "Nullable", "NonNull", "NotNull", "Test", "VisibleForTesting",
];

/// Scanning threads start parsing immediately and only wait when a mention needs the target signature.
#[derive(Default)]
pub(super) struct TargetSigSlot {
    state: Mutex<Option<TargetSig>>,
    ready: Condvar,
}

impl TargetSigSlot {
    pub(super) fn wait(&self) -> TargetSig {
        let state = self.state.lock().expect("target signature");
        self.ready.wait_while(state, |sig| sig.is_none()).expect("target signature").unwrap()
    }

    pub(super) fn publish(&self, sig: TargetSig) {
        *self.state.lock().expect("target signature") = Some(sig);
        self.ready.notify_all();
    }
}

/// Created before spawning any waiters. Even a failed spawn or parser panic must wake them
/// before the scope joins its threads and propagates the panic.
pub(super) struct SigProducer<'a>(pub(super) &'a TargetSigSlot);

impl Drop for SigProducer<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.is_none() {
            *state = Some(TargetSig::default());
            self.0.ready.notify_all();
        }
    }
}

/// Standalone extraction for the sequential reference scan.
#[cfg(test)]
pub(super) fn extract_target_sig(path: &str, content: &str, symbol: &SymbolDef, container: Option<&str>) -> TargetSig {
    extract_target_sig_with_parser(&mut Parser::new(), path, content, symbol, container).0
}

/// Keep the defining tree for the census even when its signature cannot be proven.
#[cfg(test)]
pub(super) fn extract_target_sig_with_parser(
    parser: &mut Parser, path: &str, content: &str, symbol: &SymbolDef, container: Option<&str>,
) -> (TargetSig, Option<Tree>) {
    if symbol.kind != SymbolKind::Function || content.len() > MAX_PARSE_BYTES { return (TargetSig::default(), None); }
    let Some(lang) = AstLang::from_path(path) else { return (TargetSig::default(), None) };
    let Some(tree) = super::parse_cache::parse_cached(lang, content, || {
        parser.set_language(&lang.grammar()).ok().and_then(|()| parser.parse(content, None))
    }) else {
        return (TargetSig::default(), None);
    };
    let ctx = Ctx { src: content.as_bytes(), lang, header: path.to_ascii_lowercase().ends_with(".h") };
    (signature(ctx, &tree, symbol, container), Some(tree))
}

pub(super) fn signature(ctx: Ctx<'_>, tree: &Tree, symbol: &SymbolDef, container: Option<&str>) -> TargetSig {
    let (mut matched, mut stack) = (None, vec![tree.root_node()]);
    while let Some(node) = stack.pop() {
        let pkind = node.parent().map_or("", |p| p.kind());
        if let Some(def) = ast_langs::definition(&ctx, node, pkind)
            && def.kind == SymbolKind::Function && def.name == symbol.name
            && start_line(node) == symbol.start_line && node.end_position().row + 1 == symbol.end_line
        { if matched.is_some() { return TargetSig::default(); } matched = Some(node); }
        stack.extend(all_kids(node));
    }
    matched.map_or_else(TargetSig::default, |def| node_signature(&ctx, def, container))
}

pub(super) fn node_signature(ctx: &Ctx<'_>, def: Node<'_>, container: Option<&str>) -> TargetSig {
    if def.has_error() || has_rewriting_attr_ancestor(ctx, def) { return TargetSig::default(); }
    clean_signature(ctx, def, container)
}

pub(super) fn clean_signature(ctx: &Ctx<'_>, def: Node<'_>, container: Option<&str>) -> TargetSig {
    match ctx.lang {
        AstLang::Rust => rust_target_sig(def, container),
        AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => js_target_sig(ctx, def, container),
        AstLang::Python => python_target_sig(ctx, def, container),
        AstLang::Go => go_target_sig(def),
        AstLang::Java => java_target_sig(ctx, def),
        // C calls are parsed pre-preprocessing (`#define ARGS 1, 2` can change arg count): fail open.
        AstLang::C | AstLang::Cpp | AstLang::CSharp | AstLang::Php | AstLang::Ruby | AstLang::Kotlin | AstLang::Swift => TargetSig::default(),
    }
}
fn rust_in_impl_or_trait(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else { return false };
    parent.kind() == "declaration_list"
        && parent.parent().is_some_and(|gp| matches!(gp.kind(), "impl_item" | "trait_item"))
}
fn rust_target_sig(node: Node<'_>, _container: Option<&str>) -> TargetSig {
    if !matches!(node.kind(), "function_item" | "function_signature_item") { return TargetSig::default(); }
    let Some(params) = fld(node, "parameters").filter(|p| !p.has_error()) else { return TargetSig::default() };
    let (mut is_method, mut count, mut first) = (false, 0usize, true);
    for c in all_kids(params) {
        match c.kind() {
            "(" | ")" | "," | "line_comment" | "block_comment" => continue,
            "self_parameter" if first => is_method = true,
            "parameter" if first && fld(c, "pattern").is_some_and(|p| p.kind() == "self") => is_method = true,
            "parameter" if fld(c, "pattern").is_some() && rust_plain(c) => count += 1,
            _ => return TargetSig::default(),
        }
        first = false;
    }
    let is_free_fn = !is_method && !rust_in_impl_or_trait(node);
    TargetSig::known(AstLang::Rust, is_method, is_free_fn, Some((count, Some(count))))
}
fn js_target_sig(ctx: &Ctx<'_>, node: Node<'_>, container: Option<&str>) -> TargetSig {
    let (fn_node, is_method) = match node.kind() {
        "function_declaration" | "generator_function_declaration" | "function_signature" => (node, false),
        "method_definition" | "method_signature" | "abstract_method_signature" => (node, true),
        "variable_declarator" => match fld(node, "value") { Some(v) => (v, false), None => return TargetSig::default() },
        "public_field_definition" | "field_definition" => match fld(node, "value") { Some(v) => (v, true), None => return TargetSig::default() },
        _ => return TargetSig::default(),
    };
    let overloaded = matches!(node.kind(), "function_signature" | "method_signature")
        || fld(node, "name").zip(node.parent()).is_some_and(|(n, p)| named_kids(p).into_iter().any(|s| {
            let t = if s.kind() == "export_statement" { fld(s, "declaration").unwrap_or(s) } else { s };
            s.id() != node.id() && matches!(t.kind(), "function_signature" | "method_signature") && fld(t, "name").is_some_and(|sn| ctx.text(sn) == ctx.text(n))
        }));
    let uses_args = fn_node.kind() != "arrow_function" && fld(fn_node, "body").is_some_and(|b| {
        has_desc(b, &["function_declaration", "function_expression", "function", "method_definition"], |n| n.kind() == "identifier" && ctx.text(n) == "arguments")
    });
    // JavaScript does not enforce parameter counts at runtime (`f()` / `f(1, 2)` both call `function f(x)`).
    let arity = if ctx.lang == AstLang::JavaScript || overloaded || uses_args { None }
    else if fn_node.kind() == "arrow_function" && fld(fn_node, "parameter").is_some() { Some((1, Some(1))) }
    else {
        fld(fn_node, "parameters").filter(|p| !p.has_error()).and_then(|params| {
            let mut acc = ArityAcc::new();
            for c in named_kids(params) {
                match c.kind() {
                    "comment" => continue,
                    "required_parameter" => {
                        if fld(c, "pattern").is_some_and(|p| ctx.text(p) == "this") { continue; }
                        if has_desc(c, &[], |n| n.kind() == "rest_pattern") { acc.max = None; }
                        else if fld(c, "value").is_some() { acc.opt(); } else { acc.req(1); }
                    }
                    "optional_parameter" | "assignment_pattern" => acc.opt(),
                    "rest_pattern" => acc.max = None,
                    "identifier" | "object_pattern" | "array_pattern" => acc.req(1),
                    _ => return None,
                }
            }
            Some(acc.finish())
        })
    };
    TargetSig::known(ctx.lang, is_method, !is_method && container.is_none(), arity)
}
fn python_target_sig(ctx: &Ctx<'_>, node: Node<'_>, container: Option<&str>) -> TargetSig {
    if node.kind() != "function_definition" { return TargetSig::default(); }
    let (mut is_static, mut is_cls) = (false, false);
    if let Some(dd) = node.parent().filter(|p| p.kind() == "decorated_definition") {
        for dec in named_kids(dd).into_iter().filter(|c| c.kind() == "decorator") {
            let name = py_decorator_name(ctx, dec);
            if !PY_INERT_DECORATORS.contains(&name) { return TargetSig::default(); }
            is_static |= name == "staticmethod"; is_cls |= name == "classmethod";
        }
    }
    let item = node.parent().filter(|p| p.kind() == "decorated_definition").unwrap_or(node);
    let in_class = container.is_some() && item.parent().is_some_and(|b| b.kind() == "block" && b.parent().is_some_and(|c| c.kind() == "class_definition"));
    let is_method = in_class && !is_static;
    let Some(params) = fld(node, "parameters").filter(|p| !p.has_error()) else { return TargetSig::default() };
    let (mut acc, mut skipped) = (ArityAcc::new(), !is_method);
    for c in named_kids(params) {
        match c.kind() {
            "comment" | "positional_separator" | "keyword_separator" => continue,
            "identifier" | "typed_parameter" => {
                if has_desc(c, &[], |n| matches!(n.kind(), "list_splat_pattern" | "dictionary_splat_pattern")) { acc.max = None; }
                else if !skipped { skipped = true; } else { acc.req(1); }
            }
            "default_parameter" | "typed_default_parameter" => if !skipped { skipped = true; } else { acc.opt(); },
            "list_splat_pattern" | "dictionary_splat_pattern" => { skipped = true; acc.max = None; }
            _ => return TargetSig::default(),
        }
    }
    if is_method && !skipped { return TargetSig::default(); }
    let mut sig = TargetSig::known(AstLang::Python, is_method, !in_class, Some(acc.finish()));
    sig.is_classmethod = is_cls;
    sig
}

fn go_target_sig(node: Node<'_>) -> TargetSig {
    let is_method = match node.kind() { "function_declaration" => false, "method_declaration" => true, _ => return TargetSig::default() };
    let Some(params) = fld(node, "parameters").filter(|p| !p.has_error()) else { return TargetSig::default() };
    let mut acc = ArityAcc::new();
    for c in named_kids(params) {
        match c.kind() {
            "comment" => continue,
            "parameter_declaration" => { let mut w = c.walk(); acc.req(c.children_by_field_name("name", &mut w).count().max(1)); }
            "variadic_parameter_declaration" => acc.max = None,
            _ => return TargetSig::default(),
        }
    }
    TargetSig::known(AstLang::Go, is_method, !is_method, Some(acc.finish()))
}
fn java_target_sig(ctx: &Ctx<'_>, node: Node<'_>) -> TargetSig {
    if !matches!(node.kind(), "method_declaration" | "constructor_declaration") { return TargetSig::default(); }
    let mut is_static = false;
    if let Some(mods) = named_kids(node).into_iter().find(|n| n.kind() == "modifiers") {
        for c in all_kids(mods) {
            if c.kind() == "static" { is_static = true; } else if java_anno_rewrites(ctx, c) { return TargetSig::default(); }
        }
    }
    let Some(params) = fld(node, "parameters").filter(|p| !p.has_error()) else { return TargetSig::default() };
    let mut acc = ArityAcc::new();
    for c in named_kids(params) {
        match c.kind() { "line_comment" | "block_comment" | "receiver_parameter" => continue, "formal_parameter" => acc.req(1), "spread_parameter" => acc.max = None, _ => return TargetSig::default() }
    }
    TargetSig::known(AstLang::Java, !is_static && node.kind() == "method_declaration", false, Some(acc.finish()))
}

// ---- Main set-aside dispatcher (Rules 1, 2, 3) ----

/// Returns true when the mention at `node` is soundly proven unreachable for the target symbol.
pub(super) fn should_set_aside(
    ctx: &Ctx<'_>, node: Node<'_>, expr: Node<'_>, access: &Access<'_>, is_call: bool, sig: &TargetSig, kind: SymbolKind,
) -> bool {
    CallFacts::of(ctx, node, expr, access, is_call).rejects(ctx.lang, access, is_call, sig, kind)
}

#[derive(Default)]
pub(super) struct CallFacts {
    pub(super) rewrites: bool,
    pub(super) shadow: bool,
    pub(super) bare_impossible: bool,
    pub(super) argc: Option<usize>,
}

impl CallFacts {
    pub(super) fn of(ctx: &Ctx<'_>, node: Node<'_>, expr: Node<'_>, access: &Access<'_>, call: bool) -> Self {
        if has_rewriting_attr_ancestor(ctx, node) { return Self::rewritten(); }
        let shadow = matches!(access, Access::Bare) && is_locally_shadowed(ctx, node);
        let mut in_class = false;
        if ctx.lang == AstLang::Python && call && matches!(access, Access::Bare) {
            // Defaults and annotations run in the enclosing class, unlike a method body.
            let mut ch = node;
            while let Some(p) = ch.parent() {
                match p.kind() {
                    "function_definition" | "lambda" if fld(p, "body") == Some(ch) => break,
                    "class_definition" => { in_class = true; break; }
                    _ => ch = p,
                }
            }
        }
        Self::clean(ctx, node, expr, access, call, shadow, in_class)
    }

    pub(super) fn rewritten() -> Self {
        Self { rewrites: true, ..Default::default() }
    }

    fn clean(ctx: &Ctx<'_>, node: Node<'_>, expr: Node<'_>, access: &Access<'_>, call: bool, shadow: bool, in_class: bool) -> Self {
        let bare_impossible = call && matches!(access, Access::Bare) && match ctx.lang {
            AstLang::Rust | AstLang::Go | AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => true,
            AstLang::Python => !in_class,
            AstLang::Java | AstLang::C | AstLang::Cpp | AstLang::CSharp | AstLang::Php | AstLang::Ruby | AstLang::Kotlin | AstLang::Swift => false,
        };
        let argc = if call { find_call_node(node, expr).and_then(|c| call_arg_count(ctx, c)) } else { None };
        Self { rewrites: false, shadow, bare_impossible, argc }
    }

    pub(super) fn rejects(&self, lang: AstLang, access: &Access<'_>, call: bool, sig: &TargetSig, kind: SymbolKind) -> bool {
        if self.rewrites { return false; }
        if self.shadow && kind == SymbolKind::Function { return true; }
        if !call || !sig.signature_known || sig.lang != Some(lang) { return false; }
        if sig.is_free_fn && !sig.is_method && matches!(access, Access::Member(_)) && lang == AstLang::Rust { return true; }
        if sig.is_method && self.bare_impossible { return true; }
        sig.arity.is_some_and(|(min, max)| {
            self.argc.is_some_and(|n| {
                let fits = |k: usize, lo: usize, hi: Option<usize>| k >= lo && hi.is_none_or(|m| k <= m);
                match lang {
                    AstLang::Rust if sig.is_method && matches!(access, Access::Path(_)) => !fits(n, min + 1, max.map(|m| m + 1)),
                    AstLang::Python if sig.is_method && !sig.is_classmethod => {
                        // Never trust receiver spelling (`import C as self`) or class-body bare unbound calls `m(obj, ...)`.
                        !(fits(n, min, max) || (n > 0 && fits(n - 1, min, max)))
                    }
                    AstLang::Go if sig.is_method && matches!(access, Access::Member(_)) => !(fits(n, min, max) || (n > 0 && fits(n - 1, min, max))),
                    _ => !fits(n, min, max),
                }
            })
        })
    }
}
fn find_call_node<'t>(node: Node<'t>, expr: Node<'t>) -> Option<Node<'t>> {
    if expr.kind() == "method_invocation" && fld(expr, "name") == Some(node) { return Some(expr); }
    let callee = expr.parent().filter(|g| g.kind() == "generic_function").unwrap_or(expr);
    let call = callee.parent()?;
    match call.kind() {
        "call_expression" | "call" if fld(call, "function") == Some(callee) => Some(call),
        "new_expression" if fld(call, "constructor") == Some(callee) => Some(call),
        "object_creation_expression" if fld(call, "type") == Some(callee) => Some(call),
        _ => None,
    }
}
fn call_arg_count(ctx: &Ctx<'_>, call: Node<'_>) -> Option<usize> {
    let args = fld(call, "arguments").filter(|a| !a.has_error())?;
    let (mut count, mut single_go_call) = (0usize, false);
    for c in named_kids(args) {
        match c.kind() {
            "line_comment" | "block_comment" | "comment" => continue,
            "attribute_item" | "inner_attribute_item" | "spread_element" | "list_splat" | "dictionary_splat" | "variadic_argument" | "macro_invocation" | "ERROR" => return None,
            _ => { if ctx.lang == AstLang::Go && count == 0 && c.kind() == "call_expression" { single_go_call = true; } count += 1; }
        }
    }
    (!(ctx.lang == AstLang::Go && count == 1 && single_go_call)).then_some(count)
}
/// Sets aside provably non-call mentions inside a Rust `macro_rules!` transcriber token tree:
/// `fn name(`, attribute paths `#[name]` / `#[...::name]`, and `.name(` for a Rust free function.
pub(super) fn rust_macro_rules_set_aside(ctx: &Ctx<'_>, node: Node<'_>, sig: &TargetSig) -> bool {
    macro_rule(ctx, node).rejects(sig)
}

#[derive(Clone, Copy)]
pub(super) enum MacroRule { None, Always, Known, Free }

impl MacroRule {
    pub(super) fn rejects(self, sig: &TargetSig) -> bool {
        let known = sig.lang == Some(AstLang::Rust) && sig.signature_known;
        match self {
            Self::None => false,
            Self::Always => true,
            Self::Known => known,
            Self::Free => known && sig.is_free_fn && !sig.is_method,
        }
    }
}

pub(super) fn macro_rule(ctx: &Ctx<'_>, node: Node<'_>) -> MacroRule {
    if ctx.lang != AstLang::Rust || node.kind() != "identifier" { return MacroRule::None; }
    let Some(group) = node.parent().filter(|p| p.kind() == "token_tree") else { return MacroRule::None };
    let is_name = |n: Node<'_>| matches!(n.kind(), "identifier" | "metavariable");
    let mut at = group;
    loop {
        if prev_code(at).is_some_and(|b| (ctx.text(b) == "!" && prev_code(b).is_some_and(is_name))
            || (is_name(b) && prev_code(b).is_some_and(|bang| ctx.text(bang) == "!" && prev_code(bang).is_some_and(is_name)))) { return MacroRule::None; }
        let Some(parent) = at.parent() else { return MacroRule::None };
        if parent.kind() != "token_tree" {
            if parent.kind() != "macro_rule" || fld(parent, "right") != Some(at) { return MacroRule::None; }
            if parent.parent().filter(|d| d.kind() == "macro_definition").is_none_or(|d| d.has_error() || has_rewriting_attr_ancestor(ctx, d)) { return MacroRule::None; }
            break;
        }
        at = parent;
    }
    let (prev, next) = (prev_code(node), next_code(node));
    let next_paren = next.is_some_and(|n| n.kind() == "token_tree" && n.child(0).is_some_and(|c| c.kind() == "("));
    if prev.is_some_and(|p| ctx.text(p) == "fn") && (next_paren || next.is_some_and(|n| ctx.text(n) == "<")) { return MacroRule::Always; }
    // Attribute paths `#[name]` / `#[...::name]` only set aside when target is a confirmed normal Rust `fn`
    // (never a `#[proc_macro_attribute]` whose signature fails open with `signature_known = false`).
    if group.child(0).is_some_and(|c| ctx.text(c) == "[")
        && prev_code(group)
            .and_then(|b| if ctx.text(b) == "!" { prev_code(b) } else { Some(b) })
            .is_some_and(|h| ctx.text(h) == "#")
    {
        let (mut sep, mut cur) = (true, prev_code(node));
        while let Some(tok) = cur {
            let t = ctx.text(tok);
            if t == "[" { return MacroRule::Known; }
            if (sep && t != "::") || (!sep && tok.kind() != "identifier") { break; }
            sep = !sep; cur = prev_code(tok);
        }
    }
    if prev.is_some_and(|p| ctx.text(p) == ".") && next_paren { MacroRule::Free } else { MacroRule::None }
}
/// Returns true when `node` is the identifier being bound by a local declaration/parameter pattern.
pub(super) fn is_local_binding_decl(ctx: &Ctx<'_>, node: Node<'_>) -> bool {
    binding_decl(ctx, node, |p| py_in_fn_without_global(ctx, p, ctx.text(node)))
}
fn binding_decl(ctx: &Ctx<'_>, node: Node<'_>, py_local: impl Fn(Node<'_>) -> bool) -> bool {
    if !matches!(node.kind(), "identifier" | "shorthand_field_identifier" | "shorthand_property_identifier_pattern") { return false; }
    let mut ch = node;
    match ctx.lang {
        AstLang::Rust => while let Some(p) = ch.parent() {
            let f = |k: &str| fld(p, k) == Some(ch);
            match p.kind() {
                "let_declaration" | "for_expression" | "let_condition" | "parameter" | "match_arm" => return f("pattern"),
                "closure_parameters" => return true,
                "field_pattern" if fld(p, "pattern").is_some() && !f("pattern") => return false,
                "tuple_struct_pattern" | "struct_pattern" if f("type") => return false,
                "match_pattern" if f("condition") => return false,
                "field_pattern" | "tuple_struct_pattern" | "struct_pattern" | "match_pattern" | "tuple_pattern" | "slice_pattern"
                | "mut_pattern" | "ref_pattern" | "reference_pattern" | "or_pattern" | "captured_pattern" | "remaining_field_pattern" => ch = p,
                _ => return false,
            }
        },
        AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => while let Some(p) = ch.parent() {
            let f = |k: &str| fld(p, k) == Some(ch);
            match p.kind() {
                "variable_declarator" => return f("name"),
                "required_parameter" | "optional_parameter" => return f("pattern"),
                "formal_parameters" => return true,
                "arrow_function" | "catch_clause" => return f("parameter"),
                "for_in_statement" => return f("left") && all_kids(p).into_iter().any(|c| matches!(c.kind(), "const" | "let" | "var")),
                "assignment_pattern" if !f("left") => return false,
                "pair_pattern" if !f("value") => return false,
                "assignment_pattern" | "pair_pattern" | "object_pattern" | "array_pattern" | "rest_pattern" => ch = p,
                _ => return false,
            }
        },
        AstLang::Python => while let Some(p) = ch.parent() {
            let f = |k: &str| fld(p, k) == Some(ch);
            match p.kind() {
                "parameters" | "lambda_parameters" | "as_pattern_target" => return true,
                "default_parameter" | "typed_default_parameter" if !f("name") => return false,
                "typed_parameter" if f("type") => return false,
                "assignment" | "for_statement" => return f("left") && py_local(p),
                "default_parameter" | "typed_default_parameter" | "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" | "pattern_list" | "tuple_pattern" | "list_pattern" => ch = p,
                _ => return false,
            }
        },
        AstLang::Go => return node.parent().is_some_and(|p| match p.kind() {
            "parameter_declaration" | "variadic_parameter_declaration" | "var_spec" => { let mut c = p.walk(); p.children_by_field_name("name", &mut c).any(|n| n == node) }
            "expression_list" => p.parent().is_some_and(|gp| (gp.kind() == "short_var_declaration" && fld(gp, "left") == Some(p))
                || (gp.kind() == "range_clause" && fld(gp, "left") == Some(p) && ctx.text(gp).contains(":="))),
            _ => false,
        }),
        AstLang::Java | AstLang::C | AstLang::Cpp | AstLang::CSharp | AstLang::Php | AstLang::Ruby | AstLang::Kotlin | AstLang::Swift => {}
    }
    false
}
fn unraw(s: &str) -> &str { s.trim_start_matches("r#") }
fn is_locally_shadowed(ctx: &Ctx<'_>, at: Node<'_>) -> bool {
    if !matches!(at.kind(), "identifier" | "shorthand_property_identifier" | "shorthand_field_identifier") { return false; }
    match ctx.lang {
        AstLang::Rust => rust_shadowed(ctx, at),
        AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => js_shadowed(ctx, at),
        AstLang::Python => python_shadowed(ctx, at),
        AstLang::Go => go_shadowed(ctx, at),
        AstLang::Java | AstLang::C | AstLang::Cpp | AstLang::CSharp | AstLang::Php | AstLang::Ruby | AstLang::Kotlin | AstLang::Swift => false,
    }
}
fn rust_shadowed(ctx: &Ctx<'_>, at: Node<'_>) -> bool {
    let name = unraw(ctx.text(at));
    let mut check = at;
    while let Some(p) = check.parent() {
        match p.kind() {
            "function_item" => break,
            "const_item" | "static_item" | "const_block" | "array_type" | "type_arguments" | "enum_variant"
            | "const_parameter" | "attribute_item" | "inner_attribute_item" | "macro_invocation" | "token_tree" | "ERROR" => return false,
            "array_expression" if fld(p, "length") == Some(check) => return false,
            "struct_expression" if fld(p, "name") == Some(check) => return false,
            _ => check = p,
        }
    }
    let pat_binds = |owner: Node<'_>, pat: Option<Node<'_>>| pat.is_some_and(|p| rust_binds(ctx, p, name) && rust_plain(p)) && rust_attached_attrs(ctx, owner).is_empty();
    let params_bind = |params: Node<'_>| !params.has_error() && {
        let mut attr = false;
        all_kids(params).into_iter().any(|c| match c.kind() {
            "attribute_item" | "inner_attribute_item" => { attr = true; false }
            "line_comment" | "block_comment" => false,
            _ if !c.is_named() => false,
            _ => { let ok = !attr && rust_binds(ctx, c, name) && rust_plain(c); attr = false; ok }
        })
    };
    let mut child = at;
    while let Some(p) = child.parent() {
        match p.kind() {
            "block" => {
                let mut imports = false;
                for s in named_kids(p) {
                    match s.kind() {
                        "let_declaration" if s.end_byte() <= at.start_byte() && pat_binds(s, fld(s, "pattern")) => return true,
                        "function_item" if fld(s, "name").is_some_and(|n| unraw(ctx.text(n)) == name) && rust_attached_attrs(ctx, s).is_empty() => return true,
                        _ => imports |= rust_may_import(ctx, s, name),
                    }
                }
                if imports { return false; }
            }
            "for_expression" if fld(p, "body") == Some(child) && pat_binds(p, fld(p, "pattern")) => return true,
            "match_arm" if fld(p, "value") == Some(child) && pat_binds(p, fld(p, "pattern")) => return true,
            "if_expression" | "while_expression" if fld(p, "consequence") == Some(child) || fld(p, "body") == Some(child) => {
                let mut pending: Vec<_> = fld(p, "condition").into_iter().collect();
                while let Some(next) = pending.pop() {
                    if next.kind() == "let_condition" && pat_binds(p, fld(next, "pattern")) { return true; }
                    if next.kind() == "let_chain" { pending.extend(named_kids(next)); }
                }
            }
            "closure_expression" if fld(p, "body") == Some(child) && fld(p, "parameters").is_some_and(params_bind) => return true,
            "function_item" => return fld(p, "parameters").is_some_and(params_bind),
            _ => {}
        }
        child = p;
    }
    false
}
fn rust_binds(ctx: &Ctx<'_>, pat: Node<'_>, name: &str) -> bool {
    rust_bindings(ctx, pat, &mut |binding| binding == name)
}
fn rust_bindings<'s>(ctx: &'s Ctx<'_>, pat: Node<'_>, accept: &mut impl FnMut(&'s str) -> bool) -> bool {
    match pat.kind() {
        "identifier" | "shorthand_field_identifier" => accept(unraw(ctx.text(pat))),
        "parameter" => fld(pat, "pattern").is_some_and(|p| rust_bindings(ctx, p, accept)),
        "field_pattern" => match fld(pat, "pattern") {
            Some(i) => rust_bindings(ctx, i, accept),
            None => fld(pat, "name").is_some_and(|n| accept(unraw(ctx.text(n)))),
        },
        "tuple_struct_pattern" | "struct_pattern" => { let skip = fld(pat, "type").map(|t| t.id()); named_kids(pat).into_iter().filter(|c| Some(c.id()) != skip).any(|c| rust_bindings(ctx, c, accept)) }
        "parameters" | "closure_parameters" | "tuple_pattern" | "slice_pattern" | "mut_pattern" | "ref_pattern" | "reference_pattern" | "or_pattern" | "captured_pattern" | "match_pattern" => {
            let skip = fld(pat, "condition").map(|c| c.id()); named_kids(pat).into_iter().filter(|c| Some(c.id()) != skip).any(|c| rust_bindings(ctx, c, accept))
        }
        _ => false,
    }
}
fn rust_may_import(ctx: &Ctx<'_>, stmt: Node<'_>, name: &str) -> bool {
    let macro_has_use = |inv: Node<'_>| ctx.text(inv).contains("use")
        && all_kids(inv).into_iter().filter(|c| c.kind() == "token_tree").any(|tt| has_desc(tt, &[], |n| n.kind() == "use" && !n.is_named()));
    match stmt.kind() {
        "use_declaration" => (ctx.text(stmt).contains(name) || ctx.text(stmt).contains('*'))
            && (stmt.has_error() || fld(stmt, "argument").is_none_or(|a| rust_use_binds(ctx, a, name, None))),
        "macro_invocation" => all_kids(stmt).into_iter().any(|c| c.kind() == "token_tree" && ctx.src.get(c.start_byte()) == Some(&b'{')) && macro_has_use(stmt),
        "expression_statement" => stmt.named_child(0).is_some_and(|i| i.kind() == "macro_invocation" && macro_has_use(i)),
        _ => false,
    }
}
fn rust_use_binds(ctx: &Ctx<'_>, node: Node<'_>, name: &str, self_seg: Option<&str>) -> bool {
    rust_use_names(ctx, node, self_seg, &mut |n| n.is_none_or(|n| n == name))
}
fn rust_use_names<'s>(ctx: &'s Ctx<'_>, node: Node<'_>, self_seg: Option<&'s str>, accept: &mut impl FnMut(Option<&'s str>) -> bool) -> bool {
    match node.kind() {
        "use_wildcard" => accept(None),
        "use_as_clause" => accept(fld(node, "alias").map(|a| unraw(ctx.text(a)))),
        "identifier" => accept(Some(unraw(ctx.text(node)))),
        "self" => accept(self_seg.map(unraw)),
        "scoped_identifier" => match fld(node, "name").map(|n| ctx.text(n)) {
            Some("self") => accept(fld(node, "path").and_then(|p| ctx.text(p).rsplit("::").next()).map(unraw)),
            seg => accept(seg.map(unraw)),
        },
        "scoped_use_list" => match fld(node, "list") {
            Some(l) => rust_use_names(ctx, l, fld(node, "path").and_then(|p| ctx.text(p).rsplit("::").next()), accept),
            None => accept(None),
        },
        "use_list" => { let items: Vec<_> = named_kids(node).into_iter().filter(|c| !c.kind().contains("comment")).collect(); if items.is_empty() { accept(None) } else { items.into_iter().any(|i| rust_use_names(ctx, i, self_seg, accept)) } }
        _ => accept(None),
    }
}
fn js_shadowed(ctx: &Ctx<'_>, at: Node<'_>) -> bool {
    let (name, mut child) = (ctx.text(at), at);
    let decl_binds = |decl: Node<'_>| matches!(decl.kind(), "lexical_declaration" | "variable_declaration")
        && named_kids(decl).into_iter().any(|d| d.kind() == "variable_declarator" && fld(d, "name").is_some_and(|p| js_binds(ctx, p, name)));
    while let Some(p) = child.parent() {
        match p.kind() {
            "type_annotation" | "type_arguments" | "type_parameters" | "interface_declaration" | "type_alias_declaration" | "ERROR" | "program" => return false,
            "statement_block" | "switch_case" | "switch_default" => for s in named_kids(p) {
                match s.kind() {
                    "lexical_declaration" | "variable_declaration" if s.end_byte() <= at.start_byte() && decl_binds(s) => return true,
                    "function_declaration" | "generator_function_declaration" if fld(s, "name").is_some_and(|n| ctx.text(n) == name) => return true,
                    "import_statement" => return false,
                    _ => {}
                }
            },
            "for_statement" if fld(p, "body") == Some(child) && fld(p, "initializer").is_some_and(decl_binds) => return true,
            "for_in_statement" if fld(p, "body") == Some(child) && all_kids(p).into_iter().any(|c| matches!(c.kind(), "const" | "let" | "var")) && fld(p, "left").is_some_and(|l| js_binds(ctx, l, name)) => return true,
            "catch_clause" if fld(p, "body") == Some(child) && fld(p, "parameter").is_some_and(|par| js_binds(ctx, par, name)) => return true,
            "function_declaration" | "function_expression" | "function" | "generator_function" | "generator_function_declaration" | "method_definition" | "arrow_function"
                if fld(p, "body") == Some(child) && (fld(p, "parameters").is_some_and(|ps| js_binds(ctx, ps, name)) || fld(p, "parameter").is_some_and(|par| js_binds(ctx, par, name))) => return true,
            _ => {}
        }
        child = p;
    }
    false
}
fn js_binds(ctx: &Ctx<'_>, pat: Node<'_>, name: &str) -> bool {
    js_bindings(ctx, pat, &mut |binding| binding == name)
}
fn js_bindings<'s>(ctx: &'s Ctx<'_>, pat: Node<'_>, accept: &mut impl FnMut(&'s str) -> bool) -> bool {
    match pat.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => accept(ctx.text(pat)),
        "required_parameter" | "optional_parameter" => fld(pat, "pattern").is_some_and(|p| js_bindings(ctx, p, accept)),
        "assignment_pattern" => fld(pat, "left").is_some_and(|p| js_bindings(ctx, p, accept)),
        "pair_pattern" => fld(pat, "value").is_some_and(|p| js_bindings(ctx, p, accept)),
        "formal_parameters" | "object_pattern" | "array_pattern" | "rest_pattern" => named_kids(pat).into_iter().any(|c| js_bindings(ctx, c, accept)),
        _ => false,
    }
}
fn python_shadowed(ctx: &Ctx<'_>, at: Node<'_>) -> bool {
    let (name, mut child) = (ctx.text(at), at);
    while let Some(p) = child.parent() {
        match p.kind() {
            "type" | "ERROR" | "module" => return false,
            "class_definition" => { child = p; continue; }
            "block" if p.parent().is_some_and(|gp| gp.kind() != "class_definition") => {
                let mut bound = false;
                for s in named_kids(p) {
                    let imp = matches!(s.kind(), "import_statement" | "import_from_statement") && (ctx.text(s).contains(name) || ctx.text(s).contains('*'));
                    if s.end_byte() <= at.start_byte() {
                        if imp { bound = false; }
                        else if (s.kind() == "expression_statement" && s.named_child(0).is_some_and(|e| e.kind() == "assignment" && fld(e, "left").is_some_and(|l| py_binds(ctx, l, name))))
                            || (s.kind() == "function_definition" && fld(s, "name").is_some_and(|n| ctx.text(n) == name))
                        { bound = true; }
                    } else if imp { return false; }
                }
                if bound && py_in_fn_without_global(ctx, p, name) { return true; }
            }
            "for_statement" if fld(p, "body") == Some(child) && fld(p, "left").is_some_and(|l| py_binds(ctx, l, name)) && py_in_fn_without_global(ctx, p, name) => return true,
            "with_statement" if fld(p, "body") == Some(child) && has_desc(p, &["block"], |n| n.kind() == "as_pattern_target" && py_binds(ctx, n, name)) && py_in_fn_without_global(ctx, p, name) => return true,
            "except_clause" if named_kids(p).into_iter().any(|c| c.kind() == "as_pattern" && py_binds(ctx, c, name)) && py_in_fn_without_global(ctx, p, name) => return true,
            "function_definition" | "lambda" if fld(p, "body") == Some(child) => {
                if p.kind() == "function_definition" && py_fn_has_global_or_import(ctx, p, name) { return false; }
                if fld(p, "parameters").is_some_and(|ps| py_binds(ctx, ps, name)) { return true; }
            }
            _ => {}
        }
        child = p;
    }
    false
}
fn py_in_fn_without_global(ctx: &Ctx<'_>, node: Node<'_>, name: &str) -> bool {
    let mut cur = Some(node);
    while let Some(n) = cur {
        if n.kind() == "function_definition" { return !py_fn_has_global_or_import(ctx, n, name); }
        if n.kind() == "module" { return false; }
        cur = n.parent();
    }
    false
}
fn py_fn_has_global_or_import(ctx: &Ctx<'_>, fn_node: Node<'_>, name: &str) -> bool {
    fld(fn_node, "body").is_some_and(|b| has_desc(b, &["function_definition", "class_definition"], |n| match n.kind() {
        "global_statement" => named_kids(n).into_iter().any(|c| c.kind() == "identifier" && ctx.text(c) == name),
        "import_statement" | "import_from_statement" => ctx.text(n).contains(name) || ctx.text(n).contains('*'),
        _ => false,
    }))
}
fn py_binds(ctx: &Ctx<'_>, pat: Node<'_>, name: &str) -> bool {
    py_bindings(ctx, pat, &mut |binding| binding == name)
}
fn py_bindings<'s>(ctx: &'s Ctx<'_>, pat: Node<'_>, accept: &mut impl FnMut(&'s str) -> bool) -> bool {
    match pat.kind() {
        "identifier" => accept(ctx.text(pat)),
        "default_parameter" | "typed_default_parameter" => fld(pat, "name").is_some_and(|n| accept(ctx.text(n))),
        "typed_parameter" => { let ty = fld(pat, "type").map(|t| t.id()); named_kids(pat).into_iter().filter(|c| Some(c.id()) != ty).any(|c| py_bindings(ctx, c, accept)) }
        "as_pattern" => fld(pat, "alias").is_some_and(|a| py_bindings(ctx, a, accept)),
        "as_pattern_target" | "parameters" | "lambda_parameters" | "list_splat_pattern" | "dictionary_splat_pattern" | "pattern_list" | "tuple_pattern" | "list_pattern" => named_kids(pat).into_iter().any(|c| py_bindings(ctx, c, accept)),
        _ => false,
    }
}
fn go_shadowed(ctx: &Ctx<'_>, at: Node<'_>) -> bool {
    let (name, mut child) = (ctx.text(at), at);
    let list_has = |l: Node<'_>| named_kids(l).into_iter().any(|c| c.kind() == "identifier" && ctx.text(c) == name);
    let has_field_name = |n: Node<'_>| { let mut c = n.walk(); n.children_by_field_name("name", &mut c).any(|k| ctx.text(k) == name) };
    let stmt_binds = |s: Node<'_>| match s.kind() {
        "short_var_declaration" => fld(s, "left").is_some_and(list_has),
        "var_declaration" => named_kids(s).into_iter().any(|v| v.kind() == "var_spec" && has_field_name(v)),
        _ => false,
    };
    let params_bind = |fn_n: Node<'_>| ["receiver", "parameters", "result"].into_iter().any(|f| {
        fld(fn_n, f).filter(|l| l.kind() == "parameter_list").is_some_and(|l| named_kids(l).into_iter().any(has_field_name))
    });
    while let Some(p) = child.parent() {
        match p.kind() {
            "ERROR" => return false,
            "block" | "statement_list" if named_kids(p).into_iter().take_while(|s| s.end_byte() <= at.start_byte()).any(stmt_binds) => return true,
            "for_statement" if fld(p, "body") == Some(child) && named_kids(p).into_iter().any(|ch| {
                (ch.kind() == "for_clause" && fld(ch, "initializer").is_some_and(stmt_binds))
                    || (ch.kind() == "range_clause" && ctx.text(ch).contains(":=") && fld(ch, "left").is_some_and(list_has))
            }) => return true,
            "if_statement" if (fld(p, "consequence") == Some(child) || fld(p, "alternative") == Some(child)) && fld(p, "initializer").is_some_and(stmt_binds) => return true,
            "func_literal" if fld(p, "body") == Some(child) && params_bind(p) => return true,
            "function_declaration" | "method_declaration" => return fld(p, "body") == Some(child) && params_bind(p),
            _ => {}
        }
        child = p;
    }
    false
}
// ---- Attribute & AST helpers ----
fn has_rewriting_attr_ancestor(ctx: &Ctx<'_>, node: Node<'_>) -> bool {
    let mut cur = Some(node);
    while let Some(n) = cur {
        if rewrites_node(ctx, n) { return true; }
        cur = n.parent();
    }
    false
}

fn rust_rewrites(attr: &str) -> bool {
    let inner = attr.trim_start_matches('#').trim_start_matches('!').trim_start().trim_start_matches('[');
    let path: String = inner.trim_start().chars().take_while(|c| c.is_alphanumeric() || matches!(c, '_' | ':')).collect();
    !(RUST_TOOL_PREFIXES.iter().any(|p| path.starts_with(p)) || RUST_INERT_ATTRS.contains(&path.as_str()))
}

fn rewrites_node(ctx: &Ctx<'_>, n: Node<'_>) -> bool {
    match ctx.lang {
            AstLang::Rust => rust_attached_attrs(ctx, n).into_iter().any(rust_rewrites),
            AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => named_kids(n).into_iter().any(|c| c.kind() == "decorator") || n.prev_named_sibling().is_some_and(|s| s.kind() == "decorator"),
            AstLang::Python => n.kind() == "decorated_definition" && named_kids(n).into_iter().filter(|c| c.kind() == "decorator").any(|d| !PY_INERT_DECORATORS.contains(&py_decorator_name(ctx, d))),
            AstLang::Java => named_kids(n).into_iter().find(|c| c.kind() == "modifiers").is_some_and(|m| all_kids(m).into_iter().any(|a| java_anno_rewrites(ctx, a))),
            _ => false,
    }
}
fn py_decorator_name<'s>(ctx: &'s Ctx<'s>, dec: Node<'_>) -> &'s str {
    let t = ctx.text(dec).trim().trim_start_matches('@').trim(); t.rsplit('.').next().unwrap_or(t)
}
fn java_anno_rewrites(ctx: &Ctx<'_>, child: Node<'_>) -> bool {
    matches!(child.kind(), "marker_annotation" | "annotation") && !JAVA_INERT_ANNOS.contains(&fld(child, "name").map(|n| ctx.text(n)).unwrap_or("").rsplit('.').next().unwrap_or(""))
}
fn rust_attached_attrs<'s>(ctx: &'s Ctx<'s>, node: Node<'_>) -> Vec<&'s str> {
    let mut found = Vec::new();
    let mut collect_prev = |n: Node<'_>| {
        let mut prev = n.prev_named_sibling();
        while let Some(sib) = prev { match sib.kind() { "attribute_item" => found.push(ctx.text(sib)), "line_comment" | "block_comment" => {} _ => break } prev = sib.prev_named_sibling(); }
    };
    collect_prev(node);
    if let Some(p) = node.parent().filter(|p| p.kind() == "expression_statement") { collect_prev(p); }
    found.extend(all_kids(node).into_iter().filter(|c| matches!(c.kind(), "attribute_item" | "inner_attribute_item")).map(|c| ctx.text(c)));
    found
}
fn rust_plain(node: Node<'_>) -> bool { !node.has_error() && !has_desc(node, &[], |n| matches!(n.kind(), "attribute_item" | "inner_attribute_item")) }
fn fld<'t>(node: Node<'t>, name: &str) -> Option<Node<'t>> { node.child_by_field_name(name) }
fn all_kids(node: Node<'_>) -> Vec<Node<'_>> { let mut c = node.walk(); node.children(&mut c).collect() }
fn named_kids(node: Node<'_>) -> Vec<Node<'_>> { let mut c = node.walk(); node.named_children(&mut c).collect() }
fn prev_code(mut cur: Node<'_>) -> Option<Node<'_>> { while let Some(s) = cur.prev_sibling() { if !(s.is_extra() || matches!(s.kind(), "line_comment" | "block_comment")) { return Some(s); } cur = s; } None }
fn next_code(mut cur: Node<'_>) -> Option<Node<'_>> { while let Some(s) = cur.next_sibling() { if !(s.is_extra() || matches!(s.kind(), "line_comment" | "block_comment")) { return Some(s); } cur = s; } None }
fn has_desc(root: Node<'_>, stop_kinds: &[&str], mut pred: impl FnMut(Node<'_>) -> bool) -> bool {
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if pred(n) { return true; }
        if n.id() != root.id() && stop_kinds.contains(&n.kind()) { continue; }
        stack.extend(all_kids(n));
    }
    false
}
