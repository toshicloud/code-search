//! The per-language tables of [`super::ast`]: which syntax nodes define a symbol, import a name, open a test
//! block or reference a name. Node kinds are the pinned grammars'; TypeScript, TSX and JavaScript share theirs.

use tree_sitter::Node;

use super::ast::{
    AstLang, Ctx, DefHit, ImportEntry, Recv, RefHit, RefOut, base_type_name, last_segment, start_line, unquote,
};
use super::symbols::SymbolKind as K;

#[path = "ast_langs_extra.rs"]
mod extra;
#[cfg(test)]
#[path = "ast_langs_extra_tests.rs"]
mod ast_langs_extra_tests;
#[path = "ast_langs_typeflow.rs"]
mod typeflow;
#[cfg(test)]
#[path = "ast_langs_typeflow_tests.rs"]
mod typeflow_tests;

/// Comments, string, char and regex literals and Rust attributes: never walked, so nothing in them is a reference.
pub(super) fn is_opaque(kind: &str) -> bool {
    kind.contains("comment")
        || kind.contains("string")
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
        )
}

impl DefHit {
    fn new(name: String, kind: K, name_id: Option<usize>) -> Self {
        DefHit {
            name,
            kind,
            name_id,
            scoped: false,
            container: None,
            self_alias: None,
            test_marked: false,
        }
    }

    fn scoped(mut self) -> Self {
        self.scoped = true;
        self
    }

    fn test(mut self, marked: bool) -> Self {
        self.test_marked |= marked;
        self
    }
}

/// A definition named by the node in `field`.
fn named(ctx: &Ctx<'_>, node: Node<'_>, field: &str, kind: K) -> Option<DefHit> {
    let name_node = node.child_by_field_name(field)?;
    let name = unquote(ctx.text(name_node));
    (!name.is_empty()).then(|| DefHit::new(name.to_owned(), kind, Some(name_node.id())))
}

/// The symbol a node defines, if any; `parent` is its parent's kind.
pub(super) fn definition(ctx: &Ctx<'_>, node: Node<'_>, parent: &str) -> Option<DefHit> {
    match ctx.lang {
        AstLang::Rust => rust_def(ctx, node),
        AstLang::Python => python_def(ctx, node),
        AstLang::Go => go_def(ctx, node),
        AstLang::C => c_def(ctx, node, parent),
        AstLang::Java => java_def(ctx, node),
        AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => js_def(ctx, node, parent),
        _ => extra::definition(ctx, node, parent),
    }
}

fn rust_def(ctx: &Ctx<'_>, node: Node<'_>) -> Option<DefHit> {
    Some(match node.kind() {
        "function_item" | "function_signature_item" => {
            named(ctx, node, "name", K::Function)?.test(rust_test_attr(ctx, node))
        }
        "struct_item" | "union_item" => named(ctx, node, "name", K::Struct)?.scoped(),
        "enum_item" => named(ctx, node, "name", K::Enum)?.scoped(),
        "enum_variant" => named(ctx, node, "name", K::Variant)?.test(rust_test_attr(ctx, node)),
        "trait_item" => named(ctx, node, "name", K::Trait)?.scoped(),
        "impl_item" => {
            let name = base_type_name(ctx.field_text(node, "type")?);
            if name.is_empty() {
                return None;
            }
            DefHit::new(name, K::Impl, None).scoped()
        }
        "mod_item" => named(ctx, node, "name", K::Module)?.test(rust_test_attr(ctx, node)),
        "const_item" | "static_item" => named(ctx, node, "name", K::Const)?,
        "type_item" => named(ctx, node, "name", K::Type)?,
        "macro_definition" => named(ctx, node, "name", K::Function)?,
        _ => return None,
    })
}

/// Whether the attributes right above a Rust item mark it test code: `#[test]`, `#[tokio::test]`, `#[cfg(test)]`.
fn rust_test_attr(ctx: &Ctx<'_>, node: Node<'_>) -> bool {
    let mut cur = node.prev_named_sibling();
    while let Some(sibling) = cur {
        match sibling.kind() {
            "attribute_item" => {
                let inner = ctx.text(sibling).trim_start_matches("#[").trim_end_matches(']').trim();
                let path = inner.split(['(', ' ', '=']).next().unwrap_or("");
                let cfg_test = path == "cfg" && inner.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| w == "test");
                if path == "test" || path.ends_with("::test") || cfg_test {
                    return true;
                }
            }
            "line_comment" | "block_comment" => {}
            _ => return false,
        }
        cur = sibling.prev_named_sibling();
    }
    false
}

fn is_js_fn(node: Node<'_>) -> bool {
    matches!(node.kind(), "arrow_function" | "function_expression" | "function" | "generator_function")
}

fn js_def(ctx: &Ctx<'_>, node: Node<'_>, parent: &str) -> Option<DefHit> {
    Some(match node.kind() {
        "function_declaration" | "generator_function_declaration" | "function_signature" => {
            named(ctx, node, "name", K::Function)?
        }
        "method_definition" | "method_signature" | "abstract_method_signature" => {
            named(ctx, node, "name", K::Function)?
        }
        "class_declaration" | "abstract_class_declaration" => named(ctx, node, "name", K::Class)?.scoped(),
        "interface_declaration" => named(ctx, node, "name", K::Interface)?.scoped(),
        "type_alias_declaration" => named(ctx, node, "name", K::Type)?,
        "enum_declaration" => named(ctx, node, "name", K::Enum)?.scoped(),
        // Enum members: `A = 1` and a bare `B`, only directly inside an enum's body, never an object's keys.
        "enum_assignment" if parent == "enum_body" => {
            let computed = node.child_by_field_name("name").is_none_or(|n| n.kind() == "computed_property_name");
            if computed {
                return None;
            }
            named(ctx, node, "name", K::Variant)?
        }
        "property_identifier" if parent == "enum_body" => {
            DefHit::new(ctx.text(node).to_owned(), K::Variant, Some(node.id()))
        }
        "internal_module" | "module" => named(ctx, node, "name", K::Module)?,
        "variable_declarator" => {
            let is_ident = node.child_by_field_name("name").is_some_and(|n| n.kind() == "identifier");
            if !is_ident || !is_js_fn(node.child_by_field_name("value")?) {
                return None;
            }
            named(ctx, node, "name", K::Function)?
        }
        "public_field_definition" | "field_definition" => {
            if !is_js_fn(node.child_by_field_name("value")?) {
                return None;
            }
            named(ctx, node, "name", K::Function).or_else(|| named(ctx, node, "property", K::Function))?
        }
        _ => return None,
    })
}

fn python_def(ctx: &Ctx<'_>, node: Node<'_>) -> Option<DefHit> {
    Some(match node.kind() {
        "function_definition" => {
            let def = named(ctx, node, "name", K::Function)?;
            let marked = def.name.starts_with("test");
            def.test(marked)
        }
        "class_definition" => {
            let def = named(ctx, node, "name", K::Class)?.scoped();
            let marked = def.name.starts_with("Test");
            def.test(marked)
        }
        _ => return None,
    })
}

fn go_def(ctx: &Ctx<'_>, node: Node<'_>) -> Option<DefHit> {
    Some(match node.kind() {
        "function_declaration" => named(ctx, node, "name", K::Function)?,
        "method_declaration" => {
            let mut def = named(ctx, node, "name", K::Function)?;
            let receiver = node.child_by_field_name("receiver")?;
            let mut cursor = receiver.walk();
            let param = receiver.named_children(&mut cursor).find(|n| n.kind() == "parameter_declaration");
            if let Some(param) = param {
                let ty = base_type_name(ctx.field_text(param, "type").unwrap_or(""));
                if !ty.is_empty() {
                    if let Some(var) = ctx.field_text(param, "name") {
                        def.self_alias = Some((var.to_owned(), ty.clone()));
                    }
                    def.container = Some(ty);
                }
            }
            def
        }
        "type_spec" | "type_alias" => match node.child_by_field_name("type").map(|t| t.kind()) {
            Some("struct_type") => named(ctx, node, "name", K::Struct)?.scoped(),
            Some("interface_type") => named(ctx, node, "name", K::Interface)?.scoped(),
            _ => named(ctx, node, "name", K::Type)?,
        },
        _ => return None,
    })
}

/// The identifier a C declarator names, through pointer, array, function and parenthesized declarators.
fn c_declared(node: Node<'_>) -> Option<(Node<'_>, bool)> {
    let mut cur = node;
    let mut is_fn = false;
    for _ in 0..16 {
        match cur.kind() {
            "identifier" | "type_identifier" | "field_identifier" => return Some((cur, is_fn)),
            "parenthesized_declarator" => cur = cur.named_child(0)?,
            kind => {
                is_fn |= kind == "function_declarator";
                cur = cur.child_by_field_name("declarator")?;
            }
        }
    }
    None
}

fn c_def(ctx: &Ctx<'_>, node: Node<'_>, parent: &str) -> Option<DefHit> {
    let declared = |want_fn: bool| -> Option<DefHit> {
        let (name, is_fn) = c_declared(node.child_by_field_name("declarator")?)?;
        if want_fn && !is_fn {
            return None;
        }
        let kind = if want_fn { K::Function } else { K::Type };
        Some(DefHit::new(ctx.text(name).to_owned(), kind, Some(name.id())))
    };
    let has_body = node.child_by_field_name("body").is_some();
    Some(match node.kind() {
        "function_definition" => {
            let def = declared(true)?;
            let marked = def.name.starts_with("test_");
            def.test(marked)
        }
        "declaration"
            if ctx.header
                && matches!(parent, "translation_unit" | "preproc_ifdef" | "preproc_if" | "preproc_else" | "preproc_elif") =>
        {
            declared(true)?
        }
        "struct_specifier" | "union_specifier" if has_body => named(ctx, node, "name", K::Struct)?.scoped(),
        "enum_specifier" if has_body => named(ctx, node, "name", K::Enum)?,
        "type_definition" => declared(false)?,
        "preproc_function_def" => named(ctx, node, "name", K::Function)?,
        "preproc_def" if node.child_by_field_name("value").is_some() => named(ctx, node, "name", K::Const)?,
        _ => return None,
    })
}

fn java_def(ctx: &Ctx<'_>, node: Node<'_>) -> Option<DefHit> {
    Some(match node.kind() {
        "class_declaration" | "record_declaration" => named(ctx, node, "name", K::Class)?.scoped(),
        "interface_declaration" | "annotation_type_declaration" => named(ctx, node, "name", K::Interface)?.scoped(),
        "enum_declaration" => named(ctx, node, "name", K::Enum)?.scoped(),
        "enum_constant" => named(ctx, node, "name", K::Variant)?,
        "method_declaration" | "constructor_declaration" => {
            named(ctx, node, "name", K::Function)?.test(java_test_annotation(ctx, node))
        }
        _ => return None,
    })
}

/// Whether a Java method carries `@Test` or another `…Test` annotation (`@ParameterizedTest`).
fn java_test_annotation(ctx: &Ctx<'_>, node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let Some(modifiers) = node.named_children(&mut cursor).find(|n| n.kind() == "modifiers") else {
        return false;
    };
    let mut cursor = modifiers.walk();
    modifiers.named_children(&mut cursor).any(|m| {
        matches!(m.kind(), "marker_annotation" | "annotation")
            && ctx.field_text(m, "name").is_some_and(|n| last_segment(n).ends_with("Test"))
    })
}

/// A JS/TS `describe(…)`, `it(…)` or `test(…)` call (or `it.only(…)`), whose body is test code.
pub(super) fn is_test_block(ctx: &Ctx<'_>, node: Node<'_>) -> bool {
    if !ctx.lang.is_js_family() || node.kind() != "call_expression" {
        return false;
    }
    let Some(function) = node.child_by_field_name("function") else {
        return false;
    };
    let callee = match function.kind() {
        "member_expression" => function.child_by_field_name("object"),
        _ => Some(function),
    };
    callee.is_some_and(|c| c.kind() == "identifier" && matches!(ctx.text(c), "describe" | "it" | "test" | "suite"))
}

fn entry(out: &mut Vec<ImportEntry>, local: &str, imported: &str, module: &str) {
    if local.is_empty() {
        return;
    }
    out.push(ImportEntry {
        local_name: local.to_owned(),
        imported_name: imported.to_owned(),
        module_path: module.to_owned(),
        is_reexport: false,
        line: 0,
    });
}

/// The names an import node brings in, or `None` when the node imports nothing.
pub(super) fn imports(ctx: &Ctx<'_>, node: Node<'_>) -> Option<Vec<ImportEntry>> {
    let mut out = Vec::new();
    let mut is_reexport = false;
    match (ctx.lang, node.kind()) {
        (AstLang::Rust, "use_declaration") => {
            if let Some(arg) = node.child_by_field_name("argument") {
                rust_use(ctx, arg, "", &mut out, 0);
            }
            let mut cursor = node.walk();
            is_reexport = node.named_children(&mut cursor).any(|c| c.kind() == "visibility_modifier");
        }
        (lang, "import_statement") if lang.is_js_family() => js_import(ctx, node, &mut out),
        (lang, "export_statement") if lang.is_js_family() && node.child_by_field_name("source").is_some() => {
            js_reexport(ctx, node, &mut out);
            is_reexport = true;
        }
        (AstLang::Python, "import_statement" | "import_from_statement") => py_import(ctx, node, &mut out),
        (AstLang::Go, "import_declaration") => go_import(ctx, node, &mut out, 0),
        (AstLang::Java, "import_declaration") => java_import(ctx, node, &mut out),
        (AstLang::C | AstLang::Cpp, "preproc_include") => {
            if let Some(path) = ctx.field_text(node, "path").map(unquote) {
                let file = path.rsplit('/').next().unwrap_or(path);
                entry(&mut out, file.split('.').next().unwrap_or(file), file, path);
            }
        }
        _ => extra::imports(ctx, node, &mut out)?,
    }
    for import in &mut out {
        import.is_reexport = is_reexport;
        import.line = start_line(node);
    }
    Some(out)
}

fn join(prefix: &str, path: &str) -> String {
    match (prefix.is_empty(), path.is_empty()) {
        (true, _) => path.to_owned(),
        (_, true) => prefix.to_owned(),
        _ => format!("{prefix}::{path}"),
    }
}

fn rust_use(ctx: &Ctx<'_>, node: Node<'_>, prefix: &str, out: &mut Vec<ImportEntry>, depth: usize) {
    if depth > 32 {
        return;
    }
    let leaf = |out: &mut Vec<ImportEntry>, module: &str, name: &str, alias: Option<&str>| {
        let (module, name) = match name {
            "self" => module.rsplit_once("::").unwrap_or(("", module)),
            _ => (module, name),
        };
        entry(out, alias.unwrap_or(name), name, module);
    };
    match node.kind() {
        "scoped_identifier" => {
            let module = join(prefix, ctx.field_text(node, "path").unwrap_or(""));
            leaf(out, &module, ctx.field_text(node, "name").unwrap_or(""), None);
        }
        "use_as_clause" => {
            let Some(path) = node.child_by_field_name("path") else {
                return;
            };
            let alias = ctx.field_text(node, "alias");
            if path.kind() == "scoped_identifier" {
                let module = join(prefix, ctx.field_text(path, "path").unwrap_or(""));
                leaf(out, &module, ctx.field_text(path, "name").unwrap_or(""), alias);
            } else {
                leaf(out, prefix, ctx.text(path), alias);
            }
        }
        "scoped_use_list" => {
            let module = join(prefix, ctx.field_text(node, "path").unwrap_or(""));
            if let Some(list) = node.child_by_field_name("list") {
                rust_use(ctx, list, &module, out, depth + 1);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                rust_use(ctx, child, prefix, out, depth + 1);
            }
        }
        "use_wildcard" => {
            let text = ctx.text(node);
            let module = text.strip_suffix('*').unwrap_or(text).trim_end_matches("::");
            entry(out, "*", "*", &join(prefix, module));
        }
        "identifier" | "crate" | "self" | "super" => leaf(out, prefix, ctx.text(node), None),
        _ => {}
    }
}

fn js_import(ctx: &Ctx<'_>, node: Node<'_>, out: &mut Vec<ImportEntry>) {
    let module = ctx.field_text(node, "source").map(unquote).unwrap_or("");
    let mut cursor = node.walk();
    let Some(clause) = node.named_children(&mut cursor).find(|n| n.kind() == "import_clause") else {
        return;
    };
    let mut cursor = clause.walk();
    for part in clause.named_children(&mut cursor) {
        let mut inner = part.walk();
        match part.kind() {
            "identifier" => entry(out, ctx.text(part), "default", module),
            "namespace_import" => {
                if let Some(id) = part.named_children(&mut inner).find(|n| n.kind() == "identifier") {
                    entry(out, ctx.text(id), "*", module);
                }
            }
            "named_imports" => {
                for spec in part.named_children(&mut inner).filter(|n| n.kind() == "import_specifier") {
                    let name = ctx.field_text(spec, "name").map(unquote).unwrap_or("");
                    entry(out, ctx.field_text(spec, "alias").unwrap_or(name), name, module);
                }
            }
            _ => {}
        }
    }
}

fn js_reexport(ctx: &Ctx<'_>, node: Node<'_>, out: &mut Vec<ImportEntry>) {
    let Some(module) = ctx.field_text(node, "source").map(unquote).filter(|m| !m.is_empty()) else {
        return;
    };
    let mut cursor = node.walk();
    if let Some(ns) = node.named_children(&mut cursor).find(|n| n.kind() == "namespace_export") {
        let mut inner = ns.walk();
        if let Some(id) = ns.named_children(&mut inner).find(|n| matches!(n.kind(), "identifier" | "string")) {
            entry(out, unquote(ctx.text(id)), "*", module);
        }
        return;
    }
    let mut cursor = node.walk();
    if node.children(&mut cursor).any(|c| c.kind() == "*") {
        entry(out, "*", "*", module);
        return;
    }
    let mut cursor = node.walk();
    for clause in node.named_children(&mut cursor).filter(|n| n.kind() == "export_clause") {
        let mut inner = clause.walk();
        for spec in clause.named_children(&mut inner).filter(|n| n.kind() == "export_specifier") {
            let name = ctx.field_text(spec, "name").map(unquote).unwrap_or("");
            let alias = ctx.field_text(spec, "alias").map(unquote).unwrap_or(name);
            entry(out, alias, name, module);
        }
    }
}

fn py_import(ctx: &Ctx<'_>, node: Node<'_>, out: &mut Vec<ImportEntry>) {
    let module = ctx.field_text(node, "module_name");
    let mut cursor = node.walk();
    if !cursor.goto_first_child() {
        return;
    }
    loop {
        let child = cursor.node();
        match (cursor.field_name(), child.kind()) {
            (Some("name"), "dotted_name") => {
                let full = ctx.text(child);
                match module {
                    Some(m) => entry(out, last_segment(full), full, m),
                    None => entry(out, full.split('.').next().unwrap_or(full), full, full),
                }
            }
            (Some("name"), "aliased_import") => {
                let full = ctx.field_text(child, "name").unwrap_or("");
                entry(out, ctx.field_text(child, "alias").unwrap_or(full), full, module.unwrap_or(full));
            }
            (_, "wildcard_import") => entry(out, "*", "*", module.unwrap_or("")),
            _ => {}
        }
        if !cursor.goto_next_sibling() {
            break;
        }
    }
}

fn go_import(ctx: &Ctx<'_>, node: Node<'_>, out: &mut Vec<ImportEntry>, depth: usize) {
    if depth > 4 {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "import_spec" => {
                let path = ctx.field_text(child, "path").map(unquote).unwrap_or("");
                let package = path.rsplit('/').next().unwrap_or(path);
                entry(out, ctx.field_text(child, "name").unwrap_or(package), package, path);
            }
            "import_spec_list" => go_import(ctx, child, out, depth + 1),
            _ => {}
        }
    }
}

fn java_import(ctx: &Ctx<'_>, node: Node<'_>, out: &mut Vec<ImportEntry>) {
    let mut cursor = node.walk();
    let (mut path, mut wildcard) = ("", false);
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "scoped_identifier" | "identifier" => path = ctx.text(child),
            "asterisk" => wildcard = true,
            _ => {}
        }
    }
    if wildcard {
        entry(out, "*", "*", path);
    } else {
        let (module, name) = path.rsplit_once('.').unwrap_or(("", path));
        entry(out, name, name, module);
    }
}

/// The references a node makes, with `parent` its parent's kind and `field` its field in the parent.
pub(super) fn references(ctx: &Ctx<'_>, node: Node<'_>, parent: &str, field: Option<&str>) -> RefOut {
    let mut out = RefOut::default();
    let child = |name: &str| node.child_by_field_name(name);
    match (ctx.lang, node.kind()) {
        (AstLang::Cpp | AstLang::CSharp | AstLang::Php | AstLang::Ruby | AstLang::Kotlin | AstLang::Swift, _) => {
            extra::references(ctx, node, parent, field, &mut out);
        }
        (AstLang::Rust | AstLang::Go | AstLang::C, "call_expression") => {
            let mut function = child("function");
            if let Some(f) = function.filter(|f| f.kind() == "generic_function") {
                function = f.child_by_field_name("function");
            }
            if let Some(f) = function {
                callee_hit(ctx, f, true, &mut out);
            }
        }
        (lang, "call_expression") if lang.is_js_family() => {
            if let Some(f) = child("function") {
                callee_hit(ctx, f, true, &mut out);
            }
        }
        (lang, "new_expression") if lang.is_js_family() => {
            if let Some(f) = child("constructor") {
                callee_hit(ctx, f, true, &mut out);
            }
        }
        (lang, "jsx_opening_element" | "jsx_self_closing_element") if lang.is_js_family() => {
            if let Some(f) = child("name").filter(|n| ctx.text(*n).starts_with(|c: char| c.is_uppercase())) {
                callee_hit(ctx, f, true, &mut out);
            }
        }
        (_, "extends_clause") => {
            if let Some(v) = child("value") {
                callee_hit(ctx, v, false, &mut out);
                mark_implements(node.parent().and_then(|heritage| heritage.parent()), &mut out);
            }
        }
        (AstLang::JavaScript, "class_heritage") => {
            if let Some(v) = node.named_child(0) {
                callee_hit(ctx, v, false, &mut out);
                mark_implements(node.parent(), &mut out);
            }
        }
        (AstLang::Rust, "impl_item") => {
            // `impl !Send for Foo` says Foo does not implement it.
            let mut cursor = node.walk();
            if !node.children(&mut cursor).any(|c| c.kind() == "!") {
                supertype_hits(ctx, child("trait"), node, &mut out);
            }
        }
        (AstLang::Rust, "trait_item") => supertype_hits(ctx, rust_supertraits(ctx, node), node, &mut out),
        (lang, "implements_clause" | "extends_type_clause") if lang.is_js_family() => {
            let owner = match node.kind() {
                "implements_clause" => node.parent().and_then(|heritage| heritage.parent()),
                _ => node.parent(),
            };
            let mut cursor = node.walk();
            supertype_hits(ctx, node.named_children(&mut cursor), owner.unwrap_or(node), &mut out);
        }
        (AstLang::Java, "superclass") => {
            supertype_hits(ctx, node.named_child(0), node.parent().unwrap_or(node), &mut out);
        }
        (AstLang::Java, "super_interfaces" | "extends_interfaces") => {
            if let Some(list) = node.named_child(0) {
                let mut cursor = list.walk();
                supertype_hits(ctx, list.named_children(&mut cursor), node.parent().unwrap_or(node), &mut out);
            }
        }
        (AstLang::Python, "call") => {
            if let Some(f) = child("function") {
                callee_hit(ctx, f, true, &mut out);
            }
        }
        (AstLang::Python, "argument_list") if field == Some("superclasses") => {
            let mut cursor = node.walk();
            for base in node.named_children(&mut cursor) {
                callee_hit(ctx, base, false, &mut out);
            }
            mark_implements(node.parent(), &mut out);
        }
        (AstLang::Java, "method_invocation") => {
            if let Some(name) = child("name") {
                hit(ctx, name, recv(ctx, child("object")), true, &mut out);
            }
        }
        (AstLang::Rust, "struct_expression") | (AstLang::Go, "composite_literal") | (AstLang::Java, "object_creation_expression") => {
            if let Some(t) = child("name").or_else(|| child("type")) {
                type_hit(ctx, t, true, &mut out, 0);
                if !out.hits.is_empty() {
                    out.skip.push(generic_base(t).id());
                }
            }
        }
        (_, "type_identifier") => {
            if !matches!(
                parent,
                "type_parameters" | "type_parameter" | "constrained_type_parameter" | "type_parameter_declaration"
            ) {
                hit(ctx, node, Recv::None, false, &mut out);
            }
        }
        (_, "scoped_type_identifier" | "qualified_type" | "nested_type_identifier") => {
            type_hit(ctx, node, false, &mut out, 0);
            out.descend = false;
        }
        (AstLang::Rust, "scoped_identifier") if is_variant_path(ctx, node, parent) => {
            callee_hit(ctx, node, false, &mut out);
        }
        (AstLang::Rust, "token_tree") => rust_macro_calls(ctx, node, &mut out),
        _ => {}
    }
    typeflow::references(ctx, node, parent, field, &mut out);
    out
}

/// The type a generic one applies, or the type itself: only its name is consumed by a hit, its arguments are still
/// usages.
fn generic_base(node: Node<'_>) -> Node<'_> {
    match node.kind() {
        "generic_type" | "generic_type_with_turbofish" => {
            node.child_by_field_name("type").or_else(|| node.named_child(0)).unwrap_or(node)
        }
        _ => node,
    }
}

/// Marks every hit as a supertype `owner` declares. A class expression has no name, so what encloses it is not the
/// type that does the implementing, and its bases stay plain references.
fn mark_implements(owner: Option<Node<'_>>, out: &mut RefOut) {
    let declares = owner.is_some_and(|n| n.kind() == "impl_item" || n.child_by_field_name("name").is_some() && n.kind() != "class");
    for hit in &mut out.hits {
        hit.implements = declares;
    }
}

/// The bounds a Rust trait puts on itself, as `trait Child: Parent` or `trait Child where Self: Parent`. Lifetimes and
/// `?Sized` among them name no type, so [`type_hit`] passes them by.
fn rust_supertraits<'t>(ctx: &Ctx<'_>, node: Node<'t>) -> Vec<Node<'t>> {
    let mut lists: Vec<Node<'t>> = node.child_by_field_name("bounds").into_iter().collect();
    let mut cursor = node.walk();
    for clause in node.named_children(&mut cursor).filter(|n| n.kind() == "where_clause") {
        let mut cursor = clause.walk();
        let on_self = clause.named_children(&mut cursor).filter(|p| ctx.field_text(*p, "left") == Some("Self"));
        lists.extend(on_self.filter_map(|p| p.child_by_field_name("bounds")));
    }
    let mut bounds = Vec::new();
    for list in lists {
        let mut cursor = list.walk();
        bounds.extend(list.named_children(&mut cursor).filter_map(|bound| match bound.kind() {
            "higher_ranked_trait_bound" => bound.child_by_field_name("type"),
            _ => Some(bound),
        }));
    }
    bounds
}

/// Each of `types` as a supertype `owner` declares, its name consumed. No name is too short or too common to be one:
/// where a type may only be guessed at, [`typeflow`] leaves such names out, but here it is declared.
fn supertype_hits<'t>(ctx: &Ctx<'_>, types: impl IntoIterator<Item = Node<'t>>, owner: Node<'t>, out: &mut RefOut) {
    for node in types {
        let before = out.hits.len();
        type_hit(ctx, node, false, out, 0);
        if out.hits.len() > before {
            out.skip.push(generic_base(node).id());
        }
    }
    mark_implements(Some(owner), out);
}

/// A Rust value or pattern path such as `Enum::Variant`: a capitalized name below a capitalized type. A callee is
/// read by its call, and a longer path's inner segments name no value.
fn is_variant_path(ctx: &Ctx<'_>, node: Node<'_>, parent: &str) -> bool {
    if matches!(parent, "call_expression" | "generic_function" | "scoped_identifier" | "scoped_type_identifier") {
        return false;
    }
    let capitalized = |text: &str| last_segment(text).starts_with(|c: char| c.is_uppercase());
    ctx.field_text(node, "name").is_some_and(capitalized) && ctx.field_text(node, "path").is_some_and(capitalized)
}

fn hit(ctx: &Ctx<'_>, name: Node<'_>, receiver: Recv, is_call: bool, out: &mut RefOut) {
    let target = ctx.text(name);
    if !target.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '$') {
        return;
    }
    out.hits.push(RefHit {
        target: target.to_owned(),
        receiver,
        line: start_line(name),
        is_call,
        implements: false,
    });
}

/// A call's callee or an instantiated or extended name: a bare name, or a member, path or attribute access.
fn callee_hit(ctx: &Ctx<'_>, callee: Node<'_>, is_call: bool, out: &mut RefOut) {
    let (name, object) = match callee.kind() {
        "identifier" | "type_identifier" => (Some(callee), None),
        "scoped_identifier" => (callee.child_by_field_name("name"), callee.child_by_field_name("path")),
        "field_expression" if callee.child_by_field_name("value").is_some() => {
            (callee.child_by_field_name("field"), callee.child_by_field_name("value"))
        }
        "field_expression" => (callee.child_by_field_name("field"), callee.child_by_field_name("argument")),
        "member_expression" => (callee.child_by_field_name("property"), callee.child_by_field_name("object")),
        "attribute" => (callee.child_by_field_name("attribute"), callee.child_by_field_name("object")),
        "selector_expression" => (callee.child_by_field_name("field"), callee.child_by_field_name("operand")),
        _ => (None, None),
    };
    if let Some(name) = name {
        hit(ctx, name, recv(ctx, object), is_call, out);
    }
    if callee.kind() == "scoped_identifier" {
        path_type_hit(ctx, object, out);
    }
}

/// The type a path qualifies with, as a non-call reference: `Mode` in `Mode::parse` or `crate::rules::Mode::Normal`.
fn path_type_hit(ctx: &Ctx<'_>, path: Option<Node<'_>>, out: &mut RefOut) {
    let name = match path {
        Some(node) if node.kind() == "identifier" => Some(node),
        Some(node) if node.kind() == "scoped_identifier" => node.child_by_field_name("name"),
        _ => None,
    };
    if let Some(name) = name {
        let text = ctx.text(name);
        if typeflow::is_type_name(ctx.lang, text) && text.starts_with(|c: char| c.is_ascii_uppercase()) {
            hit(ctx, name, Recv::None, false, out);
        }
    }
}

/// A type as written, through generics and qualifiers: `Vec<T>` → `Vec`, `pkg.Foo` → `Foo` with receiver `pkg`.
fn type_hit(ctx: &Ctx<'_>, node: Node<'_>, is_call: bool, out: &mut RefOut, depth: usize) {
    match node.kind() {
        "type_identifier" | "identifier" => hit(ctx, node, Recv::None, is_call, out),
        "generic_type" | "generic_type_with_turbofish" if depth < 4 => {
            if let Some(inner) = node.child_by_field_name("type").or_else(|| node.named_child(0)) {
                type_hit(ctx, inner, is_call, out, depth + 1);
            }
        }
        "scoped_type_identifier" | "scoped_identifier" | "qualified_type" | "nested_type_identifier" => {
            let count = node.named_child_count();
            let name = node
                .child_by_field_name("name")
                .or_else(|| count.checked_sub(1).and_then(|i| node.named_child(i as u32)));
            let qualifier = ["path", "package", "module"]
                .iter()
                .find_map(|f| node.child_by_field_name(f))
                .or_else(|| (count > 1).then(|| node.named_child(0)).flatten());
            if let Some(name) = name {
                hit(ctx, name, recv(ctx, qualifier), is_call, out);
            }
        }
        _ => {}
    }
}

/// A static receiver hint for an object or path qualifier.
fn recv(ctx: &Ctx<'_>, node: Option<Node<'_>>) -> Recv {
    let Some(node) = node else {
        return Recv::None;
    };
    let last = |field: &str| node.child_by_field_name(field).map(|n| ctx.text(n));
    let name = match node.kind() {
        "self" | "this" => return Recv::SelfRef,
        "identifier" | "type_identifier" | "package_identifier" | "field_identifier" | "property_identifier" => {
            Some(ctx.text(node))
        }
        "scoped_identifier" | "scoped_type_identifier" | "generic_type" => {
            return name_recv(base_type_name(ctx.text(node)));
        }
        "field_expression" | "selector_expression" | "field_access" => last("field"),
        "member_expression" => last("property"),
        "attribute" => last("attribute"),
        _ => None,
    };
    name.map_or(Recv::None, |n| name_recv(n.to_owned()))
}

fn name_recv(name: String) -> Recv {
    match name.as_str() {
        "" => Recv::None,
        "self" | "Self" | "cls" | "this" => Recv::SelfRef,
        _ => Recv::Name(name),
    }
}

/// Calls inside a Rust macro's token tree (`assert_eq!(parse(x), …)`), which the grammar keeps as tokens: an
/// identifier followed by a parenthesized token tree, qualified by a preceding `Path::` or `obj.`.
fn rust_macro_calls(ctx: &Ctx<'_>, node: Node<'_>, out: &mut RefOut) {
    let mut cursor = node.walk();
    let kids: Vec<Node<'_>> = node.children(&mut cursor).collect();
    for (i, kid) in kids.iter().enumerate() {
        let next_is_args = kids
            .get(i + 1)
            .is_some_and(|n| n.kind() == "token_tree" && ctx.text(*n).starts_with('('));
        if kid.kind() != "identifier" || !next_is_args {
            continue;
        }
        let prev = i.checked_sub(1).map(|j| kids[j]);
        if prev.is_some_and(|p| ctx.text(p) == "fn") {
            continue;
        }
        let receiver = match prev.map(|p| p.kind()) {
            Some("::" | ".") => recv(ctx, i.checked_sub(2).map(|j| kids[j])),
            _ => Recv::None,
        };
        hit(ctx, *kid, receiver, true, out);
    }
}
