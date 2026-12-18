//! Definitions and imports for the additional grammars.
use super::{AstLang, Ctx, DefHit, ImportEntry, K, Node, Recv, RefOut, entry, hit, name_recv, named, unquote};

#[path = "ast_langs_extra/refs.rs"]
mod refs;
pub(super) use refs::references;

fn child<'t>(node: Node<'t>, kind: &str) -> Option<Node<'t>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).find(|n| n.kind() == kind)
}

fn first(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).find(|n| !n.is_extra())
}

fn last(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).filter(|n| !n.is_extra()).last()
}

fn symbol(ctx: &Ctx<'_>, name: Node<'_>, kind: K) -> Option<DefHit> {
    let text = ctx.text(name);
    (!text.is_empty()).then(|| DefHit::new(text.to_owned(), kind, Some(name.id())))
}

pub(super) fn definition(ctx: &Ctx<'_>, node: Node<'_>, parent: &str) -> Option<DefHit> {
    use AstLang::*;
    let kind = match (ctx.lang, node.kind()) {
        (Cpp, "function_definition" | "type_definition") => return cpp_declaration(ctx, node),
        (Cpp, "declaration" | "field_declaration") if ctx.header => return cpp_declaration(ctx, node),
        (Cpp, "alias_declaration") | (Swift, "typealias_declaration") => return named(ctx, node, "name", K::Type),
        // Elaborated type uses (e.g. `struct Point *p`) are references, not new symbols.
        (Cpp, "class_specifier" | "struct_specifier" | "enum_specifier")
            if node.child_by_field_name("body").is_none()
                && !matches!(
                    parent,
                    "translation_unit" | "declaration_list" | "field_declaration_list"
                ) =>
        {
            return None;
        }
        (Cpp, "class_specifier") => K::Class,
        (Cpp, "struct_specifier") => K::Struct,
        (Cpp, "enum_specifier") => K::Enum,
        (Cpp | Php, "namespace_definition")
        | (CSharp, "namespace_declaration" | "file_scoped_namespace_declaration") => {
            // Qualified lookups compare the last qualifier with the enclosing symbol's short name.
            let name = node.child_by_field_name("name")?;
            let mut segment = name;
            while matches!(
                segment.kind(),
                "namespace_name" | "nested_namespace_specifier" | "qualified_name" | "alias_qualified_name"
            ) {
                segment = last(segment)?;
            }
            let mut def = symbol(ctx, segment, K::Module)?.scoped();
            def.name_id = Some(name.id());
            return Some(def);
        }
        (CSharp, "record_declaration") => K::Class,
        (CSharp, "struct_declaration") => K::Struct,
        (CSharp, "property_declaration") => return named(ctx, node, "name", K::Const),
        (CSharp | Php, "class_declaration") => K::Class,
        (CSharp | Php, "interface_declaration") | (Swift, "protocol_declaration") => K::Interface,
        (CSharp | Php, "enum_declaration") => K::Enum,
        (Php, "trait_declaration") => K::Trait,
        (Ruby, "class" | "module") => {
            let kind = if node.kind() == "module" { K::Module } else { K::Class };
            let name = node.child_by_field_name("name")?;
            if name.kind() == "scope_resolution" {
                let mut def = named(ctx, name, "name", kind)?.scoped();
                def.container = ctx.field_text(name, "scope").map(str::to_owned);
                def.name_id = Some(name.id());
                return Some(def);
            }
            kind
        }
        (Kotlin, "class_declaration") => kotlin_class(node),
        (Kotlin, "object_declaration") => K::Class,
        (Kotlin, "type_alias") => return named(ctx, node, "type", K::Type),
        (Kotlin, "property_declaration") if matches!(parent, "source_file" | "class_body" | "enum_class_body") => {
            return symbol(
                ctx,
                child(child(node, "variable_declaration")?, "identifier")?,
                K::Const,
            );
        }
        (Swift, "class_declaration") => match ctx.field_text(node, "declaration_kind")? {
            "struct" => K::Struct,
            "enum" => K::Enum,
            "extension" => K::Impl,
            _ => K::Class, // class or actor
        },
        (CSharp, "constructor_declaration")
        | (CSharp | Php, "method_declaration")
        | (Php, "function_definition")
        | (Ruby, "method" | "singleton_method")
        | (Kotlin | Swift, "function_declaration")
        | (Swift, "protocol_function_declaration" | "init_declaration") => {
            return named(ctx, node, "name", K::Function);
        }
        _ => return None,
    };
    Some(named(ctx, node, "name", kind)?.scoped())
}

fn kotlin_class(node: Node<'_>) -> K {
    let mut cursor = node.walk();
    for token in node.children(&mut cursor) {
        match token.kind() {
            "interface" => return K::Interface,
            "enum" => return K::Enum,
            "modifiers" => {
                let mut mods = token.walk();
                if token
                    .children(&mut mods)
                    .any(|m| m.kind() == "class_modifier" && m.child(0).is_some_and(|k| k.kind() == "enum"))
                {
                    return K::Enum;
                }
            }
            _ => {}
        }
    }
    K::Class
}

// C++ can qualify the declarator of an out-of-line method, even inside a pointer declarator.
fn cpp_declaration(ctx: &Ctx<'_>, node: Node<'_>) -> Option<DefHit> {
    let mut name = node.child_by_field_name("declarator")?;
    let mut container = None;
    let mut function = false;
    for _ in 0..32 {
        match name.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "destructor_name" | "operator_name" => {
                let kind = if node.kind() == "type_definition" {
                    K::Type
                } else if function {
                    K::Function
                } else {
                    return None;
                };
                let mut def = symbol(ctx, name, kind)?;
                def.container = container;
                return Some(def);
            }
            "qualified_identifier" => {
                container = ctx.field_text(name, "scope").map(str::to_owned);
                name = name.child_by_field_name("name")?;
            }
            "parenthesized_declarator" | "reference_declarator" => name = first(name)?,
            "template_function" | "template_method" => name = name.child_by_field_name("name")?,
            _ => {
                function |= name.kind() == "function_declarator";
                name = name.child_by_field_name("declarator")?;
            }
        }
    }
    None
}

pub(super) fn imports(ctx: &Ctx<'_>, node: Node<'_>, out: &mut Vec<ImportEntry>) -> Option<()> {
    use AstLang::*;
    match (ctx.lang, node.kind()) {
        (CSharp, "using_directive") => dotted(out, ctx.text(last(node)?), ctx.field_text(node, "name")),
        (Kotlin, "import") => {
            let path = child(node, "qualified_identifier")?;
            let alias = child(node, "identifier").map(|n| ctx.text(n));
            if ctx.text(node).trim_end().ends_with(".*") {
                entry(out, "*", "*", ctx.text(path));
            } else {
                dotted(out, ctx.text(path), alias);
            }
        }
        (Swift, "import_declaration") => dotted(out, ctx.text(child(node, "identifier")?), None),
        (Php, "namespace_use_declaration") => php_use(ctx, node, out),
        (Php, "include_expression" | "require_expression" | "include_once_expression" | "require_once_expression") => {
            let mut path = first(node)?;
            if path.kind() == "parenthesized_expression" {
                path = first(path)?;
            }
            path_import(ctx, path, out)?;
        }
        (Ruby, "call")
            if node.child_by_field_name("receiver").is_none()
                && matches!(ctx.field_text(node, "method"), Some("require" | "require_relative")) =>
        {
            path_import(ctx, first(node.child_by_field_name("arguments")?)?, out)?;
        }
        _ => return None,
    }
    Some(())
}

fn dotted(out: &mut Vec<ImportEntry>, path: &str, alias: Option<&str>) {
    let name = path.rsplit('.').next().unwrap_or(path);
    entry(out, alias.unwrap_or(name), name, path);
}

fn path_import(ctx: &Ctx<'_>, path: Node<'_>, out: &mut Vec<ImportEntry>) -> Option<()> {
    if !matches!(path.kind(), "string" | "encapsed_string") {
        return None;
    }
    let path = unquote(ctx.text(path));
    let file = path.rsplit('/').next()?;
    entry(out, file.split('.').next()?, file, path);
    Some(())
}

fn php_use(ctx: &Ctx<'_>, node: Node<'_>, out: &mut Vec<ImportEntry>) {
    let prefix = child(node, "namespace_name").map(|n| ctx.text(n));
    let body = node.child_by_field_name("body").unwrap_or(node);
    let mut cursor = body.walk();
    for clause in body
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "namespace_use_clause")
    {
        let Some(path) = first(clause) else { continue };
        let path = ctx.text(path);
        let full = prefix.map_or_else(|| path.to_owned(), |prefix| format!("{prefix}\\{path}"));
        let name = path.rsplit('\\').next().unwrap_or(path);
        entry(out, ctx.field_text(clause, "alias").unwrap_or(name), name, &full);
    }
}
