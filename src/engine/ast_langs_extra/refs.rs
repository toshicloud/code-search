//! Resolve only the callee and its static qualifier; leave nested calls and arguments to the walker.
use super::{AstLang, Ctx, Node, Recv, RefOut, child, first, hit, last, name_recv};

pub(in super::super) fn references(ctx: &Ctx<'_>, node: Node<'_>, parent: &str, field: Option<&str>, out: &mut RefOut) {
    use AstLang::*;
    let get = |field: &str| node.child_by_field_name(field);
    match (ctx.lang, node.kind()) {
        (Cpp, "call_expression") | (CSharp, "invocation_expression") | (Php, "function_call_expression") => {
            callee(ctx, get("function"), out);
        }
        (Cpp, "type_identifier") => {
            let scope = if parent == "qualified_identifier" {
                node.parent().and_then(|n| n.child_by_field_name("scope"))
            } else {
                None
            };
            hit(ctx, node, receiver(ctx, scope), false, out);
        }
        (CSharp, "object_creation_expression") => callee(ctx, get("type"), out),
        (CSharp, "member_access_expression") if field != Some("function") => {
            member(ctx, get("name"), get("expression"), false, out);
        }
        (CSharp, "identifier" | "qualified_name" | "generic_name")
            if (matches!(field, Some("type" | "returns")) && parent != "object_creation_expression")
                || matches!(
                    parent,
                    "base_list" | "type_argument_list" | "nullable_type" | "array_type"
                ) =>
        {
            member(ctx, Some(node), None, false, out);
        }
        (Php, "member_call_expression" | "nullsafe_member_call_expression") => {
            member(ctx, get("name"), get("object"), true, out);
        }
        (Php, "scoped_call_expression") => member(ctx, get("name"), get("scope"), true, out),
        (Php, "object_creation_expression") => callee(ctx, first(node), out),
        (Php, "name" | "qualified_name" | "relative_name")
            if matches!(
                parent,
                "named_type" | "base_clause" | "class_interface_clause" | "use_declaration"
            ) =>
        {
            member(ctx, Some(node), None, false, out);
        }
        (Ruby, "call") => member(ctx, get("method"), get("receiver"), true, out),
        (Ruby, "scope_resolution") => member(ctx, get("name"), get("scope"), false, out),
        (Ruby, "constant") if parent != "scope_resolution" => hit(ctx, node, Recv::None, false, out),
        (Kotlin | Swift, "call_expression") => callee(ctx, first(node), out),
        (Kotlin | Swift, "user_type") => {
            let mut cursor = node.walk();
            let mut parts = node
                .named_children(&mut cursor)
                .filter(|n| matches!(n.kind(), "identifier" | "type_identifier"));
            let mut name = parts.next();
            let mut scope = None;
            for part in parts {
                scope = name;
                name = Some(part);
            }
            // Swift represents a generic construction as a constructor_expression, not a bare callee.
            if ctx.lang == Swift && parent == "constructor_expression" && field == Some("constructed_type") {
                member(ctx, name, scope, true, out);
            }
            member(ctx, name, scope, false, out);
        }
        (Kotlin | Swift, "type_identifier") if parent != "user_type" => hit(ctx, node, Recv::None, false, out),
        _ => {}
    }
}

fn callee(ctx: &Ctx<'_>, function: Option<Node<'_>>, out: &mut RefOut) {
    let Some(f) = function else { return };
    let get = |field: &str| f.child_by_field_name(field);
    match f.kind() {
        "field_expression" => member(ctx, get("field"), get("argument"), true, out),
        "member_access_expression" => member(ctx, get("name"), get("expression"), true, out),
        "conditional_access_expression" => {
            let name = child(f, "member_binding_expression").and_then(|n| n.child_by_field_name("name"));
            member(ctx, name, get("condition"), true, out);
        }
        "navigation_expression" if ctx.lang == AstLang::Swift => {
            member(
                ctx,
                child(f, "navigation_suffix").and_then(last),
                get("target"),
                true,
                out,
            );
        }
        // kotlin-ng has neither navigation_suffix nor field names on navigation_expression.
        "navigation_expression" => member(ctx, last(f), first(f), true, out),
        _ => member(ctx, Some(f), None, true, out),
    }
}

fn member<'t>(ctx: &Ctx<'_>, name: Option<Node<'t>>, mut scope: Option<Node<'t>>, call: bool, out: &mut RefOut) {
    let Some(mut name) = name else { return };
    for _ in 0..32 {
        let next = match name.kind() {
            "qualified_identifier" => {
                scope = name.child_by_field_name("scope");
                name.child_by_field_name("name")
            }
            "qualified_name" | "relative_name" if ctx.lang == AstLang::Php => {
                scope = child(name, "namespace_name");
                child(name, "name")
            }
            "qualified_name" => {
                scope = name.child_by_field_name("qualifier");
                name.child_by_field_name("name")
            }
            "generic_name" => first(name),
            "template_function" | "template_method" | "template_type" => name.child_by_field_name("name"),
            "identifier" | "simple_identifier" | "field_identifier" | "type_identifier" | "constant" | "name" => {
                hit(ctx, name, receiver(ctx, scope), call, out);
                return;
            }
            _ => return,
        };
        let Some(inner) = next else { return };
        name = inner;
    }
}

fn receiver(ctx: &Ctx<'_>, scope: Option<Node<'_>>) -> Recv {
    let Some(node) = scope else { return Recv::None };
    let name = match node.kind() {
        "self" | "this" | "self_expression" | "this_expression" => return Recv::SelfRef,
        "identifier"
        | "simple_identifier"
        | "type_identifier"
        | "namespace_identifier"
        | "constant"
        | "name"
        | "variable_name"
        | "relative_scope" => Some(node),
        "scope_resolution" | "member_access_expression" | "template_type" => node.child_by_field_name("name"),
        "navigation_expression" if ctx.lang == AstLang::Swift => child(node, "navigation_suffix").and_then(last),
        "qualified_name" | "namespace_name" | "navigation_expression" => last(node),
        "call" if ctx.lang == AstLang::Ruby => node.child_by_field_name("method"),
        "field_expression" => node.child_by_field_name("field"),
        _ => None,
    };
    match name.map(|n| ctx.text(n)) {
        Some("$this") => Recv::SelfRef,
        Some(text) => name_recv(text.to_owned()),
        None => Recv::None,
    }
}
