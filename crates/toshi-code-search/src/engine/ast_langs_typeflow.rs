//! Non-call references: annotation leaves and constant reads. The main walker already skips
//! definition names, imports, comments and literals and visits generic arguments individually.
use super::{AstLang, Ctx, Node, Recv, RefOut, callee_hit, hit, name_recv, recv};

pub(super) fn references(ctx: &Ctx<'_>, node: Node<'_>, parent: &str, field: Option<&str>, out: &mut RefOut) {
    use AstLang::*;
    if matches!(ctx.lang, Php | Ruby) {
        return;
    }
    let kind = node.kind();
    // A qualified name can refer to a library type even when its bare name is
    // a built-in or a local type parameter (e.g. sync.Map or testing.T).
    if matches!(
        kind,
        "type_identifier"
            | "scoped_type_identifier"
            | "nested_type_identifier"
            | "qualified_type"
            | "user_type"
            | "generic_name"
            | "qualified_name"
            | "extends_clause"
            | "class_heritage"
    ) || (ctx.lang == CSharp && kind == "identifier" && !out.hits.is_empty())
    {
        // A Swift constructor intentionally has both a call and a type hit, even for Box.
        if ctx.lang == Swift && parent == "constructor_expression" {
            return;
        }
        if (parent == "type_parameter_declaration" && field != Some("default_type"))
            || (parent == "type_binding" && field == Some("name"))
        {
            out.hits.clear();
        } else {
            out.hits
                .retain(|h| h.is_call || h.implements || !matches!(h.receiver, Recv::None) || is_type_name(ctx.lang, &h.target));
        }
        return;
    }

    // Only the terminal member is a candidate. In particular MOD in MOD.DEFAULT_TIMEOUT
    // is a qualifier, not a second read, and a member used as a callee belongs to the call.
    let get = |field: &str| node.child_by_field_name(field);
    let last = || {
        node.named_child_count()
            .checked_sub(1)
            .and_then(|i| node.named_child(i as u32))
    };
    let (leaf, object) = match kind {
        "identifier" | "simple_identifier" | "shorthand_property_identifier" | "shorthand_field_identifier" => {
            if member_part(parent) || matches!(parent, "user_type" | "generic_name" | "qualified_name") {
                return;
            }
            (Some(node), None)
        }
        "scoped_identifier" => (get("name"), get("path")),
        "qualified_identifier" if ctx.lang == Cpp => {
            if parent == "qualified_identifier" {
                return;
            }
            // C++ nests to the right. Check read context on the outer path only.
            let mut path = node;
            while let Some(inner) = path.child_by_field_name("name").filter(|n| n.kind() == kind) {
                path = inner;
            }
            (path.child_by_field_name("name"), path.child_by_field_name("scope"))
        }
        "member_expression" => (get("property"), get("object")),
        "attribute" => (get("attribute"), get("object")),
        "selector_expression" => (get("field"), get("operand")),
        "field_expression" => (get("field"), get("value").or_else(|| get("argument"))),
        "field_access" => (get("field"), get("object")),
        "member_access_expression" => (get("name"), get("expression")),
        "navigation_expression" if ctx.lang == Swift => (
            get("suffix").and_then(|s| s.child_by_field_name("suffix")),
            get("target"),
        ),
        "navigation_expression" => (last(), node.named_child(0)),
        _ => return,
    };
    let Some(leaf) = leaf else { return };
    let name = ctx.text(leaf);
    if ctx.lang == Python && python_annotation(node, parent) {
        let receiver = recv(ctx, object);
        if !matches!(receiver, Recv::None) || is_type_name(ctx.lang, name) {
            hit(ctx, leaf, receiver, false, out);
        }
        return;
    }
    if !constant_name(name) {
        return;
    }
    if !is_read(ctx, node, parent, field) {
        // The Rust variant and C# member rules also recognize qualified assignment targets.
        out.hits.clear();
        return;
    }
    if !out.hits.is_empty() {
        return;
    }
    if kind == "scoped_identifier" {
        callee_hit(ctx, node, false, out);
    } else {
        let receiver = match object {
            None if parent == "token_tree" => {
                let separator = node.prev_sibling().filter(|n| matches!(n.kind(), "::" | "."));
                recv(ctx, separator.and_then(|n| n.prev_sibling()))
            }
            Some(n) if matches!(n.kind(), "simple_identifier" | "namespace_identifier") => {
                name_recv(ctx.text(n).to_owned())
            }
            _ => recv(ctx, object),
        };
        hit(ctx, leaf, receiver, false, out);
    }
}

fn member_part(parent: &str) -> bool {
    matches!(
        parent,
        "scoped_identifier"
            | "qualified_identifier"
            | "member_expression"
            | "attribute"
            | "selector_expression"
            | "field_expression"
            | "field_access"
            | "member_access_expression"
            | "navigation_expression"
            | "navigation_suffix"
    )
}

pub(super) fn constant_name(name: &str) -> bool {
    name.len() >= 2
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().any(|b| b.is_ascii_uppercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Python's grammar can put the same leaf under a type, a generic or an ordinary expression
/// (notably a subscript, qualified type or PEP 604 union). Stop at the annotation boundary.
fn python_annotation(node: Node<'_>, parent: &str) -> bool {
    if matches!(parent, "type" | "generic_type" | "member_type") {
        return true;
    }
    let wrapper = |kind: &str| {
        matches!(
            kind,
            "subscript" | "binary_operator" | "parenthesized_expression" | "tuple" | "list" | "union_type"
        )
    };
    if !wrapper(parent) {
        return false;
    }
    let mut ancestor = node.parent();
    for _ in 0..32 {
        ancestor = ancestor.and_then(|n| n.parent());
        let Some(outer) = ancestor else { return false };
        if !wrapper(outer.kind()) {
            return matches!(outer.kind(), "type" | "generic_type" | "member_type");
        }
    }
    false
}

fn is_read(ctx: &Ctx<'_>, node: Node<'_>, parent: &str, field: Option<&str>) -> bool {
    if matches!(
        field,
        Some(
            "name"
                | "pattern"
                | "declarator"
                | "key"
                | "alias"
                | "function"
                | "constructor"
                | "label"
                | "type"
                | "trait"
                | "macro"
                | "parameter"
                | "parameters"
                | "property"
                | "bound_identifier"
        )
    ) || member_part(parent)
    {
        return false;
    }
    match parent {
        "assignment"
        | "assignment_statement"
        | "assignment_expression"
        | "augmented_assignment"
        | "augmented_assignment_expression"
        | "compound_assignment_expr"
        | "short_var_declaration"
        | "for_in_statement"
        | "for_statement"
        | "range_clause"
        | "named_expression" => !matches!(field, Some("left" | "target")),
        "parameter"
        | "typed_parameter"
        | "formal_parameter"
        | "required_parameter"
        | "optional_parameter"
        | "field_declaration"
        | "enum_variant"
        | "enumerator"
        | "enum_assignment"
        | "const_item"
        | "static_item"
        | "const_spec"
        | "var_spec"
        | "let_declaration"
        | "variable_declaration"
        | "init_declarator" => {
            matches!(field, Some("value" | "default_value"))
        }
        "parameters"
        | "formal_parameters"
        | "lambda_parameters"
        | "closure_parameters"
        | "parameter_list"
        | "type_parameters"
        | "type_parameter"
        | "type_arguments"
        | "type_argument_list"
        | "type_annotation"
        | "type_parameter_declaration"
        | "type_constraint"
        | "scoped_type_identifier"
        | "nested_type_identifier"
        | "qualified_type"
        | "generic_function"
        | "template_function"
        | "template_method"
        | "extends_clause"
        | "class_heritage"
        | "enum_body"
        | "enum_entry"
        | "macro_invocation"
        | "preproc_def"
        | "preproc_function_def"
        | "use_declaration"
        | "import_statement"
        | "import_declaration"
        | "namespace_declaration"
        | "label"
        | "lifetime"
        | "pattern" => false,
        "call_expression" if matches!(ctx.lang, AstLang::Kotlin | AstLang::Swift) => false,
        "token_tree" => macro_read(ctx, node),
        kind if binding_wrapper(kind, ctx.lang) => !binding_list(node, ctx.lang),
        "argument_list" if ctx.lang == AstLang::Python => !node
            .parent()
            .and_then(|args| args.parent())
            .is_some_and(|p| p.kind() == "class_definition"),
        "value_argument" if ctx.lang == AstLang::Kotlin => node.next_sibling().is_none_or(|n| n.kind() != "="),
        _ => !parent.ends_with("_pattern"),
    }
}

/// Go puts even a single assignment target inside an expression_list. Other grammars
/// likewise allow nested parenthesized or destructured targets.
fn binding_wrapper(kind: &str, lang: AstLang) -> bool {
    matches!(
        kind,
        "expression_list" | "tuple" | "list" | "array" | "object" | "parenthesized_expression"
    ) || (lang == AstLang::Python
        && matches!(
            kind,
            "pattern_list" | "tuple_pattern" | "list_pattern" | "list_splat_pattern" | "dictionary_splat_pattern"
        ))
}

fn binding_list(mut node: Node<'_>, lang: AstLang) -> bool {
    while let Some(wrapper) = node.parent() {
        if !binding_wrapper(wrapper.kind(), lang) {
            let field = match wrapper.kind() {
                "assignment"
                | "assignment_statement"
                | "assignment_expression"
                | "augmented_assignment"
                | "short_var_declaration"
                | "range_clause"
                | "for_statement"
                | "for_in_statement" => "left",
                "call" | "call_expression" => "function",
                _ => return false,
            };
            return wrapper.child_by_field_name(field) == Some(node);
        }
        node = wrapper;
    }
    false
}

fn macro_read(ctx: &Ctx<'_>, node: Node<'_>) -> bool {
    !node.prev_sibling().is_some_and(|n| {
        matches!(
            ctx.text(n),
            "let" | "mut" | "ref" | "fn" | "const" | "static" | "struct" | "enum" | "type" | "mod" | "$"
        )
    }) && !node.next_sibling().is_some_and(|n| {
        matches!(n.kind(), "=" | ":" | "::" | "!") || (n.kind() == "token_tree" && ctx.text(n).starts_with('('))
    })
}

fn single_capital(name: &str) -> bool {
    name.len() == 1 && name.as_bytes()[0].is_ascii_uppercase()
}

pub(super) fn is_type_name(lang: AstLang, name: &str) -> bool {
    // Rust's Result is an ordinary application type in Python and TypeScript.
    if name == "Result" {
        return lang == AstLang::Python || lang.is_js_family();
    }
    !single_capital(name)
        && !matches!(
            name,
            "u8" | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "f16"
                | "f32"
                | "f64"
                | "f128"
                | "bool"
                | "char"
                | "str"
                | "String"
                | "Vec"
                | "Option"
                | "Box"
                | "Arc"
                | "Rc"
                | "HashMap"
                | "HashSet"
                | "BTreeMap"
                | "BTreeSet"
                | "Self"
                | "int"
                | "float"
                | "dict"
                | "list"
                | "tuple"
                | "set"
                | "None"
                | "any"
                | "number"
                | "string"
                | "boolean"
                | "void"
                | "unknown"
                | "never"
                | "Promise"
                | "Array"
                | "Record"
                | "error"
                | "byte"
                | "rune"
                | "uint"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "uint8"
                | "uint16"
                | "uint32"
                | "uint64"
                | "uintptr"
                | "float32"
                | "float64"
                | "Object"
                | "Integer"
                | "List"
                | "Map"
                | "Set"
                | "std"
                | "size_t"
                | "Boolean"
                | "Double"
                | "Float"
                | "Long"
                | "Short"
                | "Byte"
                | "Char"
                | "Unit"
                | "Any"
                | "Nothing"
                | "Int"
                | "UInt"
                | "Dictionary"
                | "Void"
                | "Optional"
                | "Union"
                | "Literal"
                | "Final"
                | "ClassVar"
                | "Annotated"
                | "Callable"
                | "Tuple"
                | "Dict"
                | "bytes"
                | "bytearray"
                | "frozenset"
                | "object"
                | "complex64"
                | "complex128"
                | "comparable"
        )
}
