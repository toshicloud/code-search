//! Top-down companion to the single-mention set-aside rules. A binding lives
//! from its declaration's exit until its owner's exit. Hoisted declarations
//! and import barriers are installed once on entry, before lexical bindings.
use super::*;
use std::collections::{HashMap, HashSet};

// The parent's direct-child test already covers every rewriting attribute
// or decorator that a previous-sibling walk could encounter.
pub(in super::super) fn rewrites_children(ctx: &Ctx<'_>, n: Node<'_>) -> bool {
    if n.named_child_count() == 0 {
        return false;
    }
    let mut cursor = n.walk();
    match ctx.lang {
        AstLang::Rust => n.named_children(&mut cursor).any(|c| {
            matches!(c.kind(), "attribute_item" | "inner_attribute_item")
                && rust_rewrites(ctx.text(c))
        }),
        AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => n
            .named_children(&mut cursor)
            .any(|c| c.kind() == "decorator"),
        AstLang::Python | AstLang::Java => rewrites_node(ctx, n),
        _ => false,
    }
}

#[derive(Clone, Copy, Default)]
pub(in super::super) struct Frame {
    mark: usize,
    floor: usize,
    excluded: bool,
    class_body: bool,
    js_import: Option<usize>,
    py_body: bool,
    ambiguous_import: bool,
}

#[derive(Default)]
struct Python<'s> {
    globals: HashSet<&'s str>,
    imports: Vec<&'s str>,
    body_mark: Option<usize>,
}

impl<'s> Python<'s> {
    fn collect(ctx: &'s Ctx<'_>, function: Node<'_>) -> Self {
        let mut info = Self::default();
        if let Some(body) = fld(function, "body") {
            has_desc(body, &["function_definition", "class_definition"], |n| {
                match n.kind() {
                    "global_statement" => {
                        for id in named_kids(n) {
                            if id.kind() == "identifier" {
                                info.globals.insert(ctx.text(id));
                            }
                        }
                    }
                    "import_statement" | "import_from_statement" => info.imports.push(ctx.text(n)),
                    _ => {}
                }
                false
            });
        }
        info
    }

    fn excludes(&self, name: &str) -> bool {
        self.globals.contains(name)
            || self
                .imports
                .iter()
                .any(|text| text.contains('*') || text.contains(name))
    }
}

#[derive(Default)]
pub(in super::super) struct Scopes<'s> {
    // Each entry points at the most recent binding in the undo log. A floor
    // hides older bindings in O(1), without copying outer scopes.
    current: HashMap<&'s str, usize>,
    undo: Vec<(&'s str, Option<usize>)>,
    functions: Vec<Python<'s>>,
}

impl<'s> Scopes<'s> {
    fn bind(&mut self, name: &'s str) {
        let prev = self.current.insert(name, self.undo.len());
        self.undo.push((name, prev));
    }

    fn hide(&mut self, name: &'s str) {
        if let Some(prev) = self.current.remove(name) {
            self.undo.push((name, Some(prev)));
        }
    }

    pub(in super::super) fn enter(
        &mut self,
        ctx: &'s Ctx<'_>,
        node: Node<'_>,
        parent: Option<Node<'_>>,
        outer: Frame,
    ) -> Frame {
        let mut frame = Frame {
            mark: self.undo.len(),
            py_body: false,
            ..outer
        };
        if !node.is_named() {
            return frame;
        }
        match ctx.lang {
            AstLang::Rust => self.rust(ctx, node, parent, &mut frame),
            AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => {
                self.js(ctx, node, parent, &mut frame)
            }
            AstLang::Python => self.python(ctx, node, parent, &mut frame),
            AstLang::Go => self.go(ctx, node, parent, &mut frame),
            _ => {}
        }
        frame
    }

    pub(in super::super) fn leave(
        &mut self,
        ctx: &'s Ctx<'_>,
        node: Node<'_>,
        parent: Option<Node<'_>>,
        frame: Frame,
    ) {
        while self.undo.len() > frame.mark {
            let (name, prev) = self.undo.pop().unwrap();
            if let Some(index) = prev {
                self.current.insert(name, index);
            } else {
                self.current.remove(name);
            }
        }
        if !node.is_named() {
            return;
        }
        let pk = parent.map_or("", |n| n.kind());
        match ctx.lang {
            AstLang::Rust if pk == "block" && node.kind() == "let_declaration" => {
                self.rust_pattern(ctx, node, node)
            }
            AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript
                if matches!(pk, "statement_block" | "switch_case" | "switch_default")
                    && frame.js_import.is_none_or(|at| node.start_byte() < at) =>
            {
                self.js_decl(ctx, node)
            }
            AstLang::Go if matches!(pk, "block" | "statement_list") => self.go_decl(ctx, node),
            AstLang::Python => {
                if frame.py_body {
                    self.functions.last_mut().unwrap().body_mark = None;
                }
                if node.kind() == "function_definition" {
                    self.functions.pop();
                }
                if pk == "block"
                    && !self.functions.is_empty()
                    && matches!(node.kind(), "expression_statement" | "function_definition")
                    && parent
                        .and_then(|n| n.parent())
                        .is_some_and(|p| p.kind() != "class_definition")
                {
                    if node.kind() == "function_definition" {
                        self.py_pattern(ctx, fld(node, "name"));
                    } else if let Some(assign) =
                        node.named_child(0).filter(|n| n.kind() == "assignment")
                    {
                        self.py_pattern(ctx, fld(assign, "left"));
                    }
                }
            }
            _ => {}
        }
    }

    pub(in super::super) fn local(&self, ctx: &Ctx<'_>, node: Node<'_>) -> bool {
        binding_decl(ctx, node, |_| {
            self.functions
                .last()
                .is_some_and(|f| !f.excludes(ctx.text(node)))
        })
    }

    pub(in super::super) fn facts(
        &self,
        ctx: &Ctx<'_>,
        node: Node<'_>,
        expr: Node<'_>,
        access: &Access<'_>,
        call: bool,
        frame: Frame,
    ) -> CallFacts {
        let shadow = matches!(access, Access::Bare)
            && matches!(
                node.kind(),
                "identifier" | "shorthand_property_identifier" | "shorthand_field_identifier"
            )
            && !frame.excluded
            && self.shadowed(ctx, node, frame);
        CallFacts::clean(ctx, node, expr, access, call, shadow, frame.class_body)
    }

    fn shadowed(&self, ctx: &Ctx<'_>, node: Node<'_>, frame: Frame) -> bool {
        let mut name = ctx.text(node);
        if ctx.lang == AstLang::Rust {
            name = unraw(name);
        }
        let Some(&index) = self.current.get(name).filter(|&&i| i >= frame.floor) else {
            return false;
        };
        if frame.ambiguous_import {
            return is_locally_shadowed(ctx, node);
        }
        // A nested function's global/import cuts off captured names, but
        // never a nearer lambda binding or a default evaluated outside it.
        !self
            .functions
            .iter()
            .rev()
            .filter_map(|f| f.body_mark.map(|mark| (mark, f)))
            .take_while(|(mark, _)| *mark > index)
            .any(|(_, f)| f.excludes(name))
    }

    fn rust_pattern(&mut self, ctx: &'s Ctx<'_>, owner: Node<'_>, decl: Node<'_>) {
        if let Some(pat) = fld(decl, "pattern")
            && rust_plain(pat)
            && rust_attached_attrs(ctx, owner).is_empty()
        {
            rust_bindings(ctx, pat, &mut |name| {
                self.bind(name);
                false
            });
        }
    }

    fn rust_params(&mut self, ctx: &'s Ctx<'_>, owner: Node<'_>) {
        if let Some(params) = fld(owner, "parameters").filter(|p| !p.has_error()) {
            let mut attr = false;
            for child in named_kids(params) {
                match child.kind() {
                    "attribute_item" | "inner_attribute_item" => attr = true,
                    "line_comment" | "block_comment" => {}
                    _ => {
                        if !attr && rust_plain(child) {
                            rust_bindings(ctx, child, &mut |name| {
                                self.bind(name);
                                false
                            });
                        }
                        attr = false;
                    }
                }
            }
        }
    }

    fn rust(&mut self, ctx: &'s Ctx<'_>, n: Node<'_>, parent: Option<Node<'_>>, f: &mut Frame) {
        if let Some(p) = parent {
            match p.kind() {
                "array_expression" if fld(p, "length") == Some(n) => f.excluded = true,
                "struct_expression" if fld(p, "name") == Some(n) => f.excluded = true,
                "for_expression" if fld(p, "body") == Some(n) => self.rust_pattern(ctx, p, p),
                "match_arm" if fld(p, "value") == Some(n) => self.rust_pattern(ctx, p, p),
                "if_expression" | "while_expression"
                    if fld(p, "consequence") == Some(n) || fld(p, "body") == Some(n) =>
                {
                    let mut pending: Vec<_> = fld(p, "condition").into_iter().collect();
                    while let Some(next) = pending.pop() {
                        match next.kind() {
                            "let_condition" => self.rust_pattern(ctx, p, next),
                            "let_chain" => pending.extend(named_kids(next)),
                            _ => {}
                        }
                    }
                }
                "closure_expression" if fld(p, "body") == Some(n) => self.rust_params(ctx, p),
                _ => {}
            }
        }
        match n.kind() {
            "function_item" => {
                f.floor = self.undo.len();
                f.excluded = false;
                f.ambiguous_import = false;
                self.rust_params(ctx, n);
            }
            "const_item"
            | "static_item"
            | "const_block"
            | "array_type"
            | "type_arguments"
            | "enum_variant"
            | "const_parameter"
            | "attribute_item"
            | "inner_attribute_item" => f.excluded = true,
            "block" => {
                // In the same block, even a hoisted function wins over a use.
                let mut functions = Vec::new();
                let mut cursor = n.walk();
                for s in n.named_children(&mut cursor) {
                    match s.kind() {
                        "use_declaration" => {
                            if let Some(arg) = fld(s, "argument") {
                                rust_use_names(ctx, arg, None, &mut |name| {
                                    if let Some(name) = name {
                                        self.hide(name);
                                    } else if ctx.text(s).contains('*') {
                                        f.floor = self.undo.len();
                                    } else {
                                        f.ambiguous_import = true;
                                    }
                                    false
                                });
                            } else {
                                f.ambiguous_import = true;
                            }
                        }
                        "macro_invocation" | "expression_statement" if rust_may_import(ctx, s, "") => {
                            f.floor = self.undo.len();
                        }
                        "function_item" if rust_attached_attrs(ctx, s).is_empty() => {
                            if let Some(name) = fld(s, "name") {
                                functions.push(unraw(ctx.text(name)));
                            }
                        }
                        _ => {}
                    }
                }
                for name in functions {
                    self.bind(name);
                }
            }
            _ => {}
        }
    }

    fn js_pattern(&mut self, ctx: &'s Ctx<'_>, pat: Option<Node<'_>>) {
        if let Some(pat) = pat {
            js_bindings(ctx, pat, &mut |name| {
                self.bind(name);
                false
            });
        }
    }

    fn js_decl(&mut self, ctx: &'s Ctx<'_>, decl: Node<'_>) {
        if matches!(decl.kind(), "lexical_declaration" | "variable_declaration") {
            for d in named_kids(decl) {
                if d.kind() == "variable_declarator" {
                    self.js_pattern(ctx, fld(d, "name"));
                }
            }
        }
    }

    fn js(&mut self, ctx: &'s Ctx<'_>, n: Node<'_>, parent: Option<Node<'_>>, f: &mut Frame) {
        if let Some(p) = parent {
            match p.kind() {
                "for_statement" if fld(p, "body") == Some(n) => {
                    if let Some(init) = fld(p, "initializer") {
                        self.js_decl(ctx, init);
                    }
                }
                "for_in_statement"
                    if fld(p, "body") == Some(n)
                        && all_kids(p)
                            .iter()
                            .any(|c| matches!(c.kind(), "const" | "let" | "var")) =>
                {
                    self.js_pattern(ctx, fld(p, "left"))
                }
                "catch_clause" if fld(p, "body") == Some(n) => {
                    self.js_pattern(ctx, fld(p, "parameter"))
                }
                "function_declaration"
                | "function_expression"
                | "function"
                | "generator_function"
                | "generator_function_declaration"
                | "method_definition"
                | "arrow_function"
                    if fld(p, "body") == Some(n) =>
                {
                    self.js_pattern(ctx, fld(p, "parameters"));
                    self.js_pattern(ctx, fld(p, "parameter"));
                }
                _ => {}
            }
        }
        match n.kind() {
            "type_annotation"
            | "type_arguments"
            | "type_parameters"
            | "interface_declaration"
            | "type_alias_declaration"
            | "program" => f.floor = self.undo.len(),
            "statement_block" | "switch_case" | "switch_default" => {
                f.js_import = None;
                let start = self.undo.len();
                let mut cursor = n.walk();
                for s in n.named_children(&mut cursor) {
                    match s.kind() {
                        "function_declaration" | "generator_function_declaration" => {
                            if let Some(name) = fld(s, "name") {
                                self.bind(ctx.text(name));
                            }
                        }
                        "import_statement" => {
                            f.floor = start;
                            f.js_import = Some(s.start_byte());
                            break;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn py_pattern(&mut self, ctx: &'s Ctx<'_>, pat: Option<Node<'_>>) {
        if let Some(pat) = pat {
            py_bindings(ctx, pat, &mut |name| {
                if self.functions.last().is_some_and(|f| !f.excludes(name)) {
                    self.bind(name);
                }
                false
            });
        }
    }

    fn python(&mut self, ctx: &'s Ctx<'_>, n: Node<'_>, parent: Option<Node<'_>>, f: &mut Frame) {
        if let Some(p) = parent {
            match p.kind() {
                "function_definition" | "lambda" if fld(p, "body") == Some(n) => {
                    f.class_body = false;
                    f.py_body = p.kind() == "function_definition";
                    if f.py_body {
                        self.functions.last_mut().unwrap().body_mark = Some(self.undo.len());
                        self.py_pattern(ctx, fld(p, "parameters"));
                    } else if let Some(params) = fld(p, "parameters") {
                        py_bindings(ctx, params, &mut |name| {
                            self.bind(name);
                            false
                        });
                    }
                }
                "for_statement" if fld(p, "body") == Some(n) => {
                    self.py_pattern(ctx, fld(p, "left"))
                }
                "with_statement" if fld(p, "body") == Some(n) => {
                    has_desc(p, &["block"], |child| {
                        if child.kind() == "as_pattern_target" {
                            self.py_pattern(ctx, Some(child));
                        }
                        false
                    });
                }
                _ => {}
            }
        }
        match n.kind() {
            "type" | "module" => f.floor = self.undo.len(),
            "class_definition" => f.class_body = true,
            "function_definition" => self.functions.push(Python::collect(ctx, n)),
            "except_clause" => {
                for c in named_kids(n) {
                    if c.kind() == "as_pattern" {
                        self.py_pattern(ctx, Some(c));
                    }
                }
            }
            // Function summaries skip classes. An import inside a nested
            // class control block has its own before/after semantics.
            "block"
                if f.class_body
                    && parent.is_some_and(|p| p.kind() != "class_definition")
                    && named_kids(n).iter().any(|c| {
                        matches!(c.kind(), "import_statement" | "import_from_statement")
                    }) =>
            {
                f.ambiguous_import = true
            }
            _ => {}
        }
    }

    fn go_names(&mut self, ctx: &'s Ctx<'_>, decl: Node<'_>) {
        let mut cursor = decl.walk();
        for name in decl.children_by_field_name("name", &mut cursor) {
            self.bind(ctx.text(name));
        }
    }

    fn go_left(&mut self, ctx: &'s Ctx<'_>, decl: Node<'_>) {
        if let Some(left) = fld(decl, "left") {
            for name in named_kids(left) {
                if name.kind() == "identifier" {
                    self.bind(ctx.text(name));
                }
            }
        }
    }

    fn go_decl(&mut self, ctx: &'s Ctx<'_>, decl: Node<'_>) {
        match decl.kind() {
            "short_var_declaration" => self.go_left(ctx, decl),
            "var_declaration" => {
                for spec in named_kids(decl) {
                    if spec.kind() == "var_spec" {
                        self.go_names(ctx, spec);
                    }
                }
            }
            _ => {}
        }
    }

    fn go(&mut self, ctx: &'s Ctx<'_>, n: Node<'_>, parent: Option<Node<'_>>, f: &mut Frame) {
        if let Some(p) = parent {
            match p.kind() {
                "for_statement" if fld(p, "body") == Some(n) => {
                    for c in named_kids(p) {
                        match c.kind() {
                            "for_clause" => {
                                if let Some(init) = fld(c, "initializer") {
                                    self.go_decl(ctx, init);
                                }
                            }
                            "range_clause" if ctx.text(c).contains(":=") => self.go_left(ctx, c),
                            _ => {}
                        }
                    }
                }
                "if_statement"
                    if fld(p, "consequence") == Some(n) || fld(p, "alternative") == Some(n) =>
                {
                    if let Some(init) = fld(p, "initializer") {
                        self.go_decl(ctx, init);
                    }
                }
                "func_literal" | "function_declaration" | "method_declaration"
                    if fld(p, "body") == Some(n) =>
                {
                    for field in ["receiver", "parameters", "result"] {
                        if let Some(list) = fld(p, field).filter(|l| l.kind() == "parameter_list") {
                            for decl in named_kids(list) {
                                self.go_names(ctx, decl);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if matches!(n.kind(), "function_declaration" | "method_declaration") {
            f.floor = self.undo.len();
        }
    }
}
