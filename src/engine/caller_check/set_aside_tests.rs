//! Unit and adversarial soundness tests for [`super::set_aside`].

use super::*;
use crate::engine::graph::SymbolGraph;

fn check(files: &[(&str, &str)], target_path: &str, symbol_name: &str) -> CallerCheckReport {
    let mut index = CodeSearchIndex::new();
    for &(p, src) in files {
        assert!(index.upsert_file(p, src), "failed to index {p}");
    }
    let syms = index.symbols_in(target_path);
    let def = syms
        .iter()
        .find(|s| s.name == symbol_name)
        .unwrap_or_else(|| panic!("symbol `{symbol_name}` not found in {target_path}: {syms:?}"));
    index.caller_check(target_path, def, &SymbolGraph::default(), |_| true)
}

fn check_at_line(files: &[(&str, &str)], target_path: &str, symbol_name: &str, start_line: usize) -> CallerCheckReport {
    let mut index = CodeSearchIndex::new();
    for &(p, src) in files {
        assert!(index.upsert_file(p, src), "failed to index {p}");
    }
    let syms = index.symbols_in(target_path);
    let def = syms
        .iter()
        .find(|s| s.name == symbol_name && s.start_line == start_line)
        .unwrap_or_else(|| panic!("symbol `{symbol_name}`@{start_line} not found in {target_path}: {syms:?}"));
    index.caller_check(target_path, def, &SymbolGraph::default(), |_| true)
}

fn open_reasons(r: &CallerCheckReport) -> Vec<(&str, usize, FrontierReason)> {
    r.frontier.iter().map(|s| (s.path.as_str(), s.line, s.reason)).collect()
}

// ---- Rule 1: Method vs. Free-Function separation ----

#[test]
fn rust_free_fn_sets_aside_member_call_and_method_sets_aside_bare_call() {
    let lib = "pub fn helper() -> u32 { 1 }\n";
    let caller = "fn uses(item: &Other) -> u32 {\n    item.helper()\n}\n";
    let r = check(&[("src/lib.rs", lib), ("src/uses.rs", caller)], "src/lib.rs", "helper");
    assert!(r.complete, "{r:?}");
    assert_eq!(r.set_aside_count, 1);
    assert_eq!(
        r.format_line(str::to_owned),
        "caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 2 files; 1 set aside)"
    );

    // Method requiring `self`: bare call `helper()` is set aside, `.helper()` stays open.
    let method_lib = "pub struct Item;\nimpl Item {\n    pub fn helper(&self) -> u32 { 2 }\n}\n";
    let bare = "fn run() -> u32 {\n    helper()\n}\n";
    let r_bare = check(&[("src/lib.rs", method_lib), ("src/bare.rs", bare)], "src/lib.rs", "helper");
    assert!(r_bare.complete, "{r_bare:?}");
    assert_eq!(r_bare.set_aside_count, 1);

    let r_mem = check(&[("src/lib.rs", method_lib), ("src/uses.rs", caller)], "src/lib.rs", "helper");
    assert!(!r_mem.complete, "{r_mem:?}");
    assert_eq!(r_mem.set_aside_count, 0);
    assert_eq!(open_reasons(&r_mem), vec![("src/uses.rs", 2, FrontierReason::DynamicReceiver)]);
}

#[test]
fn module_dot_calls_in_python_js_go_are_never_falsely_set_aside() {
    let py = check(
        &[("pkg/text.py", "def helper(x):\n    return x\n"), ("pkg/main.py", "import text\ndef run():\n    return text.helper(1)\n")],
        "pkg/text.py",
        "helper",
    );
    assert!(!py.complete, "{py:?}");
    assert_eq!(py.set_aside_count, 0);
    assert_eq!(open_reasons(&py), vec![("pkg/main.py", 3, FrontierReason::DynamicReceiver)]);

    let ts = check(
        &[
            ("web/text.ts", "export function helper(x: number) { return x; }\n"),
            ("web/main.ts", "import * as text from './text';\nexport function run() { return text.helper(1); }\n"),
        ],
        "web/text.ts",
        "helper",
    );
    assert!(!ts.complete, "{ts:?}");
    assert_eq!(ts.set_aside_count, 0);

    let go = check(
        &[
            ("pkg/text.go", "package text\nfunc Helper(x int) int { return x }\n"),
            ("pkg/main.go", "package main\nfunc run() int { return text.Helper(1) }\n"),
        ],
        "pkg/text.go",
        "Helper",
    );
    assert!(!go.complete, "{go:?}");
    assert_eq!(go.set_aside_count, 0);
}

#[test]
fn method_bare_call_separation_respects_language_receiver_semantics() {
    // TS class method cannot be called bare.
    let ts = check(
        &[
            ("web/c.ts", "export class Svc { run(x: number) { return x; } }\n"),
            ("web/u.ts", "function other() { return run(1); }\n"),
        ],
        "web/c.ts",
        "run",
    );
    assert!(ts.complete, "{ts:?}");
    assert_eq!(ts.set_aside_count, 1);

    // Go receiver method cannot be called bare.
    let go = check(
        &[
            ("pkg/s.go", "package p\ntype S struct{}\nfunc (s *S) Run(x int) int { return x }\n"),
            ("pkg/u.go", "package p\nfunc f() int { return Run(1) }\n"),
        ],
        "pkg/s.go",
        "Run",
    );
    assert!(go.complete, "{go:?}");
    assert_eq!(go.set_aside_count, 1);

    // Java instance method CAN be called bare (implicit `this`), so it MUST stay open.
    let java = check(
        &[
            ("src/A.java", "class A { int work(int x) { return x; } }\n"),
            ("src/B.java", "class B extends A { int go() { return work(1); } }\n"),
        ],
        "src/A.java",
        "work",
    );
    assert!(!java.complete, "{java:?}");
    assert_eq!(java.set_aside_count, 0);
}

// ---- Rule 2: Call arity mismatch & UFCS / variadics / spreads ----

#[test]
fn rust_arity_and_ufcs_receiver_accounting() {
    let lib = "\
pub struct Wide;
impl Wide {
    pub fn layout(&self, width: u32) -> u32 { width }
}
";
    // Wrong arity `.layout()` (0 args vs 1) -> set aside; matching `.layout(1)` -> stays open.
    let wrong_mem = "fn f(item: &Other) -> u32 { item.layout() }\n";
    let r = check(&[("src/lib.rs", lib), ("src/u.rs", wrong_mem)], "src/lib.rs", "layout");
    assert!(r.complete, "{r:?}");
    assert_eq!(r.set_aside_count, 1);

    let match_mem = "fn f(item: &Other) -> u32 { item.layout(1) }\n";
    let r_open = check(&[("src/lib.rs", lib), ("src/u.rs", match_mem)], "src/lib.rs", "layout");
    assert!(!r_open.complete, "{r_open:?}");
    assert_eq!(r_open.set_aside_count, 0);

    // UFCS `Trait::layout(item, 1)` passes receiver + 1 arg = 2 args -> MUST stay open!
    let ufcs_ok = "fn f(item: &Other) -> u32 { SomeTrait::layout(item, 1) }\n";
    let r_ufcs_ok = check(&[("src/lib.rs", lib), ("src/u.rs", ufcs_ok)], "src/lib.rs", "layout");
    assert!(!r_ufcs_ok.complete, "{r_ufcs_ok:?}");
    assert_eq!(r_ufcs_ok.set_aside_count, 0);

    // UFCS `Trait::layout(item)` passes only 1 arg (needs 2) -> set aside!
    let ufcs_short = "fn f(item: &Other) -> u32 { SomeTrait::layout(item) }\n";
    let r_ufcs_short = check(&[("src/lib.rs", lib), ("src/u.rs", ufcs_short)], "src/lib.rs", "layout");
    assert!(r_ufcs_short.complete, "{r_ufcs_short:?}");
    assert_eq!(r_ufcs_short.set_aside_count, 1);

    // UFCS `Trait::layout(item, 1, 2)` passes 3 args (needs 2) -> set aside!
    let ufcs_long = "fn f(item: &Other) -> u32 { SomeTrait::layout(item, 1, 2) }\n";
    let r_ufcs_long = check(&[("src/lib.rs", lib), ("src/u.rs", ufcs_long)], "src/lib.rs", "layout");
    assert!(r_ufcs_long.complete, "{r_ufcs_long:?}");
    assert_eq!(r_ufcs_long.set_aside_count, 1);
}

#[test]
fn python_arity_defaults_splats_and_unbound_class_method() {
    let cls = "\
class Runner:
    def run(self, a, b=1):
        return a + b
";
    // `obj.run()` has 0 args (< min 1) -> set aside.
    let short = "def f(obj):\n    return obj.run()\n";
    let r_short = check(&[("pkg/w.py", cls), ("pkg/u.py", short)], "pkg/w.py", "run");
    assert!(r_short.complete, "{r_short:?}");
    assert_eq!(r_short.set_aside_count, 1);

    // Soundness (F2a): default parameter expr in a class body executes in class scope (`def other(x=run(None)):`).
    let cls_default = "\
class Runner:
    def run(self):
        return 1
    def other(x=run(None)):
        return x
";
    let r_def_arg = check(&[("pkg/w.py", cls_default)], "pkg/w.py", "run");
    assert!(!r_def_arg.complete, "{r_def_arg:?}");
    assert_eq!(r_def_arg.set_aside_count, 0);

    // Soundness (F2b): `import Runner as self; self.run(None)` is an unbound call -> MUST stay open!
    let aliased_self = "from w import Runner as self\ndef f():\n    return self.run(None)\n";
    let r_self_alias = check(&[("pkg/w.py", "class Runner:\n    def run(self):\n        return 1\n"), ("pkg/u.py", aliased_self)], "pkg/w.py", "run");
    assert!(!r_self_alias.complete, "{r_self_alias:?}");
    assert_eq!(r_self_alias.set_aside_count, 0);

    // Unbound `Runner.run(inst, 1, 2)` passes 3 args (self + a + b) -> MUST stay open!
    let unbound_ok = "def f(inst):\n    return UnknownCls.run(inst, 1, 2)\n";
    let r_unbound = check(&[("pkg/w.py", cls), ("pkg/u.py", unbound_ok)], "pkg/w.py", "run");
    assert!(!r_unbound.complete, "{r_unbound:?}");
    assert_eq!(r_unbound.set_aside_count, 0);

    // `UnknownCls.run(inst, 1, 2, 3)` passes 4 args (> max 2 + 1) -> set aside.
    let too_many = "def f(inst):\n    return UnknownCls.run(inst, 1, 2, 3)\n";
    let r_many = check(&[("pkg/w.py", cls), ("pkg/u.py", too_many)], "pkg/w.py", "run");
    assert!(r_many.complete, "{r_many:?}");
    assert_eq!(r_many.set_aside_count, 1);

    // Splat at call site `*args` or `**kwargs` -> MUST stay open!
    let splat_call = "def f(xs):\n    return x.run(*xs)\n";
    let r_splat = check(&[("pkg/w.py", cls), ("pkg/u.py", splat_call)], "pkg/w.py", "run");
    assert!(!r_splat.complete, "{r_splat:?}");
    assert_eq!(r_splat.set_aside_count, 0);

    // Variadic target `*args` -> many args MUST stay open!
    let var_fn = "def emit(a, *args):\n    return a\n";
    let var_call = "def f():\n    return emit(1, 2, 3, 4)\n";
    let r_var = check(&[("pkg/e.py", var_fn), ("pkg/u.py", var_call)], "pkg/e.py", "emit");
    assert!(!r_var.complete, "{r_var:?}");
    assert_eq!(r_var.set_aside_count, 0);
}

#[test]
fn ts_js_go_arity_variadics_spread_and_multi_return_guards() {
    // TS optional + rest + spread call bail-out.
    let ts_def = "export function calc(a: number, b?: number) { return a + (b ?? 0); }\n";
    assert!(check(&[("a.ts", ts_def), ("b.ts", "function f() { calc(); }\n")], "a.ts", "calc").complete);
    assert!(check(&[("a.ts", ts_def), ("b.ts", "function f() { calc(1, 2, 3); }\n")], "a.ts", "calc").complete);
    assert!(!check(&[("a.ts", ts_def), ("b.ts", "function f(xs: number[]) { calc(...xs); }\n")], "a.ts", "calc").complete);

    let ts_rest = "export function sum(a: number, ...rest: number[]) { return a; }\n";
    assert!(check(&[("a.ts", ts_rest), ("b.ts", "function f() { sum(); }\n")], "a.ts", "sum").complete);
    assert!(!check(&[("a.ts", ts_rest), ("b.ts", "function f() { sum(1, 2, 3, 4); }\n")], "a.ts", "sum").complete);

    // Soundness (F1): JavaScript does not enforce arity at runtime (`target()` and `target(1, 2)` both invoke it!).
    let js_def = "export function target(x) { return x; }\n";
    let js_calls = "import { target } from './a.js';\nfunction f() {\n  target();\n  target(1, 2);\n}\n";
    let r_js = check(&[("a.js", js_def), ("b.js", js_calls)], "a.js", "target");
    assert!(!r_js.complete, "{r_js:?}");
    assert_eq!(r_js.set_aside_count, 0);
    assert_eq!(r_js.total_open_sites, 2);

    // Soundness (F3): C preprocessor macros can expand one token into multiple args (`#define ARGS 1, 2`).
    let c_def = "void target(int a, int b) {}\n";
    let c_call = "#define ARGS 1, 2\nvoid caller(void) { target(ARGS); }\n";
    let r_c = check(&[("a.c", c_def), ("b.c", c_call)], "a.c", "target");
    assert!(!r_c.complete, "{r_c:?}");
    assert_eq!(r_c.set_aside_count, 0);

    // Go grouped parameters `a, b int`, variadic `...any`, spread `xs...`, and multi-return `Add(pair())`.
    let go_def = "package p\nfunc Add(a, b int) int { return a + b }\n";
    assert!(check(&[("a.go", go_def), ("b.go", "package p\nfunc f() { Add(1) }\n")], "a.go", "Add").complete);
    assert!(!check(&[("a.go", go_def), ("b.go", "package p\nfunc f() { Add(pair()) }\n")], "a.go", "Add").complete);
    let go_var = "package p\nfunc Log(msg string, args ...int) {}\n";
    assert!(check(&[("a.go", go_var), ("b.go", "package p\nfunc f() { Log() }\n")], "a.go", "Log").complete);
    assert!(!check(&[("a.go", go_var), ("b.go", "package p\nfunc f() { Log(\"hi\", 1, 2) }\n")], "a.go", "Log").complete);
    assert!(!check(&[("a.go", go_var), ("b.go", "package p\nfunc f(xs []int) { Log(\"hi\", xs...) }\n")], "a.go", "Log").complete);
}

// ---- Soundness Guard: Rewriting Attributes & Decorators ----

#[test]
fn rewriting_attributes_bail_out_while_inert_attributes_still_set_aside() {
    let call_site = "fn f(item: &Other) -> u32 { item.layout() }\n";

    // Target under arbitrary proc-macro `#[memoize]` -> MUST fail open!
    let proc_macro = "pub struct Wide;\nimpl Wide {\n    #[memoize]\n    pub fn layout(&self, width: u32) -> u32 { width }\n}\n";
    let r_macro = check(&[("src/lib.rs", proc_macro), ("src/u.rs", call_site)], "src/lib.rs", "layout");
    assert!(!r_macro.complete, "{r_macro:?}");
    assert_eq!(r_macro.set_aside_count, 0);

    // Target under `#[cfg_attr(...)]` -> MUST fail open!
    let cfg_attr = "pub struct Wide;\nimpl Wide {\n    #[cfg_attr(feature = \"x\", my_macro)]\n    pub fn layout(&self, width: u32) -> u32 { width }\n}\n";
    assert!(!check(&[("src/lib.rs", cfg_attr), ("src/u.rs", call_site)], "src/lib.rs", "layout").complete);

    // Target under inert `#[inline]` + `#[must_use]` -> still set aside!
    let inert = "pub struct Wide;\nimpl Wide {\n    #[inline]\n    #[must_use]\n    pub fn layout(&self, width: u32) -> u32 { width }\n}\n";
    let r_inert = check(&[("src/lib.rs", inert), ("src/u.rs", call_site)], "src/lib.rs", "layout");
    assert!(r_inert.complete, "{r_inert:?}");
    assert_eq!(r_inert.set_aside_count, 1);

    // Call site inside a proc-macro-annotated function -> MUST fail open!
    let macro_caller = "#[my_rewrite]\nfn f(item: &Other) -> u32 { item.layout() }\n";
    let r_caller = check(&[("src/lib.rs", inert), ("src/u.rs", macro_caller)], "src/lib.rs", "layout");
    assert!(!r_caller.complete, "{r_caller:?}");
    assert_eq!(r_caller.set_aside_count, 0);

    // Target with `#[cfg]` on a parameter -> arity unknown, MUST fail open!
    let cfg_param = "pub struct Wide;\nimpl Wide {\n    pub fn layout(&self, #[cfg(unix)] width: u32) -> u32 { 0 }\n}\n";
    assert!(!check(&[("src/lib.rs", cfg_param), ("src/u.rs", call_site)], "src/lib.rs", "layout").complete);

    // Python non-inert decorator -> MUST fail open!
    let py_dec = "class W:\n    @my_wrapper\n    def run(self, a, b):\n        return a + b\n";
    let py_call = "def f(obj):\n    return obj.run()\n";
    let r_py_dec = check(&[("pkg/w.py", py_dec), ("pkg/u.py", py_call)], "pkg/w.py", "run");
    assert!(!r_py_dec.complete, "{r_py_dec:?}");
    assert_eq!(r_py_dec.set_aside_count, 0);
}

// ---- Rule 3: Local Lexical Shadowing & Soundness Guards ----

#[test]
fn rust_local_shadowing_sets_aside_values_and_calls_across_binding_forms() {
    let lib = "pub fn target() -> u32 { 1 }\n";
    let user = "\
fn consume<T>(v: T) -> T { v }
fn by_param(target: u32) -> u32 { consume(target) }
fn by_let(pair: (u32, u32)) -> u32 { let (target, _) = pair; consume(target) }
fn by_closure() -> u32 { let f = |target: u32| consume(target); f(1) }
fn by_for(xs: &[u32]) { for target in xs { consume(target); } }
fn by_if_let(opt: Option<u32>) { if let Some(target) = opt { consume(target); } }
fn by_match(opt: Option<u32>) { match opt { Some(target) => { consume(target); } None => {} } }
#[cfg(windows)]
fn under_enclosing_cfg(target: u32) -> u32 { consume(target) }
";
    let r = check(&[("src/lib.rs", lib), ("src/u.rs", user)], "src/lib.rs", "target");
    assert!(r.complete, "{r:?}");
    assert_eq!(r.set_aside_count, 7);
}

#[test]
fn rust_shadowing_bails_out_on_out_of_scope_before_let_and_const_contexts() {
    let lib = "pub fn target() -> u32 { 1 }\n";
    let cases = [
        ("after block", "fn f() { { let target = 2; drop(target); } drop(target); }\n"),
        ("before let", "fn f() { let x = target(); let target = 3; drop((x, target)); }\n"),
        ("rhs of own let", "fn f() { let target = target(); drop(target); }\n"),
        ("const item", "fn f(target: u32) { const H: fn() -> u32 = target; drop((H, target)); }\n"),
        ("else of if let", "fn f(o: Option<u32>) { if let Some(target) = o { drop(target); } else { target(); } }\n"),
    ];
    for (label, src) in cases {
        let r = check(&[("src/lib.rs", lib), ("src/u.rs", src)], "src/lib.rs", "target");
        assert!(!r.complete, "{label}: {r:?}");
    }
}

#[test]
fn rust_shadowing_bails_out_on_cfg_locals_and_inner_use_statements() {
    let lib = "pub mod m { pub fn target() -> u32 { 2 } }\n";
    // Conditional `#[cfg]` local / param / nested fn -> MUST stay open with 0 set-asides!
    for (label, body) in [
        ("cfg let call", "fn f() -> u32 { #[cfg(windows)] let target = || 2; target() }\n"),
        ("cfg let val", "fn f() { #[cfg(windows)] let target = 2; drop(target); }\n"),
        ("cfg param", "fn f(#[cfg(x)] target: u32) -> u32 { target() }\n"),
        ("cfg nested fn", "fn f() -> u32 { #[cfg(x)] fn target() -> u32 { 2 } target() }\n"),
    ] {
        let r = check_at_line(&[("src/lib.rs", lib), ("src/u.rs", body)], "src/lib.rs", "target", 1);
        assert!(!r.complete, "{label}: {r:?}");
        assert_eq!(r.set_aside_count, 0, "{label}: {r:?}");
    }

    // Inner block `use` or macro containing `use` re-shadows outer local -> MUST stay open!
    for (label, inner) in [
        ("inner use", "{ use crate::m::target; target() }"),
        ("inner glob", "{ use crate::m::*; target() }"),
        ("inner cfg use", "{ #[cfg(x)] use crate::m::target; target() }"),
        ("cfg_if use", "{ cfg_if! { if #[cfg(unix)] { use crate::m::target; } } target() }"),
        ("macro use stmt", "{ bring!(use crate::m::target); target() }"),
        ("raw ident use", "{ use crate::m::r#target; target() }"),
    ] {
        let src = format!("fn f() -> u32 {{ let target = || 3; {inner} }}\n");
        let r = check_at_line(&[("src/lib.rs", lib), ("src/u.rs", &src)], "src/lib.rs", "target", 1);
        assert!(!r.complete, "{label}: {r:?}");
    }

    // Harmless inner blocks (alias to other name, same-block `let` wins over `use`, non-`use` macro) -> SET ASIDE!
    for (label, inner) in [
        ("alias other", "{ use crate::m::target as other; target() }"),
        ("same-block let", "{ use crate::m::target; let target = || 4; target() }"),
        ("println macro", "{ println!(\"{}\", 1); target() }"),
        ("r#use not kw", "{ other!(r#use, 1); target() }"),
    ] {
        let src = format!("fn f() -> u32 {{ let target = || 3; {inner} }}\n");
        let r = check_at_line(&[("src/lib.rs", lib), ("src/u.rs", &src)], "src/lib.rs", "target", 1);
        assert!(r.complete, "{label}: {r:?}");
        assert_eq!(r.set_aside_count, 1, "{label}: {r:?}");
    }
}

#[test]
fn js_ts_python_go_local_shadowing_and_python_global_import_guards() {
    // TS/JS local const, param, for-of.
    let ts_lib = "export function target() { return 1; }\n";
    let ts_use = "\
function a(target: number) { return target + 1; }
function b() { const target = 2; return target; }
function c(xs: number[]) { for (const target of xs) { console.log(target); } }
";
    let r_ts = check(&[("a.ts", ts_lib), ("b.ts", ts_use)], "a.ts", "target");
    assert!(r_ts.complete, "{r_ts:?}");
    assert_eq!(r_ts.set_aside_count, 3);

    // Python param + local assignment -> set aside; `global target` and inner `import` -> stay open!
    let py_lib = "def target():\n    return 1\n";
    let py_ok = "def a(target):\n    return target\ndef b():\n    target = 2\n    return target\n";
    let r_py = check(&[("a.py", py_lib), ("b.py", py_ok)], "a.py", "target");
    assert!(r_py.complete, "{r_py:?}");
    assert_eq!(r_py.set_aside_count, 2);

    let py_global = "def f():\n    global target\n    target = 1\n    return target()\n";
    assert!(!check(&[("a.py", py_lib), ("b.py", py_global)], "a.py", "target").complete);

    let py_inner_imp = "def f(target):\n    from a import target\n    return target()\n";
    assert!(!check(&[("a.py", py_lib), ("b.py", py_inner_imp)], "a.py", "target").complete);

    // Go short var decl + param -> set aside.
    let go_lib = "package p\nfunc target() int { return 1 }\n";
    let go_ok = "package p\nfunc a(target int) int { return target }\nfunc b() int { target := 2; return target }\n";
    let r_go = check(&[("a.go", go_lib), ("b.go", go_ok)], "a.go", "target");
    assert!(r_go.complete, "{r_go:?}");
    assert_eq!(r_go.set_aside_count, 2);
}

// ---- Rule 4: Rust `macro_rules!` non-call positions ----

#[test]
fn rust_macro_rules_sets_aside_fn_decl_attr_and_free_fn_method_call() {
    let src = "\
pub fn main_file() -> u32 { 1 }
pub fn repr() -> u32 { 2 }
macro_rules! world {
    ($t:ty) => {
        #[repr(C)]
        #[my::repr]
        pub struct Wrapped($t);
        impl Wrapped {
            fn main_file(&self) -> u32 {
                self.0.main_file()
            }
        }
    };
}
";
    let r_main = check(&[("src/lib.rs", src)], "src/lib.rs", "main_file");
    assert!(r_main.complete, "{r_main:?}");
    assert_eq!(r_main.set_aside_count, 2);

    let r_repr = check(&[("src/lib.rs", src)], "src/lib.rs", "repr");
    assert!(r_repr.complete, "{r_repr:?}");
    assert_eq!(r_repr.set_aside_count, 2);
}

#[test]
fn rust_macro_rules_keeps_real_calls_nested_macros_and_method_targets_open() {
    // Real bare call, `$crate::` call, nested macro invocation, and range `..name()` MUST stay open!
    for (label, expr) in [
        ("bare call", "main_file()"),
        ("crate path call", "$crate::main_file()"),
        ("nested macro inv", "other!(self.0.main_file())"),
        ("range expr", "..main_file()"),
        ("attr arg call", "#[my_attr(main_file())] struct X;"),
    ] {
        let src = format!(
            "pub fn main_file() -> u32 {{ 1 }}\nmacro_rules! m {{ () => {{ {expr} }}; }}\n"
        );
        let r = check(&[("src/lib.rs", &src)], "src/lib.rs", "main_file");
        assert!(!r.complete, "{label}: {r:?}");
        assert_eq!(r.set_aside_count, 0, "{label}: {r:?}");
        assert_eq!(open_reasons(&r), vec![("src/lib.rs", 2, FrontierReason::MacroOrUnparsed)], "{label}");
    }

    // Method target `World::main_file(&self)`: `.main_file()` inside `macro_rules!` MUST stay open!
    let method_src = "\
pub struct World;
impl World {
    pub fn main_file(&self) -> u32 { 1 }
}
macro_rules! m {
    ($x:expr) => { $x.main_file() };
}
";
    let r_m = check(&[("src/lib.rs", method_src)], "src/lib.rs", "main_file");
    assert!(!r_m.complete, "{r_m:?}");
    assert_eq!(r_m.set_aside_count, 0);

    // Soundness (F4): `#[proc_macro_attribute]` target invoked via `#[macros::target]` in `macro_rules!` MUST stay open!
    let proc_attr = "\
#[proc_macro_attribute]
pub fn target(attr: TokenStream, item: TokenStream) -> TokenStream { item }
macro_rules! make {
    () => { #[macros::target] fn f() {} };
}
";
    let r_pa = check(&[("src/lib.rs", proc_attr)], "src/lib.rs", "target");
    assert!(!r_pa.complete, "{r_pa:?}");
    assert_eq!(r_pa.set_aside_count, 0);
}

#[test]
fn parallel_census_with_nonzero_set_asides_matches_sequential_scan() {
    let mut index = CodeSearchIndex::new();
    let lib = "pub fn helper(a: u32, b: u32) -> u32 { a + b }\n";
    assert!(index.upsert_file("src/lib.rs", lib));
    let paths: Vec<String> = (0..12).map(|i| format!("src/f{i:02}.rs")).collect();
    for p in &paths {
        assert!(index.upsert_file(p.as_str(), "fn u(x: &Other) { x.helper(1); }\n"));
    }
    let syms = index.symbols_in("src/lib.rs");
    let def = syms.iter().find(|s| s.name == "helper").unwrap();
    let r = index.caller_check("src/lib.rs", def, &SymbolGraph::default(), |_| true);
    assert!(r.complete, "{r:?}");
    assert_eq!(r.scanned_files, 13);
    assert_eq!(r.set_aside_count, 12);
    assert_eq!(
        r.format_line(str::to_owned),
        "caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 13 files; 12 set aside)"
    );
}

// ---- Reporting & format_line invariance ----

#[test]
fn format_line_shows_set_aside_count_only_when_nonzero() {
    let mut r = CallerCheckReport::empty();
    r.scanned_files = 5;
    r.settle();
    assert_eq!(
        r.format_line(str::to_owned),
        "caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 5 files)"
    );
    r.set_aside_count = 2;
    assert_eq!(
        r.format_line(str::to_owned),
        "caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 5 files; 2 set aside)"
    );

    let mut p = CallerCheckReport::empty();
    p.scanned_files = 3;
    p.open("src/a.rs".to_owned(), 7, FrontierReason::UnaccountedCall);
    p.settle();
    assert_eq!(
        p.format_line(str::to_owned),
        "caller_check: partial (d1; open frontier: unaccounted_call; sites: src/a.rs:7)"
    );
    p.set_aside_count = 3;
    assert_eq!(
        p.format_line(str::to_owned),
        "caller_check: partial (d1; open frontier: unaccounted_call; sites: src/a.rs:7; 3 set aside)"
    );
}
