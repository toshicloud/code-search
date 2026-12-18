use super::super::format_hits;
use super::*;
use crate::ReadPolicy;
use crate::pack::fs::test_fs::MemFs;

fn workspace(files: &[(&str, &str)]) -> (MemFs, WorkspaceCodeSearch) {
    let files: Vec<_> = files
        .iter()
        .map(|(path, text)| (format!("/ws/{path}"), text.to_string()))
        .collect();
    let fs = MemFs::from_owned(&files);
    let mut search = WorkspaceCodeSearch::new("/ws").unwrap();
    search.index_workspace(&fs, None).unwrap();
    (fs, search)
}

fn answer(search: &WorkspaceCodeSearch, scope: &Scope<'_>, query: &str, under: &str) -> String {
    let args = CodeSearchArgs {
        mode: Some("slice".into()),
        query: query.into(),
        ..Default::default()
    };
    format_hits(search, &args, &[], under, scope)
}

const COMPUTE: &str = "fn compute(input: i32) -> i32 {
    let start = input + 1;
    let unrelated = 10;
    let label = \"start\";
    let scaled = start * 2;
    let total = scaled + 1;
    report(total);
    total
}
fn other() { unrelated(); }
";

#[test]
fn rust_anchor_infers_the_binding_and_keeps_both_directions() {
    let (fs, search) = workspace(&[("src/calc.rs", COMPUTE)]);
    let scope = Scope::new(Some("src"), &[], None, &fs);
    let out = answer(&search, &scope, "./app/src/calc.rs:5 scaled", "app");
    assert_eq!(out, answer(&search, &scope, "src/calc.rs:5", "app"));
    assert_eq!(
        out,
        "slice: app/src/calc.rs:1-9 [compute] seed=scaled (6/9 lines)
L1: fn compute(input: i32) -> i32 {
L2:     let start = input + 1;
... (2 lines omitted)
L5:     let scaled = start * 2;
L6:     let total = scaled + 1;
L7:     report(total);
L8:     total
"
    );
}

#[test]
fn symbol_seed_and_file_suffix_choose_the_requested_definition() {
    let (fs, search) = workspace(&[
        ("src/calc.rs", COMPUTE),
        ("lib.rs", "fn pipeline(input: i32) { log(input); }"),
    ]);
    let scope = Scope::new(None, &[], None, &fs);
    let out = answer(&search, &scope, "compute scaled", "");
    assert!(
        out.contains("L2:     let start") && out.contains("L7:     report(total)"),
        "{out}"
    );
    assert_eq!(out, answer(&search, &scope, "calc.rs::compute scaled", ""));
    let inferred = answer(&search, &scope, "compute", "");
    assert!(
        inferred.contains("seed=input,total") && inferred.contains("L5:     let scaled"),
        "{inferred}"
    );
    assert!(!inferred.contains("unrelated"));
    let (fs, search) = workspace(&[
        ("src/calc.rs", COMPUTE),
        ("other.rs", "fn compute(x: i32) { log(x); }"),
    ]);
    let scope = Scope::new(None, &[], None, &fs);
    assert_eq!(out, answer(&search, &scope, "calc.rs::compute scaled", ""));
    assert_eq!(
        UNRESOLVED,
        answer(&search, &scope, "absent.rs::compute scaled", "")
    );
}

#[test]
fn typescript_anchor_keeps_assignments_and_ignores_type_names_and_comments() {
    let source = "function pipeline(input: number) {
  const base = input * 2;
  const noise: base = 1;
  // base
  let value = base;
  value += 3;
  const result = value + 1;
  return result;
}
";
    let (fs, search) = workspace(&[("app.ts", source)]);
    let out = answer(
        &search,
        &Scope::new(None, &[], None, &fs),
        "app.ts:6 value",
        "",
    );
    for text in [
        "[pipeline] seed=value",
        "L2:   const base",
        "L5:   let value",
        "L6:   value +=",
        "L7:   const result",
        "L8:   return result",
    ] {
        assert!(out.contains(text), "{text}: {out}");
    }
    assert!(!out.contains("noise") && !out.contains("//"), "{out}");
}

#[test]
fn line_targets_find_methods_inside_type_bodies() {
    let (fs, search) = workspace(&[
        (
            "app.rs",
            "impl Config {\n    fn show(&self) {\n        let value = 2;\n        report(value);\n    }\n}",
        ),
        (
            "app.py",
            "class Config:\n    def show(self):\n        value = 2\n        report(value)\n",
        ),
        (
            "app.ts",
            "class Config {\n    show() {\n        const value = 2;\n        report(value);\n    }\n}",
        ),
    ]);
    let scope = Scope::new(None, &[], None, &fs);
    for query in ["app.rs:4 value", "app.py:4 value", "app.ts:4 value"] {
        let out = answer(&search, &scope, query, "");
        assert!(
            out.contains("[show] seed=value") && out.contains("value = 2"),
            "{query}: {out}"
        );
    }
}

#[test]
fn branch_values_link_the_binding_to_both_inputs() {
    let source = "fn choose(flag: bool) {
    let first = one();
    let second = two();
    let result = if flag {
        noise();
        first
    } else {
        second
    };
    report(result);
    let other;
    other = match flag {
        true => first,
        false => { second }
    };
    report(other);
}";
    let (fs, search) = workspace(&[("app.rs", source)]);
    let scope = Scope::new(None, &[], None, &fs);
    for (query, branches) in [
        ("app.rs:10 result", ["L6:", "L8:"]),
        ("app.rs:16 other", ["L13:", "L14:"]),
    ] {
        let out = answer(&search, &scope, query, "");
        for text in ["let first", "let second"].into_iter().chain(branches) {
            assert!(out.contains(text), "{query}: {out}");
        }
        assert!(!out.contains("noise"), "{out}");
    }
}

#[test]
fn loop_backedges_connect_later_writes_to_earlier_reads() {
    let source = "fn run(mut value: i32) {
    while ready() {
        report(value);
        value = next();
    }
    while waiting() {
        value = unrelated();
    }
}";
    let (fs, search) = workspace(&[("app.rs", source)]);
    let scope = Scope::new(None, &[], None, &fs);
    for query in ["app.rs:3 value", "app.rs:4 value"] {
        let out = answer(&search, &scope, query, "");
        assert!(
            out.contains("report(value)") && out.contains("value = next()"),
            "{query}: {out}"
        );
        assert!(!out.contains("unrelated"), "{out}");
    }
}

#[test]
fn enclosing_control_headers_and_pattern_definitions_survive() {
    let source = "fn pipeline(values: Vec<Option<i32>>, enabled: bool) {
    let mut total = 0;
    for item in values {
        if enabled {
            notify();
            match item {
                Some(n) => {
                    total += n;
                }
                None => unrelated(),
            }
        }
    }
    report(total);
}
";
    let (fs, search) = workspace(&[("logic.rs", source)]);
    let out = answer(
        &search,
        &Scope::new(None, &[], None, &fs),
        "logic.rs:8 total",
        "",
    );
    for text in [
        "let mut total",
        "for item",
        "if enabled",
        "match item",
        "Some(n)",
        "total += n",
        "report(total)",
    ] {
        assert!(out.contains(text), "{text}: {out}");
    }
    assert!(
        !out.contains("notify") && !out.contains("unrelated"),
        "{out}"
    );
}

#[test]
fn python_nested_function_is_isolated_and_retains_multiline_signature() {
    let source = "def outer():
    def inner(
        item: int,
    ):
        left = item + 1
        skip()
        right = left * 3
        return right
    return inner(2)
";
    let (fs, search) = workspace(&[("nested.py", source)]);
    let out = answer(
        &search,
        &Scope::new(None, &[], None, &fs),
        "nested.py:7",
        "",
    );
    for text in [
        "[inner] seed=right",
        "L3:         item: int,",
        "L5:         left",
        "L8:         return right",
    ] {
        assert!(out.contains(text), "{text}: {out}");
    }
    assert!(
        !out.contains("outer") && !out.contains("skip()") && !out.contains("inner(2)"),
        "{out}"
    );
}

#[test]
fn long_slice_is_bounded_at_whole_lines_and_sanitized() {
    let mut source = String::from("fn pipeline(input: i32) {\n");
    for i in 0..400 {
        let _ = writeln!(
            source,
            "    report(input, \"値{i}{}\u{200b}\");",
            "例".repeat(12)
        );
    }
    source.push_str("}\n");
    let (fs, search) = workspace(&[("large.rs", &source)]);
    let out = answer(
        &search,
        &Scope::new(None, &[], None, &fs),
        "large.rs:1 input",
        "",
    );
    assert!(
        out.len() <= TRACE_MAX_BYTES && out.ends_with("... (slice truncated)\n"),
        "{out}"
    );
    assert!(out.contains("値0") && !out.contains('\u{200b}'));
}

#[test]
fn missing_targets_and_non_code_are_diagnosed() {
    let (fs, search) = workspace(&[("notes.md", "# Notes\n"), ("calc.rs", COMPUTE)]);
    let scope = Scope::new(None, &[], None, &fs);
    for (query, expected) in [
        ("notes.md:1", "no AST grammar"),
        ("not_here", "unresolved"),
        ("calc.rs:90", "no enclosing function"),
        ("calc.rs:2 absent", "no matching variable"),
    ] {
        let out = answer(&search, &scope, query, "");
        assert!(out.contains(expected), "{query}: {out}");
    }
}

#[test]
fn denied_gone_and_changed_targets_never_reveal_their_path_or_source() {
    let (fs, search) = workspace(&[("private/calc.rs", COMPUTE)]);
    let policy = ReadPolicy {
        read_denies: vec!["/ws/private".into()],
        ..Default::default()
    };
    let gone = ["private/calc.rs".into()];
    let (other, _) = workspace(&[("private/calc.rs", "fn changed() {}")]);
    for scope in [
        Scope::new(None, &[], Some(&policy), &fs),
        Scope::new(None, &gone, None, &fs),
        Scope::new(Some("public"), &[], None, &fs),
        Scope::new(None, &[], None, &other),
    ] {
        for query in [
            "private/calc.rs:5 scaled",
            "compute scaled",
            "calc.rs::compute",
        ] {
            let out = answer(&search, &scope, query, "");
            assert_eq!(out, UNRESOLVED);
            assert!(
                !out.contains("private") && !out.contains("calc.rs") && !out.contains("compute")
            );
        }
    }
}
