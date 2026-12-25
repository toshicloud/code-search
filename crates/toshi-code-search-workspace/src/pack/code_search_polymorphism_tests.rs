//! Traits in a trace: a trait's `impls:` line, the `dispatch:` line of a method that implements one, and the caller
//! check that calls through it hold open.

use std::sync::RwLock;

use super::{CodeSearchArgs, CodeSearchServices, run_code_search, run_code_search_with};
use crate::ReadPolicy;
use crate::code_search::{CodeSearchCache, WorkspaceCodeSearch};
use crate::pack::Done;
use crate::pack::fs::test_fs::MemFs;

fn files(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(at, text)| (format!("/w/{at}"), (*text).to_owned()))
        .collect()
}

/// `args` answered over `files` walked and read under `policy`, with no test reports kept.
fn ask(files: &[(String, String)], args: &CodeSearchArgs, policy: Option<&ReadPolicy>) -> Done {
    let fs = MemFs::from_owned(files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    run_code_search(
        &search,
        &CodeSearchCache::default(),
        args,
        &fs,
        "s",
        policy,
        Some("/w"),
    )
    .expect("answered")
}

/// `args` answered over an index of all of `files`, through a backend that now refuses `refused`.
fn ask_refusing(files: &[(String, String)], args: &CodeSearchArgs, refused: &str) -> Done {
    let mut index = WorkspaceCodeSearch::new("/w").expect("a root");
    index
        .index_workspace(&MemFs::from_owned(files), None)
        .expect("indexed");
    let fs = MemFs::from_owned(files).refusing_paths(&[&format!("/w/{refused}")]);
    let (search, cache) = (RwLock::new(index), CodeSearchCache::default());
    let services = CodeSearchServices::indexes(&search, &cache);
    run_code_search_with(services, args, &fs, "s", None, Some("/w")).expect("answered")
}

fn without(files: &[(String, String)], hidden: &str) -> Vec<(String, String)> {
    let kept = |(at, _): &&(String, String)| *at != format!("/w/{hidden}");
    files.iter().filter(kept).cloned().collect()
}

fn line_of<'t>(text: &'t str, label: &str) -> &'t str {
    text.lines()
        .find(|line| line.starts_with(label))
        .unwrap_or_default()
}

fn denying(path: &str) -> ReadPolicy {
    ReadPolicy {
        read_denies: vec![format!("/w/{path}")],
        ..Default::default()
    }
}

/// Every file `done`'s blocks say they name or were made from.
fn named(done: &Done) -> Vec<&str> {
    let mut paths: Vec<&str> = done
        .blocks
        .iter()
        .flat_map(|block| block.provenance.paths())
        .collect();
    paths.sort_unstable();
    paths.dedup();
    paths
}

fn traced(query: &str) -> CodeSearchArgs {
    CodeSearchArgs {
        query: query.to_owned(),
        mode: Some("trace".to_owned()),
        ..CodeSearchArgs::default()
    }
}

fn implementation(ty: &str) -> String {
    format!(
        "use crate::handler::Handler;\npub struct {ty};\nimpl Handler for {ty} {{\n    fn handle(&self) {{}}\n}}\n"
    )
}

fn workspace(types: &[&str]) -> Vec<(String, String)> {
    let mut out = files(&[
        (
            "src/handler.rs",
            "pub trait Handler {\n    fn handle(&self);\n}\n",
        ),
        (
            "src/run.rs",
            "use crate::handler::Handler;\npub fn run_all(h: &dyn Handler) {\n    Handler::handle(h);\n}\n",
        ),
    ]);
    for ty in types {
        out.push((
            format!("/w/src/{}.rs", ty.to_lowercase()),
            implementation(ty),
        ));
    }
    out
}

#[test]
fn a_trait_method_names_the_trait_it_is_reached_through_and_never_certifies_its_callers() {
    let done = ask(&workspace(&["Foo", "Bar"]), &traced("Foo::handle"), None);
    let text = &done.text;
    assert!(
        line_of(text, "dispatch: ").starts_with(
            "dispatch: possible via Handler::handle (src/handler.rs:2) from src/run.rs:3 run_all"
        ),
        "{text}"
    );
    assert_eq!(
        line_of(text, "  or reaches instead: "),
        "  or reaches instead: Bar (src/bar.rs:3)",
        "{text}"
    );
    assert!(
        line_of(text, "caller_check: ").starts_with("caller_check: partial"),
        "{text}"
    );
    assert!(
        !line_of(text, "callers: ").contains("run_all"),
        "a possible caller is no proven one: {text}"
    );
    let paths = named(&done);
    for path in ["src/handler.rs", "src/run.rs", "src/foo.rs", "src/bar.rs"] {
        assert!(paths.contains(&path), "{path}: {paths:?}");
    }
}

#[test]
fn a_trait_lists_its_implementing_types_until_there_are_too_many_to_mean_anything() {
    let done = ask(&workspace(&["Foo", "Bar"]), &traced("Handler"), None);
    assert_eq!(
        line_of(&done.text, "impls: "),
        "impls: Bar src/bar.rs:3-5 (handle), Foo src/foo.rs:3-5 (handle)",
        "{}",
        done.text
    );
    assert!(named(&done).contains(&"src/bar.rs"));

    let types = ["Aa", "Bb", "Cc", "Dd", "Ee", "Ff", "Gg", "Hh"];
    let seven = ask(&workspace(&types[..7]), &traced("Handler"), None).text;
    assert!(
        line_of(&seven, "impls: ").contains("Gg src/gg.rs") && !seven.contains("boundary"),
        "{seven}"
    );
    let done = ask(&workspace(&types), &traced("Handler"), None);
    assert_eq!(
        line_of(&done.text, "impls: "),
        "impls: polymorphic boundary, 8 types: Aa src/aa.rs:3-5, Bb src/bb.rs:3-5, Cc src/cc.rs:3-5, ... +5 more"
    );
    let method = ask(&workspace(&types), &traced("Aa::handle"), None);
    assert_eq!(
        line_of(&method.text, "dispatch: "),
        "dispatch: polymorphic boundary Handler::handle (src/handler.rs:2): a call through it may reach any of 8 types"
    );
    for ty in types {
        let path = format!("src/{}.rs", ty.to_lowercase());
        assert!(named(&done).contains(&path.as_str()), "impls: {path}");
        assert!(named(&method).contains(&path.as_str()), "dispatch: {path}");
    }
}

#[test]
fn a_boundary_past_eight_types_is_a_floor_backed_by_nine_files() {
    let types = ["Aa", "Bb", "Cc", "Dd", "Ee", "Ff", "Gg", "Hh", "Ii", "Jj"];
    let ten = workspace(&types);
    for (query, label, line) in [
        (
            "Handler",
            "impls: ",
            "impls: polymorphic boundary, 8+ types: Aa src/aa.rs:3-5, Bb src/bb.rs:3-5, Cc src/cc.rs:3-5, ...",
        ),
        (
            "Aa::handle",
            "dispatch: ",
            "dispatch: polymorphic boundary Handler::handle (src/handler.rs:2): a call through it may reach any of 8+ types",
        ),
    ] {
        let args = traced(query);
        let done = ask(&ten, &args, None);
        assert_eq!(line_of(&done.text, label), line, "{}", done.text);
        for ty in &types[..9] {
            let path = format!("src/{}.rs", ty.to_lowercase());
            assert!(named(&done).contains(&path.as_str()), "{query}: {path}");
        }
        // A file the asker can't read, or that no longer reads back, is counted no more than one that isn't there.
        for hidden in ["src/bb.rs", "src/jj.rs"] {
            let policy = denying(hidden);
            let absent = without(&ten, hidden);
            assert_eq!(
                ask(&ten, &args, Some(&policy)),
                ask(&absent, &args, Some(&policy)),
                "{query}: {hidden}"
            );
            let refused = ask_refusing(&ten, &args, hidden);
            assert_eq!(
                line_of(&refused.text, label),
                line_of(&ask(&absent, &args, None).text, label),
                "{query}: {hidden}"
            );
            assert!(!named(&refused).contains(&hidden), "{query}: {hidden}");
        }
        let eight = ask_refusing(&workspace(&types[..9]), &args, "src/bb.rs");
        assert!(
            line_of(&eight.text, label).contains(" 8 types"),
            "{}",
            eight.text
        );
    }
}

#[test]
fn a_way_to_a_trait_through_another_file_is_told_of_and_lost_with_it() {
    let text = [
        ("src/base.ts", "export interface Base { go(): void }\n"),
        (
            "src/mid.ts",
            "import { Base } from './base';\nexport class Mid implements Base { stop() {} }\n",
        ),
        (
            "src/foo.ts",
            "import { Mid } from './mid';\nexport class Foo extends Mid { go() {} }\n",
        ),
    ];
    let all = files(&text);
    let done = ask(&all, &traced("Foo.go"), None);
    assert_eq!(
        line_of(&done.text, "dispatch: "),
        "dispatch: possible via Base::go (src/base.ts:1)",
        "{}",
        done.text
    );
    // As a step on the way, whatever else in the answer names it.
    let on_the_way = |done: &Done| {
        let mut blocks = done.blocks.iter();
        blocks.any(|block| block.provenance.via.contains("src/mid.ts"))
    };
    assert!(on_the_way(&done), "{:?}", done.blocks);

    let done = ask_refusing(&all, &traced("Foo.go"), "src/mid.ts");
    assert!(done.text.contains("src/foo.ts:2"), "{}", done.text);
    assert!(!done.text.contains("dispatch: "), "{}", done.text);
    assert!(!named(&done).contains(&"src/mid.ts"), "{:?}", named(&done));

    // Another way there, through a file that does read back, is still found.
    let mut two = all.clone();
    two[2].1 = "import { Mid } from './mid';\nimport { Side } from './side';\nexport class Foo extends Mid implements Side { go() {} }\n".to_owned();
    two.extend(files(&[(
        "src/side.ts",
        "import { Base } from './base';\nexport interface Side extends Base { stop(): void }\n",
    )]));
    let done = ask_refusing(&two, &traced("Foo.go"), "src/mid.ts");
    assert!(
        line_of(&done.text, "dispatch: ").starts_with("dispatch: possible via Base::go"),
        "{}",
        done.text
    );
    let paths = named(&done);
    assert!(
        paths.contains(&"src/side.ts") && !paths.contains(&"src/mid.ts"),
        "{paths:?}"
    );
}

#[test]
fn a_denied_implementation_or_trait_is_told_of_no_more_than_an_absent_one() {
    for (query, hidden) in [
        ("Foo::handle", "src/bar.rs"),
        ("Handler", "src/bar.rs"),
        ("Foo::handle", "src/handler.rs"),
        ("Foo::handle", "src/run.rs"),
    ] {
        let all = workspace(&["Foo", "Bar"]);
        let absent: Vec<_> = all
            .iter()
            .filter(|(at, _)| *at != format!("/w/{hidden}"))
            .cloned()
            .collect();
        let policy = denying(hidden);
        let denied = ask(&all, &traced(query), Some(&policy));
        assert_eq!(
            denied,
            ask(&absent, &traced(query), Some(&policy)),
            "{query}"
        );
        assert!(!denied.text.contains(hidden), "{}", denied.text);
    }
}
