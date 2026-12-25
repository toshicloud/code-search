//! Traits in a trace: a trait's `impls:` line, the `dispatch:` line of a method that implements one, and the caller
//! check that calls through it hold open.

use std::sync::RwLock;

use super::{CodeSearchArgs, run_code_search};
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
    let method = ask(&workspace(&types), &traced("Aa::handle"), None).text;
    assert_eq!(
        line_of(&method, "dispatch: "),
        "dispatch: polymorphic boundary Handler::handle (src/handler.rs:2): a call through it may reach any of 8 types"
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
