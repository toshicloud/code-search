//! PR-P4: directional trace depth, read-back and byte-budget behavior.

use super::{
    BlockFit, DefView, Detail, MAX_CONFIRM_FILES, ReadPolicy, Scope, SearchHit, TraceDirection,
    TraceOptions, WorkspaceCodeSearch, def_hit, format_trace, format_trace_with_options,
};
use crate::pack::fs::test_fs::MemFs;

use TraceDirection::{Both, Callees, Callers};

/// Extra edges beyond both ends of a -> b -> c -> d -> e make direction and depth limits observable.
fn indexed_chain() -> (WorkspaceCodeSearch, MemFs) {
    let names = [
        "first", "second", "third", "fourth", "mid", "a", "b", "c", "d", "e", "last",
    ];
    let fs = MemFs::new(&[("/w/last.rs", "pub fn last() {}\n")]);
    for pair in names.windows(2) {
        let (name, next) = (pair[0], pair[1]);
        fs.put(
            &format!("/w/{name}.rs"),
            &format!("use crate::{next}::{next};\npub fn {name}() {{\n    {next}();\n}}\n"),
        );
    }
    let mut search = WorkspaceCodeSearch::new("/w").expect("root");
    search.index_workspace(&fs, None).expect("index");
    (search, fs)
}

fn hit(search: &WorkspaceCodeSearch, name: &str) -> SearchHit {
    def_hit(search.find_defs(name, |_| true).remove(0))
}

fn trace(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    name: &str,
    direction: TraceDirection,
    depth: u8,
) -> String {
    let options = TraceOptions {
        direction,
        depth: Some(depth),
    };
    format_trace_with_options(search, &[hit(search, name)], name, "", scope, options)
}

#[test]
fn default_format_trace_matches_default_options_byte_for_byte() {
    let (search, fs) = indexed_chain();
    let scope = Scope::new(None, &[], None, &fs);
    let hits = [hit(&search, "mid")];
    let legacy = format_trace(&search, &hits, "mid", "", &scope);
    let default =
        format_trace_with_options(&search, &hits, "mid", "", &scope, TraceOptions::default());
    assert_eq!(legacy, default);
    assert_eq!(legacy, trace(&search, &scope, "mid", Both, 2));
    assert!(
        legacy.contains("callers_d2 (static AST depth-2): third.rs:3 third (via fourth)\n"),
        "{legacy}"
    );
    assert!(
        legacy.contains("  third.rs:3 | fourth(); // via fourth\n"),
        "{legacy}"
    );
    assert!(
        !legacy.contains("callees_d2") && !legacy.contains("callers_d3"),
        "{legacy}"
    );
}

#[test]
fn direction_callers_omits_callees_and_walks_depth_4() {
    let (search, fs) = indexed_chain();
    let scope = Scope::new(None, &[], None, &fs);
    let text = trace(&search, &scope, "e", Callers, 4);
    for expected in [
        "callers: d.rs:3 d",
        "callers_d2 (static AST depth-2): c.rs:3 c (via d)",
        "callers_d3: b.rs:3 b (via c)",
        "callers_d4: a.rs:3 a (via b)",
    ] {
        assert!(text.contains(expected), "missing {expected}:\n{text}");
    }
    assert!(
        !text.contains("callees") && !text.contains("callers_d5"),
        "{text}"
    );
}

#[test]
fn direction_callees_omits_callers_and_walks_depth_4() {
    let (search, fs) = indexed_chain();
    let scope = Scope::new(None, &[], None, &fs);
    let text = trace(&search, &scope, "a", Callees, 4);
    for expected in [
        "callees: b (b.rs:2)",
        "callees_d2: c (c.rs:2, via b)",
        "callees_d3: d (d.rs:2, via c)",
        "callees_d4: e (e.rs:2, via d)",
    ] {
        assert!(text.contains(expected), "missing {expected}:\n{text}");
    }
    for forbidden in [
        "caller",
        "tests:",
        "mid.rs",
        "frontier",
        "verify commands",
        "callees_d5",
    ] {
        assert!(!text.contains(forbidden), "unexpected {forbidden}:\n{text}");
    }
}

#[test]
fn direction_both_with_explicit_depth_4_shows_callers_and_callees_up_to_d4() {
    let (search, fs) = indexed_chain();
    let scope = Scope::new(None, &[], None, &fs);
    let text = trace(&search, &scope, "mid", Both, 4);
    let labels: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("callers") || line.starts_with("callees"))
        .map(|line| line.split_once(':').unwrap().0)
        .collect();
    assert_eq!(
        labels,
        [
            "callers",
            "callees",
            "callers_d2 (static AST depth-2)",
            "callers_d3",
            "callers_d4",
            "callees_d2",
            "callees_d3",
            "callees_d4",
        ],
        "{text}"
    );
}

#[test]
fn depth_1_omits_all_transitive_depth_lines() {
    let (search, fs) = indexed_chain();
    let scope = Scope::new(None, &[], None, &fs);
    for direction in [Callers, Callees, Both] {
        let text = trace(&search, &scope, "mid", direction, 1);
        assert_eq!(text.contains("callers:"), direction != Callees, "{text}");
        assert_eq!(text.contains("callees:"), direction != Callers, "{text}");
        assert!(
            !text.contains("callers_d") && !text.contains("callees_d"),
            "{text}"
        );
    }
}

#[test]
fn denied_intermediate_path_hides_downstream_in_trace() {
    let (search, fs) = indexed_chain();
    let policy = ReadPolicy {
        read_denies: vec!["/w/c.rs".into()],
        ..Default::default()
    };
    let scope = Scope::new(None, &[], Some(&policy), &fs);
    for (name, direction, direct, hidden) in [
        ("a", Callees, "callees: b", ["c.rs", "d.rs", "e.rs"]),
        ("e", Callers, "callers: d", ["c.rs", "b.rs", "a.rs"]),
    ] {
        let text = trace(&search, &scope, name, direction, 4);
        assert!(text.contains(direct), "{text}");
        for path in hidden {
            assert!(!text.contains(path), "unexpected {path}:\n{text}");
        }
    }
}

#[test]
fn stale_call_line_filtered_at_depth_3() {
    let (search, fs) = indexed_chain();
    let before = trace(&search, &Scope::new(None, &[], None, &fs), "e", Callers, 4);
    assert!(before.contains("callers_d3: b.rs:3 b (via c)"), "{before}");
    fs.put("/w/b.rs", "pub fn b() {\n    changed();\n}\n");
    let after = trace(&search, &Scope::new(None, &[], None, &fs), "e", Callers, 4);
    assert!(
        after.contains("callers_d2 (static AST depth-2): c.rs"),
        "{after}"
    );
    // Both the stale call and the next step through that stale file must disappear.
    assert!(
        !after.contains("callers_d3") && !after.contains("callers_d4"),
        "{after}"
    );
}

#[test]
fn tight_budget_trims_deepest_levels_before_d1_and_d2() {
    let (search, fs) = indexed_chain();
    let scope = Scope::new(None, &[], None, &fs);
    let hit = hit(&search, "mid");
    let view = DefView {
        search: &search,
        scope: &scope,
        under: "",
        keywords: vec![],
        detail: Detail::Full,
        include_depth2: true,
        caller_check_cap: MAX_CONFIRM_FILES,
        options: TraceOptions {
            direction: Both,
            depth: Some(4),
        },
    };
    for keep in [3, 2] {
        let BlockFit::Ready(block) = view.block_within(&hit, &hit.matched_symbols[0], None) else {
            panic!("expected full trace");
        };
        let depth_bytes: usize = block
            .depth2
            .iter()
            .map(|(line, _)| line)
            .filter(|line| !line.contains("_d4:") && (keep == 3 || !line.contains("_d3:")))
            .map(String::len)
            .sum();
        let room = block.head.text.len()
            + block
                .footer
                .iter()
                .map(|(line, _)| line.len())
                .sum::<usize>()
            + block.caller_check.text.len()
            + block.verify.text.len()
            + depth_bytes;
        let text = block.fit(room).0.text;
        assert_eq!(text.len(), room, "{text}");
        for label in ["callers", "callees"] {
            assert!(
                text.contains(&format!("{label}:")) && text.contains(&format!("{label}_d2")),
                "{text}"
            );
            assert_eq!(text.contains(&format!("{label}_d3:")), keep == 3, "{text}");
            assert!(!text.contains(&format!("{label}_d4:")), "{text}");
        }
    }
}
