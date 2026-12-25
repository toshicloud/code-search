//! The tests that reach a definition through its callers: a best-first walk up the reverse call graph, at most
//! [`MAX_HOPS`] calls away, that stops at hubs. And the tests that sit beside a file, for where no call reaches one.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};

use super::module::parent;
use super::{GraphCaps, is_test_file_path};
use crate::engine::CodeSearchIndex;
use crate::engine::ast::is_parseable_path;
use crate::engine::symbols::SymbolDef;

/// Most calls between a test and the definition it reaches; a direct test is one.
const MAX_HOPS: usize = 3;
/// A caller called from more places than this is a hub: what reaches it says little of any one thing it calls.
const HUB_FAN_IN_CAP: usize = 20;
/// Most definitions whose callers are read.
const EXPAND_BUDGET: usize = 64;

/// One caller between a definition and a test that reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestHop {
    pub path: String,
    pub symbol: String,
    /// The line it calls the definition before it on.
    pub line: usize,
}

/// A test that reaches a definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachingTest {
    pub path: String,
    pub line: usize,
    pub symbol: Option<String>,
    /// How many calls away it is: `1` for a direct test.
    pub hop: usize,
    /// The callers in between, the definition's own first; empty for a direct test.
    pub via: Vec<TestHop>,
}

/// A caller too widely called for its own callers to be followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoppedHub {
    pub path: String,
    pub symbol: String,
}

/// What [`CodeSearchIndex::reaching_tests`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReachingTests {
    /// Nearest first.
    pub tests: Vec<ReachingTest>,
    pub stopped_hubs: Vec<StoppedHub>,
}

/// A definition whose callers are still to be read, ordered best first: fewest hops, then in the same folder or
/// package as what was asked for, then least widely named; the rest only keeps the order total.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Candidate {
    hop: usize,
    elsewhere: bool,
    in_degree: usize,
    path: String,
    start_line: usize,
    name: String,
    /// Its place in the walk's nodes.
    node: usize,
}

/// A definition the walk reached: how, and from which node.
struct Node {
    def: SymbolDef,
    hop: Option<(TestHop, usize)>,
}

impl CodeSearchIndex {
    /// The tests, at most `cap`, that reach any of `seeds` (each a file and a definition in it) through at most three
    /// calls, nearest first, in paths `allow_path` admits.
    pub fn reaching_tests(
        &self,
        seeds: &[(String, SymbolDef)],
        cap: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> ReachingTests {
        let mut report = ReachingTests::default();
        let mut nodes: Vec<Node> = Vec::new();
        let mut heap = BinaryHeap::new();
        let mut visited = HashSet::new();
        for (path, def) in seeds.iter().filter(|(path, _)| allow_path(path)) {
            if visited.insert((path.clone(), def.name.clone(), def.start_line)) {
                heap.push(Reverse(Candidate {
                    hop: 0,
                    elsewhere: false,
                    in_degree: 0,
                    path: path.clone(),
                    start_line: def.start_line,
                    name: def.name.clone(),
                    node: nodes.len(),
                }));
                nodes.push(Node { def: def.clone(), hop: None });
            }
        }
        let caps = GraphCaps { callers: HUB_FAN_IN_CAP + 1, tests: HUB_FAN_IN_CAP + 1, callees: 0 };
        let mut found = HashSet::new();
        for _ in 0..EXPAND_BUDGET {
            if report.tests.len() >= cap {
                break;
            }
            let Some(Reverse(at)) = heap.pop() else { break };
            let mut graph = self.symbol_graph(&at.path, &nodes[at.node].def, caps, &allow_path);
            if graph.callers.len() + graph.tests.len() > HUB_FAN_IN_CAP {
                if at.hop > 0 {
                    report.stopped_hubs.push(StoppedHub { path: at.path, symbol: at.name });
                    continue;
                }
                // What was asked for is followed however widely it is called, through its best callers alone.
                graph.callers.truncate(HUB_FAN_IN_CAP);
            }
            let hop = at.hop + 1;
            for edge in graph.tests {
                if report.tests.len() < cap && found.insert((edge.path.clone(), edge.symbol.clone().ok_or(edge.line))) {
                    let via = via_chain(&nodes, at.node);
                    report.tests.push(ReachingTest { path: edge.path, line: edge.line, symbol: edge.symbol, hop, via });
                }
            }
            if hop == MAX_HOPS {
                continue;
            }
            for edge in graph.callers {
                let Some(name) = edge.symbol else { continue };
                let def = self
                    .symbols_in(&edge.path)
                    .iter()
                    .filter(|s| s.name == name && (s.start_line..=s.end_line).contains(&edge.line))
                    .min_by_key(|s| s.end_line - s.start_line)
                    .cloned();
                let Some(def) = def.filter(|d| visited.insert((edge.path.clone(), name.clone(), d.start_line))) else {
                    continue;
                };
                heap.push(Reverse(Candidate {
                    hop,
                    elsewhere: !seeds.iter().any(|(seed, _)| same_unit(seed, &edge.path)),
                    in_degree: self.naming_sites(&name, HUB_FAN_IN_CAP + 1, &allow_path),
                    path: edge.path.clone(),
                    start_line: def.start_line,
                    name: name.clone(),
                    node: nodes.len(),
                }));
                let step = TestHop { path: edge.path, symbol: name, line: edge.line };
                nodes.push(Node { def, hop: Some((step, at.node)) });
            }
        }
        report
    }

    /// How many admitted sites name `name`, counted up to `cap`: a cheap bound on how widely it is called.
    fn naming_sites(&self, name: &str, cap: usize, allow_path: &impl Fn(&str) -> bool) -> usize {
        self.graph_view().refs_named(name).filter(|g| allow_path(g.path)).take(cap).count()
    }

    /// The test files, at most `cap` and the closest package's first, that by name and place are `path`'s own:
    /// `src/a_tests.rs`, `src/a/tests.rs`, `tests/a.rs`, `test_a.py`, `a.test.ts` or `ATest.java` for `src/a.rs` and its
    /// like. It is the weakest evidence: nothing says such a test runs any of the file.
    pub fn nearby_tests(&self, path: &str, cap: usize, allow_path: impl Fn(&str) -> bool) -> Vec<String> {
        let dir = parent(path);
        // `src/a/mod.rs` and `src/a/index.ts` are the module `a`.
        let (dir, subject) = match stem(path) {
            "mod" | "index" | "__init__" => (parent(dir), dir.rsplit('/').next().unwrap_or(dir)),
            stem => (dir, stem),
        };
        // Data beside a test, or named like one, runs nothing.
        if subject.is_empty() || matches!(subject, "lib" | "main") || is_test_file_path(path) || !is_parseable_path(path) {
            return Vec::new();
        }
        let own_folder = if dir.is_empty() { subject.to_owned() } else { format!("{dir}/{subject}") };
        let mut tests: Vec<String> = self
            .live_docs()
            .map(|(_, doc)| doc.path())
            .filter(|at| is_test_file_path(at) && is_parseable_path(at) && allow_path(at))
            .filter(|at| {
                let named = tested_subject(stem(at)).eq_ignore_ascii_case(subject);
                (named && (same_unit(path, at) || in_test_folder_above(path, at)))
                    || (parent(at) == own_folder && stem(at) == "tests")
            })
            .map(str::to_owned)
            .collect();
        tests.sort_unstable_by(|a, b| (Reverse(package(a).len()), a).cmp(&(Reverse(package(b).len()), b)));
        tests.truncate(cap);
        tests
    }
}

/// The callers from the definition asked for up to `node`, itself included.
fn via_chain(nodes: &[Node], node: usize) -> Vec<TestHop> {
    let mut chain = Vec::new();
    let mut at = node;
    while let Some((step, from)) = &nodes[at].hop {
        chain.push(step.clone());
        at = *from;
    }
    chain.reverse();
    chain
}

/// Whether two files sit in one folder or one package: the folder above their `src` or test folder.
fn same_unit(a: &str, b: &str) -> bool {
    parent(a) == parent(b) || package(a) == package(b)
}

/// Whether the test at `test` is in the test folder of a package that holds `path` somewhere below it, as a
/// repository's `tests` beside `app/core.py` is.
fn in_test_folder_above(path: &str, test: &str) -> bool {
    let package = package(test);
    let first = test[package.len()..].trim_start_matches('/').split('/').next().unwrap_or_default();
    matches!(first, "tests" | "test" | "__tests__" | "spec")
        && (package.is_empty() || path.strip_prefix(package).is_some_and(|rest| rest.starts_with('/')))
}

fn package(path: &str) -> &str {
    let mut end = 0;
    for segment in path.split('/') {
        if matches!(segment, "src" | "lib" | "tests" | "test" | "__tests__" | "spec") {
            return path[..end].trim_end_matches('/');
        }
        end += segment.len() + 1;
    }
    parent(path)
}

fn stem(path: &str) -> &str {
    let file = path.rsplit('/').next().unwrap_or(path);
    file.split('.').next().unwrap_or(file)
}

/// The name of what a test file's stem says it tests: `a` for `a_test`, `a_tests`, `test_a`, `aTest` and `a`.
fn tested_subject(stem: &str) -> &str {
    let stem = stem.strip_prefix("test_").unwrap_or(stem);
    ["_tests", "_test", "Tests", "Test"].iter().find_map(|end| stem.strip_suffix(end)).unwrap_or(stem)
}
