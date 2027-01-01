//! The tests that verify a definition and the commands that run them: those that call it, those that reach it through
//! its callers, each with the way there, and where calls find few, those beside its file. Nothing here runs a test.
//!
//! Every test and every caller on the way to one is at a path [`Scope::allows`] whose file reads back through the asking
//! session's backend as indexed; one that doesn't takes the test it leads to with it, unnamed and uncounted.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::sync::PoisonError;

use super::super::super::fs::{Contents, Fs, Stat};
use super::super::super::path;
use super::super::{LINE_BYTES, clip};
use super::Scope;
use super::impact::bounded_list;
use crate::FsError;
use crate::code_search::{SymbolDef, SymbolGraph, WorkspaceCodeSearch};
use crate::pack::provenance::{PathRole, Provenance};
use crate::test_reports::{self, Ecosystem, VerifyCommand, VerifyTarget};

/// Most verify commands one graph's tests are shown with.
pub(super) const MAX_VERIFY_COMMANDS: usize = 3;
/// Most tests looked for through the callers of what is verified, direct ones included.
const MAX_REACHING_TESTS: usize = 8;
/// Most hubs named that the search stopped at: the callers that prove one take a third of the files an answer may name.
/// Others go untold, since a count of them would need the files that prove each.
const MAX_STOPPED_HUBS: usize = 1;
/// Fewer tests than this reached by calls bring in at most this many files that sit beside what is verified.
const FEW_TESTS: usize = 3;

/// How sure it is that a test runs what is verified: the calls between them, or this where only a name ties them.
const BY_NAME_ALONE: usize = usize::MAX;

/// `verify commands, ranked subset (not exhaustive):` and at most [`MAX_VERIFY_COMMANDS`] commands that run the tests
/// `graph` names ([`VerifyTests::commands`]).
pub(in crate::pack::code_search) fn verify_lines(
    search: &WorkspaceCodeSearch,
    graph: &SymbolGraph,
    scope: &Scope<'_>,
) -> String {
    let mut tests = VerifyTests::default();
    tests.add_graph(graph);
    tests.commands(search, scope)
}

/// A test found to verify something: the whole file where it has no name.
struct KnownTest {
    rel: String,
    name: Option<String>,
    /// How many calls away it is.
    calls: usize,
    /// The files of the callers in between; empty for a direct test and one known by its name alone.
    via: Vec<String>,
}

/// The tests found to verify something, each once.
#[derive(Default)]
pub(super) struct VerifyTests {
    known: Vec<KnownTest>,
}

impl VerifyTests {
    /// Takes the test `name` in the file at `rel` (the whole file where there is none), reached through callers in the
    /// files `via`; `false` where it, or its whole file, is known already. A path holding control characters is left out:
    /// no line could show it safely.
    pub(super) fn add(
        &mut self,
        rel: &str,
        name: Option<&str>,
        calls: usize,
        via: Vec<String>,
    ) -> bool {
        let name = name.filter(|name| !name.is_empty());
        let same = |known: &KnownTest| {
            known.rel == rel && (known.name.is_none() || known.name.as_deref() == name)
        };
        if rel.contains(char::is_control) || self.known.iter().any(same) {
            return false;
        }
        self.known.push(KnownTest {
            rel: rel.to_owned(),
            name: name.map(str::to_owned),
            calls,
            via,
        });
        true
    }

    /// Takes each test `graph` names, all direct.
    pub(super) fn add_graph(&mut self, graph: &SymbolGraph) {
        for edge in &graph.tests {
            self.add(&edge.path, edge.symbol.as_deref(), 1, Vec::new());
        }
    }

    /// Finds the tests that reach any of `seeds` through its callers and, where that and the tests already known come
    /// to fewer than [`FEW_TESTS`], the test files that by name are those of `files`. Returns the lines of those found,
    /// `indirect tests:` with the way to each and `nearby tests`, then the line of the hubs the search stopped at, which
    /// names every file that proves one. A direct test gets no line, since the graph's own names it.
    pub(super) fn reach(
        &mut self,
        search: &WorkspaceCodeSearch,
        seeds: &[(String, SymbolDef)],
        files: &[&str],
        under: &str,
        scope: &Scope<'_>,
    ) -> [(String, Provenance); 2] {
        let allow = |rel: &str| scope.allows(search, rel);
        let confirm = |rels: &[&str]| {
            scope.confirm(search, rels.iter().copied());
            rels.iter().map(|rel| scope.read_back_ok(rel)).collect()
        };
        let report = search.reaching_tests(seeds, MAX_REACHING_TESTS, allow, confirm);

        let mut indirect = Vec::new();
        for test in &report.tests {
            let ways: BTreeSet<&String> = test.via.iter().map(|hop| &hop.path).collect();
            let via: Vec<String> = ways.into_iter().cloned().collect();
            if !self.add(&test.path, test.symbol.as_deref(), test.hop, via) || test.via.is_empty() {
                continue;
            }
            indirect.push(scope.capture(|| {
                let shown = scope.shown(PathRole::Via, under, &test.path);
                for hop in &test.via {
                    scope.note(PathRole::Via, &hop.path);
                }
                let name = test.symbol.as_deref().map(|name| format!(" {name}"));
                let via: Vec<&str> = test.via.iter().map(|hop| hop.symbol.as_str()).collect();
                format!(
                    "{shown}:{}{} ({} calls away, via {})",
                    test.line,
                    name.unwrap_or_default(),
                    test.hop,
                    via.join(" <- ")
                )
            }));
        }
        let stopped: Vec<(String, Provenance)> = report
            .stopped_hubs
            .iter()
            .take(MAX_STOPPED_HUBS)
            .map(|hub| {
                scope.capture(|| {
                    let way = hub.via.iter().map(|hop| &hop.path);
                    for path in hub.called_from.iter().chain(way) {
                        scope.note(PathRole::Via, path);
                    }
                    let shown = scope.shown(PathRole::Via, under, &hub.path);
                    format!("{} ({shown})", hub.symbol)
                })
            })
            .collect();
        let nearby = self.nearby(search, files, scope);
        let nearby: Vec<(String, Provenance)> = nearby
            .iter()
            .map(|rel| scope.capture(|| scope.shown(PathRole::Evidence, under, rel)))
            .collect();

        let line = |label: &str, items: &[(String, Provenance)], limit| match items {
            [] => Default::default(),
            _ => bounded_list(label, items, 0, limit),
        };
        let (mut found, mut provenance) = line("indirect tests: ", &indirect, 2 * LINE_BYTES);
        let (beside, paths) = line("nearby tests (by file name alone): ", &nearby, LINE_BYTES);
        found.push_str(&beside);
        provenance.absorb(paths);
        let hubs = line("  not followed past widely called: ", &stopped, LINE_BYTES);
        [(found, provenance), hubs]
    }

    /// Where fewer than [`FEW_TESTS`] are known, takes the test files that by name are those of `files`, and returns
    /// them.
    fn nearby(
        &mut self,
        search: &WorkspaceCodeSearch,
        files: &[&str],
        scope: &Scope<'_>,
    ) -> Vec<String> {
        if self.known.len() >= FEW_TESTS {
            return Vec::new();
        }
        let files: BTreeSet<&str> = files.iter().copied().collect();
        let mut found: Vec<String> = files
            .into_iter()
            .flat_map(|rel| search.nearby_tests(rel, FEW_TESTS, |at| scope.allows(search, at)))
            .filter(|at| !self.known.iter().any(|known| known.rel == *at))
            .collect();
        scope.confirm(search, found.iter().map(String::as_str));
        found.retain(|at| scope.read_back_ok(at) && self.add(at, None, BY_NAME_ALONE, Vec::new()));
        found.truncate(FEW_TESTS);
        found
    }

    /// `verify commands, ranked subset (not exhaustive):` and at most [`MAX_VERIFY_COMMANDS`] commands that run these
    /// tests, failed last time first and each fastest first, as the reports on disk under the workspace root say
    /// ([`test_reports::build_verify_commands`]); where they say nothing to choose by, the surest test comes first. The
    /// reports are read through the scope's backend and policy once per answer, unchanged ones taken from the router's
    /// cache; a router that keeps none ranks by the tests alone. Empty where no runner takes any of them, or the
    /// answer's scope is narrowed by a prefix, so nothing outside the folder the call leased is read.
    pub(super) fn commands(&self, search: &WorkspaceCodeSearch, scope: &Scope<'_>) -> String {
        let mut targets: Vec<VerifyTarget> = self
            .known
            .iter()
            .filter_map(|known| {
                Some(VerifyTarget {
                    ecosystem: ecosystem_of(&known.rel)?,
                    rel_path: known.rel.clone(),
                    test_name: known.name.clone(),
                })
            })
            .collect();
        if targets.is_empty() || scope.prefix.is_some() {
            return String::new();
        }
        // Targets often share manifests and parent directories. Never reuse these reads across commands.
        type Memo<T> = RefCell<HashMap<String, Result<T, FsError>>>;
        struct MemoFs<'a> {
            fs: &'a dyn Fs,
            stats: Memo<Option<Stat>>,
            reads: Memo<Contents>,
            lists: Memo<Vec<Stat>>,
        }
        impl Fs for MemoFs<'_> {
            fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
                self.stats
                    .borrow_mut()
                    .entry(path.to_owned())
                    .or_insert_with(|| self.fs.stat(path))
                    .clone()
            }
            fn read(&self, path: &str) -> Result<Contents, FsError> {
                self.reads
                    .borrow_mut()
                    .entry(path.to_owned())
                    .or_insert_with(|| self.fs.read(path))
                    .clone()
            }
            fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
                self.lists
                    .borrow_mut()
                    .entry(path.to_owned())
                    .or_insert_with(|| self.fs.list(path))
                    .clone()
            }
            fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
                self.fs.write(path, bytes, if_digest)
            }
            fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
                self.fs.delete(path, if_digest)
            }
        }
        let memo_fs = MemoFs {
            fs: scope.fs,
            stats: Memo::default(),
            reads: Memo::default(),
            lists: Memo::default(),
        };
        let root = search.workspace_root();
        let index = scope.reports.get_or_init(|| {
            let Some(cache) = scope.test_reports else {
                return Default::default();
            };
            let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
            test_reports::load_test_reports(&memo_fs, scope.policy, root, &[], Some(&mut cache))
        });
        // With no report to tell them apart, the tests past the first few only name more files.
        if index.reports().is_empty() {
            targets.truncate(MAX_REACHING_TESTS);
        }
        let (mut commands, cached_manifest_reads) = test_reports::build_verify_commands_cached(
            &memo_fs,
            scope.policy,
            root,
            search.generation(),
            index,
            &targets,
        );
        // Reordered only among commands the reports rank alike, so no running total changes.
        for tied in commands.chunk_by_mut(|a, b| {
            (a.last_outcome, a.estimated_duration_ms) == (b.last_outcome, b.estimated_duration_ms)
        }) {
            tied.sort_by_key(|command| self.calls_away(command));
        }
        let lines = test_reports::format_verify_lines(&commands, MAX_VERIFY_COMMANDS);
        if !lines.is_empty() {
            for target in commands
                .iter()
                .take(MAX_VERIFY_COMMANDS)
                .flat_map(|command| &command.targets)
            {
                scope.note(PathRole::Evidence, &target.rel_path);
                // Only the callers in between say that an indirect test verifies anything.
                let same = |known: &&KnownTest| {
                    known.rel == target.rel_path && known.name == target.test_name
                };
                for via in self.known.iter().filter(same).flat_map(|known| &known.via) {
                    scope.note(PathRole::Via, via);
                }
            }
            // The reports that ordered the commands and the manifests that named their runners.
            for report in index.reports() {
                scope.note(PathRole::Metadata, &report.report_path);
            }
            let reads = memo_fs.reads.borrow();
            for (at, _) in reads.iter().filter(|(_, read)| read.is_ok()) {
                if let Some(rel) = path::below(root, at) {
                    scope.note(PathRole::Metadata, rel);
                }
            }
            for rel in &cached_manifest_reads {
                scope.note(PathRole::Metadata, rel);
            }
        }
        lines
            .iter()
            .map(|line| format!("{}\n", clip(line, LINE_BYTES)))
            .collect()
    }

    /// The fewest calls between what is verified and any test `command` runs for it.
    fn calls_away(&self, command: &VerifyCommand) -> usize {
        let runs = |rel: &str| command.targets.iter().any(|t| t.rel_path == rel);
        self.known
            .iter()
            .filter(|known| runs(&known.rel))
            .map(|known| known.calls)
            .min()
            .unwrap_or(BY_NAME_ALONE)
    }
}

/// The ecosystem whose runner takes the test file at `rel`, by its extension.
pub(super) fn ecosystem_of(rel: &str) -> Option<Ecosystem> {
    let (_, ext) = path::name(rel).rsplit_once('.')?;
    match ext {
        "rs" => Some(Ecosystem::Rust),
        "py" => Some(Ecosystem::Python),
        "go" => Some(Ecosystem::Go),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "cts" => Some(Ecosystem::JsTs),
        _ => None,
    }
}
