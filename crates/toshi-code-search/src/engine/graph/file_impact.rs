//! The files that depend on one file, by its imports and the references to the symbols it defines.
//!
//! A file depends on the target when one of its imports names the target's module, or one of its reference sites
//! scores as reaching a symbol the target defines. Every path the report names passes the caller's `allow_path`.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};

use super::{GraphView, SymRec, Target, module_matches};
use crate::engine::symbols::SymbolKind;

/// How many reference lines a dependent keeps as samples.
const MAX_SAMPLE_LINES: usize = 5;

/// One file that imports names from, or references symbols of, the file a report is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependentFile {
    pub path: String,
    /// The names the file imports from the target, sorted and deduplicated.
    pub imported_names: Vec<String>,
    /// How many reference sites of the target's symbols the file holds.
    pub call_count: usize,
    /// Up to five of those sites' lines, sorted.
    pub sample_lines: Vec<usize>,
    pub is_test: bool,
}

/// What one file's change can reach: its defined symbols, its dependents and the tests among them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileImpactReport {
    pub target_path: String,
    /// The target's top-level symbols, in declaration order.
    pub defined_symbols: Vec<String>,
    /// The dependents, best first and cut to the caller's cap.
    pub dependent_files: Vec<DependentFile>,
    /// Every dependent that is a test file, best first.
    pub related_tests: Vec<String>,
    /// How many dependents it has, before the cap.
    pub total_dependents: usize,
}

/// What one dependent has gathered so far.
#[derive(Default)]
struct Acc {
    imported_names: BTreeSet<String>,
    call_count: usize,
    lines: BTreeSet<usize>,
}

impl<'a> GraphView<'a> {
    /// The files depending on `rel_path`, in paths `allow_path` admits and cut to `cap`.
    pub fn file_impact(
        &self,
        rel_path: &str,
        cap: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> FileImpactReport {
        let mut report = FileImpactReport { target_path: rel_path.to_owned(), ..FileImpactReport::default() };
        if !allow_path(rel_path) {
            return report;
        }
        let Some(target_entry) = self.entry(rel_path) else {
            return report;
        };

        let own: Vec<SymRec<'a>> = target_entry.syms().filter(|s| s.kind != SymbolKind::Impl).collect();
        let mut top: Vec<_> = own.iter().filter(|s| s.container.is_none()).collect();
        if top.is_empty() {
            top = own.iter().collect();
        }
        top.sort_by_key(|s| s.start_line);
        let mut seen_names = HashSet::new();
        report.defined_symbols =
            top.iter().map(|s| s.name).filter(|name| seen_names.insert(*name)).map(str::to_owned).collect();

        let mut accs: HashMap<&str, Acc> = HashMap::new();
        for (other_path, other_entry) in self.all_live_files() {
            if other_path == rel_path || !allow_path(other_path) {
                continue;
            }
            for imp in other_entry.imps() {
                let imp = imp.view;
                if !module_matches(other_path, imp.module, rel_path) {
                    continue;
                }
                let name = if imp.imported.is_empty() { imp.local } else { imp.imported };
                if !name.is_empty() {
                    accs.entry(other_path).or_default().imported_names.insert(name.to_owned());
                }
            }
        }

        let mut counted: HashSet<(&str, usize)> = HashSet::new();
        for sym in &own {
            let name = sym.name;
            let target = Target { path: rel_path, name, container: sym.container, start_line: sym.start() };
            for g in self.refs_named(name) {
                let g_path = g.path;
                if g_path == rel_path || !allow_path(g_path) || counted.contains(&(g_path, g.ref_idx as usize)) {
                    continue;
                }
                let Some(view) = self.view(&g) else { continue };
                if self.score(&target, &view, &allow_path).is_none() {
                    continue;
                }
                counted.insert((g_path, g.ref_idx as usize));
                let acc = accs.entry(g_path).or_default();
                acc.call_count += 1;
                acc.lines.insert(view.site.line());
            }
        }

        let mut dependents: Vec<DependentFile> = accs
            .into_iter()
            .filter_map(|(path, acc)| {
                let entry = self.entry(path)?;
                Some(DependentFile {
                    path: path.to_owned(),
                    imported_names: acc.imported_names.into_iter().collect(),
                    call_count: acc.call_count,
                    sample_lines: acc.lines.into_iter().take(MAX_SAMPLE_LINES).collect(),
                    is_test: entry.is_test_file(path),
                })
            })
            .collect();
        dependents.sort_by(|a, b| {
            (Reverse(a.call_count), Reverse(a.imported_names.len()), a.is_test, &a.path).cmp(&(
                Reverse(b.call_count),
                Reverse(b.imported_names.len()),
                b.is_test,
                &b.path,
            ))
        });

        report.total_dependents = dependents.len();
        let mut tests: Vec<&DependentFile> = dependents.iter().filter(|d| d.is_test).collect();
        tests.sort_by(|a, b| {
            (Reverse(a.call_count), Reverse(a.imported_names.len()), &a.path).cmp(&(
                Reverse(b.call_count),
                Reverse(b.imported_names.len()),
                &b.path,
            ))
        });
        report.related_tests = tests.into_iter().map(|d| d.path.clone()).collect();
        dependents.truncate(cap);
        report.dependent_files = dependents;
        report
    }
}

