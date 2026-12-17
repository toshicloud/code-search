//! Facts shared by all scored sites and candidate definitions in one graph query.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use super::{
    GENERIC_NAMES, GraphView, ModuleEvidence, RefView, SELF_RECEIVERS, SymbolKind, TYPE_KINDS, Target,
    SymId, SymPool, is_js_ts_path, parent, starts_upper,
};

type Owner = (usize, usize);

#[derive(Clone, Copy)]
pub(super) struct PreparedTarget<'a> {
    nested_owner: Option<Owner>,
    is_generic: bool,
    target_parent: &'a str,
}

impl<'a> PreparedTarget<'a> {
    pub(super) fn new(graph: &GraphView<'_>, target: &Target<'a>) -> Self {
        let nested_owner = Self::nested_owner(graph, target);
        Self { nested_owner, is_generic: GENERIC_NAMES.contains(&target.name), target_parent: parent(target.path) }
    }

    /// The innermost enclosing Rust function, unless the container names a type.
    fn nested_owner(graph: &GraphView<'_>, target: &Target<'_>) -> Option<Owner> {
        let tc = target.container.filter(|_| target.path.ends_with(".rs"))?;
        let file = graph.entry(target.path)?;
        let mut owner: Option<(usize, usize)> = None;
        for i in 0..file.sym_count() {
            let Some(s) = file.sym(i).filter(|s| s.name == tc && s.start() <= target.start_line && target.start_line <= s.end()) else {
                continue;
            };
            if TYPE_KINDS.contains(&s.kind) { return None; }
            if s.kind == SymbolKind::Function
                && !(s.name == target.name && s.start() == target.start_line)
                && owner.is_none_or(|(os, oe)| s.end().saturating_sub(s.start()) < oe.saturating_sub(os))
            {
                owner = Some((s.start(), s.end()));
            }
        }
        owner
    }

    #[inline]
    pub(super) fn rust_nested_fn_in_scope(&self, target: &Target<'_>, view: &RefView<'_, '_>) -> Option<bool> {
        let (os, oe) = self.nested_owner?;
        Some(view.path == target.path && view.receiver.is_none() && view.site.line() >= os && view.site.line() <= oe)
    }
}

// Distinct containers can define the same method on the same line.
type TargetKey<'a> = (&'a str, &'a str, usize, Option<&'a str>);

// Module resolution can synthesize paths, names and specifiers that don't live for the query.
type ImportKey = (SymId, SymId, SymId, Option<SymId>);
type EvidenceKey = (ImportKey, SymId, SymId);

struct Paths<'a, F> {
    allow: F,
    allowed: RefCell<HashMap<Cow<'a, str>, bool>>,
}

impl<'a, F: Fn(&str) -> bool> Paths<'a, F> {
    // Resolution callbacks take short-lived strings. Own only a previously unseen path.
    fn admits(&self, path: &str) -> bool {
        if let Some(&allowed) = self.allowed.borrow().get(path) {
            return allowed;
        }
        let allowed = (self.allow)(path);
        self.allowed.borrow_mut().insert(Cow::Owned(path.to_owned()), allowed);
        allowed
    }
}

pub(super) struct ScoreCache<'a, F> {
    paths: Paths<'a, F>,
    method_containers: HashMap<String, HashSet<&'a str>>,
    type_defs: HashMap<String, bool>,
    file_ns_imports: HashMap<&'a str, Vec<(&'a str, &'a str)>>,
    prepared: HashMap<TargetKey<'a>, PreparedTarget<'a>>,
    strings: SymPool,
    evidence: HashMap<EvidenceKey, ModuleEvidence>,
    barrels: HashMap<ImportKey, Vec<String>>,
}

impl<'a, F: Fn(&str) -> bool> ScoreCache<'a, F> {
    pub(super) fn new(allow_path: F) -> Self {
        Self {
            paths: Paths { allow: allow_path, allowed: RefCell::default() },
            method_containers: HashMap::new(),
            type_defs: HashMap::new(),
            file_ns_imports: HashMap::new(),
            prepared: HashMap::new(),
            strings: SymPool::default(),
            evidence: HashMap::new(),
            barrels: HashMap::new(),
        }
    }

    pub(super) fn allows(&mut self, path: &'a str) -> bool {
        *self.paths.allowed.get_mut().entry(Cow::Borrowed(path)).or_insert_with(|| (self.paths.allow)(path))
    }

    pub(super) fn admits(&self, path: &str) -> bool {
        self.paths.admits(path)
    }

    pub(super) fn prepared_target(&mut self, graph: &GraphView<'a>, target: &Target<'a>) -> PreparedTarget<'a> {
        let key = (target.path, target.name, target.start_line, target.container);
        *self.prepared.entry(key).or_insert_with(|| PreparedTarget::new(graph, target))
    }

    fn import_key(&mut self, importer: &str, module: &str, name: &str, receiver: Option<&str>) -> ImportKey {
        let pool = &mut self.strings;
        (pool.intern(importer), pool.intern(module), pool.intern(name), receiver.map(|r| pool.intern(r)))
    }

    pub(super) fn ts_barrel_targets(
        &mut self, graph: &GraphView<'a>, importer: &str, module: &str, ref_name: &str, receiver: Option<&str>,
    ) -> &[String] {
        if !is_js_ts_path(importer) {
            return &[];
        }
        let key = self.import_key(importer, module, ref_name, receiver);
        self.barrels.entry(key).or_insert_with(|| {
            graph.ts_barrel_targets(importer, module, ref_name, receiver, &|p| self.paths.admits(p))
        })
    }

    pub(super) fn is_known_type(&mut self, graph: &GraphView<'a>, name: &str, method: &str) -> bool {
        let is_container = if let Some(containers) = self.method_containers.get(method) {
            containers.contains(name)
        } else {
            let containers = graph.method_containers(method, &|p| self.paths.admits(p));
            let found = containers.contains(name);
            self.method_containers.insert(method.to_owned(), containers);
            found
        };
        if is_container {
            return true;
        }
        if let Some(&known) = self.type_defs.get(name) {
            return known;
        }
        let known = graph.is_type_def(name, &|p| self.paths.admits(p));
        self.type_defs.insert(name.to_owned(), known);
        known
    }

    fn is_namespace_import(&mut self, graph: &GraphView<'a>, path: &'a str, receiver: &str, module: Option<&str>) -> bool {
        if !is_js_ts_path(path) {
            return false;
        }
        let imports = self.file_ns_imports.entry(path).or_insert_with(|| {
            graph.entry(path).into_iter().flat_map(|file| file.imps())
                .filter(|i| !i.is_reexport && i.view.imported == "*")
                .map(|i| (i.view.local, i.view.module))
                .collect()
        });
        imports.iter().any(|&(local, source)| local == receiver && module.is_none_or(|m| m == source))
    }

    pub(super) fn score_named(
        &mut self,
        graph: &GraphView<'a>,
        target: &Target<'_>,
        prepared: &PreparedTarget<'_>,
        view: &RefView<'a, '_>,
        ref_name: &str,
    ) -> Option<u8> {
        if let Some(in_scope) = prepared.rust_nested_fn_in_scope(target, view) {
            return in_scope.then_some(if view.site.is_call() { 85 } else { 80 });
        }
        let same_file = view.path == target.path;
        let caller_container = view.caller_container;
        if prepared.is_generic && view.module.is_none() {
            if ref_name != target.name {
                return None;
            }
            let can_disambiguate = match (view.receiver, target.container) {
                (Some(r), Some(tc)) => r == tc || (SELF_RECEIVERS.contains(&r) && same_file && caller_container == Some(tc)),
                (Some(_), None) => false,
                (None, Some(tc)) => same_file && caller_container == Some(tc),
                (None, None) => same_file,
            };
            if !can_disambiguate {
                return None;
            }
        }
        let evidence = view.module.map(|m| {
            let import = self.import_key(view.path, m, ref_name, view.receiver);
            let key = (import, self.strings.intern(target.path), self.strings.intern(target.name));
            *self.evidence.entry(key).or_insert_with(|| {
                graph.resolve_module_evidence(
                    view.path, m, ref_name, view.receiver, target.path, target.name, &|p| self.paths.admits(p),
                )
            })
        });
        if ref_name != target.name && evidence != Some(ModuleEvidence::Matched) {
            return None;
        }
        if evidence == Some(ModuleEvidence::DefiniteMismatch) {
            return None;
        }
        let is_ns_recv = view.receiver.is_some_and(|r| self.is_namespace_import(graph, view.path, r, view.module));
        prepared.score(target, view, evidence, is_ns_recv, |r| self.is_known_type(graph, r, target.name))
    }
}

impl PreparedTarget<'_> {
    pub(super) fn score(
        &self,
        target: &Target<'_>,
        view: &RefView<'_, '_>,
        evidence: Option<ModuleEvidence>,
        is_ns_recv: bool,
        known_type: impl FnOnce(&str) -> bool,
    ) -> Option<u8> {
        let same_file = view.path == target.path;
        let caller_container = view.caller_container;
        let mut score: i32 = 50;
        let mut disambiguated = evidence == Some(ModuleEvidence::Matched);

        match (view.receiver, target.container) {
            (Some(r), Some(tc)) if !is_ns_recv && r == tc => {
                score += 30;
                disambiguated = true;
            }
            (Some(r), Some(tc)) if SELF_RECEIVERS.contains(&r) => {
                if same_file && caller_container == Some(tc) {
                    score += 25;
                    disambiguated = true;
                }
            }
            (Some(r), Some(_)) => {
                if (self.is_generic && !disambiguated) || is_ns_recv || starts_upper(r) || known_type(r) {
                    return None;
                }
                score -= 10;
            }
            (Some(r), None) => {
                if self.is_generic && !disambiguated {
                    return None;
                }
                if !SELF_RECEIVERS.contains(&r) && !is_ns_recv {
                    if known_type(r) {
                        return None;
                    }
                    if starts_upper(r) && !disambiguated {
                        score -= 15;
                    }
                }
            }
            (None, Some(tc)) => {
                if same_file && caller_container == Some(tc) {
                    score += 20;
                    disambiguated = true;
                } else {
                    score -= 10;
                }
            }
            (None, None) => disambiguated |= same_file,
        }

        if self.is_generic && !disambiguated {
            return None;
        }
        match evidence {
            Some(ModuleEvidence::Matched) => score += 25,
            Some(ModuleEvidence::Mismatch) => score -= 20,
            Some(ModuleEvidence::Neutral | ModuleEvidence::DefiniteMismatch) | None => {}
        }
        if same_file {
            score += 15;
        } else if parent(view.path) == self.target_parent {
            score += 8;
        }
        if !view.site.is_call() {
            score -= 5;
        }
        u8::try_from(score.clamp(1, 100)).ok()
    }
}
