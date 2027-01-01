//! Verified compiler sites layered over the AST graph. Only edges persist; harvest state is session-local.

#![cfg_attr(not(test), allow(dead_code, reason = "index integration follows the shard format change"))]

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use super::ast::is_test_file_path;
use super::graph::GraphView;
use super::{GraphCaps, GraphEdge, SymbolDef, SymbolGraph, TransitiveCallerEdge, TransitiveCallersReport};

pub const MAX_COMPILER_EDGES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CompilerEdgeKind {
    Calls = 1,
    MacroSite = 2,
    Implements = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EdgeSource {
    Lsp = 1,
    Scip = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CompilerEdge {
    pub caller_path: String,
    pub caller_line: usize,
    pub caller_symbol: Option<String>,
    pub callee_path: String,
    pub callee_line: usize,
    pub callee_symbol: String,
    pub kind: CompilerEdgeKind,
    pub source: EdgeSource,
    pub confidence: u8,
}

/// A site and the source that verified it: a site two sources verify is held once for each, so neither takes over the
/// other's confidence, and dropping one source's edges leaves the other's.
type EdgeKey = (String, usize, String, usize, String, CompilerEdgeKind, EdgeSource);
type SymbolIndex = HashMap<(String, String), Vec<usize>>;

#[derive(Default, Debug, Clone)]
pub struct CompilerEdgeStore {
    edges: Vec<CompilerEdge>,
    unique: HashMap<EdgeKey, usize>,
    by_callee: SymbolIndex,
    by_caller: SymbolIndex,
    by_file: HashMap<String, Vec<usize>>,
    harvested: HashMap<(String, String), String>,
    scip_digest: Option<String>,
    scip_scopes: HashSet<String>,
}

pub(crate) fn is_safe_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\0', '\\'])
        && !path.split('/').any(|part| part == "..")
        && !matches!(path.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..])
}

impl CompilerEdgeStore {
    pub fn len(&self) -> usize {
        self.edges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    pub fn insert_edges(&mut self, edges: impl IntoIterator<Item = CompilerEdge>) -> usize {
        let before = self.len();
        for mut edge in edges {
            if !is_safe_rel_path(&edge.caller_path) || !is_safe_rel_path(&edge.callee_path) {
                continue;
            }
            edge.confidence = edge.confidence.clamp(1, 100);
            let key = (
                edge.caller_path.clone(),
                edge.caller_line,
                edge.callee_path.clone(),
                edge.callee_line,
                edge.callee_symbol.clone(),
                edge.kind,
                edge.source,
            );
            if let Some(&id) = self.unique.get(&key) {
                let old = &mut self.edges[id];
                old.confidence = old.confidence.max(edge.confidence);
                if old.caller_symbol.is_none()
                    && let Some(symbol) = edge.caller_symbol
                {
                    self.by_caller.entry((old.caller_path.clone(), symbol.clone())).or_default().push(id);
                    old.caller_symbol = Some(symbol);
                }
                continue;
            }
            let id = self.len();
            if id == MAX_COMPILER_EDGES {
                continue;
            }
            self.unique.insert(key, id);
            self.by_callee.entry((edge.callee_path.clone(), edge.callee_symbol.clone())).or_default().push(id);
            if let Some(symbol) = &edge.caller_symbol {
                self.by_caller.entry((edge.caller_path.clone(), symbol.clone())).or_default().push(id);
            }
            self.by_file.entry(edge.caller_path.clone()).or_default().push(id);
            if edge.callee_path != edge.caller_path {
                self.by_file.entry(edge.callee_path.clone()).or_default().push(id);
            }
            self.edges.push(edge);
        }
        self.len() - before
    }

    pub fn invalidate_file(&mut self, path: &str) -> usize {
        self.harvested.retain(|(file, _), _| file != path);
        let Some(ids) = self.by_file.remove(path) else {
            return 0;
        };
        self.retain_edges(|e| e.caller_path != path && e.callee_path != path);
        ids.len()
    }

    pub fn clear_source(&mut self, source: EdgeSource) {
        self.retain_edges(|edge| edge.source != source);
    }

    fn retain_edges(&mut self, keep: impl Fn(&CompilerEdge) -> bool) {
        // Compact the records and rebuild all positional indexes in the same pass.
        let edges = std::mem::take(&mut self.edges);
        self.unique.clear();
        self.by_file.clear();
        self.by_caller.clear();
        self.by_callee.clear();
        self.insert_edges(edges.into_iter().filter(keep));
    }

    fn lookup(&self, index: &SymbolIndex, path: &str, symbol: &str) -> Vec<&CompilerEdge> {
        index.get(&(path.into(), symbol.into())).into_iter().flatten().map(|&id| &self.edges[id]).collect()
    }

    pub fn incoming(&self, callee_path: &str, callee_symbol: &str) -> Vec<&CompilerEdge> {
        self.lookup(&self.by_callee, callee_path, callee_symbol)
    }

    pub fn outgoing(&self, caller_path: &str, caller_symbol: &str) -> Vec<&CompilerEdge> {
        self.lookup(&self.by_caller, caller_path, caller_symbol)
    }

    pub fn mark_harvested(&mut self, rel_path: &str, symbol_name: &str, digest: &str) {
        self.harvested.insert((rel_path.into(), symbol_name.into()), digest.into());
    }

    pub fn is_harvested(&self, rel_path: &str, symbol_name: &str, digest: &str) -> bool {
        self.harvested.get(&(rel_path.into(), symbol_name.into())).is_some_and(|s| s == digest)
    }

    pub fn scip_ingested(&self, digest: &str, scope_key: &str) -> bool {
        self.scip_digest.as_deref() == Some(digest) && self.scip_scopes.contains(scope_key)
    }

    pub fn mark_scip_ingested(&mut self, digest: &str, scope_key: &str) {
        if self.scip_digest.as_deref() != Some(digest) {
            self.clear_source(EdgeSource::Scip);
            self.scip_scopes.clear();
            self.scip_digest = Some(digest.to_owned());
        }
        self.scip_scopes.insert(scope_key.to_owned());
    }

    // CE01 does not persist the digest. A successful import supersedes all shard SCIP data.
    fn admits_base(&self, edge: &CompilerEdge) -> bool {
        edge.source != EdgeSource::Scip || self.scip_digest.is_none()
    }

    pub(super) fn encode_with_base(
        &self,
        base: Option<&super::BaseLayer>,
        unshadowed: impl Fn(&str) -> bool,
    ) -> Result<Vec<u8>, &'static str> {
        let Some(base) = base else { return self.encode() };
        let live = |p: &str| unshadowed(p) && base.lookup_live(p).is_some();
        let mut merged = Self::default();
        merged.insert_edges(self.edges.iter().cloned());
        merged.insert_edges(base.shard.compiler_edges().edges.iter().filter(|e| {
            self.admits_base(e) && live(&e.caller_path) && live(&e.callee_path)
        }).cloned());
        merged.encode()
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let mut bytes = b"CE01".to_vec();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        let mut ids = HashMap::new();
        // Assign ids in first-use order, independent of the hash map iteration order.
        for edge in &self.edges {
            for s in [&edge.caller_path, &edge.callee_path, &edge.callee_symbol].into_iter().chain(&edge.caller_symbol)
            {
                let id = ids.len() as u32;
                if let std::collections::hash_map::Entry::Vacant(slot) = ids.entry(s) {
                    slot.insert(id);
                    bytes.extend(word(s.len())?);
                    bytes.extend(s.as_bytes());
                }
            }
        }
        bytes[8..12].copy_from_slice(&word(ids.len())?);
        bytes.extend(word(self.len())?);
        for e in &self.edges {
            bytes.extend(ids[&e.caller_path].to_le_bytes());
            bytes.extend(word(e.caller_line)?);
            bytes.extend(e.caller_symbol.as_ref().map_or(u32::MAX, |s| ids[s]).to_le_bytes());
            bytes.extend(ids[&e.callee_path].to_le_bytes());
            bytes.extend(word(e.callee_line)?);
            bytes.extend(ids[&e.callee_symbol].to_le_bytes());
            bytes.extend([e.kind as u8, e.source as u8, e.confidence, 0]);
        }
        Ok(bytes)
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, &'static str> {
        let mut store = Self::default();
        if bytes.is_empty() {
            return Ok(store);
        }
        if take(&mut bytes, 4)? != b"CE01" || number(&mut bytes)? != 1 {
            return Err("unsupported compiler edges");
        }
        let count = number(&mut bytes)? as usize;
        if count > 4 * MAX_COMPILER_EDGES || count > bytes.len() / 4 {
            return Err("invalid compiler string count");
        }
        let mut strings = Vec::with_capacity(count);
        for _ in 0..count {
            let len = number(&mut bytes)? as usize;
            strings.push(std::str::from_utf8(take(&mut bytes, len)?).map_err(|_| "invalid compiler string")?);
        }
        let string = |id: u32| strings.get(id as usize).copied().ok_or("invalid compiler string id");
        let count = number(&mut bytes)? as usize;
        if count > MAX_COMPILER_EDGES || bytes.len() != count * 28 {
            return Err("invalid compiler edge count or size");
        }
        for _ in 0..count {
            let caller_path = string(number(&mut bytes)?)?;
            let caller_line = number(&mut bytes)? as usize;
            let caller = number(&mut bytes)?;
            let caller_symbol = (caller != u32::MAX).then(|| string(caller)).transpose()?;
            let callee_path = string(number(&mut bytes)?)?;
            let callee_line = number(&mut bytes)? as usize;
            let callee_symbol = string(number(&mut bytes)?)?;
            if !is_safe_rel_path(caller_path) || !is_safe_rel_path(callee_path) {
                return Err("unsafe compiler edge path");
            }
            let [kind, source, confidence, 0] = read_word(&mut bytes)? else {
                return Err("invalid compiler edge padding");
            };
            let kind = match kind {
                1 => CompilerEdgeKind::Calls,
                2 => CompilerEdgeKind::MacroSite,
                3 => CompilerEdgeKind::Implements,
                _ => return Err("invalid compiler edge kind"),
            };
            let source = match source {
                1 => EdgeSource::Lsp,
                2 => EdgeSource::Scip,
                _ => return Err("invalid compiler edge source"),
            };
            store.insert_edges([CompilerEdge {
                caller_path: caller_path.into(),
                caller_line,
                caller_symbol: caller_symbol.map(str::to_owned),
                callee_path: callee_path.into(),
                callee_line,
                callee_symbol: callee_symbol.into(),
                kind,
                source,
                confidence,
            }]);
        }
        Ok(store)
    }
}

fn word(value: usize) -> Result<[u8; 4], &'static str> {
    Ok(u32::try_from(value).map_err(|_| "compiler edge value exceeds u32")?.to_le_bytes())
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a [u8], &'static str> {
    bytes.split_off(..len).ok_or("truncated compiler edges")
}

fn read_word(bytes: &mut &[u8]) -> Result<[u8; 4], &'static str> {
    take(bytes, 4)?.try_into().map_err(|_| "truncated compiler word")
}

fn number(bytes: &mut &[u8]) -> Result<u32, &'static str> {
    read_word(bytes).map(u32::from_le_bytes)
}

type Lookup = for<'a> fn(&'a CompilerEdgeStore, &str, &str) -> Vec<&'a CompilerEdge>;

/// The live call and macro edges `lookup` finds: what a caller or callee is told from.
fn live_edges<'a>(
    view: &GraphView<'a>,
    delta: &'a CompilerEdgeStore,
    path: &str,
    name: &str,
    lookup: Lookup,
    allow_path: &impl Fn(&str) -> bool,
) -> Vec<&'a CompilerEdge> {
    let mut edges = live_edges_of_any_kind(view, delta, path, name, lookup, allow_path);
    edges.retain(|e| e.kind != CompilerEdgeKind::Implements);
    edges
}

/// The live `Implements` edges from `name` in `path` to what it implements. They are a relation of their own: no
/// caller, callee or transitive walk ever takes one for a call.
pub(crate) fn implements_of<'a>(
    view: &GraphView<'a>,
    delta: &'a CompilerEdgeStore,
    path: &str,
    name: &str,
    allow_path: &impl Fn(&str) -> bool,
) -> Vec<&'a CompilerEdge> {
    let mut edges = live_edges_of_any_kind(view, delta, path, name, CompilerEdgeStore::outgoing, allow_path);
    edges.retain(|e| e.kind == CompilerEdgeKind::Implements);
    edges
}

/// The live `Implements` edges to `name` in `path` from what implements it ([`implements_of`]).
pub(crate) fn implemented_by<'a>(
    view: &GraphView<'a>,
    delta: &'a CompilerEdgeStore,
    path: &str,
    name: &str,
    allow_path: &impl Fn(&str) -> bool,
) -> Vec<&'a CompilerEdge> {
    let mut edges = live_edges_of_any_kind(view, delta, path, name, CompilerEdgeStore::incoming, allow_path);
    edges.retain(|e| e.kind == CompilerEdgeKind::Implements);
    edges
}

fn live_edges_of_any_kind<'a>(
    view: &GraphView<'a>,
    delta: &'a CompilerEdgeStore,
    path: &str,
    name: &str,
    lookup: Lookup,
    allow_path: &impl Fn(&str) -> bool,
) -> Vec<&'a CompilerEdge> {
    let mut edges = lookup(delta, path, name);
    if let Some(base) = view.base {
        let overlay = GraphView::delta_only(view.delta);
        let live = |p: &str| base.lookup_live(p).is_some() && !overlay.has_file_symbols(p);
        edges.extend(
            lookup(base.shard.compiler_edges(), path, name)
                .into_iter()
                .filter(|e| delta.admits_base(e) && live(&e.caller_path) && live(&e.callee_path)),
        );
    }
    edges.retain(|e| allow_path(&e.caller_path) && allow_path(&e.callee_path));
    edges
}

fn merge_site(sites: &mut Vec<GraphEdge>, cap: usize, path: &str, line: usize, name: Option<&str>, confidence: u8) {
    if cap == 0 {
        return;
    }
    if let Some(site) = sites.iter_mut().find(|e| e.path == path && e.line == line) {
        site.confidence = site.confidence.max(confidence);
        if site.symbol.is_none() {
            site.symbol = name.map(str::to_owned);
        }
    } else {
        sites.push(GraphEdge { path: path.into(), line, symbol: name.map(str::to_owned), container: None, confidence });
    }
    sites.sort_by(|a, b| (Reverse(a.confidence), &a.path, a.line).cmp(&(Reverse(b.confidence), &b.path, b.line)));
    sites.truncate(cap);
}

fn matches_line(symbol: &SymbolDef, line: usize) -> bool {
    line == 0 || (symbol.start_line..=symbol.end_line).contains(&line)
}

pub(crate) fn merge_symbol_graph(
    view: &GraphView<'_>,
    delta_store: &CompilerEdgeStore,
    path: &str,
    symbol: &SymbolDef,
    caps: GraphCaps,
    allow_path: &impl Fn(&str) -> bool,
    graph: &mut SymbolGraph,
) {
    for e in live_edges(view, delta_store, path, &symbol.name, CompilerEdgeStore::incoming, allow_path) {
        if !matches_line(symbol, e.callee_line) {
            continue;
        }
        let test = is_test_file_path(&e.caller_path)
            || graph.tests.iter().any(|t| t.path == e.caller_path && t.line == e.caller_line);
        let (sites, cap) = if test { (&mut graph.tests, caps.tests) } else { (&mut graph.callers, caps.callers) };
        merge_site(sites, cap, &e.caller_path, e.caller_line, e.caller_symbol.as_deref(), e.confidence);
    }
    for e in live_edges(view, delta_store, path, &symbol.name, CompilerEdgeStore::outgoing, allow_path) {
        if !matches_line(symbol, e.caller_line) {
            continue;
        }
        merge_site(
            &mut graph.callees,
            caps.callees,
            &e.callee_path,
            e.callee_line,
            Some(&e.callee_symbol),
            e.confidence,
        );
    }
}

// Keep confidence until after ranking; the public transitive report omits it.
type RankedCaller = (u8, TransitiveCallerEdge);

fn rank_callers(callers: &mut [RankedCaller]) {
    callers.sort_by(|(ac, a), (bc, b)| {
        (Reverse(ac), &a.path, a.line, &a.via_path, &a.via_callee).cmp(&(
            Reverse(bc),
            &b.path,
            b.line,
            &b.via_path,
            &b.via_callee,
        ))
    });
}

fn compiler_callers(
    view: &GraphView<'_>,
    delta: &CompilerEdgeStore,
    path: &str,
    name: &str,
    def: Option<&SymbolDef>,
    depth: u8,
    allow_path: &impl Fn(&str) -> bool,
) -> Vec<RankedCaller> {
    live_edges(view, delta, path, name, CompilerEdgeStore::incoming, allow_path)
        .into_iter()
        .filter(|e| def.is_none_or(|s| matches_line(s, e.callee_line)))
        .filter(|e| {
            e.caller_path != path || e.caller_symbol.as_deref().map_or(e.caller_line != e.callee_line, |s| s != name)
        })
        .map(|e| {
            (
                e.confidence,
                TransitiveCallerEdge {
                    path: e.caller_path.clone(),
                    line: e.caller_line,
                    symbol: e.caller_symbol.clone(),
                    depth,
                    via_callee: name.into(),
                    via_path: path.into(),
                    is_test: is_test_file_path(&e.caller_path),
                },
            )
        })
        .collect()
}

// Match the deep-walk budgets in graph/depth2.rs; two-hop queries keep their original frontier.
const MAX_FRONTIER_PER_DEPTH: usize = 24;
const MAX_TOTAL_VISITED: usize = 256;

fn rank_depth(candidates: Vec<RankedCaller>, seen_sites: &mut HashSet<(String, usize)>) -> Vec<RankedCaller> {
    let mut sites = HashMap::new();
    let mut callers: Vec<RankedCaller> = Vec::new();
    for (confidence, e) in candidates {
        let site = (e.path.clone(), e.line);
        if seen_sites.contains(&site) {
            continue;
        }
        let id = *sites.entry(site).or_insert(callers.len());
        if id == callers.len() {
            callers.push((confidence, e));
        } else {
            let (rank, existing) = &mut callers[id];
            *rank = (*rank).max(confidence);
            if existing.symbol.is_none() {
                existing.symbol = e.symbol;
            }
        }
    }
    // Even sites hidden by the display cap belong to their shallowest depth.
    seen_sites.extend(sites.into_keys());
    rank_callers(&mut callers);
    callers
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn merge_transitive_callers(
    view: &GraphView<'_>,
    delta_store: &CompilerEdgeStore,
    path: &str,
    symbol: &SymbolDef,
    max_depth: u8,
    cap: usize,
    allow_path: &impl Fn(&str) -> bool,
    report: &mut TransitiveCallersReport,
) {
    if max_depth == 0
        || !allow_path(path)
        || (delta_store.is_empty() && view.base.is_none_or(|b| b.shard.compiler_edges().is_empty()))
    {
        return;
    }
    let max_depth = max_depth.min(super::graph::MAX_TRANSITIVE_DEPTH);
    let mut by_depth = vec![Vec::new(); usize::from(max_depth) + 1];
    for e in report.callers.drain(..) {
        if (1..=max_depth).contains(&e.depth) {
            by_depth[usize::from(e.depth)].push((0, e));
        }
    }
    by_depth[1].extend(compiler_callers(view, delta_store, path, &symbol.name, Some(symbol), 1, allow_path));
    let mut seen_sites = HashSet::new();
    let mut expanded = HashSet::from([(path.to_owned(), symbol.name.clone(), Some(symbol.start_line))]);
    let frontier_cap = if max_depth > 2 { cap.min(MAX_FRONTIER_PER_DEPTH) } else { cap };
    let mut frontier = 0..0;
    for depth in 1..=max_depth {
        let d = usize::from(depth);
        let mut candidates = std::mem::take(&mut by_depth[d]);
        for hop in &report.callers[frontier] {
            let Some(name) = hop.symbol.as_deref() else { continue };
            if hop.is_test || !allow_path(&hop.path) {
                continue;
            }
            let defs = view.file_symbol_defs(&hop.path);
            let def = defs.iter().filter(|s| s.name == name && matches_line(s, hop.line))
                .min_by_key(|s| s.end_line.saturating_sub(s.start_line));
            if !expanded.insert((hop.path.clone(), name.to_owned(), def.map(|s| s.start_line))) {
                continue;
            }
            if max_depth > 2 && expanded.len() > MAX_TOTAL_VISITED {
                break;
            }
            candidates.extend(compiler_callers(view, delta_store, &hop.path, name, def, depth, allow_path));
            if let Some(def) = def {
                let caps = GraphCaps { callers: cap, tests: cap, callees: 0 };
                let graph = view.symbol_graph(&hop.path, def, caps, allow_path);
                for (edges, is_test) in [(graph.callers, false), (graph.tests, true)] {
                    candidates.extend(edges.into_iter().map(|site| {
                        (
                            site.confidence,
                            TransitiveCallerEdge {
                                path: site.path,
                                line: site.line,
                                symbol: site.symbol,
                                depth,
                                via_callee: name.into(),
                                via_path: hop.path.clone(),
                                is_test,
                            },
                        )
                    }));
                }
            }
        }
        candidates.retain(|(_, e)| !(e.path == path && e.symbol.as_deref() == Some(&symbol.name)));
        let callers = rank_depth(candidates, &mut seen_sites);
        report.truncated = report.truncated.saturating_add(callers.len().saturating_sub(cap));
        let start = report.callers.len();
        frontier = start..start + callers.len().min(frontier_cap);
        report.callers.extend(callers.into_iter().take(cap).map(|(_, e)| e));
        if frontier.is_empty() && by_depth[d + 1..].iter().all(Vec::is_empty) {
            break;
        }
    }
}
