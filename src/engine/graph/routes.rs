//! Shortest directed routes through actual call sites in the live graph.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use super::{
    GraphView, RefView, SymbolKind, SymbolLocation, Target, is_js_ts_path, resolve_ref_in,
};

pub const MAX_ROUTE_DEPTH: usize = 10;
pub const MAX_ROUTE_NODES: usize = 512;
const MAX_CALLEES_PER_NODE: usize = 64;
const MAX_ENDPOINT_CANDIDATES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteHop {
    pub caller: SymbolLocation,
    pub callee: SymbolLocation,
    pub call_line: usize,
    pub confidence: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteOutcome {
    SourceNotFound,
    TargetNotFound,
    SameSymbol(SymbolLocation),
    Found { hops: Vec<RouteHop> },
    NoRoute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteReport {
    pub outcome: RouteOutcome,
    /// The forward search ran out of depth or node budget.
    pub truncated: bool,
    /// Length of a route in the opposite direction, only on a forward miss.
    pub reverse_hops: Option<usize>,
}

type NodeKey = (String, String, usize);

fn key(loc: &SymbolLocation) -> NodeKey {
    (loc.path.clone(), loc.def.name.clone(), loc.def.start_line)
}

fn file_prefix(prefix: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "java", "c", "h", "cpp", "cxx",
        "hpp", "rb", "kt", "swift", "cs", "php", "scala", "lua", "sh", "zig", "svelte", "vue",
    ];
    prefix.contains('/')
        || prefix
            .rsplit_once('.')
            .is_some_and(|(_, ext)| EXTENSIONS.contains(&ext))
}

fn endpoints(
    view: &GraphView<'_>,
    query: &str,
    allow_path: &impl Fn(&str) -> bool,
) -> Vec<SymbolLocation> {
    let query = query.trim();
    if query.is_empty() {
        return Vec::new();
    }
    let mut defs =
        if let Some((file, symbol)) = query.split_once("::").filter(|(p, _)| file_prefix(p)) {
            let normalized = file.replace('\\', "/");
            let hint = normalized.trim_start_matches("./").trim_start_matches('/');
            let mut defs = view.find_defs(symbol, allow_path);
            if defs.iter().any(|d| d.path == hint) {
                defs.retain(|d| d.path == hint);
            } else {
                let suffix = format!("/{hint}");
                defs.retain(|d| d.path.ends_with(&suffix));
            }
            defs
        } else {
            view.find_defs(query, allow_path)
        };
    defs.truncate(MAX_ENDPOINT_CANDIDATES);
    defs
}

pub(super) fn shortest_route(
    view: &GraphView<'_>,
    from: &str,
    to: &str,
    max_depth: usize,
    allow_path: impl Fn(&str) -> bool,
) -> RouteReport {
    let mut report = RouteReport {
        outcome: RouteOutcome::SourceNotFound,
        truncated: false,
        reverse_hops: None,
    };
    let sources = endpoints(view, from, &allow_path);
    if sources.is_empty() {
        return report;
    }
    let targets = endpoints(view, to, &allow_path);
    if targets.is_empty() {
        report.outcome = RouteOutcome::TargetNotFound;
        return report;
    }
    let depth = max_depth.clamp(1, MAX_ROUTE_DEPTH);
    let (outcome, truncated) = bfs(view, &sources, &targets, depth, &allow_path);
    report.outcome = outcome;
    report.truncated = truncated;
    if report.outcome == RouteOutcome::NoRoute
        && let (RouteOutcome::Found { hops }, _) = bfs(view, &targets, &sources, depth, &allow_path)
    {
        report.reverse_hops = Some(hops.len());
    }
    report
}

impl RouteHop {
    // For competing incoming edges to the same node the callee fields are identical.
    fn incoming_order(&self) -> (Reverse<u8>, &str, usize, &str, usize, usize) {
        (
            Reverse(self.confidence),
            &self.callee.path,
            self.callee.def.start_line,
            &self.caller.path,
            self.caller.def.start_line,
            self.call_line,
        )
    }

    fn outgoing_order(&self) -> (Reverse<u8>, &str, usize, &str, usize) {
        (
            Reverse(self.confidence),
            &self.callee.path,
            self.callee.def.start_line,
            &self.callee.def.name,
            self.call_line,
        )
    }
}

fn bfs(
    view: &GraphView<'_>,
    sources: &[SymbolLocation],
    targets: &[SymbolLocation],
    depth: usize,
    allow_path: &impl Fn(&str) -> bool,
) -> (RouteOutcome, bool) {
    let goals: HashSet<_> = targets.iter().map(key).collect();
    if let Some(loc) = sources.iter().find(|loc| goals.contains(&key(loc))) {
        return (RouteOutcome::SameSymbol(loc.clone()), false);
    }
    let mut level = sources.to_vec();
    let mut visited: HashSet<_> = level.iter().map(key).collect();
    let mut parent: HashMap<NodeKey, (NodeKey, RouteHop)> = HashMap::new();
    let mut truncated = false;
    for _ in 0..depth {
        let mut winner: Option<RouteHop> = None;
        let mut incoming = HashMap::<NodeKey, RouteHop>::new();
        for caller in level.drain(..) {
            for hop in view.callees_with_call_sites(&caller, allow_path) {
                let dest = key(&hop.callee);
                if goals.contains(&dest) {
                    if winner
                        .as_ref()
                        .is_none_or(|old| hop.incoming_order() < old.incoming_order())
                    {
                        winner = Some(hop);
                    }
                } else if winner.is_none()
                    && !visited.contains(&dest)
                    && incoming
                        .get(&dest)
                        .is_none_or(|old| hop.incoming_order() < old.incoming_order())
                {
                    incoming.insert(dest, hop);
                }
            }
        }
        if let Some(last) = winner {
            let mut cursor = key(&last.caller);
            let mut hops = vec![last];
            while let Some((prev, hop)) = parent.remove(&cursor) {
                hops.push(hop);
                cursor = prev;
            }
            hops.reverse();
            return (RouteOutcome::Found { hops }, truncated);
        }

        // Decide membership only after every caller has had a chance to improve a parent.
        let mut next: Vec<_> = incoming.into_iter().collect();
        next.sort_unstable_by(|(_, a), (_, b)| a.outgoing_order().cmp(&b.outgoing_order()));
        for (dest, hop) in next {
            if visited.len() == MAX_ROUTE_NODES {
                truncated = true;
                break;
            }
            visited.insert(dest.clone());
            level.push(hop.callee.clone());
            parent.insert(dest, (key(&hop.caller), hop));
        }
        if level.is_empty() {
            return (RouteOutcome::NoRoute, truncated);
        }
    }
    (RouteOutcome::NoRoute, true)
}

impl GraphView<'_> {
    /// Resolve like `callees`, but exclude references and keep the winning call's line.
    fn callees_with_call_sites(
        &self,
        caller: &SymbolLocation,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Vec<RouteHop> {
        let path = caller.path.as_str();
        let Some(entry) = self.entry(path) else {
            return Vec::new();
        };
        let Some(idx) = self.symbol_index(entry, &caller.def) else {
            return Vec::new();
        };
        let js_ts = is_js_ts_path(path);
        let imports: Vec<_> = entry
            .imps()
            .filter(|i| !(js_ts && i.is_reexport))
            .map(|i| i.view)
            .collect();
        let enclosing = entry.sym(idx);
        let mut edges = HashMap::<NodeKey, RouteHop>::new();
        for site in entry
            .sites()
            .filter(|s| s.enclosing() == Some(idx) && s.is_call())
        {
            let resolved = resolve_ref_in(
                entry.s(site.target_name),
                site.receiver.map(|r| entry.s(r)),
                &imports,
            );
            let view = RefView {
                path,
                site,
                receiver: resolved.receiver,
                module: resolved.module.as_deref(),
                enclosing,
                caller_container: enclosing.and_then(|e| e.container),
            };
            for &ref_name in &resolved.names {
                let extra = view
                    .module
                    .map(|m| self.ts_barrel_targets(path, m, ref_name, view.receiver, allow_path))
                    .unwrap_or_default();
                let mut scored = Vec::new();
                for def_name in std::iter::once(ref_name).chain(extra.iter().map(String::as_str)) {
                    for def in self.defs_named(def_name) {
                        if def.sym.kind == SymbolKind::Impl
                            || !allow_path(def.path)
                            || (def.path == path && self.is_def(&def.sym, &caller.def))
                        {
                            continue;
                        }
                        let target = Target {
                            path: def.path,
                            name: def_name,
                            container: def.container,
                            start_line: def.sym.start(),
                        };
                        if let Some(confidence) =
                            self.score_named(&target, &view, ref_name, allow_path)
                        {
                            scored.push((confidence, def));
                        }
                    }
                }
                let best = scored.iter().map(|(c, _)| *c).max().unwrap_or(0);
                for (confidence, def) in scored
                    .into_iter()
                    .filter(|(c, _)| c.saturating_add(15) >= best)
                {
                    let callee = self.location(&def);
                    let dest = key(&callee);
                    let call_line = site.line();
                    if edges.get(&dest).is_none_or(|old| {
                        (confidence, Reverse(call_line)) > (old.confidence, Reverse(old.call_line))
                    }) {
                        edges.insert(
                            dest,
                            RouteHop {
                                caller: caller.clone(),
                                callee,
                                call_line,
                                confidence,
                            },
                        );
                    }
                }
            }
        }
        let mut out: Vec<_> = edges.into_values().collect();
        out.sort_unstable_by(|a, b| a.outgoing_order().cmp(&b.outgoing_order()));
        out.truncate(MAX_CALLEES_PER_NODE);
        out
    }
}
