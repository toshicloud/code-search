//! Shortest verified routes. Only the winning chain needs a reverse lookup for exact call sites.
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

use super::super::format::sanitize_owned;
use super::{
    GraphCaps, LINE_BYTES, Scope, SymbolLocation as Loc, TRACE_MAX_BYTES, WorkspaceCodeSearch,
    clip, display_symbol_name, fit_trace_bytes, symbol_body,
};
use crate::code_search::{AstFileAnalysis, SymbolKind, analyze_file};
use crate::pack::provenance::PathRole;

const MAX_ROUTE_DEPTH: usize = 10;
const MAX_ROUTE_NODES: usize = 512;
const MAX_CALLEES_PER_NODE: usize = 64;
const MAX_ENDPOINT_CANDIDATES: usize = 16;

fn split_hint(query: &str) -> (Option<String>, &str) {
    const EXT: &[&str] = &[
        "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "java", "c", "h", "cpp", "cxx",
        "hpp", "rb", "kt", "swift", "cs", "php", "scala", "lua", "sh", "zig", "svelte", "vue",
    ];
    if let Some((file, symbol)) = query.split_once("::")
        && (file.contains('/')
            || file
                .rsplit_once('.')
                .is_some_and(|(_, ext)| EXT.contains(&ext)))
    {
        let path = file.replace('\\', "/");
        return (
            Some(path.trim_start_matches("./").trim_start_matches('/').into()),
            symbol.trim(),
        );
    }
    (None, query)
}

fn confirm_and_filter_locations(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    locs: &mut Vec<Loc>,
) {
    locs.retain(|loc| scope.allows(search, &loc.path));
    scope.confirm(search, locs.iter().map(|loc| loc.path.as_str()));
    locs.retain(|loc| scope.read_back_ok(&loc.path));
}

fn endpoints(search: &WorkspaceCodeSearch, scope: &Scope<'_>, query: &str) -> Vec<Loc> {
    let (hint, symbol) = split_hint(query);
    if symbol.is_empty() {
        return Vec::new();
    }
    let mut locs = search.find_defs(symbol, |p| scope.allows(search, p));
    if let Some(file) = hint {
        let exact = locs.iter().any(|loc| loc.path == file);
        let suffix = format!("/{file}");
        locs.retain(|loc| {
            if exact {
                loc.path == file
            } else {
                loc.path.ends_with(&suffix)
            }
        });
    }
    locs.truncate(MAX_ENDPOINT_CANDIDATES);
    confirm_and_filter_locations(search, scope, &mut locs);
    locs
}

/// Earliest real call line for `callee` inside `caller`, or `None` when the AST has refs but none is a call
/// (a type annotation or a bare function-value reference must not become a route hop). Only when the file
/// yielded no refs at all (unsupported language / parse timeout) fall back to the callee kind alone.
fn has_call_site(ast: &AstFileAnalysis, caller: &Loc, callee: &Loc) -> Option<usize> {
    let name = &callee.def.name;
    let matches = |t: &str| {
        t == name
            || ast
                .imports
                .iter()
                .any(|i| i.imported_name == *name && i.local_name == t)
    };
    let range = caller.def.start_line..=caller.def.end_line;
    let call = ast
        .refs
        .iter()
        .filter(|r| range.contains(&r.line) && matches(&r.target_name) && r.is_call)
        .map(|r| r.line)
        .min();
    if call.is_some() || !ast.refs.is_empty() {
        return call;
    }
    matches!(
        callee.def.kind,
        SymbolKind::Function | SymbolKind::Class | SymbolKind::Service | SymbolKind::Rpc
    )
    .then_some(caller.def.start_line)
}

fn callees(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    u: &Loc,
    ast_cache: &mut HashMap<String, AstFileAnalysis>,
) -> Vec<(u8, Loc)> {
    let caps = GraphCaps {
        callers: 0,
        tests: 0,
        callees: MAX_CALLEES_PER_NODE,
    };
    let edges = search
        .symbol_graph(&u.path, &u.def, caps, |p| scope.allows(search, p))
        .callees;
    scope.confirm(search, edges.iter().map(|e| e.path.as_str()));
    let ast = ast_cache.entry(u.path.clone()).or_insert_with(|| {
        analyze_file(&u.path, &search.file_content(&u.path).unwrap_or_default())
    });
    let mut out = Vec::new();
    for edge in edges {
        if !scope.allows(search, &edge.path) || !scope.read_back_ok(&edge.path) {
            continue;
        }
        let Some(name) = edge.symbol else { continue };
        let symbols = search.symbols_in(&edge.path);
        if let Some(def) = symbols
            .iter()
            .find(|s| s.start_line == edge.line && s.name == name && s.kind != SymbolKind::Impl)
        {
            let loc = Loc {
                path: edge.path,
                def: def.clone(),
                container: edge.container,
                is_test: false,
            };
            if has_call_site(ast, u, &loc).is_some() {
                out.push((edge.confidence, loc));
            }
        }
    }
    out
}

fn key(loc: &Loc) -> (String, usize, String) {
    (loc.path.clone(), loc.def.start_line, loc.def.name.clone())
}

/// The node arena doubles as a FIFO queue. Parent indices always point into a previous level.
fn bfs(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    from: &[Loc],
    to: &[Loc],
) -> (Vec<Loc>, bool) {
    let targets: HashSet<_> = to.iter().map(key).collect();
    if let Some(loc) = from.iter().find(|loc| targets.contains(&key(loc))) {
        return (vec![loc.clone()], false);
    }
    let mut ast_cache: HashMap<String, AstFileAnalysis> = HashMap::new();
    let mut visited: HashSet<_> = from.iter().map(key).collect();
    let mut nodes: Vec<(Option<usize>, Loc)> =
        from.iter().cloned().map(|loc| (None, loc)).collect();
    let mut start = 0;
    let mut truncated = false;
    for _ in 0..MAX_ROUTE_DEPTH {
        let mut goals = Vec::new();
        let mut next = Vec::new();
        for (i, (_, caller)) in nodes.iter().enumerate().skip(start) {
            for (confidence, loc) in callees(search, scope, caller, &mut ast_cache) {
                let id = key(&loc);
                if targets.contains(&id) {
                    goals.push((Reverse(confidence), i, loc));
                } else if !visited.contains(&id)
                    && matches!(
                        loc.def.kind,
                        SymbolKind::Function
                            | SymbolKind::Class
                            | SymbolKind::Service
                            | SymbolKind::Rpc
                    )
                {
                    next.push((Reverse(confidence), i, loc));
                }
            }
        }
        // Graph edges already collapse repeated calls between a given pair of definitions.
        if let Some((_, parent, goal)) = goals.into_iter().min_by_key(|(score, i, loc)| {
            let caller = &nodes[*i].1;
            (
                *score,
                loc.path.clone(),
                loc.def.start_line,
                caller.path.clone(),
                caller.def.start_line,
            )
        }) {
            let mut route = vec![goal];
            let mut at = Some(parent);
            while let Some(i) = at {
                route.push(nodes[i].1.clone());
                at = nodes[i].0;
            }
            route.reverse();
            return (route, truncated);
        }
        // First admission wins both the strongest parent and the deterministic node-budget order.
        next.sort_by_cached_key(|(score, i, loc)| {
            let caller = &nodes[*i].1;
            (*score, key(loc), caller.path.clone(), caller.def.start_line)
        });
        start = nodes.len();
        for (_, i, loc) in next {
            let id = key(&loc);
            if visited.contains(&id) {
                continue;
            }
            if nodes.len() == MAX_ROUTE_NODES {
                truncated = true;
                break;
            }
            visited.insert(id);
            nodes.push((Some(i), loc));
        }
        if nodes.len() == start {
            return (vec![], truncated);
        }
    }
    (vec![], true)
}

fn call_site(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    caller: &Loc,
    callee: &Loc,
) -> (usize, String) {
    let caps = GraphCaps {
        callers: 64,
        tests: 32,
        callees: 0,
    };
    let graph = search.symbol_graph(&callee.path, &callee.def, caps, |p| {
        p == caller.path && scope.allows(search, p)
    });
    let def = &caller.def;
    let range = def.start_line..=def.end_line;
    let source = search.file_content(&caller.path).unwrap_or_default();
    let ast = analyze_file(&caller.path, &source);
    if !ast.refs.is_empty()
        && let Some(line) = has_call_site(&ast, caller, callee)
    {
        let text = source
            .lines()
            .nth(line.saturating_sub(1))
            .unwrap_or_default()
            .trim();
        return (line, clip(text, LINE_BYTES).into_owned());
    }
    let site = graph
        .callers
        .into_iter()
        .chain(graph.tests)
        .filter(|e| e.path == caller.path && range.contains(&e.line))
        .min_by_key(|e| {
            (
                Reverse(e.confidence),
                e.symbol.as_deref() != Some(&def.name),
                e.line,
            )
        });
    let line = site.map(|e| e.line).unwrap_or_else(|| {
        for (i, text) in source
            .lines()
            .enumerate()
            .take(def.end_line)
            .skip(def.start_line.saturating_sub(1))
        {
            let text = text.trim_start();
            if !["//", "/*", "*", "#", "--"]
                .iter()
                .any(|s| text.starts_with(s))
                && text
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|word| word == callee.def.name)
            {
                return i + 1;
            }
        }
        def.start_line
    });
    let text = source
        .lines()
        .nth(line.saturating_sub(1))
        .unwrap_or_default()
        .trim();
    (line, clip(text, LINE_BYTES).into_owned())
}

fn hops(n: usize) -> String {
    format!("{n} hop{}", if n == 1 { "" } else { "s" })
}

pub(super) fn format_route(
    search: &WorkspaceCodeSearch,
    from: &str,
    to: &str,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    let (from, to) = (from.trim(), to.trim());
    let sources = endpoints(search, scope, from);
    let targets = endpoints(search, scope, to);
    // Don't repeat a file hint that failed scope or read-back verification.
    let from = if sources.is_empty() {
        split_hint(from).1
    } else {
        from
    };
    let to = if targets.is_empty() {
        split_hint(to).1
    } else {
        to
    };
    // A hint that is repeated names the files that confirm it, whether or not a route then shows them.
    for (query, confirmed) in [(from, &sources), (to, &targets)] {
        if split_hint(query).0.is_some() {
            for loc in confirmed {
                scope.note(PathRole::Via, &loc.path);
            }
        }
    }
    let mut out = format!(
        "route: {} -> {} ",
        clip(from, LINE_BYTES),
        clip(to, LINE_BYTES)
    );
    let label = |loc: &Loc| {
        let name = display_symbol_name(search, &loc.path, &loc.def);
        format!(
            "{name} ({}:{})",
            scope.shown(PathRole::Via, under, &loc.path),
            loc.def.start_line
        )
    };
    if sources.is_empty() || targets.is_empty() {
        out.push_str("(no route)\n");
        if sources.is_empty() {
            out.push_str("source not found\n");
        }
        if targets.is_empty() {
            out.push_str("target not found\n");
        }
    } else {
        let (route, truncated) = bfs(search, scope, &sources, &targets);
        if route.is_empty() {
            let note = if truncated {
                " (node limit reached)"
            } else {
                ""
            };
            let _ = writeln!(out, "(no route within {MAX_ROUTE_DEPTH} hops){note}");
            let _ = writeln!(
                out,
                "from: {}\nto: {}",
                label(&sources[0]),
                label(&targets[0])
            );
            let (reverse, _) = bfs(search, scope, &targets, &sources);
            if !reverse.is_empty() {
                let n = hops(reverse.len() - 1);
                let _ = writeln!(
                    out,
                    "hint: reverse route exists ({to} -> {from}, {n}) — check argument order"
                );
            }
        } else {
            let last = route.len() - 1;
            if last == 0 {
                out.push_str("(0 hops — same symbol)\n");
            } else {
                let _ = writeln!(out, "({})", hops(last));
            }
            for (i, pair) in route.windows(2).enumerate() {
                let (a, b) = (&pair[0], &pair[1]);
                let (line, text) = call_site(search, scope, a, b);
                let path = scope.shown(PathRole::Via, under, &a.path);
                let _ = writeln!(
                    out,
                    "{}. {} -> {} [via call at {path}:{line}]\n   {line}: {text}",
                    i + 1,
                    label(a),
                    label(b)
                );
            }
            for loc in route.iter().step_by(last.max(1)) {
                let name = display_symbol_name(search, &loc.path, &loc.def);
                let path = scope.shown(PathRole::Primary, under, &loc.path);
                let _ = writeln!(
                    out,
                    "{name} ({path}:{}-{})",
                    loc.def.start_line, loc.def.end_line
                );
                let budget = TRACE_MAX_BYTES.saturating_sub(out.len()).min(1024);
                if budget >= LINE_BYTES
                    && let Some((_, _, body)) =
                        symbol_body(search, &loc.path, &loc.def, &[], &[], budget)
                {
                    let _ = writeln!(out, "{body}");
                }
            }
        }
    }
    fit_trace_bytes(sanitize_owned(out))
}

#[cfg(test)]
mod tests {
    use super::super::{CodeSearchArgs, ReadPolicy, format_trace, ranked};
    use super::*;
    use crate::pack::fs::test_fs::MemFs;

    fn trace(src: &str, from: &str, to: &str) -> String {
        let fs = MemFs::new(&[("/w/src/lib.rs", src)]);
        let mut search = WorkspaceCodeSearch::new("/w").unwrap();
        search.index_workspace(&fs, None).unwrap();
        let scope = Scope::new(None, &[], None, &fs);
        for mode in [Some("trace".into()), None] {
            let args = CodeSearchArgs {
                query: from.into(),
                to: Some(format!(" {to} ")),
                mode,
                ..Default::default()
            };
            if args.is_trace() {
                assert!(ranked(&search, &args, 10, &scope).is_empty());
            } else {
                let _ = ranked(&search, &args, 10, &scope);
            }
        }
        format_trace(&search, &[], from, "", &scope)
    }

    #[test]
    fn direct_and_multihop_call_sites() {
        let src = "fn a() {\n b();\n}\nfn b() {\n c();\n}\nfn c() {\n d();\n}\nfn d() {}\n";
        let direct = trace(src, "a", "b");
        assert!(direct.starts_with("route: a -> b (1 hop)\n"), "{direct}");
        assert!(direct.contains(
            "1. a (src/lib.rs:1) -> b (src/lib.rs:4) [via call at src/lib.rs:2]\n   2: b();"
        ));
        let chain = trace(src, "a", "d");
        assert!(chain.contains("(3 hops)"), "{chain}");
        for n in [2, 5, 8] {
            assert!(
                chain.contains(&format!("[via call at src/lib.rs:{n}]")),
                "{chain}"
            );
        }
    }

    #[test]
    fn diamond_and_cycle() {
        let src =
            "fn a() { b(); c(); }\nfn b() { x(); }\nfn x() { d(); }\nfn c() { d(); }\nfn d() {}";
        let route = trace(src, "a", "d");
        assert!(
            route.contains("(2 hops)") && route.contains("2. c ("),
            "{route}"
        );
        let cycle = "fn a() { b(); target(); }\nfn b() { a(); }\nfn target() {}\nfn isolated() {}";
        assert!(trace(cycle, "b", "target").contains("(2 hops)"));
        assert!(trace(cycle, "a", "isolated").contains("no route within"));
    }

    #[test]
    fn qualified_endpoints_and_same_symbol() {
        let src = "struct Foo;\nimpl Foo {\n fn run() { end(); }\n}\nfn end() {}";
        let route = trace(src, "Foo::run", "lib.rs::end");
        assert!(route.contains("(1 hop)"), "{route}");
        assert!(trace(src, "./src/lib.rs::Foo::run", "Foo.run").contains("0 hops — same symbol"));
    }

    #[test]
    fn non_call_references_form_no_route() {
        assert!(
            trace(
                "struct Target;\nfn start() { let _: Option<Target> = None; }",
                "start",
                "Target"
            )
            .contains("(no route")
        );
        assert!(
            trace(
                "fn helper() {}\nfn entry() { let _ = helper; }",
                "entry",
                "helper"
            )
            .contains("(no route")
        );
    }

    #[test]
    fn reverse_and_missing_endpoints() {
        let src = "fn a() {}\nfn b() { a(); }";
        let reverse = trace(src, "a", "b");
        assert!(
            reverse.contains("no route within 10 hops")
                && reverse.contains("reverse route exists (b -> a, 1 hop)")
        );
        assert!(trace(src, "missing", "a").contains("source not found"));
        assert!(trace(src, "a", "missing").contains("target not found"));
    }

    #[test]
    fn a_repeated_hint_names_its_file_even_where_the_other_endpoint_is_missing() {
        let fs = MemFs::new(&[
            ("/w/src/lib.rs", "fn existing() {}\n"),
            ("/w/src/far.rs", "fn far() {}\n"),
        ]);
        let mut search = WorkspaceCodeSearch::new("/w").unwrap();
        search.index_workspace(&fs, None).unwrap();
        let scope = Scope::new(None, &[], None, &fs);
        let named = |from: &str, to: &str| {
            let (text, provenance) = scope.capture(|| format_route(&search, from, to, "", &scope));
            let mut paths: Vec<String> = provenance.paths().map(str::to_owned).collect();
            paths.sort();
            paths.dedup();
            (text, paths)
        };
        for (from, to) in [
            ("src/lib.rs::existing", "missing"),
            ("missing", "src/lib.rs::existing"),
            ("lib.rs::existing", "src/gone.rs::missing"),
        ] {
            let (text, paths) = named(from, to);
            assert!(
                text.contains("lib.rs::existing") && text.contains("not found"),
                "{text}"
            );
            assert_eq!(paths, ["src/lib.rs"], "{text}");
        }
        // Nothing of the file is repeated for a bare name.
        let (text, paths) = named("existing", "missing");
        assert!(paths.is_empty() && !text.contains("lib.rs"), "{text}");
    }

    #[test]
    fn denied_and_drifted_bridges_are_never_traversed_or_shown() {
        let files = [
            ("/w/src/lib.rs", "fn start() { bridge(); }\nfn end() {}"),
            ("/w/src/secret/hidden.rs", "fn bridge() { end(); }"),
        ];
        let fs = MemFs::new(&files);
        let mut search = WorkspaceCodeSearch::new("/w").unwrap();
        search.index_workspace(&fs, None).unwrap();
        let policy = ReadPolicy {
            read_denies: vec!["/w/src/secret".into()],
            ..Default::default()
        };
        let drifted = MemFs::new(&[files[0], (files[1].0, "fn changed() {}")]);
        let run = |scope: &Scope<'_>| format_route(&search, "start", "end", "", scope);
        let allowed = run(&Scope::new(None, &[], None, &fs));
        assert!(
            allowed.contains("(2 hops)") && allowed.contains("hidden.rs"),
            "{allowed}"
        );
        for scope in [
            Scope::new(None, &[], Some(&policy), &fs),
            Scope::new(None, &[], None, &drifted),
        ] {
            let route = run(&scope);
            assert!(
                route.contains("no route within") && !route.contains("hidden.rs"),
                "{route}"
            );
            let endpoint = format_route(&search, "start", "hidden.rs::bridge", "", &scope);
            assert!(
                endpoint.contains("target not found") && !endpoint.contains("hidden.rs"),
                "{endpoint}"
            );
        }
    }
}
