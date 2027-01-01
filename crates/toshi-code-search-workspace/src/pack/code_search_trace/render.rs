use super::*;

pub(super) struct TraceContext<'a> {
    pub(super) notes: &'a str,
    pub(super) meta: &'a TraceMeta,
    pub(super) include_depth2: bool,
    pub(super) caller_check_cap: usize,
    pub(super) options: TraceOptions,
}

pub(super) fn render_trace_defs(
    search: &WorkspaceCodeSearch,
    hits: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
    max_bytes: usize,
    context: TraceContext<'_>,
) -> Answer {
    let TraceContext {
        notes,
        meta,
        include_depth2,
        caller_check_cap,
        options,
    } = context;
    let defs: Vec<(&SearchHit, &SymbolDef)> = hits
        .iter()
        .filter_map(|hit| Some((hit, hit.matched_symbols.first()?)))
        .collect();
    let view = DefView {
        search,
        scope,
        under,
        keywords: body_fold::extract_keywords(&[query]),
        detail: Detail::of(defs.len()),
        include_depth2,
        caller_check_cap,
        options,
    };
    let count = defs.len();
    let confirmed: Vec<SymbolLocation> = if meta.single_query_defs.is_empty() {
        Vec::new()
    } else {
        scope.confirm(
            search,
            meta.single_query_defs.iter().map(|loc| loc.path.as_str()),
        );
        meta.single_query_defs
            .iter()
            .filter(|loc| scope.allows(search, &loc.path) && scope.read_back_ok(&loc.path))
            .cloned()
            .collect()
    };
    let total_defs = confirmed.len();
    let display_total = if meta.single_query_defs.is_empty() {
        count
    } else {
        total_defs
    };
    let (namesake, namesake_paths) = scope.capture(|| {
        super::super::format::disambig::format_namesake_table(
            search,
            hits,
            &confirmed,
            display_total,
            under,
            scope,
        )
    });
    let mut trailer = notes.to_owned();
    if !meta.single_query_defs.is_empty() && total_defs > hits.len() {
        let overflow_dirs = rank::overflow_group_dirs(
            confirmed
                .iter()
                .skip(hits.len())
                .map(|loc| loc.path.as_str()),
        );
        let all_dirs = rank::overflow_group_dirs(confirmed.iter().map(|loc| loc.path.as_str()));
        let overflow_top_dir = all_dirs
            .iter()
            .find(|group| group.dir != ".")
            .map(|group| group.dir.clone());
        let name = confirmed
            .first()
            .map(|loc| loc.def.name.as_str())
            .or_else(|| defs.first().map(|(_, sym)| sym.name.as_str()))
            .unwrap_or(query);
        let wants_tests = SearchHit::query_wants_tests(query);
        if let Some(rollup) = super::super::format::disambig::format_trace_overflow_rollup(
            super::super::format::disambig::TraceOverflow {
                name,
                total_defs,
                shown_defs: hits.len(),
                overflow_dirs: &overflow_dirs,
                overflow_top_dir: overflow_top_dir.as_deref(),
                has_tests: confirmed.iter().any(|loc| loc.is_test),
                wants_tests,
                under,
            },
        ) {
            trailer.push_str(&rollup);
            trailer.push('\n');
        }
    }
    let prefix = namesake
        .map(|table| format!("{table}\n"))
        .unwrap_or_default();
    let prefix_sep = usize::from(!prefix.is_empty());
    // The notes, a multi-definition answer's merged verify commands, the namesake table and a stub for each
    // definition still to come are kept room for, so the whole answer stays within max_bytes.
    let budget = max_bytes.saturating_sub(
        trailer.len() + if count > 1 { TRACE_TRAILER_BYTES } else { 0 } + prefix.len() + prefix_sep,
    );
    let (mut text, mut tests) = (Answer::default(), VerifyTests::default());
    let mut verified: Vec<(String, SymbolDef)> = Vec::new();
    let mut rendered_any_def = false;
    // The namesake table shares the answer's path budget with the definitions after it.
    let fits = |text: &Answer, more: &Provenance| {
        let held = text.blocks.iter().map(|block| &block.provenance);
        distinct_paths(held.chain([&namesake_paths, more])) <= MAX_REFERENCED_PATHS
    };
    for (at, (hit, symbol)) in defs.into_iter().enumerate() {
        let remaining = count - at;
        let avail = budget.saturating_sub(text.len());
        let max_room = avail.saturating_sub((remaining - 1) * STUB_BYTES);
        let sep = usize::from(rendered_any_def);
        let block_room = max_room.saturating_sub(sep);
        let fit = view.block_within(hit, symbol, rendered_any_def.then_some(block_room));
        let fitted = match fit {
            BlockFit::Ready(block) if count == 1 => {
                let whole = block.len();
                let (block, graph) = block.fit(max_room);
                // Trimmed to its caller's cap, not to the shape every trace has.
                text.truncated |= max_bytes < TRACE_MAX_BYTES && block.text.len() < whole;
                Some((block, graph))
            }
            BlockFit::Ready(block) => {
                let whole = block.len();
                let fair_cap = (avail / remaining).max(MIN_MULTI_DEF_BYTES).min(block_room);
                let (rendered, graph) = block.fit_shared(fair_cap, block_room, !rendered_any_def);
                text.truncated |= max_bytes < TRACE_MAX_BYTES && rendered.text.len() < whole;
                if !rendered_any_def || sep + rendered.text.len() <= max_room {
                    Some((rendered, graph))
                } else {
                    None
                }
            }
            BlockFit::Missing => continue,
            BlockFit::OverBudget => None,
        }
        .filter(|(block, _)| fits(&text, &block.provenance));
        let Some((block, graph)) = fitted else {
            text.truncated = true;
            let mut provenance = Provenance::default();
            provenance.note(PathRole::Primary, &hit.path);
            if !fits(&text, &provenance) {
                break;
            }
            let kind = format!("{:?}", symbol.kind).to_lowercase();
            let (shown, start, end) = (
                shown_path(under, &hit.path),
                symbol.start_line,
                symbol.end_line,
            );
            let sym_label = display_symbol_name(search, &hit.path, symbol);
            let tag = search.doc_class(&hit.path).tag();
            let head = format!("{shown}:{start}-{end} [{kind} {sym_label}]{tag}");
            let lead = if rendered_any_def || prefix.is_empty() {
                "\n"
            } else {
                ""
            };
            text.push(
                format!("{lead}{}{STUB_NOTE}", clip(&head, LINE_BYTES)),
                provenance,
            );
            rendered_any_def = true;
            continue;
        };
        let mut block = block;
        block.provenance.seed = super::super::format::seed_of(search, &hit.path, symbol);
        if rendered_any_def {
            block.text.insert(0, '\n');
        }
        text.push(block.text, block.provenance);
        rendered_any_def = true;
        tests.add_graph(&graph);
        verified.push((hit.path.clone(), symbol.clone()));
    }
    if !rendered_any_def {
        return Answer::default();
    }
    if count > 1 && options.direction != TraceDirection::Callees {
        // The indirect tests are found first, since their commands rank among the others, and shown last, where the
        // budget has room left for them.
        let files: Vec<&str> = verified.iter().map(|(rel, _)| rel.as_str()).collect();
        let [evidence, hubs] = tests.reach(search, &verified, &files, under, scope);
        let commands = scope.capture(|| tests.commands(search, scope));
        let mut lead = "\n";
        for (verify, provenance) in [commands, evidence, hubs] {
            if !verify.is_empty()
                && fits(&text, &provenance)
                && prefix.len() + prefix_sep + text.len() + 1 + verify.len() + trailer.len()
                    <= max_bytes
            {
                text.push(format!("{lead}{verify}"), provenance);
                lead = "";
            }
        }
    }
    // A block of its own: what it counts is only true below every definition it follows.
    text.push(trailer, Provenance::default());
    let mut out = Answer::default();
    if !prefix.is_empty() {
        out.push(format!("{prefix}\n"), namesake_paths.clone());
    }
    out.append(text);
    out.cut_to_lines(max_bytes);
    out
}

/// One trace answer's view of its definitions ([`format_trace`]).
pub(super) struct DefView<'s, 'a> {
    pub(super) search: &'s WorkspaceCodeSearch,
    pub(super) scope: &'s Scope<'a>,
    pub(super) under: &'s str,
    pub(super) keywords: Vec<String>,
    pub(super) detail: Detail,
    pub(super) include_depth2: bool,
    pub(super) caller_check_cap: usize,
    pub(super) options: TraceOptions,
}

/// How a `caller_check:` headline writes the path of a site.
type ShowPath<'a> = &'a dyn Fn(&str) -> String;

pub(super) enum BlockFit {
    Ready(Box<Block>),
    OverBudget,
    Missing,
}

impl DefView<'_, '_> {
    pub(super) fn block_within(
        &self,
        hit: &SearchHit,
        symbol: &SymbolDef,
        max_room: Option<usize>,
    ) -> BlockFit {
        let (search, scope, under) = (self.search, self.scope, self.under);
        let Some((start, end, body)) = symbol_body(
            search,
            &hit.path,
            symbol,
            &[],
            &self.keywords,
            self.detail.body_bytes(),
        ) else {
            return BlockFit::Missing;
        };
        let kind = format!("{:?}", symbol.kind).to_lowercase();
        let sym_label = display_symbol_name(search, &hit.path, symbol);
        let head: RenderedBlock = scope
            .capture(|| {
                let shown = scope.shown(PathRole::Primary, under, &hit.path);
                let tag = search.doc_class(&hit.path).tag();
                format!(
                    "{shown}:{start}-{end} [{kind} {sym_label}]{tag}\n{}",
                    impls_line(search, &hit.path, symbol, under, scope)
                )
            })
            .into();
        let body = format!("{body}\n");
        let graph = graph_of(
            search,
            &hit.path,
            symbol,
            depth::graph_caps(self.options.direction),
            scope,
        );
        let mut footer = footer_lines(search, SymbolKind::Function, &graph, under, scope);
        if max_room.is_some_and(|room| head.text.len() + callers_line_len(&footer) >= room) {
            return BlockFit::OverBudget;
        }
        if self.options.direction != TraceDirection::Callees {
            footer.extend(dispatch_lines(search, &hit.path, symbol, under, scope));
        }
        let explicit_depth = self.options.depth.is_some()
            && !(self.options.direction == TraceDirection::Both && self.options.depth == Some(2));
        let depth2 = if self.include_depth2 && (self.detail != Detail::Outline || explicit_depth) {
            depth::depth_section(
                search,
                &hit.path,
                symbol,
                &graph,
                under,
                scope,
                self.options,
            )
        } else {
            Vec::new()
        };
        let callees_only = self.options.direction == TraceDirection::Callees;
        let cap = self.caller_check_cap;
        let headline = |line: &dyn Fn(ShowPath<'_>) -> String| {
            scope.capture(|| {
                let shown = |p: &str| scope.shown(PathRole::Evidence, under, p);
                format!("{}\n", line(&shown))
            })
        };
        let (caller_check, packed, frontier_details) = match self.detail {
            _ if callees_only => Default::default(),
            Detail::Full => {
                let multi = match cap {
                    MAX_CONFIRM_FILES => {
                        verified_multilevel_caller_check(search, scope, &hit.path, symbol, &graph)
                    }
                    _ => verified_multilevel_caller_check_with_cap(
                        search, scope, &hit.path, symbol, &graph, cap,
                    ),
                };
                let headline = headline(&|shown| multi.format_line(shown));
                let frontier_rep = multi.frontier_report();
                let details = scope.capture(|| {
                    let structured =
                        build_structured_frontier(search, scope, frontier_rep, &graph, under);
                    format_frontier_section(&structured, MAX_FRONTIER_BYTES_FULL)
                });
                let budget = CALLER_CHECK_RESERVE_BYTES.saturating_sub(headline.0.len());
                let packed = pack_trace_snippets(
                    search,
                    scope,
                    &graph,
                    frontier_rep,
                    under,
                    SnippetLimits::full(budget),
                );
                (headline, packed, details)
            }
            Detail::Medium => {
                let report = match cap {
                    MAX_CONFIRM_FILES => {
                        verified_caller_check(search, scope, &hit.path, symbol, &graph)
                    }
                    _ => verified_caller_check_with_cap(
                        search, scope, &hit.path, symbol, &graph, cap,
                    ),
                };
                let headline = headline(&|shown| report.format_line(shown));
                let details = scope.capture(|| {
                    let structured =
                        build_structured_frontier(search, scope, &report, &graph, under);
                    format_frontier_section(&structured, MAX_FRONTIER_BYTES_MEDIUM)
                });
                let packed = pack_trace_snippets(
                    search,
                    scope,
                    &graph,
                    &report,
                    under,
                    SnippetLimits::medium(),
                );
                (headline, packed, details)
            }
            Detail::Outline => {
                let headline = scope.capture(|| match cap {
                    MAX_CONFIRM_FILES => {
                        caller_check_line(search, scope, &hit.path, symbol, &graph, under)
                    }
                    _ => caller_check_line_with_cap(
                        search, scope, &hit.path, symbol, &graph, under, cap,
                    ),
                });
                (headline, Default::default(), Default::default())
            }
        };
        let (verify, [indirect_tests, stopped_hubs]) =
            if !callees_only && self.detail == Detail::Full {
                let mut tests = VerifyTests::default();
                tests.add_graph(&graph);
                let seed = [(hit.path.clone(), symbol.clone())];
                let reached = tests.reach(search, &seed, &[&hit.path], under, scope);
                (scope.capture(|| tests.commands(search, scope)), reached)
            } else {
                Default::default()
            };
        BlockFit::Ready(Box::new(Block {
            head,
            body,
            footer,
            depth2,
            compact_sites: (packed.compact_sites, packed.compact_paths).into(),
            context_snippets: (packed.context_snippets, packed.context_paths).into(),
            open_snippets_only: packed
                .open_snippets_only
                .map(|open| (open, packed.open_paths).into()),
            caller_check: caller_check.into(),
            frontier_details: frontier_details.into(),
            verify: verify.into(),
            indirect_tests: indirect_tests.into(),
            stopped_hubs: stopped_hubs.into(),
            graph,
        }))
    }
}
