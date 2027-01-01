//! Borrowed reference streams for v14 graph encoding.
use super::*;

impl<'a> GraphView<'a> {
    /// Every live file's graph as a shard's [`SEC_GRAPH`] input: a delta file under the doc id `paths` gives
    /// its path, a live base doc under `base_offset` plus its id. `None` where a delta file has no doc.
    ///
    /// [`SEC_GRAPH`]: crate::engine::shard::SEC_GRAPH
    pub(crate) fn shard_input(
        &self,
        base_offset: u32,
        paths: &'a std::collections::HashMap<String, u32>,
    ) -> Option<ShardGraphInput<'a>> {
        let mut input = ShardGraphInput {
            sites: Some(ShardSites {
                view: *self,
                base_offset,
                paths,
            }),
            ..Default::default()
        };
        for (path, file) in self.all_live_files() {
            let doc_id = match file {
                FileH::Delta(..) => *paths.get(path)?,
                FileH::Base(_, doc) => base_offset.checked_add(doc)?,
            };
            let symbols: Vec<GraphSymbolInput<'a>> = file
                .syms()
                .map(|s| GraphSymbolInput {
                    name: s.name,
                    kind: s.kind,
                    is_test: s.is_test,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    container: s.container,
                })
                .collect();
            let imports: Vec<ImpRec<'a>> = file.imps().collect();
            for (sym_idx, s) in symbols.iter().enumerate() {
                input.defs.push(GraphDefInput {
                    name: s.name,
                    doc_id,
                    sym_idx: to_u32(sym_idx),
                });
            }
            for (imp_idx, imp) in imports
                .iter()
                .enumerate()
                .filter(|(_, imp)| imp.is_reexport)
            {
                let name = last_segment(imp.view.imported);
                if is_plain_name(name) {
                    input.reexports.push(GraphReexportInput {
                        name,
                        doc_id,
                        imp_idx: to_u32(imp_idx),
                    });
                }
            }
            input.files.push(ShardGraphFileInput {
                doc_id,
                symbols,
                imports: imports
                    .iter()
                    .map(|i| GraphImportInput {
                        local_name: i.view.local,
                        imported_name: i.view.imported,
                        module_path: i.view.module,
                        line: i.line,
                        is_reexport: i.is_reexport,
                    })
                    .collect(),
                compact: Some(ShardFileRefs(file)),
                #[cfg(test)]
                refs: Vec::new(),
            });
        }
        Some(input)
    }
}

/// Replay compact records for pool construction and encoding without materializing
/// a second, pointer-sized copy of every reference.
#[derive(Clone, Copy)]
pub(crate) struct ShardFileRefs<'a>(FileH<'a>);

impl<'a> ShardFileRefs<'a> {
    pub(crate) fn len(self) -> usize {
        match self.0 {
            FileH::Delta(_, entry) => entry.refs.len(),
            FileH::Base(shard, doc) => shard.file_ref_count(doc) as usize,
        }
    }

    pub(crate) fn iter(self) -> impl Iterator<Item = GraphRefInput<'a>> {
        let file = self.0;
        file.sites().map(move |r| GraphRefInput {
            target_name: file.s(r.target_name),
            receiver: r.receiver.map(|x| file.s(x)),
            enclosing_idx: r.enclosing().map(to_u32),
            line_and_flags: r.line_and_flags,
        })
    }
}

pub(crate) struct ShardSites<'a> {
    view: GraphView<'a>,
    base_offset: u32,
    paths: &'a std::collections::HashMap<String, u32>,
}

impl<'a> ShardSites<'a> {
    pub(crate) fn visit(
        &self,
        mut emit: impl FnMut(GraphRefSiteInput<'a>) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        if let (Some(base), Some(shard)) = (self.view.base, self.view.shard) {
            for sym in 1..=shard.sym_count() {
                let Some(name) = shard.sym_str(sym) else {
                    continue;
                };
                for site in shard
                    .refs_by_name(sym)
                    .filter(|site| !base.is_tombstoned(site.file_id))
                {
                    emit(GraphRefSiteInput {
                        name,
                        doc_id: self
                            .base_offset
                            .checked_add(site.file_id)
                            .ok_or("graph doc overflow")?,
                        ref_idx: site.ref_idx,
                        receiver: site.receiver.and_then(|r| shard.sym_str(r.get())),
                        import_module_path: site
                            .import_module_path
                            .and_then(|m| shard.sym_str(m.get())),
                    })?;
                }
            }
        }
        let delta = self.view.delta;
        for (name, sites) in delta.refs_by_name_iter() {
            for site in sites {
                let path = delta.file_path(site.file_id).ok_or("missing graph path")?;
                emit(GraphRefSiteInput {
                    name: delta.s(name),
                    doc_id: *self.paths.get(path).ok_or("graph names no doc")?,
                    ref_idx: site.ref_idx,
                    receiver: site.receiver.map(|r| delta.s(r)),
                    import_module_path: site.import_module_path.map(|m| delta.s(m)),
                })?;
            }
        }
        Ok(())
    }
}
