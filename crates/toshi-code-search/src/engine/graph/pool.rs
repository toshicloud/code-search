//! Interned strings and the compact per-file records the call graph keeps in place of owned `String`s.
//!
//! Every name, container, receiver and module path is stored once in the [`SymPool`] and named by a 4-byte
//! [`SymId`]. A file's symbols, imports and reference sites become small `Copy` records over those ids, and the
//! by-name indexes hold `(FileId, index)` pairs, so no definition or reference site owns a string of its own.
//! The pool is append-only while any file is indexed and is dropped with the last one, so it is bounded by the
//! distinct identifiers the workspace has held since the graph was last empty.

use std::mem::{size_of, size_of_val};
use std::num::NonZeroU32;

use super::super::ast::{ImportEntry, IndexedSymbol, RefSite};
use super::super::ast_arena::{ArenaImport, ArenaRef, ArenaSymbol, CompactAstAnalysis};
use super::super::symbols::{SymbolDef, SymbolKind};
use super::CallGraph;
use super::table::FileId;

/// A string's slot in the [`SymPool`]; `Option<SymId>` is as small as a `SymId`.
pub(crate) type SymId = NonZeroU32;

/// A line or index that fits in 32 bits, saturating where a file is absurdly large.
pub(super) fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The low bits of [`CompactRef::line_and_flags`] that hold the line; the three above are flags.
pub(crate) const REF_LINE_BITS: u32 = 29;
pub(crate) const REF_LINE_MASK: u32 = (1 << REF_LINE_BITS) - 1;

/// Stores each distinct string once and names it by a [`SymId`].
#[derive(Debug, Default)]
pub(crate) struct SymPool {
    buf: String,
    offsets: Vec<u32>,
    table: Vec<u32>,
}

/// A collection that holds a single entry inline and spills to a heap vector only when a second arrives.
#[derive(Debug)]
pub(super) enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    pub(super) fn push(&mut self, item: T) {
        match self {
            Self::Many(v) => v.push(item),
            Self::One(_) => {
                let old = std::mem::replace(self, Self::Many(Vec::new()));
                let Self::One(first) = old else { unreachable!("replaced variant is One") };
                if let Self::Many(v) = self {
                    v.push(first);
                    v.push(item);
                }
            }
        }
    }

    pub(super) fn retain(&mut self, mut pred: impl FnMut(&T) -> bool) -> bool {
        match self {
            Self::One(v) => !pred(v),
            Self::Many(v) => {
                v.retain(|x| pred(x));
                if v.len() == 1 {
                    let old = std::mem::replace(self, Self::Many(Vec::new()));
                    let Self::Many(mut vec) = old else { unreachable!("replaced variant is Many") };
                    let only = vec.pop().expect("len-1 Many holds one entry");
                    *self = Self::One(only);
                    false
                } else {
                    v.is_empty()
                }
            }
        }
    }

    pub(super) fn as_slice(&self) -> &[T] {
        match self {
            Self::One(v) => std::slice::from_ref(v),
            Self::Many(v) => v,
        }
    }

    #[allow(dead_code)]
    pub(super) fn shrink_to_fit(&mut self) {
        match self {
            Self::One(_) => {}
            Self::Many(v) if v.len() == 1 => {
                let old = std::mem::replace(self, Self::Many(Vec::new()));
                let Self::Many(mut vec) = old else { unreachable!("replaced variant is Many") };
                let only = vec.pop().expect("len-1 Many holds one entry");
                *self = Self::One(only);
            }
            Self::Many(v) => v.shrink_to_fit(),
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::One(_) => 0,
            Self::Many(v) => v.capacity() * size_of::<T>(),
        }
    }
}

fn fnv1a(s: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

impl SymPool {
    fn slot_for(table: &[u32], hash: u64) -> usize {
        let mask = table.len() - 1;
        let mut idx = (hash as usize) & mask;
        while table[idx] != 0 {
            idx = (idx + 1) & mask;
        }
        idx
    }

    fn grow_table(&mut self, new_len: usize) {
        let mut new_table = vec![0u32; new_len];
        let count = self.count();
        for idx in 0..count {
            let id = SymId::new(u32::try_from(idx + 1).expect("symbol count fits in u32")).expect("non-zero id");
            let pos = Self::slot_for(&new_table, fnv1a(self.resolve(id)));
            new_table[pos] = id.get();
        }
        self.table = new_table;
    }

    /// How many strings the pool holds; their ids are `1..=count`.
    pub(crate) fn count(&self) -> usize {
        if self.offsets.is_empty() { 0 } else { self.offsets.len() - 1 }
    }

    /// The id of `s`, storing it when it is new.
    pub(crate) fn intern(&mut self, s: &str) -> SymId {
        if let Some(id) = self.lookup(s) {
            return id;
        }
        self.insert_new(s)
    }

    fn table_len_for_insert(&self) -> usize {
        if (self.count() + 1) * 10 > self.table.len() * 7 {
            (self.table.len() * 2).max(16)
        } else {
            self.table.len()
        }
    }

    /// The run builder must flush *before* growing the arena, including the
    /// temporary overlap of both slot tables during a rehash.
    pub(crate) fn intern_within(&mut self, s: &str, budget: usize) -> Option<SymId> {
        if self.estimated_heap_bytes() > budget {
            return None;
        }
        if let Some(id) = self.lookup(s) {
            return Some(id);
        }
        let slots = self.table_len_for_insert();
        let old = if slots != self.table.len() { self.table.capacity() } else { 0 };
        let grow = |cap: usize, need: usize| if need > cap { need.max(cap * 2) } else { cap };
        let bytes = grow(self.buf.capacity(), self.buf.len() + s.len());
        let offsets = grow(self.offsets.capacity(), self.count() + 2);
        if bytes + (offsets + slots + old) * size_of::<u32>() > budget {
            return None;
        }
        self.buf.reserve_exact(bytes - self.buf.len());
        self.offsets.reserve_exact(offsets - self.offsets.len());
        Some(self.insert_new(s))
    }

    fn insert_new(&mut self, s: &str) -> SymId {
        let count = self.count();
        let slots = self.table_len_for_insert();
        if slots != self.table.len() {
            self.grow_table(slots);
        }
        let id = SymId::new(u32::try_from(count + 1).expect("symbol count fits in u32")).expect("a count plus one is non-zero");
        if self.offsets.is_empty() {
            self.offsets.push(0);
        }
        self.buf.push_str(s);
        let end = u32::try_from(self.buf.len()).expect("pool buffer fits in u32");
        self.offsets.push(end);
        let pos = Self::slot_for(&self.table, fnv1a(s));
        self.table[pos] = id.get();
        id
    }

    /// The id of `s`, when it was interned.
    pub(crate) fn lookup(&self, s: &str) -> Option<SymId> {
        if self.table.is_empty() {
            return None;
        }
        let mask = self.table.len() - 1;
        let mut idx = (fnv1a(s) as usize) & mask;
        loop {
            let entry = self.table[idx];
            if entry == 0 {
                return None;
            }
            let id = SymId::new(entry).expect("occupied slot holds a non-zero id");
            if self.resolve(id) == s {
                return Some(id);
            }
            idx = (idx + 1) & mask;
        }
    }

    /// The string `id` names.
    pub(crate) fn resolve(&self, id: SymId) -> &str {
        let idx = id.get() as usize - 1;
        &self.buf[self.offsets[idx] as usize..self.offsets[idx + 1] as usize]
    }

    /// The string raw id `id` names; `None` for `0` or an id past the pool.
    #[allow(dead_code, reason = "the base shard's graph export reads the pool from the next stage on")]
    pub(crate) fn resolve_u32(&self, id: u32) -> Option<&str> {
        let id = SymId::new(id).filter(|id| id.get() as usize <= self.count())?;
        Some(self.resolve(id))
    }

    #[allow(dead_code)]
    pub(super) fn shrink_to_fit(&mut self) {
        self.buf.shrink_to_fit();
        self.offsets.shrink_to_fit();
    }

    /// Heap bytes held: the single buffer and the offset and hash tables around it.
    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        self.buf.capacity() + self.offsets.capacity() * size_of::<u32>() + self.table.capacity() * size_of::<u32>()
    }

    pub(super) fn compact_symbol(&mut self, s: &IndexedSymbol) -> CompactSymbol {
        CompactSymbol {
            name: self.intern(&s.def.name),
            kind: s.def.kind,
            start_line: to_u32(s.def.start_line),
            end_line: to_u32(s.def.end_line),
            container: s.container.as_deref().map(|c| self.intern(c)),
            is_test: s.is_test,
        }
    }

    pub(crate) fn compact_arena_symbol(&mut self, arena: &CompactAstAnalysis, s: &ArenaSymbol) -> CompactSymbol {
        CompactSymbol {
            name: self.intern(arena.str(s.name)),
            kind: s.kind,
            start_line: to_u32(s.start_line),
            end_line: to_u32(s.end_line),
            container: arena.opt_str(s.container).map(|c| self.intern(c)),
            is_test: s.is_test,
        }
    }

    pub(super) fn compact_import(&mut self, i: &ImportEntry) -> CompactImport {
        CompactImport {
            local_name: self.intern(&i.local_name),
            imported_name: self.intern(&i.imported_name),
            module_path: self.intern(&i.module_path),
            line: to_u32(i.line),
            is_reexport: i.is_reexport,
        }
    }

    pub(crate) fn compact_arena_import(&mut self, arena: &CompactAstAnalysis, i: &ArenaImport) -> CompactImport {
        CompactImport {
            local_name: self.intern(arena.str(i.local_name)),
            imported_name: self.intern(arena.str(i.imported_name)),
            module_path: self.intern(arena.str(i.module_path)),
            line: to_u32(i.line),
            is_reexport: i.is_reexport,
        }
    }

    pub(super) fn compact_ref(&mut self, r: &RefSite) -> CompactRef {
        self.pack_ref(
            &r.target_name,
            r.receiver.as_deref(),
            r.enclosing_symbol,
            r.line,
            r.is_call,
            r.is_in_test,
            r.is_implements,
        )
    }

    pub(crate) fn compact_arena_ref(&mut self, arena: &CompactAstAnalysis, r: &ArenaRef) -> CompactRef {
        self.pack_ref(
            arena.str(r.target_name),
            arena.opt_str(r.receiver),
            r.enclosing(),
            r.line,
            r.is_call(),
            r.is_in_test(),
            r.is_implements(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn pack_ref(
        &mut self,
        target_name: &str,
        receiver: Option<&str>,
        enclosing_symbol: Option<usize>,
        line: usize,
        is_call: bool,
        is_in_test: bool,
        is_implements: bool,
    ) -> CompactRef {
        let enclosing_idx = enclosing_symbol.map(|i| {
            let v = to_u32(i);
            debug_assert_ne!(v, u32::MAX, "enclosing index must not collide with the None sentinel");
            assert_ne!(v, u32::MAX, "enclosing index must not collide with the None sentinel");
            v
        }).unwrap_or(u32::MAX);
        let mut line_and_flags = to_u32(line) & REF_LINE_MASK;
        if is_call {
            line_and_flags |= 1u32 << 31;
        }
        if is_in_test {
            line_and_flags |= 1u32 << 30;
        }
        if is_implements {
            line_and_flags |= 1u32 << 29;
        }
        CompactRef {
            target_name: self.intern(target_name),
            receiver: receiver.map(|x| self.intern(x)),
            enclosing_idx,
            line_and_flags,
        }
    }

    /// The definition `s` records, rebuilt with its own strings.
    pub(super) fn symbol_def(&self, s: &CompactSymbol) -> SymbolDef {
        SymbolDef {
            name: self.resolve(s.name).to_owned(),
            kind: s.kind,
            start_line: s.start(),
            end_line: s.end(),
        }
    }

    /// The import `i` records, rebuilt with its own strings.
    pub(super) fn import_entry(&self, i: &CompactImport) -> ImportEntry {
        ImportEntry {
            local_name: self.resolve(i.local_name).to_owned(),
            imported_name: self.resolve(i.imported_name).to_owned(),
            module_path: self.resolve(i.module_path).to_owned(),
            is_reexport: i.is_reexport,
            line: i.line as usize,
        }
    }
}

/// A definition: [`IndexedSymbol`] with its strings interned.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompactSymbol {
    pub(crate) name: SymId,
    pub(crate) kind: SymbolKind,
    pub(crate) start_line: u32,
    pub(crate) end_line: u32,
    pub(crate) container: Option<SymId>,
    pub(crate) is_test: bool,
}

impl CompactSymbol {
    pub(crate) fn start(&self) -> usize {
        self.start_line as usize
    }

    pub(crate) fn end(&self) -> usize {
        self.end_line as usize
    }
}

/// A name a file imports: [`ImportEntry`] with its strings interned.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompactImport {
    pub(crate) local_name: SymId,
    pub(crate) imported_name: SymId,
    pub(crate) module_path: SymId,
    pub(crate) line: u32,
    pub(crate) is_reexport: bool,
}

/// A reference site: [`RefSite`] with its strings interned.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompactRef {
    pub(crate) target_name: SymId,
    pub(crate) receiver: Option<SymId>,
    /// Index into the file's [`FileGraphEntry::symbols`] of the innermost enclosing symbol; `u32::MAX` is `None`.
    pub(crate) enclosing_idx: u32,
    /// Bit 31 `is_call`, bit 30 `is_in_test`, bit 29 `is_implements`, bits `0..29` the line.
    pub(crate) line_and_flags: u32,
}

impl CompactRef {
    pub(crate) fn line(&self) -> usize {
        (self.line_and_flags & REF_LINE_MASK) as usize
    }

    pub(crate) fn enclosing(&self) -> Option<usize> {
        if self.enclosing_idx == u32::MAX { None } else { Some(self.enclosing_idx as usize) }
    }

    pub(crate) fn is_call(&self) -> bool {
        self.line_and_flags >> 31 == 1
    }

    pub(crate) fn is_in_test(&self) -> bool {
        (self.line_and_flags >> 30) & 1 == 1
    }

    /// The enclosing type declares the target as a supertype.
    pub(crate) fn is_implements(&self) -> bool {
        (self.line_and_flags >> 29) & 1 == 1
    }
}

/// One reference site indexed by name across the workspace: 16 bytes, no heap.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GlobalRefSite {
    /// The referencing file, interned in [`CallGraph::file_table`].
    pub(crate) file_id: FileId,
    /// Index into the file's [`FileGraphEntry::refs`].
    pub(crate) ref_idx: u32,
    /// The receiver with an import alias resolved to the name it imports (`Idx::new` → `Index`).
    pub(crate) receiver: Option<SymId>,
    /// The module the referenced name (or its receiver) was imported from, when an import names it.
    pub(crate) import_module_path: Option<SymId>,
}

/// What one file contributed, kept so an upsert or removal drops exactly its entries.
#[derive(Debug, Default)]
pub(crate) struct FileGraphEntry {
    pub(crate) symbols: Box<[CompactSymbol]>,
    pub(crate) imports: Box<[CompactImport]>,
    pub(crate) refs: Box<[CompactRef]>,
    pub(crate) def_keys: Box<[SymId]>,
    pub(crate) ref_keys: Box<[SymId]>,
    pub(crate) reexport_keys: Box<[SymId]>,
}

impl FileGraphEntry {
    /// Heap bytes held by the entry's boxed slices.
    pub(super) fn estimated_heap_bytes(&self) -> usize {
        size_of_val(&*self.symbols)
            + size_of_val(&*self.imports)
            + size_of_val(&*self.refs)
            + size_of_val(&*self.def_keys)
            + size_of_val(&*self.ref_keys)
            + size_of_val(&*self.reexport_keys)
    }
}

/// Heap bytes of a hash table that reports `capacity` usable slots of `entry_size` bytes each: the buckets, a
/// control byte for each and the trailing control group.
pub(super) fn hash_table_bytes(capacity: usize, entry_size: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    let buckets = match capacity {
        0..4 => 4,
        4..8 => 8,
        _ => (capacity * 8 / 7).next_power_of_two(),
    };
    buckets * (entry_size + 1) + 16
}

impl CallGraph {
    /// An estimate of the heap bytes the graph holds: the string pool, the file table, every file's compact
    /// records and the three by-name indexes, counted by allocated capacity.
    // Read by the memory report that owns the graph, which is wired outside this module.
    #[allow(dead_code)]
    pub fn estimated_heap_bytes(&self) -> usize {
        let files = hash_table_bytes(self.files.capacity(), size_of::<(FileId, FileGraphEntry)>())
            + self.files.values().map(FileGraphEntry::estimated_heap_bytes).sum::<usize>();
        let defs = hash_table_bytes(self.defs_by_name.capacity(), size_of::<(SymId, OneOrMany<(FileId, u32)>)>())
            + self.defs_by_name.values().map(|v| v.heap_bytes()).sum::<usize>();
        let refs = hash_table_bytes(self.refs_by_name.capacity(), size_of::<(SymId, OneOrMany<GlobalRefSite>)>())
            + self.refs_by_name.values().map(|v| v.heap_bytes()).sum::<usize>();
        let reexports = hash_table_bytes(self.reexports_by_name.capacity(), size_of::<(SymId, OneOrMany<(FileId, u32)>)>())
            + self.reexports_by_name.values().map(|v| v.heap_bytes()).sum::<usize>();
        self.pool.estimated_heap_bytes() + self.file_table.estimated_heap_bytes() + files + defs + refs + reexports
    }
}

/// Read-only views of the graph for the base shard's export, which copies a live graph into [`SEC_GRAPH`].
///
/// [`SEC_GRAPH`]: super::super::shard::SEC_GRAPH
#[allow(dead_code, reason = "the base shard's graph export reads the call graph from the next stage on")]
impl CallGraph {
    /// The pool every id in the graph names a string of.
    pub(crate) fn pool(&self) -> &SymPool {
        &self.pool
    }

    /// What `path` contributed, `None` when it contributes nothing.
    pub(crate) fn file_entry(&self, path: &str) -> Option<&FileGraphEntry> {
        self.entry(path)
    }

    /// Every file the graph holds with its id and path, in no order.
    pub(crate) fn files_iter(&self) -> impl Iterator<Item = (u32, &str, &FileGraphEntry)> {
        self.files.iter().filter_map(|(&id, entry)| Some((id, self.file_table.path(id)?, entry)))
    }

    /// Definitions by name: `(file id, index into its symbols)`, in the order their files were indexed.
    pub(crate) fn defs_by_name_iter(&self) -> impl Iterator<Item = (SymId, &[(u32, u32)])> {
        self.defs_by_name.iter().map(|(&name, hits)| (name, hits.as_slice()))
    }

    /// Reference sites by name.
    pub(crate) fn refs_by_name_iter(&self) -> impl Iterator<Item = (SymId, &[GlobalRefSite])> {
        self.refs_by_name.iter().map(|(&name, hits)| (name, hits.as_slice()))
    }

    /// Re-exports by the name they re-export: `(file id, index into its imports)`.
    pub(crate) fn reexports_by_name_iter(&self) -> impl Iterator<Item = (SymId, &[(u32, u32)])> {
        self.reexports_by_name.iter().map(|(&name, hits)| (name, hits.as_slice()))
    }
}
