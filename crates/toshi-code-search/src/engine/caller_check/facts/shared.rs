//! Translate local parse ordinals or a previous base's pool into the sorted shard dictionary.
use super::*;
use std::hash::{BuildHasher, RandomState};

pub(in crate::engine) type Source<'a> = (&'a [u8], Option<&'a ImmutableShard>);

struct Span {
    start: u32,
    end: u32,
    rank: u32,
}

/// Open addressing keeps even collision chains allocation-free. Slot zero is
/// empty; every other slot is a one-based span index, never a hash identity.
#[derive(Default)]
pub(in crate::engine) struct Dictionary {
    arena: String,
    spans: Vec<Span>,
    slots: Vec<u32>,
    hash: RandomState,
}

fn each_name(source: Source<'_>, mut visit: impl FnMut(&str) -> Option<()>) -> Option<()> {
    let (bytes, shard) = source;
    if matches!(bytes, [] | [ERROR] | [SFC]) {
        return Some(());
    }
    let file = File::open(bytes)?;
    if let Some(shard) = shard {
        for id in file.members() {
            visit(&shard.mention_name(id)?)?;
        }
    } else {
        let mut r = Reader(file.pool);
        while !r.0.is_empty() {
            visit(std::str::from_utf8(r.slice()?).ok()?)?;
        }
    }
    Some(())
}

impl Dictionary {
    fn name(&self, index: u32) -> &str {
        let span = &self.spans[index as usize - 1];
        &self.arena[span.start as usize..span.end as usize]
    }

    fn slot(&self, name: &str) -> usize {
        let mask = self.slots.len() - 1;
        let mut at = self.hash.hash_one(name) as usize & mask;
        while self.slots[at] != 0 && self.name(self.slots[at]) != name {
            at = (at + 1) & mask;
        }
        at
    }

    fn insert(&mut self, name: &str) -> Option<()> {
        if self.spans.len() >= self.slots.len() * 3 / 4 {
            self.slots = vec![0; (self.slots.len() * 2).max(64)];
            for id in 1..=self.spans.len() as u32 {
                let slot = self.slot(self.name(id));
                self.slots[slot] = id;
            }
        }
        let slot = self.slot(name);
        if self.slots[slot] == 0 {
            let start = self.arena.len() as u32;
            self.arena.push_str(name);
            let end = u32::try_from(self.arena.len()).ok()?;
            self.spans.push(Span { start, end, rank: 0 });
            self.slots[slot] = u32::try_from(self.spans.len()).ok()?;
        }
        Some(())
    }

    pub(in crate::engine) fn collect(&mut self, source: Source<'_>) -> Result<(), &'static str> {
        each_name(source, |name| self.insert(name)).ok_or("bad mention dictionary")
    }

    // Graph IDs are already stable and front-coded. Reserve them as the
    // prefix, so only names not in that table need to be written again.
    pub(in crate::engine) fn assign<'a>(
        &mut self,
        graph: impl Iterator<Item = &'a str>,
    ) -> Result<Vec<u8>, &'static str> {
        let mut prefix = 0u32;
        for name in graph {
            prefix = prefix.checked_add(1).ok_or("too many graph names")?;
            if !self.slots.is_empty()
                && let Some(i) = self.slots[self.slot(name)].checked_sub(1)
            {
                self.spans[i as usize].rank = prefix;
            }
        }
        let mut order: Vec<_> = (1..=self.spans.len() as u32).collect();
        order.retain(|&id| self.spans[id as usize - 1].rank == 0);
        order.sort_unstable_by(|&a, &b| self.name(a).cmp(self.name(b)));
        for (i, &id) in order.iter().enumerate() {
            self.spans[id as usize - 1].rank =
                prefix.checked_add(i as u32 + 1).ok_or("too many mention names")?;
        }
        let names = order.into_iter().map(|id| self.name(id)).collect::<Vec<_>>();
        crate::engine::shard::mention_table(&names)
    }

    pub(in crate::engine) fn append(
        &self,
        source: Source<'_>,
        out: &mut Vec<u8>,
    ) -> Result<u64, &'static str> {
        self.translate(source, out).ok_or("invalid mention facts")
    }

    fn translate(&self, source: Source<'_>, out: &mut Vec<u8>) -> Option<u64> {
        let bytes = source.0;
        if matches!(bytes, [] | [ERROR] | [SFC]) {
            out.extend_from_slice(bytes);
            return Some(if bytes.is_empty() { 0 } else { u64::MAX });
        }
        let file = File::open(bytes)?;
        let mut ids = Vec::new();
        each_name(source, |name| {
            let index = self.slots[self.slot(name)].checked_sub(1)?;
            ids.push((self.spans[index as usize].rank, ids.len()));
            Some(())
        })?;
        ids.sort_unstable();
        let mut map = vec![0; ids.len()];
        let mut buf = Vec::new();
        let mut prev = 0;
        let mut bloom = 0;
        for (local, (id, old)) in ids.into_iter().enumerate() {
            if id <= prev {
                return None;
            }
            map[old] = local as u32;
            bloom |= bloom_mask(id);
            push_varint(&mut buf, id - prev);
            prev = id;
        }
        out.push(CLEAN);
        put(out, buf.len());
        out.extend_from_slice(&buf);
        buf.clear();
        let remap = |r: &mut Reader<'_>, dest: &mut Vec<u8>| {
            push_varint(dest, *map.get(r.word()?)?);
            Some(())
        };
        let mut r = file.signatures;
        while !r.0.is_empty() {
            remap(&mut r, &mut buf)?;
            let start = r.0;
            r.word()?;
            r.word()?;
            r.sig(AstLang::Rust)?;
            r.sig(AstLang::Rust)?;
            buf.extend_from_slice(&start[..start.len() - r.0.len()]);
        }
        put(out, buf.len());
        out.extend_from_slice(&buf);
        let mut r = file.sites;
        let mut reader = tags::Sites::default();
        let mut writer = tags::Sites::default();
        while !r.0.is_empty() {
            let mut site = reader.read(&mut r)?;
            site.name = *map.get(site.name as usize)?;
            if let Some(q) = &mut site.qualifier {
                *q = *map.get(*q as usize)?;
            }
            writer.write(out, site);
        }
        // Zero is reserved for absent facts, including non-AST documents.
        Some(bloom.max(1))
    }
}
