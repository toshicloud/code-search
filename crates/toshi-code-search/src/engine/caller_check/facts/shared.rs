//! Translate local parse offsets or a prior shard's ids to the new sorted dictionary.
use super::*;

pub(in crate::engine) type Source<'a> = (&'a [u8], Option<&'a ImmutableShard>);

#[derive(Default)]
pub(in crate::engine) struct Dictionary {
    names: BTreeMap<String, u32>,
}

fn each_name(source: Source<'_>, mut visit: impl FnMut(u32, &str)) -> Option<()> {
    let (bytes, shard) = source;
    if matches!(bytes, [] | [ERROR] | [SFC]) {
        return Some(());
    }
    let file = File::open(bytes)?;
    let mut r = Reader(file.pool);
    let mut id = 0u32;
    while !r.0.is_empty() {
        if let Some(shard) = shard {
            id = id.checked_add(r.word()? as u32)?;
            visit(id, &shard.mention_name(id)?);
        } else {
            let at = (file.pool.len() - r.0.len() + 1) as u32;
            visit(at, std::str::from_utf8(r.slice()?).ok()?);
        }
    }
    Some(())
}

impl Dictionary {
    pub(in crate::engine) fn collect(&mut self, source: Source<'_>) -> Result<(), &'static str> {
        each_name(source, |_, name| {
            if !self.names.contains_key(name) {
                self.names.insert(name.to_owned(), 0);
            }
        }).ok_or("bad mention dictionary")
    }

    pub(in crate::engine) fn assign(&mut self) -> Result<Vec<u8>, &'static str> {
        for (i, id) in self.names.values_mut().enumerate() {
            *id = u32::try_from(i + 1).map_err(|_| "too many mention names")?;
        }
        let names = self.names.keys().map(String::as_str).collect::<Vec<_>>();
        crate::engine::shard::mention_table(&names)
    }

    pub(in crate::engine) fn append(&self, source: Source<'_>, out: &mut Vec<u8>) -> Result<(), &'static str> {
        self.translate(source, out).ok_or("invalid mention facts")
    }

    fn translate(&self, source: Source<'_>, out: &mut Vec<u8>) -> Option<()> {
        let bytes = source.0;
        if matches!(bytes, [] | [ERROR] | [SFC]) {
            out.extend_from_slice(bytes);
            return Some(());
        }
        let file = File::open(bytes)?;
        let mut map = HashMap::new();
        each_name(source, |id, name| {
            map.insert(id, self.names[name]);
        })?;
        let mut ids = map.values().copied().collect::<Vec<_>>();
        ids.sort_unstable();
        let mut buf = Vec::new();
        let mut prev = 0;
        for id in ids {
            push_varint(&mut buf, id - prev);
            prev = id;
        }
        out.push(CLEAN);
        put(out, buf.len());
        out.extend_from_slice(&buf);
        buf.clear();
        let remap = |r: &mut Reader<'_>, dest: &mut Vec<u8>| {
            push_varint(dest, *map.get(&(r.word()? as u32))?);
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
        put(out, file.symbols);
        let mut r = file.sites;
        while !r.0.is_empty() {
            remap(&mut r, out)?;
            put(out, r.word()?);
            put(out, r.word()?);
            let flags = r.word()? as u32;
            push_varint(out, flags);
            if flags & QUALIFIED != 0 {
                remap(&mut r, out)?;
            }
            for _ in 0..(flags & (ARGS | ENCLOSING)).count_ones() {
                put(out, r.word()?);
            }
        }
        Some(())
    }
}