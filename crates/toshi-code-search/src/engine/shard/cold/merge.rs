//! v14 puts offsets before data. Spool payloads while computing their
//! directories, then concatenate the parts in wire order without seeking.
use std::io;

use super::super::trigram::TRIGRAM_HEADER_LEN;
use super::super::write::{Part, Section};
use super::super::{FIELD_COUNT, FIELD_HEADER_LEN, SECTION_ALIGN, adaptive, front, splits, write};
use super::runs::{Field, Merge, Spill, Trigram};
use crate::shard_store::IndexShardStore;

struct PostingStream {
    directory: Spill,
    postings: Spill,
    count: u32,
}

impl PostingStream {
    fn new(store: &dyn IndexShardStore) -> io::Result<Self> {
        Ok(Self {
            directory: Spill::new(store)?,
            postings: Spill::new(store)?,
            count: 0,
        })
    }

    fn emit(
        &mut self,
        list: adaptive::List<'_>,
        docs: usize,
        buf: &mut Vec<u8>,
    ) -> io::Result<u64> {
        buf.clear();
        let meta =
            adaptive::encode(list, docs, buf, self.postings.len).map_err(io::Error::other)?;
        self.postings.append(buf)?;
        self.count += 1;
        Ok(meta)
    }
}

pub(super) fn fields(
    store: &dyn IndexShardStore,
    mut rows: Merge<Field>,
    docs: usize,
    stats: [(usize, usize); FIELD_COUNT],
) -> io::Result<(Section, Section)> {
    let mut streams = (0..FIELD_COUNT)
        .map(|_| PostingStream::new(store))
        .collect::<io::Result<Vec<_>>>()?;
    let mut directories = std::array::from_fn::<_, FIELD_COUNT, _>(|_| super::super::field_dir::Encoder::default());
    let mut terms = Spill::new(store)?;
    let mut restarts = Vec::new();
    let mut prev = String::new();
    let mut count = 0u32;
    let mut pairs = Vec::new();
    let mut buf = Vec::new();
    while let Some((term, field, ..)) = rows.peek() {
        let field = *field;
        let term = std::str::from_utf8(term).map_err(io::Error::other)?;
        if count == 0 || term != prev {
            if (count as usize).is_multiple_of(front::RESTART) {
                restarts.push(terms.len);
            }
            buf.clear();
            front::append_term(&mut buf, count as usize, &prev, term).map_err(io::Error::other)?;
            terms.append(&buf)?;
            prev.clear();
            prev.push_str(term);
            count = count
                .checked_add(1)
                .ok_or_else(|| io::Error::other("too many terms"))?;
        }
        pairs.clear();
        while let Some(r) = rows
            .peek()
            .filter(|r| r.0 == prev.as_bytes() && r.1 == field)
        {
            pairs.push((r.2, r.3));
            rows.advance()?;
        }
        let stream = &mut streams[field as usize];
        let meta = stream.emit(adaptive::List::Field(&pairs), docs, &mut buf)?;
        let len = buf.len();
        buf.clear();
        directories[field as usize].push(&mut buf, count - 1, meta, len).map_err(io::Error::other)?;
        stream.directory.append(&buf)?;
    }
    let base = 4 + restarts.len() * 4;
    let mut offsets = count.to_le_bytes().to_vec();
    for restart in restarts {
        let off = u32::try_from(base + restart).map_err(io::Error::other)?;
        offsets.extend_from_slice(&off.to_le_bytes());
    }
    let mut dictionary = Section::from(offsets);
    dictionary.push(terms.part(store)?);

    let mut headers = Vec::with_capacity(FIELD_COUNT * FIELD_HEADER_LEN);
    let mut end = FIELD_COUNT * FIELD_HEADER_LEN;
    let mut parts = Vec::new();
    for ((stream, (tokens, nonempty)), dir) in streams.into_iter().zip(stats).zip(directories) {
        let start = end.next_multiple_of(SECTION_ALIGN);
        headers.extend(
            write::field_header(
                tokens,
                nonempty,
                stream.count,
                start as u64,
                dir.splits.len() + stream.directory.len,
                stream.postings.len,
            )
            .map_err(io::Error::other)?,
        );
        end = start + dir.splits.len() + stream.directory.len + stream.postings.len;
        parts.push((
            start,
            dir.splits,
            stream.directory.part(store)?,
            stream.postings.part(store)?,
        ));
    }
    let mut body = Section::from(headers);
    for (start, splits, entries, postings) in parts {
        body.push(Part::Bytes(vec![0; start - body.len()]));
        body.push(Part::Bytes(splits));
        body.push(entries);
        body.push(postings);
    }
    Ok((dictionary, body))
}

pub(super) fn trigrams(
    store: &dyn IndexShardStore,
    mut rows: Merge<Trigram>,
    docs: usize,
    unindexed: Vec<u64>,
) -> io::Result<Section> {
    let mut stream = PostingStream::new(store)?;
    let mut buf = Vec::new();
    let mut ids = Vec::new();
    // At STEP entries v14 switches directory widths. Delay only the
    // first block until we know whether this is a split directory.
    let mut pending = Vec::new();
    let mut splits = Vec::new();
    let mut written = 0;
    let mut selection = super::super::trigram::Selection::default();
    while let Some(&(key, _)) = rows.peek() {
        ids.clear();
        while let Some(&(_, doc)) = rows.peek().filter(|r| r.0 == key) {
            ids.push(doc);
            rows.advance()?;
        }
        if selection.keep(key, ids.len()) {
            let meta = stream.emit(adaptive::List::Docs(&ids), docs, &mut buf)?;
            pending.push((key, meta));
        }
        if pending.len() == splits::STEP || rows.peek().is_none() {
            let dir = splits::Directory::new(stream.count as usize, docs);
            for (key, meta) in pending.drain(..) {
                if dir.split_at(written) {
                    splits.extend_from_slice(&key.to_le_bytes());
                }
                stream
                    .directory
                    .append(&dir.packed(key, meta)[..dir.width()])?;
                written += 1;
            }
        }
    }
    let start = TRIGRAM_HEADER_LEN + splits.len() + stream.directory.len;
    let header = write::trigram_header(written, unindexed.len(), start, stream.postings.len);
    let mut section = Section::from(header.to_vec());
    section.push(Part::Bytes(splits));
    section.push(stream.directory.part(store)?);
    section.push(stream.postings.part(store)?);
    section.push(Part::Bytes(
        unindexed.into_iter().flat_map(u64::to_le_bytes).collect(),
    ));
    Ok(section)
}
