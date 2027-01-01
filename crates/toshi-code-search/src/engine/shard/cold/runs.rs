//! Each run is sorted in place. Limit fan-in even for tiny budgets: carry a
//! full tier into the next, rather than repeatedly rewriting the oldest run.
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};

use super::super::write::Part;
use crate::engine::graph::{SymId, SymPool};
use crate::shard_store::IndexShardStore;

const FAN_IN: usize = 16;

pub(super) struct Spill {
    pub out: BufWriter<File>,
    input: File,
    pub len: usize,
}

impl Write for Spill {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.append(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl Spill {
    pub fn new(store: &dyn IndexShardStore) -> io::Result<Self> {
        let (writer, input) = store
            .create_scratch_file()
            .ok_or_else(|| io::Error::other("cannot allocate shard scratch"))?;
        Ok(Self {
            out: BufWriter::with_capacity(64 * 1024, writer),
            input,
            len: 0,
        })
    }

    pub fn append(&mut self, data: &[u8]) -> io::Result<()> {
        self.out.write_all(data)?;
        self.len += data.len();
        Ok(())
    }

    pub fn extend(&mut self, store: &dyn IndexShardStore, source: Self) -> io::Result<()> {
        let len = source.len;
        let mut file = source.finish(store)?;
        if io::copy(&mut file, &mut self.out)? != len as u64 {
            return Err(io::Error::other("short scratch copy"));
        }
        self.len += len;
        Ok(())
    }

    pub fn finish(mut self, store: &dyn IndexShardStore) -> io::Result<File> {
        self.out.flush()?;
        store.advise_scratch_dontneed(self.out.get_ref());
        Ok(self.input)
    }

    pub fn part(self, store: &dyn IndexShardStore) -> io::Result<Part> {
        let len = self.len;
        Ok(Part::Scratch(self.finish(store)?, len))
    }
}

pub(super) fn varint(out: &mut impl Write, mut value: u32) -> io::Result<()> {
    let mut bytes = [0; 5];
    let mut n = 0;
    while value >= 128 {
        bytes[n] = value as u8 | 128;
        value >>= 7;
        n += 1;
    }
    bytes[n] = value as u8;
    out.write_all(&bytes[..=n])
}

pub(super) fn word(input: &mut impl Read) -> io::Result<u32> {
    let mut value = 0;
    for shift in (0..32).step_by(7) {
        let mut b = [0];
        input.read_exact(&mut b)?;
        value |= u32::from(b[0] & 127) << shift;
        if b[0] < 128 {
            return Ok(value);
        }
    }
    Err(io::Error::other("invalid run varint"))
}

pub(super) type Trigram = (u32, u32);
pub(super) type Field = (SymId, u8, u32, u32);
type FieldHead = (Vec<u8>, u8, u32, u32);

/// Head owns the reusable decoder storage. Only compact Copy rows are sorted.
pub(super) trait Row: Copy {
    type Head: Ord + Default;
    fn sort(rows: &mut [Self], pool: &SymPool);
    fn encode(self, pool: &SymPool, writer: &mut Encoder<'_>) -> io::Result<()>;
    fn reencode(head: &Self::Head, writer: &mut Encoder<'_>) -> io::Result<()>;
    fn decode(head: &mut Self::Head, left: &mut u32, input: &mut impl Read) -> io::Result<()>;
}

/// Bound staging even when a tier merge joins millions of hits for a single
/// key. A continuation has a zero key delta (or an empty term suffix).
pub(super) struct Encoder<'a> {
    pub out: &'a mut BufWriter<File>,
    term: Vec<u8>,
    key: u32,
    count: u32,
    last: u32,
    gaps: Vec<u8>,
}

impl<'a> Encoder<'a> {
    fn new(out: &'a mut BufWriter<File>) -> Self {
        Self {
            out,
            term: Vec::new(),
            key: 0,
            count: 0,
            last: 0,
            gaps: Vec::new(),
        }
    }

    fn finish_group(&mut self) -> io::Result<()> {
        if self.count != 0 {
            varint(self.out, self.count)?;
            self.out.write_all(&self.gaps)?;
            self.count = 0;
            self.last = 0;
            self.gaps.clear();
        }
        Ok(())
    }

    fn posting(&mut self, term: Option<&[u8]>, key: u32, doc: u32, tf: u32) -> io::Result<()> {
        if self.count == 0
            || self.key != key
            || term.is_some_and(|t| t != self.term)
            || self.gaps.len() >= 8192
        {
            self.finish_group()?;
            if let Some(text) = term {
                let prefix = self
                    .term
                    .iter()
                    .zip(text)
                    .take_while(|(a, b)| a == b)
                    .count();
                varint(self.out, prefix as u32)?;
                varint(self.out, (text.len() - prefix) as u32)?;
                self.out.write_all(&text[prefix..])?;
                self.out.write_all(&[key as u8])?;
                self.term.truncate(prefix);
                self.term.extend_from_slice(&text[prefix..]);
            } else {
                varint(self.out, key - self.key)?;
            }
            self.key = key;
        }
        varint(&mut self.gaps, doc - self.last)?;
        if term.is_some() {
            varint(&mut self.gaps, tf)?;
        }
        self.count += 1;
        self.last = doc;
        Ok(())
    }
}

impl Row for Trigram {
    type Head = Self;

    fn sort(rows: &mut [Self], _: &SymPool) {
        rows.sort_unstable();
    }

    fn encode(self, _: &SymPool, writer: &mut Encoder<'_>) -> io::Result<()> {
        writer.posting(None, self.0, self.1, 0)
    }

    fn reencode(head: &Self, writer: &mut Encoder<'_>) -> io::Result<()> {
        writer.posting(None, head.0, head.1, 0)
    }

    fn decode(head: &mut Self, left: &mut u32, input: &mut impl Read) -> io::Result<()> {
        if *left == 0 {
            head.0 += word(input)?;
            head.1 = 0;
            *left = word(input)?;
        }
        head.1 += word(input)?;
        *left -= 1;
        Ok(())
    }
}

impl Row for Field {
    type Head = FieldHead;

    fn sort(rows: &mut [Self], pool: &SymPool) {
        rows.sort_unstable_by_key(|r| (pool.resolve(r.0), r.1, r.2));
    }

    fn encode(self, pool: &SymPool, writer: &mut Encoder<'_>) -> io::Result<()> {
        writer.posting(
            Some(pool.resolve(self.0).as_bytes()),
            self.1.into(),
            self.2,
            self.3,
        )
    }

    fn reencode(head: &FieldHead, writer: &mut Encoder<'_>) -> io::Result<()> {
        writer.posting(Some(&head.0), head.1.into(), head.2, head.3)
    }

    fn decode(head: &mut FieldHead, left: &mut u32, input: &mut impl Read) -> io::Result<()> {
        if *left == 0 {
            let prefix = word(input)? as usize;
            let suffix = word(input)? as usize;
            head.0.resize(prefix + suffix, 0);
            input.read_exact(&mut head.0[prefix..])?;
            input.read_exact(std::slice::from_mut(&mut head.1))?;
            head.2 = 0;
            *left = word(input)?;
        }
        head.2 += word(input)?;
        head.3 = word(input)?;
        *left -= 1;
        Ok(())
    }
}

struct Run {
    file: File,
    count: usize,
}

struct Input {
    reader: BufReader<File>,
    remaining: usize,
    group: u32,
}

pub(super) struct Merge<R: Row> {
    inputs: Vec<Input>,
    heads: BinaryHeap<Reverse<(R::Head, usize)>>,
}

impl<R: Row> Merge<R> {
    fn new(runs: Vec<Run>) -> io::Result<Self> {
        let mut heads = BinaryHeap::with_capacity(runs.len());
        let mut inputs = Vec::with_capacity(runs.len());
        for run in runs {
            let mut reader = BufReader::new(run.file);
            let mut group = 0;
            let mut head = R::Head::default();
            R::decode(&mut head, &mut group, &mut reader)?;
            heads.push(Reverse((head, inputs.len())));
            inputs.push(Input {
                reader,
                group,
                remaining: run.count - 1,
            });
        }
        Ok(Self { inputs, heads })
    }

    pub fn peek(&self) -> Option<&R::Head> {
        self.heads.peek().map(|Reverse((row, _))| row)
    }

    pub fn advance(&mut self) -> io::Result<()> {
        let mut first = self.heads.peek_mut().expect("nonempty merge");
        let Reverse((row, i)) = &mut *first;
        let input = &mut self.inputs[*i];
        if input.remaining == 0 {
            std::collections::binary_heap::PeekMut::pop(first);
        } else {
            R::decode(row, &mut input.group, &mut input.reader)?;
            input.remaining -= 1;
        }
        Ok(())
    }
}

fn combine<R: Row>(store: &dyn IndexShardStore, runs: Vec<Run>) -> io::Result<Run> {
    let count = runs.iter().map(|r| r.count).sum();
    let mut stream = Merge::<R>::new(runs)?;
    let mut spill = Spill::new(store)?;
    let mut writer = Encoder::new(&mut spill.out);
    while let Some(row) = stream.peek() {
        R::reencode(row, &mut writer)?;
        stream.advance()?;
    }
    writer.finish_group()?;
    Ok(Run {
        file: spill.finish(store)?,
        count,
    })
}

pub(super) struct Runs<R> {
    rows: Vec<R>,
    tiers: Vec<Vec<Run>>,
    limit: usize,
    terms: SymPool,
}

impl Runs<Field> {
    pub fn field(
        &mut self,
        store: &dyn IndexShardStore,
        term: &str,
        field: u8,
        doc: u32,
        tf: u32,
    ) -> io::Result<()> {
        loop {
            let bytes = self.next_capacity() * size_of::<Field>();
            if let Some(id) = self
                .terms
                .intern_within(term, self.limit.saturating_sub(bytes))
            {
                return self.push(store, (id, field, doc, tf));
            }
            if self.rows.is_empty() {
                // A single oversized term can bypass the arena entirely.
                let mut spill = Spill::new(store)?;
                let out = &mut spill.out;
                varint(out, 0)?;
                varint(out, term.len().try_into().map_err(io::Error::other)?)?;
                out.write_all(term.as_bytes())?;
                out.write_all(&[field, 1])?;
                varint(out, doc)?;
                varint(out, tf)?;
                return self.add(
                    store,
                    Run {
                        file: spill.finish(store)?,
                        count: 1,
                    },
                );
            }
            self.flush(store)?;
        }
    }
}

impl<R: Row> Runs<R> {
    pub fn new(limit: usize) -> Self {
        Self {
            rows: Vec::new(),
            tiers: Vec::new(),
            limit,
            terms: SymPool::default(),
        }
    }

    fn next_capacity(&self) -> usize {
        let step = (self.limit / 16 / size_of::<R>()).max(1);
        self.rows.capacity()
            + if self.rows.len() == self.rows.capacity() {
                step
            } else {
                0
            }
    }

    pub fn push(&mut self, store: &dyn IndexShardStore, row: R) -> io::Result<()> {
        if self.next_capacity() * size_of::<R>() > self.limit {
            self.flush(store)?;
        }
        if self.limit < size_of::<R>() {
            return Err(io::Error::other("run budget smaller than a row"));
        }
        self.rows
            .reserve_exact(self.next_capacity() - self.rows.len());
        self.rows.push(row);
        debug_assert!(
            self.rows.capacity() * size_of::<R>() + self.terms.estimated_heap_bytes() <= self.limit
        );
        Ok(())
    }

    pub fn flush(&mut self, store: &dyn IndexShardStore) -> io::Result<()> {
        if self.rows.is_empty() {
            return Ok(());
        }
        R::sort(&mut self.rows, &self.terms);
        let count = self.rows.len();
        let mut spill = Spill::new(store)?;
        let mut writer = Encoder::new(&mut spill.out);
        for row in std::mem::take(&mut self.rows) {
            row.encode(&self.terms, &mut writer)?;
        }
        writer.finish_group()?;
        self.terms = SymPool::default();
        self.add(
            store,
            Run {
                file: spill.finish(store)?,
                count,
            },
        )
    }

    fn add(&mut self, store: &dyn IndexShardStore, mut run: Run) -> io::Result<()> {
        let mut level = 0;
        loop {
            if level == self.tiers.len() {
                self.tiers.push(Vec::new());
            }
            self.tiers[level].push(run);
            if self.tiers[level].len() < FAN_IN {
                return Ok(());
            }
            run = combine::<R>(store, std::mem::take(&mut self.tiers[level]))?;
            level += 1;
        }
    }

    #[cfg(test)]
    pub fn encoded_bytes(&self) -> u64 {
        self.tiers
            .iter()
            .flatten()
            .map(|r| r.file.metadata().unwrap().len())
            .sum()
    }

    pub fn merge(self, store: &dyn IndexShardStore) -> io::Result<Merge<R>> {
        debug_assert!(self.rows.is_empty());
        let mut runs = Vec::new();
        for tier in self.tiers {
            if runs.len() + tier.len() > FAN_IN {
                runs = vec![combine::<R>(store, runs)?];
            }
            runs.extend(tier);
        }
        Merge::new(runs)
    }
}
