//! Each run is sorted in place. Limit fan-in even for tiny budgets: carry a
//! full tier into the next, rather than repeatedly rewriting the oldest run.
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};

use super::super::write::Part;
use crate::shard_store::IndexShardStore;

const FAN_IN: usize = 16;

pub(super) struct Spill {
    out: BufWriter<File>,
    input: File,
    pub len: usize,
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

pub(super) trait Row: Ord + Sized {
    fn encode(&self, out: &mut impl Write) -> io::Result<()>;
    fn decode(input: &mut impl Read) -> io::Result<Self>;
}

fn word(input: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

pub(super) type Trigram = (u32, u32);
impl Row for Trigram {
    fn encode(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(&self.0.to_le_bytes())?;
        out.write_all(&self.1.to_le_bytes())
    }
    fn decode(input: &mut impl Read) -> io::Result<Self> {
        Ok((word(input)?, word(input)?))
    }
}

// Term first: a single merge assigns lexical term ids for all five fields.
pub(super) type Field = (String, u8, u32, u32);
impl Row for Field {
    fn encode(&self, out: &mut impl Write) -> io::Result<()> {
        let len = u16::try_from(self.0.len()).map_err(io::Error::other)?;
        out.write_all(&len.to_le_bytes())?;
        out.write_all(self.0.as_bytes())?;
        out.write_all(&[self.1])?;
        out.write_all(&self.2.to_le_bytes())?;
        out.write_all(&self.3.to_le_bytes())
    }
    fn decode(input: &mut impl Read) -> io::Result<Self> {
        let mut len = [0; 2];
        input.read_exact(&mut len)?;
        let mut bytes = vec![0; u16::from_le_bytes(len) as usize];
        input.read_exact(&mut bytes)?;
        let term = String::from_utf8(bytes).map_err(io::Error::other)?;
        let mut field = [0];
        input.read_exact(&mut field)?;
        Ok((term, field[0], word(input)?, word(input)?))
    }
}

struct Run {
    file: File,
    count: usize,
}

pub(super) struct Merge<R> {
    inputs: Vec<(BufReader<File>, usize)>,
    heads: BinaryHeap<Reverse<(R, usize)>>,
}

impl<R: Row> Merge<R> {
    fn new(runs: Vec<Run>) -> io::Result<Self> {
        let inputs = runs
            .into_iter()
            .map(|run| (BufReader::new(run.file), run.count))
            .collect();
        let mut merge = Self {
            inputs,
            heads: BinaryHeap::new(),
        };
        for i in 0..merge.inputs.len() {
            merge.advance(i)?;
        }
        Ok(merge)
    }

    fn advance(&mut self, i: usize) -> io::Result<()> {
        let (reader, left) = &mut self.inputs[i];
        if *left != 0 {
            self.heads.push(Reverse((R::decode(reader)?, i)));
            *left -= 1;
        }
        Ok(())
    }

    pub fn peek(&self) -> Option<&R> {
        self.heads.peek().map(|Reverse((row, _))| row)
    }

    pub fn pop(&mut self) -> io::Result<Option<R>> {
        let Some(Reverse((row, i))) = self.heads.pop() else {
            return Ok(None);
        };
        self.advance(i)?;
        Ok(Some(row))
    }
}

fn combine<R: Row>(store: &dyn IndexShardStore, runs: Vec<Run>) -> io::Result<Run> {
    let count = runs.iter().map(|r| r.count).sum();
    let mut stream = Merge::<R>::new(runs)?;
    let mut spill = Spill::new(store)?;
    while let Some(row) = stream.pop()? {
        row.encode(&mut spill.out)?;
    }
    Ok(Run {
        file: spill.finish(store)?,
        count,
    })
}

pub(super) struct Runs<R> {
    rows: Vec<R>,
    tiers: Vec<Vec<Run>>,
    limit: usize,
    heap_bytes: usize,
}

impl<R: Row> Runs<R> {
    pub fn new(limit: usize) -> Self {
        Self {
            rows: Vec::new(),
            tiers: Vec::new(),
            limit,
            heap_bytes: 0,
        }
    }

    pub fn push(
        &mut self,
        store: &dyn IndexShardStore,
        row: R,
        heap_bytes: usize,
    ) -> io::Result<()> {
        // Charge allocated slots (not just occupied ones) and the owned term
        // buffers. Grow in chunks without doubling past the byte budget.
        let step = (self.limit / 16 / size_of::<R>()).max(1);
        let capacity = self.rows.capacity();
        let extra = if self.rows.len() == capacity { step } else { 0 };
        if (capacity + extra) * size_of::<R>() + self.heap_bytes + heap_bytes > self.limit {
            self.flush(store)?;
        }
        if self.rows.len() == self.rows.capacity() {
            self.rows.reserve_exact(step);
        }
        self.rows.push(row);
        self.heap_bytes += heap_bytes;
        Ok(())
    }

    pub fn flush(&mut self, store: &dyn IndexShardStore) -> io::Result<()> {
        if self.rows.is_empty() {
            return Ok(());
        }
        self.rows.sort_unstable();
        let count = self.rows.len();
        let mut spill = Spill::new(store)?;
        for row in std::mem::take(&mut self.rows) {
            row.encode(&mut spill.out)?;
        }
        self.heap_bytes = 0;
        let mut run = Run {
            file: spill.finish(store)?,
            count,
        };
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
