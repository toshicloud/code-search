//! Independently sealed raw-DEFLATE frames shared by graph and mention streams.
use super::*;
use crate::sha256::sha256_bytes;
use miniz_oxide::{deflate::compress_to_vec, inflate::decompress_to_vec_with_limit};
use std::io::{self, Write};
use std::ops::Range;

pub(super) const MAX_BLOCK: usize = 32 * 1024 * 1024;
const BATCH_BYTES: usize = 512 * 1024;
const BATCH_BLOCKS: usize = 32;

#[derive(Default)]
pub(super) struct Encoder {
    batch: Vec<Vec<u8>>,
    bytes: usize,
    offsets: Vec<u8>,
    hashes: Vec<u8>,
    size: u32,
}

fn encode(raw: &[u8]) -> (Vec<u8>, [u8; DIGEST_LEN]) {
    let mut frame = vec![0];
    if raw.len() > 16 {
        let compressed = compress_to_vec(raw, 1);
        if compressed.len() < raw.len() {
            frame[0] = 1;
            push_varint(&mut frame, raw.len() as u32);
            frame.extend_from_slice(&compressed);
        }
    }
    if frame[0] == 0 {
        frame.extend_from_slice(raw);
    }
    let digest = sha256_bytes(&frame);
    (frame, digest)
}

impl Encoder {
    fn append(
        &mut self,
        (frame, hash): (Vec<u8>, [u8; DIGEST_LEN]),
        out: &mut impl Write,
    ) -> io::Result<()> {
        self.size = self
            .size
            .checked_add(frame.len() as u32)
            .ok_or_else(|| io::Error::other("block stream past u32"))?;
        self.offsets.extend_from_slice(&self.size.to_le_bytes());
        self.hashes.extend_from_slice(&hash);
        out.write_all(&frame)
    }

    pub(super) fn push(&mut self, raw: Vec<u8>, out: &mut impl Write) -> io::Result<()> {
        if raw.len() > MAX_BLOCK {
            return Err(io::Error::other("oversized shard block"));
        }
        if self.bytes + raw.len() > BATCH_BYTES || self.batch.len() == BATCH_BLOCKS {
            self.flush(out)?;
        }
        // Never co-schedule an exceptional block with any other input.
        if raw.len() > BATCH_BYTES {
            return self.append(encode(&raw), out);
        }
        self.bytes += raw.len();
        self.batch.push(raw);
        Ok(())
    }

    fn flush(&mut self, out: &mut impl Write) -> io::Result<()> {
        let batch = std::mem::take(&mut self.batch);
        let bytes = std::mem::take(&mut self.bytes);
        if bytes < 32 * 1024 || batch.len() < 2 {
            for raw in batch {
                self.append(encode(&raw), out)?;
            }
            return Ok(());
        }
        let mut frames = vec![None; batch.len()];
        let chunk = batch.len().div_ceil(4);
        std::thread::scope(|scope| {
            let mut chunks = batch.chunks(chunk).zip(frames.chunks_mut(chunk));
            let (first, slots) = chunks.next().unwrap();
            for (input, output) in chunks {
                scope.spawn(move || {
                    for (raw, slot) in input.iter().zip(output) {
                        *slot = Some(encode(raw));
                    }
                });
            }
            for (raw, slot) in first.iter().zip(slots) {
                *slot = Some(encode(raw));
            }
        });
        for frame in frames {
            self.append(frame.expect("joined compression worker"), out)?;
        }
        Ok(())
    }

    pub(super) fn finish(
        mut self,
        out: &mut impl Write,
        directory: &mut Vec<u8>,
    ) -> io::Result<usize> {
        self.flush(out)?;
        directory.extend_from_slice(&0u32.to_le_bytes());
        directory.extend(self.offsets);
        directory.extend(self.hashes);
        Ok(self.size as usize)
    }
}

#[derive(Clone, Debug)]
pub(super) struct Directory {
    offsets: usize,
    hashes: usize,
    pub(super) payload: Range<usize>,
}

impl Directory {
    pub(super) fn open(
        data: &[u8],
        offsets: usize,
        blocks: usize,
        payload: Range<usize>,
    ) -> Option<Self> {
        let hashes = offsets.checked_add((blocks + 1).checked_mul(4)?)?;
        slice_at(data, hashes, blocks.checked_mul(DIGEST_LEN)?)?;
        if u32_at(data, offsets)? != 0 || payload.end > data.len() || payload.start > payload.end {
            return None;
        }
        let mut last = 0;
        for i in 1..=blocks {
            let next = u32_at(data, offsets + i * 4)? as usize;
            if next <= last || next - last > MAX_BLOCK + 6 {
                return None;
            }
            last = next;
        }
        (last == payload.len()).then_some(Self {
            offsets,
            hashes,
            payload,
        })
    }

    pub(super) fn decode(&self, data: &[u8], block: usize) -> Option<Vec<u8>> {
        let at = self.offsets + block * 4;
        let start = u32_at(data, at)? as usize;
        let end = u32_at(data, at + 4)? as usize;
        let frame = data.get(self.payload.clone())?.get(start..end)?;
        let digest = slice_at(data, self.hashes + block * DIGEST_LEN, DIGEST_LEN)?;
        if sha256_bytes(frame) != digest {
            return None;
        }
        let (&flag, body) = frame.split_first()?;
        match flag {
            0 if body.len() <= MAX_BLOCK => Some(body.to_vec()),
            1 => {
                let mut pos = 0;
                let len = read_varint(body, &mut pos)? as usize;
                if len == 0 || len > MAX_BLOCK {
                    return None;
                }
                let raw = decompress_to_vec_with_limit(body.get(pos..)?, len).ok()?;
                (raw.len() == len).then_some(raw)
            }
            _ => None,
        }
    }
}

/// The trailer covers the directories (including each frame commitment), not the frames.
pub(super) fn seal(data: &[u8], mut cold: [Range<usize>; 2]) -> [u8; DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    cold.sort_unstable_by_key(|r| r.start);
    let mut hash = Sha256::new();
    let mut start = 0;
    for range in cold {
        hash.update(&data[start..range.start]);
        start = range.end;
    }
    hash.update(&data[start..]);
    hash.finalize().into()
}
