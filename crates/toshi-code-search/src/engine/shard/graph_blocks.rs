//! v16 graph streams: indexes address uncompressed records. Directories commit
//! independent frames at the end of the section, away from search's hot data.
use super::write::{Part, Section};
use super::*;
use std::io::{self, Read, Write};
use std::ops::Range;

pub(super) const DOCS: usize = 16;
pub(super) const GROUPS: usize = 64;
const HEADER: usize = 12;

/// Both writers walk the same raw offsets, reading at most one batch from scratch.
/// The last offset is implicit for sites, explicit for references.
pub(super) fn encode(
    index: &[u8],
    stride: usize,
    len: usize,
    mut input: impl Read,
    out: &mut impl Write,
) -> io::Result<Vec<u8>> {
    let count = if stride == DOCS {
        index.len() / 4 - 1
    } else {
        index.len() / GRAPH_INDEX_LEN
    };
    let mut directory = Vec::new();
    for n in [stride, count, len] {
        directory.extend_from_slice(&u32::try_from(n).map_err(io::Error::other)?.to_le_bytes());
    }
    let mut encoder = blocks::Encoder::default();
    let mut start = 0;
    for first in (0..count).step_by(stride) {
        let next = first + stride;
        let end = if next >= count {
            len
        } else {
            let at = if stride == DOCS {
                next * 4
            } else {
                next * GRAPH_INDEX_LEN + 4
            };
            u32_at(index, at).ok_or_else(|| io::Error::other("missing graph offset"))? as usize
        };
        let size = end
            .checked_sub(start)
            .filter(|&n| n <= blocks::MAX_BLOCK)
            .ok_or_else(|| io::Error::other("oversized graph block"))?;
        let mut raw = vec![0; size];
        input.read_exact(&mut raw)?;
        encoder.push(raw, out)?;
        start = end;
    }
    encoder.finish(out, &mut directory)?;
    Ok(directory)
}

pub(super) fn section(offsets: Vec<u8>, parts: Vec<Part>) -> Section {
    debug_assert_eq!(parts.len(), GRAPH_PARTS);
    let mut header = Vec::with_capacity(GRAPH_HEADER_LEN);
    let mut offset = GRAPH_HEADER_LEN as u64;
    for (i, part) in parts.iter().enumerate() {
        let mut len = match part {
            Part::Bytes(bytes) => bytes.len(),
            Part::Scratch(_, len) => *len,
        } as u64;
        if i == 0 {
            len += offsets.len() as u64;
        }
        header.extend_from_slice(&offset.to_le_bytes());
        header.extend_from_slice(&len.to_le_bytes());
        offset += len;
    }
    let mut section = Section::from(header);
    section.push(Part::Bytes(offsets));
    for (i, part) in parts.into_iter().enumerate() {
        if i >= GP_REF_FRAMES {
            section.push_cold(part);
        } else {
            section.push(part);
        }
    }
    section
}

#[derive(Clone, Debug)]
pub(super) struct Stream {
    pub frames: blocks::Directory,
    pub raw_len: usize,
}

impl Stream {
    pub fn open(
        data: &[u8],
        (start, len): (usize, usize),
        frames: Range<usize>,
        stride: usize,
        count: usize,
    ) -> Option<Self> {
        let blocks = count.div_ceil(stride);
        if HEADER + 4 + blocks.checked_mul(4 + DIGEST_LEN)? != len
            || u32_at(data, start)? as usize != stride
            || u32_at(data, start + 4)? as usize != count
        {
            return None;
        }
        let raw_len = u32_at(data, start + 8)? as usize;
        let frames = blocks::Directory::open(data, start + HEADER, blocks, frames)?;
        Some(Self { frames, raw_len })
    }
}
