//! Payload codecs shared by the pack writer and bounded reader.

use super::MAX_BLOB_BYTES;

// Reflected IEEE 802.3 polynomial; one table lookup per input byte.
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub(super) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc = (crc >> 8) ^ CRC32_TABLE[usize::from(crc as u8 ^ byte)];
    }
    !crc
}

/// Fast safe pure-Rust LZ4 block encoder (4-byte hash table, 64 KiB sliding window).
pub(super) fn compress_lz4(src: &[u8]) -> Vec<u8> {
    const HASH_BITS: usize = 12;
    const MIN_MATCH: usize = 4;
    const LAST_LITERALS: usize = 5;
    const MF_LIMIT: usize = 12;

    if src.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(src.len());
    if src.len() < MF_LIMIT {
        write_lz4_literals(&mut out, src, true, 0);
        return out;
    }
    let mut table = [u32::MAX; 1 << HASH_BITS];
    let (limit, mflimit) = (src.len() - LAST_LITERALS, src.len() - MF_LIMIT);
    let (mut anchor, mut pos) = (0usize, 0usize);
    while pos <= mflimit {
        let seq = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
        let h = (seq.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize;
        let cand = table[h];
        table[h] = pos as u32;
        if cand != u32::MAX {
            let cand = cand as usize;
            let dist = pos - cand;
            if dist > 0 && dist <= u16::MAX as usize && src[cand..cand + 4] == src[pos..pos + 4] {
                let mut mlen = MIN_MATCH;
                while pos + mlen < limit && src[cand + mlen] == src[pos + mlen] {
                    mlen += 1;
                }
                let match_extra = mlen - MIN_MATCH;
                write_lz4_literals(&mut out, &src[anchor..pos], false, match_extra);
                out.extend_from_slice(&(dist as u16).to_le_bytes());
                if match_extra >= 15 {
                    write_lz4_len_ext(&mut out, match_extra - 15);
                }
                pos += mlen;
                anchor = pos;
                continue;
            }
        }
        pos += 1;
    }
    write_lz4_literals(&mut out, &src[anchor..], true, 0);
    out
}

fn write_lz4_literals(out: &mut Vec<u8>, lits: &[u8], is_last: bool, match_extra: usize) {
    let lit_nibble = lits.len().min(15) as u8;
    let match_nibble = if is_last {
        0
    } else {
        match_extra.min(15) as u8
    };
    out.push((lit_nibble << 4) | match_nibble);
    if lits.len() >= 15 {
        write_lz4_len_ext(out, lits.len() - 15);
    }
    out.extend_from_slice(lits);
}

fn write_lz4_len_ext(out: &mut Vec<u8>, mut rem: usize) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

fn read_lz4_ext(src: &[u8], ip: &mut usize, base: usize, remaining: usize) -> Option<usize> {
    let mut total = base;
    loop {
        let b = *src.get(*ip)?;
        *ip += 1;
        total = total.checked_add(usize::from(b))?;
        if total > remaining {
            return None;
        }
        if b < 255 {
            return Some(total);
        }
    }
}

/// Safe bounded LZ4 block decoder; fails closed (`None`) on any corruption, truncation, or size mismatch.
pub(super) fn decompress_lz4_bounded(src: &[u8], expected_raw_len: usize) -> Option<Vec<u8>> {
    if expected_raw_len as u64 > MAX_BLOB_BYTES {
        return None;
    }
    if expected_raw_len == 0 {
        return src.is_empty().then_some(Vec::new());
    }
    let mut out = Vec::with_capacity(expected_raw_len);
    let mut ip = 0usize;
    while ip < src.len() {
        let token = src[ip];
        ip += 1;
        let rem = expected_raw_len - out.len();
        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            lit_len = read_lz4_ext(src, &mut ip, lit_len, rem)?;
        }
        let lit_end = ip.checked_add(lit_len)?;
        if lit_end > src.len() || lit_len > rem {
            return None;
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;
        if ip == src.len() {
            return ((token & 0x0f) == 0 && out.len() == expected_raw_len).then_some(out);
        }
        let offset = usize::from(u16::from_le_bytes([*src.get(ip)?, *src.get(ip + 1)?]));
        ip += 2;
        if offset == 0 || offset > out.len() {
            return None;
        }
        let rem = expected_raw_len - out.len();
        let mut match_len = usize::from(token & 0x0f) + 4;
        if (token & 0x0f) == 15 {
            match_len = read_lz4_ext(src, &mut ip, match_len, rem)?;
        }
        if match_len > rem {
            return None;
        }
        let start = out.len() - offset;
        if offset >= match_len {
            out.extend_from_within(start..start + match_len);
        } else {
            for i in 0..match_len {
                let b = out[start + i];
                out.push(b);
            }
        }
    }
    // Every valid non-empty LZ4 block must end on a literal sequence inside the loop.
    None
}
