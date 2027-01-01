//! One-byte common site shapes; an escape retains arbitrary line gaps,
//! flags, qualifiers and argument counts. A qualified short form always
//! refers to the previous site (e.g. the receiver in `value.method()`).
use super::*;

const BARE: &[u32] = &[
    0,
    LOCAL,
    SHADOW,
    LOCAL | SHADOW,
    TYPE,
    IN_MACRO,
    IN_MACRO | CALL,
    MEMBER,
    PATH,
    MEMBER | QUALIFIED,
    PATH | QUALIFIED,
    PATH | TYPE | QUALIFIED,
    CALL | BARE_IMPOSSIBLE,
    CALL | BARE_IMPOSSIBLE | TYPE,
    REWRITE,
    REWRITE | LOCAL,
    REWRITE | TYPE,
    REWRITE | CALL,
    REWRITE | MEMBER,
    REWRITE | MEMBER | CALL,
    REWRITE | PATH,
    REWRITE | MEMBER | QUALIFIED,
    REWRITE | MEMBER | QUALIFIED | CALL,
    REWRITE | PATH | QUALIFIED,
    REWRITE | PATH | QUALIFIED | CALL,
    REWRITE | PATH | QUALIFIED | TYPE,
];
const CALLS: &[u32] = &[
    CALL | ARGS | MEMBER,
    CALL | ARGS | MEMBER | QUALIFIED,
    CALL | ARGS | PATH | QUALIFIED,
    CALL | ARGS | BARE_IMPOSSIBLE,
    CALL | ARGS | BARE_IMPOSSIBLE | SHADOW,
    CALL | ARGS | PATH,
];
const CALL_START: usize = BARE.len() * 5;
const ESCAPE: usize = CALL_START + CALLS.len() * 5 * 4;
const _: () = assert!(ESCAPE <= 255);

#[derive(Default)]
pub(super) struct Sites {
    prev: Option<u32>,
    line: usize,
}

impl Sites {
    pub(super) fn write(&mut self, out: &mut Vec<u8>, site: Site) {
        push_varint(out, site.name);
        let gap = site.line - self.line;
        let short = if site.qualifier.is_some() && site.qualifier != self.prev {
            None
        } else if let Some(argc) = site.argc {
            if gap < 4 && argc < 5 {
                CALLS
                    .iter()
                    .position(|&f| f == site.flags)
                    .map(|i| CALL_START + (gap * 5 + argc) * CALLS.len() + i)
            } else {
                None
            }
        } else if gap < 5 {
            BARE.iter()
                .position(|&f| f == site.flags)
                .map(|i| gap * BARE.len() + i)
        } else {
            None
        };
        out.push(short.unwrap_or(ESCAPE) as u8);
        if short.is_none() {
            put(out, gap);
            push_varint(out, site.flags);
            if let Some(q) = site.qualifier {
                push_varint(out, q);
            }
            if let Some(n) = site.argc {
                put(out, n);
            }
        }
        self.prev = Some(site.name);
        self.line = site.line;
    }

    pub(super) fn read(&mut self, r: &mut Reader<'_>) -> Option<Site> {
        let name = r.word()? as u32;
        let (&tag, rest) = r.0.split_first()?;
        r.0 = rest;
        let tag = tag as usize;
        let (gap, flags, argc) = if tag < CALL_START {
            (tag / BARE.len(), BARE[tag % BARE.len()], None)
        } else if tag < ESCAPE {
            let code = tag - CALL_START;
            let pair = code / CALLS.len();
            (pair / 5, CALLS[code % CALLS.len()], Some(pair % 5))
        } else if tag == ESCAPE {
            (r.word()?, r.word()? as u32, None)
        } else {
            return None;
        };
        let line = self.line.checked_add(gap)?;
        if flags >= 2 * IN_MACRO || (flags & IN_MACRO == 0 && flags & 3 == 3) || line == 0 {
            return None;
        }
        let qualifier = if flags & QUALIFIED == 0 {
            None
        } else if tag == ESCAPE {
            Some(r.word()? as u32)
        } else {
            Some(self.prev?)
        };
        let argc = if tag == ESCAPE && flags & ARGS != 0 {
            Some(r.word()?)
        } else {
            argc
        };
        self.prev = Some(name);
        self.line = line;
        Some(Site {
            name,
            line,
            flags,
            qualifier,
            argc,
        })
    }
}
