//! Doc-level trigram prefilter. A query is a necessary condition, never a proof of a match.

mod seen;
mod omission;
pub(super) use omission::{Selection, ubiquitous};
pub use seen::clear_trigram_scratch;
pub(crate) use seen::extract_worker_trigrams;

use super::super::casefold::{fold_ascii_lowercase_into, lower};
use super::*;

pub(super) const TRIGRAM_HEADER_LEN: usize = 40;
pub(crate) const EXACT_CASE_BIT: u32 = 1 << 24;
pub(crate) const MAX_TRIGRAMS_PER_DOC: usize = 131_072;
const MAX_OR_BRANCHES: usize = 16;
const MAX_EXACT_STRINGS: usize = 16;
const MAX_EXACT_LEN: usize = 128;
const MAX_QUERY_TRIGRAMS: usize = 64;
const MAX_PARSE_DEPTH: usize = 32;

#[inline]
pub(crate) fn pack_trigram(b0: u8, b1: u8, b2: u8) -> u32 {
    u32::from_be_bytes([0, lower(b0), lower(b1), lower(b2)])
}

#[inline]
pub(crate) const fn pack_exact_trigram(b0: u8, b1: u8, b2: u8) -> Option<u32> {
    if b0.is_ascii_uppercase() || b1.is_ascii_uppercase() || b2.is_ascii_uppercase() {
        Some(EXACT_CASE_BIT | ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32))
    } else {
        None
    }
}

#[inline]
fn is_valid_trigram_key(key: u32) -> bool {
    if key > 0x01ff_ffff {
        return false;
    }
    let has_upper = [(key >> 16) as u8, (key >> 8) as u8, key as u8].iter().any(u8::is_ascii_uppercase);
    if key & EXACT_CASE_BIT != 0 { has_upper } else { !has_upper }
}

fn special_ascii_fold(raw: &[u8]) -> bool {
    raw.windows(3).any(|w| w == "K".as_bytes()) || raw.windows(2).any(|w| w == "ſ".as_bytes())
}

/// All the file's keys or none: a partial index could suppress a live grep match.
pub(crate) fn extract_doc_trigrams(raw: &[u8], body_truncated: bool) -> Option<Box<[u32]>> {
    if body_truncated {
        return None;
    }
    let mut folded = Vec::with_capacity(raw.len());
    // Unicode simple folding can match ASCII k and s against these two non-ASCII characters.
    if !fold_ascii_lowercase_into(raw, &mut folded)
        && special_ascii_fold(raw)
    {
        return None;
    }
    let mut keys = Vec::with_capacity(raw.len());
    for (w, f) in raw.windows(3).zip(folded.windows(3)) {
        keys.push(u32::from_be_bytes([0, f[0], f[1], f[2]]));
        if let Some(exact) = pack_exact_trigram(w[0], w[1], w[2]) {
            keys.push(exact);
        }
    }
    drop(folded);
    keys.sort_unstable();
    keys.dedup();
    (keys.len() <= MAX_TRIGRAMS_PER_DOC).then(|| keys.into_boxed_slice())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrigramQuery {
    All(Vec<u32>),
    And(Vec<TrigramQuery>),
    Any(Vec<TrigramQuery>),
}

/// Only absolute offsets and statistics survive open. All tables stay in the shared shard.
#[derive(Clone, Copy)]
pub(super) struct ShardTrigrams {
    pub(super) entry_count: usize,
    pub(super) len: usize,
    pub(super) unindexed_count: usize,
    dir: splits::Directory,
    entries: usize,
    postings: usize,
    bits: usize,
}

impl ShardTrigrams {
    pub(super) fn open(data: &[u8], off: usize, len: usize, doc_count: usize) -> Option<Self> {
        let section = Self::open_trusted(data, off, len, doc_count)?;
        let postings_slice = &data[section.postings..section.bits];
        let mut expected_post_off: usize = 0;
        let mut prev = None;
        for i in 0..section.entry_count {
            let (key, meta) = section.dir.entry(&data[section.entries..section.postings], i)?;
            let high = ((meta >> 32) & META_HIGH_MASK) as usize;
            let df = frequency(meta) as usize;
            let is_bitset = meta & FLAG_BITSET != 0;
            let is_bp128 = meta & FLAG_BP128 != 0;
            if !is_valid_trigram_key(key) || prev.is_some_and(|p| p >= key) {
                return None;
            }
            prev = Some(key);
            if is_bitset && is_bp128 {
                if !ubiquitous(doc_count, df) || df > doc_count || meta != FLAG_OMITTED_ALL | df as u64 {
                    return None;
                }
                continue;
            }
            if df == 0
                || df > doc_count
                || (is_bitset && (df <= doc_count / 8 || df < 2))
                || (is_bp128 && df < bp128::BP128_BLOCK_SIZE)
            {
                return None;
            }
            if is_bitset {
                if meta & META_INLINE != 0 || high != expected_post_off {
                    return None;
                }
                let bits = slice_at(postings_slice, high, doc_count.div_ceil(8))?;
                if (!doc_count.is_multiple_of(8) && *bits.last()? >> (doc_count % 8) != 0)
                    || bits.iter().map(|b| b.count_ones() as usize).sum::<usize>() != df
                {
                    return None;
                }
                expected_post_off += bits.len();
                continue;
            }
            if meta & META_INLINE != 0 {
                if is_bp128 || df != 1 || high >= doc_count {
                    return None;
                }
                continue;
            }
            if is_bp128 {
                if high != expected_post_off {
                    return None;
                }
                expected_post_off = bp128::Bp128DocCursor::validate(
                    postings_slice,
                    expected_post_off,
                    df as u32,
                    doc_count,
                )?;
                continue;
            }
            if df < 2
                || high != expected_post_off
            {
                return None;
            }
            // Validate every delta with the query decoder, even for lists a query could short-circuit.
            let mut list = TrigramPostings {
                bytes: &postings_slice[expected_post_off..],
                pos: 0,
                inline: None,
                bp128: None,
                remaining: df as u32,
                prev: None,
                docs: doc_count,
            };
            list.try_for_each(|id| id.map(|_| ())).ok()?;
            expected_post_off += list.pos;
        }
        if expected_post_off != postings_slice.len() {
            return None;
        }
        Some(section)
    }

    /// Only for freshly written bytes. Check layout and bitmap, trusting the writer's postings.
    pub(crate) fn open_trusted(data: &[u8], off: usize, len: usize, doc_count: usize) -> Option<Self> {
        let bytes = slice_at(data, off, len)?;
        let entry_count = u32_at(bytes, 0)? as usize;
        let words = u32_at(bytes, 4)? as usize;
        let dir = splits::Directory::new(entry_count, doc_count);
        let entries = usize_at(bytes, 8)?;
        let postings = usize_at(bytes, 16)?;
        let postings_len = usize_at(bytes, 24)?;
        let bits = usize_at(bytes, 32)?;
        if words != doc_count.div_ceil(64)
            || entries != TRIGRAM_HEADER_LEN
            || entries.checked_add(dir.len())? != postings
            || postings.checked_add(postings_len)? != bits
            || bits.checked_add(words.checked_mul(8)?)? != len
        {
            return None;
        }
        let mut unindexed_count = 0;
        for i in 0..words {
            let word = u64_at(bytes, bits + i * 8)?;
            let remaining = doc_count - i * 64;
            if remaining < 64 && word >> remaining != 0 {
                return None;
            }
            unindexed_count += word.count_ones() as usize;
        }
        Some(Self {
            entry_count,
            len,
            unindexed_count,
            dir,
            entries: off + entries,
            postings: off + postings,
            bits: off + bits,
        })
    }

    fn meta(&self, data: &[u8], trigram: u32) -> Option<u64> {
        let lookup = |key| self.dir.lookup(&data[self.entries..self.postings], key);
        lookup(trigram).or_else(|| omission::fallback(trigram, lookup))
    }

    pub(super) fn df(&self, data: &[u8], trigram: u32) -> u32 {
        self.meta(data, trigram).map_or(0, frequency)
    }

    pub(super) fn candidates(&self, data: &[u8], doc_count: usize, query: &TrigramQuery) -> Option<Vec<u32>> {
        let mut ids = self.evaluate(data, doc_count, query)?;
        if self.unindexed_count != 0 {
            for i in 0..doc_count.div_ceil(64) {
                let mut word = u64_at(data, self.bits + i * 8)?;
                while word != 0 {
                    ids.push((i * 64) as u32 + word.trailing_zeros());
                    word &= word - 1;
                }
            }
            ids.sort_unstable();
            ids.dedup();
        }
        Some(ids)
    }

    fn evaluate(&self, data: &[u8], docs: usize, query: &TrigramQuery) -> Option<Vec<u32>> {
        match query {
            TrigramQuery::All(keys) => {
                let mut metas = Vec::with_capacity(keys.len());
                for &key in keys {
                    let Some(meta) = self.meta(data, key) else { return Some(Vec::new()) };
                    if meta & FLAG_OMITTED_ALL != FLAG_OMITTED_ALL { metas.push(meta); }
                }
                // Dense no-op lists need no reads once another list supplies the universe.
                metas.sort_unstable_by_key(|&m| (m & FLAG_BITSET != 0, frequency(m)));
                metas.dedup();
                if metas.iter().any(|&m| (frequency(m) as usize) < docs) {
                    metas.retain(|&m| frequency(m) as usize != docs);
                } else {
                    metas.truncate(1);
                }
                let (sparse, dense) = metas.split_at(metas.partition_point(|m| m & FLAG_BITSET == 0));
                let postings = &data[self.postings..self.bits];
                if sparse.is_empty() {
                    if dense.is_empty() {
                        return None;
                    }
                    return Some(dense_intersection(postings, dense, docs).collect());
                }
                let mut lists = sparse.iter().map(|&meta| {
                    let high = ((meta >> 32) & META_HIGH_MASK) as u32;
                    let df = frequency(meta);
                    let bp128 = (meta & FLAG_BP128 != 0)
                        .then(|| bp128::Bp128DocCursor::new(postings, high as usize, df))
                        .flatten();
                    TrigramPostings {
                        bytes: postings,
                        pos: high as usize,
                        inline: (meta & META_INLINE != 0).then_some(high),
                        bp128,
                        remaining: df,
                        prev: None,
                        docs,
                    }
                });
                let mut acc = lists.next()?.collect::<Result<Vec<_>, _>>().ok()?;
                for list in lists {
                    if acc.is_empty() {
                        break;
                    }
                    if let Some(mut cursor) = list.bp128 {
                        // Probe only candidate blocks; never decode an intervening block.
                        let mut hit = None;
                        acc.retain(|&id| {
                            if hit.is_none_or(|d| d < id) { hit = cursor.skip_to(id); }
                            hit == Some(id)
                        });
                    } else {
                        intersect(&mut acc, list)?;
                    }
                }
                for &meta in dense {
                    if acc.is_empty() {
                        break;
                    }
                    let bits = &postings[(meta >> 32) as usize..];
                    acc.retain(|&id| bits[id as usize / 8] & (1 << (id % 8)) != 0);
                }
                Some(acc)
            }
            TrigramQuery::And(children) => {
                let mut acc: Option<Vec<u32>> = None;
                for child in children {
                    let Some(ids) = self.evaluate(data, docs, child) else { continue };
                    if ids.is_empty() {
                        return Some(ids);
                    }
                    if let Some(current) = &mut acc {
                        intersect(current, ids.into_iter().map(Ok))?;
                        if current.is_empty() {
                            break;
                        }
                    } else {
                        acc = Some(ids);
                    }
                }
                acc
            }
            TrigramQuery::Any(children) => {
                let mut ids = Vec::new();
                for child in children {
                    ids.extend(self.evaluate(data, docs, child)?);
                }
                ids.sort_unstable();
                ids.dedup();
                Some(ids)
            }
        }
    }
}

/// Merge into the consumed prefix of the shortest list, never expanding another posting.
fn intersect(acc: &mut Vec<u32>, other: impl Iterator<Item = Result<u32, ()>>) -> Option<()> {
    let (mut read, mut write) = (0, 0);
    for id in other {
        let id = id.ok()?;
        while read < acc.len() && acc[read] < id {
            read += 1;
        }
        if read == acc.len() {
            break;
        }
        if acc[read] == id {
            acc[write] = id;
            write += 1;
            read += 1;
        }
    }
    acc.truncate(write);
    Some(())
}

fn frequency(meta: u64) -> u32 {
    (meta & META_DF_MASK) as u32
}

/// AND one word at a time; the last partial word must not read the next list.
fn dense_intersection<'a>(postings: &'a [u8], metas: &'a [u64], docs: usize) -> impl Iterator<Item = u32> + 'a {
    let len = docs.div_ceil(8);
    (0..len).step_by(8).flat_map(move |off| {
        let n = (len - off).min(8);
        let mut word = u64::MAX;
        for &meta in metas {
            let at = (meta >> 32) as usize + off;
            let mut chunk = [0; 8];
            chunk[..n].copy_from_slice(&postings[at..at + n]);
            word &= u64::from_le_bytes(chunk);
            if word == 0 {
                break;
            }
        }
        std::iter::from_fn(move || {
            if word == 0 {
                return None;
            }
            let id = (off * 8) as u32 + word.trailing_zeros();
            word &= word - 1;
            Some(id)
        })
    })
}

struct TrigramPostings<'a> {
    bytes: &'a [u8],
    pos: usize,
    inline: Option<u32>,
    bp128: Option<bp128::Bp128DocCursor<'a>>,
    remaining: u32,
    prev: Option<u32>,
    docs: usize,
}

impl Iterator for TrigramPostings<'_> {
    type Item = Result<u32, ()>;

    fn next(&mut self) -> Option<Self::Item> {
        self.remaining = self.remaining.checked_sub(1)?;
        if let Some(id) = self.inline.take() {
            return Some(Ok(id));
        }
        let doc = if let Some(cursor) = self.bp128.as_mut() {
            cursor.next_doc().filter(|&id| (id as usize) < self.docs)
        } else {
            read_varint(self.bytes, &mut self.pos)
                .and_then(|delta| match self.prev {
                    Some(prev) => prev.checked_add(delta).filter(|_| delta != 0),
                    None => Some(delta),
                })
                .filter(|&id| (id as usize) < self.docs)
        };
        if doc.is_none() {
            self.remaining = 0;
        }
        self.prev = doc;
        Some(doc.ok_or(()))
    }
}

pub fn extract_trigram_query(pattern: &str, literal: bool, case_sensitive: bool) -> Option<TrigramQuery> {
    if literal {
        if !case_sensitive && !pattern.is_ascii() {
            return None;
        }
        return all_bytes(pattern.as_bytes(), case_sensitive);
    }
    let mut parser = Parser { input: pattern.chars(), case_sensitive };
    let parsed = parser.alternation(0)?;
    parser.peek().is_none().then_some(parsed.query)?
}

fn normalize(mut keys: Vec<u32>) -> TrigramQuery {
    keys.sort_unstable();
    keys.dedup();
    keys.truncate(MAX_QUERY_TRIGRAMS);
    TrigramQuery::All(keys)
}

#[inline]
fn pack_query_window(b0: u8, b1: u8, b2: u8, case_sensitive: bool) -> u32 {
    if case_sensitive
        && let Some(exact) = pack_exact_trigram(b0, b1, b2)
    {
        return exact;
    }
    pack_trigram(b0, b1, b2)
}

fn all_bytes(bytes: &[u8], case_sensitive: bool) -> Option<TrigramQuery> {
    (bytes.len() >= 3)
        .then(|| normalize(bytes.windows(3).map(|w| pack_query_window(w[0], w[1], w[2], case_sensitive)).collect()))
}

fn all_run(bytes: &[RunByte]) -> Option<TrigramQuery> {
    (bytes.len() >= 3).then(|| {
        normalize(
            bytes
                .windows(3)
                .map(|w| {
                    let cs = w[0].case_sensitive && w[1].case_sensitive && w[2].case_sensitive;
                    pack_query_window(w[0].byte, w[1].byte, w[2].byte, cs)
                })
                .collect(),
        )
    })
}

fn key_implies(strong: u32, weak: u32) -> bool {
    strong == weak
        || (weak & EXACT_CASE_BIT == 0
            && omission::folded(strong) == weak)
}

fn subsumed_by(sub: &TrigramQuery, sup: &TrigramQuery) -> bool {
    if sub == sup {
        return true;
    }
    if let (TrigramQuery::All(a), TrigramQuery::All(b)) = (sub, sup) {
        return b.iter().all(|&kb| a.iter().any(|&ka| key_implies(ka, kb)));
    }
    false
}

fn or(branches: Vec<TrigramQuery>) -> Option<TrigramQuery> {
    if branches.is_empty() || branches.len() > MAX_OR_BRANCHES {
        return None;
    }
    let mut minimal: Vec<TrigramQuery> = Vec::with_capacity(branches.len());
    for branch in branches {
        if minimal.iter().any(|existing| subsumed_by(&branch, existing)) {
            continue;
        }
        minimal.retain(|existing| !subsumed_by(existing, &branch));
        minimal.push(branch);
    }
    if minimal.len() == 1 { minimal.pop() } else { Some(TrigramQuery::Any(minimal)) }
}

fn and(parts: Vec<TrigramQuery>) -> Option<TrigramQuery> {
    let mut keys = Vec::new();
    let mut children = Vec::new();
    for part in parts {
        match part {
            TrigramQuery::All(ts) => keys.extend(ts),
            q => children.push(q),
        }
    }
    if !keys.is_empty() {
        children.push(normalize(keys));
    }
    children.dedup();
    if children.len() <= 1 { children.pop() } else { Some(TrigramQuery::And(children)) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RunByte {
    byte: u8,
    case_sensitive: bool,
}

type Exact = Vec<Vec<RunByte>>;

fn product(prefixes: &Exact, suffixes: &Exact) -> Option<Exact> {
    if prefixes.len() * suffixes.len() > MAX_EXACT_STRINGS {
        return None;
    }
    let mut out = Vec::new();
    for prefix in prefixes {
        for suffix in suffixes {
            if prefix.len() + suffix.len() > MAX_EXACT_LEN {
                return None;
            }
            out.push([prefix.as_slice(), suffix].concat());
        }
    }
    Some(out)
}

fn run_query(run: &Exact) -> Option<TrigramQuery> {
    or(run.iter().map(|s| all_run(s)).collect::<Option<_>>()?)
}

/// A barrier (the default) is valid but carries no facts. A parser error instead abandons the
/// whole pattern: we can't safely infer even the surrounding concatenation or alternation.
#[derive(Default)]
struct Fragment {
    exact: Option<Exact>,
    query: Option<TrigramQuery>,
}

impl Fragment {
    fn literal(c: char, case_sensitive: bool) -> Self {
        let mut buf = [0u8; 4];
        let encoded = c.encode_utf8(&mut buf).as_bytes();
        Self::exact(vec![encoded.iter().map(|&byte| RunByte { byte, case_sensitive }).collect()])
    }

    fn exact(strings: Exact) -> Self {
        Self { exact: Some(strings), query: None }
    }

    fn repeat(mut self, min: usize, fixed: bool) -> Self {
        if min == 0 {
            return Self::default();
        }
        if let Some(strings) = self.exact.take()
            && let [s] = strings.as_slice()
            && !s.is_empty()
            && min <= MAX_EXACT_LEN / s.len()
        {
            let repeated = s.repeat(min);
            self.query = all_run(&repeated);
            if fixed {
                self.exact = Some(vec![repeated]);
            }
        }
        self
    }
}

struct Parser<'a> {
    input: std::str::Chars<'a>,
    case_sensitive: bool,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.input.clone().next()
    }

    fn eat(&mut self, c: char) -> bool {
        self.input.as_str().starts_with(c) && self.input.next().is_some()
    }

    fn alternation(&mut self, depth: usize) -> Option<Fragment> {
        if depth > MAX_PARSE_DEPTH {
            return None;
        }
        let branch_start = self.case_sensitive;
        let mut branches = vec![self.sequence(depth)?];
        while self.eat('|') {
            self.case_sensitive &= branch_start;
            let branch = self.sequence(depth)?;
            if branches.len() <= MAX_OR_BRANCHES {
                branches.push(branch);
            }
        }
        if branches.len() == 1 {
            return branches.pop();
        }
        if branches.len() > MAX_OR_BRANCHES {
            return Some(Fragment::default());
        }
        let exact = branches.iter_mut().try_fold(Vec::new(), |mut acc, branch| {
            acc.extend(branch.exact.take()?);
            (acc.len() <= MAX_EXACT_STRINGS).then_some(acc)
        });
        let query = branches.into_iter().map(|b| b.query).collect::<Option<_>>().and_then(or);
        Some(Fragment { exact, query })
    }

    fn sequence(&mut self, depth: usize) -> Option<Fragment> {
        let mut parts = Vec::new();
        let mut run = vec![Vec::new()];
        let mut whole = true;
        while !matches!(self.peek(), None | Some('|' | ')')) {
            let atom = self.atom(depth)?;
            let atom = self.quantify(atom)?;
            if let Some(joined) = atom.exact.as_ref().and_then(|suffixes| product(&run, suffixes)) {
                run = joined;
            } else {
                parts.extend(run_query(&run));
                run = atom.exact.unwrap_or_else(|| vec![Vec::new()]);
                whole = false;
            }
            parts.extend(atom.query);
        }
        parts.extend(run_query(&run));
        Some(Fragment { exact: whole.then_some(run), query: and(parts) })
    }

    fn atom(&mut self, depth: usize) -> Option<Fragment> {
        match self.input.next()? {
            '(' => self.group(depth),
            '[' => self.class(),
            '\\' => self.escape(),
            '*' | '?' | '+' | '{' => None,
            '.' | '^' | '$' => Some(Fragment::default()),
            c if !c.is_ascii() && !self.case_sensitive => Some(Fragment::default()),
            c => Some(Fragment::literal(c, self.case_sensitive)),
        }
    }

    fn group(&mut self, depth: usize) -> Option<Fragment> {
        let outer = self.case_sensitive;
        if self.eat('?') {
            let mut disable = false;
            loop {
                match self.input.next()? {
                    'i' => self.case_sensitive = disable,
                    'm' | 's' | 'U' => (),
                    '-' if !disable => disable = true,
                    ':' => break,
                    ')' => return Some(Fragment::default()),
                    _ => return None,
                }
            }
        }
        let body = self.alternation(depth + 1)?;
        self.case_sensitive = outer;
        self.eat(')').then_some(body)
    }

    fn number(&mut self) -> Option<usize> {
        let mut n = self.input.next()?.to_digit(10)?;
        while let Some(digit) = self.peek().and_then(|c| c.to_digit(10)) {
            self.input.next();
            n = n.checked_mul(10)?.checked_add(digit)?;
        }
        Some(n as usize)
    }

    fn quantify(&mut self, atom: Fragment) -> Option<Fragment> {
        let (min, fixed) = if self.eat('?') || self.eat('*') {
            (0, false)
        } else if self.eat('+') {
            (1, false)
        } else if self.eat('{') {
            let min = self.number()?;
            let max = if !self.eat(',') {
                Some(min)
            } else if self.peek() == Some('}') {
                None
            } else {
                Some(self.number()?)
            };
            if !self.eat('}') || max.is_some_and(|n| n < min) {
                return None;
            }
            (min, max == Some(min))
        } else {
            return Some(atom);
        };
        self.eat('?');
        Some(atom.repeat(min, fixed))
    }

    fn escape(&mut self) -> Option<Fragment> {
        let c = self.input.next()?;
        let literal = match c {
            'b' | 'B' | 'A' | 'z' | 'd' | 'D' | 'w' | 'W' | 's' | 'S' => return Some(Fragment::default()),
            'p' | 'P' if self.eat('{') => {
                let mut nonempty = false;
                while !self.eat('}') {
                    let c = self.input.next()?;
                    if !c.is_ascii_alphanumeric() && !"_ -:=!.".contains(c) {
                        return None;
                    }
                    nonempty = true;
                }
                return nonempty.then(Fragment::default);
            }
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'x' => {
                let n = self.input.next()?.to_digit(16)? * 16 + self.input.next()?.to_digit(16)?;
                char::from_u32(n).filter(char::is_ascii)?
            }
            c if r"\.+*?()[]{}^$|/-".contains(c) => c,
            _ => return None,
        };
        Some(Fragment::literal(literal, self.case_sensitive))
    }

    fn class(&mut self) -> Option<Fragment> {
        let mut simple = !self.eat('^');
        let mut first = true;
        let mut bytes = Vec::new();
        loop {
            let c = self.input.next()?;
            match c {
                ']' if !first => break,
                '[' => return None,
                '\\' => {
                    self.input.next()?;
                    simple = false;
                }
                _ if c.is_ascii() && bytes.len() < 12 => bytes.push(c as u8),
                _ => simple = false,
            }
            first = false;
        }
        if !simple || bytes.windows(2).any(|w| matches!(w, b"&&" | b"~~" | b"--")) {
            return Some(Fragment::default());
        }
        let case_sensitive = self.case_sensitive;
        let mut strings = Vec::new();
        let mut rest = bytes.as_slice();
        while let [start, tail @ ..] = rest {
            let end;
            if let [b'-', last, after @ ..] = tail {
                end = *last;
                rest = after;
            } else {
                end = *start;
                rest = tail;
            }
            if end < *start || strings.len() + usize::from(end - *start) >= 4 {
                return Some(Fragment::default());
            }
            strings.extend((*start..=end).map(|byte| vec![RunByte { byte, case_sensitive }]));
        }
        Some(Fragment::exact(strings))
    }
}
