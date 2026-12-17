//! Doc-level trigram prefilter. A query is a necessary condition, never a proof of a match.

use super::*;

pub(super) const TRIGRAM_HEADER_LEN: usize = 40;
pub(crate) const MAX_TRIGRAMS_PER_DOC: usize = 65_536;
const MAX_OR_BRANCHES: usize = 16;
const MAX_EXACT_STRINGS: usize = 16;
const MAX_EXACT_LEN: usize = 128;
const MAX_QUERY_TRIGRAMS: usize = 64;
const MAX_PARSE_DEPTH: usize = 32;

#[inline]
pub(crate) fn pack_trigram(b0: u8, b1: u8, b2: u8) -> u32 {
    ((b0.to_ascii_lowercase() as u32) << 16)
        | ((b1.to_ascii_lowercase() as u32) << 8)
        | (b2.to_ascii_lowercase() as u32)
}

/// All the file's keys or none: a partial index could suppress a live grep match.
pub(crate) fn extract_doc_trigrams(raw: &[u8], body_truncated: bool) -> Option<Box<[u32]>> {
    // Unicode simple folding can match ASCII k and s against these two non-ASCII characters.
    if body_truncated || raw.windows(3).any(|w| w == "K".as_bytes()) || raw.windows(2).any(|w| w == "ſ".as_bytes()) {
        return None;
    }
    let mut keys: Vec<_> = raw.windows(3).map(|w| pack_trigram(w[0], w[1], w[2])).collect();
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
        for at in (section.entries..section.postings).step_by(ENTRY_LEN) {
            let key = u32_at(data, at)?;
            let meta = u64_at(data, at + 4)?;
            let high = ((meta >> 32) & META_HIGH_MASK) as usize;
            let df = meta as u32 as usize;
            if key > 0x00ff_ffff || prev.is_some_and(|p| p >= key) {
                return None;
            }
            prev = Some(key);
            if meta & META_INLINE != 0 {
                if df != 1 || high >= doc_count {
                    return None;
                }
                continue;
            }
            if !(2..=doc_count).contains(&df) || high != expected_post_off {
                return None;
            }
            // Validate every delta with the query decoder, even for lists a query could short-circuit.
            let mut list = TrigramPostings {
                bytes: &postings_slice[expected_post_off..],
                pos: 0,
                inline: None,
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
        let entries = usize_at(bytes, 8)?;
        let postings = usize_at(bytes, 16)?;
        let postings_len = usize_at(bytes, 24)?;
        let bits = usize_at(bytes, 32)?;
        if words != doc_count.div_ceil(64)
            || entries != TRIGRAM_HEADER_LEN
            || entries.checked_add(entry_count.checked_mul(ENTRY_LEN)?)? != postings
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
            entries: off + entries,
            postings: off + postings,
            bits: off + bits,
        })
    }

    fn meta(&self, data: &[u8], trigram: u32) -> Option<u64> {
        let (mut lo, mut hi) = (0, self.entry_count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = self.entries + mid * ENTRY_LEN;
            match u32_at(data, at)?.cmp(&trigram) {
                std::cmp::Ordering::Equal => return u64_at(data, at + 4),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    pub(super) fn df(&self, data: &[u8], trigram: u32) -> u32 {
        self.meta(data, trigram).unwrap_or(0) as u32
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
                    metas.push(meta);
                }
                metas.sort_unstable_by_key(|&meta| meta as u32);
                let mut lists = metas.into_iter().map(|meta| {
                    let high = ((meta >> 32) & META_HIGH_MASK) as u32;
                    TrigramPostings {
                        bytes: &data[self.postings..self.bits],
                        pos: high as usize,
                        inline: (meta & META_INLINE != 0).then_some(high),
                        remaining: meta as u32,
                        prev: None,
                        docs,
                    }
                });
                let mut acc = lists.next()?.collect::<Result<Vec<_>, _>>().ok()?;
                for list in lists {
                    if acc.is_empty() {
                        break;
                    }
                    intersect(&mut acc, list)?;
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

struct TrigramPostings<'a> {
    bytes: &'a [u8],
    pos: usize,
    inline: Option<u32>,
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
        let doc = read_varint(self.bytes, &mut self.pos)
            .and_then(|delta| match self.prev {
                Some(prev) => prev.checked_add(delta).filter(|_| delta != 0),
                None => Some(delta),
            })
            .filter(|&id| (id as usize) < self.docs);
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
        return all(pattern.as_bytes());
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

fn all(bytes: &[u8]) -> Option<TrigramQuery> {
    (bytes.len() >= 3).then(|| normalize(bytes.windows(3).map(|w| pack_trigram(w[0], w[1], w[2])).collect()))
}

fn or(branches: Vec<TrigramQuery>) -> Option<TrigramQuery> {
    let first = branches.first()?;
    if branches.len() > MAX_OR_BRANCHES {
        None
    } else if branches.iter().all(|q| q == first) {
        branches.into_iter().next()
    } else {
        Some(TrigramQuery::Any(branches))
    }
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

type Exact = Vec<Vec<u8>>;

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
    or(run.iter().map(|s| all(s)).collect::<Option<_>>()?)
}

/// A barrier (the default) is valid but carries no facts. A parser error instead abandons the
/// whole pattern: we can't safely infer even the surrounding concatenation or alternation.
#[derive(Default)]
struct Fragment {
    exact: Option<Exact>,
    query: Option<TrigramQuery>,
}

impl Fragment {
    fn literal(c: char) -> Self {
        Self::exact(vec![c.to_string().into_bytes()])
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
            self.query = all(&repeated);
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
        let mut branches = vec![self.sequence(depth)?];
        while self.eat('|') {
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
            c => Some(Fragment::literal(c)),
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
        Some(Fragment::literal(literal))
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
            strings.extend((*start..=end).map(|b| vec![b]));
        }
        Some(Fragment::exact(strings))
    }
}
