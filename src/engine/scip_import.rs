//! Borrow message payloads from the bounded input. Index definitions first, then
//! replay admitted documents so forward references need no pending-edge buffer.

#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "SCIP import is wired into the index in the next stage"
    )
)]

use std::collections::{HashMap, HashSet};

use super::compiler_edges::{
    CompilerEdge, CompilerEdgeKind, EdgeSource, MAX_COMPILER_EDGES, is_safe_rel_path,
};

pub const MAX_SCIP_BYTES: usize = 64 * 1024 * 1024;
const MAX_SCIP_DOCS: usize = 200_000;
const MAX_SCIP_DEFS: usize = 200_000;
const MAX_SCIP_REFS: usize = 400_000;
const MAX_SCIP_RELS: usize = 200_000;
const ROLE_DEFINITION: u64 = 1;
const ROLE_IMPORT: u64 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScipError {
    TooLarge { len: usize, max: usize },
    Truncated,
    InvalidVarint,
    InvalidWireType(u8),
    InvalidFieldNumber,
    InvalidUtf8,
    CorruptMessage(&'static str),
}

impl std::fmt::Display for ScipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SCIP import: {self:?}")
    }
}

impl std::error::Error for ScipError {}

struct Wire<'a>(&'a [u8]);

enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed(u8),
}

impl<'a> Value<'a> {
    fn bytes(self) -> Result<&'a [u8], ScipError> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            Self::Varint(_) => Err(ScipError::InvalidWireType(0)),
            Self::Fixed(wire) => Err(ScipError::InvalidWireType(wire)),
        }
    }

    fn text(self) -> Result<&'a str, ScipError> {
        std::str::from_utf8(self.bytes()?).map_err(|_| ScipError::InvalidUtf8)
    }

    fn number(self) -> Result<u64, ScipError> {
        match self {
            Self::Varint(n) => Ok(n),
            Self::Bytes(_) => Err(ScipError::InvalidWireType(2)),
            Self::Fixed(wire) => Err(ScipError::InvalidWireType(wire)),
        }
    }
}

impl<'a> Wire<'a> {
    fn varint(&mut self) -> Result<u64, ScipError> {
        let mut n = 0;
        for shift in (0..=63).step_by(7) {
            let (&b, rest) = self.0.split_first().ok_or(ScipError::Truncated)?;
            self.0 = rest;
            if shift == 63 && b > 1 {
                return Err(ScipError::InvalidVarint);
            }
            n |= u64::from(b & 0x7f) << shift;
            if b < 128 {
                return Ok(n);
            }
        }
        Err(ScipError::InvalidVarint)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ScipError> {
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(ScipError::Truncated)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn next(&mut self) -> Result<Option<(u64, Value<'a>)>, ScipError> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let tag = self.varint()?;
        let field = tag >> 3;
        if field == 0 || field >= 1 << 29 {
            return Err(ScipError::InvalidFieldNumber);
        }
        let wire = (tag & 7) as u8;
        let value = match wire {
            0 => Value::Varint(self.varint()?),
            1 | 5 => {
                self.take(if wire == 1 { 8 } else { 4 })?;
                Value::Fixed(wire)
            }
            2 => {
                let len = usize::try_from(self.varint()?).map_err(|_| ScipError::Truncated)?;
                Value::Bytes(self.take(len)?)
            }
            _ => return Err(ScipError::InvalidWireType(wire)),
        };
        Ok(Some((field, value)))
    }
}

// SCIP coordinates are zero-based, with an exclusive end position.
type Position = (u32, u32);
type Bounds = (Position, Position);

#[derive(Default)]
struct Range {
    coords: [u32; 4],
    len: usize,
}

impl Range {
    fn push(&mut self, n: u64) -> Result<(), ScipError> {
        let coord = self
            .coords
            .get_mut(self.len)
            .ok_or(ScipError::CorruptMessage("too many range coordinates"))?;
        if n > i32::MAX as u64 {
            return Err(ScipError::CorruptMessage("invalid range coordinate"));
        }
        *coord = n as u32;
        self.len += 1;
        Ok(())
    }

    fn read(&mut self, value: Value<'_>) -> Result<(), ScipError> {
        if let Value::Bytes(bytes) = value {
            let mut packed = Wire(bytes);
            while !packed.0.is_empty() {
                self.push(packed.varint()?)?;
            }
            Ok(())
        } else {
            self.push(value.number()?)
        }
    }

    fn bounds(&self) -> Result<Option<Bounds>, ScipError> {
        let [line, col, third, fourth] = self.coords;
        let end = match self.len {
            0 => return Ok(None),
            3 => (line, third),
            4 if third >= line => (third, fourth),
            _ => return Err(ScipError::CorruptMessage("invalid occurrence range")),
        };
        Ok(Some(((line, col), end)))
    }
}

struct Occurrence<'a> {
    symbol: &'a str,
    start: Position,
    end: Position,
    definition: bool,
    enclosing: Option<Bounds>,
}

impl Occurrence<'_> {
    fn line(&self) -> usize {
        self.start.0 as usize + 1
    }
}

fn occurrence(bytes: &[u8]) -> Result<Option<Occurrence<'_>>, ScipError> {
    let mut fields = Wire(bytes);
    let (mut range, mut enclosing) = (Range::default(), Range::default());
    let (mut symbol, mut roles) = ("", 0);
    while let Some((field, value)) = fields.next()? {
        match field {
            1 => range.read(value)?,
            2 => symbol = value.text()?,
            3 => roles = value.number()?,
            7 => enclosing.read(value)?,
            _ => {}
        }
    }
    let enclosing = enclosing.bounds()?;
    let Some((start, end)) = range.bounds()? else {
        return Ok(None);
    };
    if symbol.is_empty() || symbol.starts_with("local ") || roles & ROLE_IMPORT != 0 {
        return Ok(None);
    }
    Ok(Some(Occurrence {
        symbol,
        start,
        end,
        definition: roles & ROLE_DEFINITION != 0,
        enclosing,
    }))
}

fn descriptor_name(symbol: &str) -> &str {
    let stem = symbol.trim_end_matches(['.', '#', '/']);
    let stem = stem
        .strip_suffix(')')
        .and_then(|s| s.rsplit_once('('))
        .map_or(stem, |(name, _)| name);
    if let Some(quoted) = stem.strip_suffix('`')
        && let Some((_, name)) = quoted.rsplit_once('`')
    {
        return name;
    }
    stem.rsplit([' ', '/', '#', '.']).next().unwrap_or_default()
}

struct Definition<'a> {
    path: &'a str,
    line: usize,
    name: &'a str,
}

type Definitions<'a> = HashMap<&'a str, Definition<'a>>;

struct Document<'a> {
    path: String,
    bytes: &'a [u8],
}

fn documents(
    bytes: &[u8],
    allow_path: impl Fn(&str) -> bool,
) -> Result<Vec<Document<'_>>, ScipError> {
    let mut index = Wire(bytes);
    let mut docs = Vec::new();
    while let Some((field, value)) = index.next()? {
        if field != 2 {
            continue;
        }
        let bytes = value.bytes()?;
        let mut fields = Wire(bytes);
        let mut path = "";
        let mut has_data = false;
        while let Some((field, value)) = fields.next()? {
            match field {
                1 => path = value.text()?,
                2 | 3 => has_data |= !value.bytes()?.is_empty(),
                _ => {}
            }
        }
        let path = path.replace('\\', "/");
        let path = path.trim_start_matches("./");
        if has_data && is_safe_rel_path(path) && allow_path(path) && docs.len() < MAX_SCIP_DOCS {
            docs.push(Document {
                path: path.into(),
                bytes,
            });
        }
    }
    Ok(docs)
}

// SymbolInformation fields and definitions may appear in either order.
fn definitions<'a>(docs: &'a [Document<'a>]) -> Result<Definitions<'a>, ScipError> {
    let mut defs = HashMap::new();
    for doc in docs {
        let mut fields = Wire(doc.bytes);
        while let Some((field, value)) = fields.next()? {
            if field == 2
                && let Some(site) = occurrence(value.bytes()?)?
                && site.definition
                && defs.len() < MAX_SCIP_DEFS
            {
                defs.entry(site.symbol).or_insert_with(|| Definition {
                    path: &doc.path,
                    line: site.line(),
                    name: descriptor_name(site.symbol),
                });
            }
        }
    }
    for doc in docs {
        let mut fields = Wire(doc.bytes);
        while let Some((field, value)) = fields.next()? {
            if field == 3 {
                let (symbol, name) = symbol_info(value.bytes()?)?;
                if !name.is_empty()
                    && let Some(def) = defs.get_mut(symbol)
                {
                    def.name = name;
                }
            }
        }
    }
    Ok(defs)
}

fn symbol_info(bytes: &[u8]) -> Result<(&str, &str), ScipError> {
    let mut fields = Wire(bytes);
    let (mut symbol, mut name) = ("", "");
    while let Some((field, value)) = fields.next()? {
        match field {
            1 => symbol = value.text()?,
            6 => name = value.text()?,
            _ => {}
        }
    }
    Ok((symbol, name))
}

#[derive(Clone, Copy)]
struct Span<'a> {
    start: Position,
    end: Position,
    has_explicit_enclosing: bool,
    name: &'a str,
}

fn definition_spans<'a>(
    doc: &Document<'a>,
    defs: &Definitions<'a>,
    limit: usize,
) -> Result<Vec<Span<'a>>, ScipError> {
    let mut spans: Vec<Span<'a>> = Vec::new();
    let mut seen: HashMap<_, usize> = HashMap::new();
    let mut fields = Wire(doc.bytes);
    while let Some((field, value)) = fields.next()? {
        if field == 2
            && let Some(site) = occurrence(value.bytes()?)?
            && site.definition
            && let Some(def) = defs.get(site.symbol)
        {
            let (start, end) = site.enclosing.unwrap_or((site.start, site.end));
            let key = (start, end, site.symbol);
            if let Some(&i) = seen.get(&key) {
                spans[i].has_explicit_enclosing |= site.enclosing.is_some();
            } else if spans.len() < limit {
                seen.insert(key, spans.len());
                spans.push(Span {
                    start,
                    end,
                    has_explicit_enclosing: site.enclosing.is_some(),
                    name: def.name,
                });
            }
        }
    }
    Ok(spans)
}

struct Owners<'a> {
    explicit: Timeline<'a>,
    inferred: Timeline<'a>,
}

impl<'a> Owners<'a> {
    fn build(doc: &Document<'a>, defs: &Definitions<'a>) -> Result<Self, ScipError> {
        let mut spans = definition_spans(doc, defs, MAX_SCIP_DEFS)?;
        spans.sort_unstable_by_key(|s| {
            (s.start, !s.has_explicit_enclosing, std::cmp::Reverse(s.end))
        });
        // A parameter inside a known body owns only its occurrence, never the
        // rest of that body or the gap after it. Process equal starts together.
        let mut explicit_end = None;
        for i in 0..spans.len() {
            let span = spans[i];
            if span.has_explicit_enclosing {
                explicit_end = explicit_end.max(Some(span.end.0));
            } else if explicit_end.is_none_or(|line| line < span.start.0) {
                spans[i].end = spans
                    .get(i + 1)
                    .map_or((u32::MAX, u32::MAX), |next| next.start);
            }
        }
        Ok(Self {
            explicit: Timeline::build(spans.iter().copied().filter(|s| s.has_explicit_enclosing)),
            inferred: Timeline::build(spans.into_iter().filter(|s| !s.has_explicit_enclosing)),
        })
    }

    fn at(&self, pos: Position) -> Option<&'a str> {
        self.explicit.at(pos).or_else(|| self.inferred.at(pos))
    }
}

// Sweep each priority separately so inferred spans cannot evict explicit owners.
#[derive(Default)]
struct Timeline<'a>(Vec<(Position, Option<&'a str>)>);

impl<'a> Timeline<'a> {
    fn build(spans: impl Iterator<Item = Span<'a>>) -> Self {
        let mut owners = Self::default();
        let mut active: Vec<(Position, &str)> = Vec::new();
        for span in spans.filter(|s| s.start < s.end) {
            while let Some(&(end, _)) = active.last()
                && end <= span.start
            {
                active.pop();
                owners.0.push((end, active.last().map(|&(_, name)| name)));
            }
            while active.last().is_some_and(|&(outer, _)| outer <= span.end) {
                active.pop();
            }
            active.push((span.end, span.name));
            owners.0.push((span.start, Some(span.name)));
        }
        while let Some((end, _)) = active.pop() {
            owners.0.push((end, active.last().map(|&(_, name)| name)));
        }
        owners
    }

    fn at(&self, pos: Position) -> Option<&'a str> {
        let i = self.0.partition_point(|(start, _)| *start <= pos);
        self.0.get(i.checked_sub(1)?).and_then(|&(_, name)| name)
    }
}

type EdgeKey<'a> = (&'a str, usize, &'a str, usize, &'a str, CompilerEdgeKind);

#[derive(Default)]
struct Output<'a> {
    seen: HashSet<EdgeKey<'a>>,
    edges: Vec<CompilerEdge>,
    text_bytes: usize,
    refs: usize,
    rels: usize,
}

impl<'a> Output<'a> {
    fn emit(
        &mut self,
        path: &'a str,
        line: usize,
        name: Option<&'a str>,
        target: &Definition<'a>,
        kind: CompilerEdgeKind,
    ) -> Result<(), ScipError> {
        if self.edges.len() == MAX_COMPILER_EDGES
            || !self
                .seen
                .insert((path, line, target.path, target.line, target.name, kind))
        {
            return Ok(());
        }
        // A single huge path/display_name can otherwise be cloned 100,000 times.
        self.text_bytes +=
            path.len() + name.map_or(0, str::len) + target.path.len() + target.name.len();
        if self.text_bytes > MAX_SCIP_BYTES {
            return Err(ScipError::CorruptMessage("edge text exceeds import budget"));
        }
        self.edges.push(CompilerEdge {
            caller_path: path.into(),
            caller_line: line,
            caller_symbol: name.map(str::to_owned),
            callee_path: target.path.into(),
            callee_line: target.line,
            callee_symbol: target.name.into(),
            kind,
            source: EdgeSource::Scip,
            confidence: if kind == CompilerEdgeKind::Calls {
                98
            } else {
                100
            },
        });
        Ok(())
    }

    fn relationships(&mut self, bytes: &[u8], defs: &Definitions<'a>) -> Result<(), ScipError> {
        let (symbol, _) = symbol_info(bytes)?;
        let mut info = Wire(bytes);
        while let Some((field, value)) = info.next()? {
            if field != 4 {
                continue;
            }
            let mut fields = Wire(value.bytes()?);
            let (mut target, mut implements) = ("", false);
            while let Some((field, value)) = fields.next()? {
                match field {
                    1 => target = value.text()?,
                    2 => {
                        value.number()?;
                    }
                    3 => implements = value.number()? != 0,
                    _ => {}
                }
            }
            if !implements || self.rels >= MAX_SCIP_RELS {
                continue;
            }
            self.rels += 1;
            if let Some(from) = defs.get(symbol)
                && let Some(to) = defs.get(target)
            {
                self.emit(
                    from.path,
                    from.line,
                    Some(from.name),
                    to,
                    CompilerEdgeKind::Implements,
                )?;
            }
        }
        Ok(())
    }
}

pub fn import_scip_bytes(
    bytes: &[u8],
    allow_path: impl Fn(&str) -> bool,
) -> Result<Vec<CompilerEdge>, ScipError> {
    if bytes.len() > MAX_SCIP_BYTES {
        return Err(ScipError::TooLarge {
            len: bytes.len(),
            max: MAX_SCIP_BYTES,
        });
    }
    let docs = documents(bytes, allow_path)?;
    let defs = definitions(&docs)?;
    let mut output = Output::default();
    for doc in &docs {
        let owners = Owners::build(doc, &defs)?;
        let mut fields = Wire(doc.bytes);
        while let Some((field, value)) = fields.next()? {
            match field {
                2 => {
                    if let Some(site) = occurrence(value.bytes()?)?
                        && !site.definition
                        && output.refs < MAX_SCIP_REFS
                    {
                        output.refs += 1;
                        let Some(target) = defs.get(site.symbol) else {
                            continue;
                        };
                        if site.line() == target.line && doc.path == target.path {
                            continue;
                        }
                        output.emit(
                            &doc.path,
                            site.line(),
                            owners.at(site.start),
                            target,
                            CompilerEdgeKind::Calls,
                        )?;
                    }
                }
                3 => output.relationships(value.bytes()?, &defs)?,
                _ => {}
            }
        }
    }
    Ok(output.edges)
}

#[cfg(test)]
#[path = "scip_import_tests.rs"]
mod tests;
