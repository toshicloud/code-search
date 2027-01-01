//! A file-local string pool followed by signatures and source-ordered mentions.
//! Pool ids are one-based byte offsets. No native structs or pointers on disk.
use super::super::ast::IndexedSymbol;
use super::super::shard::{push_varint, read_varint};
use super::*;
use set_aside::CallFacts;

const CLEAN: u8 = 1;
const ERROR: u8 = 2;
const MACRO: u8 = 4;
pub(in crate::engine) const SFC: u8 = 8;

const MEMBER: u32 = 1;
const PATH: u32 = 2;
const CALL: u32 = 4;
const TYPE: u32 = 8;
const IMPORT: u32 = 16;
const DEF: u32 = 32;
const LOCAL: u32 = 64;
const SHADOW: u32 = 128;
const REWRITE: u32 = 256;
const BARE_IMPOSSIBLE: u32 = 512;
const TEST: u32 = 1024;
const QUALIFIED: u32 = 2048;
const ARGS: u32 = 4096;
const ENCLOSING: u32 = 8192;

#[derive(Default)]
struct Pool {
    ids: HashMap<String, u32>,
    bytes: Vec<u8>,
}

impl Pool {
    fn id(&mut self, text: &str) -> u32 {
        if let Some(&id) = self.ids.get(text) {
            return id;
        }
        let id = self.bytes.len() as u32 + 1;
        self.ids.insert(text.to_owned(), id);
        push_varint(&mut self.bytes, text.len() as u32);
        self.bytes.extend_from_slice(text.as_bytes());
        id
    }
}

fn put(out: &mut Vec<u8>, value: usize) {
    // All coordinates, lengths and counts come from a <= 1 MiB parse.
    push_varint(out, value as u32);
}

fn put_signature(out: &mut Vec<u8>, sig: TargetSig) {
    out.push(
        u8::from(sig.signature_known)
            | (u8::from(sig.is_method) << 1)
            | (u8::from(sig.is_free_fn) << 2)
            | (u8::from(sig.is_classmethod) << 3)
            | (u8::from(sig.arity.is_some()) << 4),
    );
    if let Some((min, max)) = sig.arity {
        put(out, min);
        put(out, max.map_or(0, |m| m + 1));
    }
}

pub(in crate::engine) fn extract(
    ctx: &Ctx<'_>,
    tree: &Tree,
    symbols: &[IndexedSymbol],
    file_test: bool,
) -> Vec<u8> {
    if tree.root_node().has_error() {
        return vec![ERROR];
    }
    let mut pool = Pool::default();
    let mut sigs = Vec::new();
    let mut sites = Vec::new();
    let mut stack = vec![(tree.root_node(), 0, file_test, true)];
    let mut cursor = tree.walk();
    let mut children = Vec::new();
    let (mut prev_byte, mut prev_line, mut prev_enc) = (0, 0, 0);
    let mut next_sym = 0;
    // Large source files can have thousands of siblings. Never rescan a
    // shared ancestor's attributes (or decorators) for each identifier.
    let mut attrs = HashMap::new();
    let mut ancestors = Vec::new();
    let mut rewritten = |node: Node<'_>| {
        let mut current = Some(node);
        let mut found = false;
        while let Some(n) = current {
            if let Some(&known) = attrs.get(&n.id()) {
                found = known;
                break;
            }
            ancestors.push((n.id(), set_aside::rewrites_node(ctx, n)));
            current = n.parent();
        }
        while let Some((id, local)) = ancestors.pop() {
            found |= local;
            attrs.insert(id, found);
        }
        found
    };
    while let Some((node, mut enclosing, mut test, visible)) = stack.pop() {
        let kind = node.kind();
        if MACRO_KINDS.contains(&kind) {
            return vec![MACRO];
        }
        let line = start_line(node);
        let parent = node.parent().map_or("", |n| n.kind());
        if let Some(def) = ast_langs::definition(ctx, node, parent) {
            if let Some(sym) = symbols.get(next_sym)
                && sym.def.start_line == line
                && sym.def.name == def.name
                && sym.def.kind == def.kind
            {
                next_sym += 1;
                enclosing = next_sym;
                test |= sym.is_test;
            }
            if def.kind == SymbolKind::Function {
                push_varint(&mut sigs, pool.id(&def.name));
                put(&mut sigs, line);
                put(&mut sigs, node.end_position().row + 1 - line);
                if rewritten(node) {
                    sigs.extend_from_slice(&[0, 0]);
                } else {
                    let free = set_aside::clean_signature(ctx, node, None);
                    put_signature(&mut sigs, free);
                    let method = if ctx.lang.is_js_family() || ctx.lang == AstLang::Python {
                        set_aside::clean_signature(ctx, node, Some(""))
                    } else {
                        free
                    };
                    put_signature(&mut sigs, method);
                }
            }
        }
        let visible =
            (visible || INTERPOLATION_KINDS.contains(&kind)) && !ast_langs::is_opaque(kind);
        if visible && NAME_KINDS.contains(&kind) {
            let (access, expr) = access(node);
            let (mut flags, q) = match access {
                Access::Member(q) => (MEMBER, q),
                Access::Path(q) => (PATH, q),
                Access::Bare => (0, None),
            };
            let qualifier = q.and_then(|n| qualifier_name(ctx, n));
            let call = is_call(node, expr);
            if call {
                flags |= CALL;
            }
            if kind == "type_identifier" {
                flags |= TYPE;
            }
            if has_ancestor(node, IMPORT_KINDS) {
                flags |= IMPORT;
            }
            if defines_other(ctx, node) {
                flags |= DEF;
            }
            if set_aside::is_local_binding_decl(ctx, node) {
                flags |= LOCAL;
            }
            let facts = if flags & (IMPORT | DEF) == 0 {
                if rewritten(node) {
                    CallFacts::rewritten()
                } else {
                    CallFacts::clean(ctx, node, expr, &access, call)
                }
            } else {
                CallFacts::default()
            };
            if facts.shadow {
                flags |= SHADOW;
            }
            if facts.rewrites {
                flags |= REWRITE;
            }
            if facts.bare_impossible {
                flags |= BARE_IMPOSSIBLE;
            }
            if test {
                flags |= TEST;
            }
            if qualifier.is_some() {
                flags |= QUALIFIED;
            }
            if facts.argc.is_some() {
                flags |= ARGS;
            }
            if enclosing != prev_enc {
                flags |= ENCLOSING;
            }
            push_varint(&mut sites, pool.id(ctx.text(node)));
            put(&mut sites, node.start_byte() - prev_byte);
            put(&mut sites, line - prev_line);
            push_varint(&mut sites, flags);
            if let Some(q) = qualifier {
                push_varint(&mut sites, pool.id(&q));
            }
            if let Some(n) = facts.argc {
                put(&mut sites, n);
            }
            if enclosing != prev_enc {
                put(&mut sites, enclosing);
            }
            (prev_byte, prev_line, prev_enc) = (node.start_byte(), line, enclosing);
        }
        cursor.reset(node);
        if cursor.goto_first_child() {
            loop {
                children.push((cursor.node(), enclosing, test, visible));
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
        stack.extend(children.drain(..).rev());
    }
    let mut out = Vec::with_capacity(16 + pool.bytes.len() + sigs.len() + sites.len());
    out.push(CLEAN);
    put(&mut out, pool.bytes.len());
    out.extend(pool.bytes);
    put(&mut out, sigs.len());
    out.extend(sigs);
    put(&mut out, symbols.len());
    out.extend(sites);
    out
}

#[derive(Clone, Copy)]
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn word(&mut self) -> Option<usize> {
        let mut at = 0;
        let n = read_varint(self.0, &mut at)?;
        self.0 = self.0.get(at..)?;
        Some(n as usize)
    }

    fn slice(&mut self) -> Option<&'a [u8]> {
        let len = self.word()?;
        let (bytes, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(bytes)
    }

    fn name(&mut self, pool: &'a [u8]) -> Option<&'a str> {
        let at = self.word()?.checked_sub(1)?;
        std::str::from_utf8(Reader(pool.get(at..)?).slice()?).ok()
    }

    fn sig(&mut self, lang: AstLang) -> Option<TargetSig> {
        let flags = self.word()?;
        if flags > 31 {
            return None;
        }
        let arity = if flags & 16 != 0 {
            let min = self.word()?;
            let max = self.word()?.checked_sub(1);
            if min > MAX_PARSE_BYTES || max.is_some_and(|m| m > MAX_PARSE_BYTES || m < min) {
                return None;
            }
            Some((min, max))
        } else {
            None
        };
        Some(TargetSig {
            lang: (flags & 1 != 0).then_some(lang),
            signature_known: flags & 1 != 0,
            is_method: flags & 2 != 0,
            is_free_fn: flags & 4 != 0,
            is_classmethod: flags & 8 != 0,
            arity,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct File<'a> {
    pool: &'a [u8],
    signatures: Reader<'a>,
    sites: Reader<'a>,
    symbols: usize,
}

impl<'a> File<'a> {
    pub(super) fn open(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader(bytes.strip_prefix(&[CLEAN])?);
        let pool = r.slice()?;
        let signatures = Reader(r.slice()?);
        let symbols = r.word()?;
        Some(Self {
            pool,
            signatures,
            symbols,
            sites: r,
        })
    }

    fn signatures(
        self,
        lang: AstLang,
        mut visit: impl FnMut(&str, usize, usize, [TargetSig; 2]),
    ) -> Option<()> {
        let mut r = self.signatures;
        while !r.0.is_empty() {
            let name = r.name(self.pool)?;
            let line = r.word()?;
            let end = line.checked_add(r.word()?)?;
            if line == 0 || end > MAX_PARSE_BYTES + 1 {
                return None;
            }
            visit(name, line, end, [r.sig(lang)?, r.sig(lang)?]);
        }
        Some(())
    }

    pub(super) fn signature(
        self,
        lang: AstLang,
        symbol: &SymbolDef,
        container: Option<&str>,
    ) -> TargetSig {
        let mut found = None;
        self.signatures(lang, |name, line, end, sigs| {
            if name == symbol.name && line == symbol.start_line && end == symbol.end_line {
                found = Some(if found.is_none() {
                    sigs[usize::from(container.is_some())]
                } else {
                    TargetSig::default()
                });
            }
        });
        found.unwrap_or_default()
    }

    fn visit(self, mut visit: impl FnMut(Site<'a>)) -> Option<()> {
        let mut r = self.sites;
        let (mut byte, mut line) = (0usize, 0usize);
        while !r.0.is_empty() {
            let name = r.name(self.pool)?;
            byte = byte.checked_add(r.word()?)?;
            line = line.checked_add(r.word()?)?;
            let flags = r.word()? as u32;
            if flags >= 2 * ENCLOSING || flags & 3 == 3 || line == 0 {
                return None;
            }
            let qualifier = if flags & QUALIFIED != 0 {
                Some(r.name(self.pool)?)
            } else {
                None
            };
            let argc = if flags & ARGS != 0 {
                Some(r.word()?)
            } else {
                None
            };
            if flags & ENCLOSING != 0 && r.word()? > self.symbols {
                return None;
            }
            visit(Site {
                name,
                line,
                byte,
                flags,
                qualifier,
                argc,
            });
        }
        Some(())
    }

    pub(super) fn scan(
        self,
        lang: AstLang,
        path: &str,
        targets: &[&str],
        group: &[Census<'_>],
        reports: &mut [FileScan],
    ) {
        let mut open = vec![BTreeMap::new(); group.len()];
        self.visit(|site| {
            if !targets.contains(&site.name) {
                return;
            }
            for ((c, sites), report) in group.iter().zip(&mut open).zip(&mut *reports) {
                if let std::collections::btree_map::Entry::Vacant(slot) = sites.entry(site.line) {
                    match site.classify(c, lang, path) {
                        MentionStatus::Accounted => {}
                        MentionStatus::SetAside => report.set_aside_count += 1,
                        MentionStatus::Open(reason) => {
                            slot.insert(reason);
                        }
                    }
                }
            }
        });
        for (sites, report) in open.into_iter().zip(reports) {
            for (line, reason) in sites {
                report.open(line, reason);
            }
        }
    }
}

pub(in crate::engine) fn valid(bytes: &[u8], len: usize, lines: usize) -> bool {
    if matches!(bytes, [] | [ERROR] | [MACRO] | [SFC]) {
        return true;
    }
    let Some(file) = File::open(bytes) else {
        return false;
    };
    let mut strings = Reader(file.pool);
    while !strings.0.is_empty() {
        if strings
            .slice()
            .and_then(|b| std::str::from_utf8(b).ok())
            .is_none()
        {
            return false;
        }
    }
    let mut valid = file.symbols <= MAX_PARSE_BYTES;
    let sigs = file.signatures(AstLang::Rust, |_, _, end, _| {
        valid &= end <= lines.saturating_add(1)
    });
    let sites = file.visit(|site| {
        valid &= site
            .byte
            .checked_add(site.name.len())
            .is_some_and(|end| end <= len)
            && site.line <= lines
            && site.argc.is_none_or(|n| n <= len);
    });
    valid && sigs.is_some() && sites.is_some()
}

#[cfg(test)]
#[path = "facts_tests.rs"]
mod tests;

struct Site<'a> {
    name: &'a str,
    line: usize,
    byte: usize,
    flags: u32,
    qualifier: Option<&'a str>,
    argc: Option<usize>,
}

impl Site<'_> {
    fn classify(&self, c: &Census<'_>, lang: AstLang, path: &str) -> MentionStatus {
        let flags = self.flags;
        if flags & (IMPORT | DEF) != 0
            || (flags & LOCAL != 0 && c.symbol.kind == SymbolKind::Function)
            || (path == c.path && (c.symbol.start_line..=c.symbol.end_line).contains(&self.line))
        {
            return MentionStatus::Accounted;
        }
        let access = match flags & 3 {
            MEMBER => Access::Member(None),
            PATH => Access::Path(None),
            _ => Access::Bare,
        };
        let facts = CallFacts {
            rewrites: flags & REWRITE != 0,
            shadow: flags & SHADOW != 0,
            bare_impossible: flags & BARE_IMPOSSIBLE != 0,
            argc: self.argc,
        };
        let receiver = self
            .qualifier
            .and_then(|q| c.resolve_receiver(path, q, self.line));
        let call = flags & CALL != 0;
        c.classify_access(
            path,
            self.line,
            &access,
            receiver.as_deref(),
            call,
            flags & TYPE != 0,
            || {
                facts.rejects(
                    lang,
                    &access,
                    call,
                    c.target_sig.get_or_init(|| c.sig_slot.wait()),
                    c.symbol.kind,
                )
            },
        )
    }
}
