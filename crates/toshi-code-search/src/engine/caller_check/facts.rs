//! Sites use local name ordinals. Parse blobs carry UTF-8 names; shards
//! sort the local pool and store deltas of one-based dictionary IDs.
mod shared;
mod tags;
pub(in crate::engine) use shared::Dictionary;
use crate::engine::shard::ImmutableShard;
use super::super::shard::{push_varint, read_varint};
use super::*;
use set_aside::CallFacts;

pub(in crate::engine) fn bloom_mask(id: u32) -> u64 {
    let hash = id.wrapping_mul(0x9e37_79b9);
    (1 << (hash >> 26)) | (1 << ((hash >> 13) & 63))
}

const CLEAN: u8 = 1;
/// No matching pool member; retain a forced file for its import metadata only.
pub(super) const EMPTY: &[u8] = &[CLEAN, 0, 0];
const ERROR: u8 = 2;
pub(in crate::engine) const SFC: u8 = 8;

const MEMBER: u32 = 1;
const PATH: u32 = 2;
const CALL: u32 = 4;
const TYPE: u32 = 8;
const LOCAL: u32 = 16;
const QUALIFIED: u32 = 32;
const ARGS: u32 = 64;
const SHADOW: u32 = 128;
const REWRITE: u32 = 256;
const BARE_IMPOSSIBLE: u32 = 512;
const IN_MACRO: u32 = 1024;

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
        let id = self.ids.len() as u32;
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
) -> Vec<u8> {
    if tree.root_node().has_error() {
        return vec![ERROR];
    }
    let mut pool = Pool::default();
    let mut sigs = Vec::new();
    let mut sites = Vec::new();
    let mut scopes = set_aside::scope::Scopes::default();
    struct Ancestor<'t> {
        node: Node<'t>,
        scope: set_aside::scope::Frame,
        visible: bool,
        rewritten: bool,
        import: bool,
        in_macro: bool,
        name_id: Option<usize>,
        implicit_name: Option<String>,
    }
    let mut stack: Vec<Ancestor<'_>> = Vec::new();
    let mut cursor = tree.walk();
    let mut writer = tags::Sites::default();
    'walk: loop {
        let node = cursor.node();
        let kind = node.kind();
        let outer = stack.last();
        let in_macro = outer.is_some_and(|a| a.in_macro);
        let parent = outer.map(|a| a.node);
        let scope = scopes.enter(
            ctx,
            node,
            parent,
            outer.map(|a| a.scope).unwrap_or_default(),
        );
        let visible = outer.is_none_or(|a| a.visible);
        let import = outer.is_some_and(|a| a.import);
        let rewritten =
            outer.is_some_and(|a| a.rewritten) || set_aside::scope::rewrites_children(ctx, node);
        let line = start_line(node);
        let parent = parent.map_or("", |n| n.kind());
        let mut name_id = None;
        let mut implicit_name = None;
        if let Some(def) = ast_langs::definition(ctx, node, parent) {
            if def.kind == SymbolKind::Function {
                push_varint(&mut sigs, pool.id(&def.name));
                put(&mut sigs, line);
                put(&mut sigs, node.end_position().row + 1 - line);
                if rewritten {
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
            name_id = def.name_id;
            if name_id.is_none() {
                implicit_name = Some(def.name);
            }
        }
        let visible =
            (visible || INTERPOLATION_KINDS.contains(&kind)) && !ast_langs::is_opaque(kind);
        if visible && !import && NAME_KINDS.contains(&kind)
            && !stack.iter().rev().take(3).any(|a| a.name_id == Some(node.id()))
            && outer.and_then(|a| a.implicit_name.as_deref()) != Some(ctx.text(node))
        {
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
            if scopes.local(ctx, node) {
                flags |= LOCAL;
            }
            let facts = if in_macro {
                // In token trees CALL means a reported token call, and the two
                // access bits select the signature-dependent transcriber rule.
                flags &= !(CALL | MEMBER | PATH);
                flags |= IN_MACRO | set_aside::macro_rule(ctx, node) as u32;
                if is_token_call(node) { flags |= CALL; }
                CallFacts::default()
            } else if rewritten {
                CallFacts::rewritten()
            } else {
                scopes.facts(ctx, node, expr, &access, call, scope)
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
            if qualifier.is_some() {
                flags |= QUALIFIED;
            }
            if facts.argc.is_some() {
                flags |= ARGS;
            }
            writer.write(&mut sites, Site {
                name: pool.id(ctx.text(node)), line, flags,
                qualifier: qualifier.map(|q| pool.id(&q)),
                argc: facts.argc,
            });
        }
        stack.push(Ancestor {
            node,
            scope,
            visible,
            rewritten,
            in_macro: in_macro || MACRO_KINDS.contains(&kind),
            import: import || IMPORT_KINDS.contains(&kind),
            name_id,
            implicit_name,
        });
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            let finished = stack.pop().unwrap();
            scopes.leave(
                ctx,
                finished.node,
                stack.last().map(|a| a.node),
                finished.scope,
            );
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    let mut out = Vec::with_capacity(16 + pool.bytes.len() + sigs.len() + sites.len());
    out.push(CLEAN);
    put(&mut out, pool.bytes.len());
    out.extend(pool.bytes);
    put(&mut out, sigs.len());
    out.extend(sigs);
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

    #[cfg(test)]
    fn resolve(pool: &'a [u8], id: u32) -> Option<&'a str> {
        let mut r = Reader(pool);
        for _ in 0..id { r.slice()?; }
        std::str::from_utf8(r.slice()?).ok()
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
}

impl<'a> File<'a> {
    pub(super) fn open(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader(bytes.strip_prefix(&[CLEAN])?);
        let pool = r.slice()?;
        let signatures = Reader(r.slice()?);
        Some(Self {
            pool,
            signatures,
            sites: r,
        })
    }

    pub(super) fn contains_any(self, ids: &[u32]) -> bool {
        self.members().any(|id| ids.contains(&id))
    }

    fn members(self) -> impl Iterator<Item = u32> + 'a {
        let mut reader = Reader(self.pool);
        let mut id = 0u32;
        std::iter::from_fn(move || {
            id = id.checked_add(reader.word()? as u32)?;
            Some(id)
        })
    }

    fn signatures(
        self,
        lang: AstLang,
        mut visit: impl FnMut(u32, usize, usize, [TargetSig; 2]),
    ) -> Option<()> {
        let mut r = self.signatures;
        while !r.0.is_empty() {
            let name = r.word()? as u32;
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
        target: u32,
        container: Option<&str>,
    ) -> TargetSig {
        let Some(target) = self.members().position(|id| id == target) else {
            return TargetSig::default();
        };
        let mut found = None;
        self.signatures(lang, |name, line, end, sigs| {
            if name as usize == target && line == symbol.start_line && end == symbol.end_line {
                found = Some(if found.is_none() {
                    sigs[usize::from(container.is_some())]
                } else {
                    TargetSig::default()
                });
            }
        });
        found.unwrap_or_default()
    }

    fn visit(self, visit: impl FnMut(Site)) -> Option<()> {
        self.visit_ids(|_| true, visit)
    }

    fn visit_targets(self, ids: &[u32], visit: impl FnMut(Site)) -> Option<()> {
        match ids {
            [] => Some(()),
            [only] => self.visit_ids(|id| id == *only, visit),
            _ => self.visit_ids(|id| ids.contains(&id), visit),
        }
    }

    fn visit_ids(
        self,
        matches: impl Fn(u32) -> bool,
        mut visit: impl FnMut(Site),
    ) -> Option<()> {
        let mut r = self.sites;
        let mut sites = tags::Sites::default();
        while !r.0.is_empty() {
            let site = sites.read(&mut r)?;
            if matches(site.name) { visit(site); }
        }
        Some(())
    }

    pub(super) fn scan(
        self,
        lang: AstLang,
        path: &str,
        targets: &[u32],
        shard: &ImmutableShard,
        group: &[Census<'_>],
        reports: &mut [FileScan],
    ) {
        let mut open = None;
        let mut locals = Vec::new();
        let mut members = Vec::new();
        for id in self.members() {
            if targets.contains(&id) { locals.push(members.len() as u32); }
            members.push(id);
        }
        self.visit_targets(&locals, |mut site| {
            site.qualifier = site.qualifier.map(|q| members[q as usize]);
            let open = open.get_or_insert_with(|| vec![BTreeMap::new(); group.len()]);
            for ((c, sites), report) in group.iter().zip(open).zip(&mut *reports) {
                if let std::collections::btree_map::Entry::Vacant(slot) = sites.entry(site.line) {
                    match site.classify(c, lang, path, shard) {
                        MentionStatus::Accounted => {}
                        MentionStatus::SetAside => report.set_aside_count += 1,
                        MentionStatus::Open(reason) => {
                            slot.insert(reason);
                        }
                    }
                }
            }
        });
        let Some(open) = open else { return };
        for (sites, report) in open.into_iter().zip(reports) {
            for (line, reason) in sites {
                report.open(line, reason);
            }
        }
    }
}

pub(in crate::engine) fn valid(bytes: &[u8], len: usize, lines: usize, names: usize) -> bool {
    if matches!(bytes, [] | [ERROR] | [SFC]) { return true; }
    let Some(file) = File::open(bytes) else { return false; };
    let mut ids = Reader(file.pool);
    let mut last = 0usize;
    let mut count = 0u32;
    while !ids.0.is_empty() {
        let Some(delta) = ids.word() else { return false };
        if delta == 0 || delta > names - last { return false; }
        last += delta;
        count += 1;
    }
    let has = |id| id < count;
    let mut valid = count as usize <= len;
    let sigs = file.signatures(AstLang::Rust, |id, _, end, _| {
        valid &= has(id) && end <= lines.saturating_add(1)
    });
    let sites = file.visit(|site| {
        valid &= has(site.name) && site.qualifier.is_none_or(has)
            && site.line <= lines && site.argc.is_none_or(|n| n <= len);
    });
    valid && sigs.is_some() && sites.is_some()
}

/// Restore a shard's sorted member ids to the inline string pool used by
/// live documents. Sites and signatures already index that pool by ordinal.
pub(in crate::engine) fn inline_mentions(bytes: &[u8], shard: &ImmutableShard) -> Option<Box<[u8]>> {
    if matches!(bytes, [] | [ERROR] | [SFC]) {
        return Some(bytes.into());
    }
    let file = File::open(bytes)?;
    let mut pool = Vec::new();
    for id in file.members() {
        let name = shard.mention_name(id)?;
        put(&mut pool, name.len());
        pool.extend_from_slice(name.as_bytes());
    }
    let mut out = vec![CLEAN];
    put(&mut out, pool.len());
    out.extend_from_slice(&pool);
    put(&mut out, file.signatures.0.len());
    out.extend_from_slice(file.signatures.0);
    out.extend_from_slice(file.sites.0);
    Some(out.into_boxed_slice())
}

#[cfg(test)]
#[path = "facts_tests.rs"]
mod tests;

struct Site {
    name: u32,
    line: usize,
    flags: u32,
    qualifier: Option<u32>,
    argc: Option<usize>,
}

impl Site {
    fn classify(&self, c: &Census<'_>, lang: AstLang, path: &str, shard: &ImmutableShard) -> MentionStatus {
        let flags = self.flags;
        if (flags & LOCAL != 0 && c.symbol.kind == SymbolKind::Function)
            || (path == c.path && (c.symbol.start_line..=c.symbol.end_line).contains(&self.line))
        {
            return MentionStatus::Accounted;
        }
        if flags & IN_MACRO != 0 {
            if flags & CALL != 0 && c.reported.contains(&(path, self.line)) {
                return MentionStatus::Accounted;
            }
            use set_aside::MacroRule;
            let rule = [MacroRule::None, MacroRule::Always, MacroRule::Known, MacroRule::Free][(flags & 3) as usize];
            if rule.rejects(c.target_sig.get_or_init(|| c.sig_slot.wait())) {
                return MentionStatus::SetAside;
            }
            return MentionStatus::Open(FrontierReason::MacroOrUnparsed);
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
            .and_then(|q| c.resolve_receiver(path, &shard.mention_name(q)?, self.line));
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
