//! Compact per-file flat UTF-8 arena for [`AstFileAnalysis`].
//!
//! During cold walks, lowering each parsed file into a single deduplicated `Box<str>` buffer with `u32`
//! `(offset, len)` spans and POD record slices replaces dozens to hundreds of small `String`/`Option<String>`
//! heap allocations per file with at most four contiguous allocations (zero for empty files).

use std::collections::HashMap;

use super::ast::{AstFileAnalysis, ImportEntry, IndexedSymbol, RefSite};
use super::symbols::{SymbolDef, SymbolKind};

/// A UTF-8 byte span inside a [`CompactAstAnalysis`] arena.
///
/// `offset == u32::MAX` is the sentinel for `None`, keeping `Some("")` (`offset: 0, len: 0`) distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrSpan {
    pub offset: u32,
    pub len: u32,
}

impl StrSpan {
    /// Sentinel representing an absent optional string.
    pub const NONE: Self = Self { offset: u32::MAX, len: 0 };

    #[inline]
    pub const fn is_none(self) -> bool {
        self.offset == u32::MAX
    }
}

impl Default for StrSpan {
    fn default() -> Self {
        Self::NONE
    }
}

/// Compact POD symbol record backed by [`CompactAstAnalysis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaSymbol {
    pub name: StrSpan,
    pub container: StrSpan,
    pub kind: SymbolKind,
    pub is_test: bool,
    pub start_line: usize,
    pub end_line: usize,
}

/// Compact POD import record backed by [`CompactAstAnalysis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaImport {
    pub local_name: StrSpan,
    pub imported_name: StrSpan,
    pub module_path: StrSpan,
    pub line: usize,
    pub is_reexport: bool,
}

const REF_FLAG_IS_CALL: u8 = 1;
const REF_FLAG_IS_IN_TEST: u8 = 1 << 1;
const REF_FLAG_IS_IMPLEMENTS: u8 = 1 << 2;
const NO_ENCLOSING_SYMBOL: u32 = u32::MAX;

/// Compact POD reference site backed by [`CompactAstAnalysis`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaRef {
    pub target_name: StrSpan,
    pub receiver: StrSpan,
    pub enclosing_symbol: u32,
    pub line: usize,
    pub flags: u8,
}

impl ArenaRef {
    #[inline]
    pub const fn is_call(self) -> bool {
        self.flags & REF_FLAG_IS_CALL != 0
    }

    #[inline]
    pub const fn is_in_test(self) -> bool {
        self.flags & REF_FLAG_IS_IN_TEST != 0
    }

    #[inline]
    pub const fn is_implements(self) -> bool {
        self.flags & REF_FLAG_IS_IMPLEMENTS != 0
    }

    #[inline]
    pub const fn enclosing(self) -> Option<usize> {
        if self.enclosing_symbol == NO_ENCLOSING_SYMBOL {
            None
        } else {
            Some(self.enclosing_symbol as usize)
        }
    }
}

/// Flat arena-backed equivalent of [`AstFileAnalysis`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactAstAnalysis {
    bytes: Box<str>,
    pub symbols: Box<[ArenaSymbol]>,
    pub imports: Box<[ArenaImport]>,
    pub refs: Box<[ArenaRef]>,
    pub mentions: Box<[u8]>,
}

impl CompactAstAnalysis {
    /// Lower an [`AstFileAnalysis`] into a compact deduplicated arena with exact roundtrip fidelity.
    pub fn from_analysis(analysis: &AstFileAnalysis) -> Self {
        if analysis.symbols.is_empty() && analysis.imports.is_empty() && analysis.refs.is_empty() && analysis.mentions.is_empty() {
            return Self::default();
        }
        let mut builder = CompactAstBuilder::with_capacity(
            analysis.symbols.len(),
            analysis.imports.len(),
            analysis.refs.len(),
        );
        for sym in &analysis.symbols {
            builder.push_symbol(
                &sym.def.name,
                sym.def.kind,
                sym.def.start_line,
                sym.def.end_line,
                sym.container.as_deref(),
                sym.is_test,
            );
        }
        for imp in &analysis.imports {
            builder.push_import(
                &imp.local_name,
                &imp.imported_name,
                &imp.module_path,
                imp.is_reexport,
                imp.line,
            );
        }
        for site in &analysis.refs {
            builder.push_ref(
                &site.target_name,
                site.receiver.as_deref(),
                site.enclosing_symbol,
                site.line,
                site.is_call,
                site.is_in_test,
                site.is_implements,
            );
        }
        let mut compact = builder.finish();
        compact.mentions = analysis.mentions.clone().into_boxed_slice();
        compact
    }

    /// Reconstruct an owned [`AstFileAnalysis`] for callers requiring the legacy representation.
    pub fn to_analysis(&self) -> AstFileAnalysis {
        let symbols = self
            .symbols
            .iter()
            .map(|sym| IndexedSymbol {
                def: SymbolDef {
                    name: self.str(sym.name).to_owned(),
                    kind: sym.kind,
                    start_line: sym.start_line,
                    end_line: sym.end_line,
                },
                container: self.opt_str(sym.container).map(str::to_owned),
                is_test: sym.is_test,
            })
            .collect();
        let imports = self
            .imports
            .iter()
            .map(|imp| ImportEntry {
                local_name: self.str(imp.local_name).to_owned(),
                imported_name: self.str(imp.imported_name).to_owned(),
                module_path: self.str(imp.module_path).to_owned(),
                is_reexport: imp.is_reexport,
                line: imp.line,
            })
            .collect();
        let refs = self
            .refs
            .iter()
            .map(|site| RefSite {
                target_name: self.str(site.target_name).to_owned(),
                receiver: self.opt_str(site.receiver).map(str::to_owned),
                enclosing_symbol: site.enclosing(),
                line: site.line,
                is_call: site.is_call(),
                is_in_test: site.is_in_test(),
                is_implements: site.is_implements(),
            })
            .collect();
        AstFileAnalysis { symbols, imports, refs, mentions: self.mentions.to_vec() }
    }

    /// Borrow the UTF-8 slice for `span`, returning `""` if out of bounds or [`StrSpan::NONE`].
    #[inline]
    pub fn str(&self, span: StrSpan) -> &str {
        self.opt_str(span).unwrap_or("")
    }

    /// Borrow the optional UTF-8 slice for `span`.
    #[inline]
    pub fn opt_str(&self, span: StrSpan) -> Option<&str> {
        if span.is_none() {
            return None;
        }
        let start = span.offset as usize;
        let end = start.checked_add(span.len as usize)?;
        self.bytes.get(start..end)
    }

    /// True when the file yielded no symbols, imports, or references.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty() && self.imports.is_empty() && self.refs.is_empty()
    }

    /// Total owned heap payload bytes held by the flat arena and record slices.
    pub fn estimated_heap_bytes(&self) -> usize {
        self.bytes
            .len()
            .saturating_add(std::mem::size_of_val(&*self.symbols))
            .saturating_add(std::mem::size_of_val(&*self.imports))
            .saturating_add(self.mentions.len())
            .saturating_add(std::mem::size_of_val(&*self.refs))
    }

    /// Total UTF-8 arena bytes held after per-file string deduplication.
    pub fn arena_bytes_len(&self) -> usize {
        self.bytes.len()
    }
}

/// Streaming builder that interns strings straight into a flat UTF-8 buffer with zero per-string `String` allocations.
pub struct CompactAstBuilder {
    bytes: String,
    buckets: HashMap<u64, Vec<StrSpan>>,
    symbols: Vec<ArenaSymbol>,
    imports: Vec<ArenaImport>,
    refs: Vec<ArenaRef>,
}

impl CompactAstBuilder {
    pub fn with_capacity(symbols: usize, imports: usize, refs: usize) -> Self {
        let est_strings = (symbols + imports + refs).min(4096);
        Self {
            bytes: String::with_capacity(est_strings.saturating_mul(8)),
            buckets: HashMap::with_capacity(est_strings.min(512)),
            symbols: Vec::with_capacity(symbols),
            imports: Vec::with_capacity(imports),
            refs: Vec::with_capacity(refs),
        }
    }

    /// Intern `text` into the flat arena, returning its [`StrSpan`], or `None` if the arena would exceed `u32::MAX - 1`.
    pub fn intern(&mut self, text: &str) -> Option<StrSpan> {
        if text.is_empty() {
            return Some(StrSpan { offset: 0, len: 0 });
        }
        let hash = fnv1a_64(text.as_bytes());
        if let Some(spans) = self.buckets.get(&hash) {
            for &span in spans {
                let start = span.offset as usize;
                let end = start + span.len as usize;
                if self.bytes.get(start..end) == Some(text) {
                    return Some(span);
                }
            }
        }
        let offset = u32::try_from(self.bytes.len()).ok()?;
        if offset == u32::MAX {
            return None;
        }
        let len = u32::try_from(text.len()).ok()?;
        self.bytes.push_str(text);
        let span = StrSpan { offset, len };
        self.buckets.entry(hash).or_default().push(span);
        Some(span)
    }

    /// Append a symbol record, returning `false` only if arena offsets overflow `u32`.
    pub fn push_symbol(
        &mut self,
        name: &str,
        kind: SymbolKind,
        start_line: usize,
        end_line: usize,
        container: Option<&str>,
        is_test: bool,
    ) -> bool {
        let Some(name) = self.intern(name) else { return false };
        let container = match container {
            Some(c) => match self.intern(c) {
                Some(span) => span,
                None => return false,
            },
            None => StrSpan::NONE,
        };
        self.symbols.push(ArenaSymbol {
            name,
            container,
            kind,
            is_test,
            start_line,
            end_line,
        });
        true
    }

    /// Append an import record, returning `false` only if arena offsets overflow `u32`.
    pub fn push_import(
        &mut self,
        local_name: &str,
        imported_name: &str,
        module_path: &str,
        is_reexport: bool,
        line: usize,
    ) -> bool {
        let (Some(local_name), Some(imported_name), Some(module_path)) = (
            self.intern(local_name),
            self.intern(imported_name),
            self.intern(module_path),
        ) else {
            return false;
        };
        self.imports.push(ArenaImport {
            local_name,
            imported_name,
            module_path,
            line,
            is_reexport,
        });
        true
    }

    /// Append a reference site record, returning `false` only if arena offsets overflow `u32`.
    #[allow(clippy::too_many_arguments)]
    pub fn push_ref(
        &mut self,
        target_name: &str,
        receiver: Option<&str>,
        enclosing_symbol: Option<usize>,
        line: usize,
        is_call: bool,
        is_in_test: bool,
        is_implements: bool,
    ) -> bool {
        let Some(target_name) = self.intern(target_name) else { return false };
        let receiver = match receiver {
            Some(r) => match self.intern(r) {
                Some(span) => span,
                None => return false,
            },
            None => StrSpan::NONE,
        };
        let enclosing_symbol = enclosing_symbol
            .and_then(|idx| u32::try_from(idx).ok())
            .filter(|&idx| idx != NO_ENCLOSING_SYMBOL)
            .unwrap_or(NO_ENCLOSING_SYMBOL);
        let flags = (u8::from(is_call) * REF_FLAG_IS_CALL)
            | (u8::from(is_in_test) * REF_FLAG_IS_IN_TEST)
            | (u8::from(is_implements) * REF_FLAG_IS_IMPLEMENTS);
        self.refs.push(ArenaRef {
            target_name,
            receiver,
            enclosing_symbol,
            line,
            flags,
        });
        true
    }

    /// Finalize into a shrink-fitted [`CompactAstAnalysis`], dropping the temporary intern table.
    pub fn finish(self) -> CompactAstAnalysis {
        if self.symbols.is_empty() && self.imports.is_empty() && self.refs.is_empty() {
            return CompactAstAnalysis::default();
        }
        CompactAstAnalysis {
            bytes: self.bytes.into_boxed_str(),
            symbols: self.symbols.into_boxed_slice(),
            imports: self.imports.into_boxed_slice(),
            refs: self.refs.into_boxed_slice(),
            mentions: Box::default(),
        }
    }
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3u64);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_heap_bytes(analysis: &AstFileAnalysis) -> usize {
        let mut bytes = analysis.symbols.capacity() * std::mem::size_of::<IndexedSymbol>()
            + analysis.imports.capacity() * std::mem::size_of::<ImportEntry>()
            + analysis.refs.capacity() * std::mem::size_of::<RefSite>();
        for s in &analysis.symbols {
            bytes += s.def.name.capacity();
            if let Some(c) = &s.container {
                bytes += c.capacity();
            }
        }
        for i in &analysis.imports {
            bytes += i.local_name.capacity() + i.imported_name.capacity() + i.module_path.capacity();
        }
        for r in &analysis.refs {
            bytes += r.target_name.capacity();
            if let Some(recv) = &r.receiver {
                bytes += recv.capacity();
            }
        }
        bytes
    }

    #[test]
    fn roundtrips_exact_semantics_including_empty_strings_and_none_sentinels() {
        let analysis = AstFileAnalysis {
            mentions: Vec::new(),
            symbols: vec![
                IndexedSymbol {
                    def: SymbolDef { name: "Handler".into(), kind: SymbolKind::Struct, start_line: 1, end_line: 40 },
                    container: None,
                    is_test: false,
                },
                IndexedSymbol {
                    def: SymbolDef { name: "handle".into(), kind: SymbolKind::Function, start_line: 5, end_line: 20 },
                    container: Some("Handler".into()),
                    is_test: false,
                },
                IndexedSymbol {
                    def: SymbolDef { name: String::new(), kind: SymbolKind::Const, start_line: 21, end_line: 21 },
                    container: Some(String::new()),
                    is_test: true,
                },
            ],
            imports: vec![ImportEntry {
                local_name: "HashMap".into(),
                imported_name: "HashMap".into(),
                module_path: "std::collections".into(),
                is_reexport: true,
                line: 2,
            }],
            refs: vec![
                RefSite {
                    target_name: "handle".into(),
                    receiver: Some("Handler".into()),
                    enclosing_symbol: Some(1),
                    line: 12,
                    is_call: true,
                    is_in_test: false,
                    is_implements: false,
                },
                RefSite {
                    target_name: "Trait".into(),
                    receiver: Some(String::new()),
                    enclosing_symbol: None,
                    line: 30,
                    is_call: false,
                    is_in_test: true,
                    is_implements: true,
                },
            ],
        };
        let compact = CompactAstAnalysis::from_analysis(&analysis);
        assert_eq!(compact.to_analysis(), analysis);
        assert_eq!(compact.opt_str(compact.symbols[0].container), None);
        assert_eq!(compact.opt_str(compact.symbols[2].container), Some(""));
        assert_eq!(compact.opt_str(compact.refs[1].receiver), Some(""));
        assert!(compact.refs[0].is_call() && !compact.refs[0].is_in_test() && !compact.refs[0].is_implements());
        assert!(!compact.refs[1].is_call() && compact.refs[1].is_in_test() && compact.refs[1].is_implements());
    }

    #[test]
    fn arena_deduplicates_strings_and_cuts_heap_footprint() {
        let mut analysis = AstFileAnalysis::default();
        analysis.symbols.push(IndexedSymbol {
            def: SymbolDef { name: "ServiceController".into(), kind: SymbolKind::Struct, start_line: 1, end_line: 200 },
            container: None,
            is_test: false,
        });
        for i in 0..80 {
            analysis.symbols.push(IndexedSymbol {
                def: SymbolDef { name: format!("method_{i}"), kind: SymbolKind::Function, start_line: i + 2, end_line: i + 5 },
                container: Some("ServiceController".into()),
                is_test: false,
            });
            analysis.refs.push(RefSite {
                target_name: "execute_request".into(),
                receiver: Some("ServiceController".into()),
                enclosing_symbol: Some(i + 1),
                line: i + 3,
                is_call: true,
                is_in_test: false,
                is_implements: false,
            });
        }
        let compact = CompactAstAnalysis::from_analysis(&analysis);
        assert_eq!(compact.to_analysis(), analysis);
        let legacy = legacy_heap_bytes(&analysis);
        let arena = compact.estimated_heap_bytes();
        assert!(arena * 2 < legacy, "expected >2x smaller arena ({arena}) vs legacy ({legacy})");
    }

    #[test]
    fn empty_analysis_allocates_nothing() {
        let compact = CompactAstAnalysis::from_analysis(&AstFileAnalysis::default());
        assert!(compact.is_empty());
        assert_eq!(compact.estimated_heap_bytes(), 0);
        assert_eq!(compact.arena_bytes_len(), 0);
    }

    #[test]
    fn out_of_bounds_span_returns_none_safely() {
        let compact = CompactAstAnalysis::default();
        assert_eq!(compact.opt_str(StrSpan { offset: 100, len: 5 }), None);
        assert_eq!(compact.str(StrSpan { offset: u32::MAX - 2, len: 10 }), "");
        assert_eq!(compact.opt_str(StrSpan::NONE), None);
    }
}