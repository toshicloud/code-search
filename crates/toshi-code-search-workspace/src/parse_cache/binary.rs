use super::*;

const MAX_BINARY_BYTES: usize = 4 * 1024 * 1024;
const MAX_BINARY_ITEMS: usize = 262_144;

impl ParsedFileBlob {
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PARSED_BLOB_BINARY_MAGIC);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        put_uint(&mut out, self.analysis.symbols.len());
        for sym in &self.analysis.symbols {
            put_str(&mut out, &sym.def.name);
            out.push(kind_tag(sym.def.kind));
            put_uint(&mut out, sym.def.start_line);
            put_uint(&mut out, sym.def.end_line);
            out.push(u8::from(sym.is_test) | (u8::from(sym.container.is_some()) << 1));
            if let Some(container) = &sym.container {
                put_str(&mut out, container);
            }
        }
        put_uint(&mut out, self.analysis.imports.len());
        for import in &self.analysis.imports {
            put_str(&mut out, &import.local_name);
            put_str(&mut out, &import.imported_name);
            put_str(&mut out, &import.module_path);
            out.push(u8::from(import.is_reexport));
            put_uint(&mut out, import.line);
        }
        put_uint(&mut out, self.analysis.refs.len());
        for site in &self.analysis.refs {
            put_str(&mut out, &site.target_name);
            out.push(
                u8::from(site.is_call)
                    | (u8::from(site.is_in_test) << 1)
                    | (u8::from(site.receiver.is_some()) << 2)
                    | (u8::from(site.enclosing_symbol.is_some()) << 3)
                    | (u8::from(site.is_implements) << 4),
            );
            if let Some(receiver) = &site.receiver {
                put_str(&mut out, receiver);
            }
            if let Some(index) = site.enclosing_symbol {
                put_uint(&mut out, index);
            }
            put_uint(&mut out, site.line);
        }
        if self.schema_version >= 6 {
            put_uint(&mut out, self.analysis.mentions.len());
            out.extend_from_slice(&self.analysis.mentions);
        }
        out
    }

    /// Decode one complete frame. The store checks the schema against the requested key.
    pub fn decode_binary(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BINARY_BYTES {
            return None;
        }
        let (version, rest) = bytes
            .strip_prefix(PARSED_BLOB_BINARY_MAGIC)?
            .split_first_chunk()?;
        let schema_version = u32::from_le_bytes(*version);
        let mut input = BlobReader(rest);
        let symbols = input.items(5, |r| {
            let def = SymbolDef {
                name: r.string()?,
                kind: *SYMBOL_KINDS.get(usize::from(r.byte()?))?,
                start_line: r.uint()?,
                end_line: r.uint()?,
            };
            let flags = r.flags(0b11)?;
            let container = if flags & 2 != 0 {
                Some(r.string()?)
            } else {
                None
            };
            Some(IndexedSymbol {
                def,
                container,
                is_test: flags & 1 != 0,
            })
        })?;
        let imports = input.items(5, |r| {
            Some(ImportEntry {
                local_name: r.string()?,
                imported_name: r.string()?,
                module_path: r.string()?,
                is_reexport: r.flags(1)? != 0,
                line: r.uint()?,
            })
        })?;
        let refs = input.items(3, |r| {
            let target_name = r.string()?;
            let flags = r.flags(0b1_1111)?;
            Some(RefSite {
                target_name,
                is_call: flags & 1 != 0,
                is_in_test: flags & 2 != 0,
                is_implements: flags & 16 != 0,
                receiver: if flags & 4 != 0 {
                    Some(r.string()?)
                } else {
                    None
                },
                enclosing_symbol: if flags & 8 != 0 {
                    Some(r.uint()?)
                } else {
                    None
                },
                line: r.uint()?,
            })
        })?;
        let mentions = input.mentions(schema_version)?;
        input.0.is_empty().then_some(Self {
            schema_version,
            analysis: AstFileAnalysis {
                symbols,
                imports,
                refs,
                mentions,
            },
        })
    }

    /// Decode a TPB1 frame directly into a flat arena with zero per-item `String` allocations.
    pub fn decode_binary_compact(bytes: &[u8]) -> Option<(u32, CompactAstAnalysis)> {
        if bytes.len() > MAX_BINARY_BYTES {
            return None;
        }
        let (version, rest) = bytes
            .strip_prefix(PARSED_BLOB_BINARY_MAGIC)?
            .split_first_chunk()?;
        let schema_version = u32::from_le_bytes(*version);
        let mut input = BlobReader(rest);
        let sym_count = input.count(5)?;
        let mut builder = CompactAstBuilder::with_capacity(sym_count, 0, 0);
        for _ in 0..sym_count {
            let name = input.str_ref()?;
            let kind = *SYMBOL_KINDS.get(usize::from(input.byte()?))?;
            let start_line = input.uint()?;
            let end_line = input.uint()?;
            let flags = input.flags(0b11)?;
            let container = if flags & 2 != 0 {
                Some(input.str_ref()?)
            } else {
                None
            };
            if !builder.push_symbol(name, kind, start_line, end_line, container, flags & 1 != 0) {
                return None;
            }
        }
        let imp_count = input.count(5)?;
        for _ in 0..imp_count {
            let local_name = input.str_ref()?;
            let imported_name = input.str_ref()?;
            let module_path = input.str_ref()?;
            let is_reexport = input.flags(1)? != 0;
            let line = input.uint()?;
            if !builder.push_import(local_name, imported_name, module_path, is_reexport, line) {
                return None;
            }
        }
        let ref_count = input.count(3)?;
        for _ in 0..ref_count {
            let target_name = input.str_ref()?;
            let flags = input.flags(0b1_1111)?;
            let receiver = if flags & 4 != 0 {
                Some(input.str_ref()?)
            } else {
                None
            };
            let enclosing_symbol = if flags & 8 != 0 {
                Some(input.uint()?)
            } else {
                None
            };
            let line = input.uint()?;
            if !builder.push_ref(
                target_name,
                receiver,
                enclosing_symbol,
                line,
                flags & 1 != 0,
                flags & 2 != 0,
                flags & 16 != 0,
            ) {
                return None;
            }
        }
        let mut analysis = builder.finish();
        analysis.mentions = input.mentions(schema_version)?.into_boxed_slice();
        input.0.is_empty().then_some((schema_version, analysis))
    }

    /// Read either a TPB1 frame or a legacy JSON parse.
    pub fn decode_any(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(PARSED_BLOB_BINARY_MAGIC) {
            Self::decode_binary(bytes)
        } else {
            serde_json::from_slice(bytes).ok()
        }
    }

    /// Read either a TPB1 frame or a legacy JSON parse directly into a flat arena.
    pub fn decode_any_compact(bytes: &[u8]) -> Option<(u32, CompactAstAnalysis)> {
        if bytes.starts_with(PARSED_BLOB_BINARY_MAGIC) {
            Self::decode_binary_compact(bytes)
        } else {
            let blob: Self = serde_json::from_slice(bytes).ok()?;
            Some((
                blob.schema_version,
                CompactAstAnalysis::from_analysis(&blob.analysis),
            ))
        }
    }
}

// TPB1 tags are fixed independently of the declaration order of SymbolKind.
fn kind_tag(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Function => 0,
        SymbolKind::Struct => 1,
        SymbolKind::Enum => 2,
        SymbolKind::Trait => 3,
        SymbolKind::Impl => 4,
        SymbolKind::Type => 5,
        SymbolKind::Const => 6,
        SymbolKind::Module => 7,
        SymbolKind::Class => 8,
        SymbolKind::Interface => 9,
        SymbolKind::Message => 10,
        SymbolKind::Service => 11,
        SymbolKind::Rpc => 12,
        SymbolKind::Variant => 13,
    }
}

const SYMBOL_KINDS: [SymbolKind; 14] = [
    SymbolKind::Function,
    SymbolKind::Struct,
    SymbolKind::Enum,
    SymbolKind::Trait,
    SymbolKind::Impl,
    SymbolKind::Type,
    SymbolKind::Const,
    SymbolKind::Module,
    SymbolKind::Class,
    SymbolKind::Interface,
    SymbolKind::Message,
    SymbolKind::Service,
    SymbolKind::Rpc,
    SymbolKind::Variant,
];

fn put_uint(out: &mut Vec<u8>, mut n: usize) {
    while n >= 128 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_uint(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

struct BlobReader<'a>(&'a [u8]);

impl<'a> BlobReader<'a> {
    fn mentions(&mut self, version: u32) -> Option<Vec<u8>> {
        if version < 6 {
            return Some(Vec::new());
        }
        let len = self.uint()?;
        let (bytes, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(bytes.to_vec())
    }

    fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(byte)
    }

    fn flags(&mut self, mask: u8) -> Option<u8> {
        let byte = self.byte()?;
        (byte & !mask == 0).then_some(byte)
    }

    fn uint(&mut self) -> Option<usize> {
        let mut n = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            // Only bit 63 remains in the tenth byte. Reject redundant high zero groups too.
            if (shift == 63 && byte > 1) || (shift != 0 && byte == 0) {
                return None;
            }
            n |= u64::from(byte & 0x7f) << shift;
            if byte < 128 {
                return usize::try_from(n).ok();
            }
        }
        None
    }

    fn str_ref(&mut self) -> Option<&'a str> {
        let len = self.uint()?;
        let (bytes, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        std::str::from_utf8(bytes).ok()
    }

    fn string(&mut self) -> Option<String> {
        Some(self.str_ref()?.to_owned())
    }

    fn count(&mut self, min_bytes: usize) -> Option<usize> {
        let count = self.uint()?;
        if count > MAX_BINARY_ITEMS || count > self.0.len() / min_bytes {
            return None;
        }
        Some(count)
    }

    fn items<T>(
        &mut self,
        min_bytes: usize,
        mut read: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let count = self.count(min_bytes)?;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            values.push(read(self)?);
        }
        Some(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ParsedFileBlob {
        let symbols = SYMBOL_KINDS
            .iter()
            .enumerate()
            .map(|(i, &kind)| IndexedSymbol {
                def: SymbolDef {
                    name: format!("名{i}"),
                    kind,
                    start_line: 127,
                    end_line: 16_384,
                },
                container: (i % 2 == 0).then(|| "Outer".into()),
                is_test: i % 3 == 0,
            })
            .collect();
        let imports = vec![ImportEntry {
            local_name: "alias".into(),
            imported_name: "thing".into(),
            module_path: "a".repeat(128),
            is_reexport: true,
            line: 128,
        }];
        let refs = (0..32)
            .map(|bits| RefSite {
                target_name: "alias".into(),
                receiver: (bits & 4 != 0).then(|| "self".into()),
                enclosing_symbol: (bits & 8 != 0).then_some(0),
                is_call: bits & 1 != 0,
                is_in_test: bits & 2 != 0,
                is_implements: bits & 16 != 0,
                line: usize::MAX,
            })
            .collect();
        ParsedFileBlob {
            schema_version: PARSE_SCHEMA_VERSION,
            analysis: AstFileAnalysis {
                symbols,
                imports,
                refs,
                mentions: vec![1],
            },
        }
    }

    #[test]
    fn binary_round_trip_all_kinds_flags_and_legacy_json() {
        let blob = sample();
        let frame = blob.encode_binary();
        assert_eq!(&frame[..4], b"TPB1");
        assert_eq!(&frame[4..8], &PARSE_SCHEMA_VERSION.to_le_bytes());
        assert_eq!(ParsedFileBlob::decode_binary(&frame).as_ref(), Some(&blob));
        assert_eq!(ParsedFileBlob::decode_any(&frame).as_ref(), Some(&blob));
        let json = serde_json::to_vec(&blob).unwrap();
        assert_eq!(ParsedFileBlob::decode_any(&json), Some(blob));
    }

    #[test]
    fn binary_rejects_truncation_corrupt_fields_and_trailing_bytes() {
        let mut frame = sample().encode_binary();
        for end in 0..frame.len() {
            assert!(
                ParsedFileBlob::decode_binary(&frame[..end]).is_none(),
                "{end}"
            );
        }
        frame.push(0);
        assert!(ParsedFileBlob::decode_any(&frame).is_none());
        // One one-byte symbol, no imports or references.
        let mut small = *b"TPB1\x04\0\0\0\x01\x01x\0\x01\x01\0\0\0";
        assert!(ParsedFileBlob::decode_binary(&small).is_some());
        for pos in [0, 10, 11, 14] {
            // magic, UTF-8, kind, flags
            let saved = small[pos];
            small[pos] = 0xff;
            assert!(ParsedFileBlob::decode_binary(&small).is_none());
            small[pos] = saved;
        }
        for last in [0, 2, 0x80] {
            let mut bad = small[..12].to_vec();
            bad.extend([0x80; 9]);
            bad.extend([last, 1, 0, 0, 0]);
            assert!(ParsedFileBlob::decode_binary(&bad).is_none());
        }
    }

    #[test]
    fn binary_bounds_frames_and_vector_counts() {
        let mut bytes = b"TPB1\x04\0\0\0\0\0".to_vec();
        put_uint(&mut bytes, MAX_BINARY_ITEMS + 1);
        bytes.resize(bytes.len() + (MAX_BINARY_ITEMS + 1) * 3, 0);
        assert!(ParsedFileBlob::decode_binary(&bytes).is_none());
        let mut blob = sample();
        blob.analysis.imports[0].module_path = "x".repeat(MAX_BINARY_BYTES);
        assert!(ParsedFileBlob::decode_binary(&blob.encode_binary()).is_none());
    }

    #[test]
    fn clear_memory_reaches_front_and_backing_ram() {
        let backing = Arc::new(BoundedMemoryParseBlobStore::default());
        let store = LayeredParseBlobStore::new(Some(backing.clone()));
        let key = BlobKey::new(AstLang::Rust, "0".repeat(64));
        store.put_blob(&key, &sample().analysis);
        assert_eq!((store.memory().blob_count(), backing.blob_count()), (1, 1));
        store.clear_memory();
        assert_eq!((store.memory().blob_count(), backing.blob_count()), (0, 0));
    }

    #[test]
    fn decode_binary_compact_matches_legacy_decode() {
        let blob = sample();
        let frame = blob.encode_binary();
        let (version, compact) =
            ParsedFileBlob::decode_binary_compact(&frame).expect("compact decode");
        assert_eq!(version, blob.schema_version);
        assert_eq!(compact.to_analysis(), blob.analysis);
        assert!(ParsedFileBlob::decode_binary_compact(&frame[..frame.len() - 1]).is_none());
        let (json_ver, json_compact) =
            ParsedFileBlob::decode_any_compact(&serde_json::to_vec(&blob).unwrap())
                .expect("json compact");
        assert_eq!(json_ver, blob.schema_version);
        assert_eq!(json_compact.to_analysis(), blob.analysis);
    }
}
