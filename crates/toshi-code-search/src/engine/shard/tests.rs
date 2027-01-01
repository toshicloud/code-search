//! `TSHCS001` round trips, from a live index and from hand-made input, and the shapes [`ImmutableShard::open`]
//! refuses.

use std::sync::Arc;

use crate::sha256::sha256_bytes;

use super::super::CodeSearchIndex;
use super::super::ast;
use super::super::graph::SymId;
use super::super::symbols::{SymbolDef, SymbolKind};
use super::*;
use crate::shard_store::ShardBytes;

fn open(bytes: Vec<u8>) -> Option<ImmutableShard> {
    let shared: ShardBytes = Arc::new(bytes);
    ImmutableShard::open(shared)
}

/// Seals `bytes` again after a change, so only the change itself can make open refuse them.
fn reseal(bytes: &mut [u8]) {
    let body = bytes.len() - DIGEST_LEN;
    let digest = sha256_bytes(&bytes[..body]);
    bytes[body..].copy_from_slice(&digest);
}

/// Expose a packed section for structural corruption tests without corrupting the deflate stream.
fn unpack(mut bytes: Vec<u8>, id: u32) -> Vec<u8> {
    let entry = HEADER_FIXED_LEN + SECTIONS.iter().position(|&s| s == id).unwrap() * DIR_ENTRY_LEN;
    if u32_at(&bytes, entry) == Some(id | SEC_FLAG_DEFLATED) {
        let (off, len) = section(&bytes, id | SEC_FLAG_DEFLATED);
        let raw = miniz_oxide::inflate::decompress_to_vec(&bytes[off + 8..off + len]).unwrap();
        let start = (bytes.len() - DIGEST_LEN).next_multiple_of(SECTION_ALIGN);
        bytes.resize(start, 0);
        bytes.extend_from_slice(&raw);
        bytes.resize(bytes.len() + DIGEST_LEN, 0);
        put_u32(&mut bytes, entry, id);
        bytes[entry + 4..entry + 12].copy_from_slice(&(start as u64).to_le_bytes());
        bytes[entry + 12..entry + 20].copy_from_slice(&(raw.len() as u64).to_le_bytes());
        reseal(&mut bytes);
    }
    assert!(open(bytes.clone()).is_some());
    bytes
}

/// The directory's `(offset, len)` of section `id`.
fn section(bytes: &[u8], id: u32) -> (usize, usize) {
    (0..SECTIONS.len())
        .map(|at| HEADER_FIXED_LEN + at * DIR_ENTRY_LEN)
        .find(|&entry| u32_at(bytes, entry) == Some(id))
        .map(|entry| (usize_at(bytes, entry + 4).unwrap(), usize_at(bytes, entry + 12).unwrap()))
        .expect("every section is in the directory")
}

#[test]
fn inflate_bytes_bounded_never_passes_the_declared_length() {
    let text = "pub fn bounded() {}\n".repeat(100);
    let deflated = miniz_oxide::deflate::compress_to_vec(text.as_bytes(), 1);
    assert_eq!(super::super::compress::inflate_bytes_bounded(&deflated, text.len()).as_deref(), Some(text.as_str()));
    for wrong in [text.len() - 1, text.len() + 1, 0] {
        assert_eq!(super::super::compress::inflate_bytes_bounded(&deflated, wrong), None, "declared {wrong}");
    }
    let bomb = miniz_oxide::deflate::compress_to_vec(&vec![b'a'; 4 << 20], 1);
    assert_eq!(super::super::compress::inflate_bytes_bounded(&bomb, 1024), None);
    assert_eq!(super::super::compress::inflate_bytes_bounded(b"not deflate", 11), None);
}

fn sym(name: &str, kind: SymbolKind, start_line: usize, end_line: usize) -> SymbolDef {
    SymbolDef { name: name.to_owned(), kind, start_line, end_line }
}

fn field<'a>(postings: Vec<(u32, &'a [(u32, u32)])>) -> ShardFieldInput<'a> {
    ShardFieldInput { total_tokens: 11, doc_count: 2, postings }
}

fn doc<'a>(doc_id: u32, path: &'a str, content: &'a str) -> ShardDocInput<'a> {
    ShardDocInput {
        doc_id,
        path,
        content: content.as_bytes(),
        raw_len: content.len(),
        content_deflated: false,
        precomputed_trigrams: None,
        sha256: Some(sha256_bytes(content.as_bytes())),
        sha256_ascii: None,
        total_lines: content.lines().count(),
        field_lens: [1, 0, 2, 0, 3],
        is_test_file: false,
        body_truncated: false,
        class: Default::default(),
        fallback_symbols: &[],
        fallback_symbol_is_test: &[],
    }
}

/// Three docs given out of path order under sparse live ids, one inline and two multi-doc postings.
fn sample() -> Vec<u8> {
    sample_with(ShardGraphInput::default())
}

/// [`sample`] holding `graph`.
fn sample_with(graph: ShardGraphInput<'static>) -> Vec<u8> {
    write_shard(&sample_input(graph)).expect("the sample is a valid shard")
}

/// The input [`sample_with`] writes.
fn sample_input(graph: ShardGraphInput<'static>) -> ShardInput<'static> {
    static MULTI: [(u32, u32); 3] = [(40, 2), (7, 1), (19, 300)];
    static PAIR: [(u32, u32); 2] = [(19, 1), (40, 5)];
    static ONE: [(u32, u32); 1] = [(7, 4)];
    static SYMS: std::sync::LazyLock<Vec<SymbolDef>> = std::sync::LazyLock::new(|| {
        vec![sym("Greeter", SymbolKind::Service, 1, 3), sym("Hello", SymbolKind::Rpc, 2, 2)]
    });
    let mut proto = doc(19, "a/hello.proto", "service Greeter {\n  rpc Hello(A) returns (B);\n}\n");
    proto.fallback_symbols = &SYMS;
    proto.fallback_symbol_is_test = &[false, true];
    proto.sha256 = None;
    proto.sha256_ascii = Some("not-a-hex-digest");
    let mut test = doc(40, "tests/é_it.rs", "fn it() {}\n");
    test.is_test_file = true;
    test.body_truncated = true;
    ShardInput {
        docs: vec![test, doc(7, "src/lib.rs", "pub fn greet() {}\n"), proto],
        terms: vec!["greet", "hello", "zeta", "orphan"],
        fields: [
            field(vec![(0, &ONE[..])]),
            field(vec![]),
            field(vec![(1, &PAIR[..]), (0, &ONE[..])]),
            field(vec![]),
            field(vec![(2, &MULTI[..])]),
        ],
        graph,
    }
}

#[test]
fn shard_round_trips_paths_docs_symbols_terms_and_postings() {
    let shard = open(sample()).expect("opens");
    assert_eq!(shard.doc_count(), 3);
    let paths: Vec<_> = (0..3).map(|doc| shard.path(doc).unwrap()).collect();
    assert_eq!(paths, ["a/hello.proto", "src/lib.rs", "tests/é_it.rs"]);
    for (base, path) in paths.iter().enumerate() {
        assert_eq!(shard.doc_id_by_path(path), Some(base as u32));
    }
    for missing in ["", "a", "src/lib.rs.bak", "zzz"] {
        assert_eq!(shard.doc_id_by_path(missing), None);
    }

    let proto = shard.doc(0).unwrap();
    assert_eq!((proto.sha256, proto.sha256_ascii), (None, Some("not-a-hex-digest")));
    assert_eq!((proto.total_lines, proto.field_lens), (3, [1, 0, 2, 0, 3]));
    let (symbols, tests) = shard.fallback_symbols(0).unwrap();
    assert_eq!(symbols, vec![sym("Greeter", SymbolKind::Service, 1, 3), sym("Hello", SymbolKind::Rpc, 2, 2)]);
    assert_eq!(tests, vec![false, true]);
    let lib = shard.doc(1).unwrap();
    assert_eq!(lib.sha256, Some(sha256_bytes(b"pub fn greet() {}\n")));
    assert!(matches!(shard.content(1), Some(std::borrow::Cow::Borrowed("pub fn greet() {}\n"))));
    let test = shard.doc(2).unwrap();
    assert!(test.is_test_file && test.body_truncated && !test.content_deflated && !lib.is_test_file);
    assert_eq!(shard.fallback_symbols(2), Some((Vec::new(), Vec::new())));
    assert!(shard.doc(3).is_none() && shard.content(3).is_none());

    assert_eq!(shard.term_count(), 4);
    for (id, term) in ["greet", "hello", "orphan", "zeta"].iter().enumerate() {
        assert_eq!((shard.lookup_term(term), shard.term(id as u32)), (Some(id as u32), Some(*term)));
    }
    assert_eq!(shard.lookup_term("absent"), None);
    // Live ids 19, 7, 40 rank as 0, 1, 2 by path.
    let id = |text| shard.lookup_term(text).unwrap();
    assert_eq!(shard.postings(FIELD_PROD_SYMBOL, id("greet")), Some(vec![(1, 4)]));
    assert_eq!(shard.postings(FIELD_PATH, id("greet")), Some(vec![(1, 4)]));
    assert_eq!(shard.postings(FIELD_PATH, id("hello")), Some(vec![(0, 1), (2, 5)]));
    assert_eq!(shard.postings(FIELD_BODY, id("zeta")), Some(vec![(0, 300), (1, 1), (2, 2)]));
    assert_eq!((shard.doc_freq(FIELD_BODY, id("zeta")), shard.doc_freq(FIELD_PATH, id("greet"))), (Some(3), Some(1)));
    assert_eq!(shard.postings(FIELD_TEST_SYMBOL, id("greet")), None);
    assert_eq!(shard.postings(FIELD_DOC_HEADER, id("orphan")), None);
    assert_eq!(shard.field_stats(FIELD_BODY), Some((11, 2)));
    assert_eq!(shard.field_stats(FIELD_COUNT), None);
}

#[test]
fn shard_bytes_are_independent_of_live_term_and_graph_order() {
    let mut input = sample_input(graph_input());
    input.graph.refs[0].import_module_path = Some("only_in_index");
    input.graph.refs[1].receiver = Some("another_alias");
    input.graph.reexports.push(GraphReexportInput { name: "H", ..input.graph.reexports[0] });
    let original = write_shard(&input).unwrap();
    input.terms.reverse();
    for field in &mut input.fields {
        field.postings.reverse();
        for (term, _) in &mut field.postings {
            *term = input.terms.len() as u32 - 1 - *term;
        }
    }
    input.graph.files.reverse();
    input.graph.defs.reverse();
    input.graph.refs.reverse();
    input.graph.reexports.reverse();
    assert_eq!(write_shard(&input).unwrap(), original);
    let shard = open(original).unwrap();
    let graph = shard.graph();
    let names: Vec<_> = (1..=graph.sym_count()).map(|id| graph.sym_str(id).unwrap()).collect();
    assert!(names.is_sorted());
}

#[test]
fn shard_of_a_live_index_matches_it_raw_and_deflated() {
    let mut index = CodeSearchIndex::new();
    let big = "/// Deflate me.\npub fn repeated_widget_handler() -> u32 { 42 }\n".repeat(40);
    index.upsert_file("src/big.rs", &big);
    index.upsert_file("src/small.rs", "pub fn small_widget() {}\n");
    index.upsert_file("tests/widget_test.rs", "#[test]\nfn widget_works() { small_widget(); }\n");
    index.upsert_file("api/widget.proto", "message Widget {\n  string name = 1;\n}\n");
    let slow = format!("pub fn {}() {{}}\n", ast::FORCED_PARSE_TIMEOUT_MARKER);
    ast::set_forced_parse_timeout(true);
    index.upsert_file("src/slow.rs", &slow);
    ast::set_forced_parse_timeout(false);
    index.remove_file("src/small.rs");
    index.upsert_file("src/small.rs", "pub fn small_widget() { /* again */ }\n");

    let docs = index.docs.iter().map(|(&doc_id, doc)| {
        let (content, raw_len, content_deflated) = doc.content.raw_or_deflate();
        ShardDocInput {
            doc_id,
            path: &doc.path,
            content,
            raw_len,
            content_deflated,
            precomputed_trigrams: doc.trigrams.as_input(),
            sha256: doc.sha256,
            sha256_ascii: if doc.sha256.is_none() { doc.sha256_str.get().map(|s| &**s) } else { None },
            total_lines: doc.total_lines,
            field_lens: [doc.prod_symbol_len, doc.test_symbol_len, doc.path_len, doc.doc_header_len, doc.body_len],
            is_test_file: doc.is_test_file,
            body_truncated: doc.body_truncated,
            class: doc.class,
            fallback_symbols: &doc.fallback_symbols,
            fallback_symbol_is_test: &doc.fallback_symbol_is_test,
        }
    });
    let live = [&index.prod_symbol_index, &index.test_symbol_index, &index.path_index, &index.doc_header_index, &index.body_index];
    let input = ShardInput {
        docs: docs.collect(),
        terms: (0..index.interner.count()).map(|id| index.interner.term_str(id as u32)).collect(),
        fields: live.map(|f| ShardFieldInput { total_tokens: f.total_tokens(), doc_count: f.doc_count(), postings: f.postings_iter().collect() }),
        graph: ShardGraphInput::default(),
    };
    let shard = open(write_shard(&input).expect("writes")).expect("opens");

    let mut base_to_live = vec![0u32; index.docs.len()];
    let mut deflated = 0;
    for (&live_id, doc) in &index.docs {
        let base = shard.doc_id_by_path(&doc.path).expect("every path");
        base_to_live[base as usize] = live_id;
        let record = shard.doc(base).unwrap();
        deflated += usize::from(record.content_deflated);
        assert_eq!(shard.content(base).as_deref(), index.file_content(&doc.path).as_deref());
        assert_eq!((record.sha256, record.raw_len, record.total_lines), (doc.sha256, doc.content.raw_len(), doc.total_lines));
        let (symbols, tests) = shard.fallback_symbols(base).unwrap();
        assert_eq!(&symbols[..], &doc.fallback_symbols[..]);
        assert_eq!(tests.len(), symbols.len());
    }
    assert_eq!(deflated, 1, "the big file is held deflated and copied as is");
    let proto = shard.doc_id_by_path("api/widget.proto").unwrap();
    let slow = shard.doc_id_by_path("src/slow.rs").unwrap();
    assert!(shard.fallback_symbols(proto).unwrap().0.is_empty());
    assert_eq!(shard.fallback_symbols(slow).unwrap().0.len(), 1);

    for (at, field) in live.iter().enumerate() {
        assert_eq!(shard.field_stats(at), Some((field.total_tokens() as u64, field.doc_count() as u32)));
        for id in 0..index.interner.count() as u32 {
            let text = index.interner.term_str(id);
            let canonical = shard.lookup_term(text).unwrap();
            assert_eq!(shard.term(canonical), Some(text));
            let from_shard = shard.postings(at, canonical).map(|p| {
                let mut live: Vec<_> = p.into_iter().map(|(base, tf)| (base_to_live[base as usize], tf)).collect();
                live.sort_unstable();
                live
            });
            assert_eq!(from_shard.as_deref(), field.posting(id), "field {at} term {id}");
        }
    }
}

#[test]
fn an_empty_shard_round_trips() {
    let empty = || ShardFieldInput { total_tokens: 0, doc_count: 0, postings: Vec::new() };
    let input = ShardInput { docs: Vec::new(), terms: Vec::new(), fields: [empty(), empty(), empty(), empty(), empty()], graph: ShardGraphInput::default() };
    let shard = open(write_shard(&input).unwrap()).expect("opens");
    assert_eq!((shard.doc_count(), shard.term_count(), shard.graph().sym_count()), (0, 0, 0));
    assert!(!shard.graph().has_file_graph(0));
    assert_eq!((shard.doc_id_by_path("a"), shard.lookup_term("a")), (None, None));
}

#[test]
fn shard_writer_refuses_input_it_cannot_encode() {
    let one: &[(u32, u32)] = &[(99, 1)];
    let fields = |postings: Vec<(u32, &'static [(u32, u32)])>| [field(postings), field(vec![]), field(vec![]), field(vec![]), field(vec![])];
    let unknown_doc = ShardInput { docs: vec![doc(1, "a", "x")], terms: vec!["t"], fields: fields(vec![(0, one)]), graph: ShardGraphInput::default() };
    assert_eq!(write_shard(&unknown_doc).err(), Some("posting names no doc"));
    let twice = ShardInput { docs: vec![doc(1, "a", "x"), doc(2, "a", "y")], terms: vec![], fields: fields(vec![]), graph: ShardGraphInput::default() };
    assert_eq!(write_shard(&twice).err(), Some("duplicate path"));
    let dup_term = ShardInput { docs: vec![], terms: vec!["t", "t"], fields: fields(vec![]), graph: ShardGraphInput::default() };
    assert_eq!(write_shard(&dup_term).err(), Some("duplicate term"));
    let mut long = doc(1, "a", "x");
    long.sha256_ascii = Some("sha256:0123456789012345678901234567890123456789012345678901234567890123456789");
    let long = ShardInput { docs: vec![long], terms: vec![], fields: fields(vec![]), graph: ShardGraphInput::default() };
    assert!(write_shard(&long).is_err());
}

#[test]
fn shard_open_refuses_bad_magic_version_digest_and_truncation() {
    let good = sample();
    assert!(open(good.clone()).is_some());
    let mut magic = good.clone();
    magic[0] = b'X';
    reseal(&mut magic);
    assert!(open(magic).is_none());
    let mut version = good.clone();
    version[8..12].copy_from_slice(&(VERSION + 1).to_le_bytes());
    reseal(&mut version);
    assert!(open(version).is_none());
    let mut digest = good.clone();
    let (content, _) = section(&good, SEC_CONTENT);
    digest[content] ^= 1;
    assert!(open(digest).is_none(), "a changed byte fails the seal");
    for cut in [0, 1, HEADER_LEN, good.len() / 2, good.len() - 1] {
        let mut truncated = good[..cut].to_vec();
        if truncated.len() >= DIGEST_LEN + HEADER_LEN {
            reseal(&mut truncated);
        }
        assert!(open(truncated).is_none(), "cut at {cut}");
    }
}

#[test]
fn shard_open_refuses_invalid_utf8_and_out_of_bounds_offsets() {
    let good = sample();
    let (paths, _) = section(&good, SEC_PATHS);
    let mut bad_path = good.clone();
    let at = paths + 4 * 4; // the first path byte, after four offsets
    bad_path[at] = 0xFF;
    reseal(&mut bad_path);
    assert!(open(bad_path).is_none(), "a path that is no UTF-8");

    let (terms, _) = section(&good, SEC_TERMS);
    let mut bad_term = good.clone();
    let term_buf = terms + 12 + 4 * 5 + 4 * u32_at(&good, terms + 4).unwrap() as usize;
    bad_term[term_buf] = 0xC3;
    reseal(&mut bad_term);
    assert!(open(bad_term).is_none(), "a term that is no UTF-8");

    let (content, _) = section(&good, SEC_CONTENT);
    let mut bad_content = good.clone();
    bad_content[content] = 0xFF;
    reseal(&mut bad_content);
    assert!(open(bad_content).is_none(), "raw content that is no UTF-8");

    let (docs, _) = section(&good, SEC_DOCS);
    let mut far_content = good.clone();
    let content_off = docs + 32;
    far_content[content_off..content_off + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
    reseal(&mut far_content);
    assert!(open(far_content).is_none(), "content past its section");

    let mut far_section = good.clone();
    far_section[HEADER_FIXED_LEN + 12..HEADER_FIXED_LEN + 20].copy_from_slice(&u64::MAX.to_le_bytes());
    reseal(&mut far_section);
    assert!(open(far_section).is_none(), "a section past the shard");

    let mut far_doc = unpack(good.clone(), SEC_FIELDS);
    let (fields, _) = section(&far_doc, SEC_FIELDS);
    let entries = fields + usize_at(&far_doc, fields + 16).unwrap();
    far_doc[entries + 4..entries + 12].copy_from_slice(&(META_INLINE | (7u64 << 32) | 1).to_le_bytes());
    reseal(&mut far_doc);
    assert!(open(far_doc).is_none(), "an inline posting naming no doc");

    let mut bad_flags = good.clone();
    let flags = docs + DOC_RECORD_LEN - 4;
    bad_flags[flags + 3] = 0x80;
    reseal(&mut bad_flags);
    assert!(open(bad_flags).is_none(), "an unknown flag");
}

#[test]
fn shard_varints_round_trip_and_refuse_overflow() {
    let mut out = Vec::new();
    for value in [0, 1, 127, 128, 300, u32::MAX] {
        out.clear();
        push_varint(&mut out, value);
        let mut pos = 0;
        assert_eq!((read_varint(&out, &mut pos), pos), (Some(value), out.len()));
    }
    let mut pos = 0;
    assert_eq!(read_varint(&[0xFF, 0xFF, 0xFF, 0xFF, 0x1F], &mut pos), None);
    assert_eq!(read_varint(&[0x80], &mut 0), None);
    for value in [i64::MIN, -1, 0, i64::from(u32::MAX), i64::MAX] {
        out.clear();
        push_varint_u64(&mut out, zigzag_encode(value));
        assert_eq!(read_varint_u64(&out, &mut 0).map(zigzag_decode), Some(value));
    }
    for last in [2, 0x80] {
        let mut bad = [0x80; 10];
        bad[9] = last;
        assert_eq!(read_varint_u64(&bad, &mut 0), None);
    }
}

fn gsym(name: &'static str, kind: SymbolKind, start_line: u32, container: Option<&'static str>) -> GraphSymbolInput<'static> {
    GraphSymbolInput { name, kind, is_test: false, start_line, end_line: start_line + 2, container }
}

/// Live doc 7 (`src/lib.rs`, base 1) holds two symbols, a re-export and two refs; doc 40 (base 2) is an AST file
/// with nothing in it; doc 19 (base 0) has no graph. The definitions come out of name order.
fn graph_input() -> ShardGraphInput<'static> {
    let lib = ShardGraphFileInput {
        doc_id: 7,
        symbols: vec![
            gsym("greet", SymbolKind::Function, 1, None),
            GraphSymbolInput { is_test: true, ..gsym("Widget", SymbolKind::Struct, 4, Some("greet")) },
        ],
        imports: vec![GraphImportInput { local_name: "H", imported_name: "Helper", module_path: "crate::x", line: 1, is_reexport: true }],
        refs: vec![
            GraphRefInput { target_name: "helper", receiver: Some("H"), enclosing_idx: Some(1), line_and_flags: (1 << 31) | 2 },
            GraphRefInput { target_name: "greet", receiver: None, enclosing_idx: None, line_and_flags: (1 << 30) | 9 },
        ],
    };
    ShardGraphInput {
        files: vec![ShardGraphFileInput { doc_id: 40, ..Default::default() }, lib],
        defs: vec![GraphDefInput { name: "Widget", doc_id: 7, sym_idx: 1 }, GraphDefInput { name: "greet", doc_id: 7, sym_idx: 0 }],
        refs: vec![
            GraphRefSiteInput { name: "helper", doc_id: 7, ref_idx: 0, receiver: Some("Helper"), import_module_path: Some("crate::x") },
            GraphRefSiteInput { name: "greet", doc_id: 7, ref_idx: 1, receiver: None, import_module_path: None },
        ],
        reexports: vec![GraphReexportInput { name: "Helper", doc_id: 7, imp_idx: 0 }],
    }
}

#[test]
fn shard_graph_round_trips_pool_files_and_by_name_indexes() {
    let shard = open(sample_with(graph_input())).expect("opens");
    let g = shard.graph();
    let id = |s: &str| g.lookup_sym(s).expect(s);
    let text = |id: SymId| g.sym_str(id.get()).unwrap();
    assert_eq!(g.sym_count(), 6);
    for at in 1..=g.sym_count() {
        assert_eq!(g.lookup_sym(g.sym_str(at).unwrap()), Some(at));
    }
    assert_eq!((g.sym_str(0), g.sym_str(7), g.lookup_sym("absent")), (None, None, None));
    assert_eq!((0..4).map(|doc| g.has_file_graph(doc)).collect::<Vec<_>>(), [false, true, true, false]);
    assert_eq!((g.file_sym_count(2), g.file_imp_count(2), g.file_ref_count(2), g.file_sym_count(0)), (0, 0, 0, 0));
    assert_eq!(g.file_syms(0).count() + g.file_imps(2).count() + g.file_refs(2).count(), 0);

    let syms: Vec<_> = g.file_syms(1).map(|s| (text(s.name), s.kind, s.is_test, s.start(), s.end(), s.container.map(text))).collect();
    assert_eq!(syms, [("greet", SymbolKind::Function, false, 1, 3, None), ("Widget", SymbolKind::Struct, true, 4, 6, Some("greet"))]);
    assert!(g.file_sym(1, 2).is_none() && g.file_imp(1, 1).is_none() && g.file_ref(0, 0).is_none());
    let imp = g.file_imp(1, 0).unwrap();
    assert_eq!([imp.local_name, imp.imported_name, imp.module_path].map(text), ["H", "Helper", "crate::x"]);
    assert!(imp.is_reexport && imp.line == 1);
    let refs: Vec<_> = g
        .file_refs(1)
        .map(|r| (text(r.target_name), r.receiver.map(text), r.enclosing(), r.line(), r.is_call(), r.is_in_test()))
        .collect();
    assert_eq!(refs, [("helper", Some("H"), Some(1), 2, true, false), ("greet", None, None, 9, false, true)]);

    assert_eq!(g.defs_by_name(id("greet")).collect::<Vec<_>>(), [(1, 0)]);
    assert_eq!(g.defs_by_name(id("Widget")).collect::<Vec<_>>(), [(1, 1)]);
    assert_eq!(g.defs_by_name(id("H")).count() + g.defs_by_name(0).count(), 0);
    let sites = |s: &str| {
        let hits = g.refs_by_name(id(s));
        hits.map(|r| (r.file_id, r.ref_idx, r.receiver.map(text), r.import_module_path.map(text))).collect::<Vec<_>>()
    };
    assert_eq!(sites("helper"), [(1, 0, Some("Helper"), Some("crate::x"))]);
    assert_eq!(sites("greet"), [(1, 1, None, None)]);
    assert_eq!(g.reexports_by_name(id("Helper")).collect::<Vec<_>>(), [(1, 0)]);
    assert_eq!(g.reexports_by_name(id("greet")).count() + g.refs_by_name(99).count(), 0);
}

#[test]
fn shard_graph_writer_refuses_what_it_cannot_encode() {
    let refused = |edit: fn(&mut ShardGraphInput<'static>)| {
        let mut graph = graph_input();
        edit(&mut graph);
        write_shard(&sample_input(graph)).err()
    };
    assert_eq!(refused(|g| g.files[0].doc_id = 99), Some("graph names no doc"));
    assert_eq!(refused(|g| g.files[0].doc_id = 7), Some("duplicate graph file"));
    assert_eq!(refused(|g| g.files[1].refs[1].enclosing_idx = Some(2)), Some("enclosing symbol past its file"));
    assert_eq!(refused(|g| g.defs[0].sym_idx = 2), Some("definition past its file"));
    assert_eq!(refused(|g| g.refs[0].ref_idx = 2), Some("reference site past its file"));
    assert_eq!(refused(|g| g.reexports[0].imp_idx = 1), Some("re-export past its file"));
    assert_eq!(refused(|g| g.refs[1].doc_id = 19), Some("by-name entry names a doc with no graph"));
}

/// The absolute `(offset, len)` of part `at` of the shard's [`SEC_GRAPH`].
fn graph_part(bytes: &[u8], at: usize) -> (usize, usize) {
    let (graph, _) = section(bytes, SEC_GRAPH);
    (graph + usize_at(bytes, graph + at * 16).unwrap(), usize_at(bytes, graph + at * 16 + 8).unwrap())
}

/// Asserts `good` with `edit` made and sealed again does not open.
fn refuses(good: &[u8], what: &str, edit: impl FnOnce(&mut [u8])) {
    let mut bad = good.to_vec();
    edit(&mut bad);
    reseal(&mut bad);
    assert!(open(bad).is_none(), "{what}");
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn shard_graph_open_refuses_every_malformed_part() {
    let good = unpack(sample_with(graph_input()), SEC_GRAPH);
    assert!(open(good.clone()).is_some());
    let (syms, imps, refs) = (graph_part(&good, GP_SYM_OFFSETS + 1).0, graph_part(&good, GP_IMP_OFFSETS + 1).0, graph_part(&good, GP_REF_OFFSETS + 1).0);
    let (sym_offsets, bits) = (graph_part(&good, GP_SYM_OFFSETS).0, graph_part(&good, GP_HAS_GRAPH).0);
    let (defs_index, defs) = (graph_part(&good, GP_DEFS_INDEX).0, graph_part(&good, GP_DEFS_INDEX + 1).0);
    let sites = graph_part(&good, GP_REFS_INDEX + 1).0;
    let reexports = graph_part(&good, GP_REEXPORTS_INDEX + 1).0;
    let (pool, pool_len) = graph_part(&good, GP_POOL);
    let pool_buf = pool + pool_len - u32_at(&good, pool + 8).unwrap() as usize;
    let dir = (0..SECTIONS.len()).map(|at| HEADER_FIXED_LEN + at * DIR_ENTRY_LEN).find(|&e| u32_at(&good, e) == Some(SEC_GRAPH)).unwrap();
    let graph_len = usize_at(&good, dir + 12).unwrap() as u64;

    refuses(&good, "a version 1 shard", |b| put_u32(b, 8, 1));
    refuses(&good, "a version 2 shard", |b| put_u32(b, 8, 2));
    refuses(&good, "a truncated graph section", |b| b[dir + 12..dir + 20].copy_from_slice(&(graph_len - 1).to_le_bytes()));
    refuses(&good, "a graph header past its section", |b| b[dir + 12..dir + 20].copy_from_slice(&40u64.to_le_bytes()));
    refuses(&good, "a pool string that is no UTF-8", |b| b[pool_buf] = 0xFF);
    refuses(&good, "a zero count in a non-empty slice", |b| b[syms] = 0);
    refuses(&good, "extra bytes after the symbol payload", |b| b[syms] = 1);
    refuses(&good, "a symbol name past the pool", |b| b[syms + 1] = 7 << 1);
    refuses(&good, "a symbol name of id 0", |b| b[syms + 1] = 0);
    refuses(&good, "an unknown symbol kind", |b| b[syms + 2] = 0x7f);
    refuses(&good, "negative end line", |b| b[syms + 4] = 3);
    refuses(&good, "a container past the pool", |b| b[syms + 9] = 7);
    refuses(&good, "an import module of id 0", |b| b[imps + 3] = 0);
    refuses(&good, "an import name past the pool", |b| b[imps + 2] = 7);
    refuses(&good, "unconsumed import bytes", |b| b[imps + 1] |= 2);
    refuses(&good, "a receiver past the pool", |b| b[refs + 2] = 7);
    refuses(&good, "an enclosing symbol past its file", |b| b[refs + 3] = 3);
    refuses(&good, "redundant enclosing id", |b| b[refs + 3] = 0);
    refuses(&good, "negative reference line", |b| b[refs + 4] = 1 << 3);
    refuses(&good, "non-monotonic symbol offsets", |b| put_u32(b, sym_offsets + 8, 11));
    refuses(&good, "symbol offsets not starting at 0", |b| put_u32(b, sym_offsets, 1));
    refuses(&good, "records under a doc with no graph", |b| b[bits] &= !0b10);
    refuses(&good, "a graph bit past the docs", |b| b[bits] |= 0b1000);
    refuses(&good, "a definition naming no doc", |b| b[defs] = 3);
    refuses(&good, "a definition in a doc with no graph", |b| b[defs] = 0);
    refuses(&good, "a definition past its file", |b| b[defs + 1] = 2);
    refuses(&good, "a reference site past its file", |b| b[sites + 1] = 2 << 2);
    refuses(&good, "a site's module past the pool", |b| b[sites + 5] = 7);
    refuses(&good, "a site's receiver of id 0", |b| b[sites + 4] = 0);
    refuses(&good, "a re-export past its file", |b| b[reexports + 1] = 1);
    refuses(&good, "an unsorted by-name index", |b| {
        let (first, second) = (u32_at(b, defs_index).unwrap(), u32_at(b, defs_index + GRAPH_INDEX_LEN).unwrap());
        put_u32(b, defs_index, second);
        put_u32(b, defs_index + GRAPH_INDEX_LEN, first);
    });
    let first = u32_at(&good, defs_index).unwrap();
    refuses(&good, "a duplicate index key", |b| put_u32(b, defs_index + GRAPH_INDEX_LEN, first));
    refuses(&good, "unindexed rows", |b| put_u32(b, defs_index + 4, 1));
    for end in [0, 1, 5] {
        refuses(&good, "empty, split or overlong row group", |b| put_u32(b, defs_index + GRAPH_INDEX_LEN + 4, end));
    }
}

#[test]
fn shard_open_refuses_defs_row_pointing_at_a_differently_named_symbol() {
    let good = unpack(sample_with(graph_input()), SEC_GRAPH);
    let defs = graph_part(&good, GP_DEFS_INDEX + 1).0;
    refuses(&good, "a defs_by_name row naming a symbol with a different name", |b| b[defs + 1] ^= 1);
}

#[test]
fn shard_graph_round_trips_aliased_import_ref() {
    let mut graph = graph_input();
    graph.files[1].refs[0].target_name = "baz";
    graph.refs[0].name = "bar";
    let dup = graph.refs[0];
    graph.refs.push(dup);
    let shard = open(sample_with(graph)).expect("opens");
    let g = shard.graph();
    let bar = g.lookup_sym("bar").expect("bar");
    let sites: Vec<_> = g.refs_by_name(bar).map(|r| (r.file_id, r.ref_idx)).collect();
    assert_eq!(sites, [(1, 0)], "the duplicate by-name row is written once");
    let site = g.file_ref(1, 0).expect("ref");
    assert_eq!(g.sym_str(site.target_name.get()), Some("baz"));
}

#[test]
fn shard_graph_round_trips_path_qualified_reexport() {
    let mut graph = graph_input();
    graph.files[1].imports[0].local_name = "baz";
    graph.files[1].imports[0].imported_name = "foo::bar";
    graph.reexports[0].name = "bar";
    let shard = open(sample_with(graph)).expect("opens");
    let g = shard.graph();
    let bar = g.lookup_sym("bar").expect("bar");
    assert_eq!(g.reexports_by_name(bar).collect::<Vec<_>>(), [(1, 0)]);
}

#[test]
fn shard_graph_open_refuses_reexport_mismatch_and_duplicate_rows() {
    let good = unpack(sample_with(graph_input()), SEC_GRAPH);
    let greet_id = open(good.clone()).expect("opens").graph().lookup_sym("greet").expect("greet");
    let imps = graph_part(&good, GP_IMP_OFFSETS + 1).0;
    refuses(&good, "a re-export row naming a non-reexport import", |b| b[imps + 1] &= !1);
    let reexports_index = graph_part(&good, GP_REEXPORTS_INDEX).0;
    refuses(&good, "a re-export row indexed under an unrelated name", |b| put_u32(b, reexports_index, greet_id));
    // Within a doc the index must increase. A duplicate or backwards step requires wrapping.
    let mut graph = graph_input();
    let file = &mut graph.files[1];
    file.refs.resize(5, file.refs[1]);
    graph.refs = (1..5).map(|ref_idx| GraphRefSiteInput { ref_idx, ..graph.refs[1] }).collect();
    let good = unpack(sample_with(graph), SEC_GRAPH);
    let sites = graph_part(&good, GP_REFS_INDEX + 1).0;
    assert_eq!(&good[sites..sites + 8], &[1, 4, 0, 0, 0, 0, 0, 0]);
    for gap in [u32::MAX, u32::MAX - 1] {
        let mut tag = Vec::new();
        push_varint_u64(&mut tag, u64::from(gap) << 2);
        refuses(&good, "duplicate or unsorted site", |b| b[sites + 3..sites + 8].copy_from_slice(&tag));
    }
    refuses(&good, "doc delta overflow", |b| b[sites + 2..sites + 7].copy_from_slice(&[255, 255, 255, 255, 15]));
}

#[test]
fn shard_open_rejects_v6_through_v10_shards_at_v11() {
    assert_eq!(VERSION, 11);
    let v11 = sample_with(graph_input());
    assert!(open(v11.clone()).unwrap().compiler_edges().is_empty());
    for version in [6, 7, 8, 9, 10] {
        refuses(&v11, "old shard header", |b| put_u32(b, 8, version));
    }
}

#[test]
fn raw_doc_deflation_starts_at_256_bytes() {
    let text = "a".repeat(256);
    let mut input = sample_input(ShardGraphInput::default());
    input.docs[1] = doc(7, "src/lib.rs", &text);
    input.docs[0] = doc(40, "tests/test.rs", &text[..255]);
    let shard = open(write_shard(&input).unwrap()).unwrap();
    assert!(shard.doc(1).unwrap().content_deflated);
    assert!(!shard.doc(2).unwrap().content_deflated);
    assert_eq!(shard.content(1).as_deref(), Some(text.as_str()));
    assert_eq!(shard.content(2).as_deref(), Some(&text[..255]));
}

#[test]
fn deflated_sections_are_bounded_and_only_for_search_data() {
    let terms: Vec<_> = (0..100).map(|i| format!("repeated_term_prefix_{i}")).collect();
    let mut input = sample_input(graph_input());
    input.terms.extend(terms.iter().map(String::as_str));
    let bytes = write_shard(&input).unwrap();
    let shard = open(bytes.clone()).unwrap();
    for id in [SEC_TERMS, SEC_FIELDS, SEC_GRAPH, SEC_TRIGRAMS] {
        let (at, len) = section(&bytes, id | SEC_FLAG_DEFLATED);
        let raw = u64_at(&bytes, at).unwrap();
        assert!(raw > len as u64);
        refuses(&bytes, "bad deflate stream", |b| b[at + 8..at + len].fill(0xff));
        for n in [0, raw - 1, raw + 1, MAX_SECTION_RAW_BYTES as u64 + 1] {
            refuses(&bytes, "bad raw length", |b| b[at..at + 8].copy_from_slice(&n.to_le_bytes()));
        }
    }
    for (i, &id) in SECTIONS.iter().enumerate().filter(|&(_, &id)| !can_deflate(id)) {
        refuses(&bytes, "unexpected deflate flag", |b| put_u32(b, HEADER_FIXED_LEN + i * DIR_ENTRY_LEN, id | SEC_FLAG_DEFLATED));
    }
    assert_eq!(shard.lookup_term(&terms[99]), Some(102));
    assert_eq!(shard.term(102), Some(terms[99].as_str()));
    assert_eq!(shard.postings(FIELD_BODY, shard.lookup_term("zeta").unwrap()), Some(vec![(0, 300), (1, 1), (2, 2)]));
    assert_eq!(shard.graph().file_ref_count(1), 2);
    assert!(shard.trigram_entry_count() > 0);
    assert!(shard.mapping_identity().1 > bytes.len());
    let mut plain = bytes.clone();
    for id in [SEC_TERMS, SEC_FIELDS, SEC_GRAPH, SEC_TRIGRAMS] {
        plain = unpack(plain, id);
    }
    let shared_bytes: crate::shard_store::ShardBytes = Arc::new(bytes.clone());
    let opened_a = ImmutableShard::open(shared_bytes.clone()).expect("open a");
    let opened_b = ImmutableShard::open(shared_bytes.clone()).expect("open b");
    let cloned_a = opened_a.clone().with_external_content(None);
    assert!(opened_a.shares_buffers_with(&cloned_a));
    assert_eq!(opened_a.mapping_identity(), cloned_a.mapping_identity());
    assert!(!opened_a.shares_buffers_with(&opened_b));
    assert_ne!(
        opened_a.mapping_identity().0,
        opened_b.mapping_identity().0,
        "independent opens of compressed bytes must not collide behind the raw ShardBytes pointer"
    );
    assert_eq!(opened_a.mapping_identity().1, opened_b.mapping_identity().1);

    let plain_shared: crate::shard_store::ShardBytes = Arc::new(plain.clone());
    let plain_a = ImmutableShard::open(plain_shared.clone()).unwrap();
    let plain_b = ImmutableShard::open(plain_shared).unwrap();
    assert_eq!(plain_a.mapping_identity().1, plain.len());
    assert_eq!(plain_a.mapping_identity(), plain_b.mapping_identity());
}

#[test]
fn graph_checkpoints_restart_the_stream_exactly() {
    let mut graph = graph_input();
    let file = &mut graph.files[1];
    file.symbols.resize(130, file.symbols[1]);
    file.imports.resize(130, file.imports[0]);
    file.refs = (0..130).map(|i| GraphRefInput {
        line_and_flags: (i << 30) | (130 - i),
        enclosing_idx: Some(i / 16),
        ..file.refs[(i % 2) as usize]
    }).collect();
    let bytes = unpack(sample_with(graph), SEC_GRAPH);
    let shard = open(bytes.clone()).unwrap();
    let g = shard.graph();
    assert_eq!(g.file_ref_count(1), 130);
    let key = |r: super::super::graph::CompactRef| (r.target_name, r.receiver, r.enclosing_idx, r.line_and_flags);
    let all: Vec<_> = g.file_refs(1).map(key).collect();
    assert_eq!(all.len(), 130);
    for idx in 0..130 {
        assert_eq!(key(g.file_ref(1, idx).unwrap()), all[idx as usize]);
    }
    assert!(g.file_ref(1, 130).is_none());
    assert!(g.file_sym(1, 128).unwrap().is_test && g.file_imp(1, 64).unwrap().is_reexport);
    for part in [GP_SYM_OFFSETS, GP_IMP_OFFSETS, GP_REF_OFFSETS] {
        let first = graph_part(&bytes, part + 1).0 + 2; // count 130
        refuses(&bytes, "bad skip offset", |b| b[first] ^= 1);
    }
    let first = graph_part(&bytes, GP_REF_OFFSETS + 1).0 + 2;
    for at in [4, 8, 12, 16, 20] {
        refuses(&bytes, "bad ref checkpoint", |b| b[first + at] ^= 1);
    }
}

#[test]
fn v8_fixed_records_store_only_raw_hashes_with_a_checked_custom_tail() {
    assert_eq!(DOC_RECORD_LEN, 84);
    let mut input = sample_input(ShardGraphInput::default());
    input.docs[2].sha256 = Some([1; 32]);
    let normal = write_shard(&input).unwrap();
    assert_eq!(section(&normal, SEC_DOCS).1, 3 * DOC_RECORD_LEN);
    let raw = sample();
    let (docs, len) = section(&raw, SEC_DOCS);
    let tail = docs + 3 * DOC_RECORD_LEN;
    assert_eq!(&raw[tail..docs + len], b"not-a-hex-digest");
    let shard = open(raw.clone()).unwrap();
    let custom = shard.doc(0).unwrap();
    assert!(matches!(custom.sha256_text(), Some(std::borrow::Cow::Borrowed("not-a-hex-digest"))));
    assert!(custom.matches_sha256_text("not-a-hex-digest"));
    let regular = shard.doc(1).unwrap();
    let text = crate::sha256::sha256_prefixed(b"pub fn greet() {}\n");
    assert_eq!(regular.sha256_ascii, None);
    assert_eq!(regular.sha256_text().as_deref(), Some(text.as_str()));
    assert!(regular.matches_sha256_text(&text));
    assert!(!regular.matches_sha256_text(&text[7..]));
    assert!(!regular.matches_sha256_text(&text.to_uppercase()));
    refuses(&raw, "offset outside custom tail", |b| put_u32(b, docs, u32::MAX));
    refuses(&raw, "unreferenced tail", |b| put_u32(b, docs + 4, 0));
    refuses(&raw, "nonzero slot padding", |b| b[docs + 8] = 1);
    refuses(&raw, "NUL in custom hash", |b| b[tail] = 0);
    refuses(&raw, "invalid UTF-8 in custom hash", |b| b[tail] = 0xff);
}

#[test]
fn shard_compiler_edges_round_trip_and_reject_corrupt_section() {
    use super::super::compiler_edges::{CompilerEdge, CompilerEdgeKind, CompilerEdgeStore, EdgeSource};

    let edge = CompilerEdge {
        caller_path: "tests/é_it.rs".into(),
        caller_line: 1,
        caller_symbol: Some("it".into()),
        callee_path: "src/lib.rs".into(),
        callee_line: 1,
        callee_symbol: "greet".into(),
        kind: CompilerEdgeKind::Calls,
        source: EdgeSource::Lsp,
        confidence: 99,
    };
    let mut store = CompilerEdgeStore::default();
    store.insert_edges([edge.clone()]);
    let input = sample_input(graph_input());
    let encoded = store.encode().unwrap();
    let bytes = write_shard_with_compiler_edges(&input, &encoded).unwrap();
    let shard = open(bytes.clone()).unwrap();
    assert_eq!(shard.compiler_edges().incoming("src/lib.rs", "greet"), [&edge]);
    let (offset, len) = section(&bytes, SEC_COMPILER_EDGES);
    assert_eq!(&bytes[offset..offset + len], encoded);
    refuses(&bytes, "invalid compiler edge magic", |b| b[offset] ^= 1);
    assert!(write_shard_with_compiler_edges(&input, &encoded[..encoded.len() - 1]).is_err());
}

#[test]
fn header_only_reopen_loads_only_winning_full_shard_and_falls_through_on_corrupt_trailer() {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::sha256::sha256_hex;
    use crate::shard_store::IndexShardStore;

    struct CountingPrefixStore {
        shards: Mutex<HashMap<String, Vec<u8>>>,
        prefix_loads: AtomicUsize,
        full_loads: AtomicUsize,
    }

    impl CountingPrefixStore {
        fn new() -> Self {
            Self {
                shards: Mutex::new(HashMap::new()),
                prefix_loads: AtomicUsize::new(0),
                full_loads: AtomicUsize::new(0),
            }
        }

        fn reset_counts(&self) {
            self.prefix_loads.store(0, Ordering::Relaxed);
            self.full_loads.store(0, Ordering::Relaxed);
        }

        fn corrupt_trailer(&self, key: &str) {
            let mut map = self.shards.lock().unwrap();
            let bytes = map.get_mut(key).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
        }
    }

    impl IndexShardStore for CountingPrefixStore {
        fn load_shard(&self, key: &str) -> Option<ShardBytes> {
            self.full_loads.fetch_add(1, Ordering::Relaxed);
            let bytes = self.shards.lock().unwrap().get(key)?.clone();
            Some(Arc::new(bytes))
        }

        fn load_shard_prefix(&self, key: &str) -> Option<ShardBytes> {
            self.prefix_loads.fetch_add(1, Ordering::Relaxed);
            let map = self.shards.lock().unwrap();
            let full = map.get(key)?;
            let prefix_end = ImmutableShard::prefix_len(full, full.len() as u64)?;
            assert!(prefix_end < full.len(), "prefix must omit search sections and trailer");
            Some(Arc::new(full[..prefix_end].to_vec()))
        }

        fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> {
            let owned = bytes.to_vec();
            self.shards.lock().unwrap().insert(key.to_owned(), owned.clone());
            Some(Arc::new(owned))
        }
    }

    let make_files = |changed: usize| -> Vec<(String, String)> {
        (0..20)
            .map(|i| {
                let body = if i < changed {
                    format!("pub fn changed_item_{i}() -> usize {{ {i} + 1000 }}\n")
                } else {
                    format!("pub fn base_item_{i}() -> usize {{ {i} }}\n")
                };
                (format!("src/f{i:02}.rs"), body)
            })
            .collect()
    };

    let store = CountingPrefixStore::new();
    let seal_candidate = |key: &str, changed: usize| {
        let mut idx = CodeSearchIndex::new();
        for (path, body) in make_files(changed) {
            assert!(idx.upsert_file(&path, &body));
        }
        assert!(idx.seal_to_shard(&store, key));
    };

    // Candidate overlap against live (changed=0): A=20/20 (100%), B=17/20 (85%), C=15/20 (75%).
    seal_candidate("cand_a", 0);
    seal_candidate("cand_b", 3);
    seal_candidate("cand_c", 5);
    store.reset_counts();

    let live_files: BTreeMap<String, Option<String>> = make_files(0)
        .into_iter()
        .map(|(p, body)| (p, Some(sha256_hex(body.as_bytes()))))
        .collect();
    let candidates = vec!["cand_c".to_owned(), "cand_a".to_owned(), "cand_b".to_owned()];

    // Normal case: all 3 prefixes are scored, but ONLY the winning shard (cand_a) is full-loaded.
    let mut reopened = CodeSearchIndex::new();
    let (matched, _, key) = reopened.reopen_nearest_shard(&store, &candidates, &live_files, 10, usize::MAX).unwrap();
    assert_eq!(key, "cand_a");
    assert_eq!(matched.len(), 20);
    assert_eq!(store.prefix_loads.load(Ordering::Relaxed), 3);
    assert_eq!(store.full_loads.load(Ordering::Relaxed), 1);

    // Direct prefix scorer checks: min_files, denied secret path, and <70% overlap.
    let prefix_a = store.load_shard_prefix("cand_a").unwrap();
    assert_eq!(
        ImmutableShard::score_overlap_prefix((*prefix_a).as_ref(), &live_files, 10, false),
        Some((20, 0))
    );
    assert_eq!(ImmutableShard::score_overlap_prefix((*prefix_a).as_ref(), &live_files, 21, false), None);

    // Corrupt trailer on top-scoring shard: prefix still ranks cand_a first, full open fails SHA-256,
    // and reopen falls through cleanly to cand_b without full-loading cand_c.
    store.corrupt_trailer("cand_a");
    store.reset_counts();

    let mut fallback = CodeSearchIndex::new();
    let (matched, _, key) = fallback.reopen_nearest_shard(&store, &candidates, &live_files, 10, usize::MAX).unwrap();
    assert_eq!(key, "cand_b");
    assert_eq!(matched.len(), 17);
    assert_eq!(store.prefix_loads.load(Ordering::Relaxed), 3);
    assert_eq!(store.full_loads.load(Ordering::Relaxed), 2);
}

#[test]
fn deflated_trigrams_stay_lazy_until_queried_and_still_reject_corruption() {
    use super::trigram::extract_trigram_query;

    let mut input = sample_input(graph_input());
    let terms: Vec<_> = (0..120).map(|i| format!("lazy_trigram_sample_{i:03}")).collect();
    input.terms.extend(terms.iter().map(String::as_str));
    let docs_owned: Vec<String> = (0..40)
        .map(|i| format!("pub fn lazy_widget_{i:02}() {{ /* repeated_widget_alpha_{i:02} */ }}\n"))
        .collect();
    input.docs = docs_owned
        .iter()
        .enumerate()
        .map(|(i, text)| {
            let mut d = doc(i as u32, "placeholder", text);
            d.path = "";
            d
        })
        .collect();
    let paths: Vec<String> = (0..40).map(|i| format!("src/mod_{i:02}.rs")).collect();
    for (d, p) in input.docs.iter_mut().zip(&paths) {
        d.path = p;
    }
    input.fields = [
        ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
        ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
        ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
        ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
        ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
    ];
    input.graph = ShardGraphInput::default();

    let bytes = write_shard(&input).expect("writes shard");
    let (at, len) = section(&bytes, SEC_TRIGRAMS | SEC_FLAG_DEFLATED);
    let raw_len = u64_at(&bytes, at).expect("raw length") as usize;
    assert!(raw_len > len, "trigrams section must actually be deflated");

    let shard = open(bytes.clone()).expect("opens valid deflated shard");
    let cloned = shard.clone();
    assert_eq!(shard.trigram_section_len(), raw_len);

    // Before any trigram query, zero inflated trigram bytes are retained.
    let heap_before = shard.heap_bytes();
    let map_before = shard.mapping_identity().1;
    assert!(shard.trigram_entry_count() > 0);
    assert_eq!(shard.heap_bytes(), heap_before);

    // First trigram query inflates once and caches on the shared OnceLock.
    let query = extract_trigram_query("repeated_widget_alpha", true, true).expect("query");
    let cands_a = shard.trigram_candidates(&query).expect("candidates");
    assert_eq!(cands_a.len(), 40);
    let heap_after = shard.heap_bytes();
    let map_after = shard.mapping_identity().1;
    assert_eq!(heap_after - heap_before, raw_len);
    assert_eq!(map_after - map_before, raw_len);

    // Clone shares the exact same materialized buffer with no extra bytes.
    let cands_b = cloned.trigram_candidates(&query).expect("cloned candidates");
    assert_eq!(cands_b, cands_a);
    assert_eq!(cloned.heap_bytes(), heap_after);

    // Unpacking and corrupting a trigram posting byte inside the deflated section is still rejected at open.
    let unpacked = unpack(bytes, SEC_TRIGRAMS);
    let (tg_off, tg_len) = section(&unpacked, SEC_TRIGRAMS);
    let mut raw_tg = unpacked[tg_off..tg_off + tg_len].to_vec();
    let postings_off = usize_at(&raw_tg, 16).expect("postings offset");
    raw_tg[postings_off] = 0xff;
    let recompressed = miniz_oxide::deflate::compress_to_vec(&raw_tg, 1);
    let entry = HEADER_FIXED_LEN + SECTIONS.iter().position(|&s| s == SEC_TRIGRAMS).unwrap() * DIR_ENTRY_LEN;
    let mut bad = unpacked[..unpacked.len() - DIGEST_LEN].to_vec();
    let start = bad.len().next_multiple_of(SECTION_ALIGN);
    bad.resize(start, 0);
    bad.extend_from_slice(&(raw_tg.len() as u64).to_le_bytes());
    bad.extend_from_slice(&recompressed);
    let bad_len = 8 + recompressed.len();
    bad.resize(bad.len() + DIGEST_LEN, 0);
    put_u32(&mut bad, entry, SEC_TRIGRAMS | SEC_FLAG_DEFLATED);
    bad[entry + 4..entry + 12].copy_from_slice(&(start as u64).to_le_bytes());
    bad[entry + 12..entry + 20].copy_from_slice(&(bad_len as u64).to_le_bytes());
    reseal(&mut bad);
    assert!(open(bad).is_none(), "corrupted deflated trigram postings must be rejected at open");
}
