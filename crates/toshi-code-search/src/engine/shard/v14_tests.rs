//! v14 dictionary, block directory and graph compression regressions.
use super::*;

#[test]
fn repeated_calls_across_files_shrink_the_whole_graph() {
    const FILES: u32 = 24;
    const CALLS: u32 = 192;
    let paths = (0..FILES).map(|id| format!("worker_{id:02}.rs")).collect::<Vec<_>>();
    let mut graph = ShardGraphInput::default();
    for doc_id in 0..FILES {
        let mut file = ShardGraphFileInput {
            doc_id,
            symbols: vec![gsym("run", SymbolKind::Function, 1, None)],
            ..Default::default()
        };
        for ref_idx in 0..CALLS {
            let name = ["read", "write", "flush"][ref_idx as usize % 3];
            let receiver = Some(if ref_idx % 2 == 0 { "client" } else { "replica" });
            file.refs.push(GraphRefInput {
                target_name: name,
                receiver,
                enclosing_idx: Some(0),
                line_and_flags: (1 << 31) | (2 + ref_idx / 3),
            });
            graph.refs.push(GraphRefSiteInput {
                name, doc_id, ref_idx, receiver, import_module_path: Some("crate::storage"),
            });
        }
        graph.files.push(file);
    }
    let input = ShardInput {
        docs: paths.iter().enumerate().map(|(i, path)| doc(i as u32, path, "")).collect(),
        terms: vec![],
        fields: std::array::from_fn(|_| ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] }),
        graph,
    };
    let bytes = write_shard(&input).unwrap();
    // v13 needs at least tag+receiver+line per ref and tag+receiver+module
    // per alternating site (even ignoring its directory, skips and symbols).
    let old_lower_bound = (FILES * CALLS * 6) as usize;
    let len = section(&bytes, SEC_GRAPH).1;
    assert!(len * 4 < old_lower_bound * 3, "{len} vs {old_lower_bound}");
    let shard = open(bytes).unwrap();
    let names = Default::default();
    let view = shard.graph(&names);
    for file in &input.graph.files {
        for (i, expected) in file.refs.iter().enumerate() {
            let actual = view.file_ref(file.doc_id, i as u32).unwrap();
            assert_eq!(view.sym_str(actual.target_name.get()), Some(expected.target_name));
            assert_eq!(view.sym_str(actual.receiver.unwrap().get()), expected.receiver);
            assert_eq!(actual.line_and_flags, expected.line_and_flags);
            assert_eq!(actual.enclosing_idx, 0);
        }
    }
    for name in ["read", "write", "flush"] {
        let actual = view.refs_by_name(view.lookup_sym(name).unwrap()).collect::<Vec<_>>();
        let expected = input.graph.refs.iter().filter(|s| s.name == name);
        assert_eq!(actual.len(), expected.clone().count());
        for (site, source) in actual.iter().zip(expected) {
            assert_eq!((site.file_id, site.ref_idx), (source.doc_id, source.ref_idx));
            assert_eq!(view.sym_str(site.receiver.unwrap().get()), source.receiver);
            assert_eq!(view.sym_str(site.import_module_path.unwrap().get()), source.import_module_path);
        }
    }
}

#[test]
fn field_splits_lengths_and_posting_bases_are_checked() {
    let names = (0..140).map(|i| format!("key{i:03}")).collect::<Vec<_>>();
    let mut input = sample_input(Default::default());
    input.terms = names.iter().map(String::as_str).collect();
    input.fields[0] = field((0..70).map(|i| {
        let pairs: &[(u32, u32)] = if i % 4 == 0 { &[(7, 1), (40, 2)] } else { &[(7, 3)] };
        (i * 2, pairs)
    }).collect());
    let bytes = write_shard(&input).unwrap();
    let (at, _) = section(&bytes, SEC_FIELDS);
    let entries = at + usize_at(&bytes, at + 16).unwrap();
    let postings = at + usize_at(&bytes, at + 24).unwrap();
    assert!(postings - entries < 70 * 5);
    let shard = open(bytes.clone()).unwrap();
    for term in 0..140 {
        let df = (term % 2 == 0).then_some(if term % 8 == 0 { 2 } else { 1 });
        assert_eq!(shard.doc_freq(0, term), df);
    }
    let second = entries + 24 + u32_at(&bytes, entries + 12).unwrap() as usize;
    refuses(&bytes, "unordered split", |b| put_u32(b, entries + 8, 0));
    refuses(&bytes, "misdirected split", |b| b[entries + 12] ^= 1);
    refuses(&bytes, "wrong base", |b| b[second] ^= 1);
    refuses(&bytes, "nonzero first gap", |b| b[second + 8] = 1);
    refuses(&bytes, "wrong posting length", |b| b[second + 10] ^= 1);
}