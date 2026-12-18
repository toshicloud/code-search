//! Exercise the import boundary with protobuf bytes, independent of any SCIP SDK.

use super::*;

const RUN: &str = "scip-rust cargo pkg 0.1.0 app/Runner#run().";
const READ: &str = "scip-rust cargo pkg 0.1.0 io/read().";
const TRAIT: &str = "scip-rust cargo pkg 0.1.0 io/MyTrait#";

fn varint(mut n: u64) -> Vec<u8> {
    let mut bytes = vec![];
    while n >= 128 {
        bytes.push(n as u8 | 128);
        n >>= 7;
    }
    bytes.push(n as u8);
    bytes
}

fn int(field: u8, n: u64) -> Vec<u8> {
    let mut bytes = vec![field << 3];
    bytes.extend(varint(n));
    bytes
}

fn blob(field: u8, payload: impl AsRef<[u8]>) -> Vec<u8> {
    let payload = payload.as_ref();
    let mut bytes = vec![field << 3 | 2];
    bytes.extend(varint(payload.len() as u64));
    bytes.extend(payload);
    bytes
}

fn packed(field: u8, coords: &[u64]) -> Vec<u8> {
    blob(
        field,
        coords.iter().copied().flat_map(varint).collect::<Vec<_>>(),
    )
}

fn unpacked(field: u8, coords: &[u64]) -> Vec<u8> {
    coords.iter().flat_map(|&n| int(field, n)).collect()
}

fn site(symbol: &str, role: u64, coords: Vec<u8>) -> Vec<u8> {
    blob(2, [coords, blob(2, symbol), int(3, role)].concat())
}

fn def(symbol: &str, line: u64) -> Vec<u8> {
    site(symbol, 1, packed(1, &[line, 0, 3]))
}

fn reference(symbol: &str, line: u64) -> Vec<u8> {
    site(symbol, 0, unpacked(1, &[line, 1, line, 5]))
}

fn doc(path: &str, mut fields: Vec<u8>) -> Vec<u8> {
    // The path need not precede the occurrences on the wire.
    fields.extend(blob(1, path));
    blob(2, fields)
}

#[test]
fn forward_calls_use_one_based_lines_and_innermost_enclosing_definition() {
    let nested = "scip-rust cargo pkg 0.1.0 app/Runner#`inner.fn`().";
    let outer_range = [packed(1, &[2, 0, 2, 3]), unpacked(7, &[1, 0, 10, 4])].concat();
    let inner_range = [unpacked(1, &[4, 0, 3]), packed(7, &[4, 0, 6, 3])].concat();
    let app = doc(
        "./src\\app.rs",
        [
            reference(READ, 5),
            site(nested, 1, inner_range),
            site(RUN, 1, outer_range),
            site(READ, 0, packed(1, &[9, 0, 4])),
            reference(READ, 11),
            reference(READ, 5),
            reference(RUN, 2),
        ]
        .concat(),
    );
    let io = doc(
        "src/io.rs",
        [
            blob(3, [blob(6, "read_file"), blob(1, READ)].concat()),
            def(READ, 130),
        ]
        .concat(),
    );
    let edges = import_scip_bytes(&[app, io].concat(), |_| true).unwrap();
    let expected = |caller_line, name: Option<&str>| CompilerEdge {
        caller_path: "src/app.rs".into(),
        caller_line,
        caller_symbol: name.map(str::to_owned),
        callee_path: "src/io.rs".into(),
        callee_line: 131,
        callee_symbol: "read_file".into(),
        kind: CompilerEdgeKind::Calls,
        source: EdgeSource::Scip,
        confidence: 98,
    };
    assert_eq!(
        edges,
        [
            expected(6, Some("inner.fn")),
            expected(10, Some("run")),
            expected(12, None)
        ]
    );
}

#[test]
fn explicit_body_owns_calls_despite_a_global_parameter_definition() {
    let outer = "scip-rust cargo pkg 0.1.0 app/outer().";
    let param = "scip-rust cargo pkg 0.1.0 app/outer().(param)";
    let target = "scip-rust cargo pkg 0.1.0 app/target().";
    let body = [packed(1, &[0, 3, 8]), packed(7, &[0, 0, 10, 1])].concat();
    let app = doc(
        "app.rs",
        [
            site(param, 1, packed(1, &[0, 9, 14])),
            site(outer, 1, body),
            reference(target, 5),
            reference(target, 11),
        ]
        .concat(),
    );
    let index = [app, doc("lib.rs", def(target, 0))].concat();
    let edges = import_scip_bytes(&index, |_| true).unwrap();
    assert_eq!(edges.len(), 2);
    assert_eq!(edges[0].kind, CompilerEdgeKind::Calls);
    assert_eq!(edges[0].caller_line, 6);
    assert_eq!(edges[0].caller_symbol.as_deref(), Some("outer"));
    assert_eq!(edges[1].caller_symbol, None);
}

#[test]
fn equal_start_explicit_spans_restore_the_outer_at_the_inner_end_column() {
    let body = |end| [packed(1, &[0, 4, 5]), packed(7, &[0, 2, end])].concat();
    let index = doc(
        "app.rs",
        [
            site("inner", 1, body(8)),
            site("outer", 1, body(12)),
            site("param", 1, packed(1, &[0, 5, 7])),
        ]
        .concat(),
    );
    let docs = documents(&index, |_| true).unwrap();
    let defs = definitions(&docs).unwrap();
    let owners = Owners::build(&docs[0], &defs).unwrap();
    assert_eq!(owners.at((0, 1)), None);
    assert_eq!(owners.at((0, 6)), Some("inner"));
    assert_eq!(owners.at((0, 8)), Some("outer"));
    assert_eq!(owners.at((0, 12)), None);
}

#[test]
fn repeated_definitions_use_one_span_and_only_unique_spans_spend_the_budget() {
    let index = doc(
        "app.rs",
        [
            def("f", 0).repeat(1024),
            def("g", 0),
            def("f", 1),
            site(
                "f",
                1,
                [packed(1, &[0, 1, 2]), packed(7, &[0, 0, 3])].concat(),
            ),
        ]
        .concat(),
    );
    let docs = documents(&index, |_| true).unwrap();
    let defs = definitions(&docs).unwrap();
    assert_eq!(defs.len(), 2);
    let spans = definition_spans(&docs[0], &defs, 2).unwrap();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].name, "f");
    assert!(spans[0].has_explicit_enclosing);
    assert_eq!(spans[1].name, "g");
    assert_eq!(
        definition_spans(&docs[0], &defs, MAX_SCIP_DEFS)
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn implements_requires_two_workspace_definitions_and_an_implementation_flag() {
    let relation = |target, flag| blob(4, [blob(1, target), int(2, 1), int(3, flag)].concat());
    let info = blob(
        3,
        [
            relation(READ, 0),
            relation(TRAIT, 1),
            relation("missing", 1),
            blob(1, RUN),
        ]
        .concat(),
    );
    let index = [
        doc("impl.rs", [def(RUN, 7), info].concat()),
        doc("io.rs", [def(TRAIT, 2), def(READ, 4)].concat()),
    ]
    .concat();
    assert_eq!(
        import_scip_bytes(&index, |_| true).unwrap(),
        [CompilerEdge {
            caller_path: "impl.rs".into(),
            caller_line: 8,
            caller_symbol: Some("run".into()),
            callee_path: "io.rs".into(),
            callee_line: 3,
            callee_symbol: "MyTrait".into(),
            kind: CompilerEdgeKind::Implements,
            source: EdgeSource::Scip,
            confidence: 100,
        }]
    );
    assert!(
        import_scip_bytes(&index, |path| path != "io.rs")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn unsafe_and_denied_documents_cannot_contribute_either_endpoint() {
    let mut index = vec![];
    for path in [
        "",
        "../secret.rs",
        "/etc/passwd",
        "a/../b.rs",
        "nul\0.rs",
        "./C:foo",
        "a\\..\\b.rs",
        "\\\\host\\x",
        ".\\blocked.rs",
    ] {
        index.extend(doc(path, [def(TRAIT, 0), reference(READ, 1)].concat()));
    }
    index.extend(doc(
        "./good.rs",
        [def(READ, 0), reference(TRAIT, 3), reference(READ, 4)].concat(),
    ));
    let edges = import_scip_bytes(&index, |path| {
        assert!(matches!(path, "blocked.rs" | "good.rs"));
        path != "blocked.rs"
    })
    .unwrap();
    assert_eq!(edges.len(), 1);
    let edge = &edges[0];
    assert_eq!(
        (&*edge.caller_path, &*edge.callee_path, edge.caller_line),
        ("good.rs", "good.rs", 5)
    );
}

#[test]
fn rejects_malformed_fields_inside_their_own_message_boundaries() {
    use ScipError::*;
    let bad = |bytes: &[u8], error| assert_eq!(import_scip_bytes(bytes, |_| true), Err(error));
    for bytes in [
        &[0x80][..],
        &[8, 0x80],
        &[9, 0],
        &[13, 1, 2, 3],
        &[18, 2, 8],
    ] {
        bad(bytes, Truncated);
    }
    bad(&[0x80; 10], InvalidVarint);
    bad(
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2],
        InvalidVarint,
    );
    bad(&[0], InvalidFieldNumber);
    for wire in [3, 4, 6, 7] {
        bad(&[8 | wire], InvalidWireType(wire));
    }
    bad(&blob(2, blob(1, [0xff])), InvalidUtf8);
    bad(&doc("x", blob(2, blob(2, [0xff]))), InvalidUtf8);
    bad(&doc("x", blob(3, blob(6, [0xff]))), InvalidUtf8);
    bad(&doc("x", blob(3, blob(4, blob(1, [0xff])))), InvalidUtf8);
    bad(&doc("x", site(RUN, 1, blob(1, [0x80]))), Truncated);
    bad(
        &doc("x", site(RUN, 1, packed(1, &[0, 1]))),
        CorruptMessage("invalid occurrence range"),
    );
    let len = MAX_SCIP_BYTES + 1;
    bad(
        &vec![0; len],
        TooLarge {
            len,
            max: MAX_SCIP_BYTES,
        },
    );
}

#[test]
fn skips_unknown_fields_locals_and_imports_and_infers_between_definitions() {
    let unknown = [
        int(12, u64::MAX),
        vec![13 << 3 | 1, 0, 1, 2, 3, 4, 5, 6, 7],
        blob(14, [0xff]),
        vec![15 << 3 | 5, 8, 9, 10, 11],
    ]
    .concat();
    let app = doc(
        "app.rs",
        [
            unknown.clone(),
            def(RUN, 1),
            def("local 1", 2),
            reference("local 1", 3),
            site(READ, 2, packed(1, &[3, 0, 1])),
            def(TRAIT, 5),
            reference(READ, 4),
            reference(READ, 5),
        ]
        .concat(),
    );
    let index = [
        unknown,
        blob(1, [0xff]),
        blob(3, [0xff]),
        app,
        doc("io.rs", def(READ, 0)),
    ]
    .concat();
    let edges = import_scip_bytes(&index, |_| true).unwrap();
    let calls: Vec<_> = edges
        .iter()
        .map(|e| {
            (
                e.caller_line,
                e.caller_symbol.as_deref(),
                e.callee_symbol.as_str(),
            )
        })
        .collect();
    assert_eq!(
        calls,
        [(5, Some("run"), "read"), (6, Some("MyTrait"), "read")]
    );
}

#[test]
fn caps_unique_edges_not_occurrences() {
    let mut fields = def("f", 0);
    fields.extend(reference("f", 1));
    for line in 1..=MAX_COMPILER_EDGES + 1 {
        let n = varint(line as u64);
        fields.extend([18, n.len() as u8 + 7, 10, n.len() as u8 + 2]);
        fields.extend(n);
        fields.extend([0, 1, 18, 1, b'f']);
    }
    let edges = import_scip_bytes(&doc("x", fields), |_| true).unwrap();
    assert_eq!(edges.len(), MAX_COMPILER_EDGES);
    assert_eq!(edges.last().unwrap().caller_line, MAX_COMPILER_EDGES + 1);
}
