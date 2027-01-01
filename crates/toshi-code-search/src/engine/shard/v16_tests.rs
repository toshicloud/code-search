//! Independently sealed v16 graph blocks: reject bad directories at open,
//! bad commitments and malformed records only when the block is requested.
use super::*;

pub(super) fn malformed(good: &[u8], part: usize, edit: impl FnOnce(&mut [u8])) {
    let (at, len) = graph_part(good, part);
    let dir = graph_part(
        good,
        if part == GP_REF_FRAMES {
            GP_REF_OFFSETS
        } else {
            GP_REFS_INDEX
        } + 1,
    )
    .0;
    let mut bad = good.to_vec();
    // Single-frame fixtures: recommit a raw variant in the same page.
    let mut raw = if good[at] == 0 {
        good[at + 1..at + len].to_vec()
    } else {
        let mut pos = at + 1;
        let size = read_varint(good, &mut pos).unwrap() as usize;
        miniz_oxide::inflate::decompress_to_vec_with_limit(&good[pos..at + len], size).unwrap()
    };
    edit(&mut raw);
    let frame_len = raw.len() + 1;
    let graph = section(good, SEC_GRAPH).0;
    let next = at + len;
    let end = graph_part(good, GP_SITE_FRAMES);
    let end = end.0 + end.1;
    bad.copy_within(next..end, at + frame_len);
    bad[at] = 0;
    bad[at + 1..at + frame_len].copy_from_slice(&raw);
    put_u32(&mut bad, graph + 16 * part + 8, frame_len as u32);
    if part == GP_REF_FRAMES {
        put_u32(
            &mut bad,
            graph + 16 * GP_SITE_FRAMES,
            (at + frame_len - graph) as u32,
        );
    }
    put_u32(&mut bad, dir + 16, frame_len as u32);
    let hash = sha256_bytes(&bad[at..at + frame_len]);
    bad[dir + 20..dir + 52].copy_from_slice(&hash);
    reseal(&mut bad);
    let shard = open(bad).expect("record checks are lazy");
    let names = Default::default();
    let view = shard.graph(&names);
    if part == GP_REF_FRAMES {
        assert!(view.file_ref(1, 0).is_none());
        assert_eq!(view.file_refs(1).count(), 0);
    } else {
        let sites = |id| view.refs_by_name(id).count();
        let original = open(good.to_vec()).unwrap();
        let scratch = Default::default();
        let valid = original.graph(&scratch);
        assert!(
            (1..=view.sym_count()).any(|id| valid.refs_by_name(id).count() > 0 && sites(id) == 0)
        );
    }
}

pub(super) fn bad_checkpoint(good: &[u8], part: usize, at: usize) {
    malformed(good, part, |raw| raw[at] ^= 1);
}

#[test]
fn decoded_frames_are_shared_accounted_and_released_on_idle() {
    let shard = open(sample_with(graph_input())).unwrap();
    let clone = shard.clone();
    assert_eq!(shard.owned_bytes(), 0);
    let names = Default::default();
    let view = shard.graph(&names);
    assert!(view.file_ref(1, 0).is_some());
    let refs = clone.owned_bytes();
    assert!(refs > 0);
    assert!((1..=view.sym_count()).any(|id| view.refs_by_name(id).next().is_some()));
    let graph = clone.owned_bytes();
    assert!(graph > refs);
    let mut borrow = Default::default();
    let bytes = shard.mentions_cached(1, &mut borrow).unwrap();
    assert!(clone.owned_bytes() > graph);
    clone.clear_decoded_caches();
    assert_eq!(shard.owned_bytes(), 0);
    assert_eq!(shard.mentions(1).unwrap(), bytes);
    assert!(shard.owned_bytes() > 0);
}

#[test]
fn graph_frames_authenticate_only_on_demand() {
    use crate::shard_store::{InMemoryShardStore, IndexShardStore};
    let store = InMemoryShardStore::new();
    let mut index = CodeSearchIndex::new();
    for doc in 0..33 {
        let body = (0..96)
            .map(|id| format!("    service.lookup_{id:03}();\n"))
            .collect::<String>();
        assert!(index.upsert_file(
            format!("worker{doc:02}.rs"),
            &format!("pub fn handle_{doc}() {{\n{body}}}")
        ));
    }
    assert!(index.seal_to_shard(&store, "graph"));
    let bytes = store.load_shard("graph").unwrap();
    let bytes = bytes.as_ref().as_ref();
    let (graph, len) = section(bytes, SEC_GRAPH);
    assert_eq!((graph + len) % GRAPH_PAGE, 0);
    assert_eq!(graph_part(bytes, GP_REF_FRAMES).0 % GRAPH_PAGE, 0);
    for (part, directory) in [
        (GP_REF_FRAMES, GP_REF_OFFSETS + 1),
        (GP_SITE_FRAMES, GP_REFS_INDEX + 1),
    ] {
        let (start, _) = graph_part(bytes, part);
        let (dir, _) = graph_part(bytes, directory);
        assert_eq!(bytes[start], 1);
        refuses(bytes, "unknown stride", |b| b[dir] ^= 1);
        refuses(bytes, "wrong entry count", |b| b[dir + 4] ^= 1);
        refuses(bytes, "nonzero first offset", |b| b[dir + 12] = 1);
        refuses(bytes, "empty first frame", |b| put_u32(b, dir + 16, 0));
        refuses(bytes, "offset out of bounds", |b| {
            put_u32(b, dir + 16, u32::MAX)
        });
        let mut bad_digest = bytes.to_vec();
        let stride = u32_at(bytes, dir).unwrap();
        let count = u32_at(bytes, dir + 4).unwrap();
        bad_digest[dir + 16 + 4 * count.div_ceil(stride) as usize] ^= 1;
        assert!(
            open(bad_digest).is_none(),
            "outer seal covers frame digests"
        );
        let mut bad = bytes.to_vec();
        bad[start + 3] ^= 1;
        let shard = open(bad).expect("frame excluded from outer seal");
        let names = Default::default();
        let view = shard.graph(&names);
        let handle = view.lookup_sym("handle_0").unwrap();
        assert_eq!(view.defs_by_name(handle).count(), 1);
        assert!(view.file_sym(0, 0).is_some());
        let sites = |name| view.refs_by_name(view.lookup_sym(name).unwrap()).count();
        assert_eq!(sites("lookup_095"), 33);
        assert!(view.file_ref(16, 0).is_some());
        assert_eq!(
            sites("lookup_000"),
            if part == GP_SITE_FRAMES { 0 } else { 33 }
        );
        assert_eq!(view.file_ref(0, 0).is_some(), part != GP_REF_FRAMES);
    }
}
