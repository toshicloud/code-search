//! v15 directory, block bounds and compression.
use super::*;
use crate::shard_store::{InMemoryShardStore, IndexShardStore};

#[test]
fn blocks_compress_and_verify_on_demand() {
    let store = InMemoryShardStore::new();
    let mut index = CodeSearchIndex::new();
    for i in 0..33 {
        let body = format!(
            "fn worker_{i}() {{\n{}}}\n",
            "    let x = service.process(value); log!(\"{}\", x); submit(x);\n".repeat(32)
        );
        assert!(index.upsert_file(format!("worker{i:02}.rs"), &body));
    }
    assert!(index.seal_to_shard(&store, "blocks"));
    let bytes = store.load_shard("blocks").unwrap();
    let bytes = bytes.as_ref().as_ref();
    let (at, len) = section(bytes, SEC_MENTIONS);
    let shard = &index.base.as_ref().unwrap().shard;
    let raw: usize = (0..33).map(|id| shard.mentions(id).unwrap().len()).sum();
    assert!(3 * len < raw, "encoded {len}, raw {raw}");
    let payload = at + usize_at(bytes, at + 24).unwrap();
    let offsets = at + usize_at(bytes, at + 16).unwrap();
    assert_eq!(u32_at(bytes, at + 4), Some(3));
    assert_eq!(bytes[payload], 1);
    refuses(bytes, "empty second block", |b| {
        let end = u32_at(b, offsets + 4).unwrap();
        put_u32(b, offsets + 8, end);
    });
    let mut corrupt = bytes.to_vec();
    corrupt[payload + 5] ^= 0x80;
    let lazy = open(corrupt).expect("cold block not read at open");
    assert!(lazy.mentions(0).is_none());
    assert_eq!(lazy.mentions(16), shard.mentions(16));

    // Recommit malformed frames to exercise the decoder, not just its hash.
    let first_end = payload + u32_at(bytes, offsets + 4).unwrap() as usize;
    for prefix in [
        &[2][..],
        &[1, 255, 255, 255, 255, 15],
        &[1, 1],
        &[0, 0xff, 0xff, 0xff, 0xff, 15],
    ] {
        let mut bad = bytes.to_vec();
        bad[payload..payload + prefix.len()].copy_from_slice(prefix);
        let digest = sha256_bytes(&bad[payload..first_end]);
        bad[offsets + 16..offsets + 48].copy_from_slice(&digest);
        reseal(&mut bad);
        let lazy = open(bad).unwrap();
        assert!(lazy.mentions(0).is_none());
        assert_eq!(lazy.mentions(32), shard.mentions(32));
    }
}
