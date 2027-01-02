//! Unit and shard roundtrip tests for safe scalar BP128 posting compression.

use super::*;

    fn unpack_128(bytes: &[u8], width: u8, out: &mut [u32; BP128_BLOCK_SIZE]) -> Option<usize> {
        for (i,v) in out.iter_mut().enumerate() { *v = lane(bytes,width,i)?; }
        Some(packed_len(out.len(),width))
    }

    #[test]
    fn pack_unpack_roundtrips_every_bitwidth_0_to_32() {
        for width in 0u8..=32 {
            let mask = if width == 32 { u32::MAX } else { (1u32 << width) - 1 };
            let mut input = [0u32; BP128_BLOCK_SIZE];
            for (i, slot) in input.iter_mut().enumerate() {
                let raw = ((i as u32).wrapping_mul(2_654_435_761)) ^ (i as u32 >> 1);
                *slot = raw & mask;
            }
            if width > 0 {
                // Force the highest bit of `width` to be exercised.
                input[127] = 1u32 << (width - 1);
                assert_eq!(bit_width(&input), width);
            } else {
                assert_eq!(bit_width(&input), 0);
            }
            let mut buf = Vec::new();
            pack(input.into_iter(), width, &mut buf);
            assert_eq!(buf.len(), packed_len(128, width));
            let mut out = [u32::MAX; BP128_BLOCK_SIZE];
            assert_eq!(unpack_128(&buf, width, &mut out), Some(buf.len()));
            assert_eq!(out, input);
        }
    }

    #[test]
    fn unpack_rejects_invalid_width_and_truncated_buffers() {
        let mut out = [0u32; BP128_BLOCK_SIZE];
        assert_eq!(unpack_128(&[0u8; 512], 33, &mut out), None);
        assert_eq!(unpack_128(&[0u8; 15], 1, &mut out), None);
        assert_eq!(unpack_128(&[0u8; 511], 32, &mut out), None);
        assert_eq!(unpack_128(&[], 0, &mut out), Some(0));
    }

    #[test]
    fn doc_and_field_lists_roundtrip_boundary_lengths_and_skip() {
        for &len in &[16usize, 17, 127, 128, 129, 255, 256, 513] {
            let docs: Vec<u32> = (0..len as u32).map(|i| i * 5 + (i % 5)).collect();
            let pairs: Vec<(u32, u32)> = docs.iter().enumerate().map(|(i, &d)| (d, (i % 17 + 1) as u32)).collect();
            let max_doc = *docs.last().unwrap() as usize + 1;

            let mut doc_buf = Vec::new();
            encode_doc_list(&docs, &mut doc_buf).unwrap();
            assert_eq!(Bp128DocCursor::validate(&doc_buf, 0, len as u32, max_doc), Some(doc_buf.len()));
            let mut dc = Bp128DocCursor::new(&doc_buf, 0, len as u32).unwrap();
            let decoded_docs: Vec<u32> = std::iter::from_fn(|| dc.next_doc()).collect();
            assert_eq!(decoded_docs, docs);
            assert_eq!(dc.pos(), doc_buf.len());

            // Test skip_to across block boundaries and past the end.
            let mut dc_skip = Bp128DocCursor::new(&doc_buf, 0, len as u32).unwrap();
            let probe = docs[len / 2];
            assert_eq!(dc_skip.skip_to(probe), Some(probe));
            assert_eq!(dc_skip.skip_to(u32::MAX), None);

            let mut field_buf = Vec::new();
            encode_field_list(&pairs, &mut field_buf).unwrap();
            assert_eq!(Bp128FieldCursor::validate(&field_buf, 0, len as u32, max_doc), Some(field_buf.len()));
            let mut fc = Bp128FieldCursor::new(&field_buf, 0, len as u32).unwrap();
            let decoded_pairs: Vec<(u32, u32)> = std::iter::from_fn(|| fc.next_pair()).collect();
            assert_eq!(decoded_pairs, pairs);
            assert_eq!(fc.pos(), field_buf.len());

            let mut fc_skip = Bp128FieldCursor::new(&field_buf, 0, len as u32).unwrap();
            let target = pairs[len - 1];
            assert_eq!(fc_skip.skip_to(target.0), Some(target));
            assert_eq!(fc_skip.skip_to(target.0 + 1), None);
        }
    }

    #[test]
    fn corrupt_headers_widths_and_truncations_return_none() {
        let docs: Vec<u32> = (0..256u32).map(|i| i * 2).collect();
        let mut doc_buf = Vec::new();
        encode_doc_list(&docs, &mut doc_buf).unwrap();
        assert_eq!(Bp128DocCursor::validate(&doc_buf[..doc_buf.len() - 1], 0, 256, 1000), None);
        // Corrupt bitwidth of block 0 to 33.
        let mut bad_width = doc_buf.clone();
        bad_width[2 * SKIP_ENTRY_LEN] = 33;
        assert_eq!(Bp128DocCursor::validate(&bad_width, 0, 256, 1000), None);
        // Corrupt skip table last_doc.
        let mut bad_last = doc_buf.clone();
        bad_last[0..4].copy_from_slice(&999u32.to_le_bytes());
        assert_eq!(Bp128DocCursor::validate(&bad_last, 0, 256, 1000), None);
        // Doc id out of bounds.
        assert_eq!(Bp128DocCursor::validate(&doc_buf, 0, 256, 510), None);
        // Below the v17 threshold.
        assert!(encode_doc_list(&docs[..15], &mut Vec::new()).is_err());

        let pairs: Vec<(u32, u32)> = docs.iter().map(|&d| (d, 3)).collect();
        let mut field_buf = Vec::new();
        encode_field_list(&pairs, &mut field_buf).unwrap();
        assert_eq!(Bp128FieldCursor::validate(&field_buf[..field_buf.len() - 1], 0, 256, 1000), None);
        let mut bad_tf_width = field_buf.clone();
        let tf_width_at = 2 * SKIP_ENTRY_LEN + 1 + packed_len(128, bytes_width(&field_buf, 2 * SKIP_ENTRY_LEN));
        bad_tf_width[tf_width_at] = 33;
        assert_eq!(Bp128FieldCursor::validate(&bad_tf_width, 0, 256, 1000), None);
        assert!(encode_field_list(&pairs[..15], &mut Vec::new()).is_err());
    }

    #[test]
    fn full_shard_roundtrips_bp128_fields_and_sparse_trigrams() {
        use crate::engine::shard::{
            FIELD_BODY, FIELD_COUNT, ImmutableShard, ShardDocInput, ShardFieldInput,
            ShardGraphInput, ShardInput, write_shard,
        };
        use std::sync::Arc;

        // 1,200 docs so df = 128..=150 stays strictly in BP128 trigram range (128 <= df <= doc_count/8 = 150).
        const DOCS: usize = 1200;
        let paths: Vec<String> = (0..DOCS).map(|i| format!("src/f{i:04}.rs")).collect();
        let contents: Vec<String> = (0..DOCS)
            .map(|i| {
                let rare = if i < 140 { " qzx" } else { "" };
                let edge = if i < 128 { " wvk" } else { "" };
                format!("fn f{i}() {{}}{rare}{edge}\n")
            })
            .collect();
        let docs: Vec<ShardDocInput<'_>> = (0..DOCS)
            .map(|i| ShardDocInput {
                doc_id: i as u32,
                path: &paths[i],
                content: contents[i].as_bytes(),
                raw_len: contents[i].len(),
                content_deflated: false,
                precomputed_trigrams: None,
                sha256: None,
                sha256_ascii: None,
                total_lines: 1,
                field_lens: [0, 0, 0, 0, 1],
                is_test_file: false,
                body_truncated: false,
                class: Default::default(),
                fallback_symbols: &[],
                fallback_symbol_is_test: &[],
            })
            .collect();

        let posting_lens = [127usize, 128, 129, 255, 256, 513];
        let terms: Vec<String> = posting_lens.iter().map(|n| format!("t{n}")).collect();
        let term_refs: Vec<&str> = terms.iter().map(String::as_str).collect();
        let posting_vecs: Vec<Vec<(u32, u32)>> = posting_lens
            .iter()
            .enumerate()
            .map(|(ti, &len)| {
                (0..len)
                    .map(|j| ((j * 2) as u32, ((j + ti) % 9 + 1) as u32))
                    .collect()
            })
            .collect();
        let mut fields: [ShardFieldInput<'_>; FIELD_COUNT] =
            std::array::from_fn(|_| ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] });
        fields[FIELD_BODY] = ShardFieldInput {
            total_tokens: posting_vecs.iter().map(|v| v.len()).sum(),
            doc_count: DOCS,
            postings: posting_vecs
                .iter()
                .enumerate()
                .map(|(ti, v)| (ti as u32, v.as_slice()))
                .collect(),
        };

        let shard_bytes = write_shard(&ShardInput {
            docs,
            terms: term_refs,
            fields,
            graph: ShardGraphInput::default(),
        })
        .expect("write bp128 shard");
        let shard = ImmutableShard::open(Arc::new(shard_bytes)).expect("open bp128 shard");

        for (ti, expected) in posting_vecs.iter().enumerate() {
            let tid = shard.lookup_term(&terms[ti]).expect("term id");
            assert_eq!(shard.doc_freq(FIELD_BODY, tid), Some(expected.len() as u32));
            let got: Vec<(u32, u32)> = shard.postings(FIELD_BODY, tid).expect("cursor").collect();
            assert_eq!(&got, expected, "posting mismatch for df={}", expected.len());
            // Exercise skip_to directly on the cursor.
            let mut cur = shard.postings(FIELD_BODY, tid).expect("cursor");
            let probe = expected[expected.len() / 2];
            assert_eq!(cur.skip_to(probe.0), Some(probe));
        }

        // Verify BP128 trigram postings (df = 140 and df = 128, both <= 1200/8 = 150).
        let q_qzx = crate::engine::shard::trigram::extract_trigram_query("qzx", true, false).expect("qzx");
        let qzx_hits = shard.trigram_candidates(&q_qzx).expect("qzx hits");
        assert_eq!(qzx_hits, (0..140u32).collect::<Vec<_>>());

        let q_wvk = crate::engine::shard::trigram::extract_trigram_query("wvk", true, false).expect("wvk");
        let wvk_hits = shard.trigram_candidates(&q_wvk).expect("wvk hits");
        assert_eq!(wvk_hits, (0..128u32).collect::<Vec<_>>());
    }

    fn bytes_width(buf: &[u8], at: usize) -> u8 {
        buf[at]
    }
