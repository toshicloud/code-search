//! TSHCS001 v4, Stage 1: wire layout, conservative candidates and extraction.

use std::sync::Arc;


use super::trigram::TrigramQuery::{All, And, Any};
use super::trigram::{
    EXACT_CASE_BIT, MAX_TRIGRAMS_PER_DOC, TrigramQuery, extract_trigram_query, pack_exact_trigram, pack_trigram,
};
use super::*;

fn bytes(texts: &[&str], customize: impl FnOnce(&mut [ShardDocInput<'_>])) -> Vec<u8> {
    let paths: Vec<_> = (0..texts.len()).map(|i| format!("{i:05}.rs")).collect();
    let mut docs: Vec<_> = texts
        .iter()
        .zip(&paths)
        .enumerate()
        .map(|(i, (text, path))| ShardDocInput {
            doc_id: 3 * i as u32 + 11,
            path,
            content: text.as_bytes(),
            raw_len: text.len(),
            content_deflated: false,
            precomputed_trigrams: None,
            sha256: None,
            sha256_ascii: None,
            total_lines: 1,
            field_lens: [0; FIELD_COUNT],
            is_test_file: false,
            body_truncated: false,
            class: Default::default(),
            fallback_symbols: &[],
            fallback_symbol_is_test: &[],
        })
        .collect();
    customize(&mut docs);
    docs.reverse();
    write_shard(&ShardInput {
        docs,
        terms: vec![],
        fields: std::array::from_fn(|_| ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] }),
        graph: ShardGraphInput::default(),
    })
    .unwrap()
}

fn shard(texts: &[&str]) -> ImmutableShard {
    ImmutableShard::open(Arc::new(bytes(texts, |_| {}))).unwrap()
}

fn section(raw: &[u8]) -> (usize, usize) {
    let dir = HEADER_FIXED_LEN + 7 * DIR_ENTRY_LEN;
    assert_eq!(u32_at(raw, dir), Some(8));
    (usize_at(raw, dir + 4).unwrap(), usize_at(raw, dir + 12).unwrap())
}

fn edited(raw: &[u8], at: usize, value: &[u8]) -> Option<ImmutableShard> {
    let mut data = raw.to_vec();
    data[at..at + value.len()].copy_from_slice(value);
    super::tests::reseal(&mut data);
    ImmutableShard::open(Arc::new(data))
}

fn tg(s: &str) -> u32 {
    let b = s.as_bytes();
    pack_trigram(b[0], b[1], b[2])
}

const fn exact_tg(s: &str) -> u32 {
    let b = s.as_bytes();
    match pack_exact_trigram(b[0], b[1], b[2]) {
        Some(k) => k,
        None => panic!("trigram with ASCII uppercase"),
    }
}

fn query(s: &str) -> Option<TrigramQuery> {
    extract_trigram_query(s, false, true)
}

#[test]
fn prepared_and_fallback_trigrams_write_identical_sections() {
    const DOC0_KEYS: [u32; 6] = [
        0x616263,
        0x626361,
        0x636162,
        exact_tg("ABC"),
        exact_tg("BCa"),
        exact_tg("Cab"),
    ];
    let texts = ["ABCabcabc", "aa", "Kilo", "ſame", "truncated"];
    let fallback = bytes(&texts, |docs| docs[4].body_truncated = true);
    let prepared = bytes(&texts, |docs| {
        docs[4].body_truncated = true;
        for doc in docs.iter() {
            let keys = trigram::extract_doc_trigrams(doc.content, doc.body_truncated);
            assert_eq!(keys, write::doc_trigrams(doc));
        }
        docs[0].precomputed_trigrams = Some(Some(&DOC0_KEYS));
        docs[1].precomputed_trigrams = Some(Some(&[]));
        for doc in &mut docs[2..] {
            doc.precomputed_trigrams = Some(None);
        }
    });
    assert_eq!(fallback, prepared);
    // An unusable deflate stream would force fallback to mark this document unindexed.
    let precomputed = bytes(&["abc"], |docs| {
        docs[0].content_deflated = true;
        docs[0].precomputed_trigrams = Some(Some(&[0x616263]));
    });
    let index = ImmutableShard::open(Arc::new(precomputed)).unwrap();
    assert_eq!(index.trigram_df(tg("abc")), 1);
    assert_eq!(index.trigram_unindexed_count(), 0);
}

#[test]
fn fresh_and_strict_open_return_identical_records_and_candidates() {
    let raw = bytes(&["ABC", "abc", "def", "K", "ſame"], |_| {});
    let strict = ImmutableShard::open(Arc::new(raw.clone())).unwrap();
    let fresh = ImmutableShard::open_fresh(Arc::new(raw.clone())).unwrap();
    assert_eq!(fresh.doc_count(), strict.doc_count());
    for id in 0..strict.doc_count() {
        assert_eq!(fresh.doc(id), strict.doc(id));
        assert_eq!(fresh.content(id), strict.content(id));
    }
    assert_eq!(fresh.trigram_unindexed_count(), strict.trigram_unindexed_count());
    for key in ["abc", "def", "xyz"] {
        let query = All(vec![tg(key)]);
        assert_eq!(fresh.trigram_candidates(&query), strict.trigram_candidates(&query));
    }
    let (off, _) = section(&raw);
    let mut bad = raw;
    bad[off + 8] ^= 1;
    assert!(ImmutableShard::open_fresh(Arc::new(bad)).is_none());
}

#[test]
fn tight_layout_dense_bitsets_and_v3_rejection() {
    let raw = bytes(&["ABC", "abc", "def", "a"], |_| {});
    assert_eq!(u32_at(&raw, 8), Some(VERSION));
    assert_eq!(u32_at(&raw, 16), Some(10));
    assert!(edited(&raw, 8, &3u32.to_le_bytes()).is_none());
    assert!(edited(&raw, 8, &4u32.to_le_bytes()).is_none());
    assert!(edited(&raw, 8, &5u32.to_le_bytes()).is_none());
    let (off, len) = section(&raw);
    assert_eq!(len, 40 + 24 + 1 + 8);
    let s = &raw[off..off + len];
    assert_eq!(u32_at(s, 0), Some(2));
    assert_eq!(u32_at(s, 4), Some(1));
    for (at, value) in [
        (8, 40),
        (16, 64),
        (24, 1),
        (32, 65),
        (44, FLAG_BITSET | 2),
        (56, META_INLINE | (2 << 32) | 1),
        (65, 0),
    ] {
        assert_eq!(u64_at(s, at), Some(value));
    }
    assert_eq!(u32_at(s, 40), Some(0x616263));
    assert_eq!(u32_at(s, 52), Some(tg("def")));
    assert_eq!(&s[64..65], &[3]);
    let index = ImmutableShard::open(Arc::new(raw)).unwrap().clone();
    assert_eq!(index.trigram_section_len(), len);
    assert_eq!(index.trigram_entry_count(), 2);
    assert_eq!(index.trigram_df(tg("AbC")), 2);
    assert_eq!(index.trigram_df(exact_tg("ABC")), 2);
    assert_eq!(index.trigram_df(tg("def")), 1);
    assert_eq!(index.trigram_df(tg("zzz")), 0);
    assert_eq!(index.trigram_candidates(&All(vec![tg("def")])), Some(vec![2]));
    assert_eq!(index.trigram_candidates(&All(vec![exact_tg("ABC")])), Some(vec![0, 1]));
    let empty = shard(&[]);
    assert_eq!(empty.trigram_section_len(), 40);
    assert_eq!(empty.trigram_candidates(&All(vec![tg("abc")])), Some(vec![]));
}

#[test]
fn stream_intersections_and_unions_across_words_and_multibyte_deltas() {
    let mut texts = vec!["abc"; 301];
    texts[1] = "abc def";
    texts[131] = "def ghi";
    texts[199] = "ghi abc";
    texts[300] = "abc ghi def";
    let raw = bytes(&texts, |docs| {
        for i in [0, 63, 64, 299] {
            docs[i].body_truncated = true;
        }
    });
    let index = ImmutableShard::open(Arc::new(raw)).unwrap();
    let (a, b, c) = (tg("abc"), tg("def"), tg("ghi"));
    assert_eq!(index.trigram_unindexed_count(), 4);
    assert_eq!(index.trigram_df(a), 296);
    assert_eq!(index.trigram_candidates(&All(vec![a, b, c])), Some(vec![0, 63, 64, 131, 299, 300]));
    let union = Any(vec![All(vec![a, c]), All(vec![b, c])]);
    assert_eq!(index.trigram_candidates(&union), Some(vec![0, 63, 64, 131, 199, 299, 300]));
    let both = And(vec![union, All(vec![b]), All(vec![])]);
    assert_eq!(index.trigram_candidates(&both), Some(vec![0, 63, 64, 131, 299, 300]));
    assert_eq!(index.trigram_candidates(&All(vec![a, tg("xxx")])), Some(vec![0, 63, 64, 299]));
    assert_eq!(index.trigram_candidates(&And(vec![All(vec![])])), None);
    assert_eq!(index.trigram_candidates(&Any(vec![All(vec![a]), All(vec![])])), None);
}

#[test]
fn incomplete_or_unicode_fold_sensitive_docs_are_never_filtered() {
    static COMPRESSED: std::sync::LazyLock<Vec<u8>> =
        std::sync::LazyLock::new(|| miniz_oxide::deflate::compress_to_vec(b"foo", 1));
    let raw = bytes(&["foo", "foo", "foo", "Key", "ſun", "bar"], |docs| {
        docs[0].body_truncated = true;
        for doc in &mut docs[1..3] {
            doc.content_deflated = true;
            doc.content = &COMPRESSED;
        }
        docs[2].raw_len = 2;
    });
    let index = ImmutableShard::open(Arc::new(raw)).unwrap();
    assert_eq!(index.trigram_unindexed_count(), 4);
    assert_eq!(index.trigram_df(tg("foo")), 1);
    assert_eq!(index.trigram_candidates(&All(vec![tg("foo")])), Some(vec![0, 1, 2, 3, 4]));
    assert_eq!(index.trigram_candidates(&All(vec![tg("zzz")])), Some(vec![0, 2, 3, 4]));
}

#[test]
fn unique_trigram_limit_is_inclusive() {
    // A de Bruijn sequence: concatenate the length-one and length-three Lyndon words over
    // 52 lowercase/punctuation ASCII symbols (no uppercase, so each window adds exactly one key;
    // 52^3 = 140_608 > MAX_TRIGRAMS_PER_DOC).
    let symbols: Vec<u8> = (b'!'..=b'@').chain(b'a'..=b't').collect();
    assert_eq!(symbols.len(), 52);
    let mut text = String::new();
    for (ai, &a) in symbols.iter().enumerate() {
        text.push(char::from(a));
        for &b in &symbols[ai..] {
            for &c in &symbols[ai + 1..] {
                text.extend([a, b, c].map(char::from));
            }
        }
    }
    let end = MAX_TRIGRAMS_PER_DOC + 2;
    let repeated = "y".repeat(end + 1);
    let index = shard(&[&text[..end], &text[..=end], &repeated]);
    assert_eq!(index.trigram_unindexed_count(), 1);
    assert_eq!(index.trigram_candidates(&All(vec![tg("zzz")])), Some(vec![1]));
    assert_eq!(index.trigram_df(tg("yyy")), 1);
}

#[test]
fn refuses_malformed_headers_keys_metas_and_padding_even_when_resealed() {
    let raw = bytes(&["abc", "ABC", "def"], |_| {});
    let (off, len) = section(&raw);
    let dir_len = HEADER_FIXED_LEN + 7 * DIR_ENTRY_LEN + 12;
    for n in [39, len - 1] {
        assert!(edited(&raw, dir_len, &(n as u64).to_le_bytes()).is_none());
    }
    // Entries are: 40 = tg("abc"), 52 = tg("def"), postings at 64, bits at 65.
    for (at, n) in [
        (0, u32::MAX),
        (4, 0),
        (40, tg("def")),
        (40, 0x414243),
        (52, EXACT_CASE_BIT),
        (52, EXACT_CASE_BIT | 0x616263),
        (52, 1 << 25),
    ] {
        assert!(edited(&raw, off + at, &n.to_le_bytes()).is_none(), "offset {at}, value {n:#x}");
    }
    for (at, n) in [
        (8, 41),
        (16, 77),
        (24, u64::MAX),
        (32, 79),
        (44, 1),
        (44, 4),
        (44, (2 << 32) | 2),
        (56, META_INLINE | 2),
        (56, META_INLINE | (3 << 32) | 1),
        (65, 1 << 3),
    ] {
        assert!(edited(&raw, off + at, &n.to_le_bytes()).is_none(), "offset {at}, value {n}");
    }
}

#[test]
fn malformed_postings_are_rejected_at_open() {
    let mut texts = vec![""; 16];
    texts[..3].copy_from_slice(&["abc", "ABC", "def"]);
    let raw = bytes(&texts, |_| {});
    let (off, _) = section(&raw);
    let postings_off = usize_at(&raw, off + 16).unwrap();
    for bad in [[0, 0], [1, 15], [16, 1], [0, 0x80], [0x80, 0x80]] {
        assert!(edited(&raw, off + postings_off, &bad).is_none(), "{bad:?}");
    }
}

#[test]
fn rejects_redirecting_abc_to_the_valid_def_postings() {
    let raw = bytes(&["abc", "abc", "def", "def"], |_| {});
    let (off, _) = section(&raw);
    let abc_meta = off + trigram::TRIGRAM_HEADER_LEN + 4;
    let def_meta = u64_at(&raw, abc_meta + ENTRY_LEN).unwrap();
    assert!(edited(&raw, abc_meta, &def_meta.to_le_bytes()).is_none());
}

#[test]
fn dense_sparse_and_mixed_lists_match_exact_document_sets() {
    for n in [0, 1, 7, 8, 9, 16, 64, 65, 1000] {
        let texts: Vec<_> = (0..n).map(|i| {
            let mut text = String::new();
            if i % 2 == 0 { text.push_str("abc "); }
            if i % 3 != 1 { text.push_str("def "); }
            if i < n / 8 { text.push_str("ghi "); }
            if i <= n / 8 { text.push_str("jkl "); }
            text
        }).collect();
        let raw = bytes(&texts.iter().map(String::as_str).collect::<Vec<_>>(), |_| {});
        let (off, _) = section(&raw);
        let shard = ImmutableShard::open(Arc::new(raw.clone())).unwrap();
        for i in 0..shard.trigram_entry_count() {
            let at = off + trigram::TRIGRAM_HEADER_LEN + i * ENTRY_LEN;
            let meta = u64_at(&raw, at + 4).unwrap();
            let df = shard.trigram_df(u32_at(&raw, at).unwrap()) as usize;
            assert_eq!(meta & META_INLINE != 0, df == 1);
            if meta & FLAG_BITSET != 0 { assert!(df > n / 8 && df >= 2); }
            if meta & FLAG_BP128 != 0 { assert!(df >= bp128::MIN_DF); }
        }
        for keys in [&["abc", "def"][..], &["ghi", "abc"], &["jkl", "abc", "def"], &["ghi"], &["def"]] {
            let selective = keys.iter().filter(|word| n < 128 || texts.iter().filter(|s| s.contains(**word)).count() <= n / 3).collect::<Vec<_>>();
            let expected: Vec<_> = texts.iter().enumerate()
                .filter(|(_, s)| selective.iter().copied().all(|word| s.contains(word)))
                .map(|(i, _)| i as u32).collect();
            let query = All(keys.iter().map(|key| tg(key)).collect());
            assert_eq!(shard.trigram_candidates(&query), (!selective.is_empty()).then_some(expected), "{n} {keys:?}");
        }
    }
}

#[test]
fn bitsets_reject_padding_bad_counts_and_mixed_flags() {
    let raw = bytes(&["abc"; 9], |_| {});
    let off = section(&raw).0;
    let at = off + usize_at(&raw, off + 16).unwrap();
    assert_eq!(&raw[at..at + 2], &[0xff, 1]);
    for bad in [[0xff, 2], [0xfe, 1], [0xff, 0xff]] {
        assert!(edited(&raw, at, &bad).is_none());
    }
    for bad in [FLAG_BITSET | 8, FLAG_BITSET | META_INLINE | 9, 9, FLAG_BITSET | (1 << 32) | 9] {
        assert!(edited(&raw, off + 44, &bad.to_le_bytes()).is_none());
    }
}

#[test]
fn extracts_only_required_runs_with_bounded_expansion() {
    let foo = Some(All(vec![tg("foo")]));
    for pattern in [
        r"^foo$",
        r"\bfoo\B",
        "[Ff]oo",
        "(?i:foo)",
        "foo|FOO",
        "foo.*",
        "foo(a|b)?",
        "foo(bar){0,2}",
        "foo(bar)*",
        "(foo)+?",
        r"\x66oo",
    ] {
        assert_eq!(query(pattern), foo, "{pattern}");
    }
    assert_eq!(query("foo|bar"), Some(Any(vec![All(vec![tg("foo")]), All(vec![tg("bar")])])));
    assert_eq!(query("a{3}"), Some(All(vec![tg("aaa")])));
    assert_eq!(query("a{2}b"), Some(All(vec![tg("aab")])));
    assert_eq!(query("(ab){2,}"), query("abab"));
    assert_eq!(query("ab[c-e]"), query("abc|abd|abe"));
    assert_eq!(query("(f|b)oo"), query("foo|boo"));
    assert_eq!(query(r"foo\.bar"), extract_trigram_query("foo.bar", true, true));
    assert_eq!(extract_trigram_query("Key", true, false), None);
    assert_eq!(extract_trigram_query("FOO", true, false), foo);
    assert_eq!(extract_trigram_query("ab", true, true), None);
    for pattern in [
        "foo|a",
        "foo|",
        "a?bc",
        "fo+",
        "a*b?",
        "ab{0,2}c",
        "a[^z]b",
        "^[^a]oo",
        "a.b",
        r"a\bb",
        r"a\wz",
        "a[0-9]b",
        "(?i)ééé",
        "(?x)foo",
        "(?-u:foo)",
        "(?=foo)",
        "(?R)foo",
        r"foo\1",
        r"foo\u{41}",
        r"foo\xFF",
        "foo[[:alpha:]]",
        "foo[a-z&&[^c]]",
        "foo[",
        "foo{2",
        "foo{3,2}",
        "foo(",
        "foo)",
    ] {
        assert_eq!(query(pattern), None, "{pattern}");
    }
    assert_eq!(query(&["foo"; 17].join("|")), None);
    assert_eq!(query(&format!("{}foo{}", "(".repeat(33), ")".repeat(33))), None);
    let long: String = (0..200).map(|i| format!("{i:03}")).collect();
    for literal in [true, false] {
        let Some(All(keys)) = extract_trigram_query(&long, literal, true) else { panic!("literal run") };
        assert_eq!(keys.len(), 64);
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
    }
}

#[test]
fn exact_case_trigrams_filter_mismatched_case_while_case_insensitive_matches_all() {
    let corpus = [
        "SearchFence",     // 0
        "searchfence",     // 1
        "search_fence",    // 2
        "SEARCHFENCE",     // 3
        "Searchfence",     // 4
        "searchFence",     // 5
        "MAX_RETRY_COUNT", // 6
        "max_retry_count", // 7
        "Max_Retry_Count", // 8
    ];
    // Make each folded window common without adding any full-pattern matches.
    let mut corpus = corpus.to_vec();
    for pattern in ["searchfence", "max_retry_count"] {
        for window in pattern.as_bytes().windows(3) {
            corpus.extend([std::str::from_utf8(window).unwrap(); 17]);
        }
    }
    let index = shard(&corpus);

    // Case-sensitive literal and regex for PascalCase skip lowercase/snake/SCREAMING/mixed-case docs.
    for literal in [true, false] {
        let q = extract_trigram_query("SearchFence", literal, true).unwrap();
        assert_eq!(index.trigram_candidates(&q), Some(vec![0]), "literal={literal}");
        let scream = extract_trigram_query("MAX_RETRY_COUNT", literal, true).unwrap();
        assert_eq!(index.trigram_candidates(&scream), Some(vec![6]), "literal={literal}");
    }

    // Case-insensitive literal and (?i) regex still match all case variants (and skip search_fence).
    let ci_lit = extract_trigram_query("SearchFence", true, false).unwrap();
    assert_eq!(index.trigram_candidates(&ci_lit), Some(vec![0, 1, 3, 4, 5]));
    let ci_re = extract_trigram_query("(?i)SearchFence", false, true).unwrap();
    assert_eq!(index.trigram_candidates(&ci_re), Some(vec![0, 1, 3, 4, 5]));
    let ci_scream = extract_trigram_query("(?i)MAX_RETRY_COUNT", false, true).unwrap();
    assert_eq!(index.trigram_candidates(&ci_scream), Some(vec![6, 7, 8]));

    // Mixed-flag regex: case-sensitive Search + case-insensitive Fence matches SearchFence and Searchfence
    // while rejecting searchfence, SEARCHFENCE, and searchFence.
    let mixed = extract_trigram_query("(?-i:Search)(?i:Fence)", false, true).unwrap();
    assert_eq!(index.trigram_candidates(&mixed), Some(vec![0, 4]));
    let mixed_from_ci = extract_trigram_query("(?-i:Search)(?i:Fence)", false, false).unwrap();
    assert_eq!(index.trigram_candidates(&mixed_from_ci), Some(vec![0, 4]));
}

#[test]
fn split_directory_and_mixed_codecs_match_brute_force() {
    let corpus: Vec<_> = (0..1600).map(|id| {
        let marker = if id % 3 == 0 { "Global" } else { "local" };
        format!("α{id:04} {marker} shared {}", if id < 150 { "needle" } else { "ordinary" })
    }).collect();
    let raw = bytes(&corpus.iter().map(String::as_str).collect::<Vec<_>>(), |_| {});
    let index = ImmutableShard::open(Arc::new(raw.clone())).unwrap();
    let (offset, _) = section(&raw);
    assert!(index.trigram_entry_count() > 1024);
    assert!(usize_at(&raw, offset + 16).unwrap() < index.trigram_entry_count() * 10);
    assert!(edited(&raw, offset + 44, &u32::MAX.to_le_bytes()).is_none());
    for (pattern, literal) in [("α123",true), ("Global shared needle",true), ("(local|Global).*needle",false), ("shared.*ordinary",false)] {
        let query = extract_trigram_query(pattern, literal, true).unwrap();
        let re = regex::Regex::new(pattern).unwrap();
        let matches = |id: &u32| re.is_match(&corpus[*id as usize]);
        let actual: Vec<_> = index.trigram_candidates(&query).unwrap_or_else(|| (0..1600).collect()).into_iter().filter(matches).collect();
        let expected: Vec<_> = (0..1600).filter(matches).collect();
        assert_eq!(actual, expected);
    }
    assert_eq!(index.heap_bytes(), 0);
}

#[test]
fn regex_matches_are_a_subset_of_candidates() {
    let corpus = [
        "",
        "a",
        "ab",
        "foo",
        "FOO",
        "fOo",
        "FOo",
        "Foo",
        "food",
        "foo.foo",
        "foo.bar",
        "foo+bar",
        "foo|bar",
        "foo[bar]",
        "bar",
        "BAR",
        "Bar",
        "boo",
        "xoo",
        "afoo",
        "foo\nbar",
        "a\nfoo\nb",
        "foo bar",
        "foo123bar",
        "fooXXbar",
        "fooXX",
        "fo",
        "fooo",
        "abc",
        "AbC",
        "abC",
        "ABC",
        "acc",
        "azc",
        "Ade",
        "ade",
        "Bde",
        "bde",
        "Cde",
        "cde",
        "ADE",
        "aaa",
        "AAA",
        "aaab",
        "abab",
        "abababc",
        "barfoo",
        "bar123foo",
        "SearchFence",
        "searchfence",
        "search_fence",
        "SEARCHFENCE",
        "Searchfence",
        "searchFence",
        "Key",
        "KEY",
        "ſun",
        "Sun",
        "kKs",
        "ſſſ",
        "ééé",
        "ÉÉÉ",
        "Éfoo",
        "éfoo",
        "éAb",
        "éab",
        "élève",
        "ÉLÈVE",
        "ééfoo",
        "☃☃☃",
        "foo]abc",
        "foo\\abc",
        "foo-abc",
        "fooabc",
        "fooaabc",
        "foo★abc",
        "éé",
        "fooβabc",
    ];
    let index = shard(&corpus);
    let patterns = [
        "foo",
        "FOO",
        "SearchFence",
        "(?i)SearchFence",
        "(?-i:Search)(?i:Fence)",
        "(?i:Search)(?-i:Fence)",
        "(?i:A)bC",
        "A(?i:b)C",
        "Ab(?i:C)",
        "(?i)Foo|BAR",
        "(?-i)Foo|Bar",
        "Foo|(?i)BAR",
        "Foo|(?-i)Bar",
        "(?-i:Foo)|(?i:Bar)",
        "[A-C]de",
        "(?i)[A-C]de",
        "[A-C](?i:de)",
        "[Ff]Oo",
        "FOO|BAR",
        "(?-i:A){3}",
        "(?i:A){3}",
        r"\x46oo",
        r"(?i)\x46oo",
        "éAb",
        "(?i)foo",
        "(?x) f o o",
        "(?m)^foo$",
        r"\Afoo\z",
        r"\bfoo\b",
        r"foo\B",
        "(?s)foo.bar",
        "foo?",
        "fo*",
        "fo{0,2}",
        "foo+",
        "(ab){2,}",
        "a{3}",
        "(foo)?bar",
        "(foo)*bar",
        "foo(X){0,2}?bar",
        "foo|bar",
        "foo|a",
        "(?:foo|bar).*foo",
        "(?:f|b)oo",
        "a[b-d]c",
        "[Ff]oo",
        "[^a]oo",
        "[[:alpha:]]oo",
        "foo[]a]abc",
        r"foo[\]\\]abc",
        "foo[-a]abc",
        "foo[^z]abc",
        "foo[a-z&&[^c]]abc",
        r"foo\p{Greek}abc",
        "ééé",
        "(?i)élève",
        "(?i:é)foo",
        "(?i)é(?-i:foo)",
        "(?-i:éé)foo",
        "é{2}foo",
        "☃{3}",
        "(?i)key",
        "(?i)sun",
        "(?i)kks",
        "(?i)sss",
        "(?i)Key",
        "(?i)ſun",
        r"foo\.bar",
        r"foo\+bar",
        r"foo\|bar",
        r"foo\[bar\]",
        r"foo\x2Ebar",
        r"foo\nbar",
        r"foo\sbar",
        r"foo\d+bar",
        "(foo|bar)[0-9]+(bar|foo)",
    ];
    for (literal, patterns) in [
        (false, patterns.as_slice()),
        (true, &["foo", "FOO", "SearchFence", "foo.bar", "ééé", "éAb", "KEY", "Sun", "Key", "ſun"][..]),
    ] {
        for &pattern in patterns {
            let source = if literal { regex::escape(pattern) } else { pattern.to_owned() };
            for sensitive in [false, true] {
                let re = regex::RegexBuilder::new(&source).case_insensitive(!sensitive).build().unwrap();
                let query = extract_trigram_query(pattern, literal, sensitive);
                let ids = query.as_ref().map(|q| index.trigram_candidates(q).unwrap());
                let mut witnessed = false;
                for (id, text) in corpus.iter().enumerate() {
                    if re.is_match(text) {
                        witnessed = true;
                        assert!(
                            ids.as_ref().is_none_or(|v| v.binary_search(&(id as u32)).is_ok()),
                            "missed {text:?} for {pattern:?}, sensitive={sensitive}, {query:?}"
                        );
                    }
                }
                assert!(witnessed, "missing witness for {pattern:?}");
            }
        }
    }
}

#[test]
fn omitted_is_match_all_not_absent() {
    let raw = bytes(&["abc"; 128], |_| {});
    let (off, _) = section(&raw);
    assert_eq!(usize_at(&raw, off + 24), Some(0));
    let exact = shard(&["AbC"; 128]);
    assert_eq!(exact.trigram_candidates(&All(vec![exact_tg("AbC")])), None);
    assert_eq!(exact.trigram_candidates(&All(vec![exact_tg("ABC")])), Some(vec![]));
    let mut docs = vec!["abc"; 128];
    docs[3] = "abc xyz";
    docs[9] = "zzz";
    let index = shard(&docs);
    let common = All(vec![tg("abc")]);
    let rare = All(vec![tg("xyz")]);
    assert_eq!(index.trigram_candidates(&common), None);
    assert_eq!(index.trigram_candidates(&All(vec![tg("abc"), tg("xyz")])), Some(vec![3]));
    assert_eq!(index.trigram_candidates(&And(vec![common.clone(), rare.clone()])), Some(vec![3]));
    assert_eq!(index.trigram_candidates(&Any(vec![common, rare])), None);
    assert_eq!(index.trigram_candidates(&All(vec![tg("nop")])), Some(vec![]));
}

#[test]
fn rare_exact_keys_borrow_only_their_folded_postings() {
    for df in [1, 2, 15, 16, 17] {
        let mut texts = vec![""; 48];
        texts[..df].fill("abc");
        texts[0] = "AbC";
        let raw = bytes(&texts, |_| {});
        let folded = bytes(&texts.iter().map(|t| if t.is_empty() { "" } else { "abc" }).collect::<Vec<_>>(), |_| {});
        let (off, len) = section(&raw);
        let (other, size) = section(&folded);
        if df <= 16 {
            assert_eq!(&raw[off..off + len], &folded[other..other + size]);
        }
        let index = ImmutableShard::open(Arc::new(raw)).unwrap();
        assert_eq!(index.trigram_entry_count(), if df <= 16 { 1 } else { 2 });
        for spelling in ["AbC", "ABC", "aBc", "XYZ"] {
            let ids = index.trigram_candidates(&All(vec![exact_tg(spelling)])).unwrap();
            let expected: Vec<_> = (0..df).filter(|&i| {
                texts[i] == spelling || (df <= 16 && texts[i].eq_ignore_ascii_case(spelling))
            }).map(|i| i as u32).collect();
            assert_eq!(ids, expected, "{spelling}, df={df}");
        }
    }
}

#[test]
fn omission_begins_strictly_above_one_third_at_128_docs() {
    for n in [127, 128, 129] {
        for df in [n / 3, n / 3 + 1] {
            let mut docs = vec![""; n];
            docs[..df].fill("AbC");
            let raw = bytes(&docs, |_| {});
            let (at, _) = section(&raw);
            let omitted = n >= 128 && df > n / 3;
            assert_eq!(usize_at(&raw, at + 24) == Some(0), omitted);
            let index = ImmutableShard::open(Arc::new(raw)).unwrap();
            for key in [tg("abc"), exact_tg("AbC")] {
                assert_eq!(index.trigram_candidates(&All(vec![key])),
                    (!omitted).then(|| (0..df as u32).collect()));
            }
            assert_eq!(index.trigram_candidates(&All(vec![exact_tg("ABC")])), Some(vec![]));
        }
    }
}