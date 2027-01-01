//! Tests of the parse cache: Merkle diffs, schema mismatch, and shared-worktree reuse.

use std::sync::Arc;

use super::*;
use crate::code_search::{AstLang, GraphCaps, SearchHit, SymbolGraph, WorkspaceCodeSearch};
use crate::pack::fs::test_fs::MemFs;

fn hex_of(text: &[u8]) -> String {
    content_hash_hex(text)
}

#[test]
fn hex64_accepts_only_64_lowercase_hex_characters() {
    let good = hex_of(b"x");
    assert!(is_valid_hex64(&good));
    assert!(!is_valid_hex64(&good.to_uppercase()));
    assert!(!is_valid_hex64(&good[1..]));
    assert!(!is_valid_hex64(&format!("{good}0")));
    assert!(!is_valid_hex64(&format!("../{}", &good[3..])));
    assert!(!is_valid_hex64(""));
}

#[test]
fn a_blob_key_names_a_file_and_shard_only_for_a_valid_hash() {
    let hash = hex_of(b"fn main() {}");
    let key = BlobKey::new(AstLang::Rust, hash.clone());
    assert_eq!(
        key.disk_filename(),
        Some(format!("v{PARSE_SCHEMA_VERSION}-rust-sb-{hash}.json"))
    );
    let header = BlobKey::for_path("include/a.h", AstLang::C, hash.clone());
    assert_eq!(
        header.disk_filename(),
        Some(format!("v{PARSE_SCHEMA_VERSION}-c-sh-{hash}.json"))
    );
    let test = BlobKey::for_path("tests/a.rs", AstLang::Rust, hash.clone());
    assert_eq!(
        test.disk_filename(),
        Some(format!("v{PARSE_SCHEMA_VERSION}-rust-tb-{hash}.json"))
    );
    assert_eq!(key.shard(), Some(&hash[..2]));
    let bad = BlobKey::new(AstLang::Rust, "../../etc/passwd");
    assert_eq!(bad.disk_filename(), None);
    assert_eq!(bad.shard(), None);
}

fn manifest(entries: &[(&str, &str)]) -> MerkleManifest {
    MerkleManifest::from_entries(
        entries
            .iter()
            .map(|(path, text)| ((*path).to_owned(), hex_of(text.as_bytes()))),
    )
}

#[test]
fn a_manifest_is_sorted_deterministic_and_verifiable() {
    let one = manifest(&[("b.rs", "b"), ("a.rs", "a")]);
    let two = manifest(&[("a.rs", "a"), ("b.rs", "b")]);
    assert_eq!(one, two);
    assert_eq!(one.schema_version, PARSE_SCHEMA_VERSION);
    assert_eq!(
        one.files.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a.rs", "b.rs"]
    );
    assert!(is_valid_hex64(&one.root_hash));
    assert!(one.verify_root_hash());
    assert_ne!(one.root_hash, manifest(&[("a.rs", "a")]).root_hash);

    let mut tampered = one.clone();
    tampered.files.insert("a.rs".to_owned(), hex_of(b"evil"));
    assert!(!tampered.verify_root_hash());
    let mut renamed = one;
    renamed.root_hash = hex_of(b"other");
    assert!(!renamed.verify_root_hash());
}

#[test]
fn a_diff_sorts_each_path_into_one_list() {
    let old = manifest(&[("keep.rs", "k"), ("edit.rs", "1"), ("gone.rs", "g")]);
    let new = manifest(&[
        ("keep.rs", "k"),
        ("edit.rs", "2"),
        ("new.rs", "n"),
        ("also.rs", "a"),
    ]);
    let diff = old.diff(&new);
    assert_eq!(diff.unchanged, ["keep.rs"]);
    assert_eq!(diff.changed, ["edit.rs"]);
    assert_eq!(diff.added, ["also.rs", "new.rs"]);
    assert_eq!(diff.removed, ["gone.rs"]);
    assert_eq!(MerkleDiff::diff(&old, &old).unchanged.len(), 3);
    assert_eq!(MerkleDiff::diff(&old, &old).changed, Vec::<String>::new());
}

#[test]
fn a_store_returns_a_manifest_only_while_it_verifies() {
    let store = InMemoryParseBlobStore::new();
    let kept = manifest(&[("a.rs", "a")]);
    store.save_manifest("w", &kept);
    assert_eq!(store.load_manifest("w"), Some(kept.clone()));
    assert_eq!(store.load_manifest("other"), None);
    let mut tampered = kept;
    tampered.files.insert("b.rs".to_owned(), hex_of(b"b"));
    store.save_manifest("t", &tampered);
    assert_eq!(store.load_manifest("t"), None);
}

const FILES: [(&str, &str); 4] = [
    (
        "src/lib.rs",
        "pub fn parse_widget(x: u32) -> u32 {\n    helper(x)\n}\n",
    ),
    (
        "src/helper.rs",
        "pub fn helper(x: u32) -> u32 {\n    x + 1\n}\n",
    ),
    (
        "src/user.rs",
        "pub fn use_widget() -> u32 {\n    parse_widget(3)\n}\n",
    ),
    ("README.md", "# widgets\nparse_widget docs\n"),
];

fn modified() -> [(&'static str, &'static str); 4] {
    let mut files = FILES;
    files[1] = (
        "src/helper.rs",
        "pub fn helper(x: u32) -> u32 {\n    x + 2\n}\n",
    );
    files
}

fn walk(
    root: &str,
    files: &[(&str, &str)],
    store: Option<&Arc<InMemoryParseBlobStore>>,
) -> WorkspaceCodeSearch {
    let mut search = WorkspaceCodeSearch::new(root).expect("root");
    if let Some(store) = store {
        search = search.with_parse_cache(Arc::clone(store) as Arc<dyn ParseBlobStore>);
    }
    let fs = MemFs::at_root(root, files);
    search.index_workspace(&fs, None).expect("indexed");
    search
}

fn graph_of(search: &WorkspaceCodeSearch, rel: &str, name: &str) -> SymbolGraph {
    let symbol = search
        .symbols_in(rel)
        .iter()
        .find(|def| def.name == name)
        .expect("symbol")
        .clone();
    search.symbol_graph(rel, &symbol, GraphCaps::TRACE, |_| true)
}

fn hits(search: &WorkspaceCodeSearch) -> Vec<SearchHit> {
    search.search("parse_widget", 10)
}

#[test]
fn a_second_worktree_parses_only_the_files_that_differ() {
    let store = Arc::new(InMemoryParseBlobStore::new());
    let a = walk("/wt-a", &FILES, Some(&store));
    // Three Rust files: all missed. README.md is no parsed language, so it never reaches the store.
    assert_eq!(a.cache_stats(), (0, 3));
    assert_eq!(
        (store.hits(), store.misses(), store.blob_count()),
        (0, 3, 3)
    );

    let b = walk("/wt-b", &modified(), Some(&store));
    assert_eq!(b.cache_stats(), (2, 1));
    assert_eq!(store.blob_count(), 4);

    // The same answers as a walk that parsed everything itself.
    let plain = walk("/wt-b", &modified(), None);
    assert_eq!(plain.cache_stats(), (0, 0));
    assert_eq!(hits(&b), hits(&plain));
    assert_eq!(
        graph_of(&b, "src/lib.rs", "parse_widget"),
        graph_of(&plain, "src/lib.rs", "parse_widget")
    );
    assert_eq!(
        graph_of(&b, "src/helper.rs", "helper"),
        graph_of(&plain, "src/helper.rs", "helper")
    );
    // And the unmodified worktrees agree with each other.
    assert_eq!(
        hits(&a)
            .iter()
            .map(|hit| hit.path.as_str())
            .collect::<Vec<_>>(),
        hits(&b)
            .iter()
            .map(|hit| hit.path.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        graph_of(&a, "src/lib.rs", "parse_widget"),
        graph_of(&b, "src/lib.rs", "parse_widget")
    );
    assert!(
        !graph_of(&b, "src/lib.rs", "parse_widget")
            .callers
            .is_empty()
    );
}

#[test]
fn the_walk_stats_and_the_manifest_follow_the_store() {
    let store = Arc::new(InMemoryParseBlobStore::new());
    let mut first = WorkspaceCodeSearch::new("/wt-a")
        .expect("root")
        .with_parse_cache(store.clone());
    let stats = first
        .index_workspace(&MemFs::at_root("/wt-a", &FILES), None)
        .expect("indexed");
    assert_eq!(
        (stats.cache_hits, stats.cache_misses, stats.indexed),
        (0, 3, 4)
    );
    let manifest = first.last_manifest().expect("manifest").clone();
    assert_eq!(manifest.files.len(), 4);
    assert_eq!(manifest.files["README.md"], hex_of(FILES[3].1.as_bytes()));
    assert!(manifest.verify_root_hash());
    assert_eq!(
        store.load_manifest(&hex_of(b"/wt-a")),
        Some(manifest.clone())
    );

    // A walk again at the same root hits every parse, and a subtree walk keeps no manifest.
    let stats = first
        .index_workspace(&MemFs::at_root("/wt-a", &FILES), None)
        .expect("indexed");
    assert_eq!((stats.cache_hits, stats.cache_misses), (3, 0));
    assert_eq!(first.last_manifest(), Some(&manifest));
    first
        .index_subtree(&MemFs::at_root("/wt-a", &FILES), None, "/wt-a/src")
        .expect("subtree");
    assert_eq!(first.last_manifest(), None);

    // No store, no manifest.
    assert_eq!(walk("/wt-c", &FILES, None).last_manifest(), None);
}

#[test]
fn subtree_ast_hits_are_upgraded_before_full_indexing() {
    use toshi_code_search::engine::ast::{OMITTED_MENTIONS, analyze_file};
    let store = Arc::new(InMemoryParseBlobStore::new());
    use crate::shard_store::{IndexShardStore, InMemoryShardStore};
    let shards = Arc::new(InMemoryShardStore::new());
    let lineage = "c".repeat(64);
    shards.set_repo_lineage("/wt", &lineage);
    let mut search = WorkspaceCodeSearch::new("/wt").unwrap().with_parse_cache(store.clone())
        .with_shard_store(shards.clone());
    let filler: Vec<_> = (0..64).map(|i| format!("notes/{i}.txt")).collect();
    let mut files = FILES.to_vec();
    files.extend(filler.iter().map(|path| (path.as_str(), "plain text")));
    let fs = MemFs::at_root("/wt", &files);
    let blob = |path, text: &str| {
        store.get_blob(&BlobKey::for_path(path, AstLang::Rust, hex_of(text.as_bytes()))).unwrap()
    };
    search.index_subtree(&fs, None, "/wt/src").unwrap();
    for (path, text) in &FILES[..3] {
        assert_eq!(blob(path, text).mentions, [OMITTED_MENTIONS]);
    }
    assert_eq!(search.index_subtree(&fs, None, "/wt/src").unwrap().cache_hits, 3);
    assert_eq!(search.index_workspace(&fs, None).unwrap().cache_misses, 3);
    assert!(search.base_shard_identity().is_some());
    let key = shards.repo_shards(&lineage).pop().unwrap();
    let fresh = Arc::new(InMemoryShardStore::new());
    let mut full = WorkspaceCodeSearch::new("/wt").unwrap().with_shard_store(fresh.clone());
    full.index_workspace(&fs, None).unwrap();
    assert_eq!(shards.load_shard(&key).unwrap().as_ref().as_ref(),
        fresh.load_shard(&key).unwrap().as_ref().as_ref());
    for (path, text) in &FILES[..3] {
        assert_eq!(blob(path, text), analyze_file(path, text));
    }
    assert_eq!(search.index_subtree(&fs, None, "/wt/src").unwrap().cache_hits, 3);
}

#[test]
fn a_blob_of_another_schema_is_ignored_and_parsed_again() {
    let store = Arc::new(InMemoryParseBlobStore::new());
    let text = FILES[1].1;
    let key = BlobKey::new(AstLang::Rust, hex_of(text.as_bytes()));
    // A blob of a newer schema holding no symbols at all: used, it would lose `helper`.
    store.put_raw_blob(
        &key,
        ParsedFileBlob {
            schema_version: PARSE_SCHEMA_VERSION + 1,
            analysis: Default::default(),
        },
    );
    assert_eq!(store.get_blob(&key), None);
    store.reset_counters();

    let search = walk("/wt-a", &[FILES[1]], Some(&store));
    assert_eq!(search.cache_stats(), (0, 1));
    assert_eq!(search.symbols_in("src/helper.rs").len(), 1);
    // The stale blob was replaced by a current one.
    assert!(store.get_blob(&key).is_some());
    let again = walk("/wt-b", &[FILES[1]], Some(&store));
    assert_eq!(again.cache_stats(), (1, 0));
}

/// The parse reads the path too (a C header's prototypes, a test folder), so identical bytes at paths that parse
/// differently must never share a blob.
#[test]
fn the_same_bytes_at_paths_that_parse_differently_never_share_a_blob() {
    let c = "int client_connect(int fd);\n";
    let rs = "pub fn run() {}\n";
    let cases = [
        ("src/client.c", c),
        ("include/client.h", c),
        ("src/foo.rs", rs),
        ("tests/foo.rs", rs),
    ];
    let store = Arc::new(InMemoryParseBlobStore::new());
    let files: Vec<(&str, &str)> = cases.to_vec();
    let search = walk("/wt-a", &files, Some(&store));
    assert_eq!(search.cache_stats(), (0, 4));
    assert_eq!(store.blob_count(), 4);
    // A second worktree, same bytes and paths: every parse is a hit, and each equals the uncached parse.
    let again = walk("/wt-b", &files, Some(&store));
    assert_eq!(again.cache_stats(), (4, 0));

    for (path, text) in cases {
        let lang = AstLang::from_path(path).expect("lang");
        let key = BlobKey::for_path(path, lang, hex_of(text.as_bytes()));
        let direct = crate::code_search::analyze_file(path, text);
        assert_eq!(store.get_blob(&key), Some(direct.clone()), "{path}");
        let syms = again.symbols_in(path);
        let names: Vec<&str> = syms.iter().map(|def| def.name.as_str()).collect();
        let expected: Vec<&str> = direct
            .symbols
            .iter()
            .map(|sym| sym.def.name.as_str())
            .collect();
        assert_eq!(names, expected, "{path}");
    }
    let key = |path: &str, text: &str| {
        BlobKey::for_path(
            path,
            AstLang::from_path(path).expect("lang"),
            hex_of(text.as_bytes()),
        )
    };
    assert_ne!(key("src/client.c", c), key("include/client.h", c));
    assert_ne!(key("src/foo.rs", rs), key("tests/foo.rs", rs));
    let analysis = |path: &str, text: &str| store.get_blob(&key(path, text)).expect("stored");
    // The header reads the prototype as a definition; the C file does not.
    assert!(analysis("src/client.c", c).symbols.is_empty());
    assert_eq!(analysis("include/client.h", c).symbols.len(), 1);
    assert!(
        analysis("tests/foo.rs", rs)
            .symbols
            .iter()
            .all(|sym| sym.is_test)
    );
    assert!(
        analysis("src/foo.rs", rs)
            .symbols
            .iter()
            .all(|sym| !sym.is_test)
    );
    assert!(!analysis("src/foo.rs", rs).symbols.is_empty());
}

#[test]
fn a_file_of_no_parsed_language_never_reaches_the_store() {
    let store = Arc::new(InMemoryParseBlobStore::new());
    let search = walk("/wt-a", &[FILES[3]], Some(&store));
    assert_eq!(search.cache_stats(), (0, 0));
    assert_eq!(store.blob_count(), 0);
    assert_eq!(search.indexed_files(), 1);
}

fn bounded_key(tag: &str) -> BlobKey {
    BlobKey::new(AstLang::Rust, hex_of(tag.as_bytes()))
}

fn analysis_with_long_name(name_len: usize) -> crate::code_search::AstFileAnalysis {
    let name = "a".repeat(name_len);
    crate::code_search::analyze_file("a.rs", &format!("pub fn {}() {{}}", name))
}

fn empty_analysis() -> crate::code_search::AstFileAnalysis {
    crate::code_search::AstFileAnalysis::default()
}

#[test]
fn bounded_store_evicts_least_recently_used_by_entry_cap() {
    let store = BoundedMemoryParseBlobStore::new(3, 1_048_576);
    let (a, b, c, d) = (
        bounded_key("a"),
        bounded_key("b"),
        bounded_key("c"),
        bounded_key("d"),
    );
    store.put_blob(&a, &empty_analysis());
    store.put_blob(&b, &empty_analysis());
    store.put_blob(&c, &empty_analysis());
    assert_eq!(store.blob_count(), 3);
    assert!(
        store.get_blob(&a).is_some(),
        "touching a makes it most-recent"
    );
    store.put_blob(&d, &empty_analysis());
    assert_eq!(store.blob_count(), 3);
    assert!(
        store.get_blob(&b).is_none(),
        "second-oldest is evicted, not the touched oldest"
    );
    assert!(store.get_blob(&a).is_some());
    assert!(store.get_blob(&c).is_some());
    assert!(store.get_blob(&d).is_some());
}

#[test]
fn bounded_store_evicts_by_byte_budget() {
    let probe = BoundedMemoryParseBlobStore::new(100, 1_048_576);
    probe.put_blob(&bounded_key("one"), &empty_analysis());
    let one_blob = probe.approx_bytes();
    assert!(one_blob > 0);
    let store = BoundedMemoryParseBlobStore::new(100, one_blob);
    store.put_blob(&bounded_key("one"), &empty_analysis());
    assert_eq!((store.blob_count(), store.approx_bytes()), (1, one_blob));
    store.put_blob(&bounded_key("two"), &empty_analysis());
    assert_eq!(store.blob_count(), 1);
    assert!(store.approx_bytes() <= one_blob);
    assert!(store.get_blob(&bounded_key("one")).is_none());
    assert!(store.get_blob(&bounded_key("two")).is_some());
}

#[test]
fn bounded_store_skips_oversized_blob_without_wiping_cache() {
    let probe = BoundedMemoryParseBlobStore::new(100, 16_384_768);
    probe.put_blob(&bounded_key("one"), &empty_analysis());
    let budget = probe.approx_bytes();
    let store = BoundedMemoryParseBlobStore::new(100, budget);
    store.put_blob(&bounded_key("one"), &empty_analysis());
    let big = analysis_with_long_name(budget + 1024);
    store.put_blob(&bounded_key("big"), &big);
    assert_eq!(store.blob_count(), 1);
    assert!(
        store.get_blob(&bounded_key("one")).is_some(),
        "existing cache survives an oversized put"
    );
    assert!(store.get_blob(&bounded_key("big")).is_none());
    // Oversized replacement of an existing key removes the stale entry.
    store.put_blob(&bounded_key("one"), &big);
    assert_eq!(store.blob_count(), 0);
    assert_eq!(store.approx_bytes(), 0);
}

#[test]
fn bounded_store_rejects_wrong_version_and_zero_limits() {
    let store = BoundedMemoryParseBlobStore::default();
    let mut stale = bounded_key("x");
    stale.parser_version = PARSE_SCHEMA_VERSION + 1;
    store.put_blob(&stale, &empty_analysis());
    assert!(store.get_blob(&stale).is_none());
    assert_eq!(store.blob_count(), 0);
    assert!(store.misses() >= 1);
    let zero = BoundedMemoryParseBlobStore::new(0, 0);
    zero.put_blob(&bounded_key("x"), &empty_analysis());
    assert_eq!(zero.blob_count(), 0);
    assert!(zero.get_blob(&bounded_key("x")).is_none());
    assert_eq!(zero.load_manifest("w"), None);
}

#[test]
fn layered_store_ram_hit_avoids_backing_read() {
    let backing = Arc::new(InMemoryParseBlobStore::new());
    let layered = LayeredParseBlobStore::new(Some(backing.clone() as Arc<dyn ParseBlobStore>));
    let key = bounded_key("ram");
    layered.put_blob(&key, &empty_analysis());
    assert_eq!(layered.memory().blob_count(), 1);
    backing.reset_counters();
    assert!(layered.get_blob(&key).is_some());
    assert_eq!(backing.hits(), 0, "RAM hit must not read backing");
    assert!(layered.memory().hits() >= 1);
}

#[test]
fn layered_store_backing_hit_promotes_to_ram() {
    let backing = Arc::new(InMemoryParseBlobStore::new());
    let layered = LayeredParseBlobStore::new(Some(backing.clone() as Arc<dyn ParseBlobStore>));
    let key = bounded_key("promote");
    backing.put_blob(&key, &empty_analysis());
    backing.reset_counters();
    assert!(layered.get_blob(&key).is_some());
    assert_eq!(backing.hits(), 1);
    assert_eq!(
        layered.memory().blob_count(),
        1,
        "backing hit promoted into RAM"
    );
    assert!(layered.get_blob(&key).is_some());
    assert_eq!(
        backing.hits(),
        1,
        "second read hits RAM without touching backing"
    );
}

#[test]
fn layered_store_clear_memory_empties_ram_and_leaves_backing_to_restore_it() {
    let backing = Arc::new(InMemoryParseBlobStore::new());
    let layered = LayeredParseBlobStore::new(Some(backing.clone() as Arc<dyn ParseBlobStore>));
    let key = bounded_key("cleared");
    layered.put_blob(&key, &empty_analysis());
    assert_eq!(layered.memory().blob_count(), 1);
    assert!(layered.memory().approx_bytes() > 0);
    layered.clear_memory();
    assert_eq!(layered.memory().blob_count(), 0);
    assert_eq!(layered.memory().approx_bytes(), 0);
    assert_eq!(backing.blob_count(), 1, "the backing store is left intact");
    backing.reset_counters();
    assert!(
        layered.get_blob(&key).is_some(),
        "the parse is read back from the backing store"
    );
    assert_eq!(backing.hits(), 1);
    assert_eq!(
        layered.memory().blob_count(),
        1,
        "and promoted into RAM again"
    );
}

#[test]
fn layered_store_put_populates_both_and_delegates_manifests() {
    let backing = Arc::new(InMemoryParseBlobStore::new());
    let layered = LayeredParseBlobStore::with_memory_limits(
        Some(backing.clone() as Arc<dyn ParseBlobStore>),
        16,
        1_048_576,
    );
    let key = bounded_key("both");
    layered.put_blob(&key, &empty_analysis());
    assert_eq!(layered.memory().blob_count(), 1);
    assert!(backing.get_blob(&key).is_some());
    let kept = manifest(&[("a.rs", "a")]);
    layered.save_manifest("w", &kept);
    assert_eq!(layered.load_manifest("w"), Some(kept.clone()));
    assert_eq!(backing.load_manifest("w"), Some(kept));
}

#[test]
fn layered_store_without_backing_works_purely_in_memory() {
    let layered = LayeredParseBlobStore::new(None);
    let key = bounded_key("solo");
    layered.put_blob(&key, &empty_analysis());
    assert!(layered.get_blob(&key).is_some());
    assert_eq!(layered.memory().blob_count(), 1);
    assert_eq!(layered.load_manifest("w"), None);
    layered.save_manifest("w", &manifest(&[("a.rs", "a")]));
    assert_eq!(layered.load_manifest("w"), None);
}

#[test]
fn estimate_blob_bytes_counts_realistic_per_ref_and_symbol_overhead() {
    let approx_of = |analysis: &crate::code_search::AstFileAnalysis| {
        let store = BoundedMemoryParseBlobStore::new(100, 16_777_216);
        store.put_blob(&bounded_key("one"), analysis);
        store.approx_bytes()
    };
    // Base: 128 plus the 64-char content hash of the key.
    assert_eq!(approx_of(&empty_analysis()), 128 + 64);
    let mut analysis = crate::code_search::analyze_file(
        "a.rs",
        "pub fn some_function() { some_target_name(); }\n",
    );
    assert_eq!(analysis.refs.len(), 1, "{analysis:?}");
    assert_eq!(analysis.symbols.len(), 1, "{analysis:?}");
    let one_each = approx_of(&analysis);
    analysis.refs.push(analysis.refs[0].clone());
    let two_refs = approx_of(&analysis);
    assert!(
        two_refs - one_each >= 128,
        "one more ref costs >= 128 B: {two_refs} vs {one_each}"
    );
    analysis.symbols.push(analysis.symbols[0].clone());
    let two_each = approx_of(&analysis);
    assert!(
        two_each - two_refs >= 112,
        "one more symbol costs >= 112 B: {two_each} vs {two_refs}"
    );
    // Deterministic: the same analysis estimates the same bytes again.
    assert_eq!(approx_of(&analysis), two_each);
}

#[test]
fn layered_get_compact_blob_calls_backing_compact_directly_and_promotes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SpyCompactBacking {
        inner: InMemoryParseBlobStore,
        get_blob_calls: AtomicUsize,
        get_compact_calls: AtomicUsize,
    }

    impl ParseBlobStore for SpyCompactBacking {
        fn get_blob(&self, key: &BlobKey) -> Option<crate::code_search::AstFileAnalysis> {
            self.get_blob_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.get_blob(key)
        }
        fn get_compact_blob(
            &self,
            key: &BlobKey,
        ) -> Option<crate::code_search::CompactAstAnalysis> {
            self.get_compact_calls.fetch_add(1, Ordering::Relaxed);
            self.inner
                .get_blob(key)
                .map(|a| crate::code_search::CompactAstAnalysis::from_analysis(&a))
        }
        fn put_blob(&self, key: &BlobKey, analysis: &crate::code_search::AstFileAnalysis) {
            self.inner.put_blob(key, analysis);
        }
        fn load_manifest(&self, workspace_id: &str) -> Option<MerkleManifest> {
            self.inner.load_manifest(workspace_id)
        }
        fn save_manifest(&self, workspace_id: &str, manifest: &MerkleManifest) {
            self.inner.save_manifest(workspace_id, manifest);
        }
    }

    let backing = Arc::new(SpyCompactBacking {
        inner: InMemoryParseBlobStore::new(),
        get_blob_calls: AtomicUsize::new(0),
        get_compact_calls: AtomicUsize::new(0),
    });
    let key = bounded_key("direct_compact");
    let analysis = crate::code_search::analyze_file(
        "a.rs",
        "pub fn alpha() { beta(); }\nfn beta() {}\n",
    );
    backing.put_blob(&key, &analysis);

    let layered = LayeredParseBlobStore::new(Some(backing.clone()));
    // First compact read misses L1 and calls backing.get_compact_blob() directly, never get_blob().
    let got = layered
        .get_compact_blob(&key)
        .expect("backing compact hit");
    assert_eq!(got.to_analysis(), analysis);
    assert_eq!(backing.get_blob_calls.load(Ordering::Relaxed), 0);
    assert_eq!(backing.get_compact_calls.load(Ordering::Relaxed), 1);
    assert_eq!(layered.memory().misses(), 1);
    assert_eq!(layered.memory().hits(), 0);
    assert_eq!(layered.memory().blob_count(), 1);

    // Second compact read hits L1 directly without touching backing.
    let got2 = layered.get_compact_blob(&key).expect("promoted L1 hit");
    assert_eq!(got2.to_analysis(), analysis);
    assert_eq!(backing.get_blob_calls.load(Ordering::Relaxed), 0);
    assert_eq!(backing.get_compact_calls.load(Ordering::Relaxed), 1);
    assert_eq!(layered.memory().hits(), 1);

    // A full get_blob() read also hits the promoted L1 entry without touching backing.
    assert_eq!(layered.get_blob(&key), Some(analysis.clone()));
    assert_eq!(backing.get_blob_calls.load(Ordering::Relaxed), 0);
    assert_eq!(backing.get_compact_calls.load(Ordering::Relaxed), 1);
    assert_eq!(layered.memory().hits(), 2);

    // Clearing memory drops L1 so the next compact read again goes straight to backing.get_compact_blob().
    layered.clear_memory();
    assert_eq!(layered.memory().blob_count(), 0);
    assert_eq!(
        layered.get_compact_blob(&key).unwrap().to_analysis(),
        analysis
    );
    assert_eq!(backing.get_blob_calls.load(Ordering::Relaxed), 0);
    assert_eq!(backing.get_compact_calls.load(Ordering::Relaxed), 2);
}
