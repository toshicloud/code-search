//! v13 differential: exercise tiered runs independently of the walk threshold.
use super::*;
use crate::engine::{GraphCaps, prepare_doc_with_sha256_compact};
use crate::extract_trigram_query;
use crate::shard_store::{ContentBacking, InMemoryShardStore, ShardBytes};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Corpus(BTreeMap<String, String>);

impl ContentBacking for Corpus {
    fn read_verified(&self, _: &str, path: &str, sha: &[u8; 32]) -> Option<String> {
        let text = self.0.get(path)?;
        (crate::sha256::sha256_bytes(text.as_bytes()) == *sha).then(|| text.clone())
    }
}

struct Store {
    corpus: Arc<Corpus>,
    shards: InMemoryShardStore,
    runs: AtomicUsize,
    root: std::path::PathBuf,
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl IndexShardStore for Store {
    fn create_scratch_file(&self) -> Option<(File, File)> {
        let path = self
            .root
            .join(self.runs.fetch_add(1, Ordering::Relaxed).to_string());
        let writer = File::create_new(&path).unwrap();
        let reader = File::open(&path).unwrap();
        fs::remove_file(path).unwrap();
        Some((writer, reader))
    }

    fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> {
        Some(self.corpus.clone())
    }

    fn load_shard(&self, key: &str) -> Option<ShardBytes> {
        self.shards.load_shard(key)
    }

    fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> {
        self.shards.store_shard(key, bytes)
    }
}

fn corpus() -> Arc<Store> {
    let mut files: BTreeMap<_,_> = [
        ("src/core.rs", "fn leaf_value() {}\npub fn dispatch_order() { leaf_value(); }\nfn invoke_order() { dispatch_order(); }\n"),
        ("tests/orders.rs", "#[test]\nfn handles_orders() { dispatch_order(); }\n"),
        ("src/shop.py", "def place_order():\n    return dispatch_order()\n"),
        ("ui/shop.ts", "export function submitOrder() { return dispatch_order(); }\n"),
        ("ui/shop.vue", "<script>function buy() { submitOrder(); }</script>\n"),
        ("src/shop.go", "package shop\nfunc Buy() { PlaceOrder() }\n"),
        ("api.proto", "message OrderRequest { string order_id = 1; }\n"),
        ("README.md", "Café 東京 K ſ dispatch_order reference\n"),
        ("tsconfig.json", "{\"compilerOptions\":{\"baseUrl\":\".\"}}"),
        ("empty.txt", ""),
    ].into_iter().map(|(p,t)| (p.to_owned(),t.to_owned())).collect();
    for i in 0..196 {
        let mut text = format!("// SharedHeader {i}\npub fn worker_{i}() {{}}\n");
        for j in 0..48 {
            text.push_str(&format!(
                "// Token{i:03}x{j:03} branch{} shared\n",
                (i + j) % 17
            ));
        }
        files.insert(format!("workers/job_{i:03}.rs"), text);
    }
    let root = std::env::temp_dir().join(format!("cold-shard-parity-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    Arc::new(Store {
        corpus: Arc::new(Corpus(files)),
        shards: InMemoryShardStore::new(),
        runs: AtomicUsize::new(0),
        root,
    })
}

fn grep(index: &CodeSearchIndex, pattern: &str, literal: bool) -> (Vec<u32>, Vec<(String, usize)>) {
    let query = extract_trigram_query(pattern, literal, true).unwrap();
    let snapshot = index.trigram_prefilter_snapshot(&query).unwrap();
    let re = regex::Regex::new(pattern).unwrap();
    let mut hits = Vec::new();
    for &id in &snapshot.candidate_base_ids {
        let path = snapshot.shard.path(id).unwrap();
        let text = index.file_content(path).unwrap();
        hits.extend(re.find_iter(&text).map(|m| (path.to_owned(), m.start())));
    }
    assert!(!hits.is_empty());
    (snapshot.candidate_base_ids, hits)
}

#[test]
fn tiny_runs_match_live_seal_byte_for_byte_and_query_for_query() {
    let store = corpus();
    let mut live = CodeSearchIndex::new();
    for (path, text) in store.corpus.0.iter().rev() {
        assert!(live.upsert_file(path, text));
    }
    assert!(live.seal_to_shard_in(store.as_ref(), "live", Some("repo")));
    let mut builder = ColdShardBuilder::new(store.clone(), 64 * 1024).unwrap();
    for (path, text) in &store.corpus.0 {
        let doc = prepare_doc_with_sha256_compact(
            path,
            Arc::from(text.as_str()),
            None,
            None,
            usize::MAX,
            true,
        )
        .unwrap();
        builder.push(doc).unwrap();
    }
    assert!(store.runs.load(Ordering::Relaxed) > 16);
    let mut cold = CodeSearchIndex::new();
    builder.finish(&mut cold, "cold", "repo").unwrap();
    assert_eq!(fs::read_dir(&store.root).unwrap().count(), 0);
    let bytes = store.load_shard("cold").unwrap();
    let shard = ImmutableShard::open(bytes.clone()).unwrap();
    assert_eq!(shard.owned_bytes(), 0);
    assert_eq!(shard.doc_count() as usize, store.corpus.0.len());
    let core = shard.doc_id_by_path("src/core.rs").unwrap();
    assert!(!shard.mentions(core).unwrap().is_empty());
    assert_eq!(live.len(), cold.len());
    assert_eq!(live.sorted_paths(), cold.sorted_paths());
    let expected = store.load_shard("live").unwrap();
    assert!(
        expected.as_ref().as_ref() == bytes.as_ref().as_ref(),
        "v13 bytes differ"
    );
    for query in [
        "dispatch_order",
        "submitOrder",
        "shared worker",
        "branch7 Token123x042",
        "OrderRequest",
    ] {
        let hits = live.search(query, 12);
        assert!(!hits.is_empty(), "{query}");
        assert_eq!(hits, cold.search(query, 12));
    }
    for (pattern, literal) in [
        ("submitOrder", true),
        ("dispatch_order", true),
        ("Token12[0-4]x042", false),
        ("place_order|leaf_value", false),
    ] {
        assert_eq!(grep(&live, pattern, literal), grep(&cold, pattern, literal));
    }
    for name in ["dispatch_order", "submitOrder", "place_order"] {
        let defs = live.find_defs(name, |_| true);
        assert!(!defs.is_empty());
        assert_eq!(defs, cold.find_defs(name, |_| true));
        for loc in defs {
            let trace = |index: &CodeSearchIndex| {
                index.symbol_graph(&loc.path, &loc.def, GraphCaps::TRACE, |_| true)
            };
            let graph = trace(&live);
            assert_eq!(graph, trace(&cold));
            if name == "dispatch_order" {
                assert!(!graph.callers.is_empty() && !graph.callees.is_empty());
            }
            let check =
                |index: &CodeSearchIndex| index.caller_check(&loc.path, &loc.def, &graph, |_| true);
            assert_eq!(check(&live), check(&cold));
        }
    }
}
