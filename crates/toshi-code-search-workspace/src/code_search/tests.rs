//! Unit tests of [`super::WorkspaceCodeSearch`] over an in-memory workspace.

use std::cell::RefCell;
use std::collections::BTreeMap;

use crate::FsErrorKind;

use std::sync::{Arc, RwLock};

use super::*;
use crate::pack::code_search::{
    CodeSearchArgs, LINE_BYTES, SNIPPET_BYTES, bounded, relative_prefix, run_code_search,
};
use crate::pack::fs::Contents;

#[test]
fn a_file_prepared_on_another_thread_is_indexed_as_insert_indexes_it() {
    use crate::code_search::{IndexStats, WorkspaceCodeSearch, denied_cache::prepare_walk_file};
    use crate::parse_cache::{InMemoryParseBlobStore, ParseBlobStore};

    let store: Arc<dyn ParseBlobStore> = Arc::new(InMemoryParseBlobStore::default());
    let text = "pub fn heron() {}\n";
    let prepare = |content: &str| {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    prepare_walk_file(
                        Some(&store),
                        1024,
                        "src/a.rs".to_owned(),
                        Arc::from(content),
                    )
                })
                .join()
                .expect("prepared")
        })
    };
    let mut search = WorkspaceCodeSearch::with_max_file_bytes("/w", 1024)
        .expect("root")
        .with_parse_cache(Arc::clone(&store));
    let mut stats = IndexStats::default();

    let generation = search.generation();
    assert!(!search.insert_walk_prepared(prepare("binary\0"), &mut stats));
    assert_eq!(
        (search.generation(), stats.cache_hits, stats.cache_misses),
        (generation, 0, 0)
    );

    assert!(search.insert_walk_prepared(prepare(text), &mut stats));
    assert!(search.insert_walk_prepared(prepare(text), &mut stats));
    assert_eq!((stats.cache_hits, stats.cache_misses), (1, 1));
    assert_eq!(search.generation(), generation + 2);
    assert_eq!(
        search.file_sha256("src/a.rs"),
        Some(toshi_code_search::sha256::sha256_prefixed(text.as_bytes()).as_str())
    );
    assert_eq!(search.indexed_files(), 1);
}

#[path = "compiler_edges_tests.rs"]
mod compiler_edges_tests;
#[path = "multilevel_tests.rs"]
mod multilevel_tests;

/// A workspace in memory. A link is reported under its target's path, by a stat and, when `listed_as_target`,
/// by a listing too. A read through a link answers the target's bytes.
#[derive(Default)]
struct MockFs {
    files: BTreeMap<String, Vec<u8>>,
    links: BTreeMap<String, Link>,
    reads: RefCell<Vec<String>>,
    /// Every `stat`, `list` and `read`, as `<op> <path>`.
    calls: RefCell<Vec<String>>,
    /// How many paths each `read_batch` asked for.
    batches: RefCell<Vec<usize>>,
    /// A file's stat reports `sha256:<hex>` of its bytes, as a backend that hashes does; else no digest.
    digests: bool,
}

struct Link {
    target: String,
    listed_as_target: bool,
}

impl MockFs {
    fn new(files: &[(&str, &str)]) -> Self {
        let mut fs = Self::default();
        for (at, text) in files {
            fs.insert(at, text.as_bytes());
        }
        fs
    }

    fn insert(&mut self, at: &str, bytes: &[u8]) {
        self.files.insert(at.to_owned(), bytes.to_vec());
    }

    fn link(&mut self, at: &str, target: &str, listed_as_target: bool) {
        self.links.insert(
            at.to_owned(),
            Link {
                target: target.to_owned(),
                listed_as_target,
            },
        );
    }

    fn real(&self, at: &str) -> Option<Stat> {
        let digest = match self.files.get(at) {
            Some(bytes) if self.digests => {
                format!("sha256:{}", crate::parse_cache::content_hash_hex(bytes))
            }
            _ => String::new(),
        };
        let (dir, size) = match self.files.get(at) {
            Some(bytes) => (false, bytes.len() as u64),
            None => {
                let prefix = format!("{at}/");
                self.files.keys().find(|key| key.starts_with(&prefix))?;
                (true, 0)
            }
        };
        Some(Stat {
            path: at.to_owned(),
            dir,
            size,
            digest,
        })
    }
}

fn missing(at: &str) -> FsError {
    FsError::new(FsErrorKind::NotFound, at.to_owned())
}

impl Fs for MockFs {
    fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
        self.calls.borrow_mut().push(format!("stat {at}"));
        Ok(match self.links.get(at) {
            Some(link) => self.real(&link.target),
            None => self.real(at),
        })
    }

    fn read(&self, at: &str) -> Result<Contents, FsError> {
        self.reads.borrow_mut().push(at.to_owned());
        self.calls.borrow_mut().push(format!("read {at}"));
        let real = self.links.get(at).map_or(at, |link| link.target.as_str());
        let bytes = self.files.get(real).ok_or_else(|| missing(at))?.clone();
        Ok(Contents {
            bytes,
            digest: String::new(),
            media_type: String::new(),
        })
    }

    fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
        self.calls.borrow_mut().push(format!("list {folder}"));
        let prefix = format!("{folder}/");
        let names: BTreeSet<&str> = self
            .files
            .keys()
            .chain(self.links.keys())
            .filter_map(|key| key.strip_prefix(&prefix))
            .filter_map(|rest| rest.split('/').next())
            .collect();
        Ok(names
            .into_iter()
            .filter_map(|name| {
                let at = format!("{prefix}{name}");
                match self.links.get(&at) {
                    Some(link) => {
                        let target = self.real(&link.target)?;
                        Some(if link.listed_as_target {
                            target
                        } else {
                            Stat { path: at, ..target }
                        })
                    }
                    None => self.real(&at),
                }
            })
            .collect())
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        self.batches.borrow_mut().push(paths.len());
        paths.iter().map(|at| self.read(at)).collect()
    }

    fn write(&self, at: &str, _bytes: &[u8], _if_digest: &str) -> Result<String, FsError> {
        Err(FsError::internal(format!("the index never writes {at}")))
    }

    fn delete(&self, at: &str, _if_digest: &str) -> Result<(), FsError> {
        Err(FsError::internal(format!("the index never deletes {at}")))
    }
}

fn paths(hits: &[SearchHit]) -> Vec<&str> {
    hits.iter().map(|hit| hit.path.as_str()).collect()
}

#[test]
fn symbol_defs_outrank_comments_and_callsites() {
    let fs = MockFs::new(&[
        (
            "/w/src/risk.rs",
            "pub fn calculate_risk_score(input: u32) -> u32 {\n    input * 2\n}\n",
        ),
        (
            "/w/src/notes.ts",
            "// calculate_risk_score is slow; see calculate_risk_score below\n\
             // calculate_risk_score calculate_risk_score\n\
             total = calculate_risk_score(1) + calculate_risk_score(2);\n",
        ),
    ]);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    let stats = search.index_workspace(&fs, None).expect("indexed");
    assert_eq!(stats.indexed, 2);

    let hits = search.search("calculate_risk_score", 5);
    assert_eq!(paths(&hits), ["src/risk.rs", "src/notes.ts"]);
    assert!(
        hits[0]
            .matched_symbols
            .iter()
            .any(|symbol| symbol.name == "calculate_risk_score"),
        "{:?}",
        hits[0].matched_symbols
    );
    assert!(hits[1].matched_symbols.is_empty());
}

#[test]
fn a_prewarmed_walk_is_filtered_by_policy_refused_after_an_edit_and_dropped_outside_its_root() {
    let fs = MockFs::new(&[
        ("/w/src/ok.rs", "fn needle() {}\n"),
        ("/w/secrets/key.rs", "fn needle() {}\n"),
    ]);
    let walked = || {
        let mut built = WorkspaceCodeSearch::new("/w").expect("a root");
        built.index_workspace(&fs, None).expect("indexed");
        built
    };

    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    assert!(search.install_prewarmed(walked()));
    assert!(search.is_prewarmed() && search.is_workspace_indexed());
    let policy = ReadPolicy {
        read_denies: vec!["/w/secrets".into()],
        ..Default::default()
    };
    let hits = search.search("needle", 10);
    assert_eq!(paths(&hits), ["secrets/key.rs", "src/ok.rs"]);
    assert_eq!(
        paths(&search.readable_hits(hits, Some(&policy))),
        ["src/ok.rs"]
    );
    assert!(search.covers("/w/src") && search.covers("/w") && !search.covers("/elsewhere"));
    search.discard_prewarmed();
    assert!(!search.is_prewarmed() && !search.is_workspace_indexed());
    assert_eq!(search.indexed_files(), 0);

    let mut edited = WorkspaceCodeSearch::new("/w").expect("a root");
    assert_eq!(
        edited.upsert_on_edit("/w/src/ok.rs", "fn needle() {}", None),
        Ok(true)
    );
    assert!(
        !edited.install_prewarmed(walked()),
        "an edited index keeps its own state"
    );
    assert!(!edited.is_workspace_indexed());
    assert!(
        !WorkspaceCodeSearch::new("/other")
            .expect("a root")
            .install_prewarmed(walked())
    );
}

#[test]
fn incremental_upsert_reflects_edits_immediately() {
    let fs = MockFs::new(&[("/w/src/books.rs", "pub fn post_entry() {}\n")]);
    let mut search = WorkspaceCodeSearch::new("/w/").expect("a root");
    search.index_workspace(&fs, None).expect("indexed");
    assert!(search.search("hotfix_reconcile_ledger", 5).is_empty());

    let edited = "pub fn post_entry() {}\npub fn hotfix_reconcile_ledger() {}\n";
    assert_eq!(
        search.upsert_on_edit("/w/src/books.rs", edited, None),
        Ok(true)
    );
    let hits = search.search("hotfix_reconcile_ledger", 5);
    assert_eq!(paths(&hits), ["src/books.rs"]);
    assert!(
        search
            .symbols_in("src/books.rs")
            .iter()
            .any(|symbol| symbol.name == "hotfix_reconcile_ledger")
    );
    assert_eq!(search.indexed_files(), 1);

    assert!(search.remove_path("src/books.rs"));
    assert!(!search.remove_path("src/books.rs"));
    assert!(search.search("hotfix_reconcile_ledger", 5).is_empty());
    assert_eq!(search.indexed_files(), 0);
}

#[test]
fn respects_gitignore_and_skips_binary_and_oversized() {
    let big = "fn needle() {}\n".repeat(20);
    let mut fs = MockFs::new(&[
        (
            "/w/.gitignore",
            "target/\n*.generated.rs\n!target/keep.rs\n",
        ),
        ("/w/src/ok.rs", "fn needle() {}\n"),
        ("/w/src/api.generated.rs", "fn needle() {}\n"),
        ("/w/target/keep.rs", "fn needle() {}\n"),
        ("/w/.git/hooks/h.rs", "fn needle() {}\n"),
        ("/w/src/big.rs", &big),
    ]);
    fs.insert("/w/src/blob.rs", b"fn needle() {}\0");
    let mut search = WorkspaceCodeSearch::with_max_file_bytes("/w", 100).expect("a root");
    let stats = search.index_workspace(&fs, None).expect("indexed");

    assert_eq!(paths(&search.search("needle", 10)), ["src/ok.rs"]);
    assert_eq!(stats.skipped_ignored, 3, "{stats:?}");
    assert_eq!(stats.skipped_binary, 1, "{stats:?}");
    assert_eq!(stats.skipped_oversized, 1, "{stats:?}");
    for left_out in ["target/keep.rs", ".git/config.rs", "new.generated.rs"] {
        assert_eq!(
            search.upsert_on_edit(left_out, "fn needle() {}", None),
            Ok(false)
        );
    }
    assert_eq!(search.upsert_on_edit("src/ok.rs", &big, None), Ok(false));
    assert!(
        search.search("needle", 10).is_empty(),
        "the stale content went too"
    );

    assert_eq!(
        search.upsert_on_edit("src/ok.rs", "fn needle() {}", None),
        Ok(true)
    );
    search.load_gitignore("src/\n.gitignore\n").expect("rules");
    assert_eq!(
        search.indexed_files(),
        0,
        "newly ignored files leave the index"
    );
}

#[test]
fn rejects_outside_root_sandbox_denied_and_symlink_escape() {
    let mut fs = MockFs::new(&[
        ("/w/src/ok.rs", "fn needle() {}\n"),
        ("/w/secrets/key.rs", "fn needle() {}\n"),
        ("/outside/secret.rs", "fn needle() {}\n"),
        ("/outside/dir/deep.rs", "fn needle() {}\n"),
    ]);
    fs.link("/w/src/leak.rs", "/outside/secret.rs", true);
    fs.link("/w/src/quiet.rs", "/outside/secret.rs", false);
    fs.link("/w/vendor", "/outside/dir", false);
    fs.link("/w/alias.rs", "/w/secrets/key.rs", false);
    let policy = ReadPolicy {
        read_denies: vec!["/w/secrets".into()],
        ..Default::default()
    };
    let policy = Some(&policy);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    let stats = search.index_workspace(&fs, policy).expect("indexed");

    assert_eq!(paths(&search.search("needle", 10)), ["src/ok.rs"]);
    assert_eq!(stats.skipped_denied, 1, "{stats:?}");
    assert_eq!(stats.skipped_escaped, 4, "{stats:?}");
    assert_eq!(
        *fs.reads.borrow(),
        ["/w/src/ok.rs"],
        "nothing refused was read"
    );

    for refused in [
        "/etc/passwd",
        "../secret.rs",
        "src/../../secret.rs",
        "/wx/a.rs",
        "/w",
        "agent://blob/abc",
        "a\0.rs",
        "secrets/key.rs",
        "src/quiet.rs",
        "vendor/deep.rs",
    ] {
        assert!(
            search
                .upsert_on_edit(refused, "fn needle() {}", policy)
                .is_err(),
            "{refused:?}"
        );
    }
    assert!(search.validate_path("/etc/passwd", None).is_err());
    assert!(search.validate_path("secrets/key.rs", policy).is_err());
    assert_eq!(
        search.validate_path("src/./a/../ok.rs", policy).as_deref(),
        Ok("/w/src/ok.rs")
    );
    assert!(check_target_contained("/w", "/w/../outside/secret.rs").is_err());
    assert_eq!(paths(&search.search("needle", 10)), ["src/ok.rs"]);

    let tightened = ReadPolicy {
        read_denies: vec!["/w/src".into()],
        ..Default::default()
    };
    assert!(
        search
            .upsert_on_edit("src/ok.rs", "fn needle() {}", Some(&tightened))
            .is_err()
    );
    assert_eq!(
        search.indexed_files(),
        0,
        "a newly denied file leaves the index"
    );
}

#[test]
fn a_gitignore_that_leads_elsewhere_indexes_nothing() {
    let mut fs = MockFs::new(&[("/w/a.rs", "fn needle() {}\n"), ("/outside/rules", "")]);
    fs.link("/w/.gitignore", "/outside/rules", false);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    assert!(search.index_workspace(&fs, None).is_err());
    assert_eq!(search.indexed_files(), 0);
    assert!(fs.reads.borrow().is_empty());
}

#[test]
fn a_path_the_policy_refuses_is_never_listed_stated_or_read() {
    let fs = MockFs::new(&[
        ("/w/.gitignore", "target/\n"),
        ("/w/src/ok.rs", "fn needle() {}\n"),
        ("/w/secrets/key.rs", "fn needle() {}\n"),
        ("/w/secrets/deep/more.rs", "fn needle() {}\n"),
    ]);
    let deny = |prefix: &str| ReadPolicy {
        read_denies: vec![prefix.to_owned()],
        ..Default::default()
    };

    // A refused root, or a refused `.gitignore`, indexes nothing and reaches nothing.
    for denied in ["/w", "/w/.gitignore"] {
        let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
        assert!(
            search.index_workspace(&fs, Some(&deny(denied))).is_err(),
            "{denied}"
        );
        assert_eq!(search.indexed_files(), 0, "{denied}");
        assert!(
            fs.calls.borrow().is_empty(),
            "{denied}: {:?}",
            fs.calls.borrow()
        );
    }

    // A refused folder below it is skipped before anything in it is asked for.
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    let stats = search
        .index_workspace(&fs, Some(&deny("/w/secrets")))
        .expect("indexed");
    assert_eq!(paths(&search.search("needle", 10)), ["src/ok.rs"]);
    assert_eq!(stats.skipped_denied, 1, "{stats:?}");
    let calls = fs.calls.borrow();
    assert!(
        !calls.iter().any(|call| call.contains("/w/secrets")),
        "{calls:?}"
    );
    assert!(calls.iter().any(|call| call == "list /w"), "{calls:?}");

    // Its harmless twin: with no policy the same folder is walked.
    drop(calls);
    fs.calls.borrow_mut().clear();
    let mut open = WorkspaceCodeSearch::new("/w").expect("a root");
    open.index_workspace(&fs, None).expect("indexed");
    assert!(
        fs.calls
            .borrow()
            .iter()
            .any(|call| call == "list /w/secrets")
    );
    assert_eq!(open.indexed_files(), 4);
}

#[test]
fn a_checked_edit_drops_a_file_that_now_leads_out_of_the_root() {
    let mut fs = MockFs::new(&[
        ("/w/src/a.rs", "fn needle() {}\n"),
        ("/w/src/b.rs", "fn other() {}\n"),
        ("/outside/secret.rs", "fn needle() {}\n"),
    ]);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search.index_workspace(&fs, None).expect("indexed");
    assert_eq!(paths(&search.search("needle", 10)), ["src/a.rs"]);

    // Its harmless twin first: a file still where it was is indexed again.
    assert_eq!(
        search.upsert_on_edit_checked(&fs, "src/b.rs", "fn ledger_total() {}\n", None),
        Ok(true)
    );
    assert_eq!(paths(&search.search("ledger_total", 10)), ["src/b.rs"]);

    // Swapped for a link out of the root: the stale entry goes and the edit is refused, now and after.
    fs.link("/w/src/a.rs", "/outside/secret.rs", false);
    assert!(
        search
            .upsert_on_edit_checked(&fs, "/w/src/a.rs", "fn needle() {}\n", None)
            .is_err()
    );
    assert!(search.search("needle", 10).is_empty());
    assert_eq!(search.indexed_files(), 1);
    assert!(
        search
            .upsert_on_edit("src/a.rs", "fn needle() {}\n", None)
            .is_err(),
        "held as leading elsewhere"
    );

    // A target the policy refuses goes too, as does a file now gone.
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/b.rs".into()],
        ..Default::default()
    };
    fs.calls.borrow_mut().clear();
    assert!(
        search
            .upsert_on_edit_checked(&fs, "src/b.rs", "fn ledger_total() {}\n", Some(&policy))
            .is_err()
    );
    assert_eq!(search.indexed_files(), 0);
    assert!(
        fs.calls.borrow().is_empty(),
        "the policy is asked before the backend: {:?}",
        fs.calls.borrow()
    );
    assert_eq!(
        search.upsert_on_edit_checked(&fs, "src/gone.rs", "fn needle() {}\n", None),
        Ok(false)
    );
}

#[test]
fn editing_or_deleting_the_gitignore_takes_effect_at_once() {
    let fs = MockFs::new(&[
        ("/w/src/ok.rs", "fn needle() {}\n"),
        ("/w/gen/out.rs", "fn needle() {}\n"),
    ]);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search.index_workspace(&fs, None).expect("indexed");
    assert_eq!(
        paths(&search.search("needle", 10)),
        ["gen/out.rs", "src/ok.rs"]
    );

    // Its harmless twin: rules that ignore neither file change nothing.
    search
        .upsert_on_edit(".gitignore", "target/\n", None)
        .expect("taken");
    assert_eq!(
        paths(&search.search("needle", 10)),
        ["gen/out.rs", "src/ok.rs"]
    );

    search
        .upsert_on_edit("/w/.gitignore", "gen/\n", None)
        .expect("taken");
    assert_eq!(
        paths(&search.search("needle", 10)),
        ["src/ok.rs"],
        "a newly ignored file's hits go at once"
    );
    assert_eq!(
        search.upsert_on_edit("gen/out.rs", "fn needle() {}\n", None),
        Ok(false)
    );

    search.remove_path(".gitignore");
    assert_eq!(
        search.upsert_on_edit("gen/out.rs", "fn needle() {}\n", None),
        Ok(true),
        "with the rules gone, an edited file is taken again"
    );
    assert_eq!(
        paths(&search.search("needle", 10)),
        ["gen/out.rs", "src/ok.rs"]
    );
}

/// A `code_search` call's arguments: `query`, and `path_prefix` where given.
fn ask(query: &str, path_prefix: Option<&str>) -> CodeSearchArgs {
    CodeSearchArgs {
        query: query.to_owned(),
        path_prefix: path_prefix.map(str::to_owned),
        ..CodeSearchArgs::default()
    }
}

/// The text `run_code_search` answers, with a cache of other workspaces made for the call alone.
fn answer(
    search: &RwLock<WorkspaceCodeSearch>,
    args: &CodeSearchArgs,
    fs: &MockFs,
    policy: Option<&ReadPolicy>,
    cwd: &str,
) -> String {
    cached_answer(search, &CodeSearchCache::default(), args, fs, policy, cwd)
}

/// The session every test but those of [`CodeSearchCache`]'s keys asks as.
const SESSION: &str = "session";

/// The text `run_code_search` answers over `cache`, asked as [`SESSION`].
fn cached_answer(
    search: &RwLock<WorkspaceCodeSearch>,
    cache: &CodeSearchCache,
    args: &CodeSearchArgs,
    fs: &MockFs,
    policy: Option<&ReadPolicy>,
    cwd: &str,
) -> String {
    run_code_search(search, cache, args, fs, SESSION, policy, Some(cwd))
        .expect("answered")
        .text
}

#[test]
fn every_hit_passes_the_asking_sessions_policy_whoever_indexed_the_workspace() {
    let fs = MockFs::new(&[
        ("/w/src/ok.rs", "fn needle() {}\n"),
        ("/w/secrets/key.rs", "fn needle() {}\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let open = answer(&search, &ask("needle", None), &fs, None, "/w");
    assert!(
        open.contains("secrets/key.rs") && open.contains("src/ok.rs"),
        "{open}"
    );
    // A second session, with a tighter policy, reuses the index but never sees what it may not read.
    let policy = ReadPolicy {
        read_denies: vec!["/w/secrets".into()],
        ..Default::default()
    };
    let walked = walks(&fs);
    let tight = answer(&search, &ask("needle", None), &fs, Some(&policy), "/w");
    assert!(
        tight.contains("src/ok.rs") && !tight.contains("secrets"),
        "{tight}"
    );
    assert_eq!(
        walks(&fs),
        walked,
        "an indexed workspace is not walked again"
    );
    // A policy that denies every hit answers no file at all.
    let none = ReadPolicy {
        read_denies: vec!["/w".into()],
        ..Default::default()
    };
    let index = search.read().expect("lock");
    assert!(
        index
            .readable_hits(index.search("needle", 10), Some(&none))
            .is_empty()
    );
}

#[test]
fn a_prewarmed_index_serves_its_root_and_a_session_elsewhere_indexes_its_own_folder() {
    let fs = MockFs::new(&[("/w/src/ok.rs", "fn needle() {}\n")]);
    let walked = || {
        let mut built = WorkspaceCodeSearch::new("/w").expect("a root");
        built
            .index_workspace(&MockFs::new(&[("/w/src/ok.rs", "fn needle() {}\n")]), None)
            .expect("indexed");
        built
    };
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    assert!(search.write().expect("lock").install_prewarmed(walked()));
    let inside = answer(&search, &ask("needle", None), &fs, None, "/w/src");
    assert!(inside.starts_with("src/ok.rs:1-1 (score "), "{inside}");
    assert_eq!(
        *fs.calls.borrow(),
        ["read /w/src/ok.rs"],
        "a session inside the root is served from the pre-warmed walk, its hit read back through its own backend"
    );
    assert!(search.read().expect("lock").is_prewarmed());

    let outside = answer(&search, &ask("needle", None), &fs, None, "/elsewhere");
    assert!(
        outside.starts_with("No indexed file matches"),
        "the walk of /w is never shown elsewhere: {outside}"
    );
    assert!(
        !fs.calls.borrow().is_empty(),
        "a session elsewhere indexes through its own backend"
    );
    assert!(
        search.read().expect("lock").is_prewarmed(),
        "and leaves the shared index as it was"
    );
}

#[test]
fn a_session_outside_the_shared_root_never_reads_or_replaces_the_shared_index() {
    // The shared index of /w was built through one backend; a session in /v, on another backend that holds
    // its own /v/src/lib.rs, gets an index of /v made through that backend for the call alone.
    let first = MockFs::new(&[("/w/src/lib.rs", "fn needle() { first_backend_secret() }\n")]);
    let other = MockFs::new(&[("/v/src/lib.rs", "fn needle() { other_backend_text() }\n")]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let mine = answer(&search, &ask("needle", None), &first, None, "/w");
    assert!(mine.contains("first_backend_secret"), "{mine}");
    for _ in 0..2 {
        let theirs = answer(&search, &ask("needle", None), &other, None, "/v");
        assert!(
            theirs.contains("other_backend_text") && !theirs.contains("first_backend_secret"),
            "{theirs}"
        );
    }
    let walked = walks(&first);
    let again = answer(&search, &ask("needle", None), &first, None, "/w/src");
    assert!(
        again.contains("first_backend_secret") && !again.contains("other_backend_text"),
        "{again}"
    );
    assert_eq!(
        walks(&first),
        walked,
        "the shared index was neither replaced nor walked again"
    );
    let cache = CodeSearchCache::default();
    assert!(
        run_code_search(
            &search,
            &cache,
            &ask("needle", None),
            &first,
            SESSION,
            None,
            None
        )
        .is_err(),
        "no folder, no search"
    );
    assert!(
        run_code_search(
            &search,
            &cache,
            &ask("needle", None),
            &first,
            SESSION,
            None,
            Some("")
        )
        .is_err()
    );
}

/// How many `stat`s and `list`s `fs` has answered: the steps of a walk, which reading back a hit never takes.
fn walks(fs: &MockFs) -> usize {
    fs.calls
        .borrow()
        .iter()
        .filter(|call| !call.starts_with("read "))
        .count()
}

/// How many folders `fs` has listed: a walk of the workspace lists its root at least, an in-place refresh none.
fn lists(fs: &MockFs) -> usize {
    fs.calls
        .borrow()
        .iter()
        .filter(|call| call.starts_with("list "))
        .count()
}

#[test]
fn a_second_backend_at_the_same_root_never_gets_the_first_ones_bytes() {
    // Backend A indexed /w; backends at the same /w that hold other bytes, or no such file, never see A's.
    let first = MockFs::new(&[("/w/secret.rs", "fn needle() { alpha_token() }\n")]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let mine = answer(&search, &ask("needle", None), &first, None, "/w");
    assert!(
        mine.starts_with("secret.rs:1-1 (score ") && mine.contains("alpha_token"),
        "{mine}"
    );
    let walked = walks(&first);

    let changed = MockFs::new(&[("/w/secret.rs", "fn needle() { beta_token() }\n")]);
    let theirs = answer(&search, &ask("needle", None), &changed, None, "/w");
    assert!(
        theirs.contains("beta_token") && !theirs.contains("alpha_token"),
        "{theirs}"
    );
    assert_eq!(
        *changed.calls.borrow(),
        [
            "read /w/secret.rs",
            "read /w/secret.rs",
            "stat /w/secret.rs",
            "read /w/secret.rs"
        ],
        "verify_digests fallback reads once, confirmed() reads drifted bytes, prepare_refresh stats, and re-confirm reads again"
    );

    let without = MockFs::new(&[("/w/other.rs", "fn unrelated() {}\n")]);
    let theirs = answer(&search, &ask("needle", None), &without, None, "/w");
    assert!(
        theirs.starts_with("No indexed file matches"),
        "a hit its backend lacks is dropped: {theirs}"
    );
    assert_eq!(*without.calls.borrow(), ["read /w/secret.rs"]);

    // Its harmless twin: a backend holding the first bytes is served from the shared index, refreshed in place to
    // what it reads back, with no listing.
    let same = MockFs::new(&[("/w/secret.rs", "fn needle() { alpha_token() }\n")]);
    let again = answer(&search, &ask("needle", None), &same, None, "/w");
    assert_eq!(again, mine);
    assert_eq!(lists(&same), 0);
    let mine_again = answer(&search, &ask("needle", None), &first, None, "/w");
    assert_eq!(mine_again, mine, "the first backend is answered as before");
    assert_eq!(
        walks(&first),
        walked,
        "and its shared index was never walked again"
    );
}

#[test]
fn a_path_prefix_is_applied_before_the_limit_cuts_the_ranking() {
    // 200 equal files outside src/ rank first; the one below src/ is still found.
    let mut files: Vec<(String, String)> = (0..200)
        .map(|i| (format!("/w/a/f{i:03}.rs"), "fn needle() {}\n".to_owned()))
        .collect();
    files.push(("/w/src/z.rs".to_owned(), "fn needle() {}\n".to_owned()));
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(at, text)| (at.as_str(), text.as_str()))
        .collect();
    let fs = MockFs::new(&files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let all = answer(&search, &ask("needle", None), &fs, None, "/w");
    assert!(
        !all.contains("src/z.rs"),
        "the src/ file ranks outside the first 10: {all}"
    );
    let text = answer(&search, &ask("needle", Some("src/")), &fs, None, "/w");
    assert!(text.starts_with("src/z.rs:1-1 (score "), "{text}");
    let policy = ReadPolicy {
        read_denies: vec!["/w/a".into()],
        ..Default::default()
    };
    let readable = answer(&search, &ask("needle", None), &fs, Some(&policy), "/w");
    assert!(
        readable.starts_with("src/z.rs:1-1 (score "),
        "the policy drops hits before the cut too: {readable}"
    );
}

#[test]
fn a_minified_line_is_cut_to_the_byte_caps_at_a_character_boundary() {
    // One 50 KiB line, with multi-byte characters across every cut, shows at most the caps.
    let mut line = String::from("function needle(){");
    while line.len() < 50 * 1024 {
        line.push_str("var é=\"ü日\";");
    }
    let wide = format!("{line}\n{line}\n{line}\n");
    let fs = MockFs::new(&[
        ("/w/min.js", wide.as_str()),
        ("/w/b.js", wide.as_str()),
        ("/w/c.js", wide.as_str()),
        ("/w/d.js", wide.as_str()),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let text = answer(&search, &ask("needle", None), &fs, None, "/w");
    let bodies: Vec<&str> = text
        .split('\n')
        .filter(|line| !line.contains(" (score ") && !line.is_empty())
        .collect();
    assert!(!bodies.is_empty(), "{text}");
    for body in &bodies {
        assert!(body.len() <= LINE_BYTES, "{} bytes", body.len());
    }
    assert!(
        text.len() <= 4 * (SNIPPET_BYTES + 64),
        "{} bytes",
        text.len()
    );
    let (shown, body) = bounded(&[line.as_str(), line.as_str(), line.as_str()]);
    assert!(body.len() <= SNIPPET_BYTES && shown >= 1);
    assert!(
        body.lines()
            .all(|cut| cut.ends_with('…') && cut.len() <= LINE_BYTES)
    );
    // Lines under the line cap stop at the snippet cap: ten 200-byte lines and their breaks fit, eleven don't.
    let full = "x".repeat(200);
    let many = vec![full.as_str(); 30];
    assert_eq!(bounded(&many), (10, many[..10].join("\n")));
}

#[test]
fn a_prewarmed_walk_never_replaces_an_index_a_session_built_or_touched() {
    let fs = MockFs::new(&[("/w/a.rs", "fn needle() {}\n")]);
    let walked = || {
        let mut built = WorkspaceCodeSearch::new("/w").expect("a root");
        built.index_workspace(&fs, None).expect("indexed");
        built
    };
    // The session indexed first: the late walk is refused.
    let mut indexed = WorkspaceCodeSearch::new("/w").expect("a root");
    indexed.index_workspace(&fs, None).expect("indexed");
    assert!(!indexed.install_prewarmed(walked()));
    assert!(!indexed.is_prewarmed());
    // A file was dropped, or the rules changed, while the walk ran: refused too.
    let mut deleted = WorkspaceCodeSearch::new("/w").expect("a root");
    let _ = deleted.remove_path("/w/a.rs");
    assert!(!deleted.install_prewarmed(walked()));
    let mut ruled = WorkspaceCodeSearch::new("/w").expect("a root");
    ruled.mark_gitignore_unreadable();
    assert!(!ruled.install_prewarmed(walked()));
    // A walk that never finished is no index.
    let mut fresh = WorkspaceCodeSearch::new("/w").expect("a root");
    assert!(!fresh.install_prewarmed(WorkspaceCodeSearch::new("/w").expect("a root")));
    assert!(fresh.install_prewarmed(walked()));
}

#[test]
fn a_path_prefix_keeps_hits_below_that_folder_only() {
    let fs = MockFs::new(&[
        ("/w/src/a.rs", "fn needle() {}\n"),
        ("/w/srcx/b.rs", "fn needle() {}\n"),
        ("/w/elsewhere/c.rs", "fn needle() {}\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    for prefix in ["src", "./src/", "/w/src", "src/"] {
        let text = answer(&search, &ask("needle", Some(prefix)), &fs, None, "/w");
        assert!(
            text.contains("src/a.rs") && !text.contains("srcx") && !text.contains("elsewhere"),
            "{prefix}: {text}"
        );
    }
    let outside = answer(&search, &ask("needle", Some("/elsewhere")), &fs, None, "/w");
    assert!(outside.starts_with("No indexed file matches"), "{outside}");
    assert_eq!(relative_prefix("/wx/src", "/w"), "/wx/src");
    assert_eq!(relative_prefix("/w", "/w/"), "");
    assert_eq!(relative_prefix(".", "/w"), "");
}

#[test]
fn the_best_hits_show_a_window_of_at_most_25_lines_and_the_rest_a_short_snippet() {
    let mut body = String::new();
    for line in 1..=60 {
        body.push_str(&format!("// line {line}\n"));
    }
    body.push_str("pub fn ledger_needle() {}\n");
    let files: Vec<(String, String)> = (0..5)
        .map(|i| (format!("/w/f{i}.rs"), body.clone()))
        .collect();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(at, text)| (at.as_str(), text.as_str()))
        .collect();
    let fs = MockFs::new(&files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let args = CodeSearchArgs {
        limit: Some(99),
        ..ask("ledger_needle", None)
    };
    let text = answer(&search, &args, &fs, None, "/w");
    let headers: Vec<&str> = text
        .lines()
        .filter(|line| line.contains(" (score "))
        .collect();
    assert_eq!(headers.len(), 5, "{text}");
    for header in &headers[..3] {
        let range = header
            .split(':')
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .expect("a range");
        let (start, end) = range.split_once('-').expect("start-end");
        let (start, end): (usize, usize) =
            (start.parse().expect("start"), end.parse().expect("end"));
        assert!(end >= start && end - start < 25, "{header}");
        assert!(end == 61, "the window holds the match: {header}");
    }
}

#[test]
fn a_folder_is_read_in_batches_of_read_chunk_files() {
    let files: Vec<(String, String)> = (0..READ_CHUNK + 6)
        .map(|i| (format!("/w/f{i:03}.rs"), format!("fn f{i}() {{}}\n")))
        .collect();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(at, text)| (at.as_str(), text.as_str()))
        .collect();
    let fs = MockFs::new(&files);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    let stats = search.index_workspace(&fs, None).expect("indexed");
    assert_eq!(stats.indexed, READ_CHUNK + 6);
    assert_eq!(*fs.batches.borrow(), [READ_CHUNK, 6]);
}

#[test]
fn a_workspace_outside_the_shared_root_is_indexed_once_and_kept_live() {
    let mut fs = MockFs::new(&[
        ("/v/src/lib.rs", "fn needle() { first_body() }\n"),
        ("/v/src/other.rs", "fn other() {}\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let cache = CodeSearchCache::default();
    let first = cached_answer(&search, &cache, &ask("needle", None), &fs, None, "/v");
    assert!(
        first.starts_with("src/lib.rs:1-1 (score ") && first.contains("first_body"),
        "{first}"
    );
    let listed = lists(&fs);
    assert!(listed > 0, "the first search in /v walks it");
    let walked = walks(&fs);
    let second = cached_answer(&search, &cache, &ask("needle", None), &fs, None, "/v/");
    assert_eq!(second, first);
    assert_eq!(
        walks(&fs),
        walked,
        "the kept index of /v answers again with no walk"
    );
    assert_eq!(cache.roots(), ["/v"]);
    assert!(
        !search.read().expect("lock").is_workspace_indexed(),
        "the shared index of /w is never filled from /v"
    );

    // An edit made outside the tools is taken into the kept index in place when its hit reads back different.
    fs.insert("/v/src/lib.rs", b"fn needle() { second_body() }\n");
    let edited = cached_answer(&search, &cache, &ask("needle", None), &fs, None, "/v");
    assert!(
        edited.contains("second_body") && !edited.contains("first_body"),
        "{edited}"
    );
    assert_eq!(lists(&fs), listed, "no listing");
    assert_eq!(
        walks(&fs),
        walked + 1,
        "one stat of the drifted file, no walk: {:?}",
        fs.calls.borrow()
    );
    let kept = cache.workspace(SESSION, None, "/v").expect("held");
    assert!(
        kept.read()
            .expect("lock")
            .file_content("src/lib.rs")
            .is_some_and(|text| text.contains("second_body"))
    );

    // The kept index is the one an edit below /v reaches, and only that one.
    let covering = cache.covering(SESSION, ["/v/src/lib.rs"]);
    assert!(covering.len() == 1 && Arc::ptr_eq(&covering[0], &kept));
    assert!(
        cache
            .covering(SESSION, ["/w/src/lib.rs", "/vv/lib.rs", "src/lib.rs"])
            .is_empty()
    );
}

#[test]
fn the_cache_holds_at_most_its_capacity_of_workspaces_and_drops_the_least_recently_asked() {
    let cache = CodeSearchCache::default();
    let first = cache.workspace(SESSION, None, "/r0").expect("a root");
    for at in 1..CODE_SEARCH_CACHE_WORKSPACES {
        cache
            .workspace(SESSION, None, &format!("/r{at}"))
            .expect("a root");
    }
    assert_eq!(cache.roots().len(), CODE_SEARCH_CACHE_WORKSPACES);
    let again = cache.workspace(SESSION, None, "/r0/./").expect("a root");
    assert!(
        Arc::ptr_eq(&first, &again),
        "a folded path finds the same index, now the most recent"
    );
    cache.workspace(SESSION, None, "/r16").expect("a root");
    let roots = cache.roots();
    assert_eq!(roots.len(), CODE_SEARCH_CACHE_WORKSPACES);
    assert_eq!(roots[..2], ["/r16", "/r0"]);
    assert!(
        !roots.iter().any(|root| root == "/r1"),
        "the least recently asked is dropped: {roots:?}"
    );
    assert!(
        cache.workspace(SESSION, None, "relative").is_err(),
        "a folder that can't be a root is refused"
    );
    assert_eq!(cache.roots().len(), CODE_SEARCH_CACHE_WORKSPACES);
}

#[test]
fn the_cache_drops_the_least_recently_asked_workspaces_past_its_byte_budget_and_keeps_the_newest() {
    let text = "fn alpha() { body_of_alpha() }\n";
    let fs = MockFs::new(&[
        ("/a/x.rs", text),
        ("/b/x.rs", text),
        ("/c/x.rs", text),
        ("/d/x.rs", text),
        ("/d/y.rs", text),
    ]);
    let mut probe = WorkspaceCodeSearch::new("/a").expect("a root");
    probe.index_workspace(&fs, None).expect("indexed");
    let one_ws_heap = probe.estimated_heap_bytes();
    assert!(one_ws_heap > 0, "a probed one-file workspace holds heap");
    let cache = CodeSearchCache::default().with_max_bytes(one_ws_heap * 2);
    for root in ["/a", "/b", "/c"] {
        let index = cache.workspace(SESSION, None, root).expect("a root");
        index
            .write()
            .expect("lock")
            .index_workspace(&fs, None)
            .expect("indexed");
    }
    assert_eq!(
        cache.roots(),
        ["/c", "/b", "/a"],
        "nothing is dropped while the walks are not over budget when asked"
    );

    // Asking for one more finds three indexes holding three texts: the least recently asked goes.
    let newest = cache.workspace(SESSION, None, "/d").expect("a root");
    assert_eq!(cache.roots(), ["/d", "/c", "/b"]);
    newest
        .write()
        .expect("lock")
        .index_workspace(&fs, None)
        .expect("indexed");
    assert_eq!(newest.read().expect("lock").indexed_bytes(), text.len() * 2);
    cache.evict_over_budget();
    assert_eq!(
        cache.roots(),
        ["/d"],
        "the newest stays, alone if it fills the budget"
    );

    // An index over the budget on its own is kept, being the newest.
    let tight = CodeSearchCache::default().with_max_bytes(1);
    let only = tight.workspace(SESSION, None, "/d").expect("a root");
    only.write()
        .expect("lock")
        .index_workspace(&fs, None)
        .expect("indexed");
    tight.evict_over_budget();
    assert_eq!(tight.roots(), ["/d"]);
}

#[test]
fn ending_a_cold_walk_enforces_the_cache_byte_budget_without_another_lookup() {
    let text = "fn alpha() { body_of_alpha() }\n";
    let fs = MockFs::new(&[("/a/x.rs", text), ("/b/x.rs", text)]);
    let mut probe = WorkspaceCodeSearch::new("/a").expect("a root");
    probe.index_workspace(&fs, None).expect("indexed");
    let one_ws_heap = probe.estimated_heap_bytes();
    assert!(one_ws_heap > 0, "a probed one-file workspace holds heap");
    let cache = CodeSearchCache::default().with_max_bytes(one_ws_heap);
    for root in ["/a", "/b"] {
        let index = cache.workspace(SESSION, None, root).expect("a root");
        index
            .write()
            .expect("lock")
            .index_workspace(&fs, None)
            .expect("indexed");
    }
    assert_eq!(
        cache.roots(),
        ["/b", "/a"],
        "both filled after they were asked, so both are held"
    );
    let ColdWalkFlight::Lead(guard) = cache.begin_cold_walk(SESSION, None, "/b", None) else {
        panic!("no walk is under way");
    };
    drop(guard);
    assert_eq!(cache.roots(), ["/b"]);
}

#[test]
fn a_cold_walk_drops_idle_workspaces_over_headroom_before_it_starts_but_never_one_being_walked() {
    let text = "fn alpha() { body_of_alpha() }\n";
    let fs = MockFs::new(&[("/a/x.rs", text), ("/b/x.rs", text)]);
    let mut probe = WorkspaceCodeSearch::new("/a").expect("a root");
    probe.index_workspace(&fs, None).expect("indexed");
    let heap = probe.estimated_heap_bytes();
    assert!(heap > 1, "a probed one-file workspace holds heap");
    // One index fits the budget, but not beside a second one of its size.
    let budget = heap + heap / 2;
    let filled = |cache: &CodeSearchCache, root: &str| {
        let index = cache.workspace(SESSION, None, root).expect("a root");
        index
            .write()
            .expect("lock")
            .index_workspace(&fs, None)
            .expect("indexed");
    };

    let idle = CodeSearchCache::default().with_max_bytes(budget);
    filled(&idle, "/a");
    idle.evict_over_budget();
    assert_eq!(idle.roots(), ["/a"], "one index is within the budget");
    let ColdWalkFlight::Lead(walk) = idle.begin_cold_walk(SESSION, None, "/b", None) else {
        panic!("no walk is under way")
    };
    assert!(
        idle.roots().is_empty(),
        "the idle index is gone before the new walk has indexed anything"
    );
    drop(walk);

    let walked = CodeSearchCache::default().with_max_bytes(budget);
    filled(&walked, "/a");
    let ColdWalkFlight::Lead(first) = walked.begin_cold_walk(SESSION, None, "/a", Some("sub"))
    else {
        panic!("no walk is under way")
    };
    let ColdWalkFlight::Lead(second) = walked.begin_cold_walk(SESSION, None, "/b", None) else {
        panic!("another root never waits")
    };
    assert_eq!(walked.roots(), ["/a"], "an index a walk is filling is kept");
    drop((first, second));
}

#[test]
fn estimated_heap_bytes_exceeds_indexed_bytes_and_drives_cache_eviction() {
    let text = "fn alpha() { body_of_alpha() }\n";
    let fs = MockFs::new(&[("/a/x.rs", text), ("/b/x.rs", text)]);
    let mut probe = WorkspaceCodeSearch::new("/a").expect("a root");
    probe.index_workspace(&fs, None).expect("indexed");
    let heap = probe.estimated_heap_bytes();
    let raw = probe.indexed_bytes();
    assert_eq!(raw, text.len());
    assert!(heap > raw, "heap {heap} should exceed indexed bytes {raw}");
    // Budget is under two heap counts but at or over two raw counts: only heap accounting evicts.
    let cache = CodeSearchCache::default().with_max_bytes(heap + raw);
    for root in ["/a", "/b"] {
        let index = cache.workspace(SESSION, None, root).expect("a root");
        index
            .write()
            .expect("lock")
            .index_workspace(&fs, None)
            .expect("indexed");
    }
    assert_eq!(
        cache.roots(),
        ["/b", "/a"],
        "both filled after they were asked, so both are held"
    );
    assert!(2 * raw <= heap + raw && 2 * heap > heap + raw);
    cache.evict_over_budget();
    assert_eq!(
        cache.roots(),
        ["/b"],
        "the least recently asked goes on heap bytes, not raw text bytes"
    );
}

#[test]
fn an_emptied_workspace_still_counts_retained_heap_and_can_be_evicted() {
    let fresh = WorkspaceCodeSearch::new("/a").expect("a root");
    assert_eq!(
        fresh.estimated_heap_bytes(),
        0,
        "a freshly created workspace holds no heap"
    );

    let text = "fn alpha() { body_of_alpha() }\n";
    let fs = MockFs::new(&[("/a/x.rs", text), ("/b/x.rs", text)]);
    let mut probe = WorkspaceCodeSearch::new("/a").expect("a root");
    probe.index_workspace(&fs, None).expect("indexed");
    assert!(probe.remove_path("x.rs"), "the indexed file is removed");
    assert_eq!(probe.indexed_bytes(), 0);
    let retained = probe.estimated_heap_bytes();
    assert!(
        retained > 0,
        "an emptied index retains interner, pool and map heap"
    );

    let cache = CodeSearchCache::default().with_max_bytes(retained);
    let emptied = cache.workspace(SESSION, None, "/a").expect("a root");
    {
        let mut index = emptied.write().expect("lock");
        index.index_workspace(&fs, None).expect("indexed");
        assert!(index.remove_path("x.rs"), "the indexed file is removed");
    }
    assert_eq!(
        emptied.read().expect("lock").estimated_heap_bytes(),
        retained
    );
    let newest = cache.workspace(SESSION, None, "/b").expect("a root");
    newest
        .write()
        .expect("lock")
        .index_workspace(&fs, None)
        .expect("indexed");
    assert_eq!(
        cache.roots(),
        ["/b", "/a"],
        "the emptied workspace is held until the budget is enforced"
    );
    cache.evict_over_budget();
    assert_eq!(
        cache.roots(),
        ["/b"],
        "the emptied workspace goes on its retained heap, not on zero bytes"
    );
}

#[test]
fn an_external_edit_or_delete_is_reflected_at_once_without_walking_the_workspace_again() {
    let mut fs = MockFs::new(&[
        ("/w/src/a.rs", "fn needle() { old_body() }\n"),
        ("/w/src/b.rs", "fn unrelated() {}\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let cache = CodeSearchCache::default();
    let before = cached_answer(&search, &cache, &ask("needle", None), &fs, None, "/w");
    assert!(before.contains("old_body"), "{before}");
    let listed = lists(&fs);

    fs.insert("/w/src/a.rs", b"fn needle() { new_body() }\n");
    let after = cached_answer(&search, &cache, &ask("needle", None), &fs, None, "/w");
    assert!(
        after.starts_with("src/a.rs:1-1 (score ")
            && after.contains("new_body")
            && !after.contains("old_body"),
        "{after}"
    );
    assert_eq!(lists(&fs), listed, "refreshed in place, never walked again");
    assert!(
        search
            .read()
            .expect("lock")
            .file_content("src/a.rs")
            .is_some_and(|text| text.contains("new_body"))
    );

    fs.files.remove("/w/src/a.rs");
    let gone = cached_answer(&search, &cache, &ask("needle", None), &fs, None, "/w");
    assert!(
        gone.starts_with("No indexed file matches"),
        "a deleted file is never shown: {gone}"
    );
    assert_eq!(lists(&fs), listed);
    assert!(
        cache.roots().is_empty(),
        "the shared root's session never fills the cache"
    );
}

#[test]
fn a_drifted_file_that_now_leads_out_of_the_root_or_turned_binary_leaves_the_index_unshown() {
    let mut fs = MockFs::new(&[
        ("/w/src/a.rs", "fn needle() { inside() }\n"),
        ("/w/src/b.rs", "fn needle() { plain() }\n"),
        ("/etc/secret.rs", "fn needle() { leaked_secret() }\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let cache = CodeSearchCache::default();
    let before = cached_answer(&search, &cache, &ask("needle", None), &fs, None, "/w");
    assert!(
        before.contains("inside") && before.contains("plain"),
        "{before}"
    );
    let listed = lists(&fs);

    fs.files.remove("/w/src/a.rs");
    fs.link("/w/src/a.rs", "/etc/secret.rs", false);
    fs.insert("/w/src/b.rs", b"fn needle() {\0}\n");
    let after = cached_answer(&search, &cache, &ask("needle", None), &fs, None, "/w");
    assert!(after.starts_with("No indexed file matches"), "{after}");
    assert!(!after.contains("leaked_secret"));
    assert_eq!(lists(&fs), listed);
    let index = search.read().expect("lock");
    assert!(index.file_content("src/a.rs").is_none() && index.file_content("src/b.rs").is_none());
    assert!(
        index.is_known_escaped("/w/src/a.rs"),
        "the link is held as leading elsewhere"
    );
}

/// What `run_code_search` answers over `cache` for `session` under `policy`, in `/v`, at most `limit` files.
fn session_answer(
    cache: &CodeSearchCache,
    fs: &MockFs,
    session: &str,
    policy: Option<&ReadPolicy>,
    limit: u64,
) -> String {
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let args = CodeSearchArgs {
        limit: Some(limit),
        ..ask("needle", None)
    };
    run_code_search(&search, cache, &args, fs, session, policy, Some("/v"))
        .expect("answered")
        .text
}

#[test]
fn a_cached_index_serves_only_the_session_and_policy_whose_backend_walked_it() {
    // Two sessions at the same /v on backends with other ignore rules; neither is answered from the other's walk.
    let ignoring = MockFs::new(&[
        ("/v/.gitignore", "gen/\n"),
        ("/v/gen/out.rs", "fn needle() { generated() }\n"),
        ("/v/src/lib.rs", "fn needle() { source() }\n"),
    ]);
    let plain = MockFs::new(&[
        ("/v/gen/out.rs", "fn needle() { generated() }\n"),
        ("/v/src/lib.rs", "fn needle() { source() }\n"),
    ]);
    let cache = CodeSearchCache::default();
    let mine = session_answer(&cache, &ignoring, "a", None, 10);
    assert!(
        mine.contains("source") && !mine.contains("generated"),
        "{mine}"
    );
    let listed = lists(&ignoring);

    let theirs = session_answer(&cache, &plain, "b", None, 10);
    assert!(
        theirs.contains("generated") && theirs.contains("source"),
        "b's own rules, not a's: {theirs}"
    );
    assert!(
        lists(&plain) > 0,
        "another session walks /v through its own backend"
    );
    // Under another policy the same session gets an index of its own too.
    let policy = ReadPolicy {
        read_denies: vec!["/elsewhere/secret".into()],
        ..Default::default()
    };
    let tight = session_answer(&cache, &ignoring, "a", Some(&policy), 10);
    assert_eq!(tight, mine);
    assert!(lists(&ignoring) > listed, "another policy walks again");
    assert_eq!(cache.roots(), ["/v", "/v", "/v"]);

    // Its harmless twin: the same session and policy are answered from their kept index, with no walk.
    let (walked, listed_b) = (walks(&ignoring), lists(&plain));
    assert_eq!(session_answer(&cache, &ignoring, "a", None, 10), mine);
    assert_eq!(
        session_answer(&cache, &ignoring, "a", Some(&policy), 10),
        mine
    );
    assert_eq!(session_answer(&cache, &plain, "b", None, 10), theirs);
    assert_eq!(
        (walks(&ignoring), lists(&plain)),
        (walked, listed_b),
        "no walk for a kept index"
    );
    assert_eq!(cache.roots().len(), 3);
    // An edit reaches only the editing session's indexes, under each of its policies.
    assert_eq!(cache.covering("a", ["/v/src/lib.rs"]).len(), 2);
    assert_eq!(cache.covering("b", ["/v/src/lib.rs"]).len(), 1);
    assert!(cache.covering("c", ["/v/src/lib.rs"]).is_empty());
}

#[test]
fn an_edit_in_one_session_drops_another_sessions_cached_index_of_that_workspace() {
    // F5: sessions a and b both search /v on one local workspace; b writes /v/new.rs with a fresh term.
    let mut fs = MockFs::new(&[("/v/src/lib.rs", "fn needle() { old_body() }\n")]);
    let cache = CodeSearchCache::default();
    let ask_fresh = |session: &str, fs: &MockFs| {
        let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
        run_code_search(
            &search,
            &cache,
            &CodeSearchArgs {
                mode: Some("search".into()),
                ..ask("fresh_term", None)
            },
            fs,
            session,
            None,
            Some("/v"),
        )
        .expect("answered")
        .text
    };
    assert!(ask_fresh("a", &fs).starts_with("No indexed file matches"));
    assert!(ask_fresh("b", &fs).starts_with("No indexed file matches"));
    let elsewhere = cache.workspace("c", None, "/u").expect("a root");
    assert_eq!(cache.roots(), ["/u", "/v", "/v"]);

    // What `after_edit` does for b's write: b's own indexes take the file, every other session's of /v goes.
    fs.insert("/v/new.rs", b"fn fresh_term() {}\n");
    for index in cache.covering("b", ["/v/new.rs"]) {
        let mut index = index.write().expect("lock");
        assert_eq!(
            index.upsert_on_edit_checked(&fs, "/v/new.rs", "fn fresh_term() {}\n", None),
            Ok(true)
        );
    }
    assert_eq!(
        cache.evict_other_sessions("b", ["/v/new.rs"]),
        1,
        "only a's index of /v is dropped"
    );
    assert_eq!(
        cache.roots(),
        ["/u", "/v"],
        "b's index of /v and c's of /u stay"
    );
    assert!(Arc::ptr_eq(
        &elsewhere,
        &cache.workspace("c", None, "/u").expect("held")
    ));

    // a walks /v again through its own backend and finds the new file; b answers from its kept index.
    let listed = lists(&fs);
    let mine = ask_fresh("a", &fs);
    assert!(mine.starts_with("new.rs:1-1 (score "), "{mine}");
    assert!(
        lists(&fs) > listed,
        "a rebuilt its index through its own backend"
    );
    let listed = lists(&fs);
    let theirs = ask_fresh("b", &fs);
    assert!(theirs.starts_with("new.rs:1-1 (score "), "{theirs}");
    assert_eq!(lists(&fs), listed, "b's warm index is not walked again");

    // Its harmless twin: an edit by b elsewhere, or by a session holding no other index, drops nothing.
    assert_eq!(cache.evict_other_sessions("b", ["/x/other.rs"]), 0);
    assert_eq!(cache.evict_other_sessions("a", ["/w/src/lib.rs"]), 0);
    // A deleted folder above a cached root drops that root too.
    assert_eq!(cache.evict_other_sessions("a", ["/"]), 2);
}

#[test]
fn a_deleted_top_hit_leaves_the_cached_index_and_the_next_hit_takes_its_place() {
    let mut fs = MockFs::new(&[
        (
            "/v/src/best.rs",
            "fn needle() { needle(); needle(); needle() }\n",
        ),
        ("/v/src/next.rs", "fn needle() { survivor() }\n"),
    ]);
    let cache = CodeSearchCache::default();
    let first = session_answer(&cache, &fs, SESSION, None, 1);
    assert!(first.starts_with("src/best.rs:"), "{first}");

    fs.files.remove("/v/src/best.rs");
    fs.calls.borrow_mut().clear();
    let after = session_answer(&cache, &fs, SESSION, None, 1);
    assert!(
        after.starts_with("src/next.rs:") && after.contains("survivor"),
        "{after}"
    );
    assert_eq!(
        lists(&fs),
        0,
        "no walk of the workspace: {:?}",
        fs.calls.borrow()
    );
    let kept = cache.workspace(SESSION, None, "/v").expect("held");
    let index = kept.read().expect("lock");
    assert!(
        index.file_content("src/best.rs").is_none(),
        "the deleted file left the cached index"
    );
    assert!(index.file_content("src/next.rs").is_some());
    drop(index);
    fs.calls.borrow_mut().clear();
    let again = session_answer(&cache, &fs, SESSION, None, 1);
    assert!(
        again.starts_with("src/next.rs:") && again.contains("survivor"),
        "{again}"
    );
    assert_eq!(
        *fs.calls.borrow(),
        ["read /v/src/next.rs"],
        "the gone file is never read again"
    );

    // The shared index answers the same, and keeps the file another session's backend may still hold.
    let mut fs = MockFs::new(&[
        (
            "/w/src/best.rs",
            "fn needle() { needle(); needle(); needle() }\n",
        ),
        ("/w/src/next.rs", "fn needle() { survivor() }\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let limited = CodeSearchArgs {
        limit: Some(1),
        ..ask("needle", None)
    };
    assert!(answer(&search, &limited, &fs, None, "/w").starts_with("src/best.rs:"));
    fs.files.remove("/w/src/best.rs");
    let shared = answer(&search, &limited, &fs, None, "/w");
    assert!(shared.starts_with("src/next.rs:"), "{shared}");
    assert!(
        search
            .read()
            .expect("lock")
            .file_content("src/best.rs")
            .is_some()
    );
}

fn denies(prefix: &str) -> ReadPolicy {
    ReadPolicy {
        read_denies: vec![prefix.to_owned()],
        ..Default::default()
    }
}

#[test]
fn indexed_text_is_shared_not_copied_and_carries_its_sha256() {
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    assert_eq!(
        search.upsert_on_edit("src/a.rs", "fn a() {}\n", None),
        Ok(true)
    );
    let first = search.file_content_arc("src/a.rs").expect("indexed");
    let second = search.file_content_arc("src/a.rs").expect("indexed");
    assert!(
        Arc::ptr_eq(&first, &second),
        "every reader shares the index's own text"
    );
    assert_eq!(Some(&*first), search.file_content("src/a.rs").as_deref());
    let sha = toshi_code_search::sha256::sha256_prefixed(b"fn a() {}\n");
    assert_eq!(search.file_sha256("src/a.rs"), Some(sha.as_str()));
    assert!(sha.starts_with("sha256:") && sha.len() == 71, "{sha}");
    assert!(
        search.file_content_arc("src/b.rs").is_none() && search.file_sha256("src/b.rs").is_none()
    );
}

#[test]
fn every_change_to_the_index_bumps_its_generation() {
    let fs = MockFs::new(&[("/w/src/a.rs", "fn a() {}\n")]);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    let mut last = search.generation();
    let mut bumped = |search: &WorkspaceCodeSearch, what: &str| {
        assert!(search.generation() > last, "{what}");
        last = search.generation();
    };
    search.index_workspace(&fs, None).expect("indexed");
    bumped(&search, "index_workspace");
    assert_eq!(
        search.upsert_on_edit("src/b.rs", "fn b() {}", None),
        Ok(true)
    );
    bumped(&search, "upsert_on_edit");
    assert_eq!(
        search.upsert_on_edit_checked(&fs, "src/a.rs", "fn a2() {}", None),
        Ok(true)
    );
    bumped(&search, "upsert_on_edit_checked");
    search.load_gitignore("*.tmp\n").expect("rules");
    bumped(&search, "load_gitignore");
    search.mark_gitignore_unreadable();
    bumped(&search, "mark_gitignore_unreadable");
    search.remove_path(".gitignore");
    bumped(&search, "remove_path of the .gitignore");
    assert!(search.remove_path("src/b.rs"));
    bumped(&search, "remove_path");
    let edit = search.edit_prep().prepare("src/c.rs", "fn c() {}");
    assert_eq!(search.apply_prepared_edit(edit, None), Ok(true));
    bumped(&search, "apply_prepared_edit");
    let changes = vec![PreparedChange::Remove("src/c.rs".into())];
    assert_eq!(search.apply_prepared(changes, None, None), [Ok(true)]);
    bumped(&search, "apply_prepared");

    let walked = |from: &WorkspaceCodeSearch| {
        let mut built = from.fresh_for_cold_walk();
        built.index_workspace(&fs, None).expect("indexed");
        built
    };
    let mut warm = WorkspaceCodeSearch::new("/w").expect("a root");
    let before = warm.generation();
    assert!(warm.install_prewarmed(walked(&warm)));
    assert!(warm.generation() > before, "install_prewarmed");
    let before = warm.generation();
    warm.discard_prewarmed();
    assert!(warm.generation() > before, "discard_prewarmed");

    let mut cold = WorkspaceCodeSearch::new("/w").expect("a root");
    cold.upsert_on_edit("src/z.rs", "fn z() {}", None)
        .expect("taken");
    let built = walked(&cold);
    let built_generation = built.generation();
    assert!(cold.install_cold_workspace(built));
    assert!(
        cold.generation() > built_generation,
        "install_cold_workspace"
    );
    assert!(cold.is_workspace_indexed() && cold.indexed_paths(|_| true) == ["src/a.rs"]);
    let before = cold.generation();
    assert!(
        !cold.install_cold_workspace(walked(&cold)),
        "an indexed workspace keeps its own walk"
    );
    assert_eq!(cold.generation(), before);
}

#[test]
fn the_cached_denied_set_answers_as_the_policy_does_and_never_outlives_its_generation_or_policy() {
    let fs = MockFs::new(&[
        ("/w/src/ok.rs", "fn needle() {}\n"),
        ("/w/secrets/key.rs", "fn needle() {}\n"),
    ]);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search.index_workspace(&fs, None).expect("indexed");
    let hits = search.search("needle", 10);
    assert_eq!(paths(&hits), ["secrets/key.rs", "src/ok.rs"]);
    for policy in [denies("/w/secrets"), denies("/w/src"), denies("/w")] {
        let asked =
            |rel: &str| crate::pack::sandbox_fs::check_read(Some(&policy), &format!("/w/{rel}"));
        let expected: Vec<&str> = paths(&hits)
            .into_iter()
            .filter(|rel| asked(rel).is_ok())
            .collect();
        // Twice: the second answer comes from the cached set.
        for _ in 0..2 {
            assert_eq!(
                paths(&search.readable_hits(hits.clone(), Some(&policy))),
                expected
            );
            for rel in paths(&hits) {
                let want = asked(rel)
                    .map(|()| format!("/w/{rel}"))
                    .map_err(|error| error.to_string());
                assert_eq!(search.validate_path(rel, Some(&policy)), want, "{rel}");
            }
        }
    }
    assert_eq!(search.denied_cache.len(), 3);
    assert_eq!(
        paths(&search.readable_hits(hits.clone(), None)),
        ["secrets/key.rs", "src/ok.rs"]
    );

    // Lexical safety holds whatever the cache says: a path folded into a denied file, one outside the root, and
    // paths that aren't indexed are asked of the policy itself.
    let secrets = denies("/w/secrets");
    for refused in [
        "src/../secrets/key.rs",
        "../w/secrets/key.rs",
        "/w/secrets/./key.rs",
        "secrets/ghost.rs",
    ] {
        assert!(
            search.validate_path(refused, Some(&secrets)).is_err(),
            "{refused}"
        );
    }
    for outside in ["/etc/passwd", "../outside.rs", "/w/../etc/passwd"] {
        assert!(search.validate_path(outside, None).is_err(), "{outside}");
    }
    assert_eq!(
        search
            .validate_path("src/ghost.rs", Some(&secrets))
            .as_deref(),
        Ok("/w/src/ghost.rs")
    );
    let mut ghosts = vec![hits[0].clone(), hits[0].clone()];
    ghosts[0].path = "secrets/ghost.rs".into();
    ghosts[1].path = "src/ghost.rs".into();
    assert_eq!(
        paths(&search.readable_hits(ghosts, Some(&secrets))),
        ["src/ghost.rs"]
    );

    // A new generation is answered afresh: a secret indexed after the set was made is still refused.
    let before = search.generation();
    assert_eq!(
        search.upsert_on_edit("secrets/new.rs", "fn needle() {}", None),
        Ok(true)
    );
    assert!(search.generation() > before);
    let hits = search.search("needle", 10);
    assert_eq!(
        paths(&search.readable_hits(hits, Some(&secrets))),
        ["src/ok.rs"]
    );
    assert!(
        search
            .validate_path("secrets/new.rs", Some(&secrets))
            .is_err()
    );

    // Each policy is its own key, and the cache keeps a bounded number of sets.
    for at in ["/w/a", "/w/b", "/w/c", "/w/d", "/w/e", "/w/f"] {
        let hits = search.search("needle", 10);
        assert_eq!(
            search.readable_hits(hits, Some(&denies(at))).len(),
            3,
            "{at}"
        );
    }
    assert_eq!(search.denied_cache.len(), denied_cache::DENIED_SLOTS);

    // A cold walk installed in place drops every set.
    let mut cold = WorkspaceCodeSearch::new("/w").expect("a root");
    let hits = search.search("needle", 10);
    assert_eq!(
        paths(&cold.readable_hits(hits, Some(&secrets))),
        ["src/ok.rs"],
        "nothing indexed: the policy is asked"
    );
    assert_eq!(cold.denied_cache.len(), 1);
    let mut built = cold.fresh_for_cold_walk();
    built.index_workspace(&fs, None).expect("indexed");
    assert!(cold.install_cold_workspace(built));
    assert_eq!(cold.denied_cache.len(), 0);
}

#[test]
fn a_prepared_edit_answers_as_the_same_edit_made_under_the_lock() {
    let policy = denies("/w/secrets");
    let edits = [
        (".gitignore", "build/\n"),
        ("src/a.rs", "fn needle() {}\n"),
        ("src/notes.md", "needle notes\n"),
        ("secrets/k.rs", "fn needle() {}\n"),
        ("../x.rs", "fn needle() {}\n"),
        ("build/out.rs", "fn needle() {}\n"),
        ("src/bin.rs", "fn needle() {}\0"),
    ];
    let mut locked = WorkspaceCodeSearch::new("/w").expect("a root");
    let mut prepared = WorkspaceCodeSearch::new("/w").expect("a root");
    for (at, text) in edits {
        let want = locked.upsert_on_edit(at, text, Some(&policy));
        let edit = prepared.edit_prep().prepare(at, text);
        assert_eq!(edit.path(), at);
        assert_eq!(
            prepared.apply_prepared_edit(edit, Some(&policy)),
            want,
            "{at}"
        );
    }
    assert_eq!(
        locked.indexed_paths(|_| true),
        prepared.indexed_paths(|_| true)
    );
    assert_eq!(
        paths(&locked.search("needle", 10)),
        paths(&prepared.search("needle", 10))
    );
    assert_eq!(
        locked.symbols_in("src/a.rs"),
        prepared.symbols_in("src/a.rs")
    );
    assert_eq!(
        locked.file_sha256("src/a.rs"),
        prepared.file_sha256("src/a.rs")
    );

    let fs = MockFs::new(&[("/w/src/a.rs", "fn renamed() {}\n")]);
    let prep = prepared.edit_prep();
    let changes = vec![
        PreparedChange::Upsert(prep.prepare("src/a.rs", "fn renamed() {}\n")),
        PreparedChange::Remove("src/notes.md".into()),
        PreparedChange::Upsert(prep.prepare("src/gone.rs", "fn gone() {}\n")),
    ];
    assert_eq!(
        prepared.apply_prepared(changes, Some(&fs), None),
        [Ok(true), Ok(true), Ok(false)]
    );
    assert_eq!(paths(&prepared.search("renamed", 10)), ["src/a.rs"]);
    assert_eq!(prepared.indexed_paths(|_| true), [".gitignore", "src/a.rs"]);
}

/// Sparse subtree coverage ([`WorkspaceCodeSearch::merge_cold_subtree_at`]), the single flight of cold walks
/// ([`CodeSearchCache::begin_cold_walk`]) and the session subtrees `run_code_search` keeps with them.
mod subtrees {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
    use std::time::{Duration, Instant};

    use super::*;

    /// Merge into `index` a walk of `prefix` alone, made through `fs` from `index` as it is now.
    fn merged(index: &mut WorkspaceCodeSearch, fs: &MockFs, prefix: &str) -> bool {
        let (mut built, start) = (index.fresh_for_cold_walk(), index.generation());
        built.index_subtree(fs, None, prefix).expect("walked");
        index.merge_cold_subtree_at(built, prefix, start)
    }

    fn scored(search: &WorkspaceCodeSearch, query: &str) -> Vec<(String, f64)> {
        let mut hits: Vec<(String, f64)> = search
            .search(query, 10)
            .into_iter()
            .map(|hit| (hit.path, hit.score))
            .collect();
        hits.sort_by(|a, b| a.0.cmp(&b.0));
        hits
    }

    fn sorted(search: &WorkspaceCodeSearch, query: &str) -> Vec<String> {
        scored(search, query)
            .into_iter()
            .map(|(path, _)| path)
            .collect()
    }

    #[test]
    fn a_capped_subtree_walk_is_never_merged_and_a_merge_never_passes_the_byte_limit() {
        let fs = MockFs::new(&[
            ("/w/a/1.rs", "fn fa() {}\n"),
            ("/w/b/1.rs", "fn fb() {}\n"),
            ("/w/b/2.rs", "fn fc() {}\n"),
            ("/w/c/1.rs", "fn fd() {}\n"),
            ("/w/c/2.rs", "fn fe() {}\n"),
            ("/w/c/3.rs", "fn ff() {}\n"),
        ]);
        let mut index = WorkspaceCodeSearch::new("/w").expect("a root");
        let start = index.generation();
        let mut built = index.fresh_for_cold_walk().with_index_limits(2, usize::MAX);
        let stats = built.index_subtree(&fs, None, "c").expect("walked");
        assert!(stats.capped && stats.indexed == 2);
        assert!(!index.can_merge_subtree(&built, "c", start));
        assert!(!index.merge_cold_subtree_at(built, "c", start));
        assert!(!index.covers_indexed_prefix(Some("c")) && index.file_content("c/1.rs").is_none());

        // Two disjoint subtrees of eleven bytes a file, against a limit of two files' bytes.
        let mut index = WorkspaceCodeSearch::new("/w")
            .expect("a root")
            .with_index_limits(usize::MAX, 22);
        assert!(merged(&mut index, &fs, "a"));
        assert!(
            merged(&mut index, &fs, "b"),
            "the walk of b was whole, so it is merged as far as it fits"
        );
        assert_eq!(index.indexed_bytes(), 22);
        assert!(index.covers_indexed_prefix(Some("a")));
        assert!(
            !index.covers_indexed_prefix(Some("b")),
            "a prefix only part of which was taken is not covered"
        );
    }

    #[test]
    fn a_merged_subtree_covers_whole_path_segments_below_it_alone() {
        let fs = MockFs::new(&[
            ("/w/agent/kernel/src/a.rs", "fn needle() {}\n"),
            ("/w/agent/ker/b.rs", "fn needle() {}\n"),
        ]);
        let mut index = WorkspaceCodeSearch::new("/w").expect("a root");
        assert!(!index.covers_indexed_prefix(Some("agent/kernel")));
        let (mut built, start) = (index.fresh_for_cold_walk(), index.generation());
        built
            .index_subtree(&fs, None, "agent/kernel")
            .expect("walked");
        assert!(
            index.merge_cold_subtree_at(built, "/agent/kernel/", start),
            "a prefix is taken without its slashes"
        );
        let covers = |prefix: Option<&str>| index.covers_indexed_prefix(prefix);
        assert!(
            covers(Some("agent/kernel"))
                && covers(Some("agent/kernel/src"))
                && covers(Some("/agent/kernel/src/"))
        );
        assert!(
            !covers(Some("agent/ker")) && !covers(Some("agent/kernel2")) && !covers(Some("agent"))
        );
        assert!(
            !covers(None) && !covers(Some("")) && !covers(Some("/")),
            "a subtree never covers the root"
        );
        assert_eq!(
            paths(&index.search("needle", 10)),
            ["agent/kernel/src/a.rs"]
        );
        assert!(!index.is_workspace_indexed());
        assert!(
            is_same_or_descendant("agent/kernel", "agent/kernel")
                && is_same_or_descendant("agent/kernel/src", "agent/kernel")
        );
        assert!(
            !is_same_or_descendant("agent/ker", "agent/kernel")
                && !is_same_or_descendant("agent/kernel", "agent/ker")
        );
    }

    #[test]
    fn subtrees_merge_beside_each_other_collapse_into_a_broader_one_and_score_as_one_index() {
        let files = [
            ("/w/sub/a.rs", "fn needle() {}\n"),
            ("/w/sub/deep/b.rs", "fn needle() { needle() }\n"),
            ("/w/other/c.rs", "fn needle() {}\nfn other() {}\n"),
            ("/w/rest/d.rs", "fn needle() {}\n"),
        ];
        let fs = MockFs::new(&files);
        let mut index = WorkspaceCodeSearch::new("/w").expect("a root");
        assert!(merged(&mut index, &fs, "sub/deep"));
        assert!(
            index.covers_indexed_prefix(Some("sub/deep"))
                && !index.covers_indexed_prefix(Some("sub"))
        );
        assert!(merged(&mut index, &fs, "sub"));
        assert_eq!(
            index.indexed_subtrees,
            BTreeSet::from(["sub".to_owned()]),
            "the broader walk absorbs the narrower"
        );
        assert!(merged(&mut index, &fs, "other"));
        assert!(
            merged(&mut index, &fs, "sub/deep"),
            "a walk below a covered subtree merges without an entry of its own"
        );
        assert_eq!(
            index.indexed_subtrees,
            BTreeSet::from(["other".to_owned(), "sub".to_owned()])
        );
        assert_eq!(index.indexed_files(), 3, "no file is held twice");
        assert!(!index.is_workspace_indexed() && !index.covers_indexed_prefix(Some("rest")));
        // The same three files upserted into one index score exactly as the merged walks do.
        let mut one = WorkspaceCodeSearch::new("/w").expect("a root");
        for (at, text) in &files[..3] {
            assert_eq!(one.upsert_on_edit(at, text, None), Ok(true));
        }
        assert_eq!(scored(&index, "needle"), scored(&one, "needle"));
    }

    #[test]
    fn a_merge_drops_what_its_walk_no_longer_found_and_never_lands_over_a_change_made_during_it() {
        let fs = MockFs::new(&[
            ("/w/sub/a.rs", "fn needle() {}\n"),
            ("/w/sub/b.rs", "fn needle() {}\n"),
            ("/w/other/c.rs", "fn needle() {}\n"),
        ]);
        let mut index = WorkspaceCodeSearch::new("/w").expect("a root");
        assert!(merged(&mut index, &fs, "sub") && merged(&mut index, &fs, "other"));
        let fewer = MockFs::new(&[
            ("/w/sub/a.rs", "fn needle() {}\n"),
            ("/w/other/c.rs", "fn needle() {}\n"),
        ]);
        assert!(merged(&mut index, &fewer, "sub"));
        assert_eq!(
            sorted(&index, "needle"),
            ["other/c.rs", "sub/a.rs"],
            "the file gone from the walk left"
        );
        let (mut built, start) = (index.fresh_for_cold_walk(), index.generation());
        built.index_subtree(&fs, None, "sub").expect("walked");
        assert_eq!(
            index.upsert_on_edit("other/new.rs", "fn needle() {}\n", None),
            Ok(true),
            "an edit during the walk"
        );
        let changed = index.generation();
        assert!(
            !index.merge_cold_subtree_at(built, "sub", start),
            "merged over a change made during the walk"
        );
        assert_eq!(
            (index.generation(), sorted(&index, "needle")),
            (
                changed,
                vec![
                    "other/c.rs".into(),
                    "other/new.rs".into(),
                    "sub/a.rs".into()
                ]
            )
        );
        let (built, start) = (index.fresh_for_cold_walk(), index.generation());
        assert!(
            !index.merge_cold_subtree_at(built, "/", start),
            "the root is never a subtree"
        );
        let mut whole = WorkspaceCodeSearch::new("/w").expect("a root");
        whole.index_workspace(&fs, None).expect("walked");
        assert!(
            !merged(&mut whole, &fs, "sub") && whole.indexed_subtrees.is_empty(),
            "an index walked whole takes no subtree"
        );
    }

    #[test]
    fn a_merge_takes_the_root_rules_and_any_gitignore_change_drops_every_subtree() {
        let fs = MockFs::new(&[
            ("/w/.gitignore", "*.gen.rs\n"),
            ("/w/sub/a.rs", "fn needle() {}\n"),
            ("/w/sub/b.gen.rs", "fn needle() {}\n"),
        ]);
        let mut index = WorkspaceCodeSearch::new("/w").expect("a root");
        let covered = |index: &WorkspaceCodeSearch| index.covers_indexed_prefix(Some("sub"));
        assert!(merged(&mut index, &fs, "sub") && covered(&index));
        assert_eq!(paths(&index.search("needle", 10)), ["sub/a.rs"]);
        assert_eq!(
            index.upsert_on_edit("sub/c.gen.rs", "fn needle() {}\n", None),
            Ok(false),
            "held to the rules the walk read"
        );
        index.load_gitignore("").expect("rules");
        assert!(!covered(&index), "new rules loaded");
        assert!(merged(&mut index, &fs, "sub"));
        index.mark_gitignore_unreadable();
        assert!(
            !covered(&index) && !merged(&mut index, &fs, "sub"),
            "rules that can't be had"
        );
        index.remove_path(".gitignore");
        assert!(merged(&mut index, &fs, "sub") && covered(&index));
        index.remove_path(".gitignore");
        assert!(!covered(&index), "the rules deleted");
        assert!(merged(&mut index, &fs, "sub"));
        index.upsert_on_edit(".gitignore", "", None).expect("taken");
        assert!(!covered(&index), "the rules edited");
    }

    /// Spin until `cache` holds `count` callers waiting for a cold walk to end.
    fn waiters(cache: &CodeSearchCache, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while cache.cold_walk_waiters() < count {
            assert!(Instant::now() < deadline, "{count} callers never waited");
            std::thread::yield_now();
        }
    }

    #[test]
    fn callers_of_one_flight_wait_for_its_walk_and_a_failed_walk_still_wakes_them() {
        let cache = &CodeSearchCache::default();
        let ColdWalkFlight::Lead(walk) = cache.begin_cold_walk("s", None, "/w", None) else {
            panic!("the first walk leads")
        };
        std::thread::scope(|scope| {
            let followers: Vec<_> = [Some("sub"), Some("/sub/"), Some("sub/deep"), None]
                .into_iter()
                .map(|prefix| {
                    scope.spawn(move || {
                        matches!(
                            cache.begin_cold_walk("s", None, "/w/", prefix),
                            ColdWalkFlight::Waited
                        )
                    })
                })
                .collect();
            waiters(cache, 4);
            drop(walk);
            assert!(
                followers
                    .into_iter()
                    .all(|follower| follower.join().expect("a follower")),
                "each one waited for the root walk"
            );
        });
        std::thread::scope(|scope| {
            let (led, leading) = mpsc::channel();
            let leader = scope.spawn(move || {
                let ColdWalkFlight::Lead(_walk) =
                    cache.begin_cold_walk("s", None, "/w", Some("sub"))
                else {
                    panic!("no walk under way")
                };
                led.send(()).expect("told");
                waiters(cache, 1);
                panic!("the walk failed");
            });
            leading.recv().expect("led");
            let follower = scope.spawn(move || {
                matches!(
                    cache.begin_cold_walk("s", None, "/w", Some("sub/deep")),
                    ColdWalkFlight::Waited
                )
            });
            assert!(leader.join().is_err());
            assert!(
                follower.join().expect("a follower"),
                "the follower was woken by the failed walk's guard"
            );
        });
        assert_eq!(cache.cold_walk_waiters(), 0);
        assert!(
            matches!(
                cache.begin_cold_walk("s", None, "/w", Some("sub")),
                ColdWalkFlight::Lead(_)
            ),
            "no flight is left"
        );
    }

    /// Whether `cache` lets the caller lead a walk at once, asked on a thread of its own so a wait fails the test.
    fn leads_at_once(
        cache: &Arc<CodeSearchCache>,
        session: &str,
        policy: Option<ReadPolicy>,
        root: &str,
        prefix: Option<&str>,
    ) -> bool {
        let (cache, session, root) = (Arc::clone(cache), session.to_owned(), root.to_owned());
        let (prefix, (told, answer)) = (prefix.map(str::to_owned), mpsc::channel());
        std::thread::spawn(move || {
            let led = matches!(
                cache.begin_cold_walk(&session, policy.as_ref(), &root, prefix.as_deref()),
                ColdWalkFlight::Lead(_)
            );
            let _ = told.send(led);
        });
        answer
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or(false)
    }

    #[test]
    fn another_session_policy_root_or_folder_outside_the_walk_never_waits_on_it() {
        let cache = Arc::new(CodeSearchCache::default());
        let ColdWalkFlight::Lead(_walk) = cache.begin_cold_walk("s", None, "/w", Some("sub"))
        else {
            panic!("the first walk leads")
        };
        let policy = ReadPolicy {
            read_denies: vec!["/w/secrets".into()],
            ..Default::default()
        };
        assert!(
            leads_at_once(&cache, "t", None, "/w", Some("sub")),
            "another session"
        );
        assert!(
            leads_at_once(&cache, "s", Some(policy), "/w", Some("sub")),
            "another policy"
        );
        assert!(
            leads_at_once(&cache, "s", None, "/v", Some("sub")),
            "another root"
        );
        for prefix in [Some("other"), Some("subway"), None] {
            assert!(
                leads_at_once(&cache, "s", None, "/w", prefix),
                "{prefix:?} is not below sub"
            );
        }
    }

    /// The lists `fs` answered, in order.
    fn listed(fs: &MockFs) -> Vec<String> {
        fs.calls
            .borrow()
            .iter()
            .filter(|call| call.starts_with("list "))
            .cloned()
            .collect()
    }

    /// The paths of the hits `text` shows, sorted.
    fn shown(text: &str) -> Vec<String> {
        let mut shown: Vec<String> = text
            .lines()
            .filter(|line| line.contains(" (score "))
            .filter_map(|line| line.split(':').next())
            .map(str::to_owned)
            .collect();
        shown.sort();
        shown
    }

    #[test]
    fn a_cold_prefix_is_walked_once_kept_for_the_session_and_upgraded_by_a_root_walk() {
        let fs = MockFs::new(&[
            ("/w/.gitignore", "*.gen.rs\n"),
            ("/w/sub/a.rs", "fn needle() {}\n"),
            ("/w/sub/deep/b.rs", "fn needle() {}\n"),
            ("/w/other/c.rs", "fn needle() {}\n"),
            ("/w/rest/d.rs", "fn needle() {}\n"),
        ]);
        // The shared index is of another root, so every call here is answered from the session's own index.
        let search = RwLock::new(WorkspaceCodeSearch::new("/elsewhere").expect("a root"));
        let cache = CodeSearchCache::default();
        let run = |prefix: Option<&str>| {
            fs.calls.borrow_mut().clear();
            shown(&cached_answer(
                &search,
                &cache,
                &ask("needle", prefix),
                &fs,
                None,
                "/w",
            ))
        };
        assert_eq!(run(Some("sub")), ["sub/a.rs", "sub/deep/b.rs"]);
        assert_eq!(listed(&fs), ["list /w/sub", "list /w/sub/deep"]);
        let leased = |call: &String| call.contains(" /w/sub") || call.ends_with(" /w/.gitignore");
        assert!(
            fs.calls.borrow().iter().all(leased),
            "only the folder and the root rules are read: {:?}",
            fs.calls.borrow()
        );
        let index = cache.workspace(SESSION, None, "/w").expect("kept");
        let held = || index.read().expect("lock");
        assert!(held().covers_indexed_prefix(Some("sub")) && !held().is_workspace_indexed());
        assert_eq!(
            (run(Some("sub")), listed(&fs)),
            (vec!["sub/a.rs".into(), "sub/deep/b.rs".into()], vec![]),
            "kept"
        );
        assert_eq!(
            (run(Some("sub/deep")), listed(&fs)),
            (vec!["sub/deep/b.rs".into()], vec![]),
            "a child of a kept folder"
        );
        assert_eq!(
            (run(Some("other")), listed(&fs)),
            (vec!["other/c.rs".into()], vec!["list /w/other".into()]),
            "a sibling"
        );
        assert!(!held().is_workspace_indexed() && !held().covers_indexed_prefix(Some("rest")));
        assert_eq!(
            run(None),
            ["other/c.rs", "rest/d.rs", "sub/a.rs", "sub/deep/b.rs"]
        );
        assert!(
            listed(&fs).contains(&"list /w".to_owned())
                && held().is_workspace_indexed()
                && held().indexed_subtrees.is_empty()
        );
        assert_eq!(
            (run(Some("rest")), listed(&fs)),
            (vec!["rest/d.rs".into()], vec![]),
            "the root walk covers every folder"
        );
        assert_eq!(
            search.read().expect("lock").indexed_files(),
            0,
            "the shared index is never touched"
        );
    }

    #[test]
    fn a_cold_shared_index_gives_way_to_the_sessions_kept_subtree_and_is_never_changed() {
        let fs = MockFs::new(&[
            ("/w/proj/sub/a.rs", "fn needle() {}\n"),
            ("/w/proj/other/b.rs", "fn needle() {}\n"),
        ]);
        let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
        let cache = CodeSearchCache::default();
        for (cwd, prefix) in [
            ("/w/proj", "sub"),
            ("/w/proj", "sub"),
            ("/w", "proj/sub"),
            ("/w", "proj/sub"),
        ] {
            fs.calls.borrow_mut().clear();
            let text = cached_answer(
                &search,
                &cache,
                &ask("needle", Some(prefix)),
                &fs,
                None,
                cwd,
            );
            assert!(
                text.starts_with("proj/sub/a.rs:1-1 (score "),
                "shown relative to the shared root: {text}"
            );
        }
        assert!(
            listed(&fs).is_empty(),
            "the second call of each is answered from the kept subtree: {:?}",
            fs.calls.borrow()
        );
        assert_eq!(cache.roots(), ["/w", "/w/proj"]);
        let shared = search.read().expect("lock");
        assert!(
            !shared.is_workspace_indexed()
                && shared.indexed_files() == 0
                && shared.indexed_subtrees.is_empty()
        );
    }

    /// A [`MockFs`] that callers on several threads share, each call shown to `gate` first with no lock held.
    struct SharedFs<'a> {
        fs: Mutex<MockFs>,
        gate: Box<dyn Fn(&str) + Send + Sync + 'a>,
    }

    impl SharedFs<'_> {
        fn held(&self, call: String) -> MutexGuard<'_, MockFs> {
            (self.gate)(&call);
            self.fs.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl Fs for SharedFs<'_> {
        fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
            self.held(format!("stat {at}")).stat(at)
        }
        fn read(&self, at: &str) -> Result<Contents, FsError> {
            self.held(format!("read {at}")).read(at)
        }
        fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
            self.held(format!("list {folder}")).list(folder)
        }
        fn write(&self, at: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.held(format!("write {at}")).write(at, bytes, if_digest)
        }
        fn delete(&self, at: &str, if_digest: &str) -> Result<(), FsError> {
            self.held(format!("delete {at}")).delete(at, if_digest)
        }
    }

    #[test]
    fn two_calls_racing_on_a_cold_prefix_walk_it_once_and_both_answer() {
        let cache = CodeSearchCache::default();
        let search = RwLock::new(WorkspaceCodeSearch::new("/elsewhere").expect("a root"));
        let (paused, lists) = (AtomicBool::new(false), Mutex::new(0_usize));
        // The first listing of the folder waits until the other call waits on its walk.
        let fs = SharedFs {
            fs: Mutex::new(MockFs::new(&[
                ("/w/sub/a.rs", "fn needle() {}\n"),
                ("/w/other/b.rs", "fn needle() {}\n"),
            ])),
            gate: Box::new(|call| {
                if call == "list /w/sub" {
                    *lists.lock().unwrap_or_else(PoisonError::into_inner) += 1;
                    if !paused.swap(true, Ordering::SeqCst) {
                        waiters(&cache, 1);
                    }
                }
            }),
        };
        let texts: Vec<String> = std::thread::scope(|scope| {
            let calls: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        let args = ask("needle", Some("sub"));
                        run_code_search(&search, &cache, &args, &fs, SESSION, None, Some("/w"))
                            .expect("answered")
                            .text
                    })
                })
                .collect();
            calls
                .into_iter()
                .map(|call| call.join().expect("a search"))
                .collect()
        });
        assert_eq!(
            *lists.lock().unwrap_or_else(PoisonError::into_inner),
            1,
            "one walk of the folder serves both calls"
        );
        for text in &texts {
            assert!(text.starts_with("sub/a.rs:1-1 (score "), "{text}");
        }
    }
}

#[test]
fn a_cold_sibling_walk_reconciles_root_gitignore_on_merge() {
    fn merge(search: &mut WorkspaceCodeSearch, fs: &MockFs, prefix: &str) {
        let expected = search.generation();
        let mut built = search.fresh_for_cold_walk();
        built
            .index_subtree(fs, None, &format!("/w/{prefix}"))
            .expect("walked");
        assert!(
            search.merge_cold_subtree_at(built, prefix, expected),
            "merged {prefix}"
        );
    }
    let mut fs = MockFs::new(&[
        ("/w/.gitignore", "*.tmp\n"),
        ("/w/a/one.rs", "fn needle() {}\n"),
        ("/w/b/two.rs", "fn needle() {}\n"),
        ("/w/c/three.rs", "fn needle() {}\n"),
    ]);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    merge(&mut search, &fs, "a");
    assert_eq!(paths(&search.search("needle", 10)), ["a/one.rs"]);
    fs.insert("/w/.gitignore", b"a/\n");
    merge(&mut search, &fs, "b");
    assert_eq!(
        paths(&search.search("needle", 10)),
        ["b/two.rs"],
        "new root rules drop a/"
    );
    assert_eq!(search.indexed_files(), 1);
    fs.files.remove("/w/.gitignore");
    merge(&mut search, &fs, "c");
    assert!(
        !search.covers_indexed_prefix(Some("b")),
        "stale coverage cleared"
    );
    assert!(search.covers_indexed_prefix(Some("c")));
}

/// The idle sweep of [`CodeSearchCache`]: [`CodeSearchCache::evict_idle`] and [`CodeSearchCache::evict_all_idle`].
mod idle {
    use std::time::Duration;

    use super::*;

    const TTL: Duration = Duration::from_secs(600);
    const PAST: Duration = Duration::from_secs(660);

    fn held(cache: &CodeSearchCache, session: &str, folder: &str) {
        cache.workspace(session, None, folder).expect("a workspace");
    }

    #[test]
    fn an_index_asked_again_stays_while_an_idle_one_goes_down_to_none() {
        let cache = CodeSearchCache::default();
        held(&cache, "s", "/a");
        held(&cache, "s", "/b");
        assert_eq!(cache.evict_idle(TTL), 0, "fresh entries stay");
        cache.backdate(PAST);
        held(&cache, "s", "/a");
        assert_eq!(
            cache.evict_idle(TTL),
            1,
            "only the one not asked again goes"
        );
        assert_eq!(cache.roots(), ["/a"]);
        cache.backdate(PAST);
        assert_eq!(cache.evict_idle(TTL), 1, "the last one goes too");
        assert_eq!(cache.len(), 0);
        held(&cache, "s", "/a");
        assert_eq!(cache.roots(), ["/a"], "asking again makes an empty one");
    }

    #[test]
    fn an_index_with_a_cold_walk_under_way_stays_and_its_idle_clock_restarts_when_the_walk_ends() {
        let cache = CodeSearchCache::default();
        held(&cache, "s", "/w");
        held(&cache, "s", "/other");
        cache.backdate(PAST);
        let ColdWalkFlight::Lead(walk) = cache.begin_cold_walk("s", None, "/w", None) else {
            panic!("the first walk leads")
        };
        assert_eq!(cache.evict_idle(TTL), 1, "the other one goes");
        assert_eq!(cache.roots(), ["/w"]);
        drop(walk);
        assert_eq!(
            cache.evict_idle(TTL),
            0,
            "a walk that just ended counts as use"
        );
        cache.backdate(PAST);
        assert_eq!(cache.evict_idle(TTL), 1);
    }

    #[test]
    fn a_sweep_of_every_cache_drops_idle_indexes_and_forgets_dropped_caches() {
        // A longer idle time than the tests above, so no cache of theirs is swept from here.
        let (ttl, past) = (Duration::from_secs(3600), Duration::from_secs(7200));
        let (live, gone) = (CodeSearchCache::default(), CodeSearchCache::default());
        held(&live, "s", "/a");
        held(&gone, "s", "/a");
        let (live_id, gone_id) = (live.registry_id(), gone.registry_id());
        assert!(CodeSearchCache::is_registered(live_id) && CodeSearchCache::is_registered(gone_id));
        drop(gone);
        live.backdate(past);
        assert!(CodeSearchCache::evict_all_idle(ttl) >= 1);
        assert_eq!(live.len(), 0);
        assert!(CodeSearchCache::is_registered(live_id));
        assert!(
            !CodeSearchCache::is_registered(gone_id),
            "a dropped cache leaves the registry"
        );
    }

    #[test]
    fn the_idle_time_comes_from_the_environment_with_zero_for_never() {
        let parse = CodeSearchCache::parse_idle_ttl;
        let default = Some(Duration::from_secs(CodeSearchCache::DEFAULT_IDLE_TTL_SECS));
        assert_eq!(default, Some(Duration::from_secs(600)));
        assert_eq!(
            [
                parse(None),
                parse(Some("")),
                parse(Some("soon")),
                parse(Some("-3"))
            ],
            [default; 4]
        );
        assert_eq!((parse(Some("0")), parse(Some(" 0 "))), (None, None));
        assert_eq!(parse(Some("45")), Some(Duration::from_secs(45)));
    }

    #[test]
    fn activity_resets_the_process_wide_idle_clock() {
        CodeSearchCache::record_activity();
        assert!(CodeSearchCache::idle_since_last_activity() < Duration::from_secs(60));
    }
}

/// The sealed base shard under the live delta ([`engine::CodeSearchIndex::seal_to_shard`]).
mod base_shard {
    use super::*;
    use crate::code_search::engine::{CodeSearchIndex, GraphCaps};
    use crate::shard_store::InMemoryShardStore;

    const QUERIES: &[&str] = &[
        "parse",
        "parse tokens",
        "Lexer",
        "checkout service",
        "test parse",
        "lock",
        "helper value",
    ];

    fn corpus() -> Vec<(String, String)> {
        let long: String = (0..60)
            .map(|i| format!("// line {i} of the lexer notes\n"))
            .collect();
        let mut files = vec![
            ("src/parser.rs", "//! Parses tokens into a tree.\npub fn parse(input: &str) -> usize {\n    lex(input).len()\n}\n"),
            ("src/lexer.rs", "pub struct Lexer;\npub fn lex(input: &str) -> Vec<&str> {\n    input.split(' ').collect()\n}\n"),
            ("src/main.rs", "use crate::parser::parse;\nfn main() {\n    let n = parse(\"a b\");\n    helper_value(n);\n}\n"),
            ("src/helper.rs", "pub fn helper_value(n: usize) -> usize {\n    n + 1\n}\n"),
            ("tests/parse_test.rs", "#[test]\nfn parse_counts() {\n    assert_eq!(parse(\"a b\"), 2);\n}\n"),
            ("proto/checkout.proto", "syntax = \"proto3\";\nservice CheckoutService {\n  rpc Parse(Req) returns (Res);\n}\nmessage Req {}\n"),
            ("Cargo.lock", "[[package]]\nname = \"parse\"\nversion = \"1.0.0\"\n"),
            ("web/app.ts", "export function parse(text: string): number {\n  return text.length;\n}\n"),
        ]
        .into_iter()
        .map(|(p, t)| (p.to_owned(), t.to_owned()))
        .collect::<Vec<_>>();
        files.push((
            "notes/lexer.rs".to_owned(),
            format!("pub fn lexer_notes() {{}}\n{long}"),
        ));
        files
    }

    fn index_of(files: &[(String, String)]) -> CodeSearchIndex {
        let mut idx = CodeSearchIndex::new();
        for (path, text) in files {
            assert!(idx.upsert_file(path.as_str(), text));
        }
        idx
    }

    /// Everything a reader sees: ranked hits with their exact score bits, every path's text, hash and symbols, and
    /// each symbol's caller census, whole and scoped.
    fn snapshot(idx: &CodeSearchIndex, paths: &[&str]) -> Vec<String> {
        let mut out = vec![format!(
            "len={} {:?}",
            idx.len(),
            idx.indexed_paths(|_| true)
        )];
        for query in QUERIES {
            for hit in idx.search(query, 50) {
                out.push(format!("{query}: {:016x} {hit:?}", hit.score.to_bits()));
            }
            let scoped = idx.search_filtered(query, 3, |p| p.starts_with("src/"));
            out.push(format!("{query} in src: {scoped:?}"));
        }
        for &path in paths {
            out.push(format!(
                "{path}: {} {:?} {:?} {:?} {:?} {:?} {:?}",
                idx.has_file(path),
                idx.file_raw_len(path),
                idx.file_sha256(path),
                idx.file_sha256_bytes(path),
                idx.file_content(path),
                idx.file_content_arc(path),
                idx.symbols_in(path),
            ));
            for symbol in idx.symbols_in(path).to_vec() {
                let graph = idx.symbol_graph(path, &symbol, GraphCaps::TRACE, |_| true);
                let whole = idx.caller_check(path, &symbol, &graph, |_| true);
                let scoped = idx.caller_check(path, &symbol, &graph, |p| !p.starts_with("tests/"));
                out.push(format!(
                    "{path} {}: {graph:?} {whole:?} {scoped:?}",
                    symbol.name
                ));
            }
        }
        out
    }

    fn all_paths(files: &[(String, String)]) -> Vec<&str> {
        files
            .iter()
            .map(|(p, _)| p.as_str())
            .chain(["src/new.rs", "missing.rs"])
            .collect()
    }

    #[test]
    fn a_sealed_index_answers_bit_for_bit_as_the_live_one_and_drops_its_heap() {
        let files = corpus();
        let paths = all_paths(&files);
        let mut idx = index_of(&files);
        let before = snapshot(&idx, &paths);
        let heap_before = idx.estimated_heap_bytes();
        let store = InMemoryShardStore::new();
        assert!(idx.seal_to_shard(&store, "key"));
        assert!(idx.has_base_shard());
        assert_eq!(snapshot(&idx, &paths), before);
        let heap_after = idx.estimated_heap_bytes();
        assert!(
            heap_after > 0 && heap_after * 2 < heap_before,
            "{heap_before} -> {heap_after}"
        );
        assert_eq!((store.load_misses(), store.writes()), (1, 1));

        let mut twin = index_of(&files);
        assert!(twin.seal_to_shard(&store, "key"));
        assert_eq!(
            (store.load_hits(), store.writes()),
            (1, 1),
            "the kept shard is opened, not written again"
        );
        assert_eq!(snapshot(&twin, &paths), before);
        assert!(
            !CodeSearchIndex::new().seal_to_shard(&store, "empty"),
            "nothing to seal"
        );
    }

    #[test]
    fn edits_and_tombstones_over_a_base_score_as_the_same_edits_on_a_live_index() {
        let files = corpus();
        let paths = all_paths(&files);
        let (mut sealed, mut live) = (index_of(&files), index_of(&files));
        assert!(sealed.seal_to_shard(&InMemoryShardStore::new(), "key"));
        let edit = |idx: &mut CodeSearchIndex| {
            assert!(idx.upsert_file(
                "src/parser.rs",
                "pub fn parse(input: &str) -> usize {\n    lex(input).len() + 1\n}\n"
            ));
            assert!(idx.upsert_file(
                "src/new.rs",
                "fn caller() {\n    parse(\"x\");\n    parse(\"y\");\n}\n"
            ));
            assert!(idx.upsert_file(
                "src/helper.rs",
                "pub fn helper_value(n: usize) -> usize {\n    n + 1\n}\n"
            ));
            assert!(idx.remove_file("src/lexer.rs"));
            assert!(!idx.remove_file("src/lexer.rs"));
            assert!(idx.remove_file("proto/checkout.proto"));
            assert!(
                !idx.upsert_file("web/app.ts", "binary\0"),
                "an unindexable edit drops the base doc"
            );
        };
        edit(&mut sealed);
        edit(&mut live);
        assert!(sealed.has_base_shard());
        assert_eq!(snapshot(&sealed, &paths), snapshot(&live, &paths));
        let mut resealed = index_of(&files);
        assert!(resealed.seal_to_shard(&InMemoryShardStore::new(), "key"));
        edit(&mut resealed);
        assert!(
            resealed.seal_to_shard(&InMemoryShardStore::new(), "merged"),
            "live base docs and the delta seal as one"
        );
        assert_eq!(snapshot(&resealed, &paths), snapshot(&live, &paths));

        for path in [
            "src/main.rs",
            "tests/parse_test.rs",
            "Cargo.lock",
            "notes/lexer.rs",
        ] {
            assert_eq!(sealed.remove_file(path), live.remove_file(path));
        }
        assert!(
            !sealed.has_base_shard(),
            "the last live base doc drops the base"
        );
        assert_eq!(snapshot(&sealed, &paths), snapshot(&live, &paths));
        assert_eq!(sealed.len(), 3);
    }

    #[test]
    fn a_whole_walk_of_enough_files_seals_and_an_identical_workspace_reuses_the_shard() {
        let mut files: Vec<(String, String)> = (0..70)
            .map(|i| {
                (
                    format!("/w/src/m{i:02}.rs"),
                    format!("pub fn handler_{i}() -> u32 {{\n    shared_helper({i})\n}}\n"),
                )
            })
            .collect();
        files.push((
            "/w/src/helper.rs".to_owned(),
            "pub fn shared_helper(x: u32) -> u32 {\n    x\n}\n".to_owned(),
        ));
        let refs: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        let fs = MockFs::new(&refs);
        let store = Arc::new(InMemoryShardStore::new());
        let small = MockFs::new(&refs[..3]);
        let mut few = WorkspaceCodeSearch::new("/w")
            .expect("a root")
            .with_shard_store(store.clone());
        few.index_workspace(&small, None).expect("indexed");
        assert_eq!(store.writes(), 0, "a walk under the minimum stays live");

        let mut plain = WorkspaceCodeSearch::new("/w").expect("a root");
        plain.index_workspace(&fs, None).expect("indexed");
        let mut sealed = WorkspaceCodeSearch::new("/w")
            .expect("a root")
            .with_shard_store(store.clone());
        assert_eq!(
            sealed.index_workspace(&fs, None).expect("indexed").indexed,
            71
        );
        assert_eq!(
            (store.load_misses(), store.load_hits(), store.writes()),
            (1, 0, 1)
        );
        assert!(sealed.has_indexed_data());
        assert!(sealed.estimated_heap_bytes() < plain.estimated_heap_bytes());
        let answers = |search: &WorkspaceCodeSearch| -> Vec<String> {
            ["shared_helper", "handler 7", "m42"]
                .iter()
                .map(|q| format!("{:?}", search.search(q, 10)))
                .collect()
        };
        assert_eq!(answers(&sealed), answers(&plain));

        let mut twin = WorkspaceCodeSearch::new("/w")
            .expect("a root")
            .with_shard_store(store.clone());
        twin.index_workspace(&fs, None).expect("indexed");
        assert_eq!((store.load_hits(), store.writes()), (1, 1));
        assert_eq!(answers(&twin), answers(&plain));
    }

    /// A walk of enough files below each of `roots` to seal, the text of each flavoured by `flavor`.
    fn sealing_fs(roots: &[(&str, &str)]) -> MockFs {
        let files: Vec<(String, String)> = roots
            .iter()
            .flat_map(|&(root, flavor)| {
                (0..70).map(move |i| {
                    (
                        format!("{root}/src/m{i:02}.rs"),
                        format!("pub fn {flavor}_{i}() -> u32 {{\n    {i}\n}}\n"),
                    )
                })
            })
            .collect();
        let refs: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        MockFs::new(&refs)
    }

    /// A cache of `max_bytes` whose indexes seal into a store of their own.
    fn sealing_cache(max_bytes: usize) -> CodeSearchCache {
        CodeSearchCache::default()
            .with_max_bytes(max_bytes)
            .with_shard_store(Arc::new(InMemoryShardStore::new()))
    }

    /// `root` asked of `cache` and walked whole, so sealed; answers its heap and its shard's mapping.
    fn sealed_in(cache: &CodeSearchCache, fs: &MockFs, root: &str) -> (usize, (usize, usize)) {
        let index = cache.workspace(SESSION, None, root).expect("a root");
        let mut index = index.write().expect("lock");
        index.index_workspace(fs, None).expect("indexed");
        (
            index.estimated_heap_bytes(),
            index.index.base_shard_identity().expect("sealed"),
        )
    }

    #[test]
    fn workspaces_sharing_one_shard_count_its_mapping_once_and_fit_a_budget_under_two() {
        let fs = sealing_fs(&[("/a", "handler"), ("/b", "handler")]);
        let (probe_heap, (_, shard_len)) = sealed_in(&sealing_cache(usize::MAX), &fs, "/a");
        assert!(
            2 * probe_heap < shard_len / 2,
            "a sealed index's heap {probe_heap} is small beside its shard {shard_len}"
        );
        let budget = shard_len + shard_len / 2;
        let cache = sealing_cache(budget);
        let (heap_a, shard_a) = sealed_in(&cache, &fs, "/a");
        let ColdWalkFlight::Lead(walk) = cache.begin_cold_walk(SESSION, None, "/b", None) else {
            panic!("no walk is under way")
        };
        assert_eq!(
            cache.roots(),
            ["/a"],
            "a walk that may share the held shard charges no second one before it starts"
        );
        let (heap_b, shard_b) = sealed_in(&cache, &fs, "/b");
        drop(walk);
        assert_eq!(
            shard_a, shard_b,
            "the same files anywhere read one shared shard"
        );
        assert_eq!(cache.total_bytes(), heap_a + heap_b + shard_len);
        cache.evict_over_budget();
        assert_eq!(
            cache.roots(),
            ["/b", "/a"],
            "one shared mapping fits the budget"
        );
    }

    #[test]
    fn workspaces_with_distinct_shards_each_count_their_mapping_and_evict_past_the_budget() {
        let fs = sealing_fs(&[("/a", "handler"), ("/c", "helpers")]);
        let (probe_heap, (_, shard_len)) = sealed_in(&sealing_cache(usize::MAX), &fs, "/a");
        assert!(
            2 * probe_heap < shard_len / 2,
            "a sealed index's heap {probe_heap} is small beside its shard {shard_len}"
        );
        let budget = shard_len + shard_len / 2;
        let cache = sealing_cache(budget);
        let (heap_a, (at_a, len_a)) = sealed_in(&cache, &fs, "/a");
        let (heap_c, (at_c, len_c)) = sealed_in(&cache, &fs, "/c");
        assert_ne!(at_a, at_c, "different files read different shards");
        assert!(heap_a + heap_c < budget, "the heaps alone would fit");
        assert_eq!(cache.total_bytes(), heap_a + heap_c + len_a + len_c);
        cache.evict_over_budget();
        assert_eq!(
            cache.roots(),
            ["/c"],
            "the least recently asked goes on its mapped shard"
        );
        assert_eq!(cache.total_bytes(), heap_c + len_c);
    }

    use crate::code_search::engine::FileDiff;
    use crate::parse_cache::InMemoryParseBlobStore;

    /// [`corpus`] and 61 more files, so a whole graph of more than 64 files: each generated file imports and calls
    /// `parse`, a method of a type another file defines, and `helper_value`, and holds a test of its own.
    fn wide_corpus() -> Vec<(String, String)> {
        let mut files = corpus();
        let shapes = "pub struct Shape;\nimpl Shape {\n    pub fn area(&self) -> usize {\n        helper_value(2)\n    }\n}\n";
        files.push((
            "src/shapes.rs".to_owned(),
            format!("{shapes}pub use crate::parser::parse;\n"),
        ));
        for i in 0..60 {
            let text = format!(
                "use crate::parser::parse;\nuse crate::shapes::Shape;\npub fn handler_{i}() -> usize {{\n    parse(\"x\") + Shape.area() + helper_value({i})\n}}\n#[test]\nfn handler_{i}_works() {{\n    assert_eq!(handler_{i}(), 1);\n}}\n"
            );
            files.push((format!("src/gen/m{i:02}.rs"), text));
        }
        files
    }

    const GRAPH_PATHS: &[&str] = &[
        "src/parser.rs",
        "src/lexer.rs",
        "src/main.rs",
        "src/helper.rs",
        "src/shapes.rs",
        "src/new.rs",
        "src/gen/m00.rs",
        "missing.rs",
    ];

    const RENAMED: &str = "pub fn helper_renamed(n: usize) -> usize {\n    n + 2\n}\n";

    /// The diffs [`mutate`] makes, as `removed_symbols` reads them.
    fn diffs() -> Vec<FileDiff> {
        let before = |path: &str| {
            corpus()
                .into_iter()
                .find(|(p, _)| p == path)
                .map(|(_, t)| t)
        };
        vec![
            FileDiff {
                path: "src/helper.rs".to_owned(),
                before: before("src/helper.rs"),
                after: Some(RENAMED.to_owned()),
            },
            FileDiff {
                path: "src/lexer.rs".to_owned(),
                before: before("src/lexer.rs"),
                after: None,
            },
        ]
    }

    /// [`snapshot`] and every graph query over [`GRAPH_PATHS`]: each symbol's definitions, depth-2 callers and
    /// each file's impact, and what [`diffs`] would remove.
    fn graph_snapshot(idx: &CodeSearchIndex) -> Vec<String> {
        let mut out = snapshot(idx, GRAPH_PATHS);
        for &path in GRAPH_PATHS {
            out.push(format!(
                "{path} impact: {:?}",
                idx.file_impact(path, 50, |_| true)
            ));
            for symbol in idx.symbols_in(path).to_vec() {
                let defs = idx.find_defs(&symbol.name, |_| true);
                let callers = idx.transitive_callers(path, &symbol, 2, 100, |_| true);
                let graph = idx.symbol_graph(path, &symbol, GraphCaps::TRACE, |p| {
                    !p.starts_with("tests/")
                });
                out.push(format!(
                    "{path} {}: {defs:?} {callers:?} {graph:?}",
                    symbol.name
                ));
            }
        }
        for query in [
            "Shape::area",
            "Shape.area",
            "parse",
            "Lexer",
            "helper_value",
            "helper_renamed",
            "fresh_caller",
        ] {
            out.push(format!("{query}: {:?}", idx.find_defs(query, |_| true)));
        }
        out.push(format!(
            "{:?}",
            idx.removed_symbols(&diffs(), 100, |_| true)
        ));
        out
    }

    /// Edits a sealed file, deletes one, adds one calling a sealed definition, and edits the definition sealed
    /// files call.
    fn mutate(idx: &mut CodeSearchIndex) {
        assert!(idx.upsert_file("src/helper.rs", RENAMED));
        assert!(idx.remove_file("src/lexer.rs"));
        assert!(idx.upsert_file(
            "src/new.rs",
            "use crate::parser::parse;\npub fn fresh_caller() -> usize {\n    parse(\"z\")\n}\n"
        ));
        assert!(idx.upsert_file(
            "src/parser.rs",
            "//! Parses.\npub fn parse(input: &str) -> usize {\n    input.len() + 1\n}\n"
        ));
    }

    fn def(symbols: &[SymbolDef], name: &str) -> SymbolDef {
        symbols
            .iter()
            .find(|s| s.name == name)
            .cloned()
            .expect("the symbol is indexed")
    }

    fn paths_of(edges: &[crate::code_search::engine::GraphEdge]) -> Vec<&str> {
        edges.iter().map(|e| e.path.as_str()).collect()
    }

    #[test]
    fn a_sealed_v2_graph_answers_every_graph_query_as_the_live_graph_and_holds_no_graph_heap() {
        let files = wide_corpus();
        let (live, mut sealed) = (index_of(&files), index_of(&files));
        let heap_live = live.estimated_heap_bytes();
        assert!(sealed.seal_to_shard(&InMemoryShardStore::new(), "key"));
        let heap_sealed = sealed.estimated_heap_bytes();
        assert!(
            heap_sealed * 10 < heap_live && heap_sealed < 200 * 1024,
            "{heap_live} -> {heap_sealed}"
        );
        assert!(sealed.is_sealed());
        assert_eq!(graph_snapshot(&sealed), graph_snapshot(&live));
        let parse = def(&sealed.symbols_in("src/parser.rs"), "parse");
        let graph = sealed.symbol_graph("src/parser.rs", &parse, GraphCaps::TRACE, |_| true);
        assert!(
            paths_of(&graph.callers).contains(&"src/main.rs")
                && paths_of(&graph.callees).contains(&"src/lexer.rs")
        );
        // Repeated `symbols_in` queries on every base doc return identical symbols with zero permanent heap growth.
        let heap_before_queries = sealed.estimated_heap_bytes();
        for (path, _) in &files {
            assert_eq!(
                sealed.symbols_in(path).as_ref(),
                live.symbols_in(path).as_ref(),
                "{path}"
            );
        }
        assert_eq!(
            sealed.estimated_heap_bytes(),
            heap_before_queries,
            "base shard symbols_in retains zero heap"
        );
    }

    #[test]
    fn edits_deletes_and_adds_over_a_sealed_graph_leave_no_ghost_and_reseal_clean() {
        let files = wide_corpus();
        let (mut live, mut sealed) = (index_of(&files), index_of(&files));
        let store = InMemoryShardStore::new();
        assert!(sealed.seal_to_shard(&store, "key"));
        mutate(&mut live);
        mutate(&mut sealed);
        assert!(sealed.has_base_shard() && !sealed.is_sealed());
        let expected = graph_snapshot(&live);
        assert_eq!(graph_snapshot(&sealed), expected);

        let all = |_: &str| true;
        // a) The edited file answers from its new text only.
        assert!(
            sealed.find_defs("helper_value", all).is_empty(),
            "no ghost definition from the tombstoned base doc"
        );
        let renamed: Vec<String> = sealed
            .find_defs("helper_renamed", all)
            .into_iter()
            .map(|d| d.path)
            .collect();
        assert_eq!(renamed, ["src/helper.rs"]);
        let removed = sealed.removed_symbols(&diffs(), 100, all);
        let helper = removed
            .removed
            .iter()
            .find(|r| r.name == "helper_value")
            .expect("helper_value is removed");
        assert!(
            helper.used_by_total > 0 && helper.used_by.iter().all(|s| s.path != "src/helper.rs"),
            "{helper:?}"
        );
        // b) The deleted file is gone from every query.
        assert!(
            sealed.find_defs("lex", all).is_empty() && sealed.find_defs("Lexer", all).is_empty()
        );
        assert_eq!(
            sealed.file_impact("src/lexer.rs", 50, all).total_dependents,
            0
        );
        let parse = def(&sealed.symbols_in("src/parser.rs"), "parse");
        let graph = sealed.symbol_graph("src/parser.rs", &parse, GraphCaps::TRACE, all);
        assert!(
            graph.callees.is_empty(),
            "the edit dropped the call into the deleted file: {:?}",
            graph.callees
        );
        // c) A new delta caller of a sealed definition, and sealed callers of an edited one, both resolve.
        let callers = paths_of(&graph.callers);
        assert!(
            callers.contains(&"src/new.rs") && callers.contains(&"src/main.rs"),
            "{callers:?}"
        );
        let deep = sealed.transitive_callers("src/parser.rs", &parse, 2, 200, all);
        assert!(
            deep.callers
                .iter()
                .any(|c| c.path == "src/new.rs" && c.depth == 1)
        );
        assert!(
            deep.callers
                .iter()
                .any(|c| c.path == "src/gen/m07.rs" && c.depth == 1)
        );
        let impact = sealed.file_impact("src/parser.rs", 100, all);
        assert!(
            impact
                .dependent_files
                .iter()
                .any(|d| d.path == "src/new.rs")
        );
        let check = sealed.caller_check("src/parser.rs", &parse, &graph, all);
        assert_eq!(
            format!("{check:?}"),
            format!(
                "{:?}",
                live.caller_check("src/parser.rs", &parse, &graph, all)
            )
        );

        // d) Live base docs, tombstones and the delta reseal as one clean shard.
        assert!(sealed.seal_to_shard(&store, "merged"));
        assert!(sealed.is_sealed());
        assert!(
            sealed.estimated_heap_bytes() * 10 < live.estimated_heap_bytes(),
            "{}",
            sealed.estimated_heap_bytes()
        );
        assert_eq!(graph_snapshot(&sealed), expected);
    }

    #[test]
    fn a_whole_walk_of_unchanged_files_reopens_the_kept_shard_without_reading_a_file() {
        let files: Vec<(String, String)> = wide_corpus()
            .into_iter()
            .map(|(p, t)| (format!("/w/{p}"), t))
            .collect();
        let refs: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        let hashing = |refs: &[(&str, &str)]| MockFs {
            digests: true,
            ..MockFs::new(refs)
        };
        let (store, cache) = (
            Arc::new(InMemoryShardStore::new()),
            Arc::new(InMemoryParseBlobStore::default()),
        );
        let walker = || {
            WorkspaceCodeSearch::new("/w")
                .expect("a root")
                .with_parse_cache(cache.clone())
                .with_shard_store(store.clone())
        };
        let answers = |search: &WorkspaceCodeSearch| -> Vec<String> {
            let parse = def(&search.symbols_in("src/parser.rs"), "parse");
            let graph = search.symbol_graph("src/parser.rs", &parse, GraphCaps::TRACE, |_| true);
            let defs = search.find_defs("helper_value", |_| true);
            vec![
                format!("{:?}", search.search("parse tokens", 10)),
                format!("{graph:?} {defs:?}"),
            ]
        };
        let mut first = walker();
        first
            .index_workspace(&hashing(&refs), None)
            .expect("indexed");
        assert_eq!(store.writes(), 1);

        let fs = hashing(&refs);
        let mut second = walker();
        let stats = second.index_workspace(&fs, None).expect("indexed");
        assert_eq!(stats.indexed, files.len());
        assert!(
            fs.batches.borrow().is_empty(),
            "no file is read: {:?}",
            fs.batches.borrow()
        );
        assert!(
            fs.calls.borrow().iter().any(|c| c.starts_with("list ")),
            "every listing is still made"
        );
        assert_eq!((store.load_hits(), store.writes()), (1, 1));
        assert_eq!(answers(&second), answers(&first));
        assert_eq!(second.last_manifest(), first.last_manifest());

        let mut edited = refs.clone();
        let parser = edited
            .iter()
            .position(|(p, _)| *p == "/w/src/parser.rs")
            .expect("parser.rs");
        edited[parser].1 = "pub fn parse(input: &str) -> usize {\n    input.len()\n}\n";
        let changed = hashing(&edited);
        let mut third = walker();
        third.index_workspace(&changed, None).expect("indexed");
        assert!(
            !changed.batches.borrow().is_empty(),
            "a changed file falls back to reading the walk"
        );
        assert_eq!(store.writes(), 2);
        let parse = def(&third.symbols_in("src/parser.rs"), "parse");
        assert!(
            third
                .symbol_graph("src/parser.rs", &parse, GraphCaps::TRACE, |_| true)
                .callees
                .is_empty()
        );
    }
}
