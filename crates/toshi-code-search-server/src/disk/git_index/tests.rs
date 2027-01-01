//! Index parsing, worktree resolution and attribute filter tests.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "toshi-git-index-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(std::fs::canonicalize(&path).unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn encode_git_varint(mut val: usize) -> Vec<u8> {
    let mut rev = vec![(val & 0x7f) as u8];
    val >>= 7;
    while val > 0 {
        val -= 1;
        rev.push(0x80 | ((val & 0x7f) as u8));
        val >>= 7;
    }
    rev.reverse();
    rev
}

struct SynthEntry<'a> {
    path: &'a str,
    mtime_s: u32,
    mtime_ns: u32,
    ino: u32,
    mode: u32,
    size: u32,
    oid: Vec<u8>,
    stage: u16,
    ext_flags: Option<u16>,
}

fn build_index(
    version: u32,
    oid_len: usize,
    entries: &[SynthEntry<'_>],
    ext: Option<(&[u8; 4], &[u8])>,
) -> Vec<u8> {
    let mut buf = b"DIRC".to_vec();
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    let mut prev = String::new();
    for e in entries {
        let start = buf.len();
        for w in [
            0u32, 0, e.mtime_s, e.mtime_ns, 0, e.ino, e.mode, 0, 0, e.size,
        ] {
            buf.extend_from_slice(&w.to_be_bytes());
        }
        assert_eq!(e.oid.len(), oid_len);
        buf.extend_from_slice(&e.oid);
        let mut flags = (e.stage << 12) | (e.path.len().min(0x0fff) as u16);
        if version >= 3 && e.ext_flags.is_some() {
            flags |= 0x4000;
        }
        buf.extend_from_slice(&flags.to_be_bytes());
        if version >= 3
            && let Some(ext_f) = e.ext_flags
        {
            buf.extend_from_slice(&ext_f.to_be_bytes());
        }
        if version == 4 {
            let common = prev
                .bytes()
                .zip(e.path.bytes())
                .take_while(|(a, b)| a == b)
                .count();
            buf.extend_from_slice(&encode_git_varint(prev.len() - common));
            buf.extend_from_slice(&e.path.as_bytes()[common..]);
            buf.push(0);
        } else {
            buf.extend_from_slice(e.path.as_bytes());
            buf.push(0);
            let rem = (buf.len() - start) % 8;
            if rem != 0 {
                buf.resize(buf.len() + (8 - rem), 0);
            }
        }
        prev = e.path.to_owned();
    }
    if let Some((sig, body)) = ext {
        buf.extend_from_slice(sig);
        buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
        buf.extend_from_slice(body);
    }
    match oid_len {
        20 => buf.extend_from_slice(&sha1_digest(&[], &buf)),
        32 => buf.extend_from_slice(&content_hash(&buf)),
        _ => panic!("unsupported OID length"),
    }
    buf
}

fn fake_lstat(mtime_s: i64, mtime_ns: i64, ino: u64, size: i64) -> libc::stat {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    st.st_mode = libc::S_IFREG | 0o644;
    st.st_mtime = mtime_s as _;
    st.st_mtime_nsec = mtime_ns as _;
    st.st_ino = ino as _;
    st.st_size = size as _;
    st
}

#[test]
fn parses_v2_v3_and_v4_prefix_compressed_index_with_flags_and_racy_git_fence() {
    let long_a = format!("src/{}/alpha.rs", "segment/".repeat(25));
    let long_b = format!("src/{}/beta.rs", "segment/".repeat(25));
    let entries = vec![
        SynthEntry {
            path: &long_a,
            mtime_s: 100,
            mtime_ns: 50,
            ino: 11,
            mode: 0o100644,
            size: 42,
            oid: vec![0x11; 20],
            stage: 0,
            ext_flags: None,
        },
        // Multi-byte bijective varint strip (> 127 bytes stripped!) in v4:
        SynthEntry {
            path: "z.rs",
            mtime_s: 100,
            mtime_ns: 50,
            ino: 12,
            mode: 0o100644,
            size: 10,
            oid: vec![0x22; 20],
            stage: 0,
            ext_flags: None,
        },
        SynthEntry {
            path: &long_b,
            mtime_s: 100,
            mtime_ns: 50,
            ino: 13,
            mode: 0o100755,
            size: 99,
            oid: vec![0x33; 20],
            stage: 0,
            ext_flags: Some(0),
        },
        // Conflicted stage-2 entry must be excluded:
        SynthEntry {
            path: "conflict.rs",
            mtime_s: 100,
            mtime_ns: 50,
            ino: 14,
            mode: 0o100644,
            size: 5,
            oid: vec![0x44; 20],
            stage: 2,
            ext_flags: None,
        },
        // SKIP_WORKTREE & INTENT_TO_ADD must be excluded in v3/v4:
        SynthEntry {
            path: "sparse.rs",
            mtime_s: 100,
            mtime_ns: 50,
            ino: 15,
            mode: 0o100644,
            size: 5,
            oid: vec![0x55; 20],
            stage: 0,
            ext_flags: Some(0x4000),
        },
        SynthEntry {
            path: "intent.rs",
            mtime_s: 100,
            mtime_ns: 50,
            ino: 16,
            mode: 0o100644,
            size: 5,
            oid: vec![0x66; 20],
            stage: 0,
            ext_flags: Some(0x2000),
        },
        // Symlink mode (0o120000) must be excluded:
        SynthEntry {
            path: "sym.rs",
            mtime_s: 100,
            mtime_ns: 50,
            ino: 17,
            mode: 0o120000,
            size: 5,
            oid: vec![0x77; 20],
            stage: 0,
            ext_flags: None,
        },
    ];
    for version in [2u32, 3, 4] {
        let raw = build_index(version, 20, &entries, Some((b"TREE", b"ignored-ext")));
        let snap = parse_index_bytes(&raw, 20, "a".repeat(64), (200, 0)).expect("parses");
        assert_eq!(
            snap.clean_oid(&long_a, &fake_lstat(100, 50, 11, 42)),
            Some((encode_hex(&[0x11; 20]).as_str(), 42)),
            "v{version}"
        );
        assert_eq!(
            snap.clean_oid("z.rs", &fake_lstat(100, 50, 12, 10)),
            Some((encode_hex(&[0x22; 20]).as_str(), 10)),
            "v{version}"
        );
        assert_eq!(
            snap.clean_oid(&long_b, &fake_lstat(100, 50, 13, 99)),
            Some((encode_hex(&[0x33; 20]).as_str(), 99)),
            "v{version}"
        );
        assert!(
            snap.clean_oid("conflict.rs", &fake_lstat(100, 50, 14, 5))
                .is_none()
        );
        assert!(
            snap.clean_oid("sym.rs", &fake_lstat(100, 50, 17, 5))
                .is_none()
        );
        if version >= 3 {
            assert!(
                snap.clean_oid("sparse.rs", &fake_lstat(100, 50, 15, 5))
                    .is_none()
            );
            assert!(
                snap.clean_oid("intent.rs", &fake_lstat(100, 50, 16, 5))
                    .is_none()
            );
        }
        // Racy-git fence: entry mtime == index_mtime (200, 0) must return None!
        let racy_raw = build_index(version, 20, &entries[..1], None);
        let racy_snap =
            parse_index_bytes(&racy_raw, 20, "a".repeat(64), (100, 50)).expect("parses");
        assert!(
            racy_snap
                .clean_oid(&long_a, &fake_lstat(100, 50, 11, 42))
                .is_none(),
            "racy-git fence v{version}"
        );
        // Split-index (`link` extension) must return None cleanly.
        let split_raw = build_index(version, 20, &entries[..1], Some((b"link", b"split-body")));
        assert!(
            parse_index_bytes(&split_raw, 20, "a".repeat(64), (200, 0)).is_none(),
            "split-index fallback v{version}"
        );
    }
    // SHA-256 32-byte OID format detection + parsing.
    assert_eq!(
        detect_oid_len_from_config(
            "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectFormat = sha256\n"
        ),
        32
    );
    assert_eq!(
        detect_oid_len_from_config("[core]\n\trepositoryformatversion = 0\n"),
        20
    );
    let sha256_entry = [SynthEntry {
        path: "lib.rs",
        mtime_s: 10,
        mtime_ns: 0,
        ino: 9,
        mode: 0o100644,
        size: 7,
        oid: vec![0xab; 32],
        stage: 0,
        ext_flags: None,
    }];
    let raw32 = build_index(4, 32, &sha256_entry, None);
    let snap32 =
        parse_index_bytes(&raw32, 32, "b".repeat(64), (20, 0)).expect("sha256 index parses");
    assert_eq!(
        snap32.clean_oid("lib.rs", &fake_lstat(10, 0, 9, 7)),
        Some((encode_hex(&[0xab; 32]).as_str(), 7))
    );
}

#[test]
fn v4_prefix_compression_preserves_raw_bytes_across_utf8_boundaries() {
    let entries = ["café.rs", "cafè.rs", "src/a.rs", "src/b.rs"].map(|path| SynthEntry {
        path,
        mtime_s: 10,
        mtime_ns: 0,
        ino: 1,
        mode: 0o100644,
        size: 2,
        oid: vec![1; 20],
        stage: 0,
        ext_flags: None,
    });
    let mut raw = build_index(4, 20, &entries, None);
    raw.truncate(raw.len() - 20);
    let start = raw.windows(8).position(|w| w == b"src/a.rs").unwrap();
    raw[start + 4] = 0xff;
    raw.extend_from_slice(&sha1_digest(&[], &raw));
    let snap = parse_index_bytes(&raw, 20, String::new(), (20, 0)).unwrap();
    assert_eq!(snap.entry_count(), 3);
    for path in ["café.rs", "cafè.rs", "src/b.rs"] {
        assert!(snap.entries.contains_key(path), "{path}");
    }
}

#[test]
fn index_checksum_covers_extensions_and_trailer_for_both_object_formats() {
    for len in [20, 32] {
        let mut raw = build_index(2, len, &[], Some((b"TREE", b"body")));
        let parse = |raw: &[u8]| parse_index_bytes(raw, len, String::new(), (20, 0));
        assert!(parse(&raw).is_some());
        raw[20] ^= 1;
        assert!(parse(&raw).is_none());
        raw[20] ^= 1;
        *raw.last_mut().unwrap() ^= 1;
        assert!(parse(&raw).is_none());
    }
}

#[test]
fn subdirectory_uses_worktree_lineage_and_only_local_index_paths() {
    let repo = Scratch::new("monorepo");
    let sub = repo.0.join("packages/foo");
    std::fs::create_dir_all(sub.join("src")).unwrap();
    let source = sub.join("src/lib.rs");
    std::fs::write(&source, "fn a() {}").unwrap();
    File::open(&source)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(10))
        .unwrap();
    std::fs::create_dir_all(repo.0.join("packages/foobar")).unwrap();
    std::fs::write(repo.0.join("packages/foobar/lib.rs"), "fn b() {}").unwrap();
    for args in [["init", "-q"], ["add", "."]] {
        assert!(
            Command::new("git")
                .current_dir(&repo.0)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let dirs = resolve_git_dirs(&sub).unwrap();
    assert_eq!(dirs, resolve_git_dirs(&repo.0).unwrap());
    let snapshot = GitIndexSnapshot::load(&sub).unwrap();
    assert_eq!(snapshot.repo_id, dirs.repo_id);
    assert_eq!(snapshot.entry_count(), 1);
    let st = fstat_fd(&File::open(source).unwrap()).unwrap();
    assert!(snapshot.clean_oid("src/lib.rs", &st).is_some());
    let under = |entry: String| {
        let policy = ReadPolicy {
            read_denies: vec![entry],
            ..Default::default()
        };
        GitIndexSnapshot::load_readable(&sub, Some(&policy))
    };
    let at = repo.0.to_str().unwrap();
    for denied in [
        format!("{at}/.git/index"),
        format!("{at}/.git/**"),
        "**/.git/**".to_owned(),
    ] {
        assert!(under(denied.clone()).is_none(), "{denied}");
    }
    assert!(under(format!("{at}/private/**")).is_some());
    std::fs::write(repo.0.join(".gitattributes"), "*.rs filter=lfs\n").unwrap();
    assert!(GitIndexSnapshot::load(&sub).is_none());
}

#[test]
fn foreign_gitdir_and_commondir_require_a_valid_link() {
    let tree = Scratch::new("tree");
    let foreign = Scratch::new("foreign");
    let dot = tree.0.join(".git");
    std::fs::write(foreign.0.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(&dot, format!("gitdir: {}\n", foreign.0.display())).unwrap();
    assert!(resolve_git_dirs(&tree.0).is_none());
    let local = tree.0.join("local");
    std::fs::create_dir(&local).unwrap();
    std::fs::write(&dot, "gitdir: local\n").unwrap();
    assert!(resolve_git_dirs(&tree.0).is_none(), "missing HEAD");
    std::fs::write(local.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    assert!(resolve_git_dirs(&tree.0).is_some());
    std::fs::write(local.join("commondir"), foreign.0.to_str().unwrap()).unwrap();
    assert!(resolve_git_dirs(&tree.0).is_none());
    std::fs::remove_file(local.join("commondir")).unwrap();
    std::os::unix::fs::symlink(&local, tree.0.join("alias")).unwrap();
    std::fs::write(&dot, "gitdir: alias\n").unwrap();
    assert!(resolve_git_dirs(&tree.0).is_none());
    let module = tree.0.join("vendor/lib");
    let metadata = tree.0.join(".git/modules/vendor/lib");
    std::fs::remove_file(dot).unwrap();
    std::fs::create_dir_all(&module).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::write(metadata.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        module.join(".git"),
        "gitdir: ../../.git/modules/vendor/lib\n",
    )
    .unwrap();
    assert_eq!(resolve_git_dirs(&module).unwrap().gitdir, metadata);
}

#[test]
fn linked_git_worktrees_share_the_exact_same_repo_id_and_load_real_index() {
    let scratch = Scratch::new("worktree");
    let main_wt = scratch.0.join("main");
    let linked_wt = scratch.0.join("linked");
    std::fs::create_dir_all(&main_wt).unwrap();
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "test")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "test")
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&main_wt, &["init", "-q"]);
    std::fs::write(main_wt.join("lib.rs"), "pub fn shared_lineage() {}\n").unwrap();
    git(&main_wt, &["add", "lib.rs"]);
    git(&main_wt, &["commit", "-q", "-m", "init"]);
    git(
        &main_wt,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            linked_wt.to_str().unwrap(),
        ],
    );

    let main_dirs = resolve_git_dirs(&main_wt).expect("main git dirs");
    let linked_dirs = resolve_git_dirs(&linked_wt).expect("linked git dirs");
    assert_eq!(main_dirs.commondir, linked_dirs.commondir);
    assert_eq!(main_dirs.repo_id, linked_dirs.repo_id);
    assert_ne!(main_dirs.gitdir, linked_dirs.gitdir);

    let snap = GitIndexSnapshot::load(&linked_wt).expect("real linked worktree index parses");
    assert_eq!(snap.repo_id, main_dirs.repo_id);
    assert_eq!(snap.entry_count(), 1);
    // Refused as the linked worktree names its index or as the git folder that holds it does.
    for denied in [linked_wt.join(".git"), linked_dirs.gitdir.join("index")] {
        let policy = ReadPolicy {
            read_denies: vec![denied.to_str().unwrap().to_owned()],
            ..Default::default()
        };
        assert!(
            GitIndexSnapshot::load_readable(&linked_wt, Some(&policy)).is_none(),
            "{denied:?}"
        );
    }
    // `info/attributes` with working-tree-encoding disables the shared OID shortcut across worktrees.
    let info_dir = main_dirs.commondir.join("info");
    std::fs::create_dir_all(&info_dir).unwrap();
    std::fs::write(
        info_dir.join("attributes"),
        "*.rs working-tree-encoding=UTF-16LE\n",
    )
    .unwrap();
    assert!(
        GitIndexSnapshot::load(&linked_wt).is_none(),
        "info/attributes encoding must disable OID shortcut"
    );
    // Symlinked `info/` must also fail closed (never treated as absent).
    let ext_info = scratch.0.join("ext-info");
    std::fs::create_dir_all(&ext_info).unwrap();
    std::fs::write(
        ext_info.join("attributes"),
        "*.rs working-tree-encoding=UTF-16LE\n",
    )
    .unwrap();
    std::fs::remove_dir_all(&info_dir).unwrap();
    std::os::unix::fs::symlink(&ext_info, &info_dir).unwrap();
    assert!(
        GitIndexSnapshot::load(&linked_wt).is_none(),
        "symlinked info/ must fail closed"
    );
    std::fs::write(
        linked_dirs.gitdir.join("gitdir"),
        main_wt.join(".git").to_str().unwrap(),
    )
    .unwrap();
    assert!(
        resolve_git_dirs(&linked_wt).is_none(),
        "mismatched worktree back-pointer"
    );
}

#[test]
fn ctime_change_invalidates_clean_oid_and_blob_oid_check_rejects_smudged_bytes() {
    // Git blob SHA-1 vector: `printf 'hello\n' | git hash-object --stdin` == ce013625030ba8dba906f756967f9e9ca394464a.
    assert!(git_blob_oid_matches(
        b"hello\n",
        "ce013625030ba8dba906f756967f9e9ca394464a"
    ));
    assert!(!git_blob_oid_matches(
        b"HELLO\n",
        "ce013625030ba8dba906f756967f9e9ca394464a"
    ));
    assert!(config_has_working_tree_filters(
        "[filter \"lfs\"]\n\tsmudge = git-lfs smudge\n"
    ));
    assert!(config_has_working_tree_filters(
        "[core]\n\tautocrlf = true\n"
    ));
    assert!(!config_has_working_tree_filters(
        "[core]\n\tautocrlf = false\n"
    ));
    assert!(attrs_has_working_tree_filters("*.bin filter=lfs\n"));
    assert!(!attrs_has_working_tree_filters("*.rs merge=ours\n"));

    // ctime mismatch must fail `clean_oid` even when mtime, size, dev, and ino match.
    let entry = [SynthEntry {
        path: "a.rs",
        mtime_s: 100,
        mtime_ns: 50,
        ino: 11,
        mode: 0o100644,
        size: 6,
        oid: vec![0x11; 20],
        stage: 0,
        ext_flags: None,
    }];
    let snap = parse_index_bytes(
        &build_index(2, 20, &entry, None),
        20,
        "a".repeat(64),
        (200, 0),
    )
    .unwrap();
    let mut st = fake_lstat(100, 50, 11, 6);
    assert!(snap.clean_oid("a.rs", &st).is_some());
    st.st_ctime = 150;
    assert!(
        snap.clean_oid("a.rs", &st).is_none(),
        "ctime change (in-place overwrite + mtime restore) must miss"
    );
}

#[test]
fn v4_prefix_bomb_and_overlong_paths_fail_closed_before_allocation() {
    let huge = format!("a/{}.rs", "x".repeat(MAX_INDEX_PATH_BYTES));
    let single = [SynthEntry {
        path: &huge,
        mtime_s: 1,
        mtime_ns: 0,
        ino: 1,
        mode: 0o100644,
        size: 1,
        oid: vec![0x11; 20],
        stage: 0,
        ext_flags: None,
    }];
    assert!(
        parse_index_bytes(
            &build_index(4, 20, &single, None),
            20,
            "a".repeat(64),
            (10, 0)
        )
        .is_none()
    );

    // Cumulative v4 prefix expansion exceeding MAX_TOTAL_DECODED_PATH_BYTES returns None cleanly.
    let prefix = format!("{}/", "d".repeat(3800));
    let mut bomb = b"DIRC".to_vec();
    bomb.extend_from_slice(&4u32.to_be_bytes());
    let n_entries: u32 = 18_000;
    bomb.extend_from_slice(&n_entries.to_be_bytes());
    for i in 0..n_entries {
        bomb.extend_from_slice(&[0u8; 40]);
        bomb.extend_from_slice(&[0x11u8; 20]);
        bomb.extend_from_slice(&0u16.to_be_bytes());
        if i == 0 {
            bomb.push(0);
            bomb.extend_from_slice(prefix.as_bytes());
            bomb.extend_from_slice(b"00000\0");
        } else {
            bomb.push(5);
            bomb.extend_from_slice(format!("{i:05}\0").as_bytes());
        }
    }
    bomb.extend_from_slice(&sha1_digest(&[], &bomb));
    assert!(
        parse_index_bytes(&bomb, 20, "a".repeat(64), (10, 0)).is_none(),
        "v4 prefix bomb must be rejected"
    );
}

#[test]
fn large_git_config_and_benign_nested_gitattributes_preserve_oid_fast_path() {
    let repo = Scratch::new("large-config-attrs");
    std::fs::create_dir_all(repo.0.join("sub")).unwrap();
    let src = repo.0.join("sub/lib.rs");
    std::fs::write(&src, "pub fn fast_path() {}\n").unwrap();
    let nested_attrs = repo.0.join("sub/.gitattributes");
    std::fs::write(
        &nested_attrs,
        "*.rs merge=ours\n*.gen.rs linguist-generated\n*.md diff=markdown\n",
    )
    .unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo.0)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);
    // Backdate src so it clears the strict racy-git fence against .git/index mtime.
    File::open(&src)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(10))
        .unwrap();
    git(&["update-index", "--refresh"]);
    // Set index mtime after file mtime so clean_oid succeeds.
    let src_st = fstat_fd(&File::open(&src).unwrap()).unwrap();
    assert_eq!(src_st.st_mtime, 10);

    // Grow .git/config past 64 KiB (~256 KiB of [branch ...] / [remote ...] sections).
    let config_path = repo.0.join(".git/config");
    let base_config = std::fs::read_to_string(&config_path).unwrap();
    let mut big_config = base_config.clone();
    for i in 0..3500 {
        big_config.push_str(&format!(
            "[branch \"feature/long-branch-name-{i:04}\"]\n\tremote = origin\n\tmerge = refs/heads/feature/long-branch-name-{i:04}\n"
        ));
    }
    assert!(big_config.len() > 256 * 1024);
    std::fs::write(&config_path, &big_config).unwrap();

    // Both large .git/config AND tracked benign nested sub/.gitattributes MUST load and serve clean_oid.
    let snap = GitIndexSnapshot::load(&repo.0)
        .expect("large config and benign nested .gitattributes preserve snapshot");
    assert!(
        snap.clean_oid("sub/lib.rs", &src_st).is_some(),
        "clean_oid must hit for tracked file"
    );

    // Policy-denied nested .gitattributes must fail closed.
    let deny_attrs = ReadPolicy {
        read_denies: vec![nested_attrs.to_str().unwrap().to_owned()],
        ..Default::default()
    };
    assert!(
        GitIndexSnapshot::load_readable(&repo.0, Some(&deny_attrs)).is_none(),
        "policy-denied nested .gitattributes must fail closed"
    );

    // Tracked nested .gitattributes with filter=lfs, eol=crlf, text, or text=auto must fail closed.
    for rule in [
        "*.rs filter=lfs\n",
        "*.rs eol=crlf\n",
        "*.rs text\n",
        "*.rs text=auto\n",
    ] {
        std::fs::write(&nested_attrs, rule).unwrap();
        assert!(
            GitIndexSnapshot::load(&repo.0).is_none(),
            "nested .gitattributes with {rule:?} must fail closed"
        );
    }
    // Negative/unset text attributes (-text, !text, text=false, binary) do not transform working-tree bytes.
    for benign in [
        "*.rs merge=ours\n",
        "*.bin -text\n",
        "*.bin !text\n",
        "*.bin text=false\n",
        "*.png binary\n",
    ] {
        std::fs::write(&nested_attrs, benign).unwrap();
        assert!(
            GitIndexSnapshot::load(&repo.0).is_some(),
            "benign nested .gitattributes {benign:?} must preserve snapshot"
        );
    }

    // Loading a subdirectory ignores sibling nested .gitattributes outside that subdirectory.
    let sibling_attrs = repo.0.join("other/.gitattributes");
    std::fs::create_dir_all(repo.0.join("other")).unwrap();
    std::fs::write(&sibling_attrs, "*.rs filter=lfs\n").unwrap();
    git(&["add", "other/.gitattributes"]);
    let deny_other = ReadPolicy {
        read_denies: vec![repo.0.join("other/**").to_str().unwrap().to_owned()],
        ..Default::default()
    };
    assert!(
        GitIndexSnapshot::load_readable(&repo.0.join("sub"), Some(&deny_other)).is_some(),
        "subdirectory load must not open or fail on sibling .gitattributes outside sub"
    );
    // Clean up sibling .gitattributes before verifying root-level config checks below.
    git(&["rm", "-q", "-f", "other/.gitattributes"]);

    // [core] safecrlf = true (and filter/include/includeIf) in a large config must fail closed.
    for snippet in [
        "[core]\n\tsafecrlf = true\n",
        "[filter \"lfs\"]\n\tsmudge = cat\n",
        "[include]\n\tpath = extra\n",
        "[includeIf \"gitdir:/tmp/\"]\n\tpath = extra\n",
    ] {
        std::fs::write(&config_path, format!("{big_config}\n{snippet}")).unwrap();
        assert!(
            GitIndexSnapshot::load(&repo.0).is_none(),
            "config with {snippet:?} must fail closed"
        );
    }
    std::fs::write(
        &config_path,
        format!("{big_config}\n[core]\n\tsafecrlf = false\n"),
    )
    .unwrap();
    assert!(GitIndexSnapshot::load(&repo.0).is_some());
}
