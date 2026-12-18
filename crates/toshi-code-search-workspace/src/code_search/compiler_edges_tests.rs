//! Compiler edges as observed through workspace search and trace.

use std::sync::RwLock;

use crate::ReadPolicy;

use crate::code_search::{CodeSearchCache, MAX_SCIP_BYTES, WorkspaceCodeSearch};
use crate::pack::code_search::{CodeSearchArgs, CodeSearchServices, run_code_search_with};
use crate::pack::fs::{Fs, test_fs::MemFs};

const FILES: &[(&str, &str)] = &[
    ("/w/root.rs", "impl Root { pub fn target() {} }\n"),
    ("/w/a.rs", "fn run() {\n    invoke!(target);\n}\n"),
    ("/w/decl.rs", "trait Api {\n    fn target(&self);\n}\n"),
    ("/w/b.rs", "pub fn other() {}\n"),
];

fn indexed() -> RwLock<WorkspaceCodeSearch> {
    let mut search = WorkspaceCodeSearch::new("/w").unwrap();
    search.index_workspace(&MemFs::new(FILES), None).unwrap();
    RwLock::new(search)
}

fn trace(services: CodeSearchServices<'_>, fs: &MemFs, policy: &ReadPolicy) -> String {
    let args = CodeSearchArgs {
        query: "Root::target".into(),
        mode: Some("trace".into()),
        ..Default::default()
    };
    run_code_search_with(services, &args, fs, "s", Some(policy), Some("/w"))
        .unwrap()
        .text
}

#[test]
fn scip_is_read_only_once_per_digest_and_never_when_denied_or_oversized() {
    let search = indexed();
    let cache = CodeSearchCache::default();
    let services = CodeSearchServices::indexes(&search, &cache);
    let mut files = FILES.to_vec();
    // Index.documents = [{ relative_path: "a.rs" }].
    files.push(("/w/index.scip", "\x12\x06\x0a\x04a.rs"));
    let fs = MemFs::new(&files);
    let deny = ReadPolicy {
        read_denies: vec!["/w/index.scip".into()],
        ..Default::default()
    };
    trace(services, &fs, &deny);
    assert!(!fs.touched("index.scip"));
    let allow = ReadPolicy::default();
    let large = MemFs::new(&files).with_oversize("/w/index.scip", MAX_SCIP_BYTES as u64 + 1);
    trace(services, &large, &allow);
    assert_eq!(large.count("read /w/index.scip"), 0);
    trace(services, &fs, &allow);
    let digest = fs.stat("/w/index.scip").unwrap().unwrap().digest;
    let key = toshi_code_search::sha256::sha256_hex(b"[null,[],[[],[]]]");
    assert!(search.read().unwrap().scip_already_ingested(&digest, &key));
    trace(services, &fs, &allow);
    assert_eq!(fs.count("read /w/index.scip"), 1);
}
