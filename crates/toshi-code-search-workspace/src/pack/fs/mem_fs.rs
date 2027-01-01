use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use crate::FsError;
use crate::FsErrorKind;

use crate::pack::fs::{Contents, Fs, Stat};

/// How a `MemFs` digests bytes for a write's `if_digest` precondition and a caller's
/// stale-file guard. `XmlLen` is empty except a `.xml` stat answers `"d<len>"`, so a
/// cached parse of it is reused without a read while its reads still digest empty.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DigestKind {
    Fnv,
    Len,
    LenContent,
    Empty,
    #[default]
    XmlLen,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn dir_prefix(path: &str) -> String {
    match path.trim_end_matches('/') {
        "" => "/".to_owned(),
        trimmed => format!("{trimmed}/"),
    }
}

/// Whether a `write` may pass an empty `if_digest` over an existing file.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum WriteGuard {
    #[default]
    WhenNonEmpty,
    RequireForExisting,
}

/// Files in memory, recording each `"<op> <path>"` call it answers.
#[derive(Default)]
pub struct MemFs {
    files: RefCell<BTreeMap<String, Vec<u8>>>,
    calls: RefCell<Vec<String>>,
    refusing: BTreeSet<String>,
    links: BTreeMap<String, String>,
    changed_after_read: RefCell<Option<(String, Vec<u8>)>>,
    fail_write_on: Option<String>,
    block_rollback_on: BTreeSet<String>,
    oversize: Option<(String, u64)>,
    kind: DigestKind,
    write_guard: WriteGuard,
}

impl MemFs {
    pub fn new(files: &[(&str, &str)]) -> Self {
        let files = files
            .iter()
            .map(|(p, t)| ((*p).to_owned(), t.as_bytes().to_vec()))
            .collect();
        Self {
            files: RefCell::new(files),
            ..Self::default()
        }
    }
    pub fn from_owned(files: &[(String, String)]) -> Self {
        let files = files
            .iter()
            .map(|(p, t)| (p.clone(), t.as_bytes().to_vec()))
            .collect();
        Self {
            files: RefCell::new(files),
            ..Self::default()
        }
    }
    /// `files` under `root`: each key is joined to it with one slash.
    pub fn at_root(root: &str, files: &[(&str, &str)]) -> Self {
        let root = root.trim_end_matches('/');
        let joined: Vec<(String, String)> = files
            .iter()
            .map(|(p, t)| {
                (
                    format!("{root}/{}", p.trim_start_matches('/')),
                    (*t).to_owned(),
                )
            })
            .collect();
        Self::from_owned(&joined)
    }
    pub fn with_digest_kind(mut self, kind: DigestKind) -> Self {
        self.kind = kind;
        self
    }
    pub fn with_empty_digests(self) -> Self {
        self.with_digest_kind(DigestKind::Empty)
    }
    /// `read` of `path` refuses, as the backend refuses a denied path.
    pub fn refusing(mut self, path: &str) -> Self {
        self.refusing.insert(path.to_owned());
        self
    }
    pub fn refusing_paths(mut self, paths: &[&str]) -> Self {
        self.refusing.extend(paths.iter().map(|p| (*p).to_owned()));
        self
    }
    /// `path -> target` symlinks: `stat` follows one (reporting the target), `read` does not.
    pub fn with_links(mut self, links: &[(&str, &str)]) -> Self {
        self.links.extend(
            links
                .iter()
                .map(|(f, t)| ((*f).to_owned(), (*t).to_owned())),
        );
        self
    }
    /// The first `read` of `path` returns its current bytes, then the file becomes `next`.
    pub fn with_changed_after_read(self, path: &str, next: &str) -> Self {
        *self.changed_after_read.borrow_mut() = Some((path.to_owned(), next.as_bytes().to_vec()));
        self
    }
    /// A `write` of `path` fails with `"injected write failure on <path>"`.
    pub fn with_fail_write_on(mut self, path: &str) -> Self {
        self.fail_write_on = Some(path.to_owned());
        self
    }
    /// A rollback `write` of `path` (an empty `if_digest`) fails with `"blocked rollback on <path>"`.
    pub fn with_block_rollback_on(mut self, path: &str) -> Self {
        self.block_rollback_on.insert(path.to_owned());
        self
    }
    pub fn require_digest_on_existing(mut self) -> Self {
        self.write_guard = WriteGuard::RequireForExisting;
        self
    }
    pub fn with_oversize(mut self, path: &str, size: u64) -> Self {
        self.oversize = Some((path.to_owned(), size));
        self
    }
    pub fn insert(&self, path: &str, bytes: &[u8]) {
        self.files
            .borrow_mut()
            .insert(path.to_owned(), bytes.to_vec());
    }
    pub fn put(&self, path: &str, text: &str) {
        self.insert(path, text.as_bytes());
    }
    /// The text at `path`; panics when there is none, as the doubles this replaces did.
    pub fn get(&self, path: &str) -> String {
        String::from_utf8(self.bytes(path)).unwrap()
    }
    pub fn text(&self, path: &str) -> Option<String> {
        self.files
            .borrow()
            .get(path)
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }
    pub fn bytes(&self, path: &str) -> Vec<u8> {
        self.files
            .borrow()
            .get(path)
            .cloned()
            .unwrap_or_else(|| panic!("{path} not in MemFs"))
    }
    pub fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }
    fn logged(&self, op: &str) -> Vec<String> {
        let prefix = format!("{op} ");
        self.calls
            .borrow()
            .iter()
            .filter_map(|c| c.strip_prefix(&prefix).map(str::to_owned))
            .collect()
    }
    pub fn reads(&self) -> Vec<String> {
        self.logged("read")
    }
    pub fn writes(&self) -> Vec<String> {
        self.logged("write")
    }
    pub fn touched(&self, needle: &str) -> bool {
        self.calls().iter().any(|call| call.contains(needle))
    }
    pub fn count(&self, call: &str) -> usize {
        self.calls.borrow().iter().filter(|at| *at == call).count()
    }
    /// The reads below "/w" other than the workspace manifest.
    pub fn source_reads(&self) -> usize {
        self.reads()
            .iter()
            .filter(|at| at.starts_with("/w/") && *at != "/w/Cargo.toml")
            .count()
    }
    fn digest(&self, bytes: &[u8]) -> String {
        match self.kind {
            DigestKind::Fnv => format!("fnv64:{:016x}:{}", fnv1a(bytes), bytes.len()),
            DigestKind::Len => format!("{}:{}", bytes.len(), bytes.len()),
            DigestKind::LenContent => format!("{}:{}", bytes.len(), String::from_utf8_lossy(bytes)),
            DigestKind::Empty | DigestKind::XmlLen => String::new(),
        }
    }
    fn stat_digest(&self, path: &str, bytes: &[u8]) -> String {
        if self.kind == DigestKind::XmlLen && path.ends_with(".xml") {
            format!("d{}", bytes.len())
        } else {
            self.digest(bytes)
        }
    }
    fn file_stat(&self, path: &str, bytes: &[u8]) -> Stat {
        let size = self
            .oversize
            .as_ref()
            .filter(|(at, _)| at == path)
            .map_or(bytes.len() as u64, |(_, s)| *s);
        Stat {
            path: path.to_owned(),
            dir: false,
            size,
            digest: self.stat_digest(path, bytes),
        }
    }
    fn log(&self, op: &str, path: &str) {
        self.calls.borrow_mut().push(format!("{op} {path}"));
    }
    fn precondition(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
        let actual = self.files.borrow().get(path).map(|b| self.digest(b));
        if if_digest.is_empty() {
            return match (self.write_guard, actual) {
                (WriteGuard::RequireForExisting, Some(_)) => Err(FsError::new(
                    FsErrorKind::InvalidArgument,
                    format!("{path} changed since read"),
                )),
                _ => Ok(()),
            };
        }
        if actual.as_deref() == Some(if_digest) {
            Ok(())
        } else {
            Err(FsError::new(
                FsErrorKind::InvalidArgument,
                format!("{path} changed since read"),
            ))
        }
    }
}

impl Fs for MemFs {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        self.log("stat", path);
        let files = self.files.borrow();
        if let Some(target) = self.links.get(path) {
            if let Some(bytes) = files.get(target) {
                return Ok(Some(self.file_stat(target, bytes)));
            }
            if let Some(bytes) = files.get(path) {
                let mut stat = self.file_stat(target, bytes);
                stat.digest = self.stat_digest(path, bytes);
                return Ok(Some(stat));
            }
        }
        if let Some(bytes) = files.get(path) {
            return Ok(Some(self.file_stat(path, bytes)));
        }
        let prefix = dir_prefix(path);
        if files.keys().any(|at| at.starts_with(&prefix)) {
            return Ok(Some(Stat {
                path: path.to_owned(),
                dir: true,
                size: 0,
                digest: String::new(),
            }));
        }
        Ok(None)
    }
    fn read(&self, path: &str) -> Result<Contents, FsError> {
        self.log("read", path);
        if self.refusing.contains(path) {
            return Err(FsError::new(
                FsErrorKind::PolicyDenied,
                format!("refused {path}"),
            ));
        }
        let mut files = self.files.borrow_mut();
        let Some(bytes) = files.get(path).cloned() else {
            return Err(FsError::new(FsErrorKind::NotFound, format!("{path}: none")));
        };
        let next = self
            .changed_after_read
            .borrow()
            .as_ref()
            .filter(|(at, _)| at == path)
            .map(|(_, b)| b.clone());
        if let Some(next) = next {
            files.insert(path.to_owned(), next);
        }
        Ok(Contents {
            digest: self.digest(&bytes),
            bytes,
            media_type: String::new(),
        })
    }
    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        self.log("list", path);
        let prefix = dir_prefix(path);
        let files = self.files.borrow();
        let mut children: BTreeMap<String, Stat> = BTreeMap::new();
        for (at, bytes) in files.iter() {
            let Some(rest) = at.strip_prefix(&prefix) else {
                continue;
            };
            let Some(name) = rest.split('/').next().filter(|n| !n.is_empty()) else {
                continue;
            };
            let dir = rest.contains('/');
            let child = format!("{prefix}{name}");
            let entry = Stat {
                path: child.clone(),
                dir,
                size: if dir { 0 } else { bytes.len() as u64 },
                digest: if dir {
                    String::new()
                } else {
                    self.stat_digest(&child, bytes)
                },
            };
            children.entry(name.to_owned()).or_insert(entry);
        }
        Ok(children.into_values().collect())
    }
    fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
        if self.fail_write_on.as_deref() == Some(path) {
            return Err(FsError::internal(format!(
                "injected write failure on {path}"
            )));
        }
        if if_digest.is_empty() && self.block_rollback_on.contains(path) {
            return Err(FsError::internal(format!("blocked rollback on {path}")));
        }
        self.precondition(path, if_digest)?;
        self.files
            .borrow_mut()
            .insert(path.to_owned(), bytes.to_vec());
        self.log("write", path);
        Ok(self.digest(bytes))
    }
    fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
        self.precondition(path, if_digest)?;
        self.files.borrow_mut().remove(path);
        self.log("delete", path);
        Ok(())
    }
}
