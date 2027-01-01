//! File access supplied by the embedding host. Implementations enforce access
//! controls on resolved paths, including symlinks.

pub use crate::{FsError, FsErrorKind};

/// A file or a folder as a stat or a listing reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    /// The absolute path.
    pub path: String,
    /// A folder.
    pub dir: bool,
    /// The size in bytes; 0 for a folder.
    pub size: u64,
    /// The content's digest; empty for a folder.
    pub digest: String,
}

/// A file's content as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contents {
    /// The bytes.
    pub bytes: Vec<u8>,
    /// Their digest: a later write passes it so that it fails where the file changed since.
    pub digest: String,
    /// The media type the backend names; empty when it names none.
    pub media_type: String,
}

/// How a file's current content compares with a digest a tool recorded earlier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestStatus {
    /// The file still has the expected digest.
    Same,
    /// The file has another digest, or could not be checked: a check that cannot answer fails closed to this.
    Drifted,
    /// Nothing is at the path any more.
    Missing,
    /// The Gate or the grant refuses to read the path.
    Denied,
}

/// The file operations the tools make, each one effect on one path.
pub trait Fs {
    /// The file or folder at `path`; `None` when nothing is there.
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError>;
    /// The file at `path`.
    fn read(&self, path: &str) -> Result<Contents, FsError>;
    /// Read each path in `paths`, returning results in the same order as `paths`.
    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        paths.iter().map(|path| self.read(path)).collect()
    }
    /// Stream raw bytes of `paths` (up to `max_bytes` each) through `predicate(index, bytes)`.
    /// Returns `Ok(Some(bytes))` for paths where `predicate` returns `true`, `Ok(None)` when
    /// `predicate` returns `false` or the file exceeds `max_bytes`, and `Err` on I/O or policy errors.
    /// Implementations may reuse per-thread scratch buffers and skip content hashing for non-matching files.
    fn scan_raw_batch(
        &self,
        paths: &[&str],
        max_bytes: usize,
        predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
    ) -> Vec<Result<Option<Vec<u8>>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        self.read_batch(paths)
            .into_iter()
            .enumerate()
            .map(|(index, result)| {
                let contents = result?;
                if contents.bytes.len() > max_bytes {
                    return Ok(None);
                }
                if predicate(index, &contents.bytes) {
                    Ok(Some(contents.bytes))
                } else {
                    Ok(None)
                }
            })
            .collect()
    }
    /// Stat each path in `paths`, returning results in the same order as `paths`.
    fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
        paths.iter().map(|path| self.stat(path)).collect()
    }
    /// List each folder in `paths`, returning results in the same order as `paths`.
    fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
        paths.iter().map(|path| self.list(path)).collect()
    }
    /// Compare each `(path, expected digest)` in `checks` with the file's current digest, answering in the same
    /// order. The default reads the files; an implementation that can ask the backend for digests alone overrides it.
    fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
        verify_digests_via_read_batch(self, checks)
    }
    /// The entries of the folder at `path`, files and folders, in no set order.
    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError>;
    /// Write `bytes` to `path`, its missing parent folders created, and answer the new digest. A non-empty
    /// `if_digest` fails the write where the file no longer has that digest, and leaves it as it is.
    fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError>;
    /// Remove the file at `path`. A non-empty `if_digest` fails it where the file changed since that read.
    fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError>;
}

pub fn is_not_found(error: &FsError) -> bool {
    error.kind == FsErrorKind::NotFound
}

pub fn is_denied(error: &FsError) -> bool {
    matches!(
        error.kind,
        FsErrorKind::PolicyDenied | FsErrorKind::NotGranted
    )
}

/// [`Fs::verify_digests`] by reading each file: one [`Fs::read_batch`], each answer compared with its expected
/// digest. A read that fails for any reason but a missing path or a refusal, and an empty expected digest, are
/// `Drifted`, never `Same`.
pub fn verify_digests_via_read_batch<F: Fs + ?Sized>(
    fs: &F,
    checks: &[(&str, &str)],
) -> Vec<DigestStatus> {
    if checks.is_empty() {
        return Vec::new();
    }
    let paths: Vec<&str> = checks.iter().map(|(path, _)| *path).collect();
    fs.read_batch(&paths)
        .into_iter()
        .zip(checks)
        .map(|(result, (_, expected))| match result {
            Ok(contents) => {
                if expected.is_empty() {
                    return DigestStatus::Drifted;
                }
                let actual = if contents.digest.is_empty() {
                    toshi_code_search::sha256::sha256_prefixed(&contents.bytes)
                } else {
                    contents.digest
                };
                if actual == *expected {
                    DigestStatus::Same
                } else {
                    DigestStatus::Drifted
                }
            }
            Err(error) if is_not_found(&error) => DigestStatus::Missing,
            Err(error) if is_denied(&error) => DigestStatus::Denied,
            Err(_) => DigestStatus::Drifted,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use crate::FsError;
    use crate::FsErrorKind;

    use super::{Contents, DigestStatus, Fs, Stat};

    /// Answers each read from a fixed table, and records each batch it is asked for.
    #[derive(Default)]
    struct TableFs {
        batches: RefCell<Vec<Vec<String>>>,
    }

    impl Fs for TableFs {
        fn stat(&self, _path: &str) -> Result<Option<Stat>, FsError> {
            Err(FsError::internal("unused"))
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            let contents = |bytes: &[u8], digest: &str| {
                Ok(Contents {
                    bytes: bytes.to_vec(),
                    digest: digest.to_owned(),
                    media_type: String::new(),
                })
            };
            match path {
                "/w/digest" => contents(b"ignored", "sha256:named"),
                "/w/bytes" => contents(b"hello", ""),
                "/w/gone" => Err(FsError::new(FsErrorKind::NotFound, "gone")),
                "/w/secret" => Err(FsError::new(FsErrorKind::PolicyDenied, "no")),
                _ => Err(FsError::internal("boom")),
            }
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            self.batches
                .borrow_mut()
                .push(paths.iter().map(|p| (*p).to_owned()).collect());
            paths.iter().map(|path| self.read(path)).collect()
        }
        fn list(&self, _path: &str) -> Result<Vec<Stat>, FsError> {
            Err(FsError::internal("unused"))
        }
        fn write(&self, _path: &str, _bytes: &[u8], _if_digest: &str) -> Result<String, FsError> {
            Err(FsError::internal("unused"))
        }
        fn delete(&self, _path: &str, _if_digest: &str) -> Result<(), FsError> {
            Err(FsError::internal("unused"))
        }
    }

    #[test]
    fn the_default_check_compares_the_read_digest_or_the_hash_of_the_bytes_in_one_batch() {
        let fs = TableFs::default();
        let hello = toshi_code_search::sha256::sha256_prefixed(b"hello");
        let checks = [
            ("/w/digest", "sha256:named"),
            ("/w/digest", "sha256:other"),
            ("/w/bytes", hello.as_str()),
            ("/w/bytes", "sha256:other"),
            ("/w/digest", ""),
            ("/w/gone", "sha256:named"),
            ("/w/secret", "sha256:named"),
            ("/w/broken", "sha256:named"),
        ];
        assert_eq!(
            fs.verify_digests(&checks),
            [
                DigestStatus::Same,
                DigestStatus::Drifted,
                DigestStatus::Same,
                DigestStatus::Drifted,
                DigestStatus::Drifted,
                DigestStatus::Missing,
                DigestStatus::Denied,
                DigestStatus::Drifted,
            ]
        );
        assert_eq!(fs.batches.borrow().len(), 1);
    }

    #[test]
    fn an_empty_check_reads_nothing() {
        let fs = TableFs::default();
        assert!(fs.verify_digests(&[]).is_empty());
        assert!(fs.batches.borrow().is_empty());
    }

    #[test]
    fn default_scan_raw_batch_filters_enforces_max_bytes_and_preserves_errors() {
        let fs = TableFs::default();
        assert!(fs.scan_raw_batch(&[], 64, &|_, _| true).is_empty());
        assert!(fs.batches.borrow().is_empty());

        let paths = ["/w/bytes", "/w/digest", "/w/gone", "/w/secret"];
        let results = fs.scan_raw_batch(&paths, 5, &|idx, bytes| {
            // /w/digest is 7 bytes (> max_bytes=5), so predicate must only see index 0 ("hello").
            assert_eq!(idx, 0);
            bytes == b"hello"
        });
        assert_eq!(fs.batches.borrow().len(), 1);
        assert_eq!(results.len(), 4);
        assert_eq!(
            results[0].as_ref().unwrap().as_deref(),
            Some(b"hello".as_slice())
        );
        assert_eq!(results[1].as_ref().unwrap(), &None);
        assert_eq!(results[2].as_ref().unwrap_err().kind, FsErrorKind::NotFound);
        assert_eq!(
            results[3].as_ref().unwrap_err().kind,
            FsErrorKind::PolicyDenied
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
#[allow(dead_code)]
#[path = "fs/mem_fs.rs"]
pub mod test_fs;
