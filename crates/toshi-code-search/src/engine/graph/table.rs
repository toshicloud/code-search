//! Interned file paths and the pure ordering and test-file helpers the graph shares.
//!
//! Every reference site and re-export names its file by a 4-byte [`FileId`] instead of its own copy of the path.
//! Removing a file frees its id for the next file to take, so the table never outgrows the live file set.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::mem::size_of;
use std::sync::Arc;

use super::GraphEdge;
use super::pool::{OneOrMany, hash_table_bytes};

/// A file's slot in the [`FileTable`].
pub(super) type FileId = u32;

/// Maps each live file path to a [`FileId`] and back, reusing the ids of removed files.
#[derive(Debug, Default)]
pub(super) struct FileTable {
    paths: Vec<Option<Arc<str>>>,
    by_path: HashMap<Arc<str>, FileId>,
    free: Vec<FileId>,
}

impl FileTable {
    /// The id of `path`, taking a free slot (or a new one) when it has none.
    pub(super) fn intern(&mut self, path: &str) -> FileId {
        if let Some(&id) = self.by_path.get(path) {
            return id;
        }
        let arc: Arc<str> = Arc::from(path);
        let id = match self.free.pop() {
            Some(id) => {
                self.paths[id as usize] = Some(Arc::clone(&arc));
                id
            }
            None => {
                let id = FileId::try_from(self.paths.len()).expect("file count fits in u32");
                self.paths.push(Some(Arc::clone(&arc)));
                id
            }
        };
        self.by_path.insert(arc, id);
        id
    }

    /// The id of `path`, when it is interned.
    pub(super) fn lookup(&self, path: &str) -> Option<FileId> {
        self.by_path.get(path).copied()
    }

    /// The path `id` names, `None` for a free or unknown slot.
    pub(super) fn path(&self, id: FileId) -> Option<&str> {
        self.paths.get(id as usize).and_then(|slot| slot.as_deref())
    }

    /// Frees `path`'s slot for reuse and returns the id it held.
    pub(super) fn remove(&mut self, path: &str) -> Option<FileId> {
        let id = self.by_path.remove(path)?;
        self.paths[id as usize] = None;
        self.free.push(id);
        Some(id)
    }

    /// Heap bytes held: the path allocations, the slot table, the reverse map and the free list.
    pub(super) fn estimated_heap_bytes(&self) -> usize {
        // An `Arc<str>` allocation is its two counts and the text.
        let live: usize = self.paths.iter().flatten().map(|p| 2 * size_of::<usize>() + p.len()).sum();
        self.paths.capacity() * size_of::<Option<Arc<str>>>()
            + live
            + hash_table_bytes(self.by_path.capacity(), size_of::<(Arc<str>, FileId)>())
            + self.free.capacity() * size_of::<FileId>()
    }

    #[allow(dead_code)]
    pub(super) fn shrink_to_fit(&mut self) {
        self.paths.shrink_to_fit();
        self.by_path.shrink_to_fit();
        self.free.shrink_to_fit();
    }

    /// How many files are interned right now.
    #[cfg(test)]
    pub(super) fn active_len(&self) -> usize {
        self.by_path.len()
    }
}

/// Drops the entries `keep` rejects under each of `keys`, and a key left with none.
pub(super) fn drop_keys<K: Eq + Hash, T>(map: &mut HashMap<K, OneOrMany<T>>, keys: &[K], keep: impl Fn(&T) -> bool) {
    for key in keys {
        let empty = match map.get_mut(key) {
            Some(entries) => entries.retain(|t| keep(t)),
            None => false,
        };
        if empty {
            map.remove(key);
        }
    }
}

/// Sorts best first, then by path and line.
pub(super) fn sort_edges(edges: &mut [GraphEdge]) {
    edges.sort_by(|a, b| edge_key(a).cmp(&edge_key(b)));
}

fn edge_key(e: &GraphEdge) -> (Reverse<u8>, &str, usize) {
    (Reverse(e.confidence), e.path.as_str(), e.line)
}

/// Sorts caller or test sites, keeps the best per enclosing symbol (or per line outside one), and cuts to `cap`
/// taking one site per file in turn, so one file's many sites never crowd out another file.
pub(super) fn rank_sites(mut sites: Vec<(GraphEdge, Option<usize>)>, cap: usize) -> Vec<GraphEdge> {
    sites.sort_by(|(a, _), (b, _)| edge_key(a).cmp(&edge_key(b)));
    let mut seen = HashSet::new();
    // Per file: the order its best site came in, and how many of its sites came before.
    let mut files: HashMap<String, (usize, usize)> = HashMap::new();
    let mut ranked: Vec<((usize, usize), GraphEdge)> = sites
        .into_iter()
        .filter(|(e, enc)| seen.insert((e.path.clone(), enc.ok_or(e.line))))
        .map(|(e, _)| {
            let next = files.len();
            let (file, taken) = files.entry(e.path.clone()).or_insert((next, 0));
            let turn = (*taken, *file);
            *taken += 1;
            (turn, e)
        })
        .collect();
    ranked.sort_by_key(|(turn, _)| *turn);
    ranked.into_iter().map(|(_, e)| e).take(cap).collect()
}

/// Whether `path` looks like a test file by folder or filename convention, as `ast.rs` decides it.
pub(super) fn is_test_file_path(path: &str) -> bool {
    let mut segments = path.split(['/', '\\']);
    if segments.any(|s| matches!(s, "tests" | "test" | "__tests__")) {
        return true;
    }
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name == "tests.rs"
        || name == "conftest.py"
        || name.ends_with("_test.rs")
        || name.ends_with("_tests.rs")
        || name.ends_with("_test.go")
        || name.ends_with("_test.py")
        || name.ends_with("_test.c")
        || name.ends_with("Test.java")
        || name.ends_with("Tests.java")
        || name.contains(".test.")
        || name.contains(".spec.")
        || (name.starts_with("test_") && (name.ends_with(".py") || name.ends_with(".c")))
}

/// Whether `path` is a test file by its path alone, or it defines symbols and every one is a test, given each
/// symbol's test flag.
pub(super) fn is_test_file(path: &str, symbol_is_test: impl IntoIterator<Item = bool>) -> bool {
    if is_test_file_path(path) {
        return true;
    }
    let mut any = false;
    for is_test in symbol_is_test {
        if !is_test {
            return false;
        }
        any = true;
    }
    any
}
