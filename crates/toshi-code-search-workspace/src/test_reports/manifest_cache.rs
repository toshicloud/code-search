//! Bounded workspace runner-metadata cache for warm `trace` verify commands.
//!
//! Caches resolved `Cargo.toml` package names, `go.mod` module paths, and `package.json` JS runner
//! selections keyed by `(workspace_root, index_generation, policy_read_digest)` so repeated warm
//! `trace` calls on an unchanged index perform zero redundant manifest `stat`/`read` syscalls while
//! preserving identical `PathRole::Metadata` provenance paths. Any index mutation bumps `generation`
//! and invalidates the entry immediately; idle reclamation clears the entire cache.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::ReadPolicy;
use crate::pack::fs::Fs;
use crate::pack::sandbox_fs::policy_read_digest;

use super::commands::{JsRunner, Workspace, cargo_package_name, declared_runner, go_module_path};
use super::{Ecosystem, TestReportIndex, VerifyCommand, VerifyTarget};

const MANIFEST_CACHE_CAPACITY: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ManifestCacheKey {
    workspace_root: String,
    generation: u64,
    policy_digest: [u8; 32],
}

#[derive(Clone, Default)]
struct CachedRunnerMeta {
    cargo_packages: HashMap<String, Option<String>>,
    go_modules: HashMap<String, Option<Option<String>>>,
    js_runners: HashMap<String, Option<JsRunner>>,
    metadata_reads: BTreeSet<String>,
}

struct ManifestCacheState {
    entries: HashMap<ManifestCacheKey, CachedRunnerMeta>,
    order: VecDeque<ManifestCacheKey>,
}

impl ManifestCacheState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn take_or_empty(&mut self, key: &ManifestCacheKey) -> CachedRunnerMeta {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.entries.remove(key).unwrap_or_default()
    }

    fn store(&mut self, key: ManifestCacheKey, meta: CachedRunnerMeta) {
        if let Some(pos) = self.order.iter().position(|k| k == &key) {
            self.order.remove(pos);
        }
        // Replace stale generations for the same workspace root + policy immediately.
        let root = key.workspace_root.as_str();
        let digest = key.policy_digest;
        self.entries
            .retain(|k, _| !(k.workspace_root == root && k.policy_digest == digest));
        self.order
            .retain(|k| !(k.workspace_root == root && k.policy_digest == digest));
        while self.order.len() >= MANIFEST_CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, meta);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.order.clear();
        self.order.shrink_to_fit();
    }
}

fn cache() -> &'static Mutex<ManifestCacheState> {
    static CACHE: OnceLock<Mutex<ManifestCacheState>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ManifestCacheState::new()))
}

/// Clear all cached workspace runner-manifest metadata (e.g. on idle reclamation).
pub fn clear_verify_manifest_cache() {
    cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}


pub(super) struct CachedWorkspace<'a> {
    inner: Workspace<'a>,
    meta: CachedRunnerMeta,
    dirty: bool,
}

impl<'a> CachedWorkspace<'a> {
    fn new(inner: Workspace<'a>, meta: CachedRunnerMeta) -> Self {
        Self {
            inner,
            meta,
            dirty: false,
        }
    }

    pub(super) fn cargo_package(&mut self, dir: &str) -> Option<String> {
        if let Some(cached) = self.meta.cargo_packages.get(dir) {
            return cached.clone();
        }
        let rel = super::commands::join_rel(dir, "Cargo.toml");
        let parsed = self.inner.read(&rel).and_then(|manifest| {
            self.meta.metadata_reads.insert(rel);
            cargo_package_name(&manifest)
        });
        self.meta.cargo_packages.insert(dir.to_owned(), parsed.clone());
        self.dirty = true;
        parsed
    }

    pub(super) fn go_module(&mut self, dir: &str) -> Option<Option<String>> {
        if let Some(cached) = self.meta.go_modules.get(dir) {
            return cached.clone();
        }
        let rel = super::commands::join_rel(dir, "go.mod");
        let found = if self.inner.is_file(&rel) {
            let module = self.inner.read(&rel).and_then(|manifest| {
                self.meta.metadata_reads.insert(rel);
                go_module_path(&manifest)
            });
            Some(module)
        } else {
            None
        };
        self.meta.go_modules.insert(dir.to_owned(), found.clone());
        self.dirty = true;
        found
    }

    pub(super) fn js_runner_in(&mut self, dir: &str) -> Option<JsRunner> {
        if let Some(cached) = self.meta.js_runners.get(dir) {
            return *cached;
        }
        let rel = super::commands::join_rel(dir, "package.json");
        let runner = self.inner.read(&rel).and_then(|manifest| {
            self.meta.metadata_reads.insert(rel);
            declared_runner(&serde_json::from_str(&manifest).ok()?)
        });
        self.meta.js_runners.insert(dir.to_owned(), runner);
        self.dirty = true;
        runner
    }

    fn finish(mut self) -> (CachedRunnerMeta, bool, Vec<String>) {
        if self.dirty {
            self.meta.cargo_packages.shrink_to_fit();
            self.meta.go_modules.shrink_to_fit();
            self.meta.js_runners.shrink_to_fit();
        }
        let reads = self.meta.metadata_reads.iter().cloned().collect();
        (self.meta, self.dirty, reads)
    }
}

/// [`super::commands::build_verify_commands`] reusing discovered workspace manifest metadata
/// across calls with the same `(workspace_root, generation, policy)`. Returns the commands and
/// the workspace-relative manifest paths read (for provenance).
pub fn build_verify_commands_cached(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
    generation: u64,
    index: &TestReportIndex,
    targets: &[VerifyTarget],
) -> (Vec<VerifyCommand>, Vec<String>) {
    let key = ManifestCacheKey {
        workspace_root: workspace_root.to_owned(),
        generation,
        policy_digest: policy.map_or([0; 32], policy_read_digest),
    };
    let meta = cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take_or_empty(&key);
    let mut cached = CachedWorkspace::new(
        Workspace {
            fs,
            policy,
            root: workspace_root,
        },
        meta,
    );
    let commands = super::commands::build_with_resolver(
        workspace_root,
        index,
        targets,
        |ecosystem, rel_path| cached.command_for(ecosystem, rel_path),
    );
    let (meta, _dirty, reads) = cached.finish();
    cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .store(key, meta);
    (commands, reads)
}

impl CachedWorkspace<'_> {
    fn command_for(&mut self, ecosystem: Ecosystem, rel_path: &str) -> (String, Option<String>) {
        match ecosystem {
            Ecosystem::Rust => {
                let mut found = None;
                for dir in super::commands::ancestors_of(super::commands::parent_dir_of(rel_path)) {
                    if let Some(package) = self.cargo_package(dir) {
                        found = Some((dir, package));
                        break;
                    }
                }
                super::commands::format_rust_command(rel_path, found)
            }
            Ecosystem::Python => (
                format!("pytest {}", super::commands::shell_quote_pub(rel_path)),
                None,
            ),
            Ecosystem::Go => {
                let package_dir = super::commands::parent_dir_of(rel_path);
                let mut found = None;
                for dir in super::commands::ancestors_of(package_dir) {
                    if let Some(module) = self.go_module(dir) {
                        found = Some((dir, module));
                        break;
                    }
                }
                super::commands::format_go_command(package_dir, found)
            }
            Ecosystem::JsTs => {
                let mut runner = None;
                for dir in super::commands::ancestors_of(super::commands::parent_dir_of(rel_path)) {
                    if let Some(found) = self.js_runner_in(dir) {
                        runner = Some(found);
                        break;
                    }
                }
                super::commands::format_js_command(rel_path, runner.unwrap_or(JsRunner::Vitest))
            }
        }
    }
}