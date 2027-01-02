//! Foreground workspace selection, scoped disk reads and search responses.

use super::*;

pub(super) fn invalidate(
    cache: &CodeSearchCache,
    freshness: &disk::freshness::DiskFreshnessStore,
    params: InvalidateParams,
) {
    let root = Path::new(&params.root);
    let real = root.canonicalize().unwrap_or_else(|_| root.to_owned());
    let whole_workspace = params.paths.is_empty();
    let paths: Vec<_> = if whole_workspace {
        vec![real.clone()]
    } else {
        params
            .paths
            .iter()
            .map(|path| {
                real.join(
                    Path::new(path)
                        .strip_prefix(root)
                        .unwrap_or(Path::new(path)),
                )
            })
            .collect()
    };
    let touches_gitignore = paths.iter().any(|p| p.ends_with(".gitignore"));
    let shared_indexes = disk::existing_shared_code_searches(&real);
    let mut preserved_shared = false;
    for search in &shared_indexes {
        if whole_workspace && !touches_gitignore {
            let preserved = {
                let index = search
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                index.is_workspace_indexed()
                    && freshness.mark_force_sync(search, &real, index.generation())
            };
            if preserved {
                preserved_shared = true;
                continue;
            }
        }
        let mut index = search
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if whole_workspace || touches_gitignore {
            index.reset();
            freshness.remove_search(search);
        } else {
            let old_gen = index.generation();
            for path in &paths {
                index.remove_path(&path.to_string_lossy());
            }
            let new_gen = index.generation();
            if freshness.mark_invalidated(search, &real, &paths, old_gen, new_gen) {
                preserved_shared = true;
            } else {
                index.reset();
                freshness.remove_search(search);
            }
        }
    }
    if shared_indexes.is_empty() && (whole_workspace || touches_gitignore) {
        freshness.clear_root(&real);
    }
    let path_strs: Vec<&str> = paths.iter().filter_map(|path| path.to_str()).collect();
    if preserved_shared {
        disk::cancel_prewarms_and_evict_other_roots(&real, &path_strs);
        // This notification has no originating session. Two distinct exclusions also
        // evict unnamed sessions from the per-session cache without dropping preserved pools.
        for except in ["", "invalidate"] {
            cache.evict_other_sessions_local(except, path_strs.iter().copied());
        }
    } else {
        // This notification has no originating session. Two distinct exclusions also
        // evict unnamed sessions. The coordinator drops overlapping pools and walks.
        for except in ["", "invalidate"] {
            cache.evict_other_sessions(except, path_strs.iter().copied());
        }
    }
}

pub(super) struct SandboxCheckedFs<'a> {
    pub(super) disk: disk::DiskFs,
    pub(super) policy: Option<&'a ReadPolicy>,
    pub(super) requested_root: String,
    pub(super) real_root: String,
    // The canonical prefix leased for this walk, not necessarily the pinned workspace.
    pub(super) search_root: &'a Path,
}

fn rebase(path: &str, from: &str, to: &str) -> Option<String> {
    let tail = Path::new(path).strip_prefix(from).ok()?;
    if tail.as_os_str().is_empty() {
        return Some(to.to_owned());
    }
    Some(Path::new(to).join(tail).to_string_lossy().into_owned())
}

impl SandboxCheckedFs<'_> {
    fn check_both(&self, path: &str) -> Result<(), FsError> {
        sandbox_fs::check_read(self.policy, path)?;
        if self.policy.is_some() && self.requested_root != self.real_root {
            for (from, to) in [
                (&self.requested_root, &self.real_root),
                (&self.real_root, &self.requested_root),
            ] {
                if let Some(other) = rebase(path, from, to) {
                    sandbox_fs::check_read(self.policy, &other)?;
                }
            }
        }
        Ok(())
    }

    fn check_subtree(&self, path: &str) -> Result<(), FsError> {
        if Path::new(path)
            .strip_prefix(self.search_root)
            .is_ok_and(|tail| {
                tail.components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
            })
        {
            return Ok(());
        }
        Err(FsError::new(
            FsErrorKind::PolicyDenied,
            format!("{path}: outside the search prefix"),
        ))
    }

    fn file_path<'a>(&self, path: &'a str) -> Result<std::borrow::Cow<'a, str>, FsError> {
        self.check_both(path)?;
        let real = self.disk_path(path);
        // F7: index_subtree stats and reads the workspace .gitignore before walking
        // the prefix. Nested ignore files are only read in directories it visits.
        if Path::new(real.as_ref()).strip_prefix(&self.real_root).ok()
            != Some(Path::new(".gitignore"))
        {
            self.check_subtree(&real)?;
        }
        // Before the stat, which reads the file for its digest.
        if Path::new(real.as_ref())
            .strip_prefix(&self.real_root)
            .is_ok_and(|rel| is_denied_secret_path(&rel.to_string_lossy()))
            && !self.disk.is_folder(&real)
        {
            return Err(FsError::new(
                FsErrorKind::PolicyDenied,
                format!("{path}: a secret file is never read"),
            ));
        }
        Ok(real)
    }

    fn dir_path<'a>(&self, path: &'a str) -> Result<std::borrow::Cow<'a, str>, FsError> {
        self.check_both(path)?;
        let real = self.disk_path(path);
        self.check_subtree(&real)?;
        Ok(real)
    }

    fn disk_path<'a>(&self, path: &'a str) -> std::borrow::Cow<'a, str> {
        if self.requested_root != self.real_root
            && let Some(real) = rebase(path, &self.requested_root, &self.real_root)
        {
            return real.into();
        }
        path.into()
    }
}

impl Fs for SandboxCheckedFs<'_> {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        let real = self.file_path(path)?;
        let mut stat = self.disk.stat(&real)?;
        if let Some(entry) = &mut stat
            && entry.path == real
            && real != path
        {
            entry.path = path.to_owned();
        }
        Ok(stat)
    }

    fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<Result<Option<Stat>, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut allowed = Vec::with_capacity(paths.len());
        for (idx, &path) in paths.iter().enumerate() {
            match self.file_path(path) {
                Ok(real) => allowed.push((idx, path, real)),
                Err(error) => out[idx] = Some(Err(error)),
            }
        }
        if !allowed.is_empty() {
            let real_paths: Vec<&str> = allowed.iter().map(|(_, _, real)| real.as_ref()).collect();
            let results = self.disk.stat_batch(&real_paths);
            for ((idx, orig, real), res) in allowed.into_iter().zip(results) {
                let res = res.map(|mut stat| {
                    if let Some(entry) = &mut stat
                        && entry.path == real
                        && real != orig
                    {
                        entry.path = orig.to_owned();
                    }
                    stat
                });
                out[idx] = Some(res);
            }
        }
        out.into_iter()
            .map(|slot| slot.expect("every path answered"))
            .collect()
    }

    fn read(&self, path: &str) -> Result<Contents, FsError> {
        self.disk.read(&self.file_path(path)?)
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<Result<Contents, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut allowed = Vec::with_capacity(paths.len());
        for (idx, &path) in paths.iter().enumerate() {
            match self.file_path(path) {
                Ok(real) => allowed.push((idx, real)),
                Err(error) => out[idx] = Some(Err(error)),
            }
        }
        if !allowed.is_empty() {
            let real_paths: Vec<&str> = allowed.iter().map(|(_, real)| real.as_ref()).collect();
            let results = self.disk.read_batch(&real_paths);
            for ((idx, _), res) in allowed.into_iter().zip(results) {
                out[idx] = Some(res);
            }
        }
        out.into_iter()
            .map(|slot| slot.expect("every path answered"))
            .collect()
    }

    fn scan_raw_batch(
        &self,
        paths: &[&str],
        max_bytes: usize,
        predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
    ) -> Vec<Result<Option<Vec<u8>>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<Result<Option<Vec<u8>>, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut allowed = Vec::with_capacity(paths.len());
        for (idx, &path) in paths.iter().enumerate() {
            match self.file_path(path) {
                Ok(real) => allowed.push((idx, real)),
                Err(error) => out[idx] = Some(Err(error)),
            }
        }
        if !allowed.is_empty() {
            let orig_indices: Vec<usize> = allowed.iter().map(|(idx, _)| *idx).collect();
            let real_paths: Vec<&str> = allowed.iter().map(|(_, real)| real.as_ref()).collect();
            let mapped =
                |allowed_idx: usize, bytes: &[u8]| predicate(orig_indices[allowed_idx], bytes);
            let results = self.disk.scan_raw_batch(&real_paths, max_bytes, &mapped);
            for ((idx, _), res) in allowed.into_iter().zip(results) {
                out[idx] = Some(res);
            }
        }
        out.into_iter()
            .map(|slot| slot.expect("every path answered"))
            .collect()
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        let real = self.dir_path(path)?;
        let mut entries = self.disk.list(&real)?;
        if real != path {
            for entry in &mut entries {
                if let Some(name) = rebase(&entry.path, &real, path) {
                    entry.path = name;
                }
            }
        }
        Ok(entries)
    }

    fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<Result<Vec<Stat>, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut allowed = Vec::with_capacity(paths.len());
        for (idx, &path) in paths.iter().enumerate() {
            match self.dir_path(path) {
                Ok(real) => allowed.push((idx, path, real)),
                Err(error) => out[idx] = Some(Err(error)),
            }
        }
        if !allowed.is_empty() {
            let real_paths: Vec<&str> = allowed.iter().map(|(_, _, real)| real.as_ref()).collect();
            let results = self.disk.list_batch(&real_paths);
            for ((idx, orig, real), res) in allowed.into_iter().zip(results) {
                let res = res.map(|mut entries| {
                    if real != orig {
                        for entry in &mut entries {
                            if let Some(name) = rebase(&entry.path, &real, orig) {
                                entry.path = name;
                            }
                        }
                    }
                    entries
                });
                out[idx] = Some(res);
            }
        }
        out.into_iter()
            .map(|slot| slot.expect("every path answered"))
            .collect()
    }

    fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
        if checks.is_empty() {
            return Vec::new();
        }
        let mut out = vec![DigestStatus::Drifted; checks.len()];
        let mut allowed = Vec::with_capacity(checks.len());
        for (idx, &(path, expected)) in checks.iter().enumerate() {
            match self.file_path(path) {
                Ok(real) => allowed.push((idx, real, expected)),
                Err(error) if is_not_found(&error) => out[idx] = DigestStatus::Missing,
                Err(error) if is_denied(&error) => out[idx] = DigestStatus::Denied,
                Err(_) => out[idx] = DigestStatus::Drifted,
            }
        }
        if !allowed.is_empty() {
            let disk_checks: Vec<(&str, &str)> = allowed
                .iter()
                .map(|(_, real, expected)| (real.as_ref(), *expected))
                .collect();
            let statuses = self.disk.verify_digests(&disk_checks);
            for ((idx, _, _), status) in allowed.into_iter().zip(statuses) {
                out[idx] = status;
            }
        }
        out
    }

    fn write(&self, path: &str, bytes: &[u8], digest: &str) -> Result<String, FsError> {
        self.disk.write(path, bytes, digest)
    }

    fn delete(&self, path: &str, digest: &str) -> Result<(), FsError> {
        self.disk.delete(path, digest)
    }
}

/// Whether a cold workspace request requires a full index walk rather than a cold fast path
/// (Lazy-AST `auto`/`search` or indexless `skeleton`).
pub(super) fn needs_cold_full_index(args: &CodeSearchArgs) -> bool {
    if args.diff_kind().ok().flatten().is_some() {
        return true;
    }
    match args.mode() {
        Ok(SearchMode::Trace | SearchMode::Atlas | SearchMode::Slice) => true,
        Ok(SearchMode::Auto) => args.to.as_deref().is_some_and(|to| !to.trim().is_empty()),
        Ok(SearchMode::Search | SearchMode::Skeleton | SearchMode::Status) | Err(_) => false,
    }
}

pub(super) fn search(
    cache: &CodeSearchCache,
    freshness: &disk::freshness::DiskFreshnessStore,
    id: u64,
    params: SearchParams,
    cancelled: &AtomicBool,
) -> Response {
    let is_cancelled = || cancelled.load(Ordering::Relaxed);
    let call = ToolCall {
        name: CODE_SEARCH.into(),
        arguments: params.args.to_string(),
    };
    let args = match code_search_args(Some(&call)) {
        Ok((_, args)) => args,
        Err(error) => return Response::error(id, "invalid_argument", error.message),
    };
    let cwd = params.cwd.as_deref();
    let root = match resolve_search_folder(args.path_prefix.as_deref(), cwd) {
        Ok(root) => root,
        Err(error) => match cwd {
            Some(cwd) => cwd.to_owned(),
            None => return Response::error(id, "invalid_argument", error.message),
        },
    };
    let path = Path::new(&root);
    let Some(workspace) = cwd.filter(|cwd| !cwd.is_empty() && path.starts_with(cwd)) else {
        return Response::error(id, "invalid_argument", "expected a folder in the workspace");
    };
    // Pinning a prefix as a root must not turn a link below the workspace
    // into an independent walk of another directory.
    let io_error = |error: io::Error| {
        let code = if error.kind() == io::ErrorKind::PermissionDenied {
            "permission_denied"
        } else {
            "unavailable"
        };
        Response::error(id, code, error.to_string())
    };
    let base = match Path::new(workspace).canonicalize() {
        Ok(base) => base,
        Err(error) => return io_error(error),
    };
    let sandbox = match params
        .sandbox
        .map(|wire| effective_policy(&wire, workspace, &base))
        .transpose()
    {
        Ok(sandbox) => sandbox,
        Err(error) => return Response::error(id, "invalid_argument", error),
    };
    let policy = sandbox.as_ref();
    if let Err(error) = sandbox_fs::check_read(policy, &root) {
        return Response::error(id, "permission_denied", error.message);
    }
    let real_root = match path.canonicalize() {
        Ok(target) => target,
        Err(error) => return io_error(error),
    };
    if real_root != base.join(path.strip_prefix(workspace).unwrap()) {
        return Response::error(id, "permission_denied", "search prefix crosses a link");
    }
    let Some(real_root_str) = real_root.to_str() else {
        return Response::error(id, "permission_denied", "non-UTF-8 search root");
    };
    if let Err(error) = sandbox_fs::check_read(policy, real_root_str) {
        return Response::error(id, "permission_denied", error.message);
    }
    let Some(base_str) = base.to_str() else {
        return Response::error(id, "permission_denied", "non-UTF-8 workspace root");
    };
    // Subtree (`path_prefix`) requests skip `.git/index` loading so opening `DiskFs` never reads
    // workspace-wide `.git/` metadata or sibling `.gitattributes` files outside the leased subtree,
    // and skip fallback stat hashing since `index_subtree` never reopens shards from stat digests.
    let disk = if root == workspace {
        disk::DiskFs::open_readable_canonical(base_str, base.clone(), policy)
    } else {
        disk::DiskFs::open_without_git_index_canonical(base_str, base.clone())
            .map(|d| d.with_skip_cold_stat_digest(true))
    };
    let disk = match disk {
        Ok(disk) => disk,
        Err(error) => return io_error(error),
    };
    // Only sessions reading under the same explicit policy share a live index. Unscoped
    // requests use the session cache and its separate manifest and shard partition.
    // A subtree prefix query reuses an already-warm shared index of the workspace (never starting an unleased walk).
    // Keep references workspace-relative even when only a subtree is walked.
    let existing_shared = policy.and_then(|policy| {
        if (root == workspace && root == real_root_str)
            || (root != workspace && workspace == base_str)
        {
            disk::existing_indexed_shared_code_search(&base, policy)
        } else {
            None
        }
    });
    // Full-index requests already have a foreground walker. Join any existing
    // prewarm before entering the repository gate, never while holding it.
    let start_prewarm: fn() -> bool = if needs_cold_full_index(&args) {
        || false
    } else {
        || true
    };
    let shared = existing_shared.or_else(|| {
        policy.and_then(|policy| {
            if root == workspace && root == real_root_str {
                disk::shared_code_search(path, policy, start_prewarm)
            } else {
                None
            }
        })
    });
    let search = match shared {
        Some(index) => Ok(index),
        None => cache.workspace(&params.session_id, policy, workspace),
    };
    let search = match search {
        Ok(index) => index,
        Err(error) => return Response::error(id, "unavailable", error),
    };
    let checked = SandboxCheckedFs {
        disk,
        policy,
        requested_root: workspace.to_owned(),
        real_root: base_str.to_owned(),
        search_root: &real_root,
    };
    let verified_clean_generation =
        freshness.sync_if_indexed_verified(&search, &base, &checked.disk, policy);
    let fs = CancellableFs::new(&checked, &is_cancelled);
    let outcome = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, cache)
            .with_verified_clean_generation(verified_clean_generation),
        &args,
        &fs,
        &params.session_id,
        policy,
        cwd,
        &is_cancelled,
    );
    freshness.capture_if_stale_with_disk(&search, &base, &checked.disk, policy);
    let result = match outcome {
        Ok(done) => rendered(done),
        Err(Failure::Host(error)) if error.kind == FsErrorKind::Cancelled => {
            return Response::error(id, "cancelled", error.message);
        }
        Err(failure) => {
            let (code, text) = match failure {
                Failure::Refused(text) => ("invalid_argument", text),
                Failure::OutcomeUnknown(text) => ("internal", text),
                Failure::Host(error) => {
                    let code = match error.kind {
                        FsErrorKind::PolicyDenied | FsErrorKind::NotGranted => "permission_denied",
                        FsErrorKind::InvalidArgument => "invalid_argument",
                        FsErrorKind::Unreachable => "unavailable",
                        _ => "internal",
                    };
                    (code, error.message)
                }
            };
            let mut result = rendered(Done {
                blocks: vec![(text.clone(), Provenance::default()).into()],
                ..Done::text(text)
            });
            result.is_error = true;
            result.error_code = Some(code.into());
            result
        }
    };
    Response::success(id, json!(result))
}

/// The reply for an answer: everything in it that names a file comes from the blocks the text was rendered in.
fn rendered(done: Done) -> SearchResult {
    let mut paths = BTreeSet::new();
    let mut hits = Vec::new();
    let mut blocks = Vec::with_capacity(done.blocks.len());
    let mut start = 0;
    for block in done.blocks {
        let provenance = block.provenance;
        paths.extend(provenance.paths().map(str::to_owned));
        let hit = provenance.seed.map(|seed| HitSeed {
            path: seed.path,
            symbol: seed.symbol,
            line: seed.line,
            column: seed.column,
        });
        if hits.len() < MAX_HIT_SEEDS
            && let Some(hit) = &hit
        {
            hits.push(hit.clone());
        }
        let end = start + block.text.len();
        blocks.push(ProvenanceBlock {
            start,
            end,
            primary: provenance.primary.into_iter().collect(),
            via: provenance.via.into_iter().collect(),
            evidence: provenance.evidence.into_iter().collect(),
            metadata: provenance.metadata.into_iter().collect(),
            hit,
        });
        start = end;
    }
    debug_assert_eq!(start, done.text.len(), "the blocks are the text");
    SearchResult {
        provenance: SearchProvenance {
            version: PROVENANCE_VERSION,
            complete: start == done.text.len(),
            blocks,
        },
        text: done.text,
        truncated: done.truncated,
        is_error: false,
        error_code: None,
        referenced_paths: paths.into_iter().collect(),
        hits,
    }
}
