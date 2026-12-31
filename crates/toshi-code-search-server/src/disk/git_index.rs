//! Pure-Rust `.git/index` (v2/v3/v4) and worktree `gitdir`/`commondir` reader for zero-read stat digests and
//! cross-worktree shard lineage. Never acquires `.git/index.lock` or writes anything inside `.git/`.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io::Read;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use crate::workspace::parse_cache::{content_hash, content_hash_hex};
use crate::workspace::{ReadPolicy, check_read};

use crate::disk::code_search_prewarm::open_dir_nofollow;
use crate::disk::{OPEN_FILE, OPEN_FOLDER, open_at};

/// Maximum bytes read from a `.git` file or `commondir` pointer.
const MAX_POINTER_BYTES: u64 = 8 * 1024;
/// Maximum bytes read from `<commondir>/config` or `.gitattributes` when inspecting repo filters/format.
const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum bytes read from `<gitdir>/index`.
const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound on index entry count to guard against corrupt headers.
const MAX_INDEX_ENTRIES: usize = 2_000_000;
/// Maximum byte length of a single decoded path in `.git/index`.
const MAX_INDEX_PATH_BYTES: usize = 4 * 1024;
/// Maximum cumulative decoded path bytes retained from a single `.git/index` (guards v4 prefix bombs).
const MAX_TOTAL_DECODED_PATH_BYTES: usize = 64 * 1024 * 1024;

/// Resolved git directory paths and stable repository lineage id shared by all linked worktrees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitDirs {
    pub(crate) gitdir: PathBuf,
    pub(crate) commondir: PathBuf,
    /// `hex64(sha256(canonical(commondir)))`, identical across a repo's main checkout and every linked worktree.
    pub(crate) repo_id: String,
}

/// One stage-0 regular-file entry from `.git/index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitIndexEntry {
    pub(crate) ctime_s: u32,
    pub(crate) ctime_ns: u32,
    pub(crate) mtime_s: u32,
    pub(crate) mtime_ns: u32,
    pub(crate) dev: u32,
    pub(crate) ino: u32,
    pub(crate) file_size: u32,
    pub(crate) oid_hex: String,
}

/// Read-only snapshot of `.git/index` for stat-clean blob OID lookups with a strict racy-git fence.
#[derive(Debug)]
pub(crate) struct GitIndexSnapshot {
    pub(crate) repo_id: String,
    index_mtime: (i64, i64),
    entries: HashMap<String, GitIndexEntry>,
}

/// Resolve the stable repository lineage id for `workspace_root` (`hex64(sha256(canonical(commondir)))`), if it is
/// a git repository or linked worktree.
pub(crate) fn repo_id_for_workspace(workspace_root: &str) -> Option<String> {
    Some(resolve_git_dirs(Path::new(workspace_root))?.repo_id)
}

/// Resolve the nearest worktree on the same filesystem, never following Git metadata symlinks.
pub(crate) fn resolve_git_dirs(root: &Path) -> Option<GitDirs> {
    let real_root = std::fs::canonicalize(root).ok()?;
    Some(find_worktree(&real_root)?.0)
}

fn find_worktree(real_root: &Path) -> Option<(GitDirs, &Path)> {
    let mut device = None;
    for root in real_root.ancestors() {
        root.parent()?;
        let fd = open_dir_nofollow(root).ok()?;
        let dev = fstatat_nofollow(&fd, c".").ok()?.st_dev;
        if *device.get_or_insert(dev) != dev {
            return None;
        }
        match fstatat_nofollow(&fd, c".git") {
            Ok(st) => return Some((read_git_dirs(root, &fd, st.st_mode & libc::S_IFMT)?, root)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    None
}

fn read_git_dirs(root: &Path, root_fd: &OwnedFd, file_type: libc::mode_t) -> Option<GitDirs> {
    let gitdir = if file_type == libc::S_IFDIR {
        root.join(".git")
    } else if file_type == libc::S_IFREG {
        let text = read_regular_text(root_fd, ".git", MAX_POINTER_BYTES)?;
        let raw = parse_gitdir_pointer(&text)?;
        resolve_dir_pointer(root, raw)?
    } else {
        return None;
    };
    let gitdir_fd = open_git_dir(&gitdir)?;
    let linked = gitdir.parent()?.ends_with(".git/worktrees");
    if linked {
        let back = read_regular_text(&gitdir_fd, "gitdir", MAX_POINTER_BYTES)?;
        if pointer_path(&gitdir, &back)? != root.join(".git") {
            return None;
        }
    } else if !gitdir.starts_with(root)
        && !root
            .ancestors()
            .skip(1)
            .any(|p| gitdir.starts_with(p.join(".git/modules")))
    {
        return None;
    }
    let commondir = match fstatat_nofollow(&gitdir_fd, c"commondir") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !linked => gitdir.clone(),
        Ok(st) if (st.st_mode & libc::S_IFMT) == libc::S_IFREG => {
            let text = read_regular_text(&gitdir_fd, "commondir", MAX_POINTER_BYTES)?;
            let common = resolve_dir_pointer(&gitdir, &text)?;
            if linked {
                if common != gitdir.parent()?.parent()? {
                    return None;
                }
            } else if !common.starts_with(root) {
                return None;
            }
            open_git_dir(&common)?;
            common
        }
        _ => return None,
    };
    let repo_id = content_hash_hex(commondir.as_os_str().as_encoded_bytes());
    Some(GitDirs {
        gitdir,
        commondir,
        repo_id,
    })
}

impl GitIndexSnapshot {
    /// Load `<gitdir>/index` for `root` without taking any lock or writing to `.git/`.
    /// Returns `None` if not a git repo, if the index uses split-index (`link`), or on any parse/security refusal.
    #[cfg(test)]
    pub(crate) fn load(root: &Path) -> Option<Self> {
        Self::load_readable(root, None)
    }

    /// [`GitIndexSnapshot::load`] for a caller under `policy`: `None` where it refuses the index under any of its
    /// names, told before anything is opened, and no `.gitattributes` it refuses is read.
    pub(crate) fn load_readable(root: &Path, policy: Option<&ReadPolicy>) -> Option<Self> {
        let real_root = std::fs::canonicalize(root).ok()?;
        let (dirs, worktree) = find_worktree(&real_root)?;
        let subdir = real_root.strip_prefix(worktree).ok()?.to_str()?;
        // As the worktree names it, as its git folder does, and where it really is.
        let index = dirs.gitdir.join("index");
        let real_index = index.canonicalize().ok();
        for name in [Some(worktree.join(".git/index")), Some(index), real_index]
            .iter()
            .flatten()
        {
            check_read(policy, &name.to_string_lossy()).ok()?;
        }
        let gitdir_fd = open_dir_nofollow(&dirs.gitdir).ok()?;
        let commondir_fd = open_dir_nofollow(&dirs.commondir).ok()?;
        // Disable shared OID->SHA256 shortcut if smudge/CRLF/encoding filters are configured in repo/worktree.
        if has_working_tree_filters(&real_root, worktree, &gitdir_fd, &commondir_fd, policy) {
            return None;
        }
        let oid_len = detect_oid_len(&commondir_fd);
        let file = File::from(open_at(gitdir_fd.as_raw_fd(), OsStr::new("index"), OPEN_FILE).ok()?);
        let st = fstat_fd(&file)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return None;
        }
        let len = u64::try_from(st.st_size).ok()?;
        if len > MAX_INDEX_BYTES {
            return None;
        }
        let mut bytes = Vec::with_capacity(len as usize);
        file.take(MAX_INDEX_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX_INDEX_BYTES {
            return None;
        }
        let index_mtime = (st.st_mtime, st.st_mtime_nsec);
        let ParsedIndex {
            mut snapshot,
            nested_gitattributes,
        } = parse_index_bytes_with_attrs(&bytes, oid_len, dirs.repo_id, index_mtime)?;
        let subdir_prefix = (!subdir.is_empty()).then(|| format!("{subdir}/"));
        for rel in &nested_gitattributes {
            if let Some(prefix) = &subdir_prefix
                && !rel.starts_with(prefix.as_str())
            {
                continue;
            }
            if nested_gitattributes_has_filters(worktree, rel, policy) {
                return None;
            }
        }
        if let Some(prefix) = subdir_prefix {
            snapshot.entries = snapshot
                .entries
                .into_iter()
                .filter_map(|(path, entry)| Some((path.strip_prefix(&prefix)?.to_owned(), entry)))
                .collect();
        }
        Some(snapshot)
    }

    /// Look up the verified `(oid_hex, file_size)` for workspace-relative `rel` when `lstat` matches the full
    /// indexed stat identity (dev, ino, size, ctime, mtime) AND satisfies the strict racy-git fence.
    pub(crate) fn clean_oid(&self, rel: &str, lstat: &libc::stat) -> Option<(&str, u64)> {
        if (lstat.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return None;
        }
        let entry = self.entries.get(rel)?;
        let file_size = u64::try_from(lstat.st_size).ok()?;
        if file_size != u64::from(entry.file_size)
            || (lstat.st_dev as u32) != entry.dev
            || (lstat.st_ino as u32) != entry.ino
        {
            return None;
        }
        if (lstat.st_ctime as u32) != entry.ctime_s
            || (entry.ctime_ns != 0 && (lstat.st_ctime_nsec as u32) != entry.ctime_ns)
        {
            return None;
        }
        if (lstat.st_mtime as u32) != entry.mtime_s
            || (entry.mtime_ns != 0 && (lstat.st_mtime_nsec as u32) != entry.mtime_ns)
        {
            return None;
        }
        if (lstat.st_mtime, lstat.st_mtime_nsec) >= self.index_mtime {
            return None;
        }
        Some((entry.oid_hex.as_str(), file_size))
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

struct ParsedIndex {
    snapshot: GitIndexSnapshot,
    nested_gitattributes: Vec<String>,
}

/// Parse raw `.git/index` bytes (v2, v3, v4) with `oid_len` (20 for SHA-1, 32 for SHA-256).
#[cfg(test)]
pub(crate) fn parse_index_bytes(
    bytes: &[u8],
    oid_len: usize,
    repo_id: String,
    index_mtime: (i64, i64),
) -> Option<GitIndexSnapshot> {
    Some(parse_index_bytes_with_attrs(bytes, oid_len, repo_id, index_mtime)?.snapshot)
}

fn parse_index_bytes_with_attrs(
    bytes: &[u8],
    oid_len: usize,
    repo_id: String,
    index_mtime: (i64, i64),
) -> Option<ParsedIndex> {
    if (oid_len != 20 && oid_len != 32) || bytes.len() < 12 + oid_len || &bytes[0..4] != b"DIRC" {
        return None;
    }
    let version = read_be_u32(bytes, 4)?;
    if !matches!(version, 2..=4) {
        return None;
    }
    let count = read_be_u32(bytes, 8)? as usize;
    if count > MAX_INDEX_ENTRIES {
        return None;
    }
    let payload_end = bytes.len().checked_sub(oid_len)?;
    let (payload, checksum) = bytes.split_at(payload_end);
    let valid = match oid_len {
        20 => checksum == sha1_digest(&[], payload),
        32 => checksum == content_hash(payload),
        _ => false,
    };
    if !valid {
        return None;
    }
    let mut pos = 12usize;
    let mut entries = HashMap::with_capacity(count.min(4096));
    let mut dirty_paths = HashSet::new();
    let mut nested_gitattributes = HashSet::new();
    let mut prev_path = Vec::new();
    let mut total_decoded_bytes = 0usize;
    let fixed_len = 40 + oid_len + 2;

    for _ in 0..count {
        let entry_start = pos;
        if pos.checked_add(fixed_len)? > payload_end {
            return None;
        }
        let ctime_s = read_be_u32(bytes, pos)?;
        let ctime_ns = read_be_u32(bytes, pos + 4)?;
        let mtime_s = read_be_u32(bytes, pos + 8)?;
        let mtime_ns = read_be_u32(bytes, pos + 12)?;
        let dev = read_be_u32(bytes, pos + 16)?;
        let ino = read_be_u32(bytes, pos + 20)?;
        let mode = read_be_u32(bytes, pos + 24)?;
        let file_size = read_be_u32(bytes, pos + 36)?;
        let oid_slice = bytes.get(pos + 40..pos + 40 + oid_len)?;
        let flags = read_be_u16(bytes, pos + 40 + oid_len)?;
        pos += fixed_len;

        let stage = (flags >> 12) & 0x3;
        let extended = version >= 3 && (flags & 0x4000) != 0;
        let ext_flags = if extended {
            let val = read_be_u16(bytes, pos)?;
            pos += 2;
            val
        } else {
            0
        };
        let skip_worktree = (ext_flags & 0x4000) != 0;
        let intent_to_add = (ext_flags & 0x2000) != 0;

        let decoded = if version == 4 {
            let strip_len = read_git_varint(bytes, &mut pos, payload_end)?;
            let suffix = read_nul_bytes(bytes, &mut pos, payload_end)?;
            let prefix_len = prev_path.len().checked_sub(strip_len)?;
            let decoded_len = prefix_len.checked_add(suffix.len())?;
            if decoded_len > MAX_INDEX_PATH_BYTES {
                return None;
            }
            // Git compresses bytes, so the common prefix can end inside a UTF-8 code point.
            prev_path.truncate(prefix_len);
            prev_path.extend_from_slice(suffix);
            prev_path.as_slice()
        } else {
            let path_bytes = read_nul_bytes(bytes, &mut pos, payload_end)?;
            if path_bytes.len() > MAX_INDEX_PATH_BYTES {
                return None;
            }
            let rem = (pos - entry_start) % 8;
            if rem != 0 {
                pos = pos.checked_add(8 - rem)?;
            }
            if pos > payload_end {
                return None;
            }
            path_bytes
        };

        total_decoded_bytes = total_decoded_bytes.checked_add(decoded.len())?;
        if total_decoded_bytes > MAX_TOTAL_DECODED_PATH_BYTES {
            return None;
        }
        let is_nested_gitattributes = decoded.ends_with(b"/.gitattributes");
        let Ok(path) = std::str::from_utf8(decoded) else {
            if is_nested_gitattributes {
                return None;
            }
            continue;
        };
        if is_nested_gitattributes {
            nested_gitattributes.insert(path.to_owned());
        }

        if stage != 0 {
            dirty_paths.insert(path.to_owned());
            continue;
        }
        if skip_worktree || intent_to_add || (mode & 0o170000) != 0o100000 {
            continue;
        }
        entries.insert(
            path.to_owned(),
            GitIndexEntry {
                ctime_s,
                ctime_ns,
                mtime_s,
                mtime_ns,
                dev,
                ino,
                file_size,
                oid_hex: encode_hex(oid_slice),
            },
        );
    }

    for dirty in dirty_paths {
        entries.remove(&dirty);
    }

    // Scan trailing extensions: abort on split-index (`link`) so caller falls back to regular walk.
    while pos < payload_end {
        if pos.checked_add(8)? > payload_end {
            return None;
        }
        let sig = &bytes[pos..pos + 4];
        let ext_len = read_be_u32(bytes, pos + 4)? as usize;
        if sig == b"link" {
            return None;
        }
        pos = pos.checked_add(8)?.checked_add(ext_len)?;
        if pos > payload_end {
            return None;
        }
    }

    let mut nested_gitattributes: Vec<String> = nested_gitattributes.into_iter().collect();
    nested_gitattributes.sort();
    Some(ParsedIndex {
        snapshot: GitIndexSnapshot {
            repo_id,
            index_mtime,
            entries,
        },
        nested_gitattributes,
    })
}

/// Verify that raw working-tree `bytes` hash directly to the indexed Git blob `oid_hex` (`blob <len>\0<bytes>`),
/// ensuring smudged / CRLF-converted working-tree bytes are never published into the shared `(oid, size) -> sha256` map.
pub(crate) fn git_blob_oid_matches(bytes: &[u8], oid_hex: &str) -> bool {
    let header = format!("blob {}\0", bytes.len());
    match oid_hex.len() {
        40 => encode_hex(&sha1_digest(header.as_bytes(), bytes)) == oid_hex,
        64 => {
            let mut full = Vec::with_capacity(header.len() + bytes.len());
            full.extend_from_slice(header.as_bytes());
            full.extend_from_slice(bytes);
            content_hash_hex(&full) == oid_hex
        }
        _ => false,
    }
}

/// Pure-Rust FIPS 180-4 SHA-1 over `header || body` for Git blob OIDs and index checksums.
fn sha1_digest(header: &[u8], body: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let total_bits = ((header.len() as u64).wrapping_add(body.len() as u64)).wrapping_mul(8);
    let mut block = [0u8; 64];
    let mut fill = 0usize;
    let process = |b: &[u8; 64], h: &mut [u32; 5]| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e]) {
            *slot = slot.wrapping_add(delta);
        }
    };
    for chunk in [header, body] {
        let mut rest = chunk;
        while !rest.is_empty() {
            let take = (64 - fill).min(rest.len());
            block[fill..fill + take].copy_from_slice(&rest[..take]);
            fill += take;
            rest = &rest[take..];
            if fill == 64 {
                process(&block, &mut h);
                fill = 0;
            }
        }
    }
    block[fill] = 0x80;
    fill += 1;
    if fill > 56 {
        block[fill..64].fill(0);
        process(&block, &mut h);
        fill = 0;
    }
    block[fill..56].fill(0);
    block[56..64].copy_from_slice(&total_bits.to_be_bytes());
    process(&block, &mut h);
    let mut digest = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Detect whether the repo/worktree configures smudge filters, CRLF conversion, or working-tree encoding attributes
/// (in `config`, `config.worktree`, `info/attributes`, or root `.gitattributes`) that can make stat-clean bytes
/// differ from the raw Git blob. Fails closed when an attributes file exists but cannot be safely read.
fn has_working_tree_filters(
    root: &Path,
    worktree: &Path,
    gitdir_fd: &OwnedFd,
    commondir_fd: &OwnedFd,
    policy: Option<&ReadPolicy>,
) -> bool {
    let check_file =
        |dir: &OwnedFd, name: &str, pred: fn(&str) -> bool| match read_optional_regular_text(
            dir,
            name,
            MAX_CONFIG_BYTES,
        ) {
            Ok(Some(text)) => pred(&text),
            Ok(None) => false,
            Err(()) => true,
        };
    for dir in [commondir_fd, gitdir_fd] {
        if check_file(dir, "config", config_has_working_tree_filters)
            || check_file(dir, "config.worktree", config_has_working_tree_filters)
        {
            return true;
        }
        match open_at(dir.as_raw_fd(), OsStr::new("info"), OPEN_FOLDER) {
            Ok(info_fd) if check_file(&info_fd, "attributes", attrs_has_working_tree_filters) => {
                return true;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    for dir in root.ancestors() {
        // Refused, it isn't read and its filters can't be ruled out: digests then come from the files themselves.
        if check_read(policy, &dir.join(".gitattributes").to_string_lossy()).is_err() {
            return true;
        }
        let Ok(fd) = open_dir_nofollow(dir) else {
            return true;
        };
        if check_file(&fd, ".gitattributes", attrs_has_working_tree_filters) {
            return true;
        }
        if dir == worktree {
            return false;
        }
    }
    true
}

/// Inspect a tracked nested `.gitattributes` safely without following symlinks.
/// Fails closed (`true`) if the path is invalid, refused by policy, missing/unreadable/symlinked,
/// or configures working-tree filters.
fn nested_gitattributes_has_filters(
    worktree: &Path,
    rel: &str,
    policy: Option<&ReadPolicy>,
) -> bool {
    if rel.contains('\0')
        || !Path::new(rel)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return true;
    }
    let abs = worktree.join(rel);
    if check_read(policy, &abs.to_string_lossy()).is_err() {
        return true;
    }
    let Some(parent) = abs.parent() else {
        return true;
    };
    let Ok(dir_fd) = open_dir_nofollow(parent) else {
        return true;
    };
    match read_optional_regular_text(&dir_fd, ".gitattributes", MAX_CONFIG_BYTES) {
        Ok(Some(text)) => attrs_has_working_tree_filters(&text),
        Ok(None) | Err(()) => true,
    }
}

fn config_has_working_tree_filters(config_text: &str) -> bool {
    let mut section = String::new();
    for raw_line in config_text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = header.trim().to_ascii_lowercase();
            if section
                .strip_prefix("filter")
                .is_some_and(|rest| rest.starts_with([' ', '\t', '"']))
                || section == "include"
                || section
                    .strip_prefix("includeif")
                    .is_some_and(|rest| rest.starts_with([' ', '\t', '"']))
            {
                return true;
            }
            continue;
        }
        if section == "core"
            && let Some((k, v)) = line.split_once('=')
        {
            let (key, val) = (k.trim(), v.trim());
            if ((key.eq_ignore_ascii_case("autocrlf") || key.eq_ignore_ascii_case("safecrlf"))
                && !val.eq_ignore_ascii_case("false"))
                || ((key.eq_ignore_ascii_case("eol") || key.eq_ignore_ascii_case("attributesfile"))
                    && !val.is_empty())
            {
                return true;
            }
        }
    }
    false
}

fn attrs_has_working_tree_filters(attrs_text: &str) -> bool {
    attrs_text.lines().any(|raw| {
        let line = raw.trim();
        !line.is_empty()
            && !line.starts_with('#')
            && line.split_whitespace().skip(1).any(|attr| {
                let l = attr.to_ascii_lowercase();
                l.starts_with("filter=")
                    || l.starts_with("eol=")
                    || l.starts_with("working-tree-encoding=")
                    || l == "ident"
                    || l == "crlf"
                    || l == "text"
                    || (l.starts_with("text=") && l != "text=false")
            })
    })
}

/// Detect OID byte length (`32` for `extensions.objectformat = sha256`, else `20`) from `<commondir>/config`.
fn detect_oid_len(commondir_fd: &OwnedFd) -> usize {
    read_regular_text(commondir_fd, "config", MAX_CONFIG_BYTES)
        .map_or(20, |t| detect_oid_len_from_config(&t))
}

pub(crate) fn detect_oid_len_from_config(config_text: &str) -> usize {
    let mut in_extensions = false;
    for raw_line in config_text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_extensions = header.trim().eq_ignore_ascii_case("extensions");
            continue;
        }
        if in_extensions
            && let Some((key, val)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("objectformat")
        {
            return if val.trim().eq_ignore_ascii_case("sha256") {
                32
            } else {
                20
            };
        }
    }
    20
}

fn parse_gitdir_pointer(text: &str) -> Option<&str> {
    let rest = text.trim().strip_prefix("gitdir:")?.trim();
    (!rest.is_empty() && !rest.contains('\0')).then_some(rest)
}

fn resolve_dir_pointer(base: &Path, raw: &str) -> Option<PathBuf> {
    let path = pointer_path(base, raw)?;
    // Temporary worktrees may live below the system scratch directory, never in the directory itself.
    if ["/etc", "/proc", "/sys", "/dev", "/usr", "/root"]
        .iter()
        .any(|dir| path.starts_with(dir))
        || (path.starts_with("/var") && !path.starts_with("/var/tmp"))
        || path == Path::new("/var/tmp")
    {
        return None;
    }
    Some(path)
}

fn pointer_path(base: &Path, raw: &str) -> Option<PathBuf> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains(['\0', '\n', '\r']) {
        return None;
    }
    let mut path = PathBuf::new();
    for part in base.join(raw).components() {
        match part {
            Component::RootDir | Component::Normal(_) => path.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                // Reject symlinks even in components that would disappear during normalization.
                open_dir_nofollow(&path).ok()?;
                path = path.parent()?.to_owned();
            }
            _ => return None,
        }
    }
    path.parent()?;
    Some(path)
}

fn open_git_dir(path: &Path) -> Option<OwnedFd> {
    let fd = open_dir_nofollow(path).ok()?;
    let head = fstatat_nofollow(&fd, c"HEAD").ok()?;
    (head.st_mode & libc::S_IFMT == libc::S_IFREG).then_some(fd)
}

fn read_optional_regular_text(
    dir: &OwnedFd,
    name: &str,
    max_bytes: u64,
) -> Result<Option<String>, ()> {
    let fd = match open_at(dir.as_raw_fd(), OsStr::new(name), OPEN_FILE) {
        Ok(fd) => fd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let file = File::from(fd);
    let st = fstat_fd(&file).ok_or(())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || u64::try_from(st.st_size).map_err(|_| ())? > max_bytes
    {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > max_bytes {
        return Err(());
    }
    String::from_utf8(bytes).map(Some).map_err(|_| ())
}

fn read_regular_text(dir: &OwnedFd, name: &str, max_bytes: u64) -> Option<String> {
    read_optional_regular_text(dir, name, max_bytes)
        .ok()
        .flatten()
}

pub(super) fn fstatat_nofollow(dir: &OwnedFd, name: &CStr) -> std::io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` is an open directory fd, `name` is NUL-terminated, and `st` is valid out memory.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fstatat initialized the complete stat on success.
    Ok(unsafe { st.assume_init() })
}

fn fstat_fd(file: &File) -> Option<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `file` is an open fd and `st` is valid out memory.
    (unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) } == 0)
        .then(|| unsafe { st.assume_init() })
}

fn read_be_u16(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(off..off + 2)?.try_into().ok()?,
    ))
}
fn read_be_u32(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

/// Git's bijective offset-varint encoding used for v4 index prefix strip lengths.
fn read_git_varint(bytes: &[u8], pos: &mut usize, end: usize) -> Option<usize> {
    if *pos >= end {
        return None;
    }
    let mut c = *bytes.get(*pos)?;
    *pos += 1;
    let mut val = usize::from(c & 0x7f);
    while (c & 0x80) != 0 {
        if *pos >= end {
            return None;
        }
        c = *bytes.get(*pos)?;
        *pos += 1;
        val = val
            .checked_add(1)?
            .checked_shl(7)?
            .checked_add(usize::from(c & 0x7f))?;
    }
    Some(val)
}

fn read_nul_bytes<'a>(bytes: &'a [u8], pos: &mut usize, end: usize) -> Option<&'a [u8]> {
    let slice = bytes.get(*pos..end)?;
    let nul = slice.iter().position(|&b| b == 0)?;
    *pos += nul + 1;
    Some(&slice[..nul])
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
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
}
