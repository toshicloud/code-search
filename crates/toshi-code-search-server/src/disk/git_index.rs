//! Pure-Rust `.git/index` (v2/v3/v4) and worktree `gitdir`/`commondir` reader for zero-read stat digests and
//! cross-worktree shard lineage. Never acquires `.git/index.lock` or writes anything inside `.git/`.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io::Read;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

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
    nested_gitattributes: Vec<String>,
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

mod snapshot;
pub(super) use snapshot::clear_snapshot_cache;

impl GitIndexSnapshot {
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

/// Parse raw `.git/index` bytes (v2, v3, v4) with `oid_len` (20 for SHA-1, 32 for SHA-256).
pub(crate) fn parse_index_bytes(
    bytes: &[u8],
    oid_len: usize,
    repo_id: String,
    index_mtime: (i64, i64),
) -> Option<GitIndexSnapshot> {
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
    Some(GitIndexSnapshot {
        repo_id,
        index_mtime,
        entries,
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
mod tests;
