//! Read rule compilation and APFS aliases.
use crate::glob::path_matches;
use std::collections::HashSet;
use toshi_code_search::sha256::sha256_bytes;

/// Lowercase APFS firmlink prefix for `/System/Volumes/Data`.
pub const DATA_PREFIX: &str = "/system/volumes/data";
/// Exact-case APFS firmlink prefix for `/System/Volumes/Data`.
pub const DATA_PREFIX_EXACT: &str = "/System/Volumes/Data";

/// Case/normalization strategy for sandbox path rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MatchMode {
    /// Exact byte-for-byte path matching (Linux and case-sensitive filesystems).
    Exact,
    /// Case-insensitive, NFD-normalized, firmlink-aware matching for macOS APFS denies.
    Apfs,
}

impl MatchMode {
    #[must_use]
    pub const fn platform() -> Self {
        if cfg!(target_os = "macos") {
            Self::Apfs
        } else {
            Self::Exact
        }
    }
}

pub fn strip_data_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    match path.strip_prefix(prefix)? {
        "" => Some("/"),
        rest => rest.starts_with('/').then_some(rest),
    }
}

/// needs just one case; preserve the order of marks of equal class.
#[must_use]
pub fn apfs_fold_raw(path: &str) -> String {
    let mut chars = Vec::with_capacity(path.len());
    for c in path.chars() {
        match c {
            '\u{ad}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}' => {}
            '/' if chars.last() == Some(&'/') => {}
            'ß' | 'ẞ' => chars.extend(['s', 's']),
            'ς' => chars.push('σ'),
            'İ' => chars.extend(['i', '\u{307}']),
            _ => {
                for lower in c.to_lowercase() {
                    decompose(lower, &mut chars);
                }
            }
        }
    }
    for run in chars.chunk_by_mut(|_, next| combining_class(*next) != 0) {
        run.sort_by_key(|c| combining_class(*c));
    }
    chars.into_iter().collect()
}

fn decompose(c: char, out: &mut Vec<char>) {
    if ('가'..='힣').contains(&c) {
        let index = c as u32 - 0xac00;
        out.push(char::from_u32(0x1100 + index / (21 * 28)).unwrap());
        out.push(char::from_u32(0x1161 + index / 28 % 21).unwrap());
        if !index.is_multiple_of(28) {
            out.push(char::from_u32(0x11a7 + index % 28).unwrap());
        }
        return;
    }
    const ACCENTS: &[(&str, &str, char)] = &[
        ("àèìòù", "aeiou", '\u{300}'),
        ("áéíóúýćĺńŕśź", "aeiouyclnrsz", '\u{301}'),
        ("âêîôûĉĝĥĵŝŵŷ", "aeioucghjswy", '\u{302}'),
        ("ãñõĩũ", "anoiu", '\u{303}'),
        ("āēīōū", "aeiou", '\u{304}'),
        ("ăĕğĭŏŭ", "aegiou", '\u{306}'),
        ("ċėġż", "cegz", '\u{307}'),
        ("äëïöüÿ", "aeiouy", '\u{308}'),
        ("åů", "au", '\u{30a}'),
        ("őű", "ou", '\u{30b}'),
        ("čďěľňřšťž", "cdelnrstz", '\u{30c}'),
        ("ạẹịọụỵ", "aeiouy", '\u{323}'),
        ("çģķļņŗşţ", "cgklnrst", '\u{327}'),
        ("ąęįų", "aeiu", '\u{328}'),
    ];
    if matches!(c, 'à'..='ſ' | 'ạ'..='ỵ') {
        for &(letters, bases, mark) in ACCENTS {
            if let Some((_, base)) = letters
                .chars()
                .zip(bases.chars())
                .find(|&(letter, _)| letter == c)
            {
                out.extend([base, mark]);
                return;
            }
        }
    }
    match c {
        '\u{340}' => out.push('\u{300}'),
        '\u{341}' => out.push('\u{301}'),
        '\u{343}' => out.push('\u{313}'),
        '\u{344}' => out.extend(['\u{308}', '\u{301}']),
        _ => out.push(c),
    }
}

/// Canonical combining classes in the Combining Diacritical Marks block.
fn combining_class(c: char) -> u8 {
    if !('\u{300}'..='\u{36f}').contains(&c) {
        return 0;
    }
    match c as u32 {
        0x334..=0x338 => 1,
        0x321 | 0x322 | 0x327 | 0x328 => 202,
        0x31b => 216,
        0x316..=0x319
        | 0x31c..=0x320
        | 0x323..=0x326
        | 0x329..=0x333
        | 0x339..=0x33c
        | 0x347..=0x349
        | 0x34d
        | 0x34e
        | 0x353..=0x356
        | 0x359
        | 0x35a => 220,
        0x315 | 0x31a | 0x358 => 232,
        0x35c | 0x35f | 0x362 => 233,
        0x35d | 0x35e | 0x360 | 0x361 => 234,
        0x345 => 240,
        0x34f => 0,
        _ => 230,
    }
}

/// Compiled rootless lexical path list backed by [`path_matches`] and an exact folder set.
#[derive(Clone, Debug, Default)]
pub struct LexicalList {
    root: bool,
    folders: HashSet<String>,
    globs: Vec<(String, Option<String>)>,
}

impl LexicalList {
    #[must_use]
    pub fn new(entries: &[String]) -> Self {
        let mut compiled = Self::default();
        for raw in entries {
            compiled.push(raw);
        }
        compiled
    }

    fn push(&mut self, raw: &str) {
        let entry = raw.trim();
        if entry.is_empty() {
            return;
        }
        let base = entry.trim_end_matches('/');
        if base.is_empty() {
            self.root = true;
        } else {
            self.folders.insert(base.to_owned());
        }
        if !entry.contains('*') {
            return;
        }
        let mut stem = base;
        while let Some(shorter) = stem.strip_suffix("/**") {
            stem = shorter;
        }
        if !stem.contains('*') && !stem.is_empty() {
            self.folders.insert(stem.to_owned());
            return;
        }
        let below = (!entry.ends_with("/**")).then(|| format!("{base}/**"));
        self.globs.push((entry.to_owned(), below));
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.root && self.folders.is_empty() && self.globs.is_empty()
    }

    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        if self.root && path.starts_with('/') {
            return true;
        }
        let folder = |at: usize| self.folders.contains(&path[..at]);
        if folder(path.len()) || path.match_indices('/').any(|(at, _)| folder(at)) {
            return true;
        }
        self.globs.iter().any(|(entry, below)| {
            path_matches(entry, path) || below.as_deref().is_some_and(|pat| path_matches(pat, path))
        })
    }
}

/// Compiled rootless lexical deny list with optional APFS folded mirror.
#[derive(Clone, Debug)]
pub struct LexicalDenies {
    exact: LexicalList,
    apfs: Option<LexicalList>,
}

impl LexicalDenies {
    #[must_use]
    pub fn new(entries: &[String], mode: MatchMode) -> Self {
        let exact = LexicalList::new(entries);
        let apfs = (mode == MatchMode::Apfs).then(|| {
            let mut folded = LexicalList::default();
            for entry in entries.iter().map(|r| r.trim()).filter(|s| !s.is_empty()) {
                let raw = apfs_fold_raw(entry);
                folded.push(&raw);
                if let Some(alias) = strip_data_prefix(&raw, DATA_PREFIX) {
                    folded.push(alias);
                }
            }
            folded
        });
        Self { exact, apfs }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
    }
    #[must_use]
    pub fn has_apfs(&self) -> bool {
        self.apfs.is_some()
    }

    #[must_use]
    pub fn covers(&self, folded_path: &str) -> bool {
        self.exact.covers(folded_path)
            || self.apfs.as_ref().is_some_and(|folded| {
                let raw = apfs_fold_raw(folded_path);
                folded.covers(&raw)
                    || strip_data_prefix(&raw, DATA_PREFIX)
                        .is_some_and(|alias| folded.covers(alias))
            })
    }
}

/// Pure rootless lexical read policy (`read_denies` less exact `read_exceptions`) with APFS support.
#[derive(Clone, Debug)]
pub struct LexicalReadPolicy {
    denies: LexicalDenies,
    exceptions: LexicalList,
}

impl LexicalReadPolicy {
    #[must_use]
    pub fn new(read_denies: &[String], read_exceptions: &[String], mode: MatchMode) -> Self {
        Self {
            denies: LexicalDenies::new(read_denies, mode),
            exceptions: LexicalList::new(read_exceptions),
        }
    }

    #[must_use]
    pub fn denies(&self, folded_path: &str) -> bool {
        if self.denies.is_empty() {
            return false;
        }
        self.denies.covers(folded_path) && !self.exempt(folded_path)
    }

    fn exempt(&self, folded_path: &str) -> bool {
        self.exceptions.covers(folded_path)
            || (self.denies.has_apfs()
                && strip_data_prefix(folded_path, DATA_PREFIX_EXACT)
                    .is_some_and(|alias| self.exceptions.covers(alias)))
    }
}

/// SHA-256 of a policy's read lists (`read_denies`, `read_exceptions`), length-delimited.
#[must_use]
pub fn read_lists_digest(read_denies: &[String], read_exceptions: &[String]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for list in [read_denies, read_exceptions] {
        bytes.extend_from_slice(&(list.len() as u64).to_le_bytes());
        for entry in list {
            bytes.extend_from_slice(&(entry.len() as u64).to_le_bytes());
            bytes.extend_from_slice(entry.as_bytes());
        }
    }
    sha256_bytes(&bytes)
}
