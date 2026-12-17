//! In-memory TypeScript/JavaScript module path resolution from indexed `tsconfig.json`, `jsconfig.json`,
//! and workspace `package.json` documents (zero filesystem I/O, zero extra Cargo dependencies).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use serde_json::Value;

use super::super::overlay::BaseLayer;
use super::module::{hit_or_ts_ext, is_js_ts_path, join_norm, normalize_rel_path, parent, resolve_relative_ts};

/// Maximum byte size of a `tsconfig*.json`, `jsconfig*.json`, or `package.json` file parsed into [`TsPathIndex`].
pub(crate) const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_EXTENDS_DEPTH: usize = 8;
const MAX_EXPORT_DEPTH: usize = 16;

/// Outcome of resolving a JS/TS module specifier through indexed configs and files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TsResolveOutcome {
    /// Resolved to an admitted indexed file path.
    Resolved(String),
    /// A governing config (`tsconfig.json` with `paths` or invalid/cyclic config, relative path, `#imports`,
    /// or a workspace package's `"exports"`) definitively did not resolve this specifier.
    AuthoritativeMiss,
    /// No config governed this specifier (caller may fall back to heuristic matching).
    Unhandled,
}

/// Whether `path` is a primary JS/TS module config file (`tsconfig*.json`, `jsconfig*.json`, `package.json`).
#[cfg(test)]
pub(crate) fn is_ts_config_path(path: &str) -> bool {
    let name = basename(path);
    name == "package.json" || is_tsconfig_basename(name)
}

/// Whether `path` should be inspected for [`TsPathIndex`] updates: `tsconfig*`/`jsconfig*`, `package.json`,
/// or a repo `.json`/`.jsonc` outside `node_modules` that another tsconfig may target via relative `extends`.
pub(crate) fn is_ts_config_candidate(path: &str) -> bool {
    let name = basename(path);
    name == "package.json"
        || is_tsconfig_basename(name)
        || ((name.ends_with(".json") || name.ends_with(".jsonc")) && !has_node_modules_segment(path))
}

fn looks_like_tsconfig_json(text: &str) -> bool {
    text.contains("\"compilerOptions\"") || text.contains("\"extends\"")
}

fn is_tsconfig_basename(name: &str) -> bool {
    name == "tsconfig.json"
        || name == "jsconfig.json"
        || ((name.starts_with("tsconfig.") || name.starts_with("jsconfig."))
            && (name.ends_with(".json") || name.ends_with(".jsonc")))
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn has_node_modules_segment(path: &str) -> bool {
    path.split(['/', '\\']).any(|seg| seg == "node_modules")
}

fn within_dir(dir: &str, candidate: &str) -> bool {
    dir.is_empty() || candidate == dir || candidate.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

fn contains_parent_escape(s: &str) -> bool {
    s.starts_with('/') || s.split(['/', '\\']).any(|seg| seg == "..")
}

/// Copies a quoted JSON string literal starting at `bytes[*i] == b'"'` verbatim into `out`, advancing `*i`.
fn copy_json_string(bytes: &[u8], i: &mut usize, out: &mut Vec<u8>) {
    out.push(bytes[*i]);
    *i += 1;
    while *i < bytes.len() {
        let b = bytes[*i];
        out.push(b);
        *i += 1;
        if b == b'\\' && *i < bytes.len() { out.push(bytes[*i]); *i += 1; } else if b == b'"' { break; }
    }
}

/// Strips UTF-8 BOM, `//` and `/* ... */` comments, and trailing commas before `}` or `]` from JSONC text,
/// preserving string literals (including `/*`, `//`, and `\"` escapes inside strings).
pub(super) fn strip_jsonc(input: &str) -> String {
    let bytes = input.strip_prefix('\u{FEFF}').unwrap_or(input).as_bytes();
    let (mut clean, mut i) = (Vec::with_capacity(bytes.len()), 0);
    while i < bytes.len() {
        if bytes[i] == b'"' {
            copy_json_string(bytes, &mut i, &mut clean);
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' { clean.push(b'\n'); }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            clean.push(bytes[i]);
            i += 1;
        }
    }
    let (mut out, mut i) = (Vec::with_capacity(clean.len()), 0);
    while i < clean.len() {
        if clean[i] == b'"' {
            copy_json_string(&clean, &mut i, &mut out);
        } else if clean[i] == b',' && matches!(clean[i + 1..].iter().find(|b| !b.is_ascii_whitespace()), Some(b'}' | b']')) {
            i += 1;
        } else {
            out.push(clean[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ExtendsField { Single(String), Multiple(Vec<String>) }

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct TsConfigJson { extends: Option<ExtendsField>, compiler_options: CompilerOptionsJson }

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct CompilerOptionsJson { base_url: Option<String>, paths: Option<HashMap<String, Vec<String>>> }

#[derive(Debug, Clone)]
struct RawTsConfig {
    extends: Vec<String>,
    base_url: Option<String>,
    paths: Option<Vec<(String, Vec<String>)>>,
}

#[derive(Debug, Clone)]
enum ParsedTsConfig { Valid(RawTsConfig), Invalid }

#[derive(Debug, Clone, Default)]
struct ResolvedScope { base: Option<String>, has_paths: bool, rules: Vec<(String, Vec<String>, String)> }

fn parse_tsconfig_text(text: &str) -> ParsedTsConfig {
    if text.len() > MAX_CONFIG_BYTES { return ParsedTsConfig::Invalid; }
    let Ok(cfg) = serde_json::from_str::<TsConfigJson>(&strip_jsonc(text)) else { return ParsedTsConfig::Invalid };
    let extends = match cfg.extends {
        Some(ExtendsField::Single(s)) => vec![s],
        Some(ExtendsField::Multiple(v)) => v,
        None => Vec::new(),
    };
    let paths = cfg.compiler_options.paths.map(|map| {
        let mut entries: Vec<(String, Vec<String>)> = map.into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    });
    ParsedTsConfig::Valid(RawTsConfig { extends, base_url: cfg.compiler_options.base_url, paths })
}

#[derive(Debug, Clone)]
enum ExportTarget { Null, Path(String), Array(Vec<ExportTarget>), Conditions(Vec<(String, ExportTarget)>) }

#[derive(Debug, Clone, Default)]
struct PackageExports { exact: HashMap<String, ExportTarget>, wildcards: Vec<(String, String, ExportTarget)> }

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExportResolution { Matched(Vec<String>), Blocked, NoMatch }

#[derive(Debug, Clone)]
struct PackageManifest {
    name: String,
    dir: String,
    exports: Option<PackageExports>,
    imports: Option<PackageExports>,
    main: Option<String>,
    module: Option<String>,
}

fn parse_package_manifest(text: &str, dir: String) -> Option<PackageManifest> {
    if text.len() > MAX_CONFIG_BYTES { return None; }
    let root: Value = serde_json::from_str(text.strip_prefix('\u{FEFF}').unwrap_or(text)).ok()?;
    let obj = root.as_object()?;
    let str_field = |k: &str| obj.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
    let name = str_field("name").unwrap_or_default();
    let exports = obj.get("exports").filter(|v| !v.is_null()).map(parse_package_exports);
    let imports = obj.get("imports").and_then(Value::as_object).map(|map| {
        let mut out = PackageExports::default();
        for (k, v) in map.iter().filter(|(k, _)| k.starts_with('#')) {
            insert_subpath_entry(&mut out, k, parse_export_target(v, 0));
        }
        out
    });
    Some(PackageManifest { name, dir, exports, imports, main: str_field("main"), module: str_field("module") })
}

fn parse_package_exports(val: &Value) -> PackageExports {
    let mut out = PackageExports::default();
    match val {
        Value::Object(map) if map.keys().any(|k| k.starts_with('.')) => {
            for (k, v) in map.iter().filter(|(k, _)| k.starts_with('.')) {
                insert_subpath_entry(&mut out, k, parse_export_target(v, 0));
            }
        }
        Value::String(_) | Value::Array(_) | Value::Object(_) => {
            out.exact.insert(".".to_owned(), parse_export_target(val, 0));
        }
        _ => {}
    }
    out
}

fn insert_subpath_entry(out: &mut PackageExports, key: &str, target: ExportTarget) {
    if !key.contains('*') {
        out.exact.insert(key.to_owned(), target);
    } else if key.matches('*').count() == 1 && let Some((prefix, suffix)) = key.split_once('*') {
        out.wildcards.push((prefix.to_owned(), suffix.to_owned(), target));
    }
}

fn parse_export_target(val: &Value, depth: usize) -> ExportTarget {
    if depth >= MAX_EXPORT_DEPTH { return ExportTarget::Null; }
    match val {
        Value::Null => ExportTarget::Null,
        Value::String(s) if !s.is_empty() => ExportTarget::Path(s.clone()),
        Value::Array(arr) => ExportTarget::Array(arr.iter().map(|v| parse_export_target(v, depth + 1)).collect()),
        Value::Object(map) => ExportTarget::Conditions(map.iter().map(|(k, v)| (k.clone(), parse_export_target(v, depth + 1))).collect()),
        _ => ExportTarget::Null,
    }
}

fn match_wildcard<'a>(prefix: &str, suffix: &str, input: &'a str) -> Option<&'a str> {
    (input.len() >= prefix.len() + suffix.len() && input.starts_with(prefix) && input.ends_with(suffix))
        .then(|| &input[prefix.len()..input.len() - suffix.len()])
}

impl PackageExports {
    fn resolve_subpath(&self, subpath: &str) -> ExportResolution {
        let matched = self.exact.get(subpath).map(|t| (t, None)).or_else(|| {
            self.wildcards
                .iter()
                .filter_map(|(p, s, t)| match_wildcard(p, s, subpath).map(|m| ((p.len(), s.len()), t, m)))
                .max_by_key(|(rank, _, _)| *rank)
                .map(|(_, t, m)| (t, Some(m)))
        });
        let Some((target, mid)) = matched else { return ExportResolution::NoMatch };
        if mid.is_some_and(contains_parent_escape) { return ExportResolution::Blocked; }
        match eval_export_target(target, 0) {
            ExportResolution::Matched(mut targets) => {
                if let Some(m) = mid {
                    for t in &mut targets {
                        if t.contains('*') { *t = t.replace('*', m); }
                    }
                }
                ExportResolution::Matched(targets)
            }
            other => other,
        }
    }
}

fn push_unique_all(out: &mut Vec<String>, items: Vec<String>) {
    for t in items {
        if !out.contains(&t) { out.push(t); }
    }
}

fn eval_export_target(target: &ExportTarget, depth: usize) -> ExportResolution {
    if depth >= MAX_EXPORT_DEPTH { return ExportResolution::Blocked; }
    match target {
        ExportTarget::Null => ExportResolution::Blocked,
        ExportTarget::Path(p) => ExportResolution::Matched(vec![p.clone()]),
        ExportTarget::Array(items) => {
            let (mut out, mut saw_blocked) = (Vec::new(), false);
            for item in items {
                match eval_export_target(item, depth + 1) {
                    ExportResolution::Matched(ts) => push_unique_all(&mut out, ts),
                    ExportResolution::Blocked => saw_blocked = true,
                    ExportResolution::NoMatch => {}
                }
            }
            if !out.is_empty() { ExportResolution::Matched(out) }
            else if saw_blocked { ExportResolution::Blocked }
            else { ExportResolution::NoMatch }
        }
        ExportTarget::Conditions(entries) => {
            let mut out = Vec::new();
            for &cond in &["import", "module", "source", "default"] {
                if let Some((_, sub)) = entries.iter().find(|(k, _)| k == cond) {
                    match eval_export_target(sub, depth + 1) {
                        ExportResolution::Blocked if out.is_empty() => return ExportResolution::Blocked,
                        ExportResolution::Blocked => break,
                        ExportResolution::Matched(ts) => push_unique_all(&mut out, ts),
                        ExportResolution::NoMatch => {}
                    }
                }
            }
            if out.is_empty() {
                let mut saw_blocked = false;
                for (k, sub) in entries {
                    if matches!(k.as_str(), "import" | "module" | "source" | "default" | "require" | "types") {
                        continue;
                    }
                    match eval_export_target(sub, depth + 1) {
                        ExportResolution::Matched(ts) => push_unique_all(&mut out, ts),
                        ExportResolution::Blocked => saw_blocked = true,
                        ExportResolution::NoMatch => {}
                    }
                }
                if out.is_empty() && saw_blocked { return ExportResolution::Blocked; }
            }
            if let Some((_, sub)) = entries.iter().find(|(k, _)| k == "types")
                && let ExportResolution::Matched(ts) = eval_export_target(sub, depth + 1)
            {
                push_unique_all(&mut out, ts);
            }
            if out.is_empty() && let Some((_, sub)) = entries.iter().find(|(k, _)| k == "require") {
                return eval_export_target(sub, depth + 1);
            }
            if out.is_empty() { ExportResolution::NoMatch } else { ExportResolution::Matched(out) }
        }
    }
}

/// In-memory index of parsed `tsconfig*.json`, `jsconfig*.json`, and `package.json` documents for delta files.
#[derive(Debug, Default)]
pub(crate) struct TsPathIndex {
    tsconfigs: HashMap<String, ParsedTsConfig>,
    packages: HashMap<String, PackageManifest>,
}

impl TsPathIndex {
    /// Inserts or replaces a config file. `content = None` marks an oversized/unreadable tsconfig invalid
    /// (so it still shadows ancestor configs).
    pub(crate) fn upsert(&mut self, path: &str, content: Option<&str>) {
        let norm = normalize_rel_path(path);
        self.tsconfigs.remove(&norm);
        self.packages.remove(&norm);
        let name = basename(&norm);
        if name == "package.json" {
            if let Some(manifest) = content.and_then(|t| parse_package_manifest(t, parent(&norm).to_owned())) {
                self.packages.insert(norm, manifest);
            }
        } else if is_tsconfig_basename(name) {
            self.tsconfigs.insert(norm, content.map_or(ParsedTsConfig::Invalid, parse_tsconfig_text));
        } else if (name.ends_with(".json") || name.ends_with(".jsonc"))
            && !has_node_modules_segment(&norm)
            && let Some(text) = content
            && text.len() <= MAX_CONFIG_BYTES
            && looks_like_tsconfig_json(text)
            && let parsed @ ParsedTsConfig::Valid(_) = parse_tsconfig_text(text)
        {
            self.tsconfigs.insert(norm, parsed);
        }
    }

    pub(crate) fn remove(&mut self, path: &str) {
        let norm = normalize_rel_path(path);
        self.tsconfigs.remove(&norm);
        self.packages.remove(&norm);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tsconfigs.is_empty() && self.packages.is_empty()
    }

    #[allow(dead_code)]
    pub(crate) fn shrink_to_fit(&mut self) {
        self.tsconfigs.shrink_to_fit();
        self.packages.shrink_to_fit();
    }

    /// Resolves `spec` imported from `importer` against this delta-only index (used in unit tests).
    #[cfg(test)]
    pub(crate) fn resolve(&self, importer: &str, spec: &str, file_exists: impl Fn(&str) -> bool) -> Option<String> {
        match TsConfigSource::new(self, None).resolve(importer, spec, &|_| true, &file_exists) {
            TsResolveOutcome::Resolved(path) => Some(path),
            TsResolveOutcome::AuthoritativeMiss | TsResolveOutcome::Unhandled => None,
        }
    }
}

/// Unified read view over delta [`TsPathIndex`] and an optional sealed [`BaseLayer`].
#[derive(Clone, Copy)]
pub(super) struct TsConfigSource<'a> {
    delta: &'a TsPathIndex,
    base: Option<&'a BaseLayer>,
}

impl<'a> TsConfigSource<'a> {
    pub(super) fn new(delta: &'a TsPathIndex, base: Option<&'a BaseLayer>) -> Self {
        Self { delta, base }
    }

    fn base_doc_text(&self, rel: &str) -> Option<Option<Cow<'a, str>>> {
        let base = self.base?;
        let doc = base.lookup_live(rel)?;
        let raw_len = base.shard.doc(doc).map_or(usize::MAX, |d| d.raw_len);
        Some((raw_len <= MAX_CONFIG_BYTES).then(|| base.shard.content(doc)).flatten())
    }

    fn has_tsconfig(&self, rel: &str, allow_path: &impl Fn(&str) -> bool) -> bool {
        if !allow_path(rel) { return false; }
        if self.delta.tsconfigs.contains_key(rel) { return true; }
        let name = basename(rel);
        if is_tsconfig_basename(name) { return self.base.is_some_and(|b| b.lookup_live(rel).is_some()); }
        self.get_tsconfig(rel, allow_path).is_some()
    }

    fn get_tsconfig(&self, rel: &str, allow_path: &impl Fn(&str) -> bool) -> Option<Cow<'a, ParsedTsConfig>> {
        if !allow_path(rel) { return None; }
        if let Some(cfg) = self.delta.tsconfigs.get(rel) { return Some(Cow::Borrowed(cfg)); }
        let name = basename(rel);
        if is_tsconfig_basename(name) {
            return Some(Cow::Owned(self.base_doc_text(rel)?.map_or(ParsedTsConfig::Invalid, |t| parse_tsconfig_text(&t))));
        }
        if !(name.ends_with(".json") || name.ends_with(".jsonc")) || has_node_modules_segment(rel) { return None; }
        let text = self.base_doc_text(rel)??;
        if !looks_like_tsconfig_json(&text) { return None; }
        let parsed @ ParsedTsConfig::Valid(_) = parse_tsconfig_text(&text) else { return None };
        Some(Cow::Owned(parsed))
    }

    fn has_package_at(&self, rel: &str, allow_path: &impl Fn(&str) -> bool) -> bool {
        allow_path(rel) && (self.delta.packages.contains_key(rel) || self.base.is_some_and(|b| b.lookup_live(rel).is_some()))
    }

    fn get_package_at(&self, rel: &str, allow_path: &impl Fn(&str) -> bool) -> Option<Cow<'a, PackageManifest>> {
        if !allow_path(rel) { return None; }
        if let Some(pkg) = self.delta.packages.get(rel) { return Some(Cow::Borrowed(pkg)); }
        parse_package_manifest(&self.base_doc_text(rel)??, parent(rel).to_owned()).map(Cow::Owned)
    }

    fn packages_named(&self, pkg_name: &str, allow_path: &impl Fn(&str) -> bool) -> Vec<Cow<'a, PackageManifest>> {
        let mut out: Vec<Cow<'a, PackageManifest>> = self
            .delta
            .packages
            .iter()
            .filter(|(p, pkg)| !pkg.name.is_empty() && pkg.name == pkg_name && !has_node_modules_segment(p) && allow_path(p))
            .map(|(_, pkg)| Cow::Borrowed(pkg))
            .collect();
        if let Some(base) = self.base {
            for doc in base.live_ids() {
                let path = base.path(doc);
                if basename(path) != "package.json" || has_node_modules_segment(path) || !allow_path(path) { continue; }
                if base.shard.doc(doc).is_none_or(|d| d.raw_len > MAX_CONFIG_BYTES) { continue; }
                let Some(text) = base.shard.content(doc) else { continue };
                if text.contains(pkg_name)
                    && let Some(pkg) = parse_package_manifest(&text, parent(path).to_owned())
                    && pkg.name == pkg_name
                {
                    out.push(Cow::Owned(pkg));
                }
            }
        }
        out
    }

    pub(super) fn resolve(&self, importer: &str, spec: &str, allow_path: &impl Fn(&str) -> bool, file_exists: &impl Fn(&str) -> bool) -> TsResolveOutcome {
        let importer = normalize_rel_path(importer);
        if !is_js_ts_path(&importer) || spec.is_empty() || spec.contains("://") { return TsResolveOutcome::Unhandled; }
        if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
            return resolve_relative_ts(&importer, spec, file_exists).map_or(TsResolveOutcome::AuthoritativeMiss, TsResolveOutcome::Resolved);
        }
        if spec.starts_with('/') || (self.delta.is_empty() && self.base.is_none()) { return TsResolveOutcome::Unhandled; }
        let mut tsconfig_governs = false;
        if let Some(nearest) = self.nearest_tsconfig(&importer, allow_path) {
            let mut visiting = HashSet::new();
            match self.load_scope(&nearest, 0, &mut visiting, allow_path) {
                Some(scope) => {
                    if let Some(hit) = match_tsconfig_paths(&scope, spec, file_exists) { return TsResolveOutcome::Resolved(hit); }
                    if !spec.starts_with('#')
                        && let Some(hit) = scope.base.as_deref().and_then(|b| join_norm(b, spec)).and_then(|j| hit_or_ts_ext(&j, file_exists))
                    {
                        return TsResolveOutcome::Resolved(hit);
                    }
                    tsconfig_governs = scope.has_paths;
                }
                None => tsconfig_governs = true,
            }
        }
        if spec.starts_with('#') { return self.resolve_hash_import(&importer, spec, allow_path, file_exists); }
        if let Some(outcome) = self.resolve_workspace_package(&importer, spec, allow_path, file_exists) { return outcome; }
        if tsconfig_governs { TsResolveOutcome::AuthoritativeMiss } else { TsResolveOutcome::Unhandled }
    }

    fn nearest_tsconfig(&self, importer: &str, allow_path: &impl Fn(&str) -> bool) -> Option<String> {
        let mut dir = parent(importer);
        loop {
            for name in ["tsconfig.json", "jsconfig.json"] {
                let rel = if dir.is_empty() { name.to_owned() } else { format!("{dir}/{name}") };
                if self.has_tsconfig(&rel, allow_path) { return Some(rel); }
            }
            if dir.is_empty() { return None; }
            dir = parent(dir);
        }
    }

    fn load_scope(&self, rel: &str, depth: usize, visiting: &mut HashSet<String>, allow_path: &impl Fn(&str) -> bool) -> Option<ResolvedScope> {
        if depth >= MAX_EXTENDS_DEPTH || !visiting.insert(rel.to_owned()) { return None; }
        let out = self.load_scope_inner(rel, depth, visiting, allow_path);
        visiting.remove(rel);
        out
    }

    fn load_scope_inner(&self, rel: &str, depth: usize, visiting: &mut HashSet<String>, allow_path: &impl Fn(&str) -> bool) -> Option<ResolvedScope> {
        let ParsedTsConfig::Valid(cfg) = self.get_tsconfig(rel, allow_path)?.into_owned() else { return None };
        let here = parent(rel);
        let mut scope = ResolvedScope::default();
        for ext in cfg.extends.iter().filter(|e| e.starts_with('.')) {
            let Some(target) = self.resolve_extends_target(here, ext, visiting, allow_path) else { continue };
            let parent_scope = self.load_scope(&target, depth + 1, visiting, allow_path)?;
            if parent_scope.base.is_some() { scope.base = parent_scope.base; }
            if parent_scope.has_paths {
                scope.has_paths = true;
                scope.rules = parent_scope.rules;
            }
        }
        if let Some(base_url) = cfg.base_url.as_deref() { scope.base = Some(join_norm(here, base_url)?); }
        if let Some(paths) = cfg.paths {
            scope.has_paths = true;
            scope.rules = paths.into_iter().map(|(pat, targets)| (pat, targets, here.to_owned())).collect();
        }
        Some(scope)
    }

    fn resolve_extends_target(&self, here: &str, ext: &str, visiting: &HashSet<String>, allow_path: &impl Fn(&str) -> bool) -> Option<String> {
        let norm = join_norm(here, ext)?;
        let candidates = if norm.ends_with(".json") || norm.ends_with(".jsonc") {
            vec![norm]
        } else {
            vec![format!("{norm}.json"), format!("{norm}.jsonc"), format!("{norm}/tsconfig.json"), norm]
        };
        candidates.into_iter().find(|c| visiting.contains(c) || self.has_tsconfig(c, allow_path))
    }

    fn resolve_hash_import(&self, importer: &str, spec: &str, allow_path: &impl Fn(&str) -> bool, file_exists: &impl Fn(&str) -> bool) -> TsResolveOutcome {
        let mut dir = parent(importer);
        loop {
            let rel = if dir.is_empty() { "package.json".to_owned() } else { format!("{dir}/package.json") };
            if self.has_package_at(&rel, allow_path) {
                if let Some(pkg) = self.get_package_at(&rel, allow_path)
                    && let Some(imports) = &pkg.imports
                    && let ExportResolution::Matched(targets) = imports.resolve_subpath(spec)
                {
                    for target in targets {
                        if target.starts_with('.') {
                            if let Some(hit) = try_pkg_target(&pkg.dir, &target, file_exists) { return TsResolveOutcome::Resolved(hit); }
                        } else if let Some(TsResolveOutcome::Resolved(hit)) = self.resolve_workspace_package(importer, &target, allow_path, file_exists) {
                            return TsResolveOutcome::Resolved(hit);
                        }
                    }
                }
                return TsResolveOutcome::AuthoritativeMiss;
            }
            if dir.is_empty() { return TsResolveOutcome::AuthoritativeMiss; }
            dir = parent(dir);
        }
    }

    fn resolve_workspace_package(&self, importer: &str, spec: &str, allow_path: &impl Fn(&str) -> bool, file_exists: &impl Fn(&str) -> bool) -> Option<TsResolveOutcome> {
        let (pkg_name, subpath) = split_package_spec(spec)?;
        let mut pkgs = self.packages_named(pkg_name, allow_path);
        if pkgs.is_empty() { return None; }
        let imp_dir = parent(importer);
        pkgs.sort_by(|a, b| common_dir_depth(imp_dir, &b.dir).cmp(&common_dir_depth(imp_dir, &a.dir)).then_with(|| a.dir.cmp(&b.dir)));
        let pkg = &pkgs[0];
        if let Some(exports) = &pkg.exports {
            if let ExportResolution::Matched(targets) = exports.resolve_subpath(&subpath)
                && let Some(hit) = targets.iter().filter(|t| t.starts_with('.')).find_map(|t| try_pkg_target(&pkg.dir, t, file_exists))
            {
                return Some(TsResolveOutcome::Resolved(hit));
            }
            return Some(TsResolveOutcome::AuthoritativeMiss);
        }
        let hit = if subpath == "." {
            pkg.module.as_deref().into_iter().chain(pkg.main.as_deref()).chain(["index", "src/index"]).find_map(|seg| try_pkg_target(&pkg.dir, seg, file_exists))
        } else {
            try_pkg_target(&pkg.dir, &subpath, file_exists)
        };
        Some(hit.map_or(TsResolveOutcome::AuthoritativeMiss, TsResolveOutcome::Resolved))
    }
}

fn try_pkg_target(dir: &str, rel: &str, file_exists: &impl Fn(&str) -> bool) -> Option<String> {
    let joined = join_norm(dir, rel)?;
    within_dir(dir, &joined).then(|| hit_or_ts_ext(&joined, file_exists)).flatten()
}

fn match_tsconfig_paths(scope: &ResolvedScope, spec: &str, file_exists: &impl Fn(&str) -> bool) -> Option<String> {
    if let Some((_, targets, decl_dir)) = scope.rules.iter().find(|(pat, _, _)| pat == spec && !pat.contains('*')) {
        return try_path_targets(scope.base.as_deref().unwrap_or(decl_dir), targets, None, file_exists);
    }
    let (_, targets, decl_dir, mid) = scope
        .rules
        .iter()
        .filter(|(pat, _, _)| pat.matches('*').count() == 1)
        .filter_map(|(pat, targets, decl_dir)| {
            let (p, s) = pat.split_once('*')?;
            let mid = match_wildcard(p, s, spec)?;
            Some(((p.len(), s.len()), targets.as_slice(), decl_dir.as_str(), mid))
        })
        .max_by_key(|(rank, ..)| *rank)?;
    try_path_targets(scope.base.as_deref().unwrap_or(decl_dir), targets, Some(mid), file_exists)
}

fn try_path_targets(base_dir: &str, targets: &[String], mid: Option<&str>, file_exists: &impl Fn(&str) -> bool) -> Option<String> {
    targets.iter().find_map(|target| {
        let expanded = match mid {
            Some(m) if target.contains('*') => Cow::Owned(target.replace('*', m)),
            _ => Cow::Borrowed(target.as_str()),
        };
        join_norm(base_dir, &expanded).and_then(|j| hit_or_ts_ext(&j, file_exists))
    })
}

fn split_package_spec(spec: &str) -> Option<(&str, String)> {
    if spec.starts_with('@') {
        let mut parts = spec.splitn(3, '/');
        let (scope, pkg) = (parts.next()?, parts.next().filter(|s| !s.is_empty())?);
        let pkg_name = &spec[..scope.len() + 1 + pkg.len()];
        let subpath = parts.next().filter(|r| !r.is_empty()).map_or_else(|| ".".to_owned(), |r| format!("./{r}"));
        Some((pkg_name, subpath))
    } else {
        match spec.split_once('/') {
            Some((pkg, rest)) if !pkg.is_empty() && !rest.is_empty() => Some((pkg, format!("./{rest}"))),
            Some((pkg, _)) if !pkg.is_empty() => Some((pkg, ".".to_owned())),
            None if !spec.is_empty() => Some((spec, ".".to_owned())),
            _ => None,
        }
    }
}

fn common_dir_depth(a: &str, b: &str) -> usize {
    a.split('/').filter(|s| !s.is_empty()).zip(b.split('/').filter(|s| !s.is_empty())).take_while(|(x, y)| x == y).count()
}
