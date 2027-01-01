//! Module-path matching and import resolution, the pure string logic the graph scores edges with.

use std::borrow::Cow;

use super::super::ast::{ImportEntry, last_segment};

pub(super) const TS_EXTENSIONS: &[&str] = &["ts", "tsx", "mts", "cts", "d.ts", "js", "jsx", "mjs", "cjs"];

/// Whether `path` has a TypeScript or JavaScript source extension.
pub(crate) fn is_js_ts_path(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let Some((_, ext)) = name.rsplit_once('.') else { return false };
    matches!(ext.to_ascii_lowercase().as_str(), "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs")
}

/// Normalizes a repo-relative path to forward slashes without leading `./` or `/`.
pub(super) fn normalize_rel_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut s = replaced.as_str();
    while let Some(rest) = s.strip_prefix("./").or_else(|| s.strip_prefix('/')) {
        s = rest;
    }
    s.to_owned()
}

/// Joins `rel` onto `base_dir`, collapsing `.` and `..`. Returns `None` if `..` climbs above the repo root.
pub(super) fn join_norm(base_dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = base_dir.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect();
    for seg in rel.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    Some(parts.join("/"))
}

/// Strips an emitted JS extension (`.js`, `.jsx`, `.mjs`, `.cjs`) and returns the stem plus preferred TS extensions.
pub(super) fn strip_js_emit_ext(path: &str) -> Option<(&str, &'static [&'static str])> {
    if let Some(base) = path.strip_suffix(".js") {
        Some((base, &["ts", "tsx", "mts", "cts", "d.ts"]))
    } else if let Some(base) = path.strip_suffix(".jsx") {
        Some((base, &["tsx", "ts", "d.ts"]))
    } else if let Some(base) = path.strip_suffix(".mjs") {
        Some((base, &["mts", "ts", "d.ts"]))
    } else if let Some(base) = path.strip_suffix(".cjs") {
        Some((base, &["cts", "ts", "d.ts"]))
    } else {
        None
    }
}

/// Resolves a normalized path stem against `file_exists`, handling `.js`/`.jsx`/`.mjs`/`.cjs` -> `.ts*`
/// remapping and directory `index.*` probing.
pub(super) fn hit_or_ts_ext(stem: &str, file_exists: &impl Fn(&str) -> bool) -> Option<String> {
    if stem.is_empty() {
        return None;
    }
    if file_exists(stem) {
        return Some(stem.to_owned());
    }
    if let Some((base, exts)) = strip_js_emit_ext(stem) {
        return exts.iter().map(|ext| format!("{base}.{ext}")).find(|p| file_exists(p));
    }
    TS_EXTENSIONS
        .iter()
        .map(|ext| format!("{stem}.{ext}"))
        .chain(TS_EXTENSIONS.iter().map(|ext| format!("{stem}/index.{ext}")))
        .find(|p| file_exists(p))
}

/// Resolves a relative JS/TS specifier (`./...`, `../...`, `.`, `..`) from `importer` against `file_exists`.
pub(super) fn resolve_relative_ts(importer: &str, spec: &str, file_exists: &impl Fn(&str) -> bool) -> Option<String> {
    let joined = join_norm(parent(importer), spec)?;
    if joined.is_empty() && (spec == "." || spec == "./") {
        return TS_EXTENSIONS.iter().map(|ext| format!("index.{ext}")).find(|p| file_exists(p));
    }
    hit_or_ts_ext(&joined, file_exists)
}

/// Outcome of checking whether an import specifier reaches a target file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ModuleEvidence {
    /// Specifier matches the target file directly, via `tsconfig`/`package.json`, or via barrel re-exports.
    Matched,
    /// Specifier definitively points elsewhere (relative path, resolved config/package target, or non-matching
    /// JS/TS namespace) and does not reach the target file through any barrel chain.
    DefiniteMismatch,
    /// Specifier does not appear to match the target file, soft penalty.
    Mismatch,
    /// Inconclusive (e.g. a Rust crate-root import that may re-export any file in the crate).
    Neutral,
}

/// One import as the resolver reads it, borrowed from an [`ImportEntry`] or from the compact store.
#[derive(Debug, Clone, Copy)]
pub(super) struct ImportView<'a> {
    pub(super) local: &'a str,
    pub(super) imported: &'a str,
    pub(super) module: &'a str,
}

impl<'a> ImportView<'a> {
    pub(super) fn from_entry(e: &'a ImportEntry) -> Self {
        Self { local: &e.local_name, imported: &e.imported_name, module: &e.module_path }
    }

    pub(super) fn from_arena(arena: &'a super::super::ast_arena::CompactAstAnalysis, e: &super::super::ast_arena::ArenaImport) -> Self {
        Self {
            local: arena.str(e.local_name),
            imported: arena.str(e.imported_name),
            module: arena.str(e.module_path),
        }
    }
}

/// A reference as indexed: the names it is filed under, the module an import ties it to and its import-resolved
/// receiver.
pub(super) struct Resolved<'a> {
    pub(super) names: Vec<&'a str>,
    pub(super) module: Option<Cow<'a, str>>,
    pub(super) receiver: Option<&'a str>,
}

/// Resolves a reference to `target` (called on `receiver`) through the file's `imports`.
pub(super) fn resolve_ref_in<'a>(
    target: &'a str,
    receiver: Option<&'a str>,
    imports: &[ImportView<'a>],
) -> Resolved<'a> {
    let mut names = vec![target];
    let mut module: Option<Cow<'a, str>> = None;
    if receiver.is_none()
        && let Some(imp) = imports.iter().find(|i| i.local == target)
    {
        module = Some(Cow::Borrowed(imp.module));
        let imported = last_segment(imp.imported);
        if is_plain_name(imported) && imported != target {
            names.push(imported);
        }
    }
    let receiver = receiver.map(|r| match imports.iter().find(|i| i.local == r) {
        Some(imp) => {
            let imported = last_segment(imp.imported);
            module.get_or_insert_with(|| receiver_module(imp.module, imported));
            if is_plain_name(imported) { imported } else { r }
        }
        None => r,
    });
    Resolved { names, module, receiver }
}

/// `module::imported` where the receiver is an imported Rust submodule (`use a::b::call_eval;`), else `module`.
fn receiver_module<'a>(module: &'a str, imported: &str) -> Cow<'a, str> {
    let submodule = module.contains("::") && is_plain_name(imported) && !starts_upper(imported);
    if submodule && last_segment(module) != imported {
        Cow::Owned(format!("{module}::{imported}"))
    } else {
        Cow::Borrowed(module)
    }
}
pub(super) fn is_plain_name(name: &str) -> bool {
    !name.is_empty() && name != "*" && name != "default" && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

pub(super) fn starts_upper(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

pub(super) fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

pub(super) fn unquoted(module: &str) -> &str {
    module.trim().trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>'))
}

/// Whether `module` is a path relative to the importing file's folder: `./parser`, `../parser`, `.`, or `..`.
pub(super) fn is_relative_module(module: &str) -> bool {
    let module = unquoted(module);
    module.starts_with("./") || module.starts_with("../") || module == "." || module == ".."
}

/// What the import of `module` says about `target_path`: for or against it, or `None` for a Rust crate-root import of
/// the target's own crate, which may re-export any of its files.
pub(super) fn module_evidence(importer: &str, module: &str, target_path: &str) -> Option<bool> {
    if module_matches(importer, module, target_path) {
        return Some(true);
    }
    let module = unquoted(module);
    let crate_root = importer.ends_with(".rs")
        && !module.contains([':', '/', '.'])
        && split_src(target_path)
            .is_some_and(|(before_src, _)| !before_src.is_empty() && crate_matches_dir(module, before_src));
    (!crate_root).then_some(false)
}

/// `path` split around its last `src` folder: the crate's folder and the path inside `src`.
pub(super) fn split_src(path: &str) -> Option<(&str, &str)> {
    path.rsplit_once("/src/").or_else(|| path.strip_prefix("src/").map(|rest| ("", rest)))
}

/// Whether the crate `crate_ident` plausibly lives in `dir`: the folder's name is or ends the crate's, as `policy` does
/// `acme_kernel_policy`. A repository-root `src` names no folder, so any non-standard crate may live there.
pub(super) fn crate_matches_dir(crate_ident: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return !matches!(crate_ident, "std" | "core" | "alloc");
    }
    let name = dir.rsplit('/').next().unwrap_or(dir).replace(['-', '.'], "_");
    !name.is_empty()
        && crate_ident.strip_suffix(name.as_str()).is_some_and(|head| head.is_empty() || head.ends_with('_'))
}

/// Whether an import's module path, in the file at `importer`, plausibly names the file at `target_path`:
/// `crate::engine` → `src/engine/mod.rs`, `pkg.util` → `pkg/util.py`, `util.h` → `include/util.h`. A relative
/// one names exactly the file it resolves to from `importer`'s folder: `./parser` in `src/app.ts` → `src/parser.ts`.
pub(super) fn module_matches(importer: &str, module: &str, target_path: &str) -> bool {
    let module = unquoted(module);
    if module.is_empty() {
        return false;
    }
    if is_relative_module(module) {
        return relative_module_matches(importer, module, target_path);
    }
    if target_path == module || target_path.ends_with(&format!("/{module}")) {
        return true;
    }
    // `other_crate::a::b`: its first segment names a crate, whose files sit below `src`.
    let cross_crate = importer.ends_with(".rs")
        && module.contains("::")
        && !["crate::", "self::", "super::"].iter().any(|p| module.starts_with(p));
    let mut m = module;
    loop {
        let next = ["./", "../", "crate::", "super::", "self::", "@/", "/"]
            .iter()
            .find_map(|p| m.strip_prefix(p))
            .unwrap_or(m);
        if next.len() == m.len() {
            break;
        }
        m = next;
    }
    let m = if m.contains("::") {
        m.replace("::", "/")
    } else if m.contains('/') {
        m.to_owned()
    } else {
        m.replace('.', "/")
    };
    if m.is_empty() {
        return false;
    }
    let file_start = target_path.rfind('/').map_or(0, |i| i + 1);
    let stem = match target_path[file_start..].rfind('.') {
        Some(dot) if dot > 0 => &target_path[..file_start + dot],
        _ => target_path,
    };
    let stem = ["/mod", "/index", "/__init__", "/lib"]
        .iter()
        .find_map(|suffix| stem.strip_suffix(suffix))
        .unwrap_or(stem);
    let ends = |s: &str| s == m || s.ends_with(&format!("/{m}"));
    let below_src = || {
        m.split_once('/').zip(split_src(stem)).is_some_and(|((crate_ident, rest), (before_src, after_src))| {
            after_src == rest && crate_matches_dir(crate_ident, before_src)
        })
    };
    ends(stem) || ends(parent(stem)) || cross_crate && below_src()
}

/// Whether the relative `module`, resolved from `importer`'s folder, names `target_path`: as `<resolved>` itself,
/// `<resolved>.<ext>`, an ESM-in-TS `.js`->`.ts` remap, or an index file in it (`index.<ext>`, `mod.rs`, `__init__.py`).
/// False where a `..` climbs past the root.
pub(super) fn relative_module_matches(importer: &str, module: &str, target_path: &str) -> bool {
    let mut parts: Vec<&str> = parent(importer).split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    for segment in module.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return false;
                }
            }
            name => parts.push(name),
        }
    }
    let target = target_path.replace('\\', "/");
    let target = target.trim_start_matches("./");
    let is_ext = |ext: &str| (!ext.is_empty() && !ext.contains(['/', '.'])) || ext == "d.ts";
    if parts.is_empty() {
        return module == "."
            && (target == "mod.rs" || target == "__init__.py" || target.strip_prefix("index.").is_some_and(is_ext));
    }
    let resolved = parts.join("/");
    if target == resolved {
        return true;
    }
    if is_js_ts_path(importer)
        && let Some((base, ts_exts)) = strip_js_emit_ext(&resolved)
    {
        return target
            .strip_prefix(base)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|ext| ts_exts.contains(&ext));
    }
    if let Some(ext) = target.strip_prefix(resolved.as_str()).and_then(|rest| rest.strip_prefix('.')) {
        return is_ext(ext);
    }
    target
        .strip_prefix(resolved.as_str())
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|file| {
            file == "mod.rs" || file == "__init__.py" || file.strip_prefix("index.").is_some_and(is_ext)
        })
}