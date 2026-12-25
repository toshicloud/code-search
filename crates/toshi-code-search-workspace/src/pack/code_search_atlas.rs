//! A bounded map of the files visible to this answer. Counts come from the scoped
//! index; names of symbols and contracts come only from confirmed files.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt::Write;

use super::contracts::{ContractRole, extract_contracts};
use super::{CodeSearchArgs, Scope, WorkspaceCodeSearch, clip, shown_path as path_shown};
use crate::pack::provenance::{Answer, PathRole, Provenance};

pub(super) const ATLAS_MAX_BYTES: usize = 4_800;

fn name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn language(path: &str) -> &str {
    match name(path).rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() && ext.len() <= 12 => ext,
        _ => "other",
    }
}

fn tooling(path: &str) -> Option<&'static str> {
    Some(match name(path) {
        "Cargo.toml" => "Rust/Cargo",
        "package.json" => "JS/Node",
        "pyproject.toml" => "Python",
        "go.mod" => "Go",
        "mise.toml" => "mise",
        "Makefile" => "make",
        "Dockerfile" => "Docker",
        _ if path.starts_with(".github/workflows/") || path.contains("/.github/workflows/") => {
            "GitHub Actions"
        }
        _ => return None,
    })
}

fn entrypoint(path: &str) -> bool {
    matches!(
        name(path),
        "main.rs"
            | "lib.rs"
            | "main.go"
            | "main.py"
            | "__main__.py"
            | "app.py"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "main.ts"
            | "main.tsx"
            | "main.js"
            | "server.ts"
            | "server.js"
            | "app.ts"
            | "app.js"
            | "main.c"
            | "main.cpp"
    )
}

fn languages(paths: &[&str], limit: usize) -> String {
    let mut counts = BTreeMap::new();
    for path in paths {
        *counts.entry(language(path)).or_insert(0usize) += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_unstable_by_key(|&(lang, count)| (Reverse(count), lang));
    counts
        .into_iter()
        .take(limit)
        .map(|(lang, n)| format!("{lang}: {n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn tooling_section(paths: &[&str], under: &str, scope: &Scope<'_>) -> String {
    let mut manifests = BTreeMap::new();
    for &path in paths {
        if let Some(tool) = tooling(path) {
            manifests.entry(tool).or_insert(path);
        }
    }
    let mut out = String::new();
    if !manifests.is_empty() {
        out.push_str("Tooling / Manifests:\n");
        for (tool, path) in manifests {
            let shown = scope.shown(PathRole::Primary, under, path);
            let _ = writeln!(out, "  {tool}: {}", clip(&shown, 78));
        }
    }
    out
}

/// Folders and counts alone: no file is named.
fn directory_section(paths: &[&str], prefix: &str) -> String {
    let mut out = String::new();
    let mut dirs: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for &path in paths {
        let relative = path
            .strip_prefix(prefix)
            .unwrap_or(path)
            .trim_start_matches('/');
        let dir = relative.split_once('/').map_or(".", |(dir, _)| dir);
        dirs.entry(dir).or_default().push(path);
    }
    let mut dirs: Vec<_> = dirs.into_iter().collect();
    dirs.sort_unstable_by_key(|(dir, files)| (Reverse(files.len()), *dir));
    if !dirs.is_empty() {
        out.push_str("Directory Map:\n");
        for (dir, files) in dirs.into_iter().take(12) {
            let _ = writeln!(
                out,
                "  {}/: {} ({})",
                clip(dir, 54),
                files.len(),
                languages(&files, 2)
            );
        }
    }
    out
}

/// Reserve space in the read-back batch for each signal, even in a monorepo
/// with more entrypoints than we can show.
fn highlights<'a>(search: &WorkspaceCodeSearch, paths: &[&'a str]) -> Vec<&'a str> {
    let mut chosen = Vec::new();
    let mut hubs = Vec::new();
    for &path in paths {
        if entrypoint(path) && chosen.len() < 6 {
            chosen.push(path);
        }
        // Rank on index metadata only. Never render an unconfirmed symbol.
        hubs.push((Reverse(search.symbols_in(path).len()), path));
    }
    hubs.sort_unstable();
    for &path in paths
        .iter()
        .filter(|p| name(p).starts_with(".env"))
        .take(2)
        .chain(paths.iter().filter(|p| tooling(p).is_some()).take(6))
    {
        if !chosen.contains(&path) {
            chosen.push(path);
        }
    }
    for (_, path) in hubs {
        if !chosen.contains(&path) {
            chosen.push(path);
            if chosen.len() == 24 {
                break;
            }
        }
    }
    chosen
}

fn details(
    out: &mut Answer,
    paths: &[&str],
    search: &WorkspaceCodeSearch,
    under: &str,
    scope: &Scope<'_>,
) {
    let chosen = highlights(search, paths);
    scope.confirm(search, chosen.iter().copied());
    let mut hubs = Vec::new();
    let mut contracts = BTreeMap::new();
    for path in chosen {
        if !scope.allows(search, path) || !scope.read_back_ok(path) {
            continue;
        }
        let symbols = search.symbols_in(path);
        if hubs.len() < 9 && (entrypoint(path) || !symbols.is_empty()) {
            let mut line = format!("  {}", clip(path_shown(under, path).as_ref(), 100));
            if !symbols.is_empty() {
                let names = symbols
                    .iter()
                    .take(4)
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = write!(line, " — {}", clip(&names, 68));
            }
            hubs.push((path, line));
        }
        if let Some(content) = search.file_content(path) {
            for fact in extract_contracts(path, &content) {
                let (def, read) = contracts
                    .entry((fact.kind, fact.key))
                    .or_insert((None, None));
                let slot = if fact.role == ContractRole::Defines {
                    def
                } else {
                    read
                };
                slot.get_or_insert((path, fact.line));
            }
        }
    }
    if !hubs.is_empty() {
        let mut text = String::from("Entrypoints & Key Hubs:\n");
        let mut provenance = Provenance::default();
        for (path, hub) in hubs {
            provenance.note(PathRole::Primary, path);
            let _ = writeln!(text, "{hub}");
        }
        out.push(text, provenance);
    }
    let mut contracts: Vec<_> = contracts.into_iter().collect();
    // Prefer a boundary with both endpoints to a single observation.
    contracts.sort_by_key(|(_, (def, read))| def.is_none() || read.is_none());
    if !contracts.is_empty() {
        let mut text = String::from("Key Cross-Boundary Contracts:\n");
        let mut provenance = Provenance::default();
        for ((kind, key), (def, read)) in contracts.into_iter().take(6) {
            let _ = write!(text, "  {} {}", kind.label(), clip(&key, 64));
            for (role, place) in [("defines", def), ("reads", read)] {
                if let Some((path, line)) = place {
                    provenance.note(PathRole::Evidence, path);
                    let _ = write!(
                        text,
                        " {role}: {}:{line}",
                        clip(path_shown(under, path).as_ref(), 65)
                    );
                }
            }
            text.push('\n');
        }
        out.push(text, provenance);
    }
}

#[cfg(test)]
pub(super) fn format_atlas(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    let mut out = atlas(search, args, under, scope);
    out.sanitize(super::sanitize_owned);
    out.text()
}

pub(super) fn atlas(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    let admitted = scope.admitted_paths(search);
    let prefix = scope.prefix.unwrap_or("").trim_end_matches('/');
    let place = match (under, prefix) {
        ("", "") => ".".to_owned(),
        (_, "") => under.to_owned(),
        _ => path_shown(under, prefix),
    };
    let mut out = format!(
        "Repository atlas for {} — {} admitted files\n",
        clip(&place, 120),
        admitted.len()
    );
    let query = args.query.trim().to_lowercase();
    let tokens: Vec<_> = query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let mut paths: Vec<_> = admitted.iter().map(String::as_str).collect();
    if !query.is_empty() {
        let matches: Vec<_> = paths
            .iter()
            .copied()
            .filter(|p| {
                let path = p.to_lowercase();
                tokens.iter().any(|t| path.contains(t))
            })
            .collect();
        if matches.is_empty() {
            out.push_str("No matching paths; showing the full scope.\n");
        } else {
            paths = matches;
            let _ = writeln!(out, "Filter: {} ({} files)", clip(&query, 80), paths.len());
        }
    }
    if !paths.is_empty() {
        let _ = writeln!(out, "Languages: {}", languages(&paths, 6));
    }
    let mut answer = Answer::plain(out);
    if !paths.is_empty() {
        let (tools, provenance) = scope.capture(|| tooling_section(&paths, under, scope));
        answer.push(tools, provenance);
        answer.push(directory_section(&paths, prefix), Provenance::default());
        details(&mut answer, &paths, search, under, scope);
    }
    answer.cut_to_lines(ATLAS_MAX_BYTES);
    answer
}

#[cfg(test)]
#[path = "code_search_atlas_tests.rs"]
mod tests;
