//! The verify commands suggested from a test-report index: each target's test file is mapped to the runner its
//! ecosystem uses (read from the nearest `Cargo.toml`, `go.mod` or `package.json` inside the workspace, through
//! `safe_read_to_string` and `safe_stat`), and the commands are ordered for first failure soonest: what failed
//! last time first, then what no report has seen, then what passed, each fastest first. The commands are a
//! [`RANKED_SUBSET_LABEL`]: they never claim to cover every test a change touches.

use std::collections::BTreeMap;

use crate::ReadPolicy;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    Ecosystem, RANKED_SUBSET_LABEL, TTL_WARNING_NOTE, TestOutcome, TestReportIndex,
    exceeds_prompt_cache_ttl, format_duration_ms, normalize_workspace_path, safe_read_to_string,
    safe_stat,
};
use crate::pack::fs::Fs;

/// The largest manifest (`Cargo.toml`, `package.json`) read while mapping a test file to its runner.
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// A test file, or one test in it, to verify.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyTarget {
    pub ecosystem: Ecosystem,
    /// The workspace-relative test file.
    pub rel_path: String,
    /// One test in the file; `None` for the whole file.
    pub test_name: Option<String>,
}

/// A command that runs some targets, with what the reports say of its last run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyCommand {
    pub ecosystem: Ecosystem,
    /// The shell command line, run from the workspace root.
    pub command: String,
    /// The targets it runs; the first is the one that ranked it.
    pub targets: Vec<VerifyTarget>,
    /// The workspace-relative test file of the ranking target: the first tie-break after duration.
    pub test_file: String,
    /// The targets' last outcome, where a report records one.
    pub last_outcome: Option<TestOutcome>,
    /// The targets' recorded duration, where a report records one.
    pub estimated_duration_ms: Option<u64>,
    /// The summed known durations of this command and every command ordered before it; `None` until one is known.
    pub cumulative_duration_ms: Option<u64>,
    /// Whether this command, or the run up to and including it, is estimated past [`super::PROMPT_CACHE_TTL_MS`].
    pub exceeds_cache_ttl: bool,
}

/// The ecosystem a test file's extension names; `None` for a file no runner here takes.
fn ecosystem_of(rel_path: &str) -> Option<Ecosystem> {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let (_, ext) = name.rsplit_once('.')?;
    match ext {
        "rs" => Some(Ecosystem::Rust),
        "py" => Some(Ecosystem::Python),
        "go" => Some(Ecosystem::Go),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "cts" => Some(Ecosystem::JsTs),
        _ => None,
    }
}

/// `word` as one shell word: as it is when every byte is plainly safe, else in single quotes.
pub(crate) fn shell_quote(word: &str) -> String {
    let safe = !word.is_empty()
        && word.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'-' | b'.' | b'/' | b'=' | b':' | b'@' | b'+' | b',' | b'%'
                )
        });
    if safe {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

pub(super) fn shell_quote_pub(word: &str) -> String {
    shell_quote(word)
}

/// The folder holding the workspace-relative `rel_path`; `""` at the workspace root.
fn parent_dir(rel_path: &str) -> &str {
    rel_path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

pub(super) fn parent_dir_of(rel_path: &str) -> &str {
    parent_dir(rel_path)
}

/// `dir` and every folder above it up to the workspace root (`""`), nearest first.
fn ancestors(dir: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(dir);
    std::iter::from_fn(move || {
        let current = next?;
        next = (!current.is_empty()).then(|| parent_dir(current));
        Some(current)
    })
}

pub(super) fn ancestors_of(dir: &str) -> impl Iterator<Item = &str> {
    ancestors(dir)
}

/// The workspace-relative path of `name` in the folder `dir`.
fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

pub(super) fn join_rel(dir: &str, name: &str) -> String {
    join(dir, name)
}

/// `rel_path` with the folder `dir` and its `/` stripped; the path itself at the workspace root.
fn below_dir<'a>(dir: &str, rel_path: &'a str) -> Option<&'a str> {
    if dir.is_empty() {
        Some(rel_path)
    } else {
        rel_path.strip_prefix(dir)?.strip_prefix('/')
    }
}

/// The workspace reads a command builder makes: each one held to the workspace root and the session's policy.
pub(super) struct Workspace<'a> {
    pub(super) fs: &'a dyn Fs,
    pub(super) policy: Option<&'a ReadPolicy>,
    pub(super) root: &'a str,
}

impl Workspace<'_> {
    pub(super) fn read(&self, rel_path: &str) -> Option<String> {
        safe_read_to_string(
            self.fs,
            self.policy,
            self.root,
            rel_path,
            MAX_MANIFEST_BYTES,
        )
    }

    pub(super) fn is_file(&self, rel_path: &str) -> bool {
        safe_stat(self.fs, self.policy, self.root, rel_path).is_some_and(|stat| !stat.dir)
    }

    /// The command that runs the test file `rel_path` of `ecosystem`, with the scope its reports name the
    /// tests by when they name no file (a Go import path, a nextest crate or binary id).
    fn command_for(&self, ecosystem: Ecosystem, rel_path: &str) -> (String, Option<String>) {
        match ecosystem {
            Ecosystem::Rust => self.rust_command(rel_path),
            Ecosystem::Python => (format!("pytest {}", shell_quote(rel_path)), None),
            Ecosystem::Go => self.go_command(rel_path),
            Ecosystem::JsTs => {
                let path = shell_quote(rel_path);
                let command = match self.js_runner(rel_path) {
                    JsRunner::Jest => format!("npx jest {path}"),
                    JsRunner::Vitest => format!("npx vitest run {path}"),
                };
                (command, None)
            }
        }
    }

    /// `cargo nextest run -p <package>`, narrowed to `--test <binary>` for an integration test, scoped
    /// `<package>::<binary>` or `<package>`; `cargo test`, unscoped, when no readable `Cargo.toml` above the
    /// file names a package.
    fn rust_command(&self, rel_path: &str) -> (String, Option<String>) {
        let found = ancestors(parent_dir(rel_path)).find_map(|dir| {
            let manifest = self.read(&join(dir, "Cargo.toml"))?;
            cargo_package_name(&manifest).map(|package| (dir, package))
        });
        let Some((crate_dir, package)) = found else {
            return ("cargo test".to_owned(), None);
        };
        let quoted = shell_quote(&package);
        match below_dir(crate_dir, rel_path).and_then(integration_test_binary) {
            Some(binary) => (
                format!(
                    "cargo nextest run -p {quoted} --test {}",
                    shell_quote(binary)
                ),
                Some(format!("{package}::{binary}")),
            ),
            None => (format!("cargo nextest run -p {quoted}"), Some(package)),
        }
    }

    /// `go test ./<package>` from the nearest `go.mod` above the file (with a `cd` to a module below the
    /// workspace root), scoped to the package's import path where `go.mod` reads; from the workspace root,
    /// unscoped, when no `go.mod` is found.
    fn go_command(&self, rel_path: &str) -> (String, Option<String>) {
        let package_dir = parent_dir(rel_path);
        let module_dir = ancestors(package_dir).find(|dir| self.is_file(&join(dir, "go.mod")));
        let scope = module_dir.and_then(|dir| {
            let module = go_module_path(&self.read(&join(dir, "go.mod"))?)?;
            let package = below_dir(dir, package_dir)?;
            Some(join(&module, package).trim_end_matches('/').to_owned())
        });
        let (module_dir, package) = match module_dir {
            Some(module_dir) => (module_dir, below_dir(module_dir, package_dir).unwrap_or("")),
            None => ("", package_dir),
        };
        let package = if package.is_empty() {
            ".".to_owned()
        } else {
            shell_quote(&format!("./{package}"))
        };
        let command = if module_dir.is_empty() {
            format!("go test {package}")
        } else {
            format!("cd {} && go test {package}", shell_quote(module_dir))
        };
        (command, scope)
    }

    /// The runner the nearest readable `package.json` that names one declares; Vitest when none does.
    fn js_runner(&self, rel_path: &str) -> JsRunner {
        ancestors(parent_dir(rel_path))
            .find_map(|dir| {
                let manifest = self.read(&join(dir, "package.json"))?;
                declared_runner(&serde_json::from_str(&manifest).ok()?)
            })
            .unwrap_or(JsRunner::Vitest)
    }
}

pub(super) fn format_rust_command(
    rel_path: &str,
    found: Option<(&str, String)>,
) -> (String, Option<String>) {
    let Some((crate_dir, package)) = found else {
        return ("cargo test".to_owned(), None);
    };
    let quoted = shell_quote(&package);
    match below_dir(crate_dir, rel_path).and_then(integration_test_binary) {
        Some(binary) => (
            format!(
                "cargo nextest run -p {quoted} --test {}",
                shell_quote(binary)
            ),
            Some(format!("{package}::{binary}")),
        ),
        None => (format!("cargo nextest run -p {quoted}"), Some(package)),
    }
}

pub(super) fn format_go_command(
    package_dir: &str,
    found: Option<(&str, Option<String>)>,
) -> (String, Option<String>) {
    let (module_dir, scope) = match found {
        Some((dir, module)) => {
            let scope = module.and_then(|module| {
                let package = below_dir(dir, package_dir)?;
                Some(join(&module, package).trim_end_matches('/').to_owned())
            });
            (Some(dir), scope)
        }
        None => (None, None),
    };
    let (module_dir, package) = match module_dir {
        Some(module_dir) => (module_dir, below_dir(module_dir, package_dir).unwrap_or("")),
        None => ("", package_dir),
    };
    let package = if package.is_empty() {
        ".".to_owned()
    } else {
        shell_quote(&format!("./{package}"))
    };
    let command = if module_dir.is_empty() {
        format!("go test {package}")
    } else {
        format!("cd {} && go test {package}", shell_quote(module_dir))
    };
    (command, scope)
}

pub(super) fn format_js_command(rel_path: &str, runner: JsRunner) -> (String, Option<String>) {
    let path = shell_quote(rel_path);
    let command = match runner {
        JsRunner::Jest => format!("npx jest {path}"),
        JsRunner::Vitest => format!("npx vitest run {path}"),
    };
    (command, None)
}

/// The JavaScript test runners a command is built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JsRunner {
    Vitest,
    Jest,
}

/// The runner a `package.json` names in its `scripts`, `devDependencies` or `dependencies`; Vitest where it
/// names both, `None` where it names neither.
pub(super) fn declared_runner(package: &Value) -> Option<JsRunner> {
    let mut vitest = false;
    let mut jest = false;
    for key in ["devDependencies", "dependencies"] {
        if let Some(deps) = package.get(key).and_then(Value::as_object) {
            vitest |= deps.contains_key("vitest");
            jest |= deps.contains_key("jest");
        }
    }
    if let Some(scripts) = package.get("scripts").and_then(Value::as_object) {
        for script in scripts.values().filter_map(Value::as_str) {
            vitest |= script.contains("vitest");
            jest |= script.contains("jest");
        }
    }
    if vitest {
        Some(JsRunner::Vitest)
    } else if jest {
        Some(JsRunner::Jest)
    } else {
        None
    }
}

/// The `name` of a `Cargo.toml`'s `[package]` table; `None` for a workspace-only manifest or a name Cargo
/// would refuse, so nothing else is pasted into `cargo -p`.
pub(super) fn cargo_package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "name" {
            continue;
        }
        let value = value.trim().trim_matches(['"', '\'']);
        let valid = !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        return valid.then(|| value.to_owned());
    }
    None
}

/// The `module <path>` a `go.mod` declares, unquoted and without a trailing comment.
pub(super) fn go_module_path(manifest: &str) -> Option<String> {
    manifest.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("module")?;
        if !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let path = rest.split("//").next().unwrap_or(rest).trim();
        let path = path.trim_matches(['"', '`']);
        (!path.is_empty()).then(|| path.to_owned())
    })
}

/// The integration-test binary the crate-relative `path` builds: `tests/<stem>.rs` or `tests/<stem>/main.rs`.
fn integration_test_binary(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("tests/")?;
    let stem = match rest.split_once('/') {
        Some((stem, "main.rs")) => stem,
        Some(_) => return None,
        None => rest.strip_suffix(".rs")?,
    };
    (!stem.is_empty()).then_some(stem)
}

/// What the index records of one target.
struct Recorded {
    outcome: Option<TestOutcome>,
    duration_ms: Option<u64>,
    /// The scope the estimate came from, when no record named the file.
    scope: Option<String>,
    /// Whether `duration_ms` came from a whole-file or whole-scope summary rather than a single named test.
    whole_source: bool,
}

/// What the index records of `test_name` (or the whole file) in the workspace-relative file `rel_path`: the
/// named test's newest record, else the file's summary; when the reports name no file, the named test's newest
/// record in `scope_hint`, else the scope's summary.
fn recorded(
    index: &TestReportIndex,
    ecosystem: Ecosystem,
    rel_path: &str,
    test_name: Option<&str>,
    scope_hint: Option<&str>,
) -> Recorded {
    let found = |outcome, duration_ms, scope: Option<&str>, whole_source: bool| Recorded {
        outcome: Some(outcome),
        duration_ms,
        scope: scope.map(str::to_owned),
        whole_source,
    };
    let empty = || Recorded {
        outcome: None,
        duration_ms: None,
        scope: None,
        whole_source: false,
    };
    if test_name.is_some()
        && let Some(record) = index.lookup(ecosystem, rel_path, test_name)
    {
        return found(record.outcome, record.duration_ms, None, false);
    }
    if let Some((outcome, duration)) = index.file_summary(ecosystem, rel_path) {
        return found(outcome, duration, None, true);
    }
    let Some(scope) = scope_hint else {
        return empty();
    };
    if let Some(name) = test_name
        && let Some(record) = index.lookup_in_scope(ecosystem, scope, name)
    {
        return found(record.outcome, record.duration_ms, Some(scope), false);
    }
    match index.scope_summary(ecosystem, scope) {
        Some((outcome, duration)) => found(outcome, duration, Some(scope), true),
        None => empty(),
    }
}

/// The ordering bucket: failed last time first, then never observed, then passed or skipped.
fn bucket(outcome: Option<TestOutcome>) -> u8 {
    match outcome {
        Some(TestOutcome::Failed | TestOutcome::Error) => 0,
        None => 1,
        Some(TestOutcome::Passed | TestOutcome::Skipped) => 2,
    }
}

/// The order commands run in: by [`bucket`], then ascending estimated duration (unknown last), then test file
/// and command.
fn rank_order(a: &VerifyCommand, b: &VerifyCommand) -> std::cmp::Ordering {
    let key = |c: &VerifyCommand| {
        (
            bucket(c.last_outcome),
            c.estimated_duration_ms.unwrap_or(u64::MAX),
        )
    };
    key(a)
        .cmp(&key(b))
        .then_with(|| a.test_file.cmp(&b.test_file))
        .then_with(|| a.command.cmp(&b.command))
}

/// The recorded durations folded into one command, per source (a test file, or `scope:<hint>` when the
/// estimate came from a scope): the whole source's, else each named test's once.
#[derive(Default)]
struct SourceDurations {
    whole: Option<Option<u64>>,
    named: BTreeMap<String, Option<u64>>,
}

/// Fold the ranked `candidates`, each with its duration source, into one entry per command: the first
/// (highest-ranked) entry keeps its place and test file, takes the highest-priority outcome, the distinct
/// targets, and the summed duration of its distinct targets, where a whole-source target stands for every named
/// test of its source.
fn fold_shared_commands(candidates: Vec<(VerifyCommand, String, bool)>) -> Vec<VerifyCommand> {
    let mut folded: Vec<(VerifyCommand, BTreeMap<String, SourceDurations>)> = Vec::new();
    for (mut candidate, source, whole_source) in candidates {
        let targets = std::mem::take(&mut candidate.targets);
        let (outcome, duration) = (candidate.last_outcome, candidate.estimated_duration_ms);
        let slot = match folded
            .iter()
            .position(|(c, _)| c.command == candidate.command)
        {
            Some(pos) => folded.get_mut(pos),
            None => {
                folded.push((candidate, BTreeMap::new()));
                folded.last_mut()
            }
        };
        let Some((kept, sources)) = slot else {
            continue;
        };
        if bucket(outcome) < bucket(kept.last_outcome) {
            kept.last_outcome = outcome;
        }
        let durations = sources.entry(source).or_default();
        for target in targets {
            if whole_source || target.test_name.is_none() {
                durations.whole.get_or_insert(duration);
            } else if let Some(name) = &target.test_name {
                durations.named.entry(name.clone()).or_insert(duration);
            }
            if !kept.targets.contains(&target) {
                kept.targets.push(target);
            }
        }
    }
    folded
        .into_iter()
        .map(|(mut command, sources)| {
            let mut total: Option<u64> = None;
            for durations in sources.values() {
                let parts: Vec<Option<u64>> = match durations.whole {
                    Some(whole) => vec![whole],
                    None => durations.named.values().copied().collect(),
                };
                for ms in parts.into_iter().flatten() {
                    total = Some(total.unwrap_or(0).saturating_add(ms));
                }
            }
            command.estimated_duration_ms = total;
            command
        })
        .collect()
}

/// The commands that verify `targets`, ordered for first failure soonest: failed last time, then never
/// observed, then passed or skipped, each by ascending estimated duration (unknown last), then by test file and
/// command. A target whose path leaves `workspace_root` or whose extension names no runner is skipped; targets
/// that share a command are folded into its highest-ranked entry, their distinct durations summed.
pub fn build_verify_commands(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
    index: &TestReportIndex,
    targets: &[VerifyTarget],
) -> Vec<VerifyCommand> {
    let workspace = Workspace {
        fs,
        policy,
        root: workspace_root,
    };
    build_with_resolver(workspace_root, index, targets, |ecosystem, rel_path| {
        workspace.command_for(ecosystem, rel_path)
    })
}

pub(super) fn build_with_resolver(
    workspace_root: &str,
    index: &TestReportIndex,
    targets: &[VerifyTarget],
    mut resolve: impl FnMut(Ecosystem, &str) -> (String, Option<String>),
) -> Vec<VerifyCommand> {
    let mut candidates: Vec<(VerifyCommand, String, bool)> = targets
        .iter()
        .filter_map(|target| {
            let rel_path = normalize_workspace_path(workspace_root, &target.rel_path)?;
            let ecosystem = ecosystem_of(&rel_path)?;
            let (command, scope_hint) = resolve(ecosystem, &rel_path);
            let found = recorded(
                index,
                ecosystem,
                &rel_path,
                target.test_name.as_deref(),
                scope_hint.as_deref(),
            );
            let source = found
                .scope
                .map_or_else(|| rel_path.clone(), |scope| format!("scope:{scope}"));
            let command = VerifyCommand {
                ecosystem,
                command,
                targets: vec![VerifyTarget {
                    ecosystem,
                    rel_path: rel_path.clone(),
                    test_name: target.test_name.clone(),
                }],
                test_file: rel_path,
                last_outcome: found.outcome,
                estimated_duration_ms: found.duration_ms,
                cumulative_duration_ms: None,
                exceeds_cache_ttl: false,
            };
            Some((command, source, found.whole_source))
        })
        .collect();
    candidates.sort_by(|(a, _, _), (b, _, _)| rank_order(a, b));
    let mut ordered = fold_shared_commands(candidates);
    ordered.sort_by(rank_order);

    let mut cumulative: Option<u64> = None;
    for command in &mut ordered {
        if let Some(ms) = command.estimated_duration_ms {
            cumulative = Some(cumulative.unwrap_or(0).saturating_add(ms));
        }
        command.cumulative_duration_ms = cumulative;
        command.exceeds_cache_ttl = command
            .estimated_duration_ms
            .is_some_and(exceeds_prompt_cache_ttl)
            || cumulative.is_some_and(exceeds_prompt_cache_ttl);
    }
    ordered
}

/// The outcome and duration tag of one command: `[failed 1.2s]`, `[unknown]`, `[passed 450ms]`.
fn outcome_tag(command: &VerifyCommand) -> String {
    let outcome = command.last_outcome.map_or("unknown", TestOutcome::as_str);
    match command.estimated_duration_ms {
        Some(ms) => format!("[{outcome} {}]", format_duration_ms(ms)),
        None => format!("[{outcome}]"),
    }
}

/// Compact lines for agent output: a [`RANKED_SUBSET_LABEL`] header, then at most `max_commands` numbered
/// commands with their outcome and duration tag, and [`TTL_WARNING_NOTE`] (with the cumulative estimate) on each
/// command past the prompt-cache TTL, then a count of the commands left out. No lines for no commands.
pub fn format_verify_lines(commands: &[VerifyCommand], max_commands: usize) -> Vec<String> {
    if commands.is_empty() {
        return Vec::new();
    }
    let shown = commands.len().min(max_commands);
    let mut lines = Vec::with_capacity(shown + 2);
    lines.push(format!(
        "verify commands, {RANKED_SUBSET_LABEL}: {shown} of {}",
        commands.len()
    ));
    for (n, command) in commands.iter().take(shown).enumerate() {
        let mut line = format!("{}. {} {}", n + 1, command.command, outcome_tag(command));
        if command.exceeds_cache_ttl {
            line.push_str(&format!(" ({TTL_WARNING_NOTE}"));
            if let Some(total) = command.cumulative_duration_ms {
                line.push_str(&format!("; cumulative ~{}", format_duration_ms(total)));
            }
            line.push(')');
        }
        lines.push(line);
    }
    if shown < commands.len() {
        lines.push(format!("... {} more not shown", commands.len() - shown));
    }
    lines
}
