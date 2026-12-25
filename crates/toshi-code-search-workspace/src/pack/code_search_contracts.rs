//! Syntax-anchored contracts shared by ranked answers and the architectural atlas.

use regex::Regex;
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use super::{Scope, SearchHit, WorkspaceCodeSearch, clip, sanitize_owned};
use crate::pack::provenance::PathRole;

macro_rules! re {
    ($pattern:literal) => {{
        static RE: OnceLock<Regex> = OnceLock::new();
        fn compile() -> Regex {
            Regex::new($pattern).expect("contract pattern")
        }
        RE.get_or_init(compile)
    }};
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub(super) enum ContractKind {
    Route,
    EnvVar,
    CliFlag,
    ConfigKey,
    SqlTable,
    FeatureFlag,
}

impl ContractKind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Route => "Route",
            Self::EnvVar => "EnvVar",
            Self::CliFlag => "CliFlag",
            Self::ConfigKey => "ConfigKey",
            Self::SqlTable => "SqlTable",
            Self::FeatureFlag => "FeatureFlag",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) enum ContractRole {
    Defines,
    Reads,
}

use ContractKind::*;
use ContractRole::*;

#[derive(Debug)]
pub(super) struct ContractFact {
    pub(super) kind: ContractKind,
    pub(super) key: String,
    pub(super) role: ContractRole,
    pub(super) path: String,
    pub(super) line: usize,
}

struct Facts<'a> {
    path: &'a str,
    line: usize,
    seen: HashSet<(ContractKind, String, ContractRole)>,
    items: Vec<ContractFact>,
}

impl Facts<'_> {
    fn add(&mut self, kind: ContractKind, key: &str, role: ContractRole) {
        if key.is_empty() || key.contains(['\n', '\r']) {
            return;
        }
        let key = if kind == CliFlag && !key.starts_with('-') {
            format!("--{key}")
        } else {
            key.to_owned()
        };
        if self.seen.insert((kind, key.clone(), role)) {
            self.items.push(ContractFact {
                kind,
                key,
                role,
                path: self.path.into(),
                line: self.line,
            });
        }
    }

    fn sql(&mut self, sql: &str) {
        // One table capture per complete clause. Bare verbs like "update" and
        // "join" also occur in prose, so require their SQL continuations.
        let clauses = re!(r#"(?ix)\b(?:
            CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+["`\[]?(?<def>[a-z_][a-z0-9_.]*)
          | SELECT\b[^;\n]*?\bFROM\s+["`\[]?([a-z_][a-z0-9_.]*)
          | DELETE\s+FROM\s+["`\[]?([a-z_][a-z0-9_.]*)
          | INSERT\s+(?:OR\s+\w+\s+)?INTO\s+["`\[]?([a-z_][a-z0-9_.]*)
          | UPDATE\s+["`\[]?([a-z_][a-z0-9_.]*)["`\]]?\s+SET\b
          | JOIN\s+["`\[]?([a-z_][a-z0-9_.]*)["`\]]?\s+(?:ON|USING)\b
        )"#);
        for c in clauses.captures_iter(sql) {
            let (_, [table]) = c.extract();
            if !re!(r"(?i)^(select|where|set|values|table|index|null|true|false|default|only|dual|lateral|unnest|on|using|as|and|or|the|a|an)$").is_match(table) {
                let role = if c.name("def").is_some() { Defines } else { Reads };
                self.add(SqlTable, table, role);
            }
        }
    }

    // Only the syntax immediately introducing the literal can classify it.
    fn literal(&mut self, before: &str, key: &str, argv: bool) {
        let before = before.trim_end();
        if key.starts_with('/') && key.len() <= 200 && !key.contains("${") {
            if re!(r"(?:#\[(?:get|post|put|delete|patch|route)|\.route|\b(?:app|router|r|e|mux|api|bp)\.(?:get|post|put|delete|patch|head|options|all|GET|POST|PUT|DELETE|PATCH|Handle|HandleFunc)|\bhttp\.Handle(?:Func)?)\s*\($").is_match(before) {
                self.add(Route, key, Defines);
            } else if re!(r"\b(?:fetch|axios\.(?:get|post|put|delete|patch|request))\s*\($").is_match(before) {
                self.add(Route, key, Reads);
            }
        }
        if re!(r"\b(?:env::var(?:_os)?|(?:option_)?env!|os\.(?:environ\.get|getenv|Getenv|LookupEnv))\s*\($|\b(?:process\.env|os\.environ)\s*\[$").is_match(before) {
            self.add(EnvVar, key, Reads);
        } else if re!(r"\benv::set_var\s*\($").is_match(before) {
            self.add(EnvVar, key, Defines);
        } else if re!(r"\b(?:config|cfg|settings|conf|options|viper)\.(?:get|Get(?:String|Int|Bool|Float64|Duration|StringSlice)?)\s*\($|\b(?:config|settings|conf)\s*\[$").is_match(before) {
            self.add(ConfigKey, key, Reads);
        } else if re!(r"\b(?:isFeatureEnabled|is_feature_enabled|featureFlag|feature_flag|feature_enabled|BoolVariation)\s*\($").is_match(before)
            || (re!(r"\bfeature\s*=$").is_match(before) && re!(r"\bcfg!?\s*\(|#\[cfg").is_match(before)) {
            self.add(FeatureFlag, key, Reads);
        } else if re!(r"\bArg::new\s*\($|\.long\s*\($|#\[arg\([^)]*\blong\s*=$|\bflag\.(?:(?:String|Bool|Int|Int64|Uint|Uint64|Float64|Duration)\s*\(|(?:String|Bool|Int)Var\s*\([^,]*,\s*)$").is_match(before)
            && re!(r"^(?:--)?[a-zA-Z0-9_][a-zA-Z0-9_-]*$").is_match(key) {
            self.add(CliFlag, key, Defines);
        } else if re!(r"(?:\badd_argument|\.option)\s*\($").is_match(before)
            && let Some(c) = re!(r"^(?:-\w,\s*)?(--[\w-]+)(?:\s|$)").captures(key) {
            self.add(CliFlag, &c[1], Defines);
        } else if argv && re!(r"^--[\w-]+$").is_match(key) {
            self.add(CliFlag, key, Reads);
        }
        if re!(r"(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE|JOIN)\b")
            .is_match(key)
        {
            self.sql(key);
        }
    }

    fn source(&mut self, line: &str, pending: &mut bool) {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("//")
            || (line.starts_with('#') && !line.starts_with("#["))
        {
            return;
        }
        if *pending && !line.starts_with("#[") {
            if let Some(c) = re!(r"^(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:").captures(line) {
                self.add(CliFlag, &c[1].replace('_', "-"), Defines);
            }
            *pending = false;
        }
        if !line.contains(['"', '\'', '`'])
            && !line.contains("process.env")
            && !line.contains("#[arg")
        {
            return;
        }
        // Mask literals before testing line-wide guards (argv, cfg) or bare property accesses.
        let mut code = String::new();
        let mut start = 0;
        let mut literals = Vec::new();
        for m in
            re!(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`|//.*|/\*.*?\*/"#).find_iter(line)
        {
            code.push_str(&line[start..m.start()]);
            if !m.as_str().starts_with('/') {
                literals.push((code.len(), &line[m.start() + 1..m.end() - 1]));
            }
            code.push('?');
            start = m.end();
        }
        code.push_str(&line[start..]);
        let argv = re!(r"\b(?:args|argv|os\.Args)\b").is_match(&code);
        for (at, key) in literals {
            self.literal(&code[..at], key, argv);
        }
        for c in re!(r"\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)").captures_iter(&code) {
            self.add(EnvVar, &c[1], Reads);
        }
        if re!(r"#\[arg\([^)]*\blong\s*[,)]").is_match(&code) {
            *pending = true;
        }
    }
}

fn toml(facts: &mut Facts<'_>, text: &str, cargo: bool) {
    let mut section = "";
    for (i, line) in text.lines().enumerate() {
        facts.line = i + 1;
        let line = line.trim();
        if line.starts_with('[') {
            section = line
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .trim();
        } else if let Some(c) = re!(r"^([\w.-]+)\s*=").captures(line) {
            if cargo && section == "features" {
                if re!(r"^[A-Za-z0-9_-]+$").is_match(&c[1]) {
                    facts.add(FeatureFlag, &c[1], Defines);
                }
            } else if section.is_empty() {
                facts.add(ConfigKey, &c[1], Defines);
            } else {
                facts.add(ConfigKey, &format!("{section}.{}", &c[1]), Defines);
            }
        }
    }
}

fn yaml(facts: &mut Facts<'_>, text: &str) {
    let mut parents: Vec<(usize, &str)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let s = line.trim_start();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        facts.line = i + 1;
        let indent = line.len() - s.len();
        while parents.last().is_some_and(|(level, _)| *level >= indent) {
            parents.pop();
        }
        if parents.last().is_some_and(|(_, key)| *key == "env") {
            if let Some(c) = re!(r"^([A-Z][A-Z0-9_]{1,99})\s*:")
                .captures(s)
                .or_else(|| re!(r"^-\s*name:\s*([A-Z][A-Z0-9_]{1,99})\s*$").captures(s))
            {
                facts.add(EnvVar, &c[1], Defines);
            }
        } else if let Some((key, value)) = s.split_once(':') {
            let key = key.trim();
            if !re!(r"^[\w.-]+$").is_match(key) {
                continue;
            }
            if value.trim().is_empty() || value.trim_start().starts_with('#') {
                parents.push((indent, key));
            } else {
                let mut path: Vec<_> = parents.iter().map(|(_, p)| *p).collect();
                path.push(key);
                facts.add(ConfigKey, &path.join("."), Defines);
            }
        }
    }
}

fn config_json(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with(".json") && (name.contains("config") || name.contains("settings"))
}

fn json(facts: &mut Facts<'_>, text: &str) {
    if text.len() > 256 * 1024
        || !matches!(serde_json::from_str(text), Ok(serde_json::Value::Object(_)))
    {
        return;
    }
    // Visit object keys in source order, preserving their actual lines even for repeated leaf names.
    let mut parents = Vec::new();
    let mut depth = 0;
    for (i, line) in text.lines().enumerate() {
        facts.line = i + 1;
        for m in re!(r#""(?:\\.|[^"\\])*"|[{}\[\]]"#).find_iter(line) {
            match m.as_str() {
                "[" => depth += 1,
                "]" => depth -= 1,
                "}" if depth == 0 => {
                    parents.pop();
                }
                token if depth == 0 && token.starts_with('"') => {
                    let Some(rest) = line[m.end()..].trim_start().strip_prefix(':') else {
                        continue;
                    };
                    let Ok(key) = serde_json::from_str::<String>(token) else {
                        continue;
                    };
                    parents.push(key);
                    if !rest.trim_start().starts_with('{') {
                        facts.add(ConfigKey, &parents.join("."), Defines);
                        parents.pop();
                    }
                    if facts.items.len() >= 64 {
                        return;
                    }
                }
                _ => {}
            }
        }
    }
}

pub(super) fn extract_contracts(path: &str, content: &str) -> Vec<ContractFact> {
    let mut facts = Facts {
        path,
        line: 1,
        seen: HashSet::new(),
        items: Vec::new(),
    };
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.ends_with(".lock") || name.contains("lock.") || name.contains("-lock") {
        return vec![];
    }
    if name.ends_with(".toml") {
        toml(&mut facts, content, name == "Cargo.toml");
    } else if name.ends_with(".yml") || name.ends_with(".yaml") {
        yaml(&mut facts, content);
    } else if name.ends_with(".json") {
        if config_json(name) {
            json(&mut facts, content);
        }
    } else {
        let mut pending = false;
        for (i, line) in content.lines().enumerate() {
            facts.line = i + 1;
            if name.starts_with(".env") {
                if let Some(c) = re!(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,99})\s*=").captures(line)
                {
                    facts.add(EnvVar, &c[1], Defines);
                }
            } else if name.ends_with(".sql") {
                facts.sql(line.split("--").next().unwrap_or(""));
            } else {
                facts.source(line, &mut pending);
            }
        }
    }
    facts.items
}

fn dotted_key(s: &str) -> bool {
    re!(r"^[\w-]+(?:\.[\w-]+)+$").is_match(s)
        && !re!(r"(?i)\.(rs|ts|tsx|js|jsx|go|py|java|cpp|c|h|md|json|yaml|yml|toml|sql|txt|lock)$")
            .is_match(s)
}

fn candidates(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    hits: &[SearchHit],
    key: &str,
    feature: bool,
) -> Option<Vec<String>> {
    let env = re!(r"^[A-Z][A-Z0-9]*_[A-Z0-9_]+$").is_match(key);
    let flag = key.strip_prefix("--");
    let dotted = dotted_key(key);
    let explicit = feature || env || dotted || flag.is_some() || key.starts_with('/');
    // An ordinary symbol search must not trigger another backend read. Snippets
    // establish relevance only; locations still come from confirmed files.
    if !explicit
        && !hits.iter().any(|hit| {
            scope.allows(search, &hit.path)
                && extract_contracts(&hit.path, &hit.snippet)
                    .iter()
                    .any(|fact| fact.key == key)
        })
    {
        return None;
    }
    let mut paths = Vec::new();
    for hit in hits {
        if scope.allows(search, &hit.path) && !paths.contains(&hit.path) {
            paths.push(hit.path.clone());
            if paths.len() == 16 {
                break;
            }
        }
    }
    if !explicit {
        return Some(paths);
    }
    if feature || dotted {
        for path in scope.admitted_paths(search) {
            let name = path.rsplit('/').next().unwrap_or(path);
            let yaml = name.ends_with(".yml") || name.ends_with(".yaml");
            if ((feature && name == "Cargo.toml")
                || (dotted && (yaml || name.ends_with(".toml") || config_json(name))))
                && !paths.contains(path)
            {
                paths.push(path.clone());
                if paths.len() == 24 {
                    break;
                }
            }
        }
    }
    let needle = flag.map_or_else(|| key.to_owned(), |f| f.replace('-', "_"));
    for hit in search.search_filtered(&needle, 32 - paths.len(), |p| {
        scope.allows(search, p) && !paths.iter().any(|s| s == p)
    }) {
        paths.push(hit.path);
    }
    Some(paths)
}

pub(super) fn format_query_contracts(
    search: &WorkspaceCodeSearch,
    query: &str,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> Option<String> {
    let query = query.trim();
    let feature = re!(r#"^feature\s*=\s*["']([^"']+)["']$"#).captures(query);
    let key = feature.as_ref().map_or(query, |m| &m[1]);
    if key.is_empty()
        || (feature.is_none() && !key.starts_with('/') && !re!(r"^[\w.-]+$").is_match(key))
    {
        return None;
    }
    let paths = candidates(search, scope, hits, key, feature.is_some())?;
    scope.confirm(search, paths.iter().map(String::as_str));
    let mut groups = BTreeMap::new();
    for rel in paths {
        if scope.allows(search, &rel)
            && scope.read_back_ok(&rel)
            && let Some(content) = search.file_content(&rel)
        {
            for fact in extract_contracts(&rel, &content) {
                if fact.key != key || (feature.is_some() && fact.kind != FeatureFlag) {
                    continue;
                }
                let (defs, reads) = groups
                    .entry(fact.kind)
                    .or_insert_with(|| (Vec::new(), Vec::new()));
                let places = if fact.role == Defines { defs } else { reads };
                places.push((fact.path, fact.line));
            }
        }
    }
    if groups.is_empty() {
        return None;
    }
    let mut out = String::from("contracts:\n");
    for (kind, (defs, reads)) in groups {
        out.push_str(&format!("  {} {}\n", kind.label(), clip(key, 200)));
        for (role, places) in [("defines", defs), ("reads", reads)] {
            if !places.is_empty() {
                let shown: Vec<String> = places
                    .into_iter()
                    .take(3)
                    .map(|(path, line)| {
                        let at = scope.shown(PathRole::Evidence, under, &path);
                        format!("{}:{line}", clip(&at, 140))
                    })
                    .collect();
                out.push_str(&format!("    {role}: {}\n", shown.join(", ")));
            }
        }
    }
    super::cut_to_lines(&mut out, 1_200);
    Some(sanitize_owned(out))
}

#[cfg(test)]
#[path = "code_search_contracts_tests.rs"]
mod tests;
