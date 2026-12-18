use super::super::{CodeSearchArgs, SEARCH_MAX_BYTES, format_code_search};
use super::*;
use crate::ReadPolicy;
use crate::pack::fs::test_fs::MemFs;

fn check(path: &str, body: &str, expected: &[(ContractKind, &str, ContractRole, usize)]) {
    let facts = extract_contracts(path, body);
    let actual: Vec<_> = facts
        .iter()
        .map(|f| {
            assert_eq!(f.path, path);
            (f.kind, f.key.as_str(), f.role, f.line)
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn routes_join_handlers_to_consumers_and_deduplicate_by_role() {
    check(
        "api.rs",
        r#"#[get("/orders")]
router.route("/orders", list);
app.post('/submit', next);
@bp.route("/admin")
http.HandleFunc("/status", ping)
r.GET("/", hello)
fetch("/orders")
axios.delete('/orders')
axios.request("/submit")
fetch("https://example.com")
"#,
        &[
            (Route, "/orders", Defines, 1),
            (Route, "/submit", Defines, 3),
            (Route, "/admin", Defines, 4),
            (Route, "/status", Defines, 5),
            (Route, "/", Defines, 6),
            (Route, "/orders", Reads, 7),
            (Route, "/submit", Reads, 9),
        ],
    );
}

#[test]
fn env_definitions_and_accessors_never_include_values() {
    check(
        ".env.example",
        " export DB_HOST = ignored\nAPI_URL=http://ignored\nlower=no",
        &[
            (EnvVar, "DB_HOST", Defines, 1),
            (EnvVar, "API_URL", Defines, 2),
        ],
    );
    check(
        "deploy.yml",
        "service:\n  env:\n    DB_HOST: db\n    - name: API_URL\n      value: hidden\n  image: v1",
        &[
            (EnvVar, "DB_HOST", Defines, 3),
            (EnvVar, "API_URL", Defines, 4),
            (ConfigKey, "service.image", Defines, 6),
        ],
    );
    check(
        "main.rs",
        r#"env::set_var("DB_HOST", "secret");
std::env::var_os("DB_HOST")
option_env!("API_URL")
process.env.DB_PORT
process.env['TOKEN']
os.environ.get("HOME")
os.environ['USER']
os.getenv("PASSWORD")
os.LookupEnv("SESSION")
os.Getenv("PORT")
"#,
        &[
            (EnvVar, "DB_HOST", Defines, 1),
            (EnvVar, "DB_HOST", Reads, 2),
            (EnvVar, "API_URL", Reads, 3),
            (EnvVar, "DB_PORT", Reads, 4),
            (EnvVar, "TOKEN", Reads, 5),
            (EnvVar, "HOME", Reads, 6),
            (EnvVar, "USER", Reads, 7),
            (EnvVar, "PASSWORD", Reads, 8),
            (EnvVar, "SESSION", Reads, 9),
            (EnvVar, "PORT", Reads, 10),
        ],
    );
}

#[test]
fn flags_canonicalize_bare_names_and_derive_clap_long_fields() {
    check(
        "cli.rs",
        r#"#[arg(short, long)]
pub dry_run: bool,
#[arg(long = "verbose")]
loud: bool,
Arg::new("log").long("log")
flag.String("host", "", "...")
flag.BoolVar(&value, "silent", true, "...")
parser.add_argument("--count")
program.option("-f, --file <file>")
process.argv.includes("--dry-run")
if "--verbose" in sys.argv:
"#,
        &[
            (CliFlag, "--dry-run", Defines, 2),
            (CliFlag, "--verbose", Defines, 3),
            (CliFlag, "--log", Defines, 5),
            (CliFlag, "--host", Defines, 6),
            (CliFlag, "--silent", Defines, 7),
            (CliFlag, "--count", Defines, 8),
            (CliFlag, "--file", Defines, 9),
            (CliFlag, "--dry-run", Reads, 10),
            (CliFlag, "--verbose", Reads, 11),
        ],
    );
}

#[test]
fn config_definitions_join_nested_keys_and_exclude_locks() {
    check(
        "app.toml",
        "[server.http]\nport = 80",
        &[(ConfigKey, "server.http.port", Defines, 2)],
    );
    check(
        "app.yaml",
        "server:\n  http:\n    port: 80",
        &[(ConfigKey, "server.http.port", Defines, 3)],
    );
    check(
        "tsconfig.json",
        "{\n \"compilerOptions\": {\n \"strict\": true\n }}",
        &[(ConfigKey, "compilerOptions.strict", Defines, 3)],
    );
    check(
        "main.go",
        "viper.GetInt(\"server.http.port\")\nsettings['db.path']",
        &[
            (ConfigKey, "server.http.port", Reads, 1),
            (ConfigKey, "db.path", Reads, 2),
        ],
    );
    check("pnpm-lock.yaml", "key: value", &[]);
    check("data.json", r#"{"key":"value"}"#, &[]);
    let many = (0..100)
        .map(|i| format!(r#""k{i}":true"#))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        extract_contracts("settings.json", &format!("{{{many}}}")).len(),
        64
    );
}

#[test]
fn sql_tables_require_statement_context_outside_sql_files() {
    check(
        "ui.js",
        r#""please update your settings"; "join us from home""#,
        &[],
    );
    check(
        "schema.sql",
        "CREATE TEMPORARY TABLE IF NOT EXISTS users (id INT);\nINSERT INTO users VALUES (1);\nSELECT * FROM posts JOIN tags ON posts.id = tags.post_id;\nupdate flags set active = true;\nFROM only JOIN lateral FROM dual",
        &[
            (SqlTable, "users", Defines, 1),
            (SqlTable, "users", Reads, 2),
            (SqlTable, "posts", Reads, 3),
            (SqlTable, "tags", Reads, 3),
            (SqlTable, "flags", Reads, 4),
        ],
    );
    check(
        "data.py",
        "run('select name from users')\nrun(\"DELETE FROM sessions\")\n# SELECT * FROM notes",
        &[
            (SqlTable, "users", Reads, 1),
            (SqlTable, "sessions", Reads, 2),
        ],
    );
}

#[test]
fn features_use_cargo_namespace_and_guarded_cfg_syntax() {
    check(
        "Cargo.toml",
        "[features]\nfast-path = []\n[package]\nname = 'app'",
        &[
            (FeatureFlag, "fast-path", Defines, 2),
            (ConfigKey, "package.name", Defines, 4),
        ],
    );
    check(
        "lib.rs",
        r#"#[cfg(feature = "fast-path")]
cfg!(any(feature="more", feature="other"))
feature = "not-a-guard"
isFeatureEnabled("new-ui")
feature_flag("beta")
BoolVariation("canary")
"#,
        &[
            (FeatureFlag, "fast-path", Reads, 1),
            (FeatureFlag, "more", Reads, 2),
            (FeatureFlag, "other", Reads, 2),
            (FeatureFlag, "new-ui", Reads, 4),
            (FeatureFlag, "beta", Reads, 5),
            (FeatureFlag, "canary", Reads, 6),
        ],
    );
}

#[test]
fn plain_strings_comments_and_english_are_not_contracts() {
    check(
        "plain.ts",
        r#"const examples = ["DATABASE_URL", "read from users", "/api/plain", "--plain"];
// fetch("/not-a-route"); SELECT * FROM notes;
const text = "process.env.SECRET";
const names = ["args", "--not-an-argument"];
let note = "read from users"; let action = "select";
"#,
        &[],
    );
}

fn workspace(files: &[(&str, &str)]) -> (MemFs, WorkspaceCodeSearch) {
    let files = files
        .iter()
        .map(|(p, s)| (format!("/ws/{p}"), s.to_string()))
        .collect::<Vec<_>>();
    let fs = MemFs::from_owned(&files);
    let mut search = WorkspaceCodeSearch::new("/ws").unwrap();
    search.index_workspace(&fs, None).unwrap();
    (fs, search)
}

#[test]
fn acronym_search_does_not_confirm_unrelated_env_files() {
    let (fs, search) = workspace(&[
        ("main.ts", "const HTTP = 1;"),
        (".env.example", "API_URL=example"),
    ]);
    let scope = Scope::new(None, &[], None, &fs);
    assert!(scope.allows(&search, ".env.example"));
    assert!(search.file_sha256(".env.example").is_some());
    let hits = search.search("HTTP", 5);
    assert_eq!(hits.len(), 1);
    assert!(format_query_contracts(&search, "HTTP", &hits, "", &scope).is_none());
    assert!(!scope.read_back_ok(".env.example"));
    assert!(!scope.read_back_ok("main.ts"));
}

#[test]
fn ordinary_search_only_confirms_files_after_matching_snippet_evidence() {
    let (fs, search) = workspace(&[(
        "src/main.rs",
        "fn needle() { run(\"SELECT * FROM users\"); }\n",
    )]);
    let scope = Scope::new(None, &[], None, &fs);
    let hits = search.search("needle", 5);
    assert_eq!(hits.len(), 1);
    assert!(format_query_contracts(&search, "needle", &hits, "", &scope).is_none());
    assert!(!scope.read_back_ok("src/main.rs"));

    let hits = search.search("users", 5);
    let section = format_query_contracts(&search, "users", &hits, "", &scope).unwrap();
    assert!(section.contains("SqlTable users"), "{section}");
    assert!(scope.read_back_ok("src/main.rs"));
}

#[test]
fn search_with_no_literal_hit_still_finds_clap_field() {
    let (fs, search) = workspace(&[(
        "src/cli.rs",
        "struct Options {\n #[arg(long)]\n verbose: bool,\n}\n",
    )]);
    let scope = Scope::new(None, &[], None, &fs);
    let args = CodeSearchArgs {
        query: "--verbose".into(),
        ..Default::default()
    };
    let out = format_code_search(&search, &args, &[], &scope);
    assert!(out.starts_with("contracts:\n  CliFlag --verbose"), "{out}");
    assert!(out.contains("defines: src/cli.rs:3"), "{out}");
}

#[test]
fn contract_lookup_checks_policy_gone_and_read_back_before_naming_paths() {
    let (fs, search) = workspace(&[
        ("src/api.ts", "app.get('/ping', ping);"),
        ("src/ui.ts", "fetch('/ping');"),
        ("secret/api.ts", "app.get('/ping', hidden);"),
        ("gone.ts", "fetch('/ping');"),
        ("changed.ts", "fetch('/ping');"),
    ]);
    let current = MemFs::from_owned(&[
        ("/ws/src/api.ts".into(), "app.get('/ping', ping);".into()),
        ("/ws/src/ui.ts".into(), "fetch('/ping');".into()),
        (
            "/ws/secret/api.ts".into(),
            "app.get('/ping', hidden);".into(),
        ),
        ("/ws/gone.ts".into(), "fetch('/ping');".into()),
        ("/ws/changed.ts".into(), "fetch('/different');".into()),
    ]);
    let policy = ReadPolicy {
        read_denies: vec!["/ws/secret".into()],
        ..Default::default()
    };
    let gone = ["gone.ts".into()];
    let scope = Scope::new(None, &gone, Some(&policy), &current);
    let hits = search.search("ping", 20);
    assert!(hits.len() >= 5);
    let out = format_query_contracts(&search, "/ping", &hits, "sub", &scope).unwrap();
    assert_eq!(
        out,
        "contracts:\n  Route /ping\n    defines: sub/src/api.ts:1\n    reads: sub/src/ui.ts:1\n"
    );
    let args = CodeSearchArgs {
        query: "/ping".into(),
        ..Default::default()
    };
    let scope = Scope::new(None, &[], None, &fs);
    let out = format_code_search(&search, &args, &hits, &scope);
    assert!(
        out.len() <= SEARCH_MAX_BYTES && out.contains("contracts:\n  Route /ping"),
        "{out}"
    );
}
