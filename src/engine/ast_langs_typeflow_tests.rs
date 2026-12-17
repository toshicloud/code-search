//! Type and constant references are graph inputs, not evidence that a call occurred.
use super::super::{CodeSearchIndex, GraphCaps, analyze_file};
use super::typeflow;

fn non_calls(path: &str, src: &str, expected: &[&str]) {
    let file = analyze_file(path, src);
    let mut names = Vec::new();
    for site in &file.refs {
        assert!(!site.is_call, "{path}: {site:?}");
        names.push(site.target_name.as_str());
    }
    names.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(names, expected, "{path}: {file:?}");
}

#[test]
fn rust_constants_fields_bounds_and_return_types() {
    non_calls(
        "src/lib.rs",
        r#"
const MAX_LIMIT: usize = 10;
static DEFAULT_TIMEOUT: usize = MAX_LIMIT;
enum Mode { FIRST_MODE = 0 }
struct Router<T> { config: Option<Config>, tags: Vec<T>, name: String }
impl Service for Router<Session> {}
fn load<K, V>(input: HashMap<K, Item>, key: V) -> Result<Reply, Failure> {
    let LOCAL_NAME = DEFAULT_TIMEOUT;
    let text = "IGNORE_STRING"; // IGNORE_COMMENT
    Config::DEFAULT_PORT + settings::MAX_RETRIES
}
"#,
        &[
            "MAX_LIMIT",
            "Config",
            "Service",
            "Router",
            "Session",
            "Item",
            "Reply",
            "Failure",
            "DEFAULT_TIMEOUT",
            "Config",
            "DEFAULT_PORT",
            "MAX_RETRIES",
        ],
    );
}

#[test]
fn js_family_annotations_heritage_and_member_reads() {
    for path in ["app.ts", "app.tsx"] {
        non_calls(
            path,
            r#"
const MAX_LIMIT: number = 1;
interface Handler<T> extends Service { field: Array<Item>; tag: T; }
class Router extends Base implements Handler<Session> {
    load(value: Config, text: string): Promise<Reply> {
        const DEFAULT_PORT = MAX_LIMIT + MOD.DEFAULT_TIMEOUT;
        config.MAX_RETRIES = "IGNORE_STRING"; // IGNORE_COMMENT
    }
}
"#,
            &[
                "Service",
                "Item",
                "Base",
                "Handler",
                "Session",
                "Config",
                "Reply",
                "MAX_LIMIT",
                "DEFAULT_TIMEOUT",
            ],
        );
    }
    non_calls(
        "app.js",
        "const MAX_LIMIT = 1; function read(INPUT_NAME) { return config.MAX_RETRIES + MAX_LIMIT; }",
        &["MAX_RETRIES", "MAX_LIMIT"],
    );
}

#[test]
fn python_nested_annotations_and_qualified_reads() {
    let src = r#"
MAX_LIMIT = 10
class Router:
    items: dict[str, Item]
    def load(self, config: list[Config], data: Optional[Session], n: int) -> Foo | Bar:
        mode: mod.Mode = MOD.DEFAULT_TIMEOUT
        self.DEFAULT_PORT = MAX_LIMIT
        tag = "IGNORE_STRING"  # IGNORE_COMMENT
        return config.MAX_RETRIES
"#;
    non_calls(
        "app.py",
        src,
        &[
            "Item",
            "Config",
            "Session",
            "Foo",
            "Bar",
            "Mode",
            "DEFAULT_TIMEOUT",
            "MAX_LIMIT",
            "MAX_RETRIES",
        ],
    );
    let file = analyze_file("app.py", src);
    for (name, receiver) in [("Mode", "mod"), ("DEFAULT_TIMEOUT", "MOD"), ("MAX_RETRIES", "config")] {
        assert!(
            file.refs
                .iter()
                .any(|r| r.target_name == name && r.receiver.as_deref() == Some(receiver))
        );
    }
}

#[test]
fn cpp_nested_constant_uses_the_immediate_scope_once() {
    let file = analyze_file("app.cpp", "int port() { return app::Config::DEFAULT_PORT; }");
    let refs: Vec<_> = file
        .refs
        .iter()
        .map(|r| (r.target_name.as_str(), r.receiver.as_deref(), r.is_call))
        .collect();
    assert_eq!(refs, [("DEFAULT_PORT", Some("Config"), false)]);
}

#[test]
fn qualified_types_keep_names_filtered_on_bare_types() {
    let file = analyze_file(
        "app.go",
        "package app\nfunc use(m *sync.Map) {}\nfunc skip(m Map, n int, e error) {}",
    );
    let refs: Vec<_> = file
        .refs
        .iter()
        .map(|r| (r.target_name.as_str(), r.receiver.as_deref(), r.is_call))
        .collect();
    assert_eq!(refs, [("Map", Some("sync"), false)]);
    non_calls(
        "app.rs",
        "fn use_it(x: my_pkg::Result, y: Vec<String>, n: usize) {}",
        &["Result"],
    );
}

#[test]
fn python_unpacking_targets_are_not_reads() {
    non_calls(
        "app.py",
        "FIRST, SECOND = pair\n(LEFT, [RIGHT, *REST]) = ITEMS\nfor A_KEY, A_VALUE in PAIRS:\n    pass\n",
        &["ITEMS", "PAIRS"],
    );
}

#[test]
fn go_field_parameter_result_and_assignment_lists() {
    let file = analyze_file(
        "app.go",
        "package app\nfunc load() { _ = pkg.Router[Config]{}; _ = []Item{} }",
    );
    // The existing named composite constructor stays a call; its type arguments and
    // the element of an unnamed slice are ordinary type usages.
    let refs: Vec<_> = file.refs.iter().map(|r| (r.target_name.as_str(), r.is_call)).collect();
    assert_eq!(refs, [("Router", true), ("Config", false), ("Item", false)]);
    non_calls(
        "app.go",
        r#"
package app
const MAX_LIMIT = 10
type Router struct { config *Config; label string }
func load[T any](items []Item, key T) (Session, error) {
    LOCAL_NAME := MAX_LIMIT
    LOCAL_NAME = config.DEFAULT_TIMEOUT
    return DEFAULT_SESSION, nil
}
"#,
        &[
            "Config",
            "Item",
            "Session",
            "MAX_LIMIT",
            "DEFAULT_TIMEOUT",
            "DEFAULT_SESSION",
        ],
    );
}

#[test]
fn c_family_and_java_field_parameter_and_template_types() {
    non_calls(
        "app.c",
        r#"
enum Mode { FIRST_MODE = 1 };
static const int MAX_LIMIT = 5;
int limit(size_t len) { return MAX_LIMIT + config.DEFAULT_TIMEOUT; }
"#,
        &["MAX_LIMIT", "DEFAULT_TIMEOUT"],
    );
    non_calls(
        "app.cpp",
        r#"
struct Router { Config config; };
template <typename T> Reply load(Box<Item> items, T key, size_t len) {
    const int LOCAL_NAME = MAX_LIMIT + Config::DEFAULT_PORT;
}
"#,
        &["Config", "Reply", "Item", "MAX_LIMIT", "DEFAULT_PORT"],
    );
    non_calls(
        "Router.java",
        r#"
class Router<T> {
    static final int MAX_LIMIT = 3;
    Config config;
    Reply load(List<Item> items, Object data, T key) {
        int LOCAL_NAME = MAX_LIMIT + Config.DEFAULT_PORT;
    }
}
"#,
        &["Config", "Reply", "Item", "MAX_LIMIT", "DEFAULT_PORT"],
    );
}

#[test]
fn additional_grammars_preserve_the_member_and_type_leaf_once() {
    non_calls(
        "Router.cs",
        r#"
class Router<T> {
    const int MAX_LIMIT = 3;
    Config? Load(List<Item> input, T key) {
        int LOCAL_NAME = MAX_LIMIT + Config.DEFAULT_PORT;
    }
}
"#,
        &["Config", "Item", "MAX_LIMIT", "DEFAULT_PORT"],
    );
    non_calls(
        "Router.kt",
        r#"
const val MAX_LIMIT: Int = 3
fun load(input: List<Item>): Config? {
    val LOCAL_NAME = MAX_LIMIT + Config.DEFAULT_PORT
    return null
}
"#,
        &["Item", "Config", "MAX_LIMIT", "DEFAULT_PORT"],
    );
    non_calls(
        "Router.swift",
        r#"
let MAX_LIMIT: Int = 3
func load(input: [Item]) -> Config? {
    let LOCAL_NAME = MAX_LIMIT + Config.DEFAULT_PORT
    return nil
}
"#,
        &["Item", "Config", "MAX_LIMIT", "DEFAULT_PORT"],
    );
}

#[test]
fn names_and_call_targets_do_not_turn_into_reads() {
    for name in ["T", "K", "V", "N", "_", "__", "_1", "1MAX", "Mixed", "ÉT", ""] {
        assert!(!typeflow::constant_name(name));
    }
    for name in ["AB", "_LIMIT", "MAX_2", "V2"] {
        assert!(typeflow::constant_name(name));
    }
    let file = analyze_file(
        "src/lib.rs",
        "fn read() { LOAD(MAX_LIMIT); MOD::RUN(); trace!(PRINT(DEFAULT_TIMEOUT)); }",
    );
    let refs: Vec<_> = file.refs.iter().map(|r| (r.target_name.as_str(), r.is_call)).collect();
    for name in ["LOAD", "RUN", "PRINT"] {
        assert_eq!(refs.iter().filter(|(n, _)| *n == name).count(), 1, "{refs:?}");
        assert!(refs.contains(&(name, true)));
    }
    for name in ["MAX_LIMIT", "DEFAULT_TIMEOUT"] {
        assert!(refs.contains(&(name, false)));
    }
}

#[test]
fn generic_construction_preserves_the_call_and_walks_type_arguments() {
    let file = analyze_file("src/lib.rs", "fn load() { let x = Router::<Config> {}; }");
    let refs: Vec<_> = file.refs.iter().map(|r| (r.target_name.as_str(), r.is_call)).collect();
    assert_eq!(refs, [("Router", true), ("Config", false)]);
}

#[test]
fn graph_incoming_edges_include_constant_readers_and_type_users() {
    let path = "src/lib.rs";
    let src = "const MAX_LIMIT: usize = 3;\nstatic DEFAULT_TIMEOUT: usize = 2;\nstruct Config;\nfn load(config: Config) -> usize { MAX_LIMIT + DEFAULT_TIMEOUT }\n";
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file(path, src));
    for name in ["MAX_LIMIT", "DEFAULT_TIMEOUT", "Config"] {
        let target = idx.find_defs(name, |_| true).remove(0);
        let graph = idx.symbol_graph(path, &target.def, GraphCaps::TRACE, |_| true);
        let readers: Vec<_> = graph.callers.iter().map(|edge| edge.symbol.as_deref()).collect();
        assert_eq!(readers, [Some("load")], "{name}: {graph:?}");
    }
}
