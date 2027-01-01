use super::AstLang;

pub(super) fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Whether `path` is a C or C++ header whose prototypes count as definitions.
pub fn is_c_header(lang: AstLang, path: &str) -> bool {
    let Some((_, ext)) = file_name(path).rsplit_once('.') else {
        return false;
    };
    match lang {
        AstLang::C => ext.eq_ignore_ascii_case("h"),
        AstLang::Cpp => matches!(ext.to_ascii_lowercase().as_str(), "hpp" | "hxx" | "hh"),
        _ => false,
    }
}

/// Whether a path is test code by the language's folder or filename convention.
pub fn is_test_path(lang: AstLang, path: &str) -> bool {
    let mut parts: Vec<&str> = path.split(['/', '\\']).collect();
    let file = parts.pop().unwrap_or(path);
    let in_dir = |dirs: &[&str]| parts.iter().any(|d| dirs.contains(d));
    let ends = |suffixes: &[&str]| suffixes.iter().any(|s| file.ends_with(s));
    let stem = file.split('.').next().unwrap_or(file);
    match lang {
        AstLang::Cpp => {
            in_dir(&["tests", "test"])
                || ends(&[
                    "_test.cpp",
                    "_test.cc",
                    "_test.cxx",
                    "_tests.cpp",
                    "_tests.cc",
                ])
        }
        AstLang::CSharp => in_dir(&["Tests", "tests"]) || ends(&["Test.cs", "Tests.cs"]),
        AstLang::Php => in_dir(&["tests"]) || ends(&["Test.php", "Tests.php"]),
        AstLang::Ruby => in_dir(&["spec", "test"]) || ends(&["_spec.rb", "_test.rb"]),
        AstLang::Kotlin => in_dir(&["test", "tests"]) || ends(&["Test.kt", "Tests.kt"]),
        AstLang::Swift => in_dir(&["Tests", "tests"]) || ends(&["Test.swift", "Tests.swift"]),
        _ if in_dir(&["tests", "test", "__tests__"]) => true,
        AstLang::Rust => file == "tests.rs" || stem.ends_with("_test") || stem.ends_with("_tests"),
        AstLang::Go => file.ends_with("_test.go"),
        AstLang::Python => {
            stem.starts_with("test_") || stem.ends_with("_test") || stem == "conftest"
        }
        AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => {
            file.contains(".test.") || file.contains(".spec.")
        }
        AstLang::Java => stem.ends_with("Test") || stem.ends_with("Tests"),
        AstLang::C => stem.starts_with("test_") || stem.ends_with("_test"),
    }
}

/// Whether `path` is a test file: a language convention ([`is_test_path`]) where [`AstLang`] names
/// the path, else a `tests`, `test` or `__tests__` folder segment (any case), or a file the generic
/// convention names a test (`tests.*`, `*_test.*`, `*_tests.*`, `*.test.*`, `*.spec.*`).
pub(crate) fn is_test_file_path(path: &str) -> bool {
    if let Some(lang) = AstLang::from_path(path) {
        return is_test_path(lang, path);
    }
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split(['/', '\\']).collect();
    let dirs = segments.split_last().map_or(&[][..], |(_, dirs)| dirs);
    if dirs
        .iter()
        .any(|dir| matches!(*dir, "tests" | "test" | "__tests__"))
    {
        return true;
    }
    let file = segments.last().copied().unwrap_or("");
    let stem = file.split('.').next().unwrap_or(file);
    stem == "tests"
        || stem.ends_with("_test")
        || stem.ends_with("_tests")
        || file.contains(".test.")
        || file.contains(".spec.")
}
