use super::{
    FORCED_PARSE_TIMEOUT_MARKER, LARGE_PARSE_DROP_BYTES, analyze_file, clear_thread_parsers,
    set_forced_parse_timeout, thread_parser_count,
};

struct ResetForcedTimeout;

impl Drop for ResetForcedTimeout {
    fn drop(&mut self) {
        set_forced_parse_timeout(false);
    }
}

#[test]
fn small_parse_keeps_parser_and_large_parse_drops_only_that_language() {
    clear_thread_parsers();
    assert_eq!(thread_parser_count(), 0);

    // Small Rust and Python files stay cached in the thread-local pool.
    let _ = analyze_file("src/small.rs", "pub fn small() -> usize { 1 }\n");
    let _ = analyze_file("src/small.py", "def small():\n    return 1\n");
    assert_eq!(thread_parser_count(), 2);

    // A Rust file strictly larger than 128 KiB (multi-line so it passes the minified guard)
    // drops the Rust parser while keeping Python.
    let unit = "pub fn large_item() -> usize { 1 }\n";
    let large_rs = unit.repeat((LARGE_PARSE_DROP_BYTES / unit.len()) + 1);
    assert!(large_rs.len() > LARGE_PARSE_DROP_BYTES);
    let parsed = analyze_file("src/large.rs", &large_rs);
    assert!(!parsed.symbols.is_empty());
    assert_eq!(thread_parser_count(), 1);

    // Explicit clear drops the remaining language parser as well.
    clear_thread_parsers();
    assert_eq!(thread_parser_count(), 0);
}

#[test]
fn timed_out_parse_drops_thread_local_parser() {
    clear_thread_parsers();
    let _ = analyze_file("src/warm.rs", "pub fn warm() -> usize { 1 }\n");
    assert_eq!(thread_parser_count(), 1);

    let _reset = ResetForcedTimeout;
    set_forced_parse_timeout(true);
    let slow = format!("pub fn {FORCED_PARSE_TIMEOUT_MARKER}() {{}}\n");
    let analysis = analyze_file("src/slow.rs", &slow);
    assert!(analysis.symbols.is_empty());
    assert_eq!(thread_parser_count(), 0);
}
