use super::*;

fn args(words: &[&str]) -> impl Iterator<Item = OsString> {
    words.iter().map(OsString::from)
}

fn call(words: &[&str]) -> (Options, Request) {
    match parse(args(words)).unwrap() {
        Action::Call(options, request) => (options, request),
        Action::Help => panic!("expected request for {words:?}"),
    }
}

#[test]
fn commands_select_the_wire_method_and_mode() {
    for mode in ["search", "trace", "atlas", "skeleton", "slice", "auto"] {
        let (_, req) = call(&[mode, "symbol"]);
        assert_eq!(req.id, 2);
        assert_eq!(req.method, "search");
        let args = &req.params["args"];
        if mode == "auto" {
            assert!(args.get("mode").is_none());
        } else {
            assert_eq!(args["mode"], mode);
        }
    }
    for (command, method) in [
        ("ping", "ping"),
        ("status", "git_snapshot"),
        ("prewarm", "prewarm"),
    ] {
        assert_eq!(call(&[command]).1.method, method);
    }
    for command in ["trace", "auto", "skeleton"] {
        let (_, req) = call(&[command, "--diff", "working"]);
        assert_eq!(req.params["args"]["diff"], "working");
    }
    assert_eq!(call(&["atlas"]).1.params["args"]["query"], "");
    assert!(matches!(
        crate::parse_args(args(&["serve"])),
        Some(crate::Command::Serve(_))
    ));
    for flag in ["--version", "-V"] {
        assert_eq!(
            crate::parse_args(args(&[flag])),
            Some(crate::Command::Version)
        );
    }
}

#[test]
fn flags_map_to_request_fields_and_preserve_query_text() {
    let (opts, req) = call(&[
        "trace",
        "--root=project",
        "--socket",
        "run/v1.sock",
        "--json",
        "-n=4",
        "--max-bytes",
        "2000",
        "-g",
        "*.rs",
        "--glob=!tests/**",
        "-p=src",
        "--depth",
        "2",
        "--direction=callees",
        "--to",
        "sink",
        "prompt",
        "cache",
        "prefix",
    ]);
    assert_eq!(opts.root, Some("project".into()));
    assert_eq!(opts.socket, Some("run/v1.sock".into()));
    assert!(opts.json);
    assert_eq!(
        req.params["args"],
        json!({
            "mode": "trace", "limit": 4, "max_bytes": 2000, "glob": ["*.rs", "!tests/**"],
            "path_prefix": "src", "depth": 2, "direction": "callees", "to": "sink",
            "query": "prompt cache prefix",
        })
    );
    let (opts, req) = call(&[
        "search",
        "--dir",
        "src",
        "--socket=run/socket",
        "--no-daemon",
        "--glob=*.rs",
        "--limit",
        "3",
        "--path-prefix",
        "lib",
        "--",
        "-q",
        "--json",
    ]);
    assert!(opts.standalone && !opts.json);
    assert_eq!(opts.socket, Some("run/socket".into()));
    assert_eq!(opts.root, Some("src".into()));
    assert_eq!(
        req.params["args"],
        json!({
            "query":"-q --json", "mode":"search", "glob":"*.rs", "limit":3, "path_prefix":"lib"
        })
    );
    let (_, req) = call(&[
        "slice",
        "compute",
        "--to=total",
        "--depth=1",
        "--direction",
        "both",
    ]);
    assert_eq!(
        req.params["args"],
        json!({"mode":"slice","query":"compute total","depth":1,"direction":"both"})
    );
    assert!(call(&["ping", "--no-spawn"]).0.no_spawn);
}

#[test]
fn help_and_usage_errors_do_not_dial() {
    for words in [
        &["help"][..],
        &["help", "serve"],
        &["--help"],
        &["-h"],
        &["trace", "--help"],
    ] {
        assert!(matches!(parse(args(words)), Ok(Action::Help)));
    }
    for words in [
        &[][..],
        &["unknown"],
        &["help", "unknown"],
        &["search"],
        &["slice"],
        &["trace"],
        &["auto"],
        &["skeleton"],
        &["search", "--bad", "x"],
        &["search", "x", "--glob"],
        &["search", "x", "-n=-1"],
        &["search", "x", "--max-bytes", "0"],
        &["trace", "x", "--direction", "up"],
        &["trace", "x", "--depth=11"],
        &["search", "x", "--diff=working"],
        &["trace", "--to", "y", "--diff=working"],
        &["status", "extra"],
        &["ping", "--socket="],
        &["prewarm", "--root", "--json"],
        &["search", "--no-spawn", "symbol"],
    ] {
        assert!(parse(args(words)).is_err(), "{words:?}");
    }
}

#[test]
fn rendering_only_adds_a_missing_newline() {
    for (text, expected) in [("", ""), ("answer", "answer\n"), ("answer\n", "answer\n")] {
        let mut out = Vec::new();
        render(&mut out, "search", json!({"text": text}), false).unwrap();
        assert_eq!(out, expected.as_bytes());
    }
}
