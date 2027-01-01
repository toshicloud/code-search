use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::protocol::{GitSnapshotResult, Request, Response};
use crate::workspace::{
    ToolCall,
    pack::{CODE_SEARCH, code_search::code_search_args},
};

#[cfg(unix)]
mod dial;
#[cfg(test)]
mod tests;

const HELP: &str = "\
usage: toshi-code-search COMMAND [OPTIONS] [--] [QUERY...]

  search QUERY...     Find matching code
  auto [QUERY...]     Pick a search mode from a query or --diff
  trace [QUERY...]    Trace symbols, paths or a diff
  skeleton [TARGET...]  Outline files, symbols or a diff
  atlas [QUERY...]    Map the workspace
  slice SYMBOL [VAR]  Show data flow within a function
  status              Show the Git workspace snapshot
  prewarm             Warm the workspace index
  ping [--no-spawn]   Check the daemon (optionally without starting it)
  serve               Serve RPC over stdio or --socket PATH
                      [--idle-secs N] [--pool-capacity N] [--prewarm-max-bytes BYTES]
                      [--parent-pid PID | --socket PATH]
  help [COMMAND]      Show usage (-h, --help)
  -V, --version       Show version

Options:
  -C, --root, --dir PATH  Workspace directory (default: current directory)
  -p, --path-prefix DIR   Restrict search to a subtree
  -g, --glob PATTERN      Filter files (repeatable)
  -n, --limit N           Maximum hits
      --max-bytes N       Answer size (256..32768)
      --diff SPEC         working, staged, a ref or a range (auto, trace, skeleton)
      --depth N           Trace depth (1..10)
      --direction DIR     callers, callees or both
      --to TARGET         Trace destination or slice variable
      --socket PATH       Use a specific Unix socket
      --standalone        Run locally without a daemon (alias: --no-daemon)
      --json              Print the JSON result
      --                  Treat remaining words as query text

Examples:
  toshi-code-search search -g '*.rs' prompt cache prefix
  toshi-code-search trace --diff working --direction callers
  toshi-code-search skeleton -C project src/lib.rs --json
  toshi-code-search status --standalone";

#[derive(Debug, Default)]
struct Options {
    root: Option<PathBuf>,
    socket: Option<PathBuf>,
    standalone: bool,
    no_spawn: bool,
    json: bool,
}

#[derive(Debug)]
enum Action {
    Help,
    Call(Options, Request),
}

fn method(command: &str) -> Result<&'static str, String> {
    match command {
        "search" | "trace" | "auto" | "slice" | "atlas" | "skeleton" => Ok("search"),
        "status" => Ok("git_snapshot"),
        "ping" => Ok("ping"),
        "prewarm" => Ok("prewarm"),
        _ => Err(format!("unknown command: {command}")),
    }
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Action, String> {
    let command = args.next().ok_or("missing command")?;
    let command = command.to_str().ok_or("invalid command")?;
    if matches!(command, "help" | "--help" | "-h") {
        if let Some(topic) = args.next() {
            let topic = topic.to_str().ok_or("invalid help topic")?;
            if !matches!(topic, "serve" | "help" | "--version" | "-V") {
                method(topic)?;
            }
            if args.next().is_some() {
                return Err("help accepts only one command".into());
            }
        }
        return Ok(Action::Help);
    }
    let method = method(command)?;
    let mut options = Options::default();
    let mut search = json!({});
    if method == "search" && command != "auto" {
        search["mode"] = json!(command);
    }
    let mut words = Vec::new();
    let mut globs = Vec::new();
    let mut slice_variable = None;
    let mut positional = false;
    while let Some(arg) = args.next() {
        if positional || !arg.as_encoded_bytes().starts_with(b"-") {
            words.push(arg.into_string().map_err(|_| "query must be UTF-8")?);
            continue;
        }
        let socket = crate::strip_socket_equals(&arg);
        if arg == "--socket" || socket.is_some() {
            let path = socket
                .or_else(|| {
                    args.next()
                        .filter(|v| !v.as_encoded_bytes().starts_with(b"-"))
                })
                .filter(|v| crate::valid_socket_os_value(v))
                .ok_or("--socket requires a path")?;
            options.socket = Some(path.into());
            continue;
        }
        let flag = arg.to_str().ok_or("option must be UTF-8")?;
        match flag {
            "--" => positional = true,
            "-h" | "--help" => return Ok(Action::Help),
            "--json" => options.json = true,
            "--standalone" | "--no-daemon" => options.standalone = true,
            "--no-spawn" if command == "ping" => options.no_spawn = true,
            _ => {
                let (name, inline) = flag
                    .split_once('=')
                    .map_or((flag, None), |(k, v)| (k, Some(v)));
                let mut value = || {
                    inline
                        .map(str::to_owned)
                        .or_else(|| {
                            args.next()?
                                .into_string()
                                .ok()
                                .filter(|s| !s.starts_with('-'))
                        })
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| format!("{name} requires a value"))
                };
                match name {
                    "-C" | "--root" | "--dir" => options.root = Some(value()?.into()),
                    _ if method != "search" => {
                        return Err(format!("unknown option for {command}: {name}"));
                    }
                    "-p" | "--path-prefix" => search["path_prefix"] = json!(value()?),
                    "-g" | "--glob" => globs.push(value()?),
                    "--to" if command == "slice" => slice_variable = Some(value()?),
                    "--diff" | "--direction" | "--to" => search[&name[2..]] = json!(value()?),
                    "-n" | "--limit" | "--max-bytes" | "--depth" => {
                        let key = match name {
                            "--depth" => "depth",
                            "--max-bytes" => "max_bytes",
                            _ => "limit",
                        };
                        search[key] = json!(
                            value()?
                                .parse::<u64>()
                                .map_err(|_| format!("invalid number for {name}"))?
                        );
                    }
                    _ => return Err(format!("unknown option: {name}")),
                }
            }
        }
    }
    let mut params = json!({});
    if method == "search" {
        if globs.len() == 1 {
            search["glob"] = json!(globs[0]);
        } else if !globs.is_empty() {
            search["glob"] = json!(globs);
        }
        // Slice's wire format is "symbol variable", not a trace route.
        if let Some(variable) = slice_variable {
            if words.iter().flat_map(|w| w.split_whitespace()).count() != 1
                || variable.split_whitespace().count() != 1
            {
                return Err("slice --to requires one symbol and one variable".into());
            }
            words.push(variable);
        }
        search["query"] = json!(words.join(" "));
        // Keep validation (including globs and mode combinations) identical to RPC.
        code_search_args(Some(&ToolCall {
            name: CODE_SEARCH.into(),
            arguments: search.to_string(),
        }))
        .map_err(|err| err.message)?;
        params["args"] = search;
        params["session_id"] = json!("cli");
    } else if !words.is_empty() {
        return Err(format!("{command} takes no query"));
    }
    Ok(Action::Call(
        options,
        Request {
            id: 2,
            method: method.into(),
            params,
        },
    ))
}

fn execute(options: &Options, mut request: Request) -> io::Result<Response> {
    if request.method != "ping" {
        let path = match &options.root {
            Some(root) => root.clone(),
            None => std::env::current_dir()?,
        };
        let root = path
            .canonicalize()
            .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", path.display())))?;
        if !root.is_dir() {
            return Err(io::Error::other(format!(
                "{} is not a directory",
                root.display()
            )));
        }
        let cwd = root
            .to_str()
            .ok_or_else(|| io::Error::other("workspace path must be UTF-8"))?;
        request.params["cwd"] = json!(cwd);
        request.params["root"] = json!(cwd);
        // An explicit policy is required for prewarm and shared index reuse.
        request.params["sandbox"] = json!({});
    }
    #[cfg(unix)]
    if !options.standalone
        && let Some(path) = dial::socket_path(options)
    {
        match dial::connect(&path, options.no_spawn) {
            Ok(mut connection) => return dial::call(&mut connection, &request),
            Err(err) if options.socket.is_some() || request.method == "ping" => {
                return Err(io::Error::new(
                    err.kind(),
                    format!("socket {}: {err}", path.display()),
                ));
            }
            Err(_) => {}
        }
    }
    Ok(crate::server::run_once(request))
}

fn status(out: &mut impl Write, snapshot: GitSnapshotResult) -> io::Result<()> {
    write!(
        out,
        "{}",
        snapshot.branch.as_deref().unwrap_or("detached HEAD")
    )?;
    if let Some(head) = snapshot.head {
        write!(out, " @ {head}")?;
    }
    if let Some(delta) = snapshot.ahead_behind {
        write!(out, " (ahead {}, behind {})", delta.ahead, delta.behind)?;
    }
    writeln!(out)?;
    for (label, paths) in [
        ("staged", snapshot.staged),
        ("unstaged", snapshot.unstaged),
        ("untracked", snapshot.untracked),
    ] {
        for path in paths {
            writeln!(out, "{label}: {path}")?;
        }
    }
    if snapshot.truncated {
        writeln!(out, "(truncated)")?;
    }
    Ok(())
}

fn render(out: &mut impl Write, method: &str, result: Value, json: bool) -> io::Result<()> {
    if json {
        return writeln!(out, "{result}");
    }
    match method {
        "ping" => writeln!(
            out,
            "{}",
            json!({
                "ok": result["ok"], "mode": result["mode"],
                "version": result["version"], "protocol": result["protocol"]
            })
        ),
        "prewarm" => writeln!(out, "Prewarm requested."),
        "git_snapshot" => status(out, serde_json::from_value(result)?),
        _ => {
            let text = result["text"]
                .as_str()
                .ok_or_else(|| io::Error::other("missing search text"))?;
            out.write_all(text.as_bytes())?;
            if !text.is_empty() && !text.ends_with('\n') {
                writeln!(out)?;
            }
            Ok(())
        }
    }
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> i32 {
    let (options, request) = match parse(args) {
        Ok(Action::Help) => return print_result(writeln!(io::stdout().lock(), "{HELP}")),
        Ok(Action::Call(options, request)) => (options, request),
        Err(message) => {
            eprintln!("toshi-code-search: {message}\nusage: toshi-code-search help [COMMAND]");
            return 2;
        }
    };
    let method = request.method.clone();
    let response = match execute(&options, request) {
        Ok(response) => response,
        Err(err) => return print_result(Err(err)),
    };
    if let Some(error) = response.error {
        eprintln!("toshi-code-search: {}", error.message);
        return if error.code == "invalid_argument" {
            2
        } else {
            1
        };
    }
    if response.result["is_error"] == true {
        eprintln!(
            "{}",
            response.result["text"].as_str().unwrap_or("search failed")
        );
        return 1;
    }
    print_result(render(
        &mut io::stdout().lock(),
        &method,
        response.result,
        options.json,
    ))
}

fn print_result(result: io::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("toshi-code-search: {err}");
            1
        }
    }
}
