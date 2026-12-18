//! Lexical path folding and path globs for read policies.

/// One piece of a compiled path glob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Piece {
    /// `**/`: zero or more whole segments, each with its `/`.
    Dirs,
    /// `**` not followed by `/`: any characters, `/` included.
    All,
    /// `*`: any characters within one segment.
    Segment,
    /// A literal character.
    Literal(char),
}

/// Only stars are wildcards in read policies; `?` is literal.
fn compile(pattern: &str) -> Vec<Piece> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut pieces = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '*' && chars.get(i + 1) == Some(&'*') {
            if chars.get(i + 2) == Some(&'/') {
                pieces.push(Piece::Dirs);
                i += 3;
            } else {
                pieces.push(Piece::All);
                i += 2;
            }
        } else if chars[i] == '*' {
            pieces.push(Piece::Segment);
            i += 1;
        } else {
            pieces.push(Piece::Literal(chars[i]));
            i += 1;
        }
    }
    pieces
}

fn glob_at(pieces: &[Piece], text: &[char]) -> bool {
    let n = text.len();
    let mut dp = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    dp[0] = true;
    for &piece in pieces {
        next.fill(false);
        match piece {
            Piece::Literal(c) => {
                for j in 1..=n {
                    next[j] = dp[j - 1] && text[j - 1] == c;
                }
            }
            Piece::Segment => {
                next[0] = dp[0];
                for j in 1..=n {
                    next[j] = dp[j] || (text[j - 1] != '/' && next[j - 1]);
                }
            }
            Piece::All => {
                next[0] = dp[0];
                for j in 1..=n {
                    next[j] = dp[j] || next[j - 1];
                }
            }
            Piece::Dirs => {
                let mut seen = false;
                for j in 0..=n {
                    next[j] = dp[j] || (j > 0 && text[j - 1] == '/' && seen);
                    seen |= dp[j];
                }
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }
    dp[n]
}

/// Does the path glob `pattern` match the whole of `path`? A trailing `/**` also matches the
/// directory itself.
///
/// The common deny-list shapes (`lit`, `lit/**`, `**/lit`, `**/lit/**`) are answered without
/// allocating; every other pattern is pruned on its literal prefix and suffix before the compiled
/// matcher runs. Each `/**` stripped off the end is tried as its own pattern too.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == path;
    }
    if let Some(dir) = pattern.strip_suffix("/**")
        && !dir.contains('*')
    {
        return path == dir
            || (path.starts_with(dir) && path.as_bytes().get(dir.len()) == Some(&b'/'));
    }
    if let Some(rest) = pattern.strip_prefix("**/") {
        if !rest.contains('*') {
            return matches_dirs_tail(rest, path);
        }
        if let Some(dir) = rest.strip_suffix("/**")
            && !dir.contains('*')
        {
            return matches_dirs_tail(dir, path) || contains_segment_prefix(path, dir);
        }
        if let Some(answer) = star_edge_fast_path(rest, path) {
            return answer;
        }
    }
    // Shortest candidate first, then each `/**` added back: the order the recursion tried them in,
    // so a match on the bare directory short-circuits before any longer candidate runs.
    let mut len = pattern.len();
    while pattern[..len].ends_with("/**") {
        len -= 3;
    }
    while len <= pattern.len() {
        if path_matches_exact(&pattern[..len], path) {
            return true;
        }
        len += 3;
    }
    false
}

/// `**/{tail}` with a star-free `tail`: `path` ends with `tail`, and what comes before it is
/// empty or ends with `/`.
fn matches_dirs_tail(tail: &str, path: &str) -> bool {
    path.strip_suffix(tail)
        .is_some_and(|head| head.is_empty() || head.ends_with('/'))
}

/// The tail of a `**/` pattern when it is one star next to a star-free, slash-free literal:
/// `lit*` (a basename starts with `lit`), `*lit` (a basename ends with it), and each followed by
/// `/**` (any `/`-separated segment does, the last one included, since the bare `**/lit*` also
/// matches). `None` when `rest` is any other shape.
fn star_edge_fast_path(rest: &str, path: &str) -> Option<bool> {
    let plain = |lit: &str| !lit.contains('*') && !lit.contains('/');
    let (body, any_segment) = match rest.strip_suffix("/**") {
        Some(dir) => (dir, true),
        None => (rest, false),
    };
    if let Some(lit) = body.strip_suffix('*')
        && plain(lit)
    {
        return Some(edge_holds(path, any_segment, |segment| {
            segment.starts_with(lit)
        }));
    }
    if let Some(lit) = body.strip_prefix('*')
        && plain(lit)
    {
        return Some(edge_holds(path, any_segment, |segment| {
            segment.ends_with(lit)
        }));
    }
    None
}

/// `test` holds for the last `/`-separated segment of `path`, or for any segment when `any_segment`.
fn edge_holds(path: &str, any_segment: bool, test: impl Fn(&str) -> bool) -> bool {
    if any_segment {
        path.split('/').any(test)
    } else {
        test(path.rsplit('/').next().unwrap_or(path))
    }
}

/// `**/{dir}/` followed by anything, with a star-free `dir`: `dir` starts `path` or follows a `/`,
/// and a `/` follows it. Candidate starts are byte 0 and each byte after a `/`, which are always
/// char boundaries, so the byte comparison is exact for any UTF-8 `dir` (the empty one included).
fn contains_segment_prefix(path: &str, dir: &str) -> bool {
    let bytes = path.as_bytes();
    let dir = dir.as_bytes();
    std::iter::once(0)
        .chain(
            bytes
                .iter()
                .enumerate()
                .filter(|&(_, &byte)| byte == b'/')
                .map(|(at, _)| at + 1),
        )
        .any(|at| bytes[at..].starts_with(dir) && bytes.get(at + dir.len()) == Some(&b'/'))
}

/// The compiled glob alone, with no `/**` stripping. The characters before the first `*` compile
/// to literals that must start `path`, and those after the last `*` (but a leading `/` that a
/// `**/` may consume) to literals that must end it; both are checked before allocating.
fn path_matches_exact(pattern: &str, path: &str) -> bool {
    let Some(first_star) = pattern.find('*') else {
        return pattern == path;
    };
    if !path.starts_with(&pattern[..first_star]) {
        return false;
    }
    let after = pattern
        .rfind('*')
        .map_or("", |last_star| &pattern[last_star + 1..]);
    let suffix = after.strip_prefix('/').unwrap_or(after);
    if !path.ends_with(suffix) {
        return false;
    }
    let text: Vec<char> = path.chars().collect();
    glob_at(&compile(pattern), &text)
}

/// `<scheme>` of `<scheme>:`: a letter, then letters, digits, `+`, `-`, and `.`.
pub fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn path_root(path: &str) -> (&str, &str) {
    if let Some(at) = path.find("://")
        && is_scheme(&path[..at])
    {
        return path.split_at(at + 3);
    }
    match path.strip_prefix('/') {
        Some(rest) => ("/", rest),
        None => ("", path),
    }
}

/// Fold `path` lexically: drops `.` and empty segments (`//`), resolves `..` without escaping a
/// root (`/` or `<scheme>://`), and preserves a trailing `/`.
pub fn fold_path(path: &str) -> String {
    let (prefix, rest) = path_root(path);
    let mut kept: Vec<&str> = Vec::new();
    for segment in rest.split('/') {
        match segment {
            "" | "." => {}
            ".." if kept.last().is_some_and(|last| *last != "..") => {
                kept.pop();
            }
            ".." if !prefix.is_empty() => {}
            _ => kept.push(segment),
        }
    }
    let mut folded = format!("{prefix}{}", kept.join("/"));
    if path.ends_with('/') && !kept.is_empty() {
        folded.push('/');
    }
    folded
}

#[cfg(test)]
/// Deny/ask path match: matches `path` either as written or after lexical folding.
pub fn path_holds(pattern: &str, path: &str) -> bool {
    if path_matches(pattern, path) {
        return true;
    }
    !already_folded(path) && path_matches(pattern, &fold_path(path))
}

#[cfg(test)]
/// A sufficient, allocation-free check that `fold_path(path) == path`, so `path_holds` may skip
/// folding. Not the converse: `fold_path` leaves some paths it rejects unchanged, such as the
/// relative `"../a"`. Stricter than plain path checks: a bare `//` body (`"//"`, `"http:///"`) is not
/// folded.
fn already_folded(path: &str) -> bool {
    let (_, rest) = path_root(path);
    if rest.is_empty() {
        return true;
    }
    let body = rest.strip_suffix('/').unwrap_or(rest);
    !body.is_empty()
        && body
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
}
