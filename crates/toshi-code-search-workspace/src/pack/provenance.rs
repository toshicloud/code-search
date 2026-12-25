//! Typed provenance of a rendered answer, recorded as each path is written into it.
//!
//! An answer is a list of [`RenderedBlock`]s, each with every file its text names or was made from. The paths are noted
//! by the code that writes them (`Recorder`), under the same index read lock and so from the same generation: nothing
//! scans the finished text for paths or asks the index again. Budgets (`Answer::enforce`) keep or drop whole blocks,
//! so no path is ever left out for text that is shown.

use std::cell::RefCell;
use std::collections::BTreeSet;

/// The most distinct files one answer may name.
pub const MAX_REFERENCED_PATHS: usize = 64;

/// Shown in place of an answer whose very first block names more files than one answer may.
const TOO_BROAD: &str =
    "The answer names too many files to show; narrow it with path_prefix, glob or limit.";

/// Why a block names a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathRole {
    /// The file the block shows.
    Primary,
    /// A caller, callee, test or intermediate hop of what it shows.
    Via,
    /// A file cited beside it: a comparable definition, an open call site, a co-changed file, a contract's end.
    Evidence,
    /// A file read to rank or explain it: a manifest, a test report, a compiler index.
    Metadata,
}

/// The definition a block shows, for a follow-up by position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockSeed {
    /// The workspace-relative file.
    pub path: String,
    pub symbol: Option<String>,
    /// Zero-based source line.
    pub line: usize,
    /// Zero-based UTF-16 offset in the line.
    pub column: usize,
}

/// Every workspace-relative file one block names, by why it names it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Provenance {
    pub primary: BTreeSet<String>,
    pub via: BTreeSet<String>,
    pub evidence: BTreeSet<String>,
    pub metadata: BTreeSet<String>,
    pub seed: Option<BlockSeed>,
}

impl Provenance {
    pub fn note(&mut self, role: PathRole, path: &str) {
        let paths = match role {
            PathRole::Primary => &mut self.primary,
            PathRole::Via => &mut self.via,
            PathRole::Evidence => &mut self.evidence,
            PathRole::Metadata => &mut self.metadata,
        };
        if !paths.contains(path) {
            paths.insert(path.to_owned());
        }
    }

    /// Take in everything `other` names; the first seed stays.
    pub fn absorb(&mut self, other: Provenance) {
        self.primary.extend(other.primary);
        self.via.extend(other.via);
        self.evidence.extend(other.evidence);
        self.metadata.extend(other.metadata);
        self.seed = self.seed.take().or(other.seed);
    }

    /// Each path under each role it has; a path with two roles comes twice.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.primary
            .iter()
            .chain(&self.via)
            .chain(&self.evidence)
            .chain(&self.metadata)
            .map(String::as_str)
            .chain(self.seed.iter().map(|seed| seed.path.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.paths().next().is_none()
    }
}

impl From<(String, Provenance)> for RenderedBlock {
    fn from((text, provenance): (String, Provenance)) -> Self {
        Self { text, provenance }
    }
}

#[cfg(test)]
impl From<&str> for RenderedBlock {
    fn from(text: &str) -> Self {
        (text.to_owned(), Provenance::default()).into()
    }
}

/// How many distinct files `parts` name together.
pub(crate) fn distinct_paths<'a>(parts: impl IntoIterator<Item = &'a Provenance>) -> usize {
    parts
        .into_iter()
        .flat_map(Provenance::paths)
        .collect::<BTreeSet<_>>()
        .len()
}

/// A run of answer text that is kept or dropped as one, and every file it names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RenderedBlock {
    pub text: String,
    pub provenance: Provenance,
}

/// The paths noted while a block is rendered. Frames nest: a path goes to the innermost open one.
#[derive(Default)]
pub(crate) struct Recorder(RefCell<Vec<Provenance>>);

impl Recorder {
    pub(crate) fn open(&self) {
        self.0.borrow_mut().push(Provenance::default());
    }

    pub(crate) fn close(&self) -> Provenance {
        self.0.borrow_mut().pop().unwrap_or_default()
    }

    pub(crate) fn note(&self, role: PathRole, path: &str) {
        if let Some(frame) = self.0.borrow_mut().last_mut() {
            frame.note(role, path);
        }
    }

    pub(crate) fn absorb(&self, provenance: Provenance) {
        if let Some(frame) = self.0.borrow_mut().last_mut() {
            frame.absorb(provenance);
        }
    }

    pub(crate) fn capture<T>(&self, render: impl FnOnce() -> T) -> (T, Provenance) {
        self.open();
        let made = render();
        (made, self.close())
    }
}

/// An answer under construction, best block first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(crate) blocks: Vec<RenderedBlock>,
    /// Whether more was there than the blocks show.
    pub(crate) truncated: bool,
}

impl Answer {
    /// Text that names no file.
    pub(crate) fn plain(text: impl Into<String>) -> Self {
        Self::of(text, Provenance::default())
    }

    /// One block.
    pub(crate) fn of(text: impl Into<String>, provenance: Provenance) -> Self {
        let mut answer = Self::default();
        answer.push(text, provenance);
        answer
    }

    pub(crate) fn push(&mut self, text: impl Into<String>, provenance: Provenance) {
        let text = text.into();
        if !text.is_empty() {
            self.blocks.push(RenderedBlock { text, provenance });
        }
    }

    /// Text that names no file, kept with the block before it.
    pub(crate) fn push_str(&mut self, text: &str) {
        match self.blocks.last_mut() {
            Some(block) => block.text.push_str(text),
            None => self.push(text, Provenance::default()),
        }
    }

    pub(crate) fn append(&mut self, other: Answer) {
        self.blocks.extend(other.blocks);
        self.truncated |= other.truncated;
    }

    pub(crate) fn len(&self) -> usize {
        self.blocks.iter().map(|block| block.text.len()).sum()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub(crate) fn ends_with_newline(&self) -> bool {
        self.blocks
            .last()
            .is_some_and(|block| block.text.ends_with('\n'))
    }

    pub(crate) fn text(&self) -> String {
        self.blocks.iter().map(|b| b.text.as_str()).collect()
    }

    /// Whether the answer with a block of `more` still names at most [`MAX_REFERENCED_PATHS`] files.
    pub(crate) fn has_path_room(&self, more: &Provenance) -> bool {
        let held = self.blocks.iter().map(|block| &block.provenance);
        distinct_paths(held.chain([more])) <= MAX_REFERENCED_PATHS
    }

    /// `other` as one block after the others, unless together they would name too many files: then it is left out
    /// whole and the answer is truncated. Whether it was taken.
    pub(crate) fn try_append(&mut self, other: Answer) -> bool {
        let mut provenance = Provenance::default();
        for block in &other.blocks {
            provenance.absorb(block.provenance.clone());
        }
        if self.has_path_room(&provenance) {
            self.push(other.text(), provenance);
            self.truncated |= other.truncated;
            return true;
        }
        self.truncated = true;
        false
    }

    /// Strip invisible format characters from every block.
    pub(crate) fn sanitize(&mut self, clean: impl Fn(String) -> String) {
        for block in &mut self.blocks {
            block.text = clean(std::mem::take(&mut block.text));
        }
    }

    /// Cut after the last whole line within `max` bytes. The block the cut falls in keeps all of its provenance.
    pub(crate) fn cut_to_lines(&mut self, max: usize) {
        if self.len() <= max {
            return;
        }
        self.truncated = true;
        let mut used = 0;
        for at in 0..self.blocks.len() {
            let text = &mut self.blocks[at].text;
            if used + text.len() <= max {
                used += text.len();
                continue;
            }
            let end = text.floor_char_boundary(max - used);
            text.truncate(text[..end].rfind('\n').map_or(0, |newline| newline + 1));
            let keep = at + usize::from(!text.is_empty());
            self.blocks.truncate(keep);
            return;
        }
    }

    /// Hold the answer to [`MAX_REFERENCED_PATHS`] files and, where given, `max_bytes` bytes, its notice included:
    /// blocks are kept in order until one doesn't fit, and it and all after it are dropped whole. Only where nothing
    /// kept shows a file is the block that doesn't fit cut instead, at a line's end, with all of its provenance.
    pub(crate) fn enforce(&mut self, max_bytes: Option<usize>) {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let within = self
            .blocks
            .iter()
            .take_while(|block| {
                seen.extend(block.provenance.paths());
                seen.len() <= MAX_REFERENCED_PATHS
            })
            .count();
        if within < self.blocks.len() {
            self.blocks.truncate(within);
            self.truncated = true;
            if self.blocks.is_empty() {
                self.push(TOO_BROAD, Provenance::default());
            }
        }
        let Some(max) = max_bytes else { return };
        if self.len() <= max && !self.truncated {
            return;
        }
        self.truncated = true;
        let trailer = capped_notice(max);
        let room = max.saturating_sub(trailer.len() + 1);
        let mut used = 0;
        let mut keep = 0;
        for block in &self.blocks {
            if used + block.text.trim_end_matches('\n').len() > room {
                break;
            }
            used += block.text.len();
            keep += 1;
        }
        if keep < self.blocks.len() {
            let shows_a_file = self.blocks[..keep]
                .iter()
                .any(|block| !block.provenance.primary.is_empty());
            let mut cut = self.blocks.swap_remove(keep);
            self.blocks.truncate(keep);
            if !shows_a_file && used < room {
                let text = &mut cut.text;
                let end = text.floor_char_boundary(room - used);
                // A first line too long to show whole is cut inside; a later one never is.
                let end = text[..end]
                    .rfind('\n')
                    .unwrap_or(if keep == 0 { end } else { 0 });
                text.truncate(end);
                self.push(cut.text, cut.provenance);
            }
        }
        while let Some(last) = self.blocks.last_mut() {
            last.text.truncate(last.text.trim_end_matches('\n').len());
            if !last.text.is_empty() {
                last.text.push('\n');
                break;
            }
            self.blocks.pop();
        }
        self.push_str(&trailer);
    }
}

/// The last line of an answer cut to `max` bytes.
pub(crate) fn capped_notice(max: usize) -> String {
    format!("... (capped at {max} bytes)")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(text: &str, paths: std::ops::Range<usize>) -> RenderedBlock {
        let mut provenance = Provenance::default();
        for at in paths {
            provenance.note(PathRole::Primary, &format!("src/f{at}.rs"));
        }
        RenderedBlock {
            text: text.to_owned(),
            provenance,
        }
    }

    fn answer(blocks: Vec<RenderedBlock>) -> Answer {
        Answer {
            blocks,
            truncated: false,
        }
    }

    #[test]
    fn the_path_budget_is_the_union_and_drops_whole_blocks_in_order() {
        let mut held = answer(vec![block("a\n", 0..40), block("b\n", 10..64)]);
        held.enforce(None);
        assert_eq!((held.blocks.len(), held.truncated), (2, false));

        let mut over = answer(vec![
            block("a\n", 0..40),
            block("b\n", 30..65),
            block("c\n", 0..1),
        ]);
        over.enforce(None);
        assert_eq!((over.text().as_str(), over.truncated), ("a\n", true));

        let mut single = answer(vec![block("a\n", 0..65)]);
        single.enforce(None);
        assert!(single.truncated && single.blocks[0].provenance.is_empty());
        assert_eq!(single.text(), TOO_BROAD);
    }

    #[test]
    fn a_byte_budget_drops_whole_blocks_and_cuts_only_a_lone_one_at_a_line() {
        let notice = capped_notice(64);
        let mut two = answer(vec![
            block("first line\nmore\n", 0..1),
            block(&"x".repeat(60), 1..2),
        ]);
        two.enforce(Some(64));
        assert_eq!(two.text(), format!("first line\nmore\n{notice}"));
        assert_eq!(distinct_paths(two.blocks.iter().map(|b| &b.provenance)), 1);

        let long = format!("head\n{}\n", "y".repeat(80));
        let mut one = answer(vec![block(&long, 0..3)]);
        one.enforce(Some(64));
        assert_eq!(one.text(), format!("head\n{notice}"));
        assert_eq!(one.blocks[0].provenance.primary.len(), 3);

        let mut fits = answer(vec![block("short\n", 0..1)]);
        fits.enforce(Some(64));
        assert_eq!((fits.text().as_str(), fits.truncated), ("short\n", false));
    }

    #[test]
    fn a_path_goes_to_the_innermost_open_frame() {
        let recorder = Recorder::default();
        let (inner, outer) = recorder.capture(|| {
            recorder.note(PathRole::Primary, "a.rs");
            recorder.capture(|| recorder.note(PathRole::Via, "b.rs")).1
        });
        assert_eq!(outer.paths().collect::<Vec<_>>(), ["a.rs"]);
        assert_eq!(inner.paths().collect::<Vec<_>>(), ["b.rs"]);
    }
}
