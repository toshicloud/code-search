//! What an indexed document keeps of its text, and which files and tokens the body field leaves out: the text is
//! deflated once a document is big enough to gain by it, and non-code bulk (lock files, minified or generated
//! blobs) and hash-like tokens add nothing to the body postings.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use super::{MAX_UNIQUE_BODY_TOKENS, for_each_token, scoring};

/// Skip deflate on tiny documents.
const MIN_COMPRESS_BYTES: usize = 256;
const DEFLATE_LEVEL: u8 = 1;

/// Use the same threshold and level for live documents and raw shard inputs.
pub(super) fn compress_content_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < MIN_COMPRESS_BYTES {
        return None;
    }
    let compressed = miniz_oxide::deflate::compress_to_vec(bytes, DEFLATE_LEVEL);
    (compressed.len() < bytes.len()).then_some(compressed)
}

/// A document's text: shared as is, deflated where that is smaller, or omitted when external backing holds it.
#[derive(Debug)]
pub(super) enum CompressedContent {
    Raw(Arc<str>),
    Deflate { bytes: Box<[u8]>, raw_len: usize },
    /// Content dropped during a cold walk while external content backing is active; only its raw byte length is kept.
    External { raw_len: usize },
}

impl CompressedContent {
    /// `text` kept as is where it is short or deflate does not shrink it, else its deflated bytes.
    pub(super) fn from_arc(text: Arc<str>) -> Self {
        if let Some(compressed) = compress_content_bytes(text.as_bytes()) {
            Self::Deflate { bytes: compressed.into_boxed_slice(), raw_len: text.len() }
        } else {
            Self::Raw(text)
        }
    }

    /// The text when held in RAM, borrowed if raw or inflated if deflated; `None` for externally backed content.
    pub(super) fn try_as_cow(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::Raw(text) => Some(Cow::Borrowed(&**text)),
            Self::Deflate { bytes, .. } => Some(Cow::Owned(inflate_bytes(bytes))),
            Self::External { .. } => None,
        }
    }

    /// The text, borrowed where it is held raw and inflated into an owned string where it is deflated.
    pub(super) fn as_cow(&self) -> Cow<'_, str> {
        self.try_as_cow().unwrap_or(Cow::Borrowed(""))
    }

    /// The bytes as held, the text's length, and whether the bytes are already deflated.
    #[cfg_attr(not(test), allow(dead_code, reason = "the base shard writer takes it once the index writes shards"))]
    pub(super) fn raw_or_deflate(&self) -> (&[u8], usize, bool) {
        match self {
            Self::Raw(text) => (text.as_bytes(), text.len(), false),
            Self::Deflate { bytes, raw_len } => (bytes, *raw_len, true),
            Self::External { raw_len } => (&[], *raw_len, false),
        }
    }

    /// The text as a shared `Arc` when held in RAM; `None` for externally backed content.
    pub(super) fn try_to_arc(&self) -> Option<Arc<str>> {
        match self {
            Self::Raw(text) => Some(Arc::clone(text)),
            Self::Deflate { bytes, .. } => Some(Arc::from(inflate_bytes(bytes))),
            Self::External { .. } => None,
        }
    }

    /// The text's length in bytes, without inflating it.
    pub(super) fn raw_len(&self) -> usize {
        match self {
            Self::Raw(text) => text.len(),
            Self::Deflate { raw_len, .. } | Self::External { raw_len } => *raw_len,
        }
    }

    /// The heap this holds: the deflated bytes, the raw text and its `Arc`, or zero when external.
    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::Raw(text) => text.len().saturating_add(std::mem::size_of::<Arc<str>>()),
            Self::Deflate { bytes, .. } => bytes.len(),
            Self::External { .. } => 0,
        }
    }
}

/// The text `bytes` deflate, which only this module makes, from valid UTF-8, so neither step fails; an empty text
/// is the safe answer where they were not.
pub(super) fn inflate_bytes(bytes: &[u8]) -> String {
    let inflated = miniz_oxide::inflate::decompress_to_vec(bytes).unwrap_or_default();
    String::from_utf8(inflated).unwrap_or_default()
}

/// The text `bytes` deflate where it is exactly `max_len` bytes of UTF-8, else none: a stream that inflates past
/// `max_len` stops there, so no stream of a shard can allocate more than the length its record declares.
pub(super) fn inflate_bytes_bounded(bytes: &[u8], max_len: usize) -> Option<String> {
    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(bytes, max_len).ok()?;
    if out.len() != max_len {
        return None;
    }
    String::from_utf8(out).ok()
}

/// Whether `path` is non-code bulk (a lock file, vector art, a minified bundle, a source map, line-delimited data)
/// whose body tokens would only bloat the postings; its path and symbols stay indexed.
pub(super) fn is_body_noise_path(path: &str) -> bool {
    const NAMES: &[&str] =
        &["Cargo.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "flake.lock", "go.sum"];
    const SUFFIXES: &[&str] = &[".svg", ".min.js", ".min.css", ".map", ".ndjson"];
    let base = path.rsplit('/').next().unwrap_or(path);
    let lower = path.to_ascii_lowercase();
    NAMES.contains(&base) || SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

/// Body postings can be incomplete for unparsed text. Raw trigrams still
/// safely rule out a literal, even for bulk files such as NDJSON and SVG.
pub(super) fn text_only(path: &str) -> bool {
    super::AstLang::from_path(path).is_none() && !super::sfc::is_sfc_path(path)
}

/// Whether `tok` looks like a hash or digest (32 or more hex digits): no query names one, and each is a term of its own.
pub(super) fn is_hex_hash_token(tok: &str) -> bool {
    tok.len() >= 32 && tok.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One field's term frequencies of `text`'s tokens plus their `~stem` keys, and its exact token count.
pub(super) fn field_terms(text: &str) -> (HashMap<String, u32>, usize) {
    let mut terms = HashMap::new();
    let len = count_terms(text, &mut terms);
    scoring::add_stem_terms(&mut terms);
    (terms, len)
}

/// Adds the term frequencies of `text`'s tokens to `map` and returns how many tokens there were.
pub(super) fn count_terms(text: &str, map: &mut HashMap<String, u32>) -> usize {
    let mut total = 0usize;
    for_each_token(text, &mut |token| {
        total += 1;
        if let Some(count) = map.get_mut(token) {
            *count += 1;
        } else {
            map.insert(token.to_owned(), 1);
        }
    });
    total
}

/// The body field of `text`: term frequencies (plus `~stem` keys) with no hash-like token, at most
/// [`MAX_UNIQUE_BODY_TOKENS`] distinct, the exact count of the tokens kept, and whether a token was left out of the
/// terms by the cap (the first in text order are kept).
pub(super) fn body_terms(text: &str) -> (HashMap<String, u32>, usize, bool) {
    let mut terms: HashMap<String, u32> = HashMap::new();
    let (mut total, mut truncated) = (0usize, false);
    for_each_token(text, &mut |token| {
        if is_hex_hash_token(token) {
            return;
        }
        // A token mixing ASCII and other letters (`parseを呼び出す`) is no mention of its ASCII part by the token
        // but is one by the census's ASCII word boundary, so such a file can never be ruled out by its postings.
        if !token.is_ascii() && token.bytes().any(|b| b.is_ascii_alphanumeric()) {
            truncated = true;
        }
        total += 1;
        if let Some(count) = terms.get_mut(token) {
            *count += 1;
        } else if terms.len() < MAX_UNIQUE_BODY_TOKENS {
            terms.insert(token.to_owned(), 1);
        } else {
            truncated = true;
        }
    });
    scoring::add_stem_terms_capped(&mut terms, MAX_UNIQUE_BODY_TOKENS);
    (terms, total, truncated)
}
