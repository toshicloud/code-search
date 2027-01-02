//! Exact-workspace delta: magic, version, base key, sorted length-prefixed
//! removals, embedded v17 shard (absent for deletes only), SHA-256 trailer.
use super::content_cache::ExternalContent;
use super::{FIELD_COUNT, ImmutableShard, ShardFieldInput, ShardInput, encode_shard};
use crate::engine::overlay::{BaseLayer, DocRef, shard_holds_denied_path};
use crate::engine::{CodeSearchIndex, graph};
use crate::sha256::sha256_bytes;
use crate::shard_store::{IndexShardStore, MAX_DELTA_BYTES};
use std::collections::BTreeMap;
use std::sync::Arc;

#[path = "delta_replay.rs"]
mod replay;

const MAGIC: &[u8; 8] = b"TSHCD001";
const VERSION: u32 = 1;

fn key_valid(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

struct Segment<'a> {
    base_key: &'a str,
    removed: Vec<&'a str>,
    shard: Option<ImmutableShard>,
}

fn word(bytes: &mut &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(bytes.split_off(..4)?.try_into().ok()?) as usize)
}

impl<'a> Segment<'a> {
    fn open(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > MAX_DELTA_BYTES {
            return None;
        }
        let (body, seal) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
        if sha256_bytes(body) != seal {
            return None;
        }
        let mut data = body
            .strip_prefix(MAGIC)?
            .strip_prefix(&VERSION.to_le_bytes())?;
        let base_key = std::str::from_utf8(data.split_off(..64)?).ok()?;
        if !key_valid(base_key) {
            return None;
        }
        let mut removed = Vec::new();
        for _ in 0..word(&mut data)? {
            let len = word(&mut data)?;
            let path = std::str::from_utf8(data.split_off(..len)?).ok()?;
            if path.is_empty() || removed.last().is_some_and(|p| *p >= path) {
                return None;
            }
            removed.push(path);
        }
        let shard = if data.is_empty() {
            if removed.is_empty() {
                return None;
            }
            None
        } else {
            let shard = ImmutableShard::open(Arc::new(data.to_vec()))?;
            if shard.doc_count() == 0
                || shard.has_external_content()
                || shard_holds_denied_path(&shard)
            {
                return None;
            }
            Some(shard)
        };
        Some(Self {
            base_key,
            removed,
            shard,
        })
    }
}

impl CodeSearchIndex {
    /// Maximum number of changed or added documents in a persistent overlay.
    pub fn delta_limit(&self) -> usize {
        self.base
            .as_ref()
            .map_or(0, |base| 64.max(base.shard.doc_count() as usize / 10))
    }

    fn delta_shard(&self, limit: usize) -> Option<Vec<u8>> {
        if self.docs.is_empty() {
            return Some(Vec::new());
        }
        let mut docs = Vec::with_capacity(self.docs.len());
        let mut external = Vec::new();
        for (&id, doc) in &self.docs {
            let input = doc.shard_input(id);
            if input.content.is_empty() && input.raw_len != 0 {
                external.push(self.doc_content(DocRef::Delta(doc))?);
            }
            docs.push(input);
        }
        let mut text = external.iter();
        for input in &mut docs {
            if input.content.is_empty() && input.raw_len != 0 {
                input.content = text.next()?.as_bytes();
            }
        }
        let terms = (0..self.interner.count())
            .map(|i| self.interner.term_str(i as u32))
            .collect();
        let fields = self.scored_fields().map(|(index, ..)| ShardFieldInput {
            total_tokens: index.total_tokens(),
            doc_count: index.doc_count(),
            postings: index.postings_iter().collect(),
        });
        let graph = graph::GraphView::delta_only(&self.graph)
            .shard_input(self.next_doc_id, &self.path_to_id)?;
        let input = ShardInput {
            docs,
            terms,
            fields,
            graph,
        };
        encode_shard(&input, Vec::new(), false, |id| {
            (&self.docs[&id].mentions, None)
        })
        .ok()?
        .bounded_bytes(limit)
    }

    fn delta_bytes(&self, base_key: &str) -> Option<Vec<u8>> {
        let base = self.base.as_ref()?;
        if !key_valid(base_key) || self.docs.len() > self.delta_limit() {
            return None;
        }
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(base_key.as_bytes());
        let at = out.len();
        let mut removed = 0u32;
        out.extend_from_slice(&removed.to_le_bytes());
        for id in (0..base.shard.doc_count()).filter(|&id| base.is_tombstoned(id)) {
            let path = base.shard.path(id)?;
            if self.path_to_id.contains_key(path) {
                continue;
            }
            if out.len() + path.len() + 4 + 32 > MAX_DELTA_BYTES {
                return None;
            }
            removed += 1;
            out.extend_from_slice(&u32::try_from(path.len()).ok()?.to_le_bytes());
            out.extend_from_slice(path.as_bytes());
        }
        if removed == 0 && self.docs.is_empty() {
            return None;
        }
        out[at..at + 4].copy_from_slice(&removed.to_le_bytes());
        let shard = self.delta_shard(MAX_DELTA_BYTES - out.len() - 32)?;
        out.extend_from_slice(&shard);
        out.extend_from_slice(&sha256_bytes(&out));
        Some(out)
    }

    /// Store the live overlay without rewriting or unmounting its base.
    pub fn seal_delta_to_store(
        &self,
        store: &dyn IndexShardStore,
        delta_key: &str,
        base_key: &str,
    ) -> bool {
        key_valid(delta_key)
            && self
                .delta_bytes(base_key)
                .is_some_and(|bytes| store.store_delta(delta_key, &bytes))
    }

    /// Mount an exact overlay transactionally. All live paths must have known
    /// digests; no source files are consulted. Returns the live raw byte size.
    pub fn reopen_delta_in(
        &mut self,
        store: &dyn IndexShardStore,
        delta_key: &str,
        live: &BTreeMap<String, Option<String>>,
        max_indexed_bytes: usize,
        workspace_root: Option<&str>,
    ) -> Option<usize> {
        if !self.is_empty() || !key_valid(delta_key) {
            return None;
        }
        let bytes = store.load_delta(delta_key)?;
        let segment = Segment::open(&bytes)?;
        let opened = store.load_opened_shard(segment.base_key)?;
        let external = ExternalContent::for_store(store, workspace_root);
        if (opened.has_external_content() && external.is_none()) || shard_holds_denied_path(&opened)
        {
            return None;
        }
        let mut base = BaseLayer::new_pinned(opened, external);
        for path in segment.removed {
            if live.contains_key(path) {
                return None;
            }
            base.tombstone(base.lookup_live(path)?);
        }
        let mut size = 0usize;
        let mut check = |shard: &ImmutableShard, id| {
            let path = shard.path(id)?;
            let record = shard.doc(id)?;
            size = size.checked_add(record.raw_len)?;
            (size <= max_indexed_bytes
                && record.raw_len <= self.config.max_file_bytes
                && record.matches_sha256_hex(live.get(path)?.as_deref()?))
            .then_some(())
        };
        let mut changed = 0;
        if let Some(shard) = &segment.shard {
            changed = shard.doc_count() as usize;
            if changed > 64.max(base.shard.doc_count() as usize / 10) {
                return None;
            }
            for id in 0..shard.doc_count() {
                check(shard, id)?;
                if let Some(old) = base.lookup_live(shard.path(id)?) {
                    base.tombstone(old);
                }
            }
        }
        if base.live_doc_count() + changed != live.len() {
            return None;
        }
        for id in base.live_ids() {
            check(&base.shard, id)?;
        }
        let mut next = Self::with_config(self.config.clone());
        next.install_base(base);
        if let Some(shard) = segment.shard {
            replay::restore(&mut next, &shard)?;
        }
        next.delta_external = self.delta_external.clone();
        next.content_version = self.content_version.get_mut().wrapping_add(1).into();
        *self = next;
        Some(size)
    }
}
