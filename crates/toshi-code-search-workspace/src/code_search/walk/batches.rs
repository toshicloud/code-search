//! Shared bounded read/parse pipeline and external cold-build handoff.
use super::super::walk_reopen::shard_key;
use super::parse::{ParseInput, prepare_all};
use super::*;

pub(super) const RUN_BYTES: usize = 24 * 1024 * 1024;

impl WorkspaceCodeSearch {
    pub(super) fn finish_files(&mut self, walk: &mut WalkState<'_>) -> Result<(), String> {
        if walk.queued_bytes.is_some()
            && !walk.stats.capped
            && self.index.is_empty()
            && walk.files.len() >= SHARD_MIN_FILES.max(128)
            && let Some(store) = &self.shard_store
        {
            walk.cold = super::super::engine::ColdShardBuilder::new(store.clone(), RUN_BYTES);
        }
        if walk.cold.is_none() {
            return self.flush_files(walk, true);
        }
        // Preserve discovery order via an index permutation instead of cloning all
        // queued path strings, so capped fallback stays exact with zero String clones.
        let stats = walk.stats;
        let cache = (self.cache_hits, self.cache_misses);
        let mut order: Vec<usize> = (0..walk.files.len()).collect();
        order.sort_unstable_by(|&a, &b| walk.files[a].0.cmp(&walk.files[b].0));
        let mut slots: Vec<Option<(String, String)>> =
            std::mem::take(&mut walk.files).into_iter().map(Some).collect();
        let mut files: Vec<(String, String)> = Vec::with_capacity(order.len());
        for &idx in &order {
            if let Some(entry) = slots[idx].take() {
                files.push(entry);
            }
        }
        drop(slots);
        for chunk in files.chunks(READ_CHUNK) {
            self.flush_read_chunk(walk, chunk)?;
            if walk.stats.capped {
                break;
            }
        }
        walk.check_cancelled()?;
        drop(walk.parse_pool.take());
        clear_thread_parsers();
        super::super::engine::clear_trigram_scratch();
        let builder = walk.cold.take().unwrap();
        if walk.stats.capped || builder.files().len() < SHARD_MIN_FILES {
            drop(builder);
            let mut restored: Vec<Option<(String, String)>> = vec![None; files.len()];
            for (orig_idx, entry) in order.into_iter().zip(files) {
                restored[orig_idx] = Some(entry);
            }
            walk.stats = stats;
            walk.files = restored.into_iter().flatten().collect();
            walk.indexed_bytes = 0;
            (self.cache_hits, self.cache_misses) = cache;
            return self.flush_files(walk, true);
        }
        drop(files);
        drop(order);
        let key = shard_key(self.partition.as_deref(), builder.files());
        builder
            .finish(&mut self.index, &key, &self.workspace_root)
            .map_err(|e| e.to_string())?;
        self.bump();
        if let Some(store) = &self.shard_store
            && let Some(repo_id) = self.lineage_id(store.as_ref())
        {
            store.record_repo_shard(&repo_id, &key);
        }
        Ok(())
    }

    /// Read the queued files in batches of [`READ_CHUNK`], or fewer where fewer may still be indexed; with `all`,
    /// the last, shorter batch too.
    pub(super) fn flush_files(
        &mut self,
        walk: &mut WalkState<'_>,
        all: bool,
    ) -> Result<(), String> {
        while walk.files.len() >= READ_CHUNK || (all && !walk.files.is_empty()) {
            walk.check_cancelled()?;
            if walk.indexed_bytes >= self.max_indexed_bytes {
                walk.stats.capped = true;
                walk.files.clear();
                break;
            }
            let room = self
                .max_indexed_files
                .saturating_sub(self.index.len())
                .max(1);
            let take = READ_CHUNK.min(room).min(walk.files.len());
            let chunk: Vec<_> = walk.files.drain(..take).collect();
            self.flush_read_chunk(walk, &chunk)?;
        }
        Ok(())
    }

    /// Read the files of `chunk` in one batch, parse them on several threads, and index them in `chunk`'s order,
    /// until one would pass a limit: that one and the rest are left out, the queue is dropped and the walk is capped.
    fn flush_read_chunk(
        &mut self,
        walk: &mut WalkState<'_>,
        chunk: &[(String, String)],
    ) -> Result<(), String> {
        walk.check_cancelled()?;
        let paths: Vec<&str> = chunk.iter().map(|(_, at)| at.as_str()).collect();
        let results = answered(walk.fs.read_batch(&paths), paths.len())?;
        let mut to_parse: Vec<ParseInput> = Vec::with_capacity(chunk.len());
        for ((rel, _), result) in chunk.iter().zip(results) {
            if let Some((text, sha)) = self.readable_text(result, &mut walk.stats)? {
                to_parse.push((rel.clone(), Arc::from(text), sha));
            }
        }
        walk.check_cancelled()?;
        let lens: Vec<usize> = to_parse.iter().map(|(_, text, _)| text.len()).collect();
        let prepared = prepare_all(
            &mut walk.parse_pool,
            self.parse_cache.as_ref(),
            self.max_file_bytes,
            self.index.has_external_content(),
            &to_parse,
            &mut walk.parse_timed_out,
        )?;
        drop(to_parse);
        walk.check_cancelled()?;
        for (prepared, text_len) in prepared.into_iter().zip(lens) {
            if self.index.len() >= self.max_indexed_files
                || walk.indexed_bytes.saturating_add(text_len) > self.max_indexed_bytes
            {
                walk.stats.capped = true;
                walk.files.clear();
                break;
            }
            let inserted = if let Some(builder) = &mut walk.cold {
                if let Some(doc) = self.count_walk_prepared(prepared, &mut walk.stats) {
                    builder.push(doc).map_err(|e| e.to_string())?;
                    true
                } else {
                    false
                }
            } else {
                self.insert_walk_prepared(prepared, &mut walk.stats)
            };
            if inserted {
                walk.indexed_bytes += text_len;
            } else {
                // Bytes that aren't UTF-8 can grow past the limit once replaced.
                walk.stats.skipped_oversized += 1;
            }
        }
        Ok(())
    }
}
