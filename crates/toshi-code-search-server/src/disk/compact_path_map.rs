//! Memory-compact sorted path map with a small dirty overlay for incremental freshness snapshots.
//!
//! In steady state (clean after baseline capture), keys and values live in parallel immutable
//! slices (`keys: Arc<[Box<str>]>`, `vals: Arc<[V]>`) with exact-sized `Box<str>` keys,
//! binary-searched lookups, zero tree-node pointers, and an empty (zero-heap) `BTreeMap` overlay.
//! Identical sorted key tables across sibling worktrees are deduplicated via a process-wide
//! `Weak`-backed interner so each extra worktree pays only for its own `vals` slice.
//!
//! Incremental edits write into the overlay in O(log n) without cloning the baseline slices;
//! once the overlay reaches [`COMPACT_OVERLAY_THRESHOLD`], it compacts back into fresh sorted
//! slices and frees all overlay nodes.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

/// Overlay mutation count that triggers compaction back into the sorted baseline slices.
const COMPACT_OVERLAY_THRESHOLD: usize = 64;

/// Process-wide table count above which dead `Weak` buckets are pruned opportunistically.
const INTERNER_PRUNE_THRESHOLD: usize = 16;

type InternedTables = HashMap<u64, Vec<Weak<[Box<str>]>>>;

static INTERNED_PATH_TABLES: OnceLock<Mutex<InternedTables>> = OnceLock::new();

fn empty_keys() -> Arc<[Box<str>]> {
    static EMPTY: OnceLock<Arc<[Box<str>]>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from([])))
}

fn hash_key_table(keys: &[Box<str>]) -> u64 {
    let mut hasher = DefaultHasher::new();
    keys.len().hash(&mut hasher);
    for key in keys {
        key.len().hash(&mut hasher);
        key.as_bytes().hash(&mut hasher);
    }
    hasher.finish()
}

fn prune_interned_locked(table: &mut InternedTables) {
    table.retain(|_, bucket| {
        bucket.retain(|weak| weak.strong_count() > 0);
        !bucket.is_empty()
    });
    if table.is_empty() || table.capacity() > table.len().saturating_mul(2) + 8 {
        table.shrink_to_fit();
    }
}

fn intern_keys(keys: Vec<Box<str>>) -> Arc<[Box<str>]> {
    if keys.is_empty() {
        return empty_keys();
    }
    let hash = hash_key_table(&keys);
    let mut table = INTERNED_PATH_TABLES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(bucket) = table.get_mut(&hash) {
        let mut found = None;
        bucket.retain(|weak| match weak.upgrade() {
            Some(existing) => {
                if found.is_none() && existing.as_ref() == keys.as_slice() {
                    found = Some(existing);
                }
                true
            }
            None => false,
        });
        if let Some(existing) = found {
            return existing;
        }
        if bucket.is_empty() {
            table.remove(&hash);
        }
    }
    if table.len() > INTERNER_PRUNE_THRESHOLD {
        prune_interned_locked(&mut table);
    }
    let arc: Arc<[Box<str>]> = Arc::from(keys.into_boxed_slice());
    table.entry(hash).or_default().push(Arc::downgrade(&arc));
    arc
}

/// Drop dead `Weak` key-table entries and reclaim empty bucket storage on idle.
pub(crate) fn clear_interned_path_tables() {
    if let Some(lock) = INTERNED_PATH_TABLES.get() {
        let mut table = lock.lock().unwrap_or_else(PoisonError::into_inner);
        prune_interned_locked(&mut table);
    }
}

#[derive(Debug)]
pub(super) struct CompactPathMap<V> {
    keys: Arc<[Box<str>]>,
    vals: Arc<[V]>,
    overlay: BTreeMap<Box<str>, Option<V>>,
}

impl<V: Clone> Clone for CompactPathMap<V> {
    fn clone(&self) -> Self {
        Self {
            keys: Arc::clone(&self.keys),
            vals: Arc::clone(&self.vals),
            overlay: self.overlay.clone(),
        }
    }
}

impl<V> Default for CompactPathMap<V> {
    fn default() -> Self {
        Self {
            keys: empty_keys(),
            vals: Arc::from([]),
            overlay: BTreeMap::new(),
        }
    }
}

impl<V> CompactPathMap<V> {
    /// Build a compact sorted map from an already-sorted `BTreeMap`, freeing the map and
    /// sharing its sorted key slice with any live map holding identical keys.
    pub(super) fn from_sorted(map: BTreeMap<String, V>) -> Self {
        let mut keys: Vec<Box<str>> = Vec::with_capacity(map.len());
        let mut vals: Vec<V> = Vec::with_capacity(map.len());
        for (k, v) in map {
            keys.push(k.into_boxed_str());
            vals.push(v);
        }
        Self {
            keys: intern_keys(keys),
            vals: Arc::from(vals.into_boxed_slice()),
            overlay: BTreeMap::new(),
        }
    }

    /// Build a compact sorted map from arbitrary `(path, value)` pairs, keeping the last value
    /// for duplicate keys and sorting once into parallel immutable slices.
    pub(super) fn from_unsorted(mut entries: Vec<(Box<str>, V)>) -> Self {
        if entries.len() > 1 {
            // Stable sort so duplicate keys keep the last pushed value after deduping.
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut deduped: Vec<(Box<str>, V)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                if let Some(last) = deduped.last_mut()
                    && last.0 == k
                {
                    last.1 = v;
                } else {
                    deduped.push((k, v));
                }
            }
            entries = deduped;
        }
        let mut keys: Vec<Box<str>> = Vec::with_capacity(entries.len());
        let mut vals: Vec<V> = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            keys.push(k);
            vals.push(v);
        }
        Self {
            keys: intern_keys(keys),
            vals: Arc::from(vals.into_boxed_slice()),
            overlay: BTreeMap::new(),
        }
    }

    pub(super) fn get(&self, key: &str) -> Option<&V> {
        if !self.overlay.is_empty()
            && let Some(entry) = self.overlay.get(key)
        {
            return entry.as_ref();
        }
        let idx = self.keys.binary_search_by(|k| k.as_ref().cmp(key)).ok()?;
        Some(&self.vals[idx])
    }

    pub(super) fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &str> {
        self.iter().map(|(k, _)| k)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&str, &V)> {
        let base_iter = self.keys.iter().zip(self.vals.iter()).filter_map(|(k, v)| {
            if !self.overlay.is_empty() && self.overlay.contains_key(k.as_ref()) {
                None
            } else {
                Some((k.as_ref(), v))
            }
        });
        let overlay_iter = self
            .overlay
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|val| (k.as_ref(), val)));
        base_iter.chain(overlay_iter)
    }

    #[cfg(test)]
    pub(super) fn overlay_len(&self) -> usize {
        self.overlay.len()
    }

    #[cfg(test)]
    pub(super) fn is_same_keys(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.keys, &other.keys)
    }

    #[cfg(test)]
    pub(super) fn is_same_vals(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.vals, &other.vals)
    }
}

impl<V: Clone> CompactPathMap<V> {
    pub(super) fn insert(&mut self, key: String, value: V) {
        self.overlay.insert(key.into_boxed_str(), Some(value));
        if self.overlay.len() >= COMPACT_OVERLAY_THRESHOLD {
            self.compact();
        }
    }

    pub(super) fn remove(&mut self, key: &str) {
        if self.keys.binary_search_by(|k| k.as_ref().cmp(key)).is_ok() {
            self.overlay.insert(key.into(), None);
            if self.overlay.len() >= COMPACT_OVERLAY_THRESHOLD {
                self.compact();
            }
        } else {
            self.overlay.remove(key);
        }
    }

    /// Merge dirty overlay entries into fresh sorted parallel slices and free overlay nodes.
    pub(super) fn compact(&mut self) {
        if self.overlay.is_empty() {
            return;
        }
        let mut merged: BTreeMap<Box<str>, V> = BTreeMap::new();
        for (k, v) in self.keys.iter().zip(self.vals.iter()) {
            if !self.overlay.contains_key(k.as_ref()) {
                merged.insert(k.clone(), v.clone());
            }
        }
        let overlay = std::mem::take(&mut self.overlay);
        for (k, v) in overlay {
            if let Some(val) = v {
                merged.insert(k, val);
            }
        }
        let mut keys: Vec<Box<str>> = Vec::with_capacity(merged.len());
        let mut vals: Vec<V> = Vec::with_capacity(merged.len());
        for (k, v) in merged {
            keys.push(k);
            vals.push(v);
        }
        self.keys = intern_keys(keys);
        self.vals = Arc::from(vals.into_boxed_slice());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_live_interned_table(expected: &[&str]) -> bool {
        let boxed: Vec<Box<str>> = expected.iter().map(|s| (*s).into()).collect();
        let hash = hash_key_table(&boxed);
        INTERNED_PATH_TABLES.get().is_some_and(|lock| {
            let table = lock.lock().unwrap_or_else(PoisonError::into_inner);
            table.get(&hash).is_some_and(|bucket| {
                bucket.iter().any(|w| {
                    w.upgrade()
                        .is_some_and(|existing| existing.as_ref() == boxed.as_slice())
                })
            })
        })
    }

    fn has_any_bucket_entry(expected: &[&str]) -> bool {
        let boxed: Vec<Box<str>> = expected.iter().map(|s| (*s).into()).collect();
        let hash = hash_key_table(&boxed);
        INTERNED_PATH_TABLES.get().is_some_and(|lock| {
            let table = lock.lock().unwrap_or_else(PoisonError::into_inner);
            table.contains_key(&hash)
        })
    }

    #[test]
    fn compact_path_map_supports_unsorted_dedup_overlay_and_autocompact() {
        let mut map = CompactPathMap::from_unsorted(vec![
            ("b.rs".into(), 2u64),
            ("a.rs".into(), 1),
            ("b.rs".into(), 20),
            ("c.rs".into(), 3),
        ]);
        assert_eq!(map.overlay_len(), 0);
        assert_eq!(map.get("a.rs"), Some(&1));
        assert_eq!(map.get("b.rs"), Some(&20));
        assert_eq!(map.get("c.rs"), Some(&3));
        assert!(!map.contains_key("d.rs"));

        let cloned = map.clone();
        assert!(map.is_same_keys(&cloned));
        assert!(map.is_same_vals(&cloned));

        map.remove("b.rs");
        assert!(!map.contains_key("b.rs"));
        assert!(cloned.contains_key("b.rs"));

        map.insert("d.rs".to_owned(), 4);
        assert_eq!(map.get("d.rs"), Some(&4));
        assert!(!cloned.contains_key("d.rs"));

        let mut items: Vec<(&str, u64)> = map.iter().map(|(k, &v)| (k, v)).collect();
        items.sort_unstable();
        assert_eq!(items, vec![("a.rs", 1), ("c.rs", 3), ("d.rs", 4)]);

        // Removing a non-base key clears it from the overlay.
        map.remove("d.rs");
        assert_eq!(map.get("d.rs"), None);

        // Overlay already holds the tombstone for "b.rs", so THRESHOLD - 1 inserts trigger auto-compact.
        for i in 0..COMPACT_OVERLAY_THRESHOLD - 1 {
            map.insert(format!("f{i:03}.rs"), i as u64);
        }
        assert_eq!(map.overlay_len(), 0);
        assert!(!map.is_same_keys(&cloned));
        assert!(!map.is_same_vals(&cloned));
        assert_eq!(map.get("f000.rs"), Some(&0));
        assert_eq!(map.get("f062.rs"), Some(&62));
        assert_eq!(map.get("b.rs"), None);
        assert_eq!(map.keys().count(), 1 + COMPACT_OVERLAY_THRESHOLD);
    }

    #[test]
    fn sibling_maps_share_interned_key_slice_and_reclaim_on_drop() {
        let keys = [
            "intern_test_unique_sibling/a.rs",
            "intern_test_unique_sibling/b.rs",
            "intern_test_unique_sibling/c.rs",
        ];
        let mut sorted_a = BTreeMap::new();
        let mut sorted_b = BTreeMap::new();
        for (i, &k) in keys.iter().enumerate() {
            sorted_a.insert(k.to_owned(), i as u64 + 10);
            sorted_b.insert(k.to_owned(), i as u64 + 100);
        }
        let map_a = CompactPathMap::from_sorted(sorted_a);
        let map_b = CompactPathMap::from_sorted(sorted_b);
        let map_c = CompactPathMap::from_unsorted(vec![
            (keys[2].into(), 3000u64),
            (keys[0].into(), 1000),
            (keys[1].into(), 2000),
        ]);

        assert!(map_a.is_same_keys(&map_b));
        assert!(map_a.is_same_keys(&map_c));
        assert!(!map_a.is_same_vals(&map_b));
        assert!(!map_a.is_same_vals(&map_c));
        assert_eq!(map_a.get(keys[1]), Some(&11));
        assert_eq!(map_b.get(keys[1]), Some(&101));
        assert_eq!(map_c.get(keys[1]), Some(&2000));
        assert!(has_live_interned_table(&keys));

        // After dropping all maps holding this key table, clear_interned_path_tables removes the dead bucket.
        drop(map_a);
        drop(map_b);
        drop(map_c);
        assert!(!has_live_interned_table(&keys));
        clear_interned_path_tables();
        assert!(!has_any_bucket_entry(&keys));
    }
}