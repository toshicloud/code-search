//! Memory-compact sorted path map with a small dirty overlay for incremental freshness snapshots.
//!
//! In steady state (clean after baseline capture), all entries live in a single contiguous
//! `Arc<[(Box<str>, V)]>` with exact-sized `Box<str>` keys, binary-searched lookups, zero
//! tree-node pointers, and an empty (zero-heap) overlay. Incremental edits write into the
//! overlay in O(1) without cloning the baseline slice; once the overlay reaches
//! [`COMPACT_OVERLAY_THRESHOLD`], it compacts back into a fresh sorted slice and frees overlay
//! heap memory.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Overlay mutation count that triggers compaction back into the sorted baseline slice.
const COMPACT_OVERLAY_THRESHOLD: usize = 64;

#[derive(Debug)]
pub(super) struct CompactPathMap<V> {
    base: Arc<[(Box<str>, V)]>,
    overlay: HashMap<Box<str>, Option<V>>,
}

impl<V: Clone> Clone for CompactPathMap<V> {
    fn clone(&self) -> Self {
        Self {
            base: Arc::clone(&self.base),
            overlay: self.overlay.clone(),
        }
    }
}

impl<V> Default for CompactPathMap<V> {
    fn default() -> Self {
        Self {
            base: Arc::from([]),
            overlay: HashMap::new(),
        }
    }
}

impl<V> CompactPathMap<V> {
    /// Build a compact sorted map from an already-sorted `BTreeMap`, freeing the map.
    pub(super) fn from_sorted(map: BTreeMap<String, V>) -> Self {
        let mut entries: Vec<(Box<str>, V)> = Vec::with_capacity(map.len());
        for (k, v) in map {
            entries.push((k.into_boxed_str(), v));
        }
        Self {
            base: Arc::from(entries.into_boxed_slice()),
            overlay: HashMap::new(),
        }
    }

    /// Build a compact sorted map from arbitrary `(path, value)` pairs, keeping the last value
    /// for duplicate keys and sorting once into a contiguous slice.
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
            entries.shrink_to_fit();
        }
        Self {
            base: Arc::from(entries.into_boxed_slice()),
            overlay: HashMap::new(),
        }
    }

    pub(super) fn get(&self, key: &str) -> Option<&V> {
        if !self.overlay.is_empty()
            && let Some(entry) = self.overlay.get(key)
        {
            return entry.as_ref();
        }
        let idx = self.base.binary_search_by(|(k, _)| k.as_ref().cmp(key)).ok()?;
        Some(&self.base[idx].1)
    }

    pub(super) fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &str> {
        self.iter().map(|(k, _)| k)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&str, &V)> {
        let base_iter = self.base.iter().filter_map(|(k, v)| {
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
    pub(super) fn overlay_capacity(&self) -> usize {
        self.overlay.capacity()
    }

    #[cfg(test)]
    pub(super) fn is_same_base(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.base, &other.base)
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
        if self.base.binary_search_by(|(k, _)| k.as_ref().cmp(key)).is_ok() {
            self.overlay.insert(key.into(), None);
            if self.overlay.len() >= COMPACT_OVERLAY_THRESHOLD {
                self.compact();
            }
        } else {
            self.overlay.remove(key);
            if self.overlay.is_empty() && self.overlay.capacity() > 0 {
                self.overlay = HashMap::new();
            }
        }
    }

    /// Merge dirty overlay entries into a fresh sorted baseline and drop overlay heap memory.
    pub(super) fn compact(&mut self) {
        if self.overlay.is_empty() {
            if self.overlay.capacity() > 0 {
                self.overlay = HashMap::new();
            }
            return;
        }
        let mut merged: BTreeMap<Box<str>, V> = BTreeMap::new();
        for (k, v) in self.base.iter() {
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
        let entries: Vec<(Box<str>, V)> = merged.into_iter().collect();
        self.base = Arc::from(entries.into_boxed_slice());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_path_map_supports_unsorted_dedup_overlay_and_autocompact() {
        let mut map = CompactPathMap::from_unsorted(vec![
            ("b.rs".into(), 2u64),
            ("a.rs".into(), 1),
            ("b.rs".into(), 20),
            ("c.rs".into(), 3),
        ]);
        assert_eq!(map.overlay_capacity(), 0);
        assert_eq!(map.get("a.rs"), Some(&1));
        assert_eq!(map.get("b.rs"), Some(&20));
        assert_eq!(map.get("c.rs"), Some(&3));
        assert!(!map.contains_key("d.rs"));

        let cloned = map.clone();
        assert!(map.is_same_base(&cloned));

        map.remove("b.rs");
        assert!(!map.contains_key("b.rs"));
        assert!(cloned.contains_key("b.rs"));

        map.insert("d.rs".to_owned(), 4);
        assert_eq!(map.get("d.rs"), Some(&4));
        assert!(!cloned.contains_key("d.rs"));

        let mut items: Vec<(&str, u64)> = map.iter().map(|(k, &v)| (k, v)).collect();
        items.sort_unstable();
        assert_eq!(items, vec![("a.rs", 1), ("c.rs", 3), ("d.rs", 4)]);

        // Removing a non-base key clears and drops overlay heap allocation.
        map.remove("d.rs");
        assert_eq!(map.get("d.rs"), None);

        // Overlay already holds the tombstone for "b.rs", so THRESHOLD - 1 inserts trigger auto-compact.
        for i in 0..COMPACT_OVERLAY_THRESHOLD - 1 {
            map.insert(format!("f{i:03}.rs"), i as u64);
        }
        assert_eq!(map.overlay_capacity(), 0);
        assert!(!map.is_same_base(&cloned));
        assert_eq!(map.get("f000.rs"), Some(&0));
        assert_eq!(map.get("f062.rs"), Some(&62));
        assert_eq!(map.get("b.rs"), None);
        assert_eq!(map.keys().count(), 1 + COMPACT_OVERLAY_THRESHOLD);
    }
}