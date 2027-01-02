//! Sparse stable references for borrowed text and bounded decoded frame caches.
use super::mentions::Block;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Default)]
pub(crate) struct TextSlots {
    text: Trie,
    pub(super) refs: BlockSlot,
    pub(super) sites: BlockSlot,
    pub(super) mentions: BlockSlot<Block>,
}

#[derive(Debug, Default)]
struct Trie(OnceLock<Box<Node>>);

const MAX_BLOCKS: usize = 64;
const MAX_BYTES: usize = 2 * 1024 * 1024;

pub(super) trait Frame {
    fn bytes(&self) -> usize;
}

impl Frame for Vec<u8> {
    fn bytes(&self) -> usize {
        self.capacity()
    }
}

#[derive(Debug, Default)]
pub(super) struct BlockSlot<T = Vec<u8>>(Mutex<Blocks<T>>);

#[derive(Debug, Default)]
struct Blocks<T> {
    entries: VecDeque<Cached<T>>,
    bytes: usize,
}

#[derive(Debug)]
struct Cached<T> {
    key: (u64, usize),
    data: Option<Arc<T>>,
}

impl<T: Frame> BlockSlot<T> {
    pub(super) fn get(
        &self,
        shard: u64,
        block: usize,
        decode: impl FnOnce() -> Option<T>,
    ) -> Option<Arc<T>> {
        let mut cache = self.0.lock().ok()?;
        let key = (shard, block);
        // Keep the most recent entry at the front. Repeat hits never move data.
        if let Some(i) = cache.entries.iter().position(|entry| entry.key == key) {
            if i != 0 {
                let hit = cache.entries.remove(i)?;
                cache.entries.push_front(hit);
            }
            return cache.entries[0].data.clone();
        }
        let data = decode().map(Arc::new);
        let bytes = data.as_deref().map_or(0, Frame::bytes);
        // Oversized frames are usable but never displace the working set.
        if bytes > MAX_BYTES {
            return data;
        }
        while cache.entries.len() >= MAX_BLOCKS || cache.bytes + bytes > MAX_BYTES {
            let old = cache.entries.pop_back()?;
            cache.bytes -= old.data.as_deref().map_or(0, Frame::bytes);
        }
        cache.bytes += bytes;
        cache.entries.push_front(Cached {
            key,
            data: data.clone(),
        });
        data
    }

    pub(super) fn clear(&self) {
        let mut cache = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.entries = VecDeque::new();
        cache.bytes = 0;
    }

    fn heap_bytes(&self) -> usize {
        let cache = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.bytes
            + cache.entries.capacity() * size_of::<Cached<T>>()
            + cache.entries.iter().filter(|e| e.data.is_some()).count()
                * (size_of::<T>() + 2 * size_of::<usize>())
    }
}

#[derive(Debug)]
struct Node {
    id: u32,
    text: Box<str>,
    children: [Trie; 2],
}

impl TextSlots {
    /// Each collision consumes one more bit. Distinct u32 ids diverge
    /// within 32 steps, and only requested keys allocate nodes.
    pub(crate) fn get_or_init(&self, id: u32, make: impl FnOnce() -> String) -> &str {
        let mut slot = &self.text;
        let mut bits = id;
        let mut make = Some(make);
        loop {
            let node = slot.0.get_or_init(|| {
                Box::new(Node {
                    id,
                    text: make.take().expect("initialized once")().into_boxed_str(),
                    children: Default::default(),
                })
            });
            if node.id == id {
                return &node.text;
            }
            slot = &node.children[(bits & 1) as usize];
            bits >>= 1;
        }
    }

    pub(crate) fn clear_block_caches(&self) {
        self.refs.clear();
        self.sites.clear();
        self.mentions.clear();
    }

    pub(super) fn text_bytes(&self) -> usize {
        self.text.heap_bytes()
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.text_bytes()
            + self.refs.heap_bytes()
            + self.sites.heap_bytes()
            + self.mentions.heap_bytes()
    }
}

impl Trie {
    fn heap_bytes(&self) -> usize {
        self.0.get().map_or(0, |node| {
            size_of::<Node>()
                + node.text.len()
                + node.children.iter().map(Self::heap_bytes).sum::<usize>()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alternating_frames_decode_once_per_shard_until_clear() {
        let slot = BlockSlot::default();
        let mut decodes = 0;
        for block in [0, 1, 2, 0, 1, 2] {
            let frame = slot
                .get(7, block, || {
                    decodes += 1;
                    Some(vec![block as u8])
                })
                .unwrap();
            assert_eq!(frame[0], block as u8);
        }
        assert_eq!(decodes, 3);
        let pinned = slot.get(8, 0, || Some(vec![42])).unwrap();
        assert!(slot.heap_bytes() > 0);
        slot.clear();
        assert_eq!(slot.heap_bytes(), 0);
        assert_eq!(pinned[0], 42);
        assert!(slot.get(8, 0, || None).is_none());
    }

    #[test]
    fn evicts_least_recent_frames_by_count_and_capacity() {
        let slot = BlockSlot::default();
        for block in 0..MAX_BLOCKS {
            slot.get(1, block, || Some(vec![0u8])).unwrap();
        }
        slot.get(1, 0, || panic!("still cached")).unwrap();
        slot.get(1, MAX_BLOCKS, || Some(vec![1])).unwrap();
        assert_eq!(slot.0.lock().unwrap().entries.len(), MAX_BLOCKS);
        slot.get(1, 0, || panic!("promoted")).unwrap();
        assert!(slot.get(1, 1, || None).is_none());

        slot.clear();
        for block in 0..3 {
            slot.get(1, block, || Some(Vec::with_capacity(MAX_BYTES / 2)))
                .unwrap();
        }
        assert_eq!(slot.0.lock().unwrap().bytes, MAX_BYTES);
        assert!(slot.get(1, 0, || None).is_none());
        slot.get(1, 3, || Some(Vec::with_capacity(MAX_BYTES + 1)))
            .unwrap();
        assert!(slot.get(1, 3, || None).is_none());
        slot.get(1, 1, || panic!("oversized frame bypasses cache"))
            .unwrap();
    }
}
