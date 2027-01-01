//! Sparse stable references for APIs that return borrowed text. Graph queries
//! own their scratch; the shard only retains explicitly requested digest text.
use std::sync::OnceLock;

#[derive(Debug, Default)]
pub(crate) struct TextSlots(OnceLock<Box<Node>>);

#[derive(Debug)]
struct Node {
    id: u32,
    text: Box<str>,
    children: [TextSlots; 2],
}

impl TextSlots {
    /// Each collision consumes one more bit. Distinct u32 ids diverge
    /// within 32 steps, and only requested keys allocate nodes.
    pub(crate) fn get_or_init(&self, id: u32, make: impl FnOnce() -> String) -> &str {
        let mut slot = self;
        let mut bits = id;
        let mut make = Some(make);
        loop {
            let node = slot.0.get_or_init(|| Box::new(Node {
                id,
                text: make.take().expect("initialized once")().into_boxed_str(),
                children: Default::default(),
            }));
            if node.id == id {
                return &node.text;
            }
            slot = &node.children[(bits & 1) as usize];
            bits >>= 1;
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.0.get().map_or(0, |node| {
            size_of::<Node>() + node.text.len() + node.children.iter().map(Self::heap_bytes).sum::<usize>()
        })
    }
}
