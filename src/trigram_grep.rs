use std::collections::HashSet;

use crate::ImmutableShard;

/// A point-in-time view of grep candidates and the live delta over the base shard.
pub struct ShardTrigramSnapshot {
    pub shard: ImmutableShard,
    pub tombstones: Vec<u64>,
    pub delta_paths: HashSet<String>,
    pub candidate_base_ids: Vec<u32>,
}
