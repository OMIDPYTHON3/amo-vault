//! Bounded in-memory LRU cache for decrypted chunks.
//!
//! Plaintext buffers are wrapped in `Zeroizing` and wiped when evicted or when
//! the last external reference is dropped. The cache never exceeds
//! `max_bytes` and is intentionally the only plaintext cache in the backend.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use zeroize::Zeroizing;

pub type ChunkKey = (String, u64);
pub type CachedChunk = Arc<Zeroizing<Vec<u8>>>;

struct Entry {
    data: CachedChunk,
    last_used: u64,
}

pub struct ChunkCache {
    max_bytes: usize,
    used_bytes: usize,
    tick: u64,
    entries: HashMap<ChunkKey, Entry>,
    /// Monotonic access queue for approximate LRU eviction: (tick, key).
    order: VecDeque<(u64, ChunkKey)>,
}

impl ChunkCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            tick: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a chunk and mark it most-recently used.
    pub fn get(&mut self, file_id: &str, chunk_index: u64) -> Option<CachedChunk> {
        let key = (file_id.to_owned(), chunk_index);
        let entry = self.entries.get_mut(&key)?;
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        entry.last_used = tick;
        let data = Arc::clone(&entry.data);
        self.order.push_back((tick, key));
        Some(data)
    }

    /// Insert a chunk if it fits. A single chunk larger than `max_bytes` is
    /// not cached (the caller still gets the buffer). Evicts LRU entries until
    /// the cache is within budget.
    pub fn insert(&mut self, file_id: &str, chunk_index: u64, data: CachedChunk) {
        let key = (file_id.to_owned(), chunk_index);
        if let Some(existing) = self.entries.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(existing.data.len());
            // Old queue entry becomes stale and is skipped during eviction.
        }
        let size = data.len();
        if size > self.max_bytes {
            // Not cached; `data` is dropped (and zeroized if no other refs).
            return;
        }
        while self.used_bytes + size > self.max_bytes {
            if !self.evict_one() {
                break;
            }
        }
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        self.entries.insert(
            key.clone(),
            Entry {
                data,
                last_used: tick,
            },
        );
        self.used_bytes += size;
        self.order.push_back((tick, key));
        // Opportunistically trim stale queue entries when the queue grows large.
        if self.order.len() > self.entries.len().saturating_mul(4).max(64) {
            let valid: HashMap<&ChunkKey, u64> =
                self.entries.iter().map(|(k, v)| (k, v.last_used)).collect();
            self.order
                .retain(|(tick, key)| valid.get(key) == Some(tick));
        }
    }

    fn evict_one(&mut self) -> bool {
        while let Some((tick, key)) = self.order.pop_front() {
            let is_current = self
                .entries
                .get(&key)
                .map(|e| e.last_used == tick)
                .unwrap_or(false);
            if is_current {
                if let Some(entry) = self.entries.remove(&key) {
                    self.used_bytes = self.used_bytes.saturating_sub(entry.data.len());
                    // Entry (and possibly plaintext buffer) drops and zeroizes here.
                    return true;
                }
            }
        }
        false
    }

    /// Change the budget, evicting entries immediately if required.
    pub fn set_max_bytes(&mut self, max_bytes: usize) {
        self.max_bytes = max_bytes;
        while self.used_bytes > self.max_bytes {
            if !self.evict_one() {
                break;
            }
        }
    }

    /// Drop all cached plaintext chunks (zeroizing them).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.used_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(len: usize, fill: u8) -> CachedChunk {
        Arc::new(Zeroizing::new(vec![fill; len]))
    }

    #[test]
    fn cache_respects_byte_budget_and_lru_order() {
        let mut cache = ChunkCache::new(250);
        cache.insert("f", 0, chunk(100, 1));
        cache.insert("f", 1, chunk(100, 2));
        cache.insert("f", 2, chunk(100, 3));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.used_bytes(), 200);
        // Chunk 0 was least recently used and must be gone.
        assert!(cache.get("f", 0).is_none());
        assert!(cache.get("f", 2).is_some());
        assert!(cache.get("f", 1).is_some());
    }

    #[test]
    fn oversized_chunk_is_not_cached() {
        let mut cache = ChunkCache::new(10);
        cache.insert("f", 0, chunk(11, 1));
        assert!(cache.is_empty());
        assert_eq!(cache.used_bytes(), 0);
    }

    #[test]
    fn get_refreshes_lru_order() {
        let mut cache = ChunkCache::new(200);
        cache.insert("f", 0, chunk(100, 1));
        cache.insert("f", 1, chunk(100, 2));
        assert!(cache.get("f", 0).is_some()); // 1 is now LRU
        cache.insert("f", 2, chunk(100, 3)); // evicts 1
        assert!(cache.get("f", 1).is_none());
        assert!(cache.get("f", 0).is_some());
        assert!(cache.get("f", 2).is_some());
    }

    #[test]
    fn resizing_and_clear_work() {
        let mut cache = ChunkCache::new(500);
        for i in 0..5 {
            cache.insert("f", i, chunk(100, i as u8));
        }
        cache.set_max_bytes(150);
        assert_eq!(cache.used_bytes(), 100);
        assert_eq!(cache.len(), 1);
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.used_bytes(), 0);
    }
}
