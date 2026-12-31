//! Content-addressed, sharded scan result cache keyed by BLAKE3 hash.
//!
//! Uses 16 independent lock shards for low contention under concurrent load,
//! and BLAKE3 (cryptographically collision-resistant, ~1+ GiB/s) so cache
//! lookups are both instant and immune to hash-collision poisoning.

use crate::engine::ScanReport;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const NUM_SHARDS: usize = 16;

#[derive(Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    db_gen: u64,
    allmatch: bool,
    policy: u16,
    /// URL database load id and URL policy (0: no URL check); a reloaded URL database
    /// makes earlier results unreachable.
    url: u64,
    size: u64,
    hash: [u8; 32],
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)] // nearly every entry is a report: no box per insert
pub enum CachedResult {
    Report(ScanReport),
    /// Clean in an all-match scan under the previous database: answered by a scan with the
    /// delta database that leads to the current one (`scour serve --delta-cache`).
    Revalidate,
}

struct Shard {
    cap: usize,
    map: HashMap<CacheKey, CachedResult>,
    order: VecDeque<CacheKey>,
}

impl Shard {
    fn new(cap: usize) -> Self {
        Shard { cap, map: HashMap::new(), order: VecDeque::new() }
    }
    fn get(&self, key: &CacheKey) -> Option<CachedResult> {
        self.map.get(key).cloned()
    }
    fn insert(&mut self, key: CacheKey, val: CachedResult) {
        if self.cap == 0 {
            return;
        }
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = val;
            return;
        }
        while self.map.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, val);
    }
    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

pub struct ResultCache {
    enabled: bool,
    shards: [Mutex<Shard>; NUM_SHARDS],
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    /// Lookups answered by a delta scan (`CachedResult::Revalidate`).
    pub delta_hits: AtomicU64,
}

impl ResultCache {
    pub fn new(max_entries: usize) -> Self {
        let enabled = max_entries > 0;
        let per_shard = if enabled { (max_entries / NUM_SHARDS).max(1) } else { 0 };
        let shards = std::array::from_fn(|_| Mutex::new(Shard::new(per_shard)));
        ResultCache {
            enabled,
            shards,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            delta_hits: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn hash_data(data: &[u8]) -> [u8; 32] {
        *blake3::hash(data).as_bytes()
    }

    pub fn get(&self, db_gen: u64, allmatch: bool, size: u64, hash: [u8; 32]) -> Option<CachedResult> {
        self.get_for_policy(db_gen, allmatch, 0, 0, size, hash)
    }

    pub(crate) fn get_for_policy(&self, db_gen: u64, allmatch: bool, policy: u16, url: u64, size: u64, hash: [u8; 32]) -> Option<CachedResult> {
        if !self.enabled {
            return None;
        }
        let shard_idx = (hash[0] as usize) & (NUM_SHARDS - 1);
        let key = CacheKey { db_gen, allmatch, policy, url, size, hash };
        let res = self.shards[shard_idx].lock().unwrap().get(&key);
        match res {
            Some(CachedResult::Report(_)) => self.hits.fetch_add(1, Ordering::Relaxed),
            Some(CachedResult::Revalidate) => self.delta_hits.fetch_add(1, Ordering::Relaxed),
            None => self.misses.fetch_add(1, Ordering::Relaxed),
        };
        res
    }

    pub fn insert(&self, db_gen: u64, allmatch: bool, size: u64, hash: [u8; 32], val: CachedResult) {
        self.insert_for_policy(db_gen, allmatch, 0, 0, size, hash, val)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_for_policy(&self, db_gen: u64, allmatch: bool, policy: u16, url: u64, size: u64, hash: [u8; 32], val: CachedResult) {
        if !self.enabled {
            return;
        }
        let shard_idx = (hash[0] as usize) & (NUM_SHARDS - 1);
        let key = CacheKey { db_gen, allmatch, policy, url, size, hash };
        self.shards[shard_idx].lock().unwrap().insert(key, val);
    }

    /// After a reload with a delta database from generation `prev` to `next`: keep the entries of
    /// `prev` that are clean all-match reports, as `Revalidate` entries of `next`, and drop all
    /// others (detections, other scan modes, and `Revalidate` entries: only one step back).
    /// Returns the number kept.
    pub fn carry_clean(&self, prev: u64, next: u64) -> usize {
        let mut kept = 0;
        for s in &self.shards {
            let mut s = s.lock().unwrap();
            let order = std::mem::take(&mut s.order);
            let map = std::mem::take(&mut s.map);
            for mut key in order {
                if key.db_gen == prev && key.allmatch && matches!(map.get(&key), Some(CachedResult::Report(r)) if r.matches.is_empty()) {
                    key.db_gen = next;
                    s.map.insert(key.clone(), CachedResult::Revalidate);
                    s.order.push_back(key);
                    kept += 1;
                }
            }
        }
        kept
    }

    pub fn clear(&self) {
        for s in &self.shards {
            s.lock().unwrap().clear();
        }
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap().map.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
