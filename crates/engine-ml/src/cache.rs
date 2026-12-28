//! The score cache (spec 9.1 step 3): field results keyed by location class
//! and a hash of the decoded bytes, least recently used out.
//!
//! The key is exactly the model's input (C6 "Tokens": class token plus
//! bytes), so a hit never changes a score. A key is two 64-bit SipHash-1-3
//! values (std's `DefaultHasher`) of the class and the bytes, domain
//! separated by a leading 0 or 1, under one key drawn at random for every
//! instance: a client never sees a hash, and cannot craft a value that
//! collides with a cached benign one.
//!
//! In bundle format 2 (the field-aware input,
//! `dev-docs/ml/field-aware-input.md`) the model's input also holds the
//! field's name slot, so the key does too ([`ScoreCache::key_v2`]): two
//! names that share their slot (their last 32 bytes, a header's
//! lowercased) share an entry, as they share the model input. A format-1
//! instance keeps [`ScoreCache::key`].

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::Mutex;

use shrike_core::LocationKind;
use shrike_core::window::NameSlot;

/// Entries per engine instance (spec 9.1).
pub const CAPACITY: usize = 65_536;

/// A field's result: its score, the class of its worst window and that
/// window's byte range in the decoded value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldScore {
    /// The field's score, 0 to 1.
    pub score: f64,
    /// Index into the bundle's classes (1 to 7; 0 only when every window is
    /// fully benign).
    pub class: u8,
    /// Start of the worst window.
    pub start: u32,
    /// End of the worst window (exclusive).
    pub end: u32,
}

/// A cache key.
pub type Key = u128;

const NONE: u32 = u32::MAX;

struct Node {
    key: Key,
    value: FieldScore,
    prev: u32,
    next: u32,
}

struct Lru {
    map: HashMap<Key, u32>,
    nodes: Vec<Node>,
    /// Most recently used.
    head: u32,
    /// Least recently used.
    tail: u32,
    capacity: usize,
}

impl Lru {
    fn unlink(&mut self, i: u32) {
        let (prev, next) = {
            let n = &self.nodes[i as usize];
            (n.prev, n.next)
        };
        if prev == NONE {
            self.head = next;
        } else {
            self.nodes[prev as usize].next = next;
        }
        if next == NONE {
            self.tail = prev;
        } else {
            self.nodes[next as usize].prev = prev;
        }
    }

    fn push_front(&mut self, i: u32) {
        let head = self.head;
        {
            let n = &mut self.nodes[i as usize];
            n.prev = NONE;
            n.next = head;
        }
        if head == NONE {
            self.tail = i;
        } else {
            self.nodes[head as usize].prev = i;
        }
        self.head = i;
    }

    fn get(&mut self, key: Key) -> Option<FieldScore> {
        let i = *self.map.get(&key)?;
        if self.head != i {
            self.unlink(i);
            self.push_front(i);
        }
        Some(self.nodes[i as usize].value)
    }

    fn put(&mut self, key: Key, value: FieldScore) {
        if let Some(&i) = self.map.get(&key) {
            self.nodes[i as usize].value = value;
            if self.head != i {
                self.unlink(i);
                self.push_front(i);
            }
            return;
        }
        let i = if self.nodes.len() < self.capacity {
            self.nodes.push(Node {
                key,
                value,
                prev: NONE,
                next: NONE,
            });
            (self.nodes.len() - 1) as u32
        } else {
            let i = self.tail;
            self.unlink(i);
            let old = std::mem::replace(&mut self.nodes[i as usize].key, key);
            self.map.remove(&old);
            self.nodes[i as usize].value = value;
            i
        };
        self.map.insert(key, i);
        self.push_front(i);
    }
}

/// The score cache of one engine instance. Starts empty.
pub struct ScoreCache {
    hasher: RandomState,
    lru: Mutex<Lru>,
}

impl std::fmt::Debug for ScoreCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScoreCache")
            .field("len", &self.len())
            .finish()
    }
}

impl ScoreCache {
    /// An empty cache of `capacity` entries (at least 1).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, u32::MAX as usize - 1);
        ScoreCache {
            hasher: RandomState::new(),
            lru: Mutex::new(Lru {
                map: HashMap::with_capacity(capacity.min(CAPACITY)),
                nodes: Vec::with_capacity(capacity.min(CAPACITY)),
                head: NONE,
                tail: NONE,
                capacity,
            }),
        }
    }

    /// The key of a field: its location class and decoded bytes.
    pub fn key(&self, kind: LocationKind, decoded: &[u8]) -> Key {
        let mut a = self.hasher.build_hasher();
        let mut b = self.hasher.build_hasher();
        0u8.hash(&mut a);
        1u8.hash(&mut b);
        kind.as_u8().hash(&mut a);
        decoded.hash(&mut a);
        kind.as_u8().hash(&mut b);
        decoded.hash(&mut b);
        u128::from(a.finish()) << 64 | u128::from(b.finish())
    }

    /// The key of a field in bundle format 2: its location class, its name
    /// slot (after the cut and lowercasing) and its decoded bytes.
    pub fn key_v2(&self, kind: LocationKind, slot: &NameSlot, decoded: &[u8]) -> Key {
        let mut a = self.hasher.build_hasher();
        let mut b = self.hasher.build_hasher();
        0u8.hash(&mut a);
        1u8.hash(&mut b);
        for h in [&mut a, &mut b] {
            kind.as_u8().hash(h);
            slot.as_bytes().hash(h);
            decoded.hash(h);
        }
        u128::from(a.finish()) << 64 | u128::from(b.finish())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Lru> {
        self.lru.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The cached result, marked as most recently used.
    pub fn get(&self, key: Key) -> Option<FieldScore> {
        self.lock().get(key)
    }

    /// Stores a result, evicting the least recently used entry when full.
    pub fn put(&self, key: Key, value: FieldScore) {
        self.lock().put(key, value);
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(score: f64) -> FieldScore {
        FieldScore {
            score,
            class: 1,
            start: 0,
            end: 1,
        }
    }

    #[test]
    fn keys_separate_class_and_bytes() {
        let c = ScoreCache::new(4);
        let a = c.key(LocationKind::Query, b"x");
        assert_eq!(a, c.key(LocationKind::Query, b"x"));
        assert_ne!(a, c.key(LocationKind::Header, b"x"));
        assert_ne!(a, c.key(LocationKind::Query, b"y"));
        assert_ne!(
            c.key(LocationKind::Query, b"ab"),
            c.key(LocationKind::Query, b"a")
        );
        // Another instance draws other hash keys.
        assert_ne!(a, ScoreCache::new(4).key(LocationKind::Query, b"x"));
    }

    #[test]
    fn format_2_keys_hold_the_name_slot() {
        let c = ScoreCache::new(4);
        let slot = |kind, name: &[u8]| NameSlot::new(kind, name);
        let q = LocationKind::Query;
        let a = c.key_v2(q, &slot(q, b"title"), b"x");
        assert_eq!(a, c.key_v2(q, &slot(q, b"title"), b"x"));
        assert_ne!(a, c.key_v2(q, &slot(q, b"cmd"), b"x"));
        assert_ne!(a, c.key_v2(q, &slot(q, b"title"), b"y"));
        assert_ne!(
            a,
            c.key_v2(
                LocationKind::Form,
                &slot(LocationKind::Form, b"title"),
                b"x"
            )
        );
        // The slot's bytes and the value do not run together.
        assert_ne!(
            c.key_v2(q, &slot(q, b"ab"), b"c"),
            c.key_v2(q, &slot(q, b"a"), b"bc")
        );
        // Names with one slot share a key, as they share the model input.
        let h = LocationKind::Header;
        assert_eq!(
            c.key_v2(h, &slot(h, b"X-Token"), b"v"),
            c.key_v2(h, &slot(h, b"x-token"), b"v")
        );
        let long = [b"prefix-".as_slice(), &[b'n'; 32]].concat();
        assert_eq!(
            c.key_v2(q, &slot(q, &long), b"v"),
            c.key_v2(q, &slot(q, &[b'n'; 32]), b"v")
        );
    }

    #[test]
    fn least_recently_used_goes_first() {
        let c = ScoreCache::new(3);
        for k in 1..=3u128 {
            c.put(k, v(k as f64 / 10.0));
        }
        assert_eq!(c.get(1), Some(v(0.1))); // 1 is now the most recent
        c.put(4, v(0.4)); // evicts 2
        assert_eq!(c.get(2), None);
        assert_eq!(c.len(), 3);
        c.put(3, v(0.33)); // update moves 3 to the front
        c.put(5, v(0.5)); // evicts 1
        assert_eq!(c.get(1), None);
        assert_eq!(c.get(3), Some(v(0.33)));
        assert_eq!(c.get(4), Some(v(0.4)));
        assert_eq!(c.get(5), Some(v(0.5)));
    }

    #[test]
    fn full_size_cache_stays_bounded() {
        let c = ScoreCache::new(CAPACITY);
        for k in 0..(CAPACITY as u128 + 1000) {
            c.put(k, v(0.5));
        }
        assert_eq!(c.len(), CAPACITY);
        assert_eq!(c.get(0), None);
        assert!(c.get(CAPACITY as u128 + 999).is_some());
    }

    #[test]
    fn capacity_one() {
        let c = ScoreCache::new(0);
        c.put(1, v(0.1));
        c.put(2, v(0.2));
        assert_eq!(c.get(1), None);
        assert_eq!(c.get(2), Some(v(0.2)));
    }
}
