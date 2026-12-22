//! The cache of secrets the daemon serves, each kept until its TTL passes.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};

use crate::key::Key;
use crate::protocol::Stats;
use crate::secret::Secret;

/// TTLs longer than this are shortened to it. It's still effectively forever,
/// and it keeps adding the TTL to the current time from overflowing.
const MAX_TTL: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// The most the cached values may add up to. It's several times the largest
/// message, so any value a client can send fits. Keys aren't counted: each is
/// 32 bytes, and the entry limit already bounds how many there are.
const MAX_BYTES: usize = 64 * 1024 * 1024;

/// Cached secrets, each kept until its TTL passes, counting time the machine
/// spends asleep. A value is dropped, which wipes it, as soon as it leaves
/// the cache: when it's cleared, evicted, replaced, or removed after
/// expiring. The cache holds no lock, so its owner decides how connections
/// share it. Every method that depends on the time takes it as an argument,
/// so tests can set it.
pub struct Cache {
    entries: HashMap<Key, Entry>,
    ttl: Duration,
    max_entries: usize,
    /// Always [`MAX_BYTES`], except in tests that lower it to keep their
    /// values small.
    max_bytes: usize,
    /// What the stored values add up to, kept up to date as entries come and
    /// go.
    bytes: usize,
    hits: u64,
    misses: u64,
    /// The sequence number the next entry stored gets.
    next_sequence: u64,
}

struct Entry {
    value: Secret,
    expires_at: Instant,
    /// `None` when adding the TTL to the wall clock overflows, which leaves
    /// `expires_at` to end the entry.
    expires_at_wall: Option<SystemTime>,
    /// The order the entry was stored in, which breaks ties between entries
    /// that expire at the same moment, such as those stored in one batch.
    sequence: u64,
}

impl Entry {
    fn new(value: Secret, now: Now, ttl: Duration, sequence: u64) -> Self {
        Self {
            value,
            expires_at: now.instant + ttl,
            expires_at_wall: now.wall.checked_add(ttl),
            sequence,
        }
    }

    /// Whether neither clock has reached the entry's expiry yet.
    fn is_live(&self, now: Now) -> bool {
        self.expires_at > now.instant && self.expires_at_wall.is_none_or(|at| at > now.wall)
    }
}

/// The current time on both clocks. `Instant` stops while the machine is
/// asleep on Linux, so on its own it would serve a secret after waking for
/// whatever was left of its TTL. The wall clock keeps counting through sleep
/// but can be set back, and then `Instant` still ends the entry on time.
/// Setting the wall clock forward only expires entries early.
#[derive(Clone, Copy)]
pub struct Now {
    instant: Instant,
    wall: SystemTime,
}

impl Now {
    /// Read both clocks.
    pub fn get() -> Self {
        Self {
            instant: Instant::now(),
            wall: SystemTime::now(),
        }
    }
}

impl Cache {
    /// An empty cache whose entries last `ttl`, shortened to [`MAX_TTL`], and
    /// which holds at most `max_entries` of them, which must not be zero.
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl: ttl.min(MAX_TTL),
            max_entries,
            max_bytes: MAX_BYTES,
            bytes: 0,
            hits: 0,
            misses: 0,
            next_sequence: 0,
        }
    }

    /// The value cached under each of `keys`, in the same order, or `None`
    /// for a key with no live entry or whose value `fits` refuses. Each key
    /// counts as a hit or a miss, and an expired entry found here is removed.
    /// `fits` is asked, in order, about the length of each live value, and
    /// answers whether the caller has room for it; a value it refuses counts
    /// as a miss, so the counts match what the caller sends. The values are
    /// borrowed, so the daemon copies a hit's bytes only once, into the
    /// response.
    pub fn lookup(
        &mut self,
        keys: &[Key],
        now: Now,
        mut fits: impl FnMut(usize) -> bool,
    ) -> Vec<Option<&Secret>> {
        let served: Vec<bool> = keys
            .iter()
            .map(|key| {
                let served = match self.entries.get(key).map(|entry| entry.is_live(now)) {
                    Some(true) => {
                        let len = self.entries[key].value.expose().len();
                        fits(len)
                    }
                    Some(false) => {
                        self.remove(key);
                        false
                    }
                    None => false,
                };
                if served {
                    self.hits += 1;
                } else {
                    self.misses += 1;
                }
                served
            })
            .collect();
        // Every entry left under these keys is live.
        keys.iter()
            .zip(served)
            .map(|(key, served)| {
                if served {
                    self.entries.get(key).map(|entry| &entry.value)
                } else {
                    None
                }
            })
            .collect()
    }

    /// Cache `value` under `key` until the TTL passes. Any value already
    /// under `key` is dropped first, even if this one isn't stored, so an
    /// older value is never served in place of a newer one, and it doesn't
    /// count against either limit. When the cache is full, expired entries
    /// are removed, then the entries nearest expiry are evicted until `value`
    /// fits. A value larger than the byte limit isn't stored and evicts
    /// nothing.
    pub fn store(&mut self, key: Key, value: Secret, now: Now) {
        self.remove(&key);
        let size = value.expose().len();
        if size > self.max_bytes {
            return;
        }
        if self.is_full_for(size) {
            self.remove_expired(now);
            while self.is_full_for(size) {
                let Some(soonest) = self.soonest_to_expire() else {
                    break;
                };
                self.remove(&soonest);
            }
        }
        let entry = Entry::new(value, now, self.ttl, self.next_sequence);
        self.next_sequence += 1;
        self.bytes += size;
        self.entries.insert(key, entry);
    }

    /// Drop the value under each of `keys` that has one. The hit and miss
    /// counts stay as they are.
    pub fn forget(&mut self, keys: &[Key]) {
        for key in keys {
            self.remove(key);
        }
    }

    /// Remove every entry whose TTL has passed, so an expired value can be
    /// wiped without waiting for its key to be looked up again.
    pub fn remove_expired(&mut self, now: Now) {
        let expired: Vec<Key> = self
            .entries
            .iter()
            .filter(|(_, entry)| !entry.is_live(now))
            .map(|(key, _)| *key)
            .collect();
        for key in &expired {
            self.remove(key);
        }
    }

    /// Drop every entry, which wipes its value, and reset the hit and miss
    /// counts.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
        self.hits = 0;
        self.misses = 0;
    }

    /// The cache's statistics. Expired entries are removed first, so only
    /// entries that can still be served are counted.
    pub fn stats(&mut self, now: Now) -> Stats {
        self.remove_expired(now);
        Stats {
            entries: self.entries.len() as u64,
            bytes: self.bytes as u64,
            hits: self.hits,
            misses: self.misses,
        }
    }

    /// Remove the entry under `key`, if there is one, and drop its value,
    /// which wipes it. Every removal but [`Cache::clear`] comes through here,
    /// so `bytes` stays the total of the values stored.
    fn remove(&mut self, key: &Key) {
        if let Some(entry) = self.entries.remove(key) {
            self.bytes -= entry.value.expose().len();
        }
    }

    /// Whether storing a value of `size` bytes would go over either limit.
    fn is_full_for(&self, size: usize) -> bool {
        self.entries.len() >= self.max_entries || self.bytes + size > self.max_bytes
    }

    /// The key of the entry nearest expiry and, of those, the one stored
    /// first.
    fn soonest_to_expire(&self) -> Option<Key> {
        self.entries
            .iter()
            .min_by_key(|(_, entry)| (entry.expires_at, entry.sequence))
            .map(|(key, _)| *key)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Cache, Entry, MAX_TTL, Now, Stats};
    use crate::key::Key;
    use crate::secret::Secret;
    use crate::testing::{SAMPLES, hit, key};

    const TTL: Duration = Duration::from_secs(60);

    const V1: &[u8] = b"one";
    const V2: &[u8] = b"second";

    /// `now` with both clocks `seconds` later.
    fn after(now: Now, seconds: u64) -> Now {
        let by = Duration::from_secs(seconds);
        Now {
            instant: now.instant + by,
            wall: now.wall + by,
        }
    }

    fn store(cache: &mut Cache, n: u8, value: &[u8], now: Now) {
        cache.store(key(n), Secret::copy_from_slice(value), now);
        assert_bytes_match(cache);
    }

    /// Look up the keys numbered `ns` and copy each value found.
    fn lookup(cache: &mut Cache, ns: &[u8], now: Now) -> Vec<Option<Vec<u8>>> {
        let keys: Vec<Key> = ns.iter().copied().map(key).collect();
        let values: Vec<Option<Vec<u8>>> = cache
            .lookup(&keys, now, |_| true)
            .into_iter()
            .map(|value| value.map(|secret| secret.expose().to_vec()))
            .collect();
        assert_bytes_match(cache);
        values
    }

    /// The numbers of the keys stored (each key's first byte), sorted,
    /// including any expired entries not yet removed.
    fn stored(cache: &Cache) -> Vec<u8> {
        assert_bytes_match(cache);
        let mut ns: Vec<u8> = cache.entries.keys().map(|key| key.as_bytes()[0]).collect();
        ns.sort_unstable();
        ns
    }

    /// Check that the running byte total matches the values stored.
    fn assert_bytes_match(cache: &Cache) {
        let total: usize = cache
            .entries
            .values()
            .map(|entry| entry.value.expose().len())
            .sum();
        assert_eq!(cache.bytes, total);
    }

    #[test]
    fn lookup_returns_the_exact_bytes_stored() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        for (n, sample) in (0..).zip(SAMPLES) {
            store(&mut cache, n, sample, now);
        }

        assert_eq!(lookup(&mut cache, &[0, 1, 2, 3], now), SAMPLES.map(hit));
    }

    #[test]
    fn lookup_counts_a_value_the_caller_has_no_room_for_as_a_miss() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        store(&mut cache, 2, V2, now);
        let mut room = V2.len();

        let keys = [key(2), key(1), key(3)];
        let values: Vec<Option<Vec<u8>>> = cache
            .lookup(&keys, now, |len| {
                let fits = len <= room;
                if fits {
                    room -= len;
                }
                fits
            })
            .into_iter()
            .map(|value| value.map(|secret| secret.expose().to_vec()))
            .collect();

        // V2 fills the room, so V1 has none left, and neither is evicted.
        assert_eq!(values, [hit(V2), None, None]);
        assert_eq!(stored(&cache), [1, 2]);
        assert_eq!(
            cache.stats(now),
            Stats {
                entries: 2,
                bytes: 9,
                hits: 1,
                misses: 2,
            }
        );
    }

    #[test]
    fn lookup_answers_and_counts_each_key_in_order() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        store(&mut cache, 2, V2, now);

        assert_eq!(
            lookup(&mut cache, &[2, 3, 1, 2], now),
            [hit(V2), None, hit(V1), hit(V2)]
        );
        assert_eq!(
            cache.stats(now),
            Stats {
                entries: 2,
                bytes: 9,
                hits: 3,
                misses: 1,
            }
        );
    }

    #[test]
    fn store_replaces_an_existing_value() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        store(&mut cache, 1, V2, now);

        assert_eq!(lookup(&mut cache, &[1], now), [hit(V2)]);
        assert_eq!(stored(&cache), [1]);
    }

    #[test]
    fn forget_drops_only_the_keys_given_and_keeps_the_counts() {
        let now = Now::get();
        let mut cache = Cache::new(Duration::from_secs(60), 10);
        cache.store(key(1), Secret::copy_from_slice(b"one"), now);
        cache.store(key(2), Secret::copy_from_slice(b"two"), now);
        cache.lookup(&[key(1), key(3)], now, |_| true);

        cache.forget(&[key(1), key(3)]);

        assert_bytes_match(&cache);
        assert!(!cache.entries.contains_key(&key(1)));
        assert!(cache.entries.contains_key(&key(2)));
        assert_eq!((cache.hits, cache.misses), (1, 1));
    }

    #[test]
    fn clear_drops_entries_and_resets_stats() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        lookup(&mut cache, &[1, 2], now);

        cache.clear();

        assert!(stored(&cache).is_empty());
        assert_eq!(
            cache.stats(now),
            Stats {
                entries: 0,
                bytes: 0,
                hits: 0,
                misses: 0,
            }
        );
    }

    #[test]
    fn entry_is_a_miss_and_is_removed_once_its_ttl_passes() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);

        assert_eq!(lookup(&mut cache, &[1], after(now, 59)), [hit(V1)]);
        assert_eq!(stored(&cache), [1]);
        assert_eq!(lookup(&mut cache, &[1], after(now, 60)), [None]);
        assert!(stored(&cache).is_empty());
        assert_eq!(
            cache.stats(after(now, 60)),
            Stats {
                entries: 0,
                bytes: 0,
                hits: 1,
                misses: 1,
            }
        );
    }

    #[test]
    fn entry_expires_when_only_the_wall_clock_passes_the_ttl() {
        // This is what sleep looks like on Linux, where `Instant` stops.
        // Setting the wall clock forward looks the same.
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        let after_sleep = Now {
            wall: now.wall + TTL,
            ..now
        };

        assert_eq!(lookup(&mut cache, &[1], after_sleep), [None]);
        assert!(stored(&cache).is_empty());
    }

    #[test]
    fn setting_the_wall_clock_back_does_not_extend_the_ttl() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        let wall = now.wall - Duration::from_secs(60 * 60);

        assert_eq!(lookup(&mut cache, &[1], Now { wall, ..now }), [hit(V1)]);
        let after_ttl = Now {
            instant: now.instant + TTL,
            wall,
        };
        assert_eq!(lookup(&mut cache, &[1], after_ttl), [None]);
    }

    #[test]
    fn entry_without_a_wall_clock_expiry_ends_by_instant() {
        let now = Now::get();
        let entry = Entry {
            value: Secret::copy_from_slice(V1),
            expires_at: now.instant + TTL,
            expires_at_wall: None,
            sequence: 0,
        };

        assert!(entry.is_live(Now {
            wall: now.wall + 2 * TTL,
            ..now
        }));
        assert!(!entry.is_live(Now {
            instant: now.instant + TTL,
            ..now
        }));
    }

    #[test]
    fn maintenance_removes_only_expired_entries() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        store(&mut cache, 2, V2, after(now, 30));
        // The machine then sleeps for 31 seconds, which only the wall clock
        // counts. That takes the first entry past its TTL but not the second.
        let asleep = after(now, 30);
        let after_sleep = Now {
            wall: asleep.wall + Duration::from_secs(31),
            ..asleep
        };

        cache.remove_expired(after_sleep);

        assert_eq!(stored(&cache), [2]);
    }

    #[test]
    fn stats_count_only_live_entries() {
        let mut cache = Cache::new(TTL, 10);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        store(&mut cache, 2, V2, after(now, 30));

        assert_eq!(
            cache.stats(after(now, 60)),
            Stats {
                entries: 1,
                bytes: 6,
                hits: 0,
                misses: 0,
            }
        );
        assert_eq!(stored(&cache), [2]);
    }

    #[test]
    fn full_cache_evicts_the_entry_closest_to_expiry() {
        let mut cache = Cache::new(TTL, 3);
        let now = Now::get();
        for n in 1..=3 {
            store(&mut cache, n, V1, after(now, u64::from(n)));
        }

        // Storing a key that's already there evicts nothing, and gives it
        // the latest expiry.
        store(&mut cache, 1, V2, after(now, 4));
        assert_eq!(stored(&cache), [1, 2, 3]);

        store(&mut cache, 4, V1, after(now, 5));
        assert_eq!(stored(&cache), [1, 3, 4]);
    }

    #[test]
    fn full_cache_removes_every_expired_entry_before_evicting() {
        let mut cache = Cache::new(TTL, 3);
        let now = Now::get();
        store(&mut cache, 1, V1, now);
        store(&mut cache, 2, V1, after(now, 1));
        store(&mut cache, 3, V1, after(now, 30));

        // Evicting alone would remove only the first entry.
        store(&mut cache, 4, V1, after(now, 61));

        assert_eq!(stored(&cache), [3, 4]);
    }

    #[test]
    fn cache_over_its_byte_limit_evicts_until_the_new_value_fits() {
        let mut cache = Cache::new(TTL, 10);
        cache.max_bytes = 10;
        let now = Now::get();
        for n in 1..=3 {
            store(&mut cache, n, b"123", after(now, u64::from(n)));
        }
        assert_eq!(stored(&cache), [1, 2, 3]);

        store(&mut cache, 4, b"12345", after(now, 4));

        assert_eq!(stored(&cache), [3, 4]);
    }

    #[test]
    fn entries_that_expire_together_are_evicted_in_the_order_stored() {
        let mut cache = Cache::new(TTL, 3);
        let now = Now::get();
        for n in [3, 1, 2] {
            store(&mut cache, n, V1, now);
        }

        store(&mut cache, 4, V1, now);
        assert_eq!(stored(&cache), [1, 2, 4]);

        store(&mut cache, 5, V1, now);
        assert_eq!(stored(&cache), [2, 4, 5]);
    }

    #[test]
    fn larger_replacement_makes_room_and_keeps_its_own_key() {
        let mut cache = Cache::new(TTL, 10);
        cache.max_bytes = 9;
        let now = Now::get();
        for n in 1..=3 {
            store(&mut cache, n, b"123", after(now, u64::from(n)));
        }

        store(&mut cache, 1, b"12345", after(now, 4));

        assert_eq!(stored(&cache), [1, 3]);
    }

    #[test]
    fn oversized_value_is_not_stored_and_evicts_nothing() {
        let mut cache = Cache::new(TTL, 10);
        cache.max_bytes = 6;
        let now = Now::get();
        store(&mut cache, 1, b"123", now);
        store(&mut cache, 2, b"123", now);

        store(&mut cache, 3, b"1234567", now);
        assert_eq!(stored(&cache), [1, 2]);

        // The older value under the same key is still dropped.
        store(&mut cache, 1, b"1234567", now);
        assert_eq!(stored(&cache), [2]);
    }

    #[test]
    fn huge_ttl_is_shortened_so_expiry_does_not_overflow() {
        let mut cache = Cache::new(Duration::MAX, 10);
        assert_eq!(cache.ttl, MAX_TTL);
        let now = Now::get();
        store(&mut cache, 1, V1, now);

        assert_eq!(lookup(&mut cache, &[1], now), [hit(V1)]);
    }
}
