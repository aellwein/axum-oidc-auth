//! In-memory cache implementation using standard library types.

use std::{
    collections::HashMap,
    sync::RwLock,
    time::{Duration, Instant},
};

use super::{Cache, CacheFuture, TOKEN_KEY_PREFIX};

/// Default time between two sweeps for expired entries.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// Default maximum number of entries.
const MAX_ENTRIES: usize = 10_000;

/// Default in-memory implementation of [`Cache`] using standard library types.
///
/// This implementation provides a simple, thread-safe cache. Reads only take a shared lock,
/// so concurrent requests do not wait for each other. Expired entries are never returned,
/// and they are swept out by writes: at most once per cleanup interval, and whenever the
/// cache is full.
///
/// The cache holds at most a fixed number of validated tokens, and as many other entries. When
/// one of the two is full of live entries, new entries of that kind are dropped, which only costs a cache miss. It is suitable for single-instance
/// deployments where cache persistence across restarts is not required.
#[derive(Debug)]
pub struct InMemoryCache {
    storage: RwLock<Storage>,
    cleanup_interval: Duration,
    max_entries: usize,
}

#[derive(Debug)]
struct Storage {
    /// What the layers need to check tokens at all: configuration, signing keys and the state of
    /// their fetches.
    entries: HashMap<String, CacheEntry>,
    /// Validated tokens. There can be many, so they have their own room and cannot push out the
    /// other entries.
    tokens: HashMap<String, CacheEntry>,
    last_cleanup: Instant,
}

/// Internal cache entry with expiration tracking.
#[derive(Debug, Clone)]
struct CacheEntry {
    data: String,
    expires_at: Instant,
}

impl Storage {
    fn map(&self, key: &str) -> &HashMap<String, CacheEntry> {
        if key.starts_with(TOKEN_KEY_PREFIX) {
            &self.tokens
        } else {
            &self.entries
        }
    }

    fn map_mut(&mut self, key: &str) -> &mut HashMap<String, CacheEntry> {
        if key.starts_with(TOKEN_KEY_PREFIX) {
            &mut self.tokens
        } else {
            &mut self.entries
        }
    }
}

impl Default for InMemoryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCache {
    /// Creates a new in-memory cache instance.
    ///
    /// # Example
    ///
    /// ```
    /// use std::time::Duration;
    /// use axum_oidc_auth::{Cache, InMemoryCache};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let cache = InMemoryCache::new();
    /// cache.set("key", "value".to_string(), Duration::from_secs(60)).await;
    /// assert_eq!(cache.get("key").await.as_deref(), Some("value"));
    /// assert_eq!(cache.get("other").await, None);
    ///
    /// // An entry with no time to live left is never returned.
    /// cache.set("gone", "value".to_string(), Duration::ZERO).await;
    /// assert_eq!(cache.get("gone").await, None);
    /// # }
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(CLEANUP_INTERVAL, MAX_ENTRIES)
    }

    /// Creates a cache with a custom cleanup interval and entry limit.
    fn with_limits(cleanup_interval: Duration, max_entries: usize) -> Self {
        Self {
            storage: RwLock::new(Storage {
                entries: HashMap::new(),
                tokens: HashMap::new(),
                last_cleanup: Instant::now(),
            }),
            cleanup_interval,
            max_entries,
        }
    }
}

impl InMemoryCache {
    fn lookup(&self, key: &str) -> Option<String> {
        let storage = self.storage.read().ok()?;
        storage
            .map(key)
            .get(key)
            .filter(|entry| entry.expires_at > Instant::now())
            .map(|entry| entry.data.clone())
    }

    /// Stores the value. With `only_if_absent`, a live entry is kept and `false` is returned.
    /// A value that is dropped because the cache is full counts as stored.
    fn store(&self, key: &str, value: String, ttl: Duration, only_if_absent: bool) -> bool {
        let Ok(mut storage) = self.storage.write() else {
            return !only_if_absent;
        };
        let now = Instant::now();

        if only_if_absent
            && storage
                .map(key)
                .get(key)
                .is_some_and(|entry| entry.expires_at > now)
        {
            return false;
        }

        let full = storage.map(key).len() >= self.max_entries;
        if full || now.duration_since(storage.last_cleanup) >= self.cleanup_interval {
            storage.entries.retain(|_, entry| entry.expires_at > now);
            storage.tokens.retain(|_, entry| entry.expires_at > now);
            storage.last_cleanup = now;
        }

        // A full cache keeps its live entries. Replacing an existing key does not grow it.
        let max_entries = self.max_entries;
        let map = storage.map_mut(key);
        if map.len() >= max_entries && !map.contains_key(key) {
            return true;
        }

        map.insert(
            key.to_string(),
            CacheEntry {
                data: value,
                expires_at: crate::clock::deadline(now, ttl),
            },
        );
        true
    }
}

impl Cache for InMemoryCache {
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<String>> {
        Box::pin(std::future::ready(self.lookup(key)))
    }

    fn set<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheFuture<'a, ()> {
        self.store(key, value, ttl, false);
        Box::pin(std::future::ready(()))
    }

    fn set_if_absent<'a>(
        &'a self,
        key: &'a str,
        value: String,
        ttl: Duration,
    ) -> CacheFuture<'a, bool> {
        Box::pin(std::future::ready(self.store(key, value, ttl, true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(3600);

    #[tokio::test]
    async fn stores_and_returns_a_value() {
        let cache = InMemoryCache::new();
        cache.set("a", "1".to_string(), LONG).await;
        assert_eq!(cache.get("a").await, Some("1".to_string()));
        assert_eq!(cache.get("missing").await, None);
    }

    #[tokio::test]
    async fn expired_entries_are_not_returned() {
        let cache = InMemoryCache::new();
        cache.set("a", "1".to_string(), Duration::ZERO).await;
        assert_eq!(cache.get("a").await, None);
    }

    #[tokio::test]
    async fn a_lifetime_that_does_not_fit_does_not_panic() {
        let cache = InMemoryCache::new();
        cache.set("a", "1".to_string(), Duration::MAX).await;
        assert_eq!(cache.get("a").await, Some("1".to_string()));
    }

    #[tokio::test]
    async fn setting_a_key_again_replaces_the_value() {
        let cache = InMemoryCache::new();
        cache.set("a", "1".to_string(), LONG).await;
        cache.set("a", "2".to_string(), LONG).await;
        assert_eq!(cache.get("a").await, Some("2".to_string()));
    }

    #[tokio::test]
    async fn a_cache_full_of_live_entries_drops_new_ones() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 2);
        cache.set("a", "1".to_string(), LONG).await;
        cache.set("b", "2".to_string(), LONG).await;
        cache.set("c", "3".to_string(), LONG).await;
        assert_eq!(cache.get("a").await, Some("1".to_string()));
        assert_eq!(cache.get("b").await, Some("2".to_string()));
        assert_eq!(cache.get("c").await, None);
    }

    #[tokio::test]
    async fn a_full_cache_still_accepts_an_update_of_an_existing_key() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 2);
        cache.set("a", "1".to_string(), LONG).await;
        cache.set("b", "2".to_string(), LONG).await;
        cache.set("a", "updated".to_string(), LONG).await;
        assert_eq!(cache.get("a").await, Some("updated".to_string()));
    }

    #[tokio::test]
    async fn a_full_cache_makes_room_by_sweeping_expired_entries() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 2);
        cache.set("a", "1".to_string(), Duration::ZERO).await;
        cache.set("b", "2".to_string(), Duration::ZERO).await;
        cache.set("c", "3".to_string(), LONG).await;
        assert_eq!(cache.get("c").await, Some("3".to_string()));
        assert_eq!(cache.storage.read().unwrap().entries.len(), 1);
    }

    #[tokio::test]
    async fn expired_entries_are_swept_after_the_cleanup_interval() {
        let cache = InMemoryCache::with_limits(Duration::ZERO, 100);
        cache.set("a", "1".to_string(), Duration::ZERO).await;
        cache.set("b", "2".to_string(), LONG).await;
        assert_eq!(cache.storage.read().unwrap().entries.len(), 1);
        assert_eq!(cache.get("b").await, Some("2".to_string()));
    }

    #[tokio::test]
    async fn reads_do_not_sweep() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 100);
        cache.set("a", "1".to_string(), Duration::ZERO).await;
        assert_eq!(cache.get("a").await, None);
        assert_eq!(cache.storage.read().unwrap().entries.len(), 1);
    }

    #[tokio::test]
    async fn set_if_absent_keeps_a_live_entry() {
        let cache = InMemoryCache::new();
        assert!(cache.set_if_absent("a", "1".to_string(), LONG).await);
        assert!(!cache.set_if_absent("a", "2".to_string(), LONG).await);
        assert_eq!(cache.get("a").await, Some("1".to_string()));
    }

    #[tokio::test]
    async fn set_if_absent_replaces_an_expired_entry() {
        let cache = InMemoryCache::new();
        cache.set("a", "1".to_string(), Duration::ZERO).await;
        assert!(cache.set_if_absent("a", "2".to_string(), LONG).await);
        assert_eq!(cache.get("a").await, Some("2".to_string()));
    }

    #[tokio::test]
    async fn set_if_absent_in_a_full_cache_does_not_block_the_caller() {
        let cache = InMemoryCache::with_limits(CLEANUP_INTERVAL, 1);
        cache.set("a", "1".to_string(), LONG).await;
        assert!(cache.set_if_absent("b", "2".to_string(), LONG).await);
        assert_eq!(cache.get("b").await, None);
    }
}
