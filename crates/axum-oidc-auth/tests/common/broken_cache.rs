//! A cache that can be told to answer wrongly, to reach what the layer does then.
//!
//! A test file includes it with `#[path = "common/broken_cache.rs"] mod broken_cache;`.

use std::{
    sync::atomic::{AtomicU8, Ordering},
    time::Duration,
};

use axum_oidc_auth::{Cache, CacheFuture, InMemoryCache};

const GARBLED_KEYS: u8 = 1;
const OTHER_ISSUER: u8 = 2;

#[derive(Default)]
pub struct BrokenCache {
    inner: InMemoryCache,
    fault: AtomicU8,
}

impl BrokenCache {
    /// From now on the cached signing keys cannot be read back.
    pub fn garble_keys(&self) {
        self.fault.store(GARBLED_KEYS, Ordering::SeqCst);
    }

    /// From now on the cached discovery document of `issuer` names another issuer.
    pub fn change_issuer(&self) {
        self.fault.store(OTHER_ISSUER, Ordering::SeqCst);
    }
}

impl Cache for BrokenCache {
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<String>> {
        Box::pin(async move {
            let value = self.inner.get(key).await?;
            Some(match self.fault.load(Ordering::SeqCst) {
                GARBLED_KEYS if key.starts_with("jwk:") => "not a key".to_string(),
                OTHER_ISSUER if key.starts_with("config:") => {
                    let mut document: serde_json::Value = serde_json::from_str(&value).unwrap();
                    document["issuer"] = "https://someone-else.example".into();
                    document.to_string()
                }
                _ => value,
            })
        })
    }

    fn set<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheFuture<'a, ()> {
        self.inner.set(key, value, ttl)
    }
}
