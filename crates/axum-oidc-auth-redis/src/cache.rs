//! [`RedisCache`], a [`Cache`] in Redis or Valkey.

use std::{sync::Arc, time::Duration};

use axum_oidc_auth::{Cache, CacheFuture};
use redis::aio::ConnectionManager;

use crate::{DEFAULT_PREFIX, millis};

/// A [`Cache`] in Redis or Valkey.
///
/// The bearer layer and the login layer keep the discovery document of the provider, its signing
/// keys and the claims of validated tokens in a cache. With a shared one, the instances of an
/// application fetch the configuration and the keys once, and a token that one instance has
/// validated is accepted by the others without another signature check, for as long as it is
/// cached (`AuthenticationConfigProvider::get_token_cache_max_ttl`).
///
/// A value is stored as a string under `<prefix>:c:<key>` with the lifetime as its expiry, so the
/// server never returns an entry that has expired.
///
/// The methods of a cache cannot fail. If the server cannot be reached, `get` answers a miss and
/// `set` drops the value, so the layers go to the provider, which is slower but correct.
/// [`set_if_absent`](Cache::set_if_absent) then answers `true`, because refusing the download of
/// the signing keys would reject every token for as long as the server is down. The methods run
/// on the request path: set a response timeout on the connection, see
/// [`ConnectionManagerConfig`](redis::aio::ConnectionManagerConfig).
///
/// A lifetime of zero means that the entry is never returned, so `set` does nothing for it.
///
/// A cache is cheap to clone, and the clones share the connection.
#[derive(Clone)]
pub struct RedisCache {
    manager: ConnectionManager,
    prefix: Arc<str>,
}

impl std::fmt::Debug for RedisCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The connection is not shown: it may hold an address and a password.
        f.debug_struct("RedisCache")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisCache {
    /// Creates a cache that uses the connection of `manager`. All keys start with
    /// `axum-oidc-auth`, see [`with_prefix`](Self::with_prefix).
    #[must_use]
    pub fn new(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: Arc::from(DEFAULT_PREFIX),
        }
    }

    /// Sets the prefix of all keys. The default is `axum-oidc-auth`.
    ///
    /// Applications that share one server use prefixes of their own. All instances of one
    /// application need the same prefix. The cache and a
    /// [`RedisSessionStore`](crate::RedisSessionStore) can share a prefix: their keys differ.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Arc::from(prefix.into());
        self
    }

    fn cache_key(&self, key: &str) -> String {
        format!("{}:c:{key}", self.prefix)
    }
}

impl Cache for RedisCache {
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<String>> {
        Box::pin(async move {
            let mut connection = self.manager.clone();
            let answer: redis::RedisResult<Option<String>> = redis::cmd("GET")
                .arg(self.cache_key(key))
                .query_async(&mut connection)
                .await;
            answer.unwrap_or(None)
        })
    }

    fn set<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheFuture<'a, ()> {
        Box::pin(async move {
            if ttl.is_zero() {
                return;
            }
            let mut connection = self.manager.clone();
            let answer: redis::RedisResult<()> = redis::cmd("SET")
                .arg(self.cache_key(key))
                .arg(value)
                .arg("PX")
                .arg(millis(ttl))
                .query_async(&mut connection)
                .await;
            // A failed write only costs a miss later.
            drop(answer);
        })
    }

    fn set_if_absent<'a>(
        &'a self,
        key: &'a str,
        value: String,
        ttl: Duration,
    ) -> CacheFuture<'a, bool> {
        Box::pin(async move {
            if ttl.is_zero() {
                return true;
            }
            let mut connection = self.manager.clone();
            // `OK` if it set the value, nil if the key was there.
            let answer: redis::RedisResult<Option<String>> = redis::cmd("SET")
                .arg(self.cache_key(key))
                .arg(value)
                .arg("NX")
                .arg("PX")
                .arg(millis(ttl))
                .query_async(&mut connection)
                .await;
            answer.map_or(true, |reply| reply.is_some())
        })
    }
}
