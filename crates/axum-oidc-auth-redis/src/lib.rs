//! A Redis and Valkey session store for [`axum-oidc-auth`](axum_oidc_auth).
//!
//! [`RedisSessionStore`] implements [`SessionStore`] for several instances of an application that
//! share their sessions. A user who logs in at one instance is logged in at all of them, and a
//! refresh, a logout or a back-channel logout at one instance holds for the others.
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use axum_oidc_auth::{Host, OidcAuth};
//! use axum_oidc_auth_redis::RedisSessionStore;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // The application builds the connection, so the address, the password, TLS and the database
//! // are its own business. The manager connects again by itself when the connection is lost.
//! let client = redis::Client::open("redis://valkey.internal:6379/0")?;
//! let manager = redis::aio::ConnectionManager::new(client).await?;
//!
//! let store = RedisSessionStore::new(manager).with_prefix("my-app");
//! let auth = OidcAuth::builder()
//!     .host(
//!         Host::builder("app.example")
//!             .provider("https://idp.example/realms/main")
//!             .login(|l| {
//!                 l.confidential_client("my-client", "a client secret, from a secret store")
//!                     .redirect_uri("https://app.example/auth/callback")
//!                     .session_secret("a session secret of at least 32 bytes, from a secret store")
//!                     .session_store(Arc::new(store), |s| s)
//!             }),
//!     )
//!     .build()?;
//! # let _ = auth;
//! # Ok(())
//! # }
//! ```
//!
//! # The cache
//!
//! [`RedisCache`] implements [`Cache`](axum_oidc_auth::Cache), where the layers keep the OpenID
//! configuration of the provider, its signing keys and the claims of validated tokens. With it,
//! the instances fetch the configuration and the keys once. It needs no setup on the server
//! except what the sessions need, and its keys (`<prefix>:c:<key>`) do not clash with those of the
//! store. It never fails: a server that cannot be reached is a miss, see [`RedisCache`].
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use axum_oidc_auth::{Claims, Host, OidcAuth};
//! use axum_oidc_auth_redis::RedisCache;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let client = redis::Client::open("redis://valkey.internal:6379/0")?;
//! let manager = redis::aio::ConnectionManager::new(client).await?;
//!
//! let auth = OidcAuth::builder()
//!     .cache(Arc::new(RedisCache::new(manager).with_prefix("my-app")))
//!     .host(
//!         Host::builder("api.example")
//!             .provider("https://idp.example/realms/main")
//!             .bearer(|b| b.audience("my-api")),
//!     )
//!     .build()?;
//! let layer = auth.bearer_layer::<Claims>()?;
//! # let _ = layer;
//! # Ok(())
//! # }
//! ```
//!
//! # What is stored
//!
//! The layer encrypts every session before it gives it to the store, so the server holds sealed
//! bytes, a version, and two index values that are HMACs of the subject and of the `sid`. It
//! never sees the claims, the tokens or the user. Every key starts with the prefix:
//!
//! | Key                  | Type | Holds                                                    |
//! | -------------------- | ---- | -------------------------------------------------------- |
//! | `<prefix>:s:<key>`   | hash | the session: `d` data, `v` version, `u` subject, `i` sid |
//! | `<prefix>:u:<value>` | set  | the keys of the sessions with this subject index value   |
//! | `<prefix>:i:<value>` | set  | the keys of the sessions with this sid index value       |
//!
//! The expiry of a session is the expiry of its key, so the server ends it, and there is nothing
//! to sweep. Every write is one Lua script, so each operation is atomic, also when several
//! instances use the same session at once.
//!
//! # What you have to set up
//!
//! * **Do not evict sessions.** A `volatile-*` eviction policy drops keys with an expiry, which
//!   is every session, when the memory is full. Use `noeviction`, or a database of its own.
//! * **Persistence is your choice.** Sessions that are not written to disk are lost when the
//!   server restarts, and the users log in again. Switch on the append-only file if they should
//!   not.
//! * **Use the primary.** A replica can be behind, which breaks the check of the version when a
//!   session is replaced.
//! * **No Redis Cluster.** The scripts touch several keys, which sit in different slots in a
//!   cluster. A single server, with or without replicas and Sentinel, works.
//! * **Valkey is what the tests run against.** The store uses plain commands and Lua scripts,
//!   which Redis 6.0 and newer have as well, so it should work with Redis. Redis itself is not
//!   tested.
//!
//! # Errors
//!
//! An error of the server or of the connection is a [`StoreError::Backend`]. The layer logs its
//! text and treats the session as not found, or fails the login. The error holds the text of the
//! client, which names neither the address nor the password.
//!
//! # Testing your own setup
//!
//! The store passes the checks of `axum_oidc_auth::login::conformance`, which the cargo feature
//! `store-conformance` of axum-oidc-auth adds. They are test support, and the tests of this crate
//! run them against a Valkey.

#![warn(missing_docs)]

use std::{fmt, sync::Arc, time::Duration};

mod cache;

pub use cache::RedisCache;

use axum_oidc_auth::login::{
    NewSession, ReplaceOutcome, SessionStore, StoreError, StoreFuture, StoredSession,
};
use redis::{Script, aio::ConnectionManager};

/// The `redis` crate that this store is built on. [`RedisSessionStore::new`] takes a type of it,
/// so the version of the crate is part of the API of this crate. Use this re-export to build the
/// connection with exactly that version.
pub use redis;

/// The prefix of all keys, if [`RedisSessionStore::with_prefix`] is not used.
const DEFAULT_PREFIX: &str = "axum-oidc-auth";

/// The longest lifetime that is sent to the server, in milliseconds: 100 years. A longer one, for
/// example `Duration::MAX`, is cut to this, because the server refuses an expiry that overflows.
const MAX_TTL_MS: u64 = 3_153_600_000_000;

/// The scripts of the store. A script is sent by its hash, and in full if the server does not
/// know it yet.
struct Scripts {
    create: Script,
    replace: Script,
    delete: Script,
    extend: Script,
    delete_by_index: Script,
}

impl Scripts {
    fn new() -> Self {
        Self {
            create: Script::new(include_str!("scripts/create.lua")),
            replace: Script::new(include_str!("scripts/replace.lua")),
            delete: Script::new(include_str!("scripts/delete.lua")),
            extend: Script::new(include_str!("scripts/extend.lua")),
            delete_by_index: Script::new(include_str!("scripts/delete_by_index.lua")),
        }
    }
}

/// A [`SessionStore`] in Redis or Valkey.
///
/// See the [crate documentation](crate) for how it keeps the sessions and what the server needs.
/// A store is cheap to clone, and the clones share the connection.
#[derive(Clone)]
pub struct RedisSessionStore {
    manager: ConnectionManager,
    prefix: Arc<str>,
    scripts: Arc<Scripts>,
}

impl fmt::Debug for RedisSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The connection is not shown: it may hold an address and a password.
        f.debug_struct("RedisSessionStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisSessionStore {
    /// Creates a store that uses the connection of `manager`. All keys start with
    /// `axum-oidc-auth`, see [`with_prefix`](Self::with_prefix).
    #[must_use]
    pub fn new(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: Arc::from(DEFAULT_PREFIX),
            scripts: Arc::new(Scripts::new()),
        }
    }

    /// Sets the prefix of all keys. The default is `axum-oidc-auth`.
    ///
    /// Applications that share one server use prefixes of their own, so they do not see each
    /// other's sessions. All instances of one application need the same prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Arc::from(prefix.into());
        self
    }

    fn session_key(&self, key: &str) -> String {
        format!("{}:s:{key}", self.prefix)
    }
}

/// The lifetime for the server, in milliseconds: at least 1, and at most [`MAX_TTL_MS`].
fn millis(ttl: Duration) -> u64 {
    u64::try_from(ttl.as_millis())
        .unwrap_or(u64::MAX)
        .clamp(1, MAX_TTL_MS)
}

fn backend(error: redis::RedisError) -> StoreError {
    StoreError::backend(error)
}

/// `"1"` and the value if there is one, else `"0"` and an empty text, as the script wants them.
fn optional(value: Option<&str>) -> (&'static str, &str) {
    value.map_or(("0", ""), |value| ("1", value))
}

impl SessionStore for RedisSessionStore {
    fn create(&self, key: &str, session: NewSession) -> StoreFuture<'_, ()> {
        let key = key.to_owned();
        Box::pin(async move {
            let mut connection = self.manager.clone();
            let (has_subject, subject) = optional(session.subject_key.as_deref());
            let (has_sid, sid) = optional(session.sid_key.as_deref());
            let mut call = self.scripts.create.key(self.session_key(&key));
            call.arg(&*self.prefix)
                .arg(session.data.as_slice())
                .arg(millis(session.ttl))
                .arg(&key)
                .arg(has_subject)
                .arg(subject)
                .arg(has_sid)
                .arg(sid);
            let created: i64 = call.invoke_async(&mut connection).await.map_err(backend)?;
            if created == 1 {
                Ok(())
            } else {
                Err(StoreError::AlreadyExists)
            }
        })
    }

    fn load(&self, key: &str) -> StoreFuture<'_, Option<StoredSession>> {
        let key = key.to_owned();
        Box::pin(async move {
            let mut connection = self.manager.clone();
            let reply: (Option<Vec<u8>>, Option<String>) = redis::cmd("HMGET")
                .arg(self.session_key(&key))
                .arg("d")
                .arg("v")
                .query_async(&mut connection)
                .await
                .map_err(backend)?;
            match reply {
                (None, None) => Ok(None),
                (Some(data), Some(version)) => {
                    let version = version.parse::<u64>().map_err(|_| {
                        StoreError::backend("the stored version of a session is not a number")
                    })?;
                    Ok(Some(StoredSession::new(data, version)))
                }
                _ => Err(StoreError::backend("a stored session is incomplete")),
            }
        })
    }

    fn replace(
        &self,
        key: &str,
        expected_version: u64,
        data: Vec<u8>,
    ) -> StoreFuture<'_, ReplaceOutcome> {
        let key = key.to_owned();
        Box::pin(async move {
            let mut connection = self.manager.clone();
            let mut call = self.scripts.replace.key(self.session_key(&key));
            call.arg(expected_version.to_string()).arg(data.as_slice());
            let reply: Vec<u64> = call.invoke_async(&mut connection).await.map_err(backend)?;
            match reply.as_slice() {
                [0] => Ok(ReplaceOutcome::NotFound),
                [1] => Ok(ReplaceOutcome::VersionConflict),
                [2, version] => Ok(ReplaceOutcome::Replaced { version: *version }),
                _ => Err(StoreError::backend("the server answered a replace oddly")),
            }
        })
    }

    fn delete(&self, key: &str) -> StoreFuture<'_, ()> {
        let key = key.to_owned();
        Box::pin(async move {
            let mut connection = self.manager.clone();
            let mut call = self.scripts.delete.key(self.session_key(&key));
            call.arg(&*self.prefix).arg(&key);
            let _: i64 = call.invoke_async(&mut connection).await.map_err(backend)?;
            Ok(())
        })
    }

    fn extend(&self, key: &str, ttl: Duration) -> StoreFuture<'_, bool> {
        let key = key.to_owned();
        Box::pin(async move {
            let mut connection = self.manager.clone();
            let mut call = self.scripts.extend.key(self.session_key(&key));
            call.arg(&*self.prefix).arg(millis(ttl));
            let extended: i64 = call.invoke_async(&mut connection).await.map_err(backend)?;
            Ok(extended == 1)
        })
    }

    fn delete_by_subject(&self, subject_key: &str) -> StoreFuture<'_, usize> {
        self.delete_by_index("u", subject_key)
    }

    fn delete_by_sid(&self, sid_key: &str) -> StoreFuture<'_, usize> {
        self.delete_by_index("i", sid_key)
    }
}

impl RedisSessionStore {
    /// Deletes the sessions of an index value. `kind` is `u` for a subject and `i` for a `sid`.
    fn delete_by_index(&self, kind: &'static str, value: &str) -> StoreFuture<'_, usize> {
        let value = value.to_owned();
        Box::pin(async move {
            let mut connection = self.manager.clone();
            let mut call = self.scripts.delete_by_index.prepare_invoke();
            call.arg(&*self.prefix).arg(kind).arg(&value);
            let deleted: i64 = call.invoke_async(&mut connection).await.map_err(backend)?;
            usize::try_from(deleted)
                .map_err(|_| StoreError::backend("the server answered a delete oddly"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lifetime_is_sent_in_milliseconds_and_never_below_one() {
        assert_eq!(millis(Duration::from_secs(2)), 2000);
        assert_eq!(millis(Duration::from_micros(1)), 1);
        assert_eq!(millis(Duration::ZERO), 1);
    }

    #[test]
    fn a_lifetime_that_is_too_long_is_cut() {
        assert_eq!(millis(Duration::MAX), MAX_TTL_MS);
        assert_eq!(millis(Duration::from_secs(u64::MAX)), MAX_TTL_MS);
    }

    #[test]
    fn an_optional_index_value_is_sent_with_a_flag() {
        assert_eq!(optional(Some("abc")), ("1", "abc"));
        assert_eq!(optional(Some("")), ("1", ""));
        assert_eq!(optional(None), ("0", ""));
    }
}
