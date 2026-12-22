//! Shared by the tests: the connection to the Valkey that they run against.
//!
//! The address is in `REDIS_URL`. Without it the tests are skipped with a message, unless
//! `REQUIRE_REDIS=1` is set, as it is in CI, so that a missing server cannot pass unnoticed.

#![allow(dead_code)]

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use axum_oidc_auth_redis::RedisSessionStore;
use redis::aio::ConnectionManager;

/// A connection to the server of the tests, or `None` if there is none and the tests may skip.
///
/// # Panics
/// If `REQUIRE_REDIS=1` and there is no server.
pub async fn manager() -> Option<ConnectionManager> {
    let Ok(url) = std::env::var("REDIS_URL") else {
        assert!(
            std::env::var("REQUIRE_REDIS").as_deref() != Ok("1"),
            "REQUIRE_REDIS=1, but REDIS_URL is not set"
        );
        eprintln!("skipped: REDIS_URL is not set");
        return None;
    };
    let client = redis::Client::open(url).expect("REDIS_URL is not a valid address");
    Some(
        ConnectionManager::new(client)
            .await
            .expect("the server of REDIS_URL cannot be reached"),
    )
}

/// A prefix that no other test and no earlier run uses, so the tests do not see each other.
pub fn unique_prefix(name: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!(
        "it-{name}-{}-{nanos:x}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// A store with a prefix of its own, or `None` if the tests skip.
pub async fn store(name: &str) -> Option<(RedisSessionStore, ConnectionManager, String)> {
    let manager = manager().await?;
    let prefix = unique_prefix(name);
    Some((
        RedisSessionStore::new(manager.clone()).with_prefix(prefix.clone()),
        manager,
        prefix,
    ))
}
