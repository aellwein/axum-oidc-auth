//! The store against a real Valkey (`REDIS_URL`), see `support`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod support;

use std::{sync::Arc, time::Duration};

use axum_oidc_auth::login::{NewSession, ReplaceOutcome, SessionStore, StoreError, conformance};
use axum_oidc_auth_redis::RedisSessionStore;
use redis::AsyncCommands;
use support::store;

const LONG: Duration = Duration::from_secs(3600);

macro_rules! need {
    ($name:expr) => {
        match store($name).await {
            Some(found) => found,
            None => return,
        }
    };
}

// ---- the checks that every store has to pass -------------------------------------------------

#[tokio::test]
async fn the_store_keeps_the_contract() {
    let (store, _, _) = need!("contract");
    conformance::check_store_contract(&store).await;
}

#[tokio::test]
async fn the_store_expires_sessions() {
    let (store, _, _) = need!("expiry");
    conformance::check_store_expiry(&store).await;
}

#[tokio::test]
async fn the_store_finds_sessions_by_their_index() {
    let (store, _, _) = need!("index");
    conformance::check_store_index(&store).await;
}

#[tokio::test]
async fn the_store_does_not_count_expired_sessions_by_index() {
    let (store, _, _) = need!("index-expiry");
    conformance::check_store_index_expiry(&store).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_replaces_have_one_winner() {
    let (store, _, _) = need!("racing");
    conformance::check_store_racing_replaces(Arc::new(store)).await;
}

#[tokio::test]
async fn the_store_works_as_a_trait_object() {
    let (store, _, _) = need!("object");
    let store: Arc<dyn SessionStore> = Arc::new(store);
    conformance::check_store_contract(store.as_ref()).await;
}

#[tokio::test]
async fn the_checks_leave_nothing_behind() {
    let (store, mut manager, prefix) = need!("clean");
    conformance::check_store_contract(&store).await;
    conformance::check_store_index(&store).await;
    conformance::check_store_index_expiry(&store).await;
    conformance::check_store_racing_replaces(Arc::new(store)).await;

    let left: Vec<String> = manager.keys(format!("{prefix}:*")).await.unwrap();
    assert!(left.is_empty(), "left behind: {left:?}");
}

// ---- how the sessions are kept ---------------------------------------------------------------

fn indexed(data: &str, ttl: Duration, subject: &str, sid: &str) -> NewSession {
    NewSession::new(data.as_bytes().to_vec(), ttl)
        .with_index(Some(subject.to_string()), Some(sid.to_string()))
}

#[tokio::test]
async fn a_session_is_a_hash_with_an_expiry_and_two_index_sets() {
    let (store, mut manager, prefix) = need!("layout");
    store
        .create(
            "k1",
            indexed("sealed", Duration::from_secs(100), "user", "sid"),
        )
        .await
        .unwrap();

    let hash: std::collections::HashMap<String, Vec<u8>> =
        manager.hgetall(format!("{prefix}:s:k1")).await.unwrap();
    assert_eq!(hash["d"], b"sealed");
    assert_eq!(hash["v"], b"1");
    assert_eq!(hash["u"], b"user");
    assert_eq!(hash["i"], b"sid");
    let ttl: i64 = manager.pttl(format!("{prefix}:s:k1")).await.unwrap();
    assert!((90_000..=100_000).contains(&ttl), "{ttl}");
    let by_subject: Vec<String> = manager.smembers(format!("{prefix}:u:user")).await.unwrap();
    let by_sid: Vec<String> = manager.smembers(format!("{prefix}:i:sid")).await.unwrap();
    assert_eq!(
        (by_subject, by_sid),
        (vec!["k1".to_string()], vec!["k1".to_string()])
    );
    let set_ttl: i64 = manager.pttl(format!("{prefix}:u:user")).await.unwrap();
    assert!(set_ttl > 90_000, "{set_ttl}");

    store.delete("k1").await.unwrap();
    let left: Vec<String> = manager.keys(format!("{prefix}:*")).await.unwrap();
    assert!(
        left.is_empty(),
        "a delete leaves no hash and no empty set: {left:?}"
    );
}

#[tokio::test]
async fn a_session_without_an_index_has_no_sets() {
    let (store, mut manager, prefix) = need!("plain");
    store
        .create("plain", NewSession::new(b"x".to_vec(), LONG))
        .await
        .unwrap();
    let keys: Vec<String> = manager.keys(format!("{prefix}:*")).await.unwrap();
    assert_eq!(keys, vec![format!("{prefix}:s:plain")]);
}

#[tokio::test]
async fn extend_keeps_the_index_sets_alive_as_long_as_the_session() {
    let (store, mut manager, prefix) = need!("extend");
    store
        .create("k", indexed("x", Duration::from_secs(5), "user", "sid"))
        .await
        .unwrap();

    assert!(store.extend("k", Duration::from_secs(600)).await.unwrap());

    for set in [format!("{prefix}:u:user"), format!("{prefix}:i:sid")] {
        let ttl: i64 = manager.pttl(&set).await.unwrap();
        assert!(ttl > 500_000, "{set}: {ttl}");
    }
    // Shortening the lifetime does not cut the sets short, they only live longer than needed.
    assert!(store.extend("k", Duration::from_secs(60)).await.unwrap());
    let ttl: i64 = manager.pttl(format!("{prefix}:s:k")).await.unwrap();
    assert!(ttl <= 60_000, "{ttl}");
}

#[tokio::test]
async fn a_replace_keeps_the_expiry_and_the_index() {
    let (store, mut manager, prefix) = need!("replace");
    store
        .create("k", indexed("one", Duration::from_secs(100), "user", "sid"))
        .await
        .unwrap();

    assert_eq!(
        store.replace("k", 1, b"two".to_vec()).await.unwrap(),
        ReplaceOutcome::Replaced { version: 2 }
    );

    let ttl: i64 = manager.pttl(format!("{prefix}:s:k")).await.unwrap();
    assert!((1..=100_000).contains(&ttl), "{ttl}");
    let sid: Vec<u8> = manager.hget(format!("{prefix}:s:k"), "i").await.unwrap();
    assert_eq!(sid, b"sid");
}

#[tokio::test]
async fn a_member_of_an_index_set_that_is_no_live_session_is_skipped_and_not_counted() {
    let (store, mut manager, prefix) = need!("stale");
    let short = Duration::from_millis(120);
    store
        .create("old", indexed("old", short, "user", "sid-old"))
        .await
        .unwrap();
    // A session that stays, with the same subject.
    store
        .create("live", indexed("live", LONG, "user", "sid-live"))
        .await
        .unwrap();
    tokio::time::sleep(short + Duration::from_millis(150)).await;
    // The set still names the session that expired.
    let members: Vec<String> = manager.smembers(format!("{prefix}:u:user")).await.unwrap();
    assert_eq!(members.len(), 2, "{members:?}");

    assert_eq!(store.delete_by_subject("user").await.unwrap(), 1);

    assert_eq!(store.load("live").await.unwrap(), None);
    // The session that went is out of its other set as well, and what expired took its sets along.
    let left: Vec<String> = manager.keys(format!("{prefix}:*")).await.unwrap();
    assert!(left.is_empty(), "{left:?}");
}

#[tokio::test]
async fn a_stale_member_does_not_delete_a_session_that_reuses_the_key() {
    let (store, _, _) = need!("reuse");
    let short = Duration::from_millis(120);
    store
        .create("k", indexed("old", short, "user-old", "sid-old"))
        .await
        .unwrap();
    tokio::time::sleep(short + Duration::from_millis(150)).await;
    // The key is used again for a session of somebody else.
    store
        .create("k", indexed("new", LONG, "user-new", "sid-new"))
        .await
        .unwrap();

    assert_eq!(store.delete_by_subject("user-old").await.unwrap(), 0);
    assert_eq!(store.delete_by_sid("sid-old").await.unwrap(), 0);

    assert!(store.load("k").await.unwrap().is_some());
    assert_eq!(store.delete_by_subject("user-new").await.unwrap(), 1);
}

#[tokio::test]
async fn a_lifetime_that_does_not_fit_is_cut_and_does_not_fail() {
    let (store, mut manager, prefix) = need!("huge");
    store
        .create("k", NewSession::new(b"x".to_vec(), Duration::MAX))
        .await
        .unwrap();
    assert!(store.load("k").await.unwrap().is_some());
    assert!(store.extend("k", Duration::MAX).await.unwrap());
    let ttl: i64 = manager.pttl(format!("{prefix}:s:k")).await.unwrap();
    assert!(ttl > 3_000_000_000_000, "{ttl}");
}

#[tokio::test]
async fn a_lifetime_of_zero_is_a_millisecond_and_the_session_is_gone_at_once() {
    let (store, _, _) = need!("zero");
    store
        .create("k", NewSession::new(b"x".to_vec(), Duration::ZERO))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(store.load("k").await.unwrap(), None);
}

#[tokio::test]
async fn a_stored_session_that_was_damaged_is_a_backend_error_and_not_a_panic() {
    let (store, mut manager, prefix) = need!("damaged");
    // Somebody wrote into the keys of the store by hand.
    let _: () = manager
        .hset_multiple(format!("{prefix}:s:no-version"), &[("d", "x")])
        .await
        .unwrap();
    let _: () = manager
        .hset_multiple(
            format!("{prefix}:s:bad-version"),
            &[("d", "x"), ("v", "abc")],
        )
        .await
        .unwrap();
    let _: () = manager
        .hset_multiple(format!("{prefix}:s:no-data"), &[("v", "1")])
        .await
        .unwrap();

    for key in ["no-version", "bad-version", "no-data"] {
        assert!(
            matches!(store.load(key).await, Err(StoreError::Backend(_))),
            "{key}"
        );
    }
    // A replace compares versions as text, so a version that is not what was expected is a conflict.
    assert_eq!(
        store
            .replace("bad-version", 1, b"y".to_vec())
            .await
            .unwrap(),
        ReplaceOutcome::VersionConflict
    );
}

// ---- several stores, one server --------------------------------------------------------------

#[tokio::test]
async fn stores_with_the_same_prefix_share_their_sessions() {
    let (first, manager, prefix) = need!("shared");
    let second = RedisSessionStore::new(manager.clone()).with_prefix(prefix);

    first
        .create("k", indexed("hello", LONG, "user", "sid"))
        .await
        .unwrap();

    assert_eq!(
        second.load("k").await.unwrap().unwrap().data,
        b"hello".to_vec()
    );
    assert_eq!(second.delete_by_sid("sid").await.unwrap(), 1);
    assert_eq!(first.load("k").await.unwrap(), None);
}

#[tokio::test]
async fn stores_with_other_prefixes_do_not_see_each_other() {
    let (first, manager, _) = need!("one");
    let second = RedisSessionStore::new(manager).with_prefix(support::unique_prefix("two"));

    first
        .create("k", indexed("hello", LONG, "user", "sid"))
        .await
        .unwrap();

    assert_eq!(second.load("k").await.unwrap(), None);
    assert_eq!(second.delete_by_subject("user").await.unwrap(), 0);
    assert!(first.load("k").await.unwrap().is_some());
    // The same key can be created in the other store.
    second
        .create("k", NewSession::new(b"other".to_vec(), LONG))
        .await
        .unwrap();
    assert_eq!(
        first.load("k").await.unwrap().unwrap().data,
        b"hello".to_vec()
    );
}

#[tokio::test]
async fn the_debug_output_shows_the_prefix_and_nothing_else() {
    let (store, _, prefix) = need!("debug");
    let shown = format!("{store:?}");
    assert!(shown.contains(&prefix), "{shown}");
    assert!(!shown.contains("redis://"), "{shown}");
}

// ---- a store that cannot reach its server -----------------------------------------------------

#[tokio::test]
async fn a_server_that_cannot_be_reached_is_a_backend_error_and_does_not_panic() {
    // No server needed: a closed port on the loopback host.
    let client = redis::Client::open("redis://127.0.0.1:1/").unwrap();
    let config = redis::aio::ConnectionManagerConfig::new()
        .set_number_of_retries(0)
        .set_connection_timeout(Some(Duration::from_millis(500)))
        .set_response_timeout(Some(Duration::from_millis(500)));
    let manager = redis::aio::ConnectionManager::new_lazy_with_config(client, config).unwrap();
    let store = RedisSessionStore::new(manager);

    let created = store
        .create("k", NewSession::new(b"x".to_vec(), LONG))
        .await;
    let loaded = store.load("k").await;
    let replaced = store.replace("k", 1, b"y".to_vec()).await;
    let deleted = store.delete("k").await;
    let extended = store.extend("k", LONG).await;
    let by_subject = store.delete_by_subject("u").await;
    let by_sid = store.delete_by_sid("s").await;

    assert!(matches!(created, Err(StoreError::Backend(_))));
    assert!(matches!(loaded, Err(StoreError::Backend(_))));
    assert!(matches!(replaced, Err(StoreError::Backend(_))));
    assert!(matches!(deleted, Err(StoreError::Backend(_))));
    assert!(matches!(extended, Err(StoreError::Backend(_))));
    assert!(matches!(by_subject, Err(StoreError::Backend(_))));
    assert!(matches!(by_sid, Err(StoreError::Backend(_))));
}
