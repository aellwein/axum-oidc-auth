//! Tests of the session store contract, and of the in-memory store.
//!
//! `check_store_contract` states what every [`SessionStore`] has to do. It is written against the
//! trait, so a store of another crate can run the same checks.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::{sync::Arc, thread, time::Duration};

use axum_oidc_auth::login::{
    InMemorySessionStore, NewSession, ReplaceOutcome, SessionStore, StoreError, StoredSession,
};

/// Waits until a session of the given lifetime has expired, with some room.
fn wait_past(ttl: Duration) {
    thread::sleep(ttl + Duration::from_millis(60));
}

fn new_session(data: &str, ttl: Duration) -> NewSession {
    NewSession::new(data.as_bytes().to_vec(), ttl)
}

fn stored(data: &str, version: u64) -> StoredSession {
    StoredSession::new(data.as_bytes().to_vec(), version)
}

const LONG: Duration = Duration::from_secs(3600);

/// What every session store has to do.
async fn check_store_contract(store: &dyn SessionStore) {
    // Nothing there: reading, replacing, extending and deleting are quiet.
    assert_eq!(store.load("missing").await.unwrap(), None);
    assert_eq!(
        store.replace("missing", 1, b"x".to_vec()).await.unwrap(),
        ReplaceOutcome::NotFound
    );
    assert!(!store.extend("missing", LONG).await.unwrap());
    store.delete("missing").await.unwrap();

    // A new session has version 1, and a second create under the key is refused.
    store.create("a", new_session("one", LONG)).await.unwrap();
    assert_eq!(store.load("a").await.unwrap(), Some(stored("one", 1)));
    assert!(matches!(
        store.create("a", new_session("other", LONG)).await,
        Err(StoreError::AlreadyExists)
    ));
    assert_eq!(store.load("a").await.unwrap(), Some(stored("one", 1)));

    // Keys are independent.
    store.create("b", new_session("bee", LONG)).await.unwrap();
    assert_eq!(store.load("b").await.unwrap(), Some(stored("bee", 1)));

    // A replace with the stored version succeeds and raises the version. One with a stale
    // version changes nothing.
    assert_eq!(
        store.replace("a", 1, b"two".to_vec()).await.unwrap(),
        ReplaceOutcome::Replaced { version: 2 }
    );
    assert_eq!(store.load("a").await.unwrap(), Some(stored("two", 2)));
    assert_eq!(
        store.replace("a", 1, b"stale".to_vec()).await.unwrap(),
        ReplaceOutcome::VersionConflict
    );
    assert_eq!(
        store.replace("a", 3, b"future".to_vec()).await.unwrap(),
        ReplaceOutcome::VersionConflict
    );
    assert_eq!(store.load("a").await.unwrap(), Some(stored("two", 2)));
    assert_eq!(store.load("b").await.unwrap(), Some(stored("bee", 1)));

    // A deleted session stays deleted. Neither replace nor extend brings it back.
    store.delete("a").await.unwrap();
    assert_eq!(store.load("a").await.unwrap(), None);
    assert_eq!(
        store.replace("a", 2, b"back".to_vec()).await.unwrap(),
        ReplaceOutcome::NotFound
    );
    assert!(!store.extend("a", LONG).await.unwrap());
    assert_eq!(store.load("a").await.unwrap(), None);
    // The key can be used again, and starts at version 1.
    store.create("a", new_session("fresh", LONG)).await.unwrap();
    assert_eq!(store.load("a").await.unwrap(), Some(stored("fresh", 1)));
}

/// What every store has to do about time.
async fn check_store_expiry(store: &dyn SessionStore) {
    // An expired session is gone. Every operation below meets its own expired session first, so
    // none of them can rely on another one having cleaned up.
    let short = Duration::from_millis(80);
    for key in ["load", "replace", "extend", "create"] {
        store.create(key, new_session("soon", short)).await.unwrap();
    }
    assert!(store.load("load").await.unwrap().is_some());
    wait_past(short);

    assert_eq!(store.load("load").await.unwrap(), None);
    assert_eq!(
        store.replace("replace", 1, b"late".to_vec()).await.unwrap(),
        ReplaceOutcome::NotFound
    );
    assert!(!store.extend("extend", LONG).await.unwrap());
    // The expired session does not block a create under its key.
    store
        .create("create", new_session("again", LONG))
        .await
        .unwrap();
    assert_eq!(
        store.load("create").await.unwrap(),
        Some(stored("again", 1))
    );
    // Replace and extend did not bring their sessions back.
    assert_eq!(store.load("replace").await.unwrap(), None);
    assert_eq!(store.load("extend").await.unwrap(), None);

    // Extending keeps a session alive past its first expiry.
    store.create("y", new_session("y", short)).await.unwrap();
    assert!(store.extend("y", LONG).await.unwrap());
    wait_past(short);
    assert_eq!(store.load("y").await.unwrap(), Some(stored("y", 1)));

    // A replace does not move the expiry.
    store.create("z", new_session("z", short)).await.unwrap();
    assert_eq!(
        store.replace("z", 1, b"z2".to_vec()).await.unwrap(),
        ReplaceOutcome::Replaced { version: 2 }
    );
    wait_past(short);
    assert_eq!(store.load("z").await.unwrap(), None);
}

/// What every session store has to do for the index values of a session.
async fn check_store_index(store: &dyn SessionStore) {
    let indexed = |data: &str, subject: Option<&str>, sid: Option<&str>| {
        new_session(data, LONG).with_index(subject.map(str::to_string), sid.map(str::to_string))
    };
    // Nothing is found by a value that no session has, and that is no error.
    assert_eq!(store.delete_by_subject("nobody").await.unwrap(), 0);
    assert_eq!(store.delete_by_sid("none").await.unwrap(), 0);

    store
        .create("a", indexed("a", Some("u1"), Some("s1")))
        .await
        .unwrap();
    store
        .create("b", indexed("b", Some("u1"), Some("s2")))
        .await
        .unwrap();
    store
        .create("c", indexed("c", Some("u2"), Some("s3")))
        .await
        .unwrap();
    store.create("d", new_session("d", LONG)).await.unwrap();

    // The subject and the sid are different indexes, and a value of one is not one of the other.
    assert_eq!(store.delete_by_sid("u1").await.unwrap(), 0);
    assert_eq!(store.delete_by_subject("s1").await.unwrap(), 0);
    assert!(store.load("a").await.unwrap().is_some());

    // A sid ends one session and no other.
    assert_eq!(store.delete_by_sid("s1").await.unwrap(), 1);
    assert_eq!(store.load("a").await.unwrap(), None);
    assert!(store.load("b").await.unwrap().is_some());
    assert_eq!(store.delete_by_sid("s1").await.unwrap(), 0);

    // A subject ends all of its sessions, and the sessions of others and without an index stay.
    store
        .create("e", indexed("e", Some("u1"), None))
        .await
        .unwrap();
    assert_eq!(store.delete_by_subject("u1").await.unwrap(), 2);
    assert_eq!(store.load("b").await.unwrap(), None);
    assert_eq!(store.load("e").await.unwrap(), None);
    assert!(store.load("c").await.unwrap().is_some());
    assert!(store.load("d").await.unwrap().is_some());

    // A replace keeps the index of the session.
    assert_eq!(
        store.replace("c", 1, b"c2".to_vec()).await.unwrap(),
        ReplaceOutcome::Replaced { version: 2 }
    );
    assert_eq!(store.delete_by_sid("s3").await.unwrap(), 1);

    // A session that is deleted by its key is not found by its index, and a key can be reused
    // with other index values.
    store
        .create("f", indexed("f", Some("u3"), Some("s4")))
        .await
        .unwrap();
    store.delete("f").await.unwrap();
    assert_eq!(store.delete_by_subject("u3").await.unwrap(), 0);
    store
        .create("f", indexed("f", Some("u4"), None))
        .await
        .unwrap();
    assert_eq!(store.delete_by_subject("u3").await.unwrap(), 0);
    assert_eq!(store.delete_by_subject("u4").await.unwrap(), 1);
}

/// An expired session is neither counted nor brought back by its index.
async fn check_store_index_expiry(store: &dyn SessionStore) {
    let short = Duration::from_millis(150);
    store
        .create(
            "x",
            new_session("x", short).with_index(Some("u".to_string()), Some("s".to_string())),
        )
        .await
        .unwrap();
    wait_past(short);
    assert_eq!(store.delete_by_subject("u").await.unwrap(), 0);
    assert_eq!(store.delete_by_sid("s").await.unwrap(), 0);
    assert_eq!(store.load("x").await.unwrap(), None);
}

#[tokio::test]
async fn the_in_memory_store_finds_sessions_by_their_index() {
    check_store_index(&InMemorySessionStore::new()).await;
}

#[tokio::test]
async fn the_in_memory_store_does_not_count_expired_sessions_by_index() {
    check_store_index_expiry(&InMemorySessionStore::new()).await;
}

#[tokio::test]
async fn the_in_memory_store_keeps_the_contract() {
    check_store_contract(&InMemorySessionStore::new()).await;
}

#[tokio::test]
async fn the_in_memory_store_expires_sessions() {
    check_store_expiry(&InMemorySessionStore::new()).await;
}

#[tokio::test]
async fn the_store_works_as_a_trait_object() {
    let store: Arc<dyn SessionStore> = Arc::new(InMemorySessionStore::new());
    check_store_contract(store.as_ref()).await;
}

#[tokio::test]
async fn a_full_store_drops_the_session_that_ends_first() {
    let store = InMemorySessionStore::with_capacity(2);
    store
        .create("a", new_session("a", Duration::from_secs(10)))
        .await
        .unwrap();
    store
        .create("b", new_session("b", Duration::from_secs(20)))
        .await
        .unwrap();
    store
        .create("c", new_session("c", Duration::from_secs(30)))
        .await
        .unwrap();

    assert_eq!(store.load("a").await.unwrap(), None);
    assert!(store.load("b").await.unwrap().is_some());
    assert!(store.load("c").await.unwrap().is_some());
}

#[tokio::test]
async fn a_full_store_drops_expired_sessions_before_live_ones() {
    let store = InMemorySessionStore::with_capacity(2);
    let short = Duration::from_millis(60);
    store
        .create("old", new_session("old", short))
        .await
        .unwrap();
    // This one ends later than "live", so it would be dropped first if "old" were still live.
    store
        .create("live", new_session("live", Duration::from_secs(10)))
        .await
        .unwrap();
    wait_past(short);

    store
        .create("new", new_session("new", Duration::from_secs(5)))
        .await
        .unwrap();

    assert!(store.load("live").await.unwrap().is_some());
    assert!(store.load("new").await.unwrap().is_some());
}

#[tokio::test]
async fn a_capacity_of_zero_still_holds_one_session() {
    let store = InMemorySessionStore::with_capacity(0);
    store.create("a", new_session("a", LONG)).await.unwrap();
    assert!(store.load("a").await.unwrap().is_some());
    store.create("b", new_session("b", LONG)).await.unwrap();
    assert!(store.load("b").await.unwrap().is_some());
}

#[test]
fn of_many_racing_replaces_only_one_wins() {
    let store = Arc::new(InMemorySessionStore::new());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime
        .block_on(store.create("s", new_session("start", LONG)))
        .unwrap();

    let threads: Vec<_> = (0..16)
        .map(|n| {
            let store = Arc::clone(&store);
            thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                runtime
                    .block_on(store.replace("s", 1, format!("writer {n}").into_bytes()))
                    .unwrap()
            })
        })
        .collect();
    let outcomes: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();

    let winners = outcomes
        .iter()
        .filter(|o| matches!(o, ReplaceOutcome::Replaced { version: 2 }))
        .count();
    let conflicts = outcomes
        .iter()
        .filter(|o| matches!(o, ReplaceOutcome::VersionConflict))
        .count();
    assert_eq!((winners, conflicts), (1, 15), "{outcomes:?}");
    let loaded = runtime.block_on(store.load("s")).unwrap().unwrap();
    assert_eq!(loaded.version, 2);
}

#[tokio::test]
async fn the_debug_output_does_not_show_sessions() {
    let store = InMemorySessionStore::new();
    store
        .create("k", new_session("secret-record", LONG))
        .await
        .unwrap();
    let shown = format!("{store:?}");
    assert!(!shown.contains("secret-record"), "{shown}");
    assert!(shown.contains("capacity"), "{shown}");
}

#[tokio::test]
async fn a_lifetime_that_does_not_fit_does_not_panic() {
    let store = InMemorySessionStore::new();
    store
        .create("a", new_session("a", Duration::MAX))
        .await
        .unwrap();
    assert!(store.load("a").await.unwrap().is_some());
    assert!(store.extend("a", Duration::MAX).await.unwrap());
    assert!(store.load("a").await.unwrap().is_some());
}
