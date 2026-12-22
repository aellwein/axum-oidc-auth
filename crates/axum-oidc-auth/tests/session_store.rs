//! Tests of the in-memory store. The rules that every store has to follow are in
//! `axum_oidc_auth::login::conformance`, which a store of another crate runs as well.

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
    InMemorySessionStore, NewSession, ReplaceOutcome, SessionStore, StoreFuture, StoredSession,
    conformance,
};

/// Waits until a session of the given lifetime has expired, with some room.
fn wait_past(ttl: Duration) {
    thread::sleep(ttl + Duration::from_millis(60));
}

fn new_session(data: &str, ttl: Duration) -> NewSession {
    NewSession::new(data.as_bytes().to_vec(), ttl)
}

const LONG: Duration = Duration::from_secs(3600);

#[tokio::test]
async fn the_in_memory_store_finds_sessions_by_their_index() {
    conformance::check_store_index(&InMemorySessionStore::new()).await;
}

#[tokio::test]
async fn the_in_memory_store_does_not_count_expired_sessions_by_index() {
    conformance::check_store_index_expiry(&InMemorySessionStore::new()).await;
}

#[tokio::test]
async fn the_in_memory_store_keeps_the_contract() {
    conformance::check_store_contract(&InMemorySessionStore::new()).await;
}

#[tokio::test]
async fn the_in_memory_store_expires_sessions() {
    conformance::check_store_expiry(&InMemorySessionStore::new()).await;
}

#[tokio::test]
async fn racing_replaces_have_one_winner() {
    let store: Arc<dyn SessionStore> = Arc::new(InMemorySessionStore::new());
    conformance::check_store_racing_replaces(store).await;
}

/// A store that remembers the keys that were created in it.
struct Recording {
    inner: InMemorySessionStore,
    created: std::sync::Mutex<Vec<String>>,
}

impl SessionStore for Recording {
    fn create(&self, key: &str, session: NewSession) -> StoreFuture<'_, ()> {
        self.created.lock().unwrap().push(key.to_string());
        self.inner.create(key, session)
    }
    fn load(&self, key: &str) -> StoreFuture<'_, Option<StoredSession>> {
        self.inner.load(key)
    }
    fn replace(&self, key: &str, version: u64, data: Vec<u8>) -> StoreFuture<'_, ReplaceOutcome> {
        self.inner.replace(key, version, data)
    }
    fn delete(&self, key: &str) -> StoreFuture<'_, ()> {
        self.inner.delete(key)
    }
    fn extend(&self, key: &str, ttl: Duration) -> StoreFuture<'_, bool> {
        self.inner.extend(key, ttl)
    }
    fn delete_by_subject(&self, subject_key: &str) -> StoreFuture<'_, usize> {
        self.inner.delete_by_subject(subject_key)
    }
    fn delete_by_sid(&self, sid_key: &str) -> StoreFuture<'_, usize> {
        self.inner.delete_by_sid(sid_key)
    }
}

#[tokio::test]
async fn the_checks_leave_nothing_behind_and_do_not_disturb_other_sessions() {
    let store = Arc::new(Recording {
        inner: InMemorySessionStore::new(),
        created: std::sync::Mutex::new(Vec::new()),
    });
    store
        .create(
            "mine",
            new_session("mine", LONG).with_index(Some("u".into()), Some("s".into())),
        )
        .await
        .unwrap();

    conformance::check_store_contract(store.as_ref()).await;
    conformance::check_store_expiry(store.as_ref()).await;
    conformance::check_store_index(store.as_ref()).await;
    conformance::check_store_index_expiry(store.as_ref()).await;
    conformance::check_store_racing_replaces(store.clone()).await;

    let created = store.created.lock().unwrap().clone();
    assert!(
        created.len() > 10,
        "the checks created sessions: {created:?}"
    );
    for key in created.iter().filter(|key| key.as_str() != "mine") {
        assert_eq!(
            store.load(key).await.unwrap(),
            None,
            "{key} was left behind"
        );
    }
    // The session of somebody else, with the same kind of index, is still there and found.
    assert!(store.load("mine").await.unwrap().is_some());
    assert_eq!(store.delete_by_subject("u").await.unwrap(), 1);
}

#[tokio::test]
async fn the_store_works_as_a_trait_object() {
    let store: Arc<dyn SessionStore> = Arc::new(InMemorySessionStore::new());
    conformance::check_store_contract(store.as_ref()).await;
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
