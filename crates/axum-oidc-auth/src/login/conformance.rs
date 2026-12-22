//! Checks that every [`SessionStore`] has to pass (feature `store-conformance`).
//!
//! The functions state the contract of the trait as code. They are written against the trait,
//! so the in-memory store, the Redis store and the store of someone else run the same checks,
//! and the author of a store finds the rules in one place. Call them from the tests of your
//! store, with a store that is empty or shared with others:
//!
//! ```
//! use axum_oidc_auth::login::{InMemorySessionStore, conformance};
//!
//! # tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap().block_on(async {
//! let store = InMemorySessionStore::new();
//! conformance::check_store_contract(&store).await;
//! conformance::check_store_expiry(&store).await;
//! conformance::check_store_index(&store).await;
//! conformance::check_store_index_expiry(&store).await;
//! # });
//! ```
//!
//! # How the checks behave
//!
//! * A check that fails **panics** with the failed assertion, so it works in any test framework.
//!   The comment above the assertion in the source of this module says which rule was broken.
//! * Every check uses keys and index values of its own, made unique for each run, and deletes the
//!   sessions it created when it is done. A store that is shared with other things, or that still
//!   holds sessions of an earlier run, passes the same way as an empty one.
//! * The checks about time sleep for a fraction of a second, so the store has to keep time at
//!   the resolution of a few milliseconds.
//!
//! This module is test support. It panics on purpose and it is not meant to run in production.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use super::store::{NewSession, ReplaceOutcome, SessionStore, StoreError, StoredSession};

/// A lifetime that no check waits for.
const LONG: Duration = Duration::from_secs(3600);

/// How many writers race in [`check_store_racing_replaces`].
const WRITERS: usize = 16;

/// The names that one run of a check uses, unique among runs.
struct Names {
    prefix: String,
    used: std::sync::Mutex<Vec<String>>,
}

impl Names {
    fn new(check: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        Self {
            prefix: format!("conformance-{check}-{:x}-{nanos:x}-{n}", std::process::id()),
            used: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The key or index value for `name`. A key is remembered, to be deleted at the end.
    fn key(&self, name: &str) -> String {
        let key = format!("{}-{name}", self.prefix);
        self.used.lock().unwrap().push(key.clone());
        key
    }

    /// Deletes what the check may have left behind.
    async fn clean_up(&self, store: &dyn SessionStore) {
        let used = std::mem::take(&mut *self.used.lock().unwrap());
        for key in used {
            let _ = store.delete(&key).await;
        }
    }
}

fn new_session(data: &str, ttl: Duration) -> NewSession {
    NewSession::new(data.as_bytes().to_vec(), ttl)
}

fn indexed(data: &str, subject: Option<&str>, sid: Option<&str>) -> NewSession {
    new_session(data, LONG).with_index(subject.map(str::to_string), sid.map(str::to_string))
}

fn stored(data: &str, version: u64) -> StoredSession {
    StoredSession::new(data.as_bytes().to_vec(), version)
}

/// Waits until a session of the given lifetime has expired, with some room.
async fn wait_past(ttl: Duration) {
    tokio::time::sleep(ttl + Duration::from_millis(100)).await;
}

/// The basic rules: create, load, replace with a version, delete, and that a deleted session
/// stays deleted.
///
/// # Panics
/// If the store breaks a rule.
pub async fn check_store_contract(store: &dyn SessionStore) {
    let names = Names::new("contract");
    let (missing, a, b) = (names.key("missing"), names.key("a"), names.key("b"));

    // Nothing there: reading, replacing, extending and deleting are quiet.
    assert_eq!(store.load(&missing).await.unwrap(), None);
    assert_eq!(
        store.replace(&missing, 1, b"x".to_vec()).await.unwrap(),
        ReplaceOutcome::NotFound
    );
    assert!(!store.extend(&missing, LONG).await.unwrap());
    store.delete(&missing).await.unwrap();

    // A new session has version 1, and a second create under the key is refused.
    store.create(&a, new_session("one", LONG)).await.unwrap();
    assert_eq!(store.load(&a).await.unwrap(), Some(stored("one", 1)));
    assert!(matches!(
        store.create(&a, new_session("other", LONG)).await,
        Err(StoreError::AlreadyExists)
    ));
    assert_eq!(store.load(&a).await.unwrap(), Some(stored("one", 1)));

    // Keys are independent.
    store.create(&b, new_session("bee", LONG)).await.unwrap();
    assert_eq!(store.load(&b).await.unwrap(), Some(stored("bee", 1)));

    // A replace with the stored version succeeds and raises the version. One with a stale
    // version changes nothing.
    assert_eq!(
        store.replace(&a, 1, b"two".to_vec()).await.unwrap(),
        ReplaceOutcome::Replaced { version: 2 }
    );
    assert_eq!(store.load(&a).await.unwrap(), Some(stored("two", 2)));
    assert_eq!(
        store.replace(&a, 1, b"stale".to_vec()).await.unwrap(),
        ReplaceOutcome::VersionConflict
    );
    assert_eq!(
        store.replace(&a, 3, b"future".to_vec()).await.unwrap(),
        ReplaceOutcome::VersionConflict
    );
    assert_eq!(store.load(&a).await.unwrap(), Some(stored("two", 2)));
    assert_eq!(store.load(&b).await.unwrap(), Some(stored("bee", 1)));

    // The data is opaque bytes, and every byte value survives, when it is created and when it is
    // replaced.
    let all_bytes: Vec<u8> = (0..=255).collect();
    let binary = names.key("binary");
    store
        .create(&binary, NewSession::new(all_bytes.clone(), LONG))
        .await
        .unwrap();
    assert_eq!(
        store.load(&binary).await.unwrap(),
        Some(StoredSession::new(all_bytes.clone(), 1))
    );
    assert_eq!(
        store.replace(&a, 2, all_bytes.clone()).await.unwrap(),
        ReplaceOutcome::Replaced { version: 3 }
    );
    assert_eq!(
        store.load(&a).await.unwrap(),
        Some(StoredSession::new(all_bytes, 3))
    );

    // A deleted session stays deleted. Neither replace nor extend brings it back.
    store.delete(&a).await.unwrap();
    assert_eq!(store.load(&a).await.unwrap(), None);
    assert_eq!(
        store.replace(&a, 3, b"back".to_vec()).await.unwrap(),
        ReplaceOutcome::NotFound
    );
    assert!(!store.extend(&a, LONG).await.unwrap());
    assert_eq!(store.load(&a).await.unwrap(), None);
    // The key can be used again, and starts at version 1.
    store.create(&a, new_session("fresh", LONG)).await.unwrap();
    assert_eq!(store.load(&a).await.unwrap(), Some(stored("fresh", 1)));

    names.clean_up(store).await;
}

/// The rules about time: an expired session is gone for every operation, `extend` keeps a session
/// alive, and `replace` does not move the expiry.
///
/// # Panics
/// If the store breaks a rule.
pub async fn check_store_expiry(store: &dyn SessionStore) {
    let names = Names::new("expiry");
    // An expired session is gone. Every operation below meets its own expired session first, so
    // none of them can rely on another one having cleaned up.
    let short = Duration::from_millis(150);
    let (load, replace, extend, create) = (
        names.key("load"),
        names.key("replace"),
        names.key("extend"),
        names.key("create"),
    );
    for key in [&load, &replace, &extend, &create] {
        store.create(key, new_session("soon", short)).await.unwrap();
    }
    assert!(store.load(&load).await.unwrap().is_some());
    wait_past(short).await;

    assert_eq!(store.load(&load).await.unwrap(), None);
    assert_eq!(
        store.replace(&replace, 1, b"late".to_vec()).await.unwrap(),
        ReplaceOutcome::NotFound
    );
    assert!(!store.extend(&extend, LONG).await.unwrap());
    // The expired session does not block a create under its key.
    store
        .create(&create, new_session("again", LONG))
        .await
        .unwrap();
    assert_eq!(store.load(&create).await.unwrap(), Some(stored("again", 1)));
    // Replace and extend did not bring their sessions back.
    assert_eq!(store.load(&replace).await.unwrap(), None);
    assert_eq!(store.load(&extend).await.unwrap(), None);

    // Extending keeps a session alive past its first expiry.
    let (y, z) = (names.key("y"), names.key("z"));
    store.create(&y, new_session("y", short)).await.unwrap();
    assert!(store.extend(&y, LONG).await.unwrap());
    wait_past(short).await;
    assert_eq!(store.load(&y).await.unwrap(), Some(stored("y", 1)));

    // A replace does not move the expiry.
    store.create(&z, new_session("z", short)).await.unwrap();
    assert_eq!(
        store.replace(&z, 1, b"z2".to_vec()).await.unwrap(),
        ReplaceOutcome::Replaced { version: 2 }
    );
    wait_past(short).await;
    assert_eq!(store.load(&z).await.unwrap(), None);

    names.clean_up(store).await;
}

/// The rules about the index values of a session: `delete_by_subject` and `delete_by_sid` find
/// the live sessions with the value, and no others.
///
/// # Panics
/// If the store breaks a rule.
pub async fn check_store_index(store: &dyn SessionStore) {
    let names = Names::new("index");
    let (a, b, c, d, e, f) = (
        names.key("a"),
        names.key("b"),
        names.key("c"),
        names.key("d"),
        names.key("e"),
        names.key("f"),
    );
    let (u1, u2, u3, u4) = (
        names.key("u1"),
        names.key("u2"),
        names.key("u3"),
        names.key("u4"),
    );
    let (s1, s2, s3, s4) = (
        names.key("s1"),
        names.key("s2"),
        names.key("s3"),
        names.key("s4"),
    );
    let (nobody, none) = (names.key("nobody"), names.key("none"));

    // Nothing is found by a value that no session has, and that is no error.
    assert_eq!(store.delete_by_subject(&nobody).await.unwrap(), 0);
    assert_eq!(store.delete_by_sid(&none).await.unwrap(), 0);

    store
        .create(&a, indexed("a", Some(&u1), Some(&s1)))
        .await
        .unwrap();
    store
        .create(&b, indexed("b", Some(&u1), Some(&s2)))
        .await
        .unwrap();
    store
        .create(&c, indexed("c", Some(&u2), Some(&s3)))
        .await
        .unwrap();
    store.create(&d, new_session("d", LONG)).await.unwrap();

    // The subject and the sid are different indexes, and a value of one is not one of the other.
    assert_eq!(store.delete_by_sid(&u1).await.unwrap(), 0);
    assert_eq!(store.delete_by_subject(&s1).await.unwrap(), 0);
    assert!(store.load(&a).await.unwrap().is_some());

    // A sid ends one session and no other.
    assert_eq!(store.delete_by_sid(&s1).await.unwrap(), 1);
    assert_eq!(store.load(&a).await.unwrap(), None);
    assert!(store.load(&b).await.unwrap().is_some());
    assert_eq!(store.delete_by_sid(&s1).await.unwrap(), 0);

    // A subject ends all of its sessions, and the sessions of others and without an index stay.
    store
        .create(&e, indexed("e", Some(&u1), None))
        .await
        .unwrap();
    assert_eq!(store.delete_by_subject(&u1).await.unwrap(), 2);
    assert_eq!(store.load(&b).await.unwrap(), None);
    assert_eq!(store.load(&e).await.unwrap(), None);
    assert!(store.load(&c).await.unwrap().is_some());
    assert!(store.load(&d).await.unwrap().is_some());

    // A replace keeps the index of the session.
    assert_eq!(
        store.replace(&c, 1, b"c2".to_vec()).await.unwrap(),
        ReplaceOutcome::Replaced { version: 2 }
    );
    assert_eq!(store.delete_by_sid(&s3).await.unwrap(), 1);

    // A session that is deleted by its key is not found by its index, and a key can be reused
    // with other index values.
    store
        .create(&f, indexed("f", Some(&u3), Some(&s4)))
        .await
        .unwrap();
    store.delete(&f).await.unwrap();
    assert_eq!(store.delete_by_subject(&u3).await.unwrap(), 0);
    store
        .create(&f, indexed("f", Some(&u4), None))
        .await
        .unwrap();
    assert_eq!(store.delete_by_subject(&u3).await.unwrap(), 0);
    assert_eq!(store.delete_by_sid(&s4).await.unwrap(), 0);
    assert_eq!(store.delete_by_subject(&u4).await.unwrap(), 1);

    names.clean_up(store).await;
}

/// The rules about time for the index values: an expired session is neither counted nor brought
/// back by its index, and `extend` keeps a session findable.
///
/// # Panics
/// If the store breaks a rule.
pub async fn check_store_index_expiry(store: &dyn SessionStore) {
    let names = Names::new("index-expiry");
    let short = Duration::from_millis(150);
    let (x, kept) = (names.key("x"), names.key("kept"));
    let (u, s, uk, sk) = (
        names.key("u"),
        names.key("s"),
        names.key("uk"),
        names.key("sk"),
    );

    store
        .create(
            &x,
            new_session("x", short).with_index(Some(u.clone()), Some(s.clone())),
        )
        .await
        .unwrap();
    store
        .create(
            &kept,
            new_session("kept", short).with_index(Some(uk.clone()), Some(sk.clone())),
        )
        .await
        .unwrap();
    // Extending the session must keep its index alive as long as the session.
    assert!(store.extend(&kept, LONG).await.unwrap());
    wait_past(short).await;

    assert_eq!(store.delete_by_subject(&u).await.unwrap(), 0);
    assert_eq!(store.delete_by_sid(&s).await.unwrap(), 0);
    assert_eq!(store.load(&x).await.unwrap(), None);
    assert!(store.load(&kept).await.unwrap().is_some());
    assert_eq!(store.delete_by_sid(&sk).await.unwrap(), 1);
    assert_eq!(store.load(&kept).await.unwrap(), None);
    assert_eq!(store.delete_by_subject(&uk).await.unwrap(), 0);

    names.clean_up(store).await;
}

/// The rule that makes a store safe for several instances: of many `replace` calls with the same
/// expected version that run at once, exactly one wins, and the others get `VersionConflict`.
///
/// The calls run as tasks of the runtime that calls this function, so the store sees them
/// interleaved, or in parallel on a runtime with several threads.
///
/// # Panics
/// If the store breaks the rule.
pub async fn check_store_racing_replaces(store: Arc<dyn SessionStore>) {
    let names = Names::new("racing");
    let key = names.key("s");
    store
        .create(&key, new_session("start", LONG))
        .await
        .unwrap();

    let writers: Vec<_> = (0..WRITERS)
        .map(|n| {
            let store = Arc::clone(&store);
            let key = key.clone();
            tokio::spawn(async move {
                store
                    .replace(&key, 1, format!("writer {n}").into_bytes())
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut outcomes = Vec::new();
    for writer in writers {
        outcomes.push(writer.await.unwrap());
    }

    let winners = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, ReplaceOutcome::Replaced { version: 2 }))
        .count();
    let conflicts = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, ReplaceOutcome::VersionConflict))
        .count();
    assert_eq!((winners, conflicts), (1, WRITERS - 1), "{outcomes:?}");
    let loaded = store.load(&key).await.unwrap().unwrap();
    assert_eq!(loaded.version, 2);

    names.clean_up(store.as_ref()).await;
}
