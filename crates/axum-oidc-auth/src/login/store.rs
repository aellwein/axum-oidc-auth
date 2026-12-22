//! Storage for server-side sessions. The documentation is on [`SessionStore`], which is public.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// The future that the methods of [`SessionStore`] return.
///
/// It is boxed so that a store can be used as `Arc<dyn SessionStore>`.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

/// Why a store could not do what it was asked to do.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// [`create`](SessionStore::create) found a live session under the key.
    #[error("a session with this key exists already")]
    AlreadyExists,
    /// The backend failed, for example because a database could not be reached.
    #[error("the session store failed: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl StoreError {
    /// Wraps the error of a backend.
    pub fn backend(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Backend(error.into())
    }
}

/// A session that is to be stored for the first time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NewSession {
    /// The encrypted record. The store keeps it as it is.
    pub data: Vec<u8>,
    /// How long the session lives, counted from now.
    pub ttl: Duration,
    /// The index value of the subject of the session, if it has one. See
    /// [`with_index`](Self::with_index).
    pub subject_key: Option<String>,
    /// The index value of the `sid` of the session at the provider, if it has one. See
    /// [`with_index`](Self::with_index).
    pub sid_key: Option<String>,
}

impl NewSession {
    /// Creates a new session with its data and its lifetime.
    #[must_use]
    pub fn new(data: Vec<u8>, ttl: Duration) -> Self {
        Self {
            data,
            ttl,
            subject_key: None,
            sid_key: None,
        }
    }

    /// Sets the index values of the session, by which a store finds it for
    /// [`delete_by_subject`](SessionStore::delete_by_subject) and
    /// [`delete_by_sid`](SessionStore::delete_by_sid).
    ///
    /// Both are opaque strings. They are not the `sub` and the `sid` themselves, but values
    /// derived from them, so the store does not learn who the user is.
    #[must_use]
    pub fn with_index(mut self, subject_key: Option<String>, sid_key: Option<String>) -> Self {
        self.subject_key = subject_key;
        self.sid_key = sid_key;
        self
    }
}

/// A session as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredSession {
    /// The record, as it was stored.
    pub data: Vec<u8>,
    /// The version of the record. A new session has version 1, and every
    /// [`replace`](SessionStore::replace) raises it by one.
    pub version: u64,
}

impl StoredSession {
    /// Creates a stored session with its data and its version.
    #[must_use]
    pub fn new(data: Vec<u8>, version: u64) -> Self {
        Self { data, version }
    }
}

/// What [`replace`](SessionStore::replace) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplaceOutcome {
    /// The data was replaced. This is the new version.
    Replaced {
        /// The version of the record after the replacement.
        version: u64,
    },
    /// The stored version is not the expected one, so somebody else changed the session. The
    /// caller loads it again.
    VersionConflict,
    /// There is no such session, because it never existed, was deleted or has expired.
    NotFound,
}

/// Where the login layer keeps server-side sessions.
///
/// The login layer can keep a session in a store instead of in the cookie. The cookie then holds
/// only an unguessable identifier, and the store holds what belongs to the session. The store is
/// deliberately simple: it keeps opaque bytes under a key, with an expiry and a version. The layer
/// encrypts the bytes before it hands them over, so a store never sees a token, and the keys are
/// hashes of the identifier in the cookie. A store that is leaked or read by someone else gives
/// away neither tokens nor usable cookies.
///
/// [`InMemorySessionStore`] is the store that comes with the crate. It suits a single instance:
/// it forgets everything on a restart, and instances do not share it. For several instances, or
/// sessions that survive a restart, implement this trait on top of a shared database.
///
/// # Writing a store
///
/// With the cargo feature `store-conformance`, the module `conformance` has checks that every
/// store has to pass. Run them from the tests of your store.
///
/// * [`replace`](Self::replace) must be atomic: it writes only if the stored version is the
///   expected one. This is what lets several requests, and several instances, refresh the same
///   session without overwriting each other.
/// * A session that is gone, deleted or expired must stay gone. `replace` and
///   [`extend`](Self::extend) never bring it back.
/// * Expiry is the store's job. A session past its expiry is not returned by
///   [`load`](Self::load), and it does not stop a [`create`](Self::create) under its key.
/// * The keys are opaque strings that the layer derives from the session identifier. The data is
///   opaque bytes.
/// * The index values of a session ([`NewSession::with_index`]) are fixed when it is created. A
///   store keeps them with the session, and finds the sessions by them in
///   [`delete_by_subject`](Self::delete_by_subject) and
///   [`delete_by_sid`](Self::delete_by_sid). A shared store needs an index for this, for example a
///   set per value.
pub trait SessionStore: Send + Sync + 'static {
    /// Stores a new session under `key`, with version 1.
    ///
    /// # Errors
    /// [`StoreError::AlreadyExists`] if a live session has this key. An expired session does not
    /// count.
    fn create(&self, key: &str, session: NewSession) -> StoreFuture<'_, ()>;

    /// Returns the session under `key`, or `None` if there is none or it has expired.
    fn load(&self, key: &str) -> StoreFuture<'_, Option<StoredSession>>;

    /// Replaces the data of the session under `key` if its version is `expected_version`.
    ///
    /// The expiry stays as it is, and the version goes up by one. The check and the write are one
    /// atomic step. A session that is gone is never created by this call.
    fn replace(
        &self,
        key: &str,
        expected_version: u64,
        data: Vec<u8>,
    ) -> StoreFuture<'_, ReplaceOutcome>;

    /// Deletes the session under `key`. Deleting a session that is not there is not an error.
    fn delete(&self, key: &str) -> StoreFuture<'_, ()>;

    /// Sets the expiry of the session under `key` to `ttl` from now.
    ///
    /// Returns `false`, and changes nothing, if the session is gone or has expired.
    fn extend(&self, key: &str, ttl: Duration) -> StoreFuture<'_, bool>;

    /// Deletes every live session that was created with this `subject_key`, and returns how many
    /// there were. This is how a back-channel logout ends all the sessions of a user.
    ///
    /// A key that no session has is not an error, and the answer is 0. Expired sessions do not
    /// count.
    fn delete_by_subject(&self, subject_key: &str) -> StoreFuture<'_, usize>;

    /// Deletes every live session that was created with this `sid_key`, and returns how many
    /// there were. This is how a back-channel logout ends one session of a user at the provider.
    ///
    /// A key that no session has is not an error, and the answer is 0. Expired sessions do not
    /// count.
    fn delete_by_sid(&self, sid_key: &str) -> StoreFuture<'_, usize>;
}

/// The default number of sessions that [`InMemorySessionStore`] holds.
const DEFAULT_CAPACITY: usize = 10_000;

/// After this many inserts the store sweeps out the sessions that have expired.
const SWEEP_EVERY: usize = 256;

struct Entry {
    data: Vec<u8>,
    version: u64,
    expires_at: Instant,
    subject_key: Option<String>,
    sid_key: Option<String>,
}

impl Entry {
    fn is_live(&self, now: Instant) -> bool {
        self.expires_at > now
    }
}

#[derive(Default)]
struct Storage {
    sessions: HashMap<String, Entry>,
    inserts_since_sweep: usize,
}

impl Storage {
    fn sweep(&mut self, now: Instant) {
        self.sessions.retain(|_, entry| entry.is_live(now));
        self.inserts_since_sweep = 0;
    }

    /// Removes the live entries for which `matches` is true, and the expired ones with them.
    /// Returns how many live entries went.
    fn delete_where(&mut self, now: Instant, matches: impl Fn(&Entry) -> bool) -> usize {
        let mut deleted = 0_usize;
        self.sessions.retain(|_, entry| {
            if !entry.is_live(now) {
                return false;
            }
            if matches(entry) {
                deleted = deleted.saturating_add(1);
                return false;
            }
            true
        });
        deleted
    }

    /// The live entry for `key`. An expired entry is dropped on the way.
    fn live(&mut self, key: &str, now: Instant) -> Option<&mut Entry> {
        if self
            .sessions
            .get(key)
            .is_some_and(|entry| !entry.is_live(now))
        {
            self.sessions.remove(key);
        }
        self.sessions.get_mut(key)
    }
}

/// A [`SessionStore`] that keeps the sessions in memory.
///
/// This is the store for a single instance. Everything is gone when the process ends, so users
/// log in again after a restart, and several instances do not share their sessions, so with more
/// than one instance users are logged out at random. Use a shared store for those cases.
///
/// The store holds a limited number of sessions, 10,000 by default. When it is full, the sessions
/// that have expired are dropped first, then the one that expires next. Expired sessions are also
/// swept out after every 256 inserts. There is no background task, so the store works with any
/// runtime.
///
/// # Example
///
/// ```
/// use std::sync::Arc;
/// use axum_oidc_auth::login::{InMemorySessionStore, SessionStore};
///
/// let store: Arc<dyn SessionStore> = Arc::new(InMemorySessionStore::new());
/// # let _ = store;
/// ```
pub struct InMemorySessionStore {
    storage: Mutex<Storage>,
    capacity: usize,
}

impl std::fmt::Debug for InMemorySessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The sessions are not shown, they hold encrypted tokens.
        f.debug_struct("InMemorySessionStore")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl Default for InMemorySessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemorySessionStore {
    /// Creates a store for up to 10,000 sessions.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    /// Creates a store for up to `capacity` sessions. A capacity of 0 is raised to 1.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            storage: Mutex::new(Storage::default()),
            capacity: capacity.max(1),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Storage> {
        // A panic in another request must not make every session unusable. The data is plain
        // bytes and numbers, so it is consistent after a panic.
        self.storage.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SessionStore for InMemorySessionStore {
    fn create(&self, key: &str, session: NewSession) -> StoreFuture<'_, ()> {
        let key = key.to_owned();
        Box::pin(async move {
            let now = Instant::now();
            let mut storage = self.lock();
            if storage.live(&key, now).is_some() {
                return Err(StoreError::AlreadyExists);
            }
            if storage.sessions.len() >= self.capacity {
                storage.sweep(now);
            }
            while storage.sessions.len() >= self.capacity {
                // Still full of live sessions: the one that would end first goes.
                let Some(soonest) = storage
                    .sessions
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(key, _)| key.clone())
                else {
                    break;
                };
                storage.sessions.remove(&soonest);
            }
            storage.sessions.insert(
                key,
                Entry {
                    data: session.data,
                    version: 1,
                    expires_at: crate::clock::deadline(now, session.ttl),
                    subject_key: session.subject_key,
                    sid_key: session.sid_key,
                },
            );
            storage.inserts_since_sweep = storage.inserts_since_sweep.saturating_add(1);
            if storage.inserts_since_sweep >= SWEEP_EVERY {
                storage.sweep(now);
            }
            Ok(())
        })
    }

    fn load(&self, key: &str) -> StoreFuture<'_, Option<StoredSession>> {
        let key = key.to_owned();
        Box::pin(async move {
            let now = Instant::now();
            Ok(self
                .lock()
                .live(&key, now)
                .map(|entry| StoredSession::new(entry.data.clone(), entry.version)))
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
            let now = Instant::now();
            let mut storage = self.lock();
            let Some(entry) = storage.live(&key, now) else {
                return Ok(ReplaceOutcome::NotFound);
            };
            if entry.version != expected_version {
                return Ok(ReplaceOutcome::VersionConflict);
            }
            entry.data = data;
            entry.version = entry.version.saturating_add(1);
            Ok(ReplaceOutcome::Replaced {
                version: entry.version,
            })
        })
    }

    fn delete(&self, key: &str) -> StoreFuture<'_, ()> {
        let key = key.to_owned();
        Box::pin(async move {
            self.lock().sessions.remove(&key);
            Ok(())
        })
    }

    fn extend(&self, key: &str, ttl: Duration) -> StoreFuture<'_, bool> {
        let key = key.to_owned();
        Box::pin(async move {
            let now = Instant::now();
            Ok(self.lock().live(&key, now).is_some_and(|entry| {
                entry.expires_at = crate::clock::deadline(now, ttl);
                true
            }))
        })
    }

    fn delete_by_subject(&self, subject_key: &str) -> StoreFuture<'_, usize> {
        let subject_key = subject_key.to_owned();
        Box::pin(async move {
            Ok(self.lock().delete_where(Instant::now(), |entry| {
                entry.subject_key.as_deref() == Some(subject_key.as_str())
            }))
        })
    }

    fn delete_by_sid(&self, sid_key: &str) -> StoreFuture<'_, usize> {
        let sid_key = sid_key.to_owned();
        Box::pin(async move {
            Ok(self.lock().delete_where(Instant::now(), |entry| {
                entry.sid_key.as_deref() == Some(sid_key.as_str())
            }))
        })
    }
}
