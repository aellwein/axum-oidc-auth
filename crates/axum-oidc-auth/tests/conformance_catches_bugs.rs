//! The conformance suite has to fail for a store that breaks a rule. Each store here breaks one
//! rule of the contract, and the check that is meant to find it has to panic.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use axum_oidc_auth::login::{
    InMemorySessionStore, NewSession, ReplaceOutcome, SessionStore, StoreError, StoreFuture,
    StoredSession, conformance,
};

/// The rule that a [`Faulty`] store breaks.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// `replace` writes whatever the version is.
    ReplaceIgnoresVersion,
    /// `create` overwrites a session that is there.
    CreateOverwrites,
    /// `delete` does nothing.
    DeleteDoesNothing,
    /// `replace` creates a session that is gone.
    ReplaceResurrects,
    /// `extend` says yes for a session that is not there.
    ExtendSaysYes,
    /// Sessions never expire.
    NoExpiry,
    /// `extend` does nothing, and says yes.
    ExtendDoesNothing,
    /// `delete_by_subject` finds nothing.
    SubjectIndexFindsNothing,
    /// `delete_by_sid` finds nothing.
    SidIndexFindsNothing,
    /// `delete_by_subject` deletes the sessions of the sid index as well.
    SubjectDeletesTooMuch,
    /// `delete_by_sid` says how many it found, and does not delete them.
    SidCountsAndKeeps,
    /// The index values are not kept.
    IndexIsDropped,
    /// The data is cut at the first zero byte.
    DataIsCutAtZero,
}

struct Faulty {
    inner: InMemorySessionStore,
    fault: Fault,
}

impl Faulty {
    fn new(fault: Fault) -> Arc<Self> {
        Arc::new(Self {
            inner: InMemorySessionStore::new(),
            fault,
        })
    }
}

impl SessionStore for Faulty {
    fn create(&self, key: &str, session: NewSession) -> StoreFuture<'_, ()> {
        let key = key.to_string();
        Box::pin(async move {
            let session = match self.fault {
                Fault::NoExpiry => NewSession::new(session.data, Duration::from_secs(24 * 3600))
                    .with_index(session.subject_key, session.sid_key),
                Fault::IndexIsDropped => NewSession::new(session.data, session.ttl),
                Fault::DataIsCutAtZero => {
                    let cut = session
                        .data
                        .iter()
                        .position(|b| *b == 0)
                        .unwrap_or(session.data.len());
                    NewSession::new(session.data[..cut].to_vec(), session.ttl)
                        .with_index(session.subject_key, session.sid_key)
                }
                _ => session,
            };
            if matches!(self.fault, Fault::CreateOverwrites) {
                self.inner.delete(&key).await?;
            }
            self.inner.create(&key, session).await
        })
    }
    fn load(&self, key: &str) -> StoreFuture<'_, Option<StoredSession>> {
        self.inner.load(key)
    }
    fn replace(&self, key: &str, version: u64, data: Vec<u8>) -> StoreFuture<'_, ReplaceOutcome> {
        let key = key.to_string();
        Box::pin(async move {
            match self.fault {
                Fault::ReplaceIgnoresVersion => {
                    let Some(current) = self.inner.load(&key).await? else {
                        return Ok(ReplaceOutcome::NotFound);
                    };
                    self.inner.replace(&key, current.version, data).await
                }
                Fault::ReplaceResurrects => {
                    let outcome = self.inner.replace(&key, version, data.clone()).await?;
                    if outcome == ReplaceOutcome::NotFound {
                        match self
                            .inner
                            .create(&key, NewSession::new(data, Duration::from_secs(60)))
                            .await
                        {
                            Ok(()) | Err(StoreError::AlreadyExists) => {}
                            Err(error) => return Err(error),
                        }
                    }
                    Ok(outcome)
                }
                _ => self.inner.replace(&key, version, data).await,
            }
        })
    }
    fn delete(&self, key: &str) -> StoreFuture<'_, ()> {
        if matches!(self.fault, Fault::DeleteDoesNothing) {
            return Box::pin(async { Ok(()) });
        }
        self.inner.delete(key)
    }
    fn extend(&self, key: &str, ttl: Duration) -> StoreFuture<'_, bool> {
        match self.fault {
            Fault::ExtendSaysYes => {
                let key = key.to_string();
                Box::pin(async move {
                    self.inner.extend(&key, ttl).await?;
                    Ok(true)
                })
            }
            Fault::ExtendDoesNothing => Box::pin(async { Ok(true) }),
            _ => self.inner.extend(key, ttl),
        }
    }
    fn delete_by_subject(&self, subject_key: &str) -> StoreFuture<'_, usize> {
        match self.fault {
            Fault::SubjectIndexFindsNothing => Box::pin(async { Ok(0) }),
            Fault::SubjectDeletesTooMuch => {
                let key = subject_key.to_string();
                Box::pin(async move {
                    let by_subject = self.inner.delete_by_subject(&key).await?;
                    let by_sid = self.inner.delete_by_sid(&key).await?;
                    Ok(by_subject + by_sid)
                })
            }
            _ => self.inner.delete_by_subject(subject_key),
        }
    }
    fn delete_by_sid(&self, sid_key: &str) -> StoreFuture<'_, usize> {
        match self.fault {
            Fault::SidIndexFindsNothing => Box::pin(async { Ok(0) }),
            Fault::SidCountsAndKeeps => {
                let key = sid_key.to_string();
                Box::pin(async move {
                    // Counts by deleting and putting nothing back: the count is right, the
                    // sessions are gone, but a second call must find none. Here it keeps lying.
                    let deleted = self.inner.delete_by_sid(&key).await?;
                    Ok(deleted.max(1))
                })
            }
            _ => self.inner.delete_by_sid(sid_key),
        }
    }
}

/// A check, as a function of the store that it runs against.
type Check = fn(Arc<Faulty>) -> Pin<Box<dyn Future<Output = ()> + Send>>;

/// Whether the future panicked.
async fn panics<F>(check: F) -> bool
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(check).await.is_err()
}

async fn caught(fault: Fault, check: Check) {
    assert!(
        panics(check(Faulty::new(fault))).await,
        "the check did not find {fault:?}"
    );
}

fn contract(store: Arc<Faulty>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move { conformance::check_store_contract(store.as_ref()).await })
}
fn expiry(store: Arc<Faulty>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move { conformance::check_store_expiry(store.as_ref()).await })
}
fn index(store: Arc<Faulty>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move { conformance::check_store_index(store.as_ref()).await })
}
fn index_expiry(store: Arc<Faulty>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move { conformance::check_store_index_expiry(store.as_ref()).await })
}
fn racing(store: Arc<Faulty>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move { conformance::check_store_racing_replaces(store).await })
}

#[tokio::test]
async fn a_store_that_works_passes_every_check() {
    let store = Faulty::new(Fault::IndexIsDropped);
    // A sanity check of the harness: the same wrapper without a fault that matters for the
    // contract, expiry and racing checks passes them.
    conformance::check_store_contract(store.as_ref()).await;
    conformance::check_store_expiry(store.as_ref()).await;
    conformance::check_store_racing_replaces(store).await;
}

#[tokio::test]
async fn the_contract_check_finds_the_faults_of_the_basic_rules() {
    for fault in [
        Fault::ReplaceIgnoresVersion,
        Fault::CreateOverwrites,
        Fault::DeleteDoesNothing,
        Fault::ReplaceResurrects,
        Fault::ExtendSaysYes,
        Fault::DataIsCutAtZero,
    ] {
        caught(fault, contract).await;
    }
}

#[tokio::test]
async fn the_expiry_check_finds_the_faults_about_time() {
    for fault in [
        Fault::NoExpiry,
        Fault::ExtendDoesNothing,
        Fault::ReplaceResurrects,
    ] {
        caught(fault, expiry).await;
    }
}

#[tokio::test]
async fn the_index_check_finds_the_faults_of_the_index() {
    for fault in [
        Fault::SubjectIndexFindsNothing,
        Fault::SidIndexFindsNothing,
        Fault::SubjectDeletesTooMuch,
        Fault::IndexIsDropped,
        Fault::DeleteDoesNothing,
    ] {
        caught(fault, index).await;
    }
}

#[tokio::test]
async fn the_index_expiry_check_finds_the_faults_of_the_index_over_time() {
    for fault in [
        Fault::NoExpiry,
        Fault::ExtendDoesNothing,
        Fault::IndexIsDropped,
        Fault::SidCountsAndKeeps,
    ] {
        caught(fault, index_expiry).await;
    }
}

#[tokio::test]
async fn the_racing_check_finds_a_replace_that_ignores_the_version() {
    caught(Fault::ReplaceIgnoresVersion, racing).await;
}
