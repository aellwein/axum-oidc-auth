//! Refreshing the access token of a stored session.
//!
//! A session whose access token is about to expire, and that has a refresh token, gets a new
//! access token from the token endpoint before its handler runs. The refresh runs under a lock per
//! session, so the requests of one process that arrive together cause one refresh. Other processes
//! that share the store are kept apart by the version check of the store: one write wins, and the
//! others take what it wrote.
//!
//! What the token endpoint answers decides what happens to the session:
//!
//! * a new set of tokens replaces the old one,
//! * a refusal ends the session, because the refresh token does not work any more, and
//! * a failure that may pass (the provider is down, a time-out) keeps the session. The request is
//!   served, and the handler learns about the failure from
//!   [`Session::access_token`](super::Session::access_token). The next refresh waits a few
//!   seconds, so an outage does not turn into a stream of requests to the provider.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError, Weak},
    time::{Duration, Instant},
};

use http::HeaderMap;
use serde::{Serialize, de::DeserializeOwned};

use crate::{error::OidcError, validation::validate_and_cache_token};

use super::{
    config::LoginConfig,
    flow::{Shared, TokenResponse, check_authorized_party, discover, request_tokens, unix_now},
    session::{RefreshFailure, Session},
    store::{ReplaceOutcome, SessionStore, StoredSession},
    stored::{self, SessionRecord, Tokens},
    token_endpoint::TokenEndpointError,
    userinfo::{self, UserinfoError},
};

/// How long the layer waits after a failed refresh before it asks the provider again.
const RETRY_DELAY: Duration = Duration::from_secs(5);

/// The locks and the failures of the refreshes of one layer.
#[derive(Default)]
pub(super) struct Refresher {
    locks: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    failures: Mutex<HashMap<String, (Instant, RefreshFailure)>>,
}

impl Refresher {
    /// The lock of the session with this store key. A lock that nobody holds any more is dropped
    /// when the next one is made, so the map does not grow.
    fn lock_for(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
            return lock;
        }
        locks.retain(|_, lock| lock.strong_count() > 0);
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key.to_string(), Arc::downgrade(&lock));
        lock
    }

    /// The failure of a refresh of this session that is recent enough that the provider is not
    /// asked again yet.
    fn recent_failure(&self, key: &str) -> Option<RefreshFailure> {
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        failures
            .get(key)
            .filter(|(at, _)| at.elapsed() < RETRY_DELAY)
            .map(|(_, failure)| *failure)
    }

    fn failed(&self, key: &str, failure: RefreshFailure) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        failures.retain(|_, (at, _)| at.elapsed() < RETRY_DELAY);
        failures.insert(key.to_string(), (Instant::now(), failure));
    }

    fn forget(&self, key: &str) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        failures.remove(key);
    }
}

/// Why a refresh did not give a new set of tokens.
enum GrantError {
    /// The provider refused the refresh token, or sent an answer that must not be trusted. The
    /// session ends.
    Refused(String),
    /// It did not work, but it may the next time. The session stays.
    Failed(RefreshFailure, String),
}

/// A session as it is after the load, and what happened to it on the way.
struct Loaded {
    key: String,
    stored: StoredSession,
    record: SessionRecord,
    /// The last refresh failed for a reason that may pass.
    failure: Option<RefreshFailure>,
    /// The record was written just now, so it need not be written again.
    fresh: bool,
}

impl Loaded {
    fn unchanged(key: &str, stored: StoredSession, record: SessionRecord) -> Self {
        Self {
            key: key.to_string(),
            stored,
            record,
            failure: None,
            fresh: false,
        }
    }
}

/// Whether the access token of this record is due for a refresh: there is a refresh token, and
/// the access token ends within the leeway.
fn needs_refresh(record: &SessionRecord, now: u64, config: &LoginConfig) -> bool {
    record.tokens.as_ref().is_some_and(|tokens| {
        tokens.refresh_token.is_some()
            && tokens.access_expires_at.is_some_and(|expires_at| {
                expires_at <= now.saturating_add(config.refresh_leeway.as_secs())
            })
    })
}

/// Reads the session of a request from the store, and refreshes its tokens first if they are due.
pub(super) async fn load<T>(
    shared: &Shared,
    store: &dyn SessionStore,
    headers: &HeaderMap,
) -> Option<Session<T>>
where
    T: DeserializeOwned + Serialize + Send,
{
    let config = &shared.config;
    let (key, stored, record) = stored::load_record(config, store, headers).await?;
    let loaded = if needs_refresh(&record, unix_now(), config) {
        refresh::<T>(shared, store, &key).await?
    } else {
        Loaded::unchanged(&key, stored, record)
    };
    stored::into_session(
        config,
        store,
        &loaded.key,
        &loaded.stored,
        loaded.record,
        !loaded.fresh,
        loaded.failure,
    )
    .await
}

/// Refreshes the tokens of the session under `key`, once for all the requests that wait for it.
async fn refresh<T>(shared: &Shared, store: &dyn SessionStore, key: &str) -> Option<Loaded>
where
    T: DeserializeOwned + Serialize + Send,
{
    let config = &shared.config;
    let lock = shared.refresher.lock_for(key);
    let _guard = lock.lock().await;

    // Another request, or another instance, may have refreshed while this one waited, or the
    // session may be gone.
    let (stored, record) = stored::reload(config, store, key).await?;
    if !needs_refresh(&record, unix_now(), config) {
        return Some(Loaded::unchanged(key, stored, record));
    }
    if let Some(failure) = shared.refresher.recent_failure(key) {
        return Some(Loaded {
            failure: Some(failure),
            ..Loaded::unchanged(key, stored, record)
        });
    }

    match grant::<T>(shared, &record).await {
        Ok(next) => store_refreshed(shared, store, key, stored, next).await,
        Err(GrantError::Refused(reason)) => {
            tracing::warn!(%reason, "the provider refused to refresh a session, which ends it");
            shared.refresher.forget(key);
            // A refusal can come from a refresh token that another instance has rotated since.
            // Then the stored session has changed, and it is the one to use.
            match stored::reload(config, store, key).await {
                Some((now_stored, now_record)) if now_stored.version != stored.version => {
                    Some(Loaded::unchanged(key, now_stored, now_record))
                }
                Some(_) => {
                    let _ = store.delete(key).await;
                    None
                }
                None => None,
            }
        }
        Err(GrantError::Failed(failure, reason)) => {
            tracing::warn!(%reason, "the access token of a session could not be refreshed");
            shared.refresher.failed(key, failure);
            Some(Loaded {
                failure: Some(failure),
                ..Loaded::unchanged(key, stored, record)
            })
        }
    }
}

/// Writes the refreshed record, unless somebody else changed the session in the meantime.
async fn store_refreshed(
    shared: &Shared,
    store: &dyn SessionStore,
    key: &str,
    stored: StoredSession,
    next: SessionRecord,
) -> Option<Loaded> {
    let config = &shared.config;
    let data = match stored::seal_record(config, key, &next) {
        Ok(data) => data,
        Err(reason) => {
            tracing::warn!(%reason, "a refreshed session could not be sealed");
            let failure = RefreshFailure::ProviderError { status: None };
            shared.refresher.failed(key, failure);
            let record = stored::open_record(config, key, &stored.data)?;
            return Some(Loaded {
                failure: Some(failure),
                ..Loaded::unchanged(key, stored, record)
            });
        }
    };
    match store.replace(key, stored.version, data.clone()).await {
        Ok(ReplaceOutcome::Replaced { version }) => {
            shared.refresher.forget(key);
            Some(Loaded {
                key: key.to_string(),
                stored: StoredSession::new(data, version),
                record: next,
                failure: None,
                fresh: true,
            })
        }
        // Another instance refreshed first. Its tokens are as good as ours, and the refresh token
        // it used may have been rotated, so ours must not be written over them.
        Ok(ReplaceOutcome::VersionConflict) => {
            let (now_stored, now_record) = stored::reload(config, store, key).await?;
            Some(Loaded::unchanged(key, now_stored, now_record))
        }
        // The session was ended while the provider was asked.
        Ok(ReplaceOutcome::NotFound) => None,
        // The store failed. This request can use the new tokens, but they are not kept, and the
        // next refresh may find the refresh token rotated.
        Err(error) => {
            tracing::warn!(%error, "a refreshed session could not be stored");
            Some(Loaded {
                key: key.to_string(),
                stored,
                record: next,
                failure: None,
                fresh: true,
            })
        }
    }
}

/// Asks the token endpoint for new tokens and builds the record that follows from the answer.
async fn grant<T>(shared: &Shared, record: &SessionRecord) -> Result<SessionRecord, GrantError>
where
    T: DeserializeOwned + Serialize,
{
    let config = &shared.config;
    let Some(old) = record.tokens.as_ref() else {
        return Err(GrantError::Refused("the session has no tokens".into()));
    };
    let Some(refresh_token) = old.refresh_token.as_deref() else {
        return Err(GrantError::Refused(
            "the session has no refresh token".into(),
        ));
    };
    let other = |reason: &str| {
        GrantError::Failed(
            RefreshFailure::ProviderError { status: None },
            reason.into(),
        )
    };

    let doc = discover(shared)
        .await
        .map_err(|reason| GrantError::Failed(RefreshFailure::Network, reason))?;
    let token_endpoint = doc
        .token_endpoint
        .as_deref()
        .ok_or_else(|| other("the provider does not announce a token endpoint"))?;

    let form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    let response = request_tokens(config, token_endpoint, form)
        .await
        .map_err(classify)?;
    let TokenResponse {
        id_token,
        access_token,
        refresh_token: rotated,
        expires_in,
        refresh_expires_in,
        scope,
    } = response;
    let Some(access_token) = access_token else {
        return Err(other("the answer has no access token"));
    };

    let mut claims = record.claims.clone();
    let mut id_token_hint = record.id_token_hint.clone();
    if let Some(id_token) = id_token {
        let issuer = crate::validation::resolve_expected_issuer(config, &doc)
            .map_err(|e| other(&e.to_string()))?;
        let audience = [config.client_id.clone()];
        let validated: serde_json::Value = validate_and_cache_token(
            &shared.cache,
            &id_token,
            &doc.jwks_uri,
            Some(&issuer),
            Some(&audience),
            config,
        )
        .await
        .map_err(|e| match e {
            // The token is not acceptable. Whatever the provider sent with it cannot be trusted.
            OidcError::InvalidToken(_) | OidcError::ValidationError(_) | OidcError::MissingKid => {
                GrantError::Refused(format!("the ID token was refused: {e}"))
            }
            // The keys could not be fetched, or the layer is not set up right. That may pass.
            _ => other(&e.to_string()),
        })?;

        // OpenID Connect Core, section 12.2: the ID token of a refresh is for the same subject.
        let subject = validated.get("sub").and_then(serde_json::Value::as_str);
        if subject.is_none() || subject != record.subject.as_deref() {
            return Err(GrantError::Refused(
                "the ID token of the refresh is for another subject".into(),
            ));
        }
        check_authorized_party(&validated, &config.client_id).map_err(GrantError::Refused)?;
        jsonwebtoken::decode_header(&id_token)
            .map_err(|e| format!("the ID token header: {e}"))
            .and_then(|header| {
                stored::check_access_token_hash(&validated, header.alg, &access_token)
            })
            .map_err(GrantError::Refused)?;

        // The claims are replaced if they have the shape of the application. If they do not, the
        // session keeps the ones it has, and the new tokens.
        if let Ok(value) =
            serde_json::from_value::<T>(validated).and_then(|c| serde_json::to_value(c))
        {
            claims = value;
        }
        if config.store_id_token_hint {
            id_token_hint = Some(id_token);
        }
    }

    if config.userinfo
        && let (Some(endpoint), Some(subject)) =
            (doc.userinfo_endpoint.as_deref(), record.subject.as_deref())
    {
        match userinfo::fetch(endpoint, &access_token, subject).await {
            Ok(info) => {
                let mut merged = claims.clone();
                userinfo::merge(&mut merged, info);
                // Claims that do not have the shape of the application are not used.
                if let Ok(value) =
                    serde_json::from_value::<T>(merged).and_then(|c| serde_json::to_value(c))
                {
                    claims = value;
                }
            }
            Err(UserinfoError::Refused(reason)) => return Err(GrantError::Refused(reason)),
            // The tokens are new, and the claims are the ones from before.
            Err(UserinfoError::Failed(reason)) => {
                tracing::warn!(%reason, "the claims of a session could not be renewed");
            }
        }
    }

    let now = unix_now();
    let mut ends_at = record.ends_at;
    // 0 is how Keycloak says that an offline token has no end.
    if let Some(seconds) = refresh_expires_in.filter(|seconds| *seconds > 0) {
        ends_at = ends_at.min(now.saturating_add(seconds));
    }
    Ok(record.renewed(
        claims,
        id_token_hint,
        ends_at,
        Tokens {
            access_token,
            access_expires_at: expires_in.map(|seconds| now.saturating_add(seconds)),
            refresh_token: rotated.or_else(|| old.refresh_token.clone()),
            scope: scope.or_else(|| old.scope.clone()),
        },
    ))
}

/// Decides whether an error of the token endpoint ends the session or may pass.
///
/// The refresh token is refused if the provider says `invalid_grant`, and for any other error
/// code that does not blame the client or the provider: Keycloak and Rauthy answer with others for
/// a refresh token that is revoked or has expired. A `5xx`, `server_error`, a rate limit and the
/// codes that blame the client (the client configuration is wrong, which is no fault of the
/// session) leave the session as it is.
fn classify(error: TokenEndpointError) -> GrantError {
    let reason = error.to_string();
    match error {
        TokenEndpointError::Timeout => GrantError::Failed(RefreshFailure::Timeout, reason),
        TokenEndpointError::Transport(_) => GrantError::Failed(RefreshFailure::Network, reason),
        TokenEndpointError::InsecureUrl(_) | TokenEndpointError::Malformed(_) => {
            GrantError::Failed(RefreshFailure::ProviderError { status: None }, reason)
        }
        TokenEndpointError::Status { status, error } => {
            let transient = status >= 500
                || status == 429
                || matches!(
                    error.as_deref(),
                    Some(
                        "server_error"
                            | "temporarily_unavailable"
                            | "invalid_client"
                            | "invalid_request"
                            | "unauthorized_client"
                            | "unsupported_grant_type"
                            | "invalid_scope"
                    )
                );
            // An answer without an error code is a refusal only if it is a plain 400, which is
            // what the standard says for `invalid_grant`.
            let refused = !transient && (error.is_some() || status == 400);
            if refused {
                GrantError::Refused(reason)
            } else {
                GrantError::Failed(
                    RefreshFailure::ProviderError {
                        status: Some(status),
                    },
                    reason,
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(status: u16, error: Option<&str>) -> TokenEndpointError {
        TokenEndpointError::Status {
            status,
            error: error.map(str::to_string),
        }
    }

    fn refused(error: TokenEndpointError) -> bool {
        matches!(classify(error), GrantError::Refused(_))
    }

    #[test]
    fn invalid_grant_and_unknown_codes_are_refusals() {
        assert!(refused(status(400, Some("invalid_grant"))));
        // Keycloak and Rauthy do not always say invalid_grant.
        assert!(refused(status(400, Some("invalid_token"))));
        assert!(refused(status(401, Some("session_not_active"))));
        assert!(refused(status(400, None)));
    }

    #[test]
    fn failures_that_may_pass_are_not_refusals() {
        assert!(!refused(status(503, None)));
        assert!(!refused(status(500, Some("invalid_grant"))));
        assert!(!refused(status(400, Some("server_error"))));
        assert!(!refused(status(400, Some("temporarily_unavailable"))));
        assert!(!refused(status(429, None)));
        assert!(!refused(status(401, None)));
        assert!(!refused(TokenEndpointError::Timeout));
        assert!(!refused(TokenEndpointError::Transport("down".into())));
        assert!(!refused(TokenEndpointError::Malformed("not json".into())));
    }

    #[test]
    fn codes_that_blame_the_client_leave_the_session() {
        for code in [
            "invalid_client",
            "invalid_request",
            "unauthorized_client",
            "unsupported_grant_type",
            "invalid_scope",
        ] {
            assert!(!refused(status(400, Some(code))), "{code}");
        }
    }

    #[test]
    fn the_failure_names_what_went_wrong() {
        let failure = |error| match classify(error) {
            GrantError::Failed(failure, _) => failure,
            GrantError::Refused(_) => panic!("refused"),
        };
        assert_eq!(
            failure(TokenEndpointError::Timeout),
            RefreshFailure::Timeout
        );
        assert_eq!(
            failure(TokenEndpointError::Transport("x".into())),
            RefreshFailure::Network
        );
        assert_eq!(
            failure(status(503, None)),
            RefreshFailure::ProviderError { status: Some(503) }
        );
    }

    #[test]
    fn a_failure_is_remembered_for_a_short_time_only() {
        let refresher = Refresher::default();
        assert!(refresher.recent_failure("k").is_none());
        refresher.failed("k", RefreshFailure::Timeout);
        assert_eq!(refresher.recent_failure("k"), Some(RefreshFailure::Timeout));
        assert!(refresher.recent_failure("other").is_none());
        refresher.forget("k");
        assert!(refresher.recent_failure("k").is_none());
    }

    #[tokio::test]
    async fn locks_are_shared_while_held_and_dropped_afterwards() {
        let refresher = Refresher::default();
        let first = refresher.lock_for("k");
        let second = refresher.lock_for("k");
        assert!(Arc::ptr_eq(&first, &second));
        drop((first, second));
        // A new lock for another key prunes the one nobody holds.
        let _other = refresher.lock_for("other");
        assert_eq!(refresher.locks.lock().unwrap().len(), 1);
    }
}
