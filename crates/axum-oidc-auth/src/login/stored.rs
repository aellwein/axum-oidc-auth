//! Sessions that are kept in a [`SessionStore`](super::SessionStore).
//!
//! The cookie holds a random identifier. The store holds a record, encrypted with the key of the
//! layer. The key under which the record is stored is a hash of the identifier, so what a store
//! holds neither gives away the tokens nor a cookie that can be used.

use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::HeaderMap;
use jsonwebtoken::Algorithm;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::{
    config::LoginConfig,
    cookie::get_cookie,
    crypto::{random_token, secrets_match},
    flow::unix_now,
    session::{RefreshFailure, Session, SessionTokens},
    store::{NewSession, SessionStore, StoredSession},
};

/// The version of the record format.
const RECORD_VERSION: u8 = 1;

/// The length of a session identifier in bytes, before it is encoded for the cookie.
const SESSION_ID_BYTES: usize = 32;

/// The longest cookie value that is looked up. A real identifier is 43 characters long.
const MAX_SESSION_ID_LEN: usize = 128;

/// What is stored for a session, before it is encrypted.
#[derive(Serialize, Deserialize)]
pub(super) struct SessionRecord {
    #[serde(rename = "v")]
    version: u8,
    /// The claims of the ID token, as the type of the application serialized them.
    #[serde(rename = "c")]
    pub claims: serde_json::Value,
    /// The `sub` of the ID token. The type of the claims of the application need not have it, and
    /// a refreshed ID token must be for the same subject.
    #[serde(rename = "u", default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "h", default, skip_serializing_if = "Option::is_none")]
    pub id_token_hint: Option<String>,
    #[serde(rename = "s")]
    pub created_at: u64,
    #[serde(rename = "l")]
    pub last_seen: u64,
    /// The absolute end of the session, in seconds since the Unix epoch.
    #[serde(rename = "e")]
    pub ends_at: u64,
    #[serde(rename = "t", default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<Tokens>,
}

/// The tokens of a session.
#[derive(Serialize, Deserialize)]
pub(super) struct Tokens {
    #[serde(rename = "a")]
    pub access_token: String,
    #[serde(rename = "x", default, skip_serializing_if = "Option::is_none")]
    pub access_expires_at: Option<u64>,
    #[serde(rename = "r", default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(rename = "o", default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("access_token", &"***")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "***"))
            .field("scope", &self.scope)
            .finish()
    }
}

impl std::fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The claims and the ID token hint are personal data, so they are not shown.
        f.debug_struct("SessionRecord")
            .field("created_at", &self.created_at)
            .field("last_seen", &self.last_seen)
            .field("ends_at", &self.ends_at)
            .field("tokens", &self.tokens)
            .finish_non_exhaustive()
    }
}

impl SessionRecord {
    /// A record for a session that starts now.
    pub fn new(
        claims: serde_json::Value,
        subject: Option<String>,
        id_token_hint: Option<String>,
        ends_at: u64,
        tokens: Option<Tokens>,
    ) -> Self {
        let now = unix_now();
        Self {
            version: RECORD_VERSION,
            claims,
            subject,
            id_token_hint,
            created_at: now,
            last_seen: now,
            ends_at,
            tokens,
        }
    }
}

impl SessionRecord {
    /// The record after a refresh: what the session is stays, and what the provider renewed
    /// changes. The session keeps its subject and its start.
    pub fn renewed(
        &self,
        claims: serde_json::Value,
        id_token_hint: Option<String>,
        ends_at: u64,
        tokens: Tokens,
    ) -> Self {
        Self {
            version: RECORD_VERSION,
            claims,
            subject: self.subject.clone(),
            id_token_hint,
            created_at: self.created_at,
            last_seen: unix_now(),
            ends_at,
            tokens: Some(tokens),
        }
    }
}

/// The key under which the record of the session with this identifier is stored.
pub(super) fn store_key(session_id: &str) -> String {
    use std::fmt::Write as _;
    Sha256::digest(session_id.as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The purpose a record is encrypted for. It names the store key, so a record cannot be moved to
/// another key, and it cannot be mistaken for a cookie.
fn record_purpose(key: &str) -> String {
    format!("session-record:{key}")
}

pub(super) fn seal_record(
    config: &LoginConfig,
    key: &str,
    record: &SessionRecord,
) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(record).map_err(|e| format!("session: {e}"))?;
    config
        .key
        .seal(&record_purpose(key), &json)
        .map(String::into_bytes)
}

pub(super) fn open_record(config: &LoginConfig, key: &str, data: &[u8]) -> Option<SessionRecord> {
    let sealed = std::str::from_utf8(data).ok()?;
    let json = config.key.open(&record_purpose(key), sealed)?;
    let record: SessionRecord = serde_json::from_slice(&json).ok()?;
    (record.version == RECORD_VERSION).then_some(record)
}

/// The identifier in the session cookie of the request, if there is a plausible one.
fn session_id<'a>(config: &LoginConfig, headers: &'a HeaderMap) -> Option<&'a str> {
    get_cookie(headers, &config.session_cookie_name())
        .filter(|id| !id.is_empty() && id.len() <= MAX_SESSION_ID_LEN)
}

/// The purpose of the index value of a subject.
const SUBJECT_INDEX: &str = "bcl-sub";

/// The purpose of the index value of a `sid`.
const SID_INDEX: &str = "bcl-sid";

/// The value under which the store finds the sessions of this subject.
pub(super) fn subject_index(config: &LoginConfig, subject: &str) -> String {
    config.key.index_value(SUBJECT_INDEX, subject)
}

/// The value under which the store finds the session with this `sid`.
pub(super) fn sid_index(config: &LoginConfig, sid: &str) -> String {
    config.key.index_value(SID_INDEX, sid)
}

/// Creates a session and returns its identifier, which goes into the cookie. `sid` is the
/// session ID of the ID token, if it has one, by which a back-channel logout finds the session.
pub(super) async fn create(
    config: &LoginConfig,
    store: &dyn SessionStore,
    record: &SessionRecord,
    sid: Option<&str>,
) -> Result<String, String> {
    let id = random_token(SESSION_ID_BYTES)?;
    let key = store_key(&id);
    let data = seal_record(config, &key, record)?;
    let ttl = Duration::from_secs(record.ends_at.saturating_sub(unix_now()));
    let session = NewSession::new(data, ttl).with_index(
        record
            .subject
            .as_deref()
            .map(|subject| subject_index(config, subject)),
        sid.map(|sid| sid_index(config, sid)),
    );
    store
        .create(&key, session)
        .await
        .map_err(|e| format!("the session could not be stored: {e}"))?;
    Ok(id)
}

/// Loads the record stored under `key`, and the stored session it came from. A record that cannot
/// be opened, or whose session is over, is deleted and counts as no session. The exception is a
/// record that cannot be opened with the keys of a host of the builder: it is only ignored.
pub(super) async fn reload(
    config: &LoginConfig,
    store: &dyn SessionStore,
    key: &str,
) -> Option<(StoredSession, SessionRecord)> {
    // A store that fails means that there is no session, the user is sent to log in.
    let stored = store.load(key).await.ok()??;
    let Some(record) = open_record(config, key, &stored.data) else {
        // With the keys of a host (the builder), a record that cannot be opened may be the record
        // of another host that shares the store, so it is left to its own host and to its expiry.
        if !config.key.is_namespaced() {
            let _ = store.delete(key).await;
        }
        return None;
    };
    let now = unix_now();
    let idle_ends_at = record
        .last_seen
        .saturating_add(config.session_idle_timeout.as_secs());
    if record.ends_at <= now || idle_ends_at <= now {
        let _ = store.delete(key).await;
        return None;
    }
    Some((stored, record))
}

/// Loads the record of the session of this request, with its store key and the stored session it
/// came from.
pub(super) async fn load_record(
    config: &LoginConfig,
    store: &dyn SessionStore,
    headers: &HeaderMap,
) -> Option<(String, StoredSession, SessionRecord)> {
    let key = store_key(session_id(config, headers)?);
    let (stored, record) = reload(config, store, &key).await?;
    Some((key, stored, record))
}

/// Makes the session of a loaded record.
///
/// A session that is used again after a quarter of the idle timeout is written back with the
/// time of the use, which keeps the writes down. A write that loses against another one is
/// ignored: the other one is as recent. `touch` is false for a record that was just written.
pub(super) async fn into_session<T: DeserializeOwned>(
    config: &LoginConfig,
    store: &dyn SessionStore,
    key: &str,
    stored: &StoredSession,
    mut record: SessionRecord,
    touch: bool,
    refresh_failure: Option<RefreshFailure>,
) -> Option<Session<T>> {
    let claims: T = serde_json::from_value(record.claims.clone()).ok()?;

    let now = unix_now();
    if touch && now.saturating_sub(record.last_seen) >= config.session_idle_timeout.as_secs() / 4 {
        record.last_seen = now;
        if let Ok(data) = seal_record(config, key, &record) {
            let _ = store.replace(key, stored.version, data).await;
        }
    }

    Some(Session {
        claims,
        expires_at: record.ends_at,
        id_token_hint: record.id_token_hint,
        tokens: record.tokens.map(|tokens| SessionTokens {
            access_token: tokens.access_token,
            access_expires_at: tokens.access_expires_at,
            has_refresh_token: tokens.refresh_token.is_some(),
            refresh_failure,
        }),
    })
}

/// Ends the session of this request for the logout: deletes it, and returns the ID token hint
/// and the tokens it held. A store that fails is not an error here, the cookie is cleared anyway.
pub(super) async fn end(
    config: &LoginConfig,
    store: &dyn SessionStore,
    headers: &HeaderMap,
) -> (Option<String>, Option<Tokens>) {
    let record = load_record(config, store, headers)
        .await
        .map(|(_, _, record)| record);
    delete(config, store, headers).await;
    record.map_or((None, None), |record| (record.id_token_hint, record.tokens))
}

/// Deletes the session of this request, if it has one. A store that fails is not an error here,
/// the cookie is cleared anyway.
pub(super) async fn delete(config: &LoginConfig, store: &dyn SessionStore, headers: &HeaderMap) {
    if let Some(id) = session_id(config, headers) {
        let _ = store.delete(&store_key(id)).await;
    }
}

/// Checks the `at_hash` claim of an ID token against the access token that came with it
/// (OpenID Connect Core, section 3.2.2.9). A token without the claim passes.
///
/// The claim is the left half of the hash of the access token, encoded as base64url. The hash is
/// the one of the signature algorithm of the ID token.
pub(super) fn check_access_token_hash(
    claims: &serde_json::Value,
    algorithm: Algorithm,
    access_token: &str,
) -> Result<(), String> {
    let Some(expected) = claims.get("at_hash") else {
        return Ok(());
    };
    let expected = expected
        .as_str()
        .ok_or("the at_hash of the ID token is not a string")?;
    let digest: Vec<u8> = match algorithm {
        Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256 => {
            Sha256::digest(access_token.as_bytes()).to_vec()
        }
        Algorithm::RS384 | Algorithm::PS384 | Algorithm::ES384 => {
            Sha384::digest(access_token.as_bytes()).to_vec()
        }
        Algorithm::RS512 | Algorithm::PS512 | Algorithm::EdDSA => {
            Sha512::digest(access_token.as_bytes()).to_vec()
        }
        other => return Err(format!("no at_hash check for the algorithm {other:?}")),
    };
    let Some(half) = digest.get(..digest.len() / 2) else {
        return Err("the hash of the access token cannot be cut".to_string());
    };
    let actual = URL_SAFE_NO_PAD.encode(half);
    if secrets_match(&actual, expected) {
        Ok(())
    } else {
        Err("the access token does not match the at_hash of the ID token".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_store_key_is_a_sha256_in_hex() {
        assert_eq!(
            store_key("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(store_key("a"), store_key("b"));
    }

    #[test]
    fn the_at_hash_of_the_openid_connect_example_matches() {
        // The example of OpenID Connect Core, appendix A.3 (RS256).
        let claims = serde_json::json!({"at_hash": "77QmUPtjPfzWtF2AnpK9RQ"});
        let token = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";
        assert!(check_access_token_hash(&claims, Algorithm::RS256, token).is_ok());
        assert!(check_access_token_hash(&claims, Algorithm::RS256, "another").is_err());
    }

    #[test]
    fn a_token_without_at_hash_passes() {
        let claims = serde_json::json!({"sub": "x"});
        assert!(check_access_token_hash(&claims, Algorithm::ES256, "anything").is_ok());
    }

    #[test]
    fn the_hash_follows_the_algorithm_of_the_id_token() {
        let token = "access";
        for (algorithm, digest) in [
            (Algorithm::ES256, Sha256::digest(token).to_vec()),
            (Algorithm::PS384, Sha384::digest(token).to_vec()),
            (Algorithm::RS512, Sha512::digest(token).to_vec()),
            (Algorithm::EdDSA, Sha512::digest(token).to_vec()),
        ] {
            let at_hash = URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2]);
            let claims = serde_json::json!({ "at_hash": at_hash });
            assert!(check_access_token_hash(&claims, algorithm, token).is_ok());
            // The hash of another size does not fit.
            let other = URL_SAFE_NO_PAD.encode(&Sha256::digest(token)[..16]);
            if digest.len() != 32 {
                let claims = serde_json::json!({ "at_hash": other });
                assert!(check_access_token_hash(&claims, algorithm, token).is_err());
            }
        }
    }

    #[test]
    fn an_at_hash_that_is_not_a_string_or_an_unknown_algorithm_is_refused() {
        let claims = serde_json::json!({"at_hash": 5});
        assert!(check_access_token_hash(&claims, Algorithm::ES256, "x").is_err());
        let claims = serde_json::json!({"at_hash": "x"});
        assert!(check_access_token_hash(&claims, Algorithm::HS256, "x").is_err());
    }

    #[test]
    fn the_debug_output_hides_tokens_and_claims() {
        let record = SessionRecord::new(
            serde_json::json!({"email": "person@example.com"}),
            Some("subject-1".into()),
            Some("id-token-hint".into()),
            1,
            Some(Tokens {
                access_token: "secret-access".into(),
                access_expires_at: None,
                refresh_token: Some("secret-refresh".into()),
                scope: None,
            }),
        );
        let shown = format!("{record:?}");
        for secret in [
            "secret-access",
            "secret-refresh",
            "person@example.com",
            "id-token-hint",
        ] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}
