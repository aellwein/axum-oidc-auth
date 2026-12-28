//! Back-channel logout (`OpenID Connect Back-Channel Logout 1.0`).
//!
//! When the user logs out at the provider, or an administrator ends the session there, the
//! provider POSTs a signed logout token to the application. This ends the sessions of the
//! token, so a logout at the provider is a logout here, whether or not the browser comes back.
//!
//! The request does not come from a browser and has no cookie. What lets it end a session is the
//! signature of the provider on the token, and the checks of the specification on top of it.

use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use axum_core::{body::Body, extract::Request, response::Response};
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use serde_json::Value;

use crate::{
    error::{OidcError, report},
    validation::{resolve_expected_issuer, validate_and_cache_token},
};

use super::{
    flow::{Shared, discover, unix_now},
    store::SessionStore,
    stored::{sid_index, subject_index},
};

/// The longest `sid` that is taken from an ID token, and the longest `sub`, `sid` or `jti` that is
/// taken from a logout token.
pub(super) const MAX_SID_LEN: usize = 256;

/// The largest request body that is read. A logout token is a few hundred bytes.
const MAX_BODY_BYTES: usize = 16 * 1024;

/// How old a logout token may be, by its `iat`, in seconds.
const MAX_TOKEN_AGE_SECS: u64 = 5 * 60;

/// How far in the future the `iat` of a logout token may be, in seconds. Clocks differ.
const MAX_TOKEN_SKEW_SECS: u64 = 60;

/// How many tokens the memory of seen tokens holds. When it is full, new tokens are refused.
const SEEN_CAPACITY: usize = 10_000;

/// The member of `events` that makes a token a logout token.
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The `jti` of the logout tokens that this instance has handled, so that a second delivery of
/// the same token does nothing.
///
/// A token is only worth remembering as long as its `iat` lets it through, so an entry lives for
/// the age and the skew together. The memory is per instance. Another instance does not know the
/// token, and ends the same sessions a second time, which is harmless: it needs a token that the
/// provider signed, and the `iat` bounds how long it works.
#[derive(Default)]
pub(super) struct SeenTokens(Mutex<HashMap<String, Instant>>);

/// What the memory knows about a token.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// The token has not been handled.
    New,
    /// The token has been handled.
    Again,
    /// The token is new, but there is no room to remember it.
    Full,
}

impl SeenTokens {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Instant>> {
        // The data is plain, so it is consistent after a panic in another request.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn check(&self, jti: &str, now: Instant) -> Seen {
        let mut seen = self.lock();
        if seen.get(jti).is_some_and(|until| *until > now) {
            return Seen::Again;
        }
        if seen.len() >= SEEN_CAPACITY {
            seen.retain(|_, until| *until > now);
        }
        if seen.len() >= SEEN_CAPACITY {
            Seen::Full
        } else {
            Seen::New
        }
    }

    fn remember(&self, jti: &str, now: Instant) {
        let mut seen = self.lock();
        if seen.len() >= SEEN_CAPACITY {
            seen.retain(|_, until| *until > now);
        }
        if seen.len() < SEEN_CAPACITY {
            let lifetime =
                Duration::from_secs(MAX_TOKEN_AGE_SECS.saturating_add(MAX_TOKEN_SKEW_SECS));
            seen.insert(jti.to_string(), crate::clock::deadline(now, lifetime));
        }
    }
}

/// Why a logout token did not end any session.
enum Failure {
    /// The request or the token is not acceptable.
    Invalid(String),
    /// The server could not decide, or could not end the sessions. The provider may try again.
    Server(String),
}

/// Handles a request to the back-channel logout path.
pub(super) async fn handle(shared: &Shared, store: &dyn SessionStore, req: Request) -> Response {
    if req.method() != Method::POST {
        return answer(
            StatusCode::METHOD_NOT_ALLOWED,
            "",
            Some((header::ALLOW, "POST")),
        );
    }
    match process(shared, store, req).await {
        // The token is for no session that exists any more, or for some that are gone now.
        Ok(()) => answer(StatusCode::OK, "", None),
        Err(Failure::Invalid(reason)) => {
            tracing::warn!(%reason, "a back-channel logout request was refused");
            answer(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_request"}"#,
                Some((header::CONTENT_TYPE, "application/json")),
            )
        }
        Err(Failure::Server(reason)) => {
            tracing::warn!(%reason, "a back-channel logout request could not be handled");
            answer(
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"error":"server_error"}"#,
                Some((header::CONTENT_TYPE, "application/json")),
            )
        }
    }
}

async fn process(shared: &Shared, store: &dyn SessionStore, req: Request) -> Result<(), Failure> {
    let config = &shared.config;
    let invalid = |reason: &str| Failure::Invalid(reason.to_string());

    let is_form = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split(';').next().is_some_and(|kind| {
                kind.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
        });
    if !is_form {
        return Err(invalid("the content type is not a form"));
    }
    let body = Limited::new(req.into_body(), MAX_BODY_BYTES)
        .collect()
        .await
        .map_err(|_| invalid("the body cannot be read or is too large"))?
        .to_bytes();
    let token =
        form_field(&body, "logout_token").ok_or_else(|| invalid("there is no logout_token"))?;

    let doc = discover(shared).await.map_err(Failure::Server)?;
    let issuer = resolve_expected_issuer(config, &doc).map_err(|e| Failure::Server(report(&e)))?;
    let audience = [config.client_id.clone()];
    let claims: Value = validate_and_cache_token(
        &shared.cache,
        &token,
        &doc.jwks_uri,
        Some(issuer),
        Some(&audience),
        config,
    )
    .await
    .map_err(|e| match e {
        OidcError::InvalidToken(_) | OidcError::ValidationError(_) | OidcError::MissingKid => {
            Failure::Invalid(format!("the logout token was refused: {}", report(&e)))
        }
        // The keys could not be fetched, or the layer is not set up right. That may pass.
        _ => Failure::Server(report(&e)),
    })?;

    let checked = check_claims(&claims, unix_now()).map_err(Failure::Invalid)?;

    let now = Instant::now();
    match shared.logout_tokens.check(&checked.jti, now) {
        Seen::Again => return Ok(()),
        Seen::Full => return Err(invalid("too many logout tokens are being remembered")),
        Seen::New => {}
    }
    let deleted = match &checked.target {
        Target::Sid(sid) => store.delete_by_sid(&sid_index(config, sid)).await,
        Target::Subject(subject) => {
            store
                .delete_by_subject(&subject_index(config, subject))
                .await
        }
    }
    .map_err(|e| Failure::Server(format!("the sessions could not be ended: {e}")))?;
    // Only a token that did its work is remembered, so a delivery that failed can be repeated.
    shared.logout_tokens.remember(&checked.jti, now);
    tracing::info!(deleted, "a back-channel logout ended sessions");
    Ok(())
}

/// What a logout token says, once it is checked.
#[derive(Debug, PartialEq, Eq)]
struct LogoutToken {
    jti: String,
    target: Target,
}

/// Which sessions a logout token ends.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    /// The session with this `sid`. The `sid` names one session, so it decides over the subject.
    Sid(String),
    /// All the sessions of this subject.
    Subject(String),
}

/// Checks the claims of a logout token that has a valid signature, issuer, audience and `exp`
/// (Back-Channel Logout, section 2.6). `now` is in seconds since the Unix epoch.
fn check_claims(claims: &Value, now: u64) -> Result<LogoutToken, String> {
    let has_event = claims
        .get("events")
        .and_then(Value::as_object)
        .and_then(|events| events.get(LOGOUT_EVENT))
        .is_some_and(Value::is_object);
    if !has_event {
        return Err("the token is not a logout token: it has no logout event".to_string());
    }
    // An ID token has a nonce. A logout token must not, so that the one is not taken for the other.
    if claims.get("nonce").is_some() {
        return Err("the token has a nonce, so it is no logout token".to_string());
    }
    if claims.get("exp").is_none() {
        return Err("the logout token has no exp".to_string());
    }
    let iat = claims
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or_else(|| "the logout token has no iat".to_string())?;
    if iat > now.saturating_add(MAX_TOKEN_SKEW_SECS) {
        return Err("the logout token is from the future".to_string());
    }
    if now.saturating_sub(iat) > MAX_TOKEN_AGE_SECS {
        return Err("the logout token is too old".to_string());
    }
    let text = |name: &str| -> Result<Option<String>, String> {
        match claims.get(name) {
            None => Ok(None),
            Some(Value::String(value)) if !value.is_empty() && value.len() <= MAX_SID_LEN => {
                Ok(Some(value.clone()))
            }
            Some(_) => Err(format!(
                "the claim {name} of the logout token cannot be used"
            )),
        }
    };
    let jti = text("jti")?.ok_or_else(|| "the logout token has no jti".to_string())?;
    let target = match (text("sid")?, text("sub")?) {
        (Some(sid), _) => Target::Sid(sid),
        (None, Some(subject)) => Target::Subject(subject),
        (None, None) => return Err("the logout token has no sub and no sid".to_string()),
    };
    Ok(LogoutToken { jti, target })
}

/// The value of the form field `name` in an `application/x-www-form-urlencoded` body.
fn form_field(body: &[u8], name: &str) -> Option<String> {
    let body = std::str::from_utf8(body).ok()?;
    reqwest::Url::parse(&format!("http://form.invalid/?{body}"))
        .ok()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty())
}

/// An answer that must not be cached, with one more header if there is one.
fn answer(
    status: StatusCode,
    body: &'static str,
    extra: Option<(header::HeaderName, &'static str)>,
) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some((name, value)) = extra {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn token() -> Value {
        json!({
            "iss": "https://idp", "aud": "c", "iat": NOW, "exp": NOW + 120, "jti": "j1",
            "sub": "user-1", "sid": "s1",
            "events": { LOGOUT_EVENT: {} },
        })
    }

    #[test]
    fn a_good_token_is_accepted() {
        let checked = check_claims(&token(), NOW).unwrap();
        assert_eq!(checked.jti, "j1");
        // The sid decides over the sub.
        assert_eq!(checked.target, Target::Sid("s1".to_string()));
    }

    #[test]
    fn a_token_needs_only_a_sub_or_a_sid() {
        let mut only_sub = token();
        only_sub.as_object_mut().unwrap().remove("sid");
        assert_eq!(
            check_claims(&only_sub, NOW).unwrap().target,
            Target::Subject("user-1".to_string())
        );
        let mut only_sid = token();
        only_sid.as_object_mut().unwrap().remove("sub");
        assert_eq!(
            check_claims(&only_sid, NOW).unwrap().target,
            Target::Sid("s1".to_string())
        );
        let mut neither = only_sid;
        neither.as_object_mut().unwrap().remove("sid");
        assert!(check_claims(&neither, NOW).is_err());
    }

    #[test]
    fn the_event_is_needed_and_has_to_be_an_object() {
        for events in [
            json!(null),
            json!({}),
            json!({"other": {}}),
            json!({ LOGOUT_EVENT: 1 }),
        ] {
            let mut t = token();
            t["events"] = events;
            assert!(check_claims(&t, NOW).is_err());
        }
        let mut no_events = token();
        no_events.as_object_mut().unwrap().remove("events");
        assert!(check_claims(&no_events, NOW).is_err());
    }

    #[test]
    fn a_nonce_makes_it_no_logout_token() {
        let mut t = token();
        t["nonce"] = json!("n");
        assert!(check_claims(&t, NOW).is_err());
    }

    #[test]
    fn exp_jti_and_iat_are_needed() {
        for name in ["exp", "jti", "iat"] {
            let mut t = token();
            t.as_object_mut().unwrap().remove(name);
            assert!(check_claims(&t, NOW).is_err(), "{name}");
        }
    }

    #[test]
    fn the_iat_must_be_recent_and_not_far_in_the_future() {
        let mut t = token();
        t["iat"] = json!(NOW - MAX_TOKEN_AGE_SECS);
        assert!(check_claims(&t, NOW).is_ok());
        t["iat"] = json!(NOW - MAX_TOKEN_AGE_SECS - 1);
        assert!(check_claims(&t, NOW).is_err());
        t["iat"] = json!(NOW + MAX_TOKEN_SKEW_SECS);
        assert!(check_claims(&t, NOW).is_ok());
        t["iat"] = json!(NOW + MAX_TOKEN_SKEW_SECS + 1);
        assert!(check_claims(&t, NOW).is_err());
        t["iat"] = json!("now");
        assert!(check_claims(&t, NOW).is_err());
    }

    #[test]
    fn text_claims_must_be_short_strings() {
        for (name, value) in [
            ("sub", json!(5)),
            ("sub", json!("")),
            ("sid", json!("x".repeat(MAX_SID_LEN + 1))),
            ("jti", json!(["a"])),
        ] {
            let mut t = token();
            t[name] = value;
            assert!(check_claims(&t, NOW).is_err(), "{name}");
        }
    }

    #[test]
    fn the_form_field_is_read_and_decoded() {
        assert_eq!(
            form_field(b"logout_token=a.b%2Bc&x=1", "logout_token").as_deref(),
            Some("a.b+c")
        );
        assert_eq!(
            form_field(b"x=1&logout_token=t", "logout_token").as_deref(),
            Some("t")
        );
        assert_eq!(form_field(b"logout_token=", "logout_token"), None);
        assert_eq!(form_field(b"x=1", "logout_token"), None);
        assert_eq!(form_field(&[0xff, 0xfe], "logout_token"), None);
    }

    #[test]
    fn a_token_is_remembered_and_the_memory_has_a_limit() {
        let seen = SeenTokens::default();
        let now = Instant::now();
        assert_eq!(seen.check("a", now), Seen::New);
        seen.remember("a", now);
        assert_eq!(seen.check("a", now), Seen::Again);
        // Once it could not pass the age check any more, it is forgotten.
        let later = now + Duration::from_secs(MAX_TOKEN_AGE_SECS + MAX_TOKEN_SKEW_SECS + 1);
        assert_eq!(seen.check("a", later), Seen::New);
        for n in 0..SEEN_CAPACITY {
            seen.remember(&format!("t{n}"), now);
        }
        assert_eq!(seen.check("fresh", now), Seen::Full);
        assert_eq!(seen.check("t1", now), Seen::Again);
        // Expired entries make room.
        assert_eq!(seen.check("fresh", later), Seen::New);
    }
}
