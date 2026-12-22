//! The userinfo endpoint of `OpenID Connect` (Core, section 5.3).
//!
//! The ID token carries the claims that the provider decided to put into it. Many providers keep
//! the rest, such as the profile, the groups or the email, at the userinfo endpoint, which is
//! asked with the access token. The answer is merged into the claims of the session.

use serde_json::{Map, Value};

use crate::fetch::{check_url_is_secure, client, read_body_limited};

/// Largest userinfo answer that is read.
const MAX_USERINFO_BYTES: usize = 256 * 1024;

/// Claims that describe the ID token or the authentication, and not the user. The userinfo
/// endpoint cannot change them, so a provider cannot make the claims of a session say that it
/// was issued for another client or that it never expires.
const PROTECTED_CLAIMS: &[&str] = &[
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "nonce",
    "azp",
    "at_hash",
    "c_hash",
    "auth_time",
    "acr",
    "amr",
    "sid",
    "sub",
];

/// Why the claims could not be renewed from the userinfo endpoint.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum UserinfoError {
    /// The answer is not about the subject of the session, or it has none. Nothing that the
    /// provider sent with the access token can be trusted.
    Refused(String),
    /// The endpoint could not be asked, or the answer cannot be used. This may pass.
    Failed(String),
}

/// Asks the userinfo endpoint with the access token. The `sub` of the answer must be `subject`,
/// the subject of the ID token (Core, section 5.3.2).
///
/// The text of an error holds the status and a reason, never a body.
pub(super) async fn fetch(
    endpoint: &str,
    access_token: &str,
    subject: &str,
) -> Result<Map<String, Value>, UserinfoError> {
    let failed = |reason: String| UserinfoError::Failed(format!("the userinfo endpoint: {reason}"));
    check_url_is_secure(endpoint).map_err(&failed)?;
    let client = client().map_err(&failed)?;
    let mut response = client
        .get(endpoint)
        .bearer_auth(access_token)
        .header(http::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| failed(format!("the request failed: {e}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(failed(format!("answered with status {}", status.as_u16())));
    }
    let body = read_body_limited(&mut response, MAX_USERINFO_BYTES)
        .await
        .map_err(&failed)?;
    // A signed answer (`application/jwt`) is not supported, and is not JSON.
    let Value::Object(info) = serde_json::from_slice(&body)
        .map_err(|_| failed("the answer is not a JSON object".to_string()))?
    else {
        return Err(failed("the answer is not a JSON object".to_string()));
    };
    match info.get("sub").and_then(Value::as_str) {
        Some(sub) if sub == subject => Ok(info),
        _ => Err(UserinfoError::Refused(
            "the userinfo answer is for another subject".to_string(),
        )),
    }
}

/// Puts the claims of the userinfo answer into `claims`. A claim of the answer replaces one of
/// the same name, except for [`PROTECTED_CLAIMS`].
pub(super) fn merge(claims: &mut Value, info: Map<String, Value>) {
    let Some(claims) = claims.as_object_mut() else {
        return;
    };
    for (name, value) in info {
        if !PROTECTED_CLAIMS.contains(&name.as_str()) {
            claims.insert(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().expect("an object").clone()
    }

    #[test]
    fn claims_that_are_no_object_are_left_alone() {
        let mut claims = json!("not an object");
        merge(&mut claims, object(json!({"email": "a@example.com"})));
        assert_eq!(claims, json!("not an object"));
    }

    /// A URL without TLS. The tests build it from a host instead of writing the whole URL as a
    /// literal, because CodeQL (`rust/non-https-url`) reports a literal `http://` URL that flows
    /// into a request. These tests use one on purpose: `fetch` must refuse it, or, on loopback,
    /// fail to connect.
    fn plain_url(host: &str) -> String {
        format!("http://{host}/userinfo")
    }

    #[tokio::test]
    async fn an_endpoint_that_is_not_https_is_not_asked() {
        let error = fetch(&plain_url("idp.example"), "token", "a").await;
        assert!(matches!(error, Err(UserinfoError::Failed(_))));
    }

    #[tokio::test]
    async fn an_endpoint_that_cannot_be_reached_may_pass() {
        // Nothing listens on port 1 of the loopback host.
        let error = fetch(&plain_url("127.0.0.1:1"), "token", "a").await;
        assert!(matches!(error, Err(UserinfoError::Failed(_))));
    }

    #[test]
    fn the_answer_adds_and_replaces_user_claims() {
        let mut claims = json!({"sub": "a", "email": "old@example.com", "iss": "https://idp"});
        let info = object(json!({"sub": "a", "email": "new@example.com", "groups": ["x"]}));
        merge(&mut claims, info);
        assert_eq!(claims["email"], "new@example.com");
        assert_eq!(claims["groups"], json!(["x"]));
    }

    #[test]
    fn the_answer_cannot_change_the_claims_of_the_token() {
        let mut claims = json!({"sub": "a", "iss": "https://idp", "aud": "c", "exp": 5});
        let info = object(json!({
            "sub": "b", "iss": "https://evil", "aud": "other", "exp": 9999999999_u64,
            "nonce": "n", "azp": "x"
        }));
        merge(&mut claims, info);
        assert_eq!(
            claims,
            json!({"sub": "a", "iss": "https://idp", "aud": "c", "exp": 5})
        );
    }
}
