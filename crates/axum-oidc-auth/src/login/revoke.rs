//! Revoking the tokens of a session at the provider, when the user logs out (RFC 7009).
//!
//! The session is already gone when this runs, so the revocation can only fail quietly: a
//! provider that is down or slow must not hold up a logout, and the user is logged out here
//! either way.

use std::time::Duration;

use crate::config::OidcConfiguration;

use super::{
    config::LoginConfig, flow::ClientRequest, stored::Tokens,
    token_endpoint::post_form_without_answer,
};

/// How long the logout waits for the provider, for all the tokens together.
const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Revokes the refresh token and the access token of an ended session, if the provider has a
/// revocation endpoint and the configuration does not switch it off.
///
/// The refresh token goes first, because it is the one that can get new tokens. A provider
/// should end the access tokens of the same grant with it, and some do not, so the access token
/// is revoked as well.
pub(super) async fn revoke_tokens(config: &LoginConfig, doc: &OidcConfiguration, tokens: Tokens) {
    if !config.revoke_tokens {
        return;
    }
    let Some(endpoint) = doc.revocation_endpoint.as_deref() else {
        return;
    };
    let all = async {
        if let Some(refresh_token) = tokens.refresh_token.as_deref() {
            revoke(config, endpoint, refresh_token, "refresh_token").await;
        }
        revoke(config, endpoint, &tokens.access_token, "access_token").await;
    };
    if tokio::time::timeout(REVOKE_TIMEOUT, all).await.is_err() {
        tracing::warn!("the provider did not revoke the tokens of a session in time");
    }
}

/// Revokes one token. `hint` is the `token_type_hint` of RFC 7009, section 2.1.
async fn revoke(config: &LoginConfig, endpoint: &str, token: &str, hint: &str) {
    let request = ClientRequest::new(config, vec![("token", token), ("token_type_hint", hint)]);
    if let Err(error) =
        post_form_without_answer(endpoint, &request.form, request.basic_auth()).await
    {
        // RFC 7009 answers 200 for a token that is not valid either, so this is a real failure.
        // The error holds the status and the error code, never the token.
        tracing::warn!(%error, token_type = hint, "a token could not be revoked at the provider");
    }
}
