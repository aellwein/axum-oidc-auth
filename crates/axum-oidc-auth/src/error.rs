//! Error types for OIDC authentication.

use axum_core::{
    body::Body,
    response::{IntoResponse, Response},
};
use reqwest::StatusCode;

/// Errors that can occur during OIDC authentication.
///
/// The error is turned into an HTTP response with [`IntoResponse`]. What the client sees is
/// deliberately short and never contains the reason in the variant, which is meant for logs.
///
/// | Variant                                                       | Status | `WWW-Authenticate`            |
/// |---------------------------------------------------------------|--------|-------------------------------|
/// | [`MissingToken`](Self::MissingToken)                          | 401    | `Bearer`                      |
/// | [`InvalidToken`](Self::InvalidToken), [`ValidationError`](Self::ValidationError), [`MissingKid`](Self::MissingKid) | 401 | `Bearer error="invalid_token"` |
/// | [`ConfigurationError`](Self::ConfigurationError), [`JwksError`](Self::JwksError), [`CacheError`](Self::CacheError) | 500 | none |
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OidcError {
    /// The token cannot be used: it is malformed, or it names a signing key that the provider
    /// does not publish. The text is for logs.
    #[error("Invalid JWT token: {0}")]
    InvalidToken(String),
    /// The `Authorization` header is missing, or it is not a `Bearer` credential.
    #[error("Missing authorization header")]
    MissingToken,
    /// The token header has no `kid`, so no signing key can be selected.
    #[error("JWT header missing 'kid' field")]
    MissingKid,
    /// The layer is misconfigured, or the provider's configuration cannot be used. Examples are
    /// a missing audience, an issuer that does not match the provider URL, and a discovery
    /// document that cannot be fetched. This is a server error, not a failed login.
    #[error("OIDC configuration error: {0}")]
    ConfigurationError(String),
    /// The provider's signing keys could not be fetched.
    #[error("JWKS fetch error: {0}")]
    JwksError(String),
    /// The token is well formed, but it is not acceptable: the signature, the algorithm, the issuer,
    /// the audience or a time claim is wrong.
    #[error("Token validation error: {0}")]
    ValidationError(String),
    /// A value in the cache cannot be read back. This points at a faulty cache backend.
    #[error("Cache error: {0}")]
    CacheError(String),
}

impl OidcError {
    /// The `WWW-Authenticate` challenge for this error, if it is a 401 (RFC 6750, section 3).
    ///
    /// A request without credentials gets a plain challenge. A request with credentials that
    /// were refused names the `invalid_token` error.
    fn challenge(&self) -> Option<&'static str> {
        match self {
            Self::MissingToken => Some("Bearer"),
            Self::InvalidToken(_) | Self::ValidationError(_) | Self::MissingKid => {
                Some(r#"Bearer error="invalid_token""#)
            }
            Self::ConfigurationError(_) | Self::JwksError(_) | Self::CacheError(_) => None,
        }
    }
}

impl IntoResponse for OidcError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            Self::InvalidToken(_) | Self::ValidationError(_) => {
                (StatusCode::UNAUTHORIZED, "Invalid authorization token")
            }
            Self::MissingToken | Self::MissingKid => (
                StatusCode::UNAUTHORIZED,
                "Missing or invalid authorization token",
            ),
            Self::ConfigurationError(_) | Self::JwksError(_) | Self::CacheError(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication service error",
            ),
        };

        // The response only says that the service failed, so the reason goes to the log.
        if status.is_server_error() {
            tracing::error!(error = %self, "a request could not be authenticated");
        }

        let mut builder = Response::builder().status(status);
        if let Some(challenge) = self.challenge() {
            builder = builder.header(http::header::WWW_AUTHENTICATE, challenge);
        }
        builder.body(Body::from(message)).unwrap_or_else(|_| {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            response
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge_of(err: OidcError) -> (u16, Option<String>) {
        let response = err.into_response();
        let challenge = response
            .headers()
            .get(http::header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().expect("ascii").to_string());
        (response.status().as_u16(), challenge)
    }

    #[test]
    fn missing_token_gets_a_plain_bearer_challenge() {
        assert_eq!(
            challenge_of(OidcError::MissingToken),
            (401, Some("Bearer".to_string()))
        );
    }

    #[test]
    fn refused_tokens_get_the_invalid_token_challenge() {
        let expected = Some(r#"Bearer error="invalid_token""#.to_string());
        for err in [
            OidcError::InvalidToken("x".into()),
            OidcError::ValidationError("x".into()),
            OidcError::MissingKid,
        ] {
            assert_eq!(challenge_of(err), (401, expected.clone()));
        }
    }

    #[test]
    fn server_side_errors_get_no_challenge() {
        for err in [
            OidcError::ConfigurationError("x".into()),
            OidcError::JwksError("x".into()),
            OidcError::CacheError("x".into()),
        ] {
            assert_eq!(challenge_of(err), (500, None));
        }
    }
}
