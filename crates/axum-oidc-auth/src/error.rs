//! Error types for OIDC authentication.

use std::{borrow::Cow, error::Error, fmt, iter};

use axum_core::{
    body::Body,
    response::{IntoResponse, Response},
};
use reqwest::StatusCode;

/// What went wrong: a message for the logs, and the error that caused it, if there is one.
///
/// [`Display`](fmt::Display) shows the message only. The cause is the
/// [`source`](Error::source), so print the chain of sources to see all of it.
#[derive(Debug)]
pub struct ErrorDetail {
    message: Cow<'static, str>,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl ErrorDetail {
    /// A detail without a cause.
    #[must_use]
    pub fn new(message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            message: message.into(),
            source: None,
        }
    }

    /// A detail with the error that caused it.
    #[must_use]
    pub fn with_source(
        message: impl Into<Cow<'static, str>>,
        source: impl Into<Box<dyn Error + Send + Sync>>,
    ) -> Self {
        Self {
            message: message.into(),
            source: Some(source.into()),
        }
    }
}

impl fmt::Display for ErrorDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for ErrorDetail {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|source| source as _)
    }
}

impl From<&'static str> for ErrorDetail {
    fn from(message: &'static str) -> Self {
        Self::new(message)
    }
}

impl From<String> for ErrorDetail {
    fn from(message: String) -> Self {
        Self::new(message)
    }
}

/// The message of `error` and of all its causes, for logs.
pub(crate) fn report(error: &dyn Error) -> String {
    iter::successors(Some(error), |&error| error.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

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
#[derive(Debug)]
#[non_exhaustive]
pub enum OidcError {
    /// The token cannot be used: it is malformed, or it names a signing key that the provider
    /// does not publish. The text is for logs.
    InvalidToken(ErrorDetail),
    /// The `Authorization` header is missing, or it is not a `Bearer` credential.
    MissingToken,
    /// The token header has no `kid`, so no signing key can be selected.
    MissingKid,
    /// The layer is misconfigured, or the provider's configuration cannot be used. Examples are
    /// a missing audience, an issuer that does not match the provider URL, and a discovery
    /// document that cannot be fetched. This is a server error, not a failed login.
    ConfigurationError(ErrorDetail),
    /// The provider's signing keys could not be fetched.
    JwksError(ErrorDetail),
    /// The token is well formed, but it is not acceptable: the signature, the algorithm, the issuer,
    /// the audience or a time claim is wrong.
    ValidationError(ErrorDetail),
    /// A value in the cache cannot be read back. This points at a faulty cache backend.
    CacheError(ErrorDetail),
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, detail) = match self {
            Self::MissingToken => return f.write_str("Missing authorization header"),
            Self::MissingKid => return f.write_str("JWT header missing 'kid' field"),
            Self::InvalidToken(detail) => ("Invalid JWT token", detail),
            Self::ConfigurationError(detail) => ("OIDC configuration error", detail),
            Self::JwksError(detail) => ("JWKS fetch error", detail),
            Self::ValidationError(detail) => ("Token validation error", detail),
            Self::CacheError(detail) => ("Cache error", detail),
        };
        write!(f, "{kind}: {detail}")
    }
}

impl Error for OidcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MissingToken | Self::MissingKid => None,
            // The message of the detail is part of the message of this error already.
            Self::InvalidToken(detail)
            | Self::ConfigurationError(detail)
            | Self::JwksError(detail)
            | Self::ValidationError(detail)
            | Self::CacheError(detail) => detail.source(),
        }
    }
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
            tracing::error!(error = %report(&self), "a request could not be authenticated");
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
    fn the_cause_is_the_source_and_is_not_repeated_in_the_message() {
        let cause = std::io::Error::other("connection refused");
        let fetch = ErrorDetail::with_source("request failed", cause);
        let err = OidcError::JwksError(ErrorDetail::with_source("Failed to fetch JWKS", fetch));

        assert_eq!(err.to_string(), "JWKS fetch error: Failed to fetch JWKS");
        assert_eq!(
            report(&err),
            "JWKS fetch error: Failed to fetch JWKS: request failed: connection refused"
        );
        assert!(OidcError::JwksError("x".into()).source().is_none());
        assert!(OidcError::MissingKid.source().is_none());
    }

    #[test]
    fn every_variant_has_a_message_of_its_own() {
        for (error, message) in [
            (OidcError::MissingToken, "Missing authorization header"),
            (OidcError::MissingKid, "JWT header missing 'kid' field"),
            (OidcError::InvalidToken("x".into()), "Invalid JWT token: x"),
            (
                OidcError::ConfigurationError("x".into()),
                "OIDC configuration error: x",
            ),
            (OidcError::JwksError("x".into()), "JWKS fetch error: x"),
            (
                OidcError::ValidationError("x".into()),
                "Token validation error: x",
            ),
            (OidcError::CacheError("x".into()), "Cache error: x"),
        ] {
            assert_eq!(error.to_string(), message);
        }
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
