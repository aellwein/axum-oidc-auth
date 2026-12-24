//! The session of a logged-in user and the extractors that give handlers access to it.

use axum_core::{
    extract::FromRequestParts,
    response::{IntoResponse, Response},
};
use http::{HeaderValue, Method, StatusCode, header, request::Parts};
use serde::{Deserialize, Serialize};

/// A logged-in user: the claims of their ID token, as the provider issued them at login.
///
/// The session lives in an encrypted cookie. The claims are a snapshot from the time of the
/// login, so changes at the provider show up after the next login only.
#[derive(Debug, Clone)]
pub struct Session<T> {
    /// The claims of the ID token.
    pub claims: T,
    /// When the session ends, in seconds since the Unix epoch.
    pub expires_at: u64,
    pub(super) id_token_hint: Option<String>,
    #[cfg(feature = "sessions")]
    pub(super) tokens: Option<SessionTokens>,
}

/// What a stored session knows about its tokens. The refresh token is not in here: only the
/// layer uses it.
#[cfg(feature = "sessions")]
#[derive(Clone)]
pub(super) struct SessionTokens {
    pub access_token: String,
    pub access_expires_at: Option<u64>,
    pub has_refresh_token: bool,
    /// Why the last refresh did not work, if it failed for a reason that may pass.
    pub refresh_failure: Option<RefreshFailure>,
}

#[cfg(feature = "sessions")]
impl std::fmt::Debug for SessionTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTokens")
            .field("access_token", &"***")
            .field("access_expires_at", &self.access_expires_at)
            .field("has_refresh_token", &self.has_refresh_token)
            .field("refresh_failure", &self.refresh_failure)
            .finish()
    }
}

/// Why a session has no usable access token. Handlers get it from
/// [`Session::access_token`].
///
/// `Expired` and `RefreshFailed` ask for different reactions: the first means that the user has
/// to log in again, the second that the provider could not be reached and the next request may
/// still work.
#[cfg(feature = "sessions")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AccessTokenError {
    /// The provider issued no access token, or the session is not kept in a store.
    #[error("the session has no access token")]
    NotIssued,
    /// The access token has expired, and the session has no way to get a new one.
    #[error("the access token has expired")]
    Expired,
    /// The access token has expired, and the layer could not get a new one just now. The reason
    /// may pass, so the next requests try again. The session itself is still valid.
    #[error("the access token has expired and could not be refreshed: {0}")]
    RefreshFailed(RefreshFailure),
}

/// Why the layer could not refresh the access token of a session, for a reason that may pass.
///
/// A refusal of the provider (the refresh token was revoked, or has expired) is not here: it
/// ends the session, so a handler does not see it.
#[cfg(feature = "sessions")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RefreshFailure {
    /// The provider could not be reached.
    #[error("the provider could not be reached")]
    Network,
    /// The provider did not answer in time.
    #[error("the provider did not answer in time")]
    Timeout,
    /// The provider answered with an error, or with an answer that cannot be used. `status` is
    /// the HTTP status of the answer of the token endpoint, if it got that far.
    #[error("the provider could not refresh the token (status {status:?})")]
    ProviderError {
        /// The HTTP status of the answer, if there was one.
        status: Option<u16>,
    },
}

#[cfg(feature = "sessions")]
impl<T> Session<T> {
    /// The access token of the session, for calls to an API on behalf of the user.
    ///
    /// Only a session that is kept in a store has one (see
    /// [`LoginBuilder::session_store`](crate::builder::LoginBuilder::session_store)). The token is
    /// checked against its expiry every time, so a token that is returned is one that the provider
    /// has not expired yet, as far as the clock of this server can tell.
    ///
    /// # Errors
    /// [`AccessTokenError::NotIssued`] if there is no access token,
    /// [`AccessTokenError::Expired`] if it has expired and the session cannot get a new one, and
    /// [`AccessTokenError::RefreshFailed`] if it has expired and the refresh failed for a reason
    /// that may pass (the provider is down, for example). A handler can retry later, or tell the
    /// user that the provider is not available.
    pub fn access_token(&self) -> Result<&str, AccessTokenError> {
        let tokens = self.tokens.as_ref().ok_or(AccessTokenError::NotIssued)?;
        if tokens
            .access_expires_at
            .is_some_and(|expires_at| expires_at <= super::flow::unix_now())
        {
            return Err(tokens
                .refresh_failure
                .map_or(AccessTokenError::Expired, AccessTokenError::RefreshFailed));
        }
        Ok(&tokens.access_token)
    }

    /// When the access token expires, in seconds since the Unix epoch, if the provider said.
    ///
    /// The layer refreshes the token before this time if the session has a refresh token, see
    /// [`has_refresh_token`](Self::has_refresh_token).
    #[must_use]
    pub fn access_token_expires_at(&self) -> Option<u64> {
        self.tokens
            .as_ref()
            .and_then(|tokens| tokens.access_expires_at)
    }

    /// Whether the session holds a refresh token. The token itself is never given to handlers.
    ///
    /// Without one, the access token cannot be renewed, and
    /// [`access_token`](Self::access_token) returns [`AccessTokenError::Expired`] once it has
    /// expired.
    #[must_use]
    pub fn has_refresh_token(&self) -> bool {
        self.tokens
            .as_ref()
            .is_some_and(|tokens| tokens.has_refresh_token)
    }
}

/// The content of the session cookie.
#[derive(Serialize, Deserialize)]
pub(super) struct SessionPayload<T> {
    #[serde(rename = "c")]
    pub claims: T,
    #[serde(rename = "x")]
    pub expires_at: u64,
    #[serde(rename = "h", default, skip_serializing_if = "Option::is_none")]
    pub id_token_hint: Option<String>,
}

/// What the layer tells the handlers about the current request. It is stored in the request
/// extensions.
#[derive(Debug, Clone)]
pub(super) struct LoginContext<T> {
    pub session: Option<Session<T>>,
    /// Where to send the user to log in and come back to this request.
    pub login_url: String,
}

/// Why a handler cannot get a session. It is the rejection of the [`Session`] extractor, so a
/// handler that takes `Session<T>` answers with it, and a browser is sent to the login.
///
/// Match on it with a wildcard arm, because it is `#[non_exhaustive]`.
#[derive(Debug)]
#[non_exhaustive]
pub enum LoginRejection {
    /// There is no session. A browser is sent to the login page and comes back afterwards.
    LoginRequired {
        /// The URL that starts the login.
        login_url: String,
        /// Whether the request is one a browser can repeat, which is a `GET` or a `HEAD`.
        redirect: bool,
    },
    /// The [`LoginLayer`](crate::builder::LoginLayer) is not installed for this route, or it was set
    /// up for another claims type.
    NotConfigured,
}

impl IntoResponse for LoginRejection {
    fn into_response(self) -> Response {
        match self {
            Self::LoginRequired {
                login_url,
                redirect: true,
            } => match HeaderValue::from_str(&login_url) {
                Ok(location) => (
                    StatusCode::SEE_OTHER,
                    [
                        (header::LOCATION, location),
                        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                    ],
                )
                    .into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            },
            Self::LoginRequired {
                redirect: false, ..
            } => (StatusCode::UNAUTHORIZED, "login required").into_response(),
            Self::NotConfigured => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "the login layer is not configured for this route",
            )
                .into_response(),
        }
    }
}

fn context<T: Clone + Send + Sync + 'static>(
    parts: &Parts,
) -> Result<&LoginContext<T>, LoginRejection> {
    parts
        .extensions
        .get::<LoginContext<T>>()
        .ok_or(LoginRejection::NotConfigured)
}

/// Extracts the session. A request without one is turned away: a `GET` or `HEAD` is
/// redirected to the login and comes back afterwards, anything else gets `401`.
impl<S, T> FromRequestParts<S> for Session<T>
where
    S: Sync,
    T: Clone + Send + Sync + 'static,
{
    type Rejection = LoginRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let context = context::<T>(parts)?;
        context
            .session
            .clone()
            .ok_or_else(|| LoginRejection::LoginRequired {
                login_url: context.login_url.clone(),
                redirect: matches!(parts.method, Method::GET | Method::HEAD),
            })
    }
}

/// Extracts the session if there is one, and `None` otherwise. It never rejects, so a handler can
/// serve a page to visitors that are not logged in.
///
/// With [`LoginBuilder::require_login`](crate::builder::LoginBuilder::require_login) the layer
/// sends a visitor without a session to the login before the handler runs, so the session is
/// always there.
#[derive(Debug, Clone)]
pub struct OptionalSession<T>(pub Option<Session<T>>);

impl<S, T> FromRequestParts<S> for OptionalSession<T>
where
    S: Sync,
    T: Clone + Send + Sync + 'static,
{
    type Rejection = LoginRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(context::<T>(parts)?.session.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    fn parts(method: Method, context: Option<LoginContext<String>>) -> Parts {
        let mut request = Request::builder().method(method).body(()).unwrap();
        if let Some(context) = context {
            request.extensions_mut().insert(context);
        }
        request.into_parts().0
    }

    fn session() -> Session<String> {
        Session {
            claims: "alice".to_string(),
            expires_at: 1,
            id_token_hint: None,
            #[cfg(feature = "sessions")]
            tokens: None,
        }
    }

    #[tokio::test]
    async fn a_session_is_extracted() {
        let context = LoginContext {
            session: Some(session()),
            login_url: "/auth".to_string(),
        };
        let mut parts = parts(Method::GET, Some(context));
        let found = Session::<String>::from_request_parts(&mut parts, &())
            .await
            .unwrap();
        assert_eq!(found.claims, "alice");
    }

    #[tokio::test]
    async fn a_get_without_a_session_is_redirected_to_the_login() {
        let context = LoginContext::<String> {
            session: None,
            login_url: "/auth?return_to=%2Fdocs".to_string(),
        };
        let mut parts = parts(Method::GET, Some(context));
        let response = Session::<String>::from_request_parts(&mut parts, &())
            .await
            .unwrap_err()
            .into_response();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()[header::LOCATION],
            "/auth?return_to=%2Fdocs"
        );
    }

    #[tokio::test]
    async fn a_post_without_a_session_gets_401() {
        let context = LoginContext::<String> {
            session: None,
            login_url: "/auth".to_string(),
        };
        let mut parts = parts(Method::POST, Some(context));
        let response = Session::<String>::from_request_parts(&mut parts, &())
            .await
            .unwrap_err()
            .into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_optional_extractor_gives_none_without_a_session() {
        let context = LoginContext::<String> {
            session: None,
            login_url: "/auth".to_string(),
        };
        let mut parts = parts(Method::GET, Some(context));
        let found = OptionalSession::<String>::from_request_parts(&mut parts, &())
            .await
            .unwrap();
        assert!(found.0.is_none());
    }

    #[tokio::test]
    async fn without_the_layer_the_extractors_fail_loudly() {
        let mut parts = parts(Method::GET, None);
        let rejection = OptionalSession::<String>::from_request_parts(&mut parts, &())
            .await
            .unwrap_err();
        assert!(matches!(rejection, LoginRejection::NotConfigured));
        assert_eq!(
            rejection.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
