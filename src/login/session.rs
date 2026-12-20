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

/// Why a handler cannot get a session.
#[derive(Debug)]
pub enum LoginRejection {
    /// There is no session. A browser is sent to the login page and comes back afterwards.
    LoginRequired {
        /// The URL that starts the login.
        login_url: String,
        /// Whether the request is one a browser can repeat, which is a `GET` or a `HEAD`.
        redirect: bool,
    },
    /// The [`OidcLoginLayer`](super::OidcLoginLayer) is not installed, or it was set up for
    /// another claims type.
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

/// Extracts the session if there is one.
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
