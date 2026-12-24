//! Browser login with `OpenID Connect`.
//!
//! This module is behind the `login` cargo feature. It adds the part that a web application
//! with users needs and that the bearer token layer ([`BearerLayer`]) does not have: sending the browser to the provider, completing the login, keeping a session and
//! logging out.
//!
//! # How it works
//!
//! * The login uses the authorization code flow with PKCE (`S256`), a `state` and a `nonce`.
//! * The ID token is validated like any other token of this crate: signature against the
//!   provider's keys, algorithm allow-list, issuer, audience (the client ID), `exp` and
//!   `nbf`. On top of that the nonce must match the login, and with several audiences the
//!   authorized party must be this client.
//! * The session is stateless. The claims of the ID token go into a cookie that is
//!   encrypted and authenticated with AES-256-GCM. The cookie is `HttpOnly`, `SameSite=Lax`
//!   and, when the redirect URI uses HTTPS, `Secure` with the `__Host-` prefix.
//! * Only paths of the application are accepted as places to return to after the login.
//!
//! # Limits
//!
//! * A stateless session cannot be revoked before it ends. Keep
//!   [`SessionBuilder::max_age`] short. With the `sessions` feature the session can live in a store
//!   instead, see `LoginBuilder::session_store`: it can then be revoked, and the logout ends it
//!   for good.
//! * Without a store, access and refresh tokens are not kept. With one, the access token is kept
//!   and handlers can use it, and the layer refreshes it before it expires if the provider issued
//!   a refresh token. The claims are renewed only if the provider sends an ID token with the
//!   refresh. After the session ends, the user logs in again, which is silent as long as the
//!   provider session lasts.
//! * With a session store, the provider can end sessions itself with a back-channel logout, see
//!   `StoredSessionBuilder::backchannel_logout_path`.
//! * Logging out ends the session of this application and, if the provider announces an
//!   end session endpoint, the session at the provider. With a session store it also revokes
//!   the tokens of the session at the provider, if that announces a revocation endpoint.
//!   Logout by `GET` can be triggered by any site, which at most logs the user out.
//!
//! # Example
//!
//! The login is configured with the builder, see [`OidcAuth::builder`](crate::OidcAuth::builder):
//!
//! ```
//! use axum_oidc_auth::{Host, OidcAuth};
//!
//! #[derive(Clone, serde::Serialize, serde::Deserialize)]
//! struct User {
//!     sub: String,
//!     email: Option<String>,
//! }
//!
//! let auth = OidcAuth::builder()
//!     .host(
//!         Host::builder("app.example")
//!             .provider("https://idp.example/realms/main")
//!             .login(|l| {
//!                 l.confidential_client("my-client", "a client secret, from a secret store")
//!                     .redirect_uri("https://app.example/auth/callback")
//!                     // At least 32 random bytes.
//!                     .session_secret("0123456789abcdef0123456789abcdef")
//!             }),
//!     )
//!     .build()?;
//!
//! // Add it to a router with `.layer(layer)`. Handlers take `Session<User>` as an extractor.
//! let layer = auth.login_layer::<User>()?;
//! # let _ = layer;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`BearerLayer`]: crate::BearerLayer
//! [`SessionBuilder::max_age`]: crate::builder::SessionBuilder::max_age

#[cfg(feature = "sessions")]
mod backchannel;
mod config;
#[cfg(feature = "store-conformance")]
pub mod conformance;
mod cookie;
mod crypto;
mod flow;
mod layer;
#[cfg(feature = "sessions")]
mod refresh;
#[cfg(feature = "sessions")]
mod revoke;
mod session;
#[cfg(feature = "sessions")]
mod store;
#[cfg(feature = "sessions")]
mod stored;
mod token_endpoint;
mod userinfo;

pub use config::ClientAuth;
pub(crate) use config::LoginConfig;
pub(crate) use config::is_reserved_authorization_param;
pub(crate) use crypto::SealingKey;
pub(crate) use layer::{OidcLoginLayer, OidcLoginService};
#[cfg(feature = "sessions")]
pub use session::{AccessTokenError, RefreshFailure};
pub use session::{LoginRejection, OptionalSession, Session};
#[cfg(feature = "sessions")]
pub use store::{
    InMemorySessionStore, NewSession, ReplaceOutcome, SessionStore, StoreError, StoreFuture,
    StoredSession,
};
