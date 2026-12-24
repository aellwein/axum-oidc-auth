//! One builder for the configuration of the layers.
//!
//! [`OidcAuth::builder`] starts the configuration. It takes one [`Host`] configuration for the
//! host the application serves, and `build()` checks all of it and reports every problem at once.
//! The layers are then made from the [`OidcAuth`] that it returns.
//!
//! ```
//! use std::time::Duration;
//!
//! use axum_oidc_auth::{Claims, Host, OidcAuth};
//!
//! let auth = OidcAuth::builder()
//!     .host(
//!         Host::builder("api.example")
//!             .provider("https://idp.example/realms/main")
//!             .discovery_default()
//!             .jwks_cache_ttl(Duration::from_secs(600))
//!             .bearer(|b| b.audience("my-api")),
//!     )
//!     .build()?;
//!
//! let layer = auth.bearer_layer::<Claims>()?;
//! # let _ = layer;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Mistakes are found when the server starts, not at the first request:
//!
//! ```
//! use axum_oidc_auth::{Host, OidcAuth};
//!
//! let error = OidcAuth::builder()
//!     .host(Host::builder("api.example").provider("http://idp.example").bearer(|b| b))
//!     .build()
//!     .unwrap_err();
//!
//! // The cleartext provider and the missing audience are both reported.
//! assert_eq!(error.problems().len(), 2);
//! ```
//!
//! # Several hosts
//!
//! With one host, every request is served by it, and the `Host` header is not looked at. With
//! several, the host of the request chooses the configuration, and every host has its own provider,
//! client, secrets, routes and sessions. What a host has sealed (the login state, the session
//! cookie, the sessions in a store) cannot be opened by another host, also with the same secret and
//! the same store.
//!
//! ```
//! use axum_oidc_auth::{Host, OidcAuth, UnknownHosts};
//!
//! let host = |name: &str, provider: &str| {
//!     Host::builder(name)
//!         .provider(provider)
//!         .bearer(|b| b.audience("my-api"))
//! };
//! let auth = OidcAuth::builder()
//!     .host(host("api.example", "https://idp.example"))
//!     .host(host("api.example.org", "https://other-idp.example"))
//!     // What happens to a request for any other host: health probes send the address of the pod.
//!     .unknown_hosts(UnknownHosts::allow_paths(["/healthz"]))
//!     .build()?;
//! # let _ = auth;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A request for a host that nobody declared gets `400`, or passes if its path is on the list of
//! [`UnknownHosts::allow_paths`]. Nothing else passes: the client chooses the `Host` header, so a
//! pass-through would skip the authentication of the whole application.
//! [`OidcAuthBuilder::trust_forwarded_host`] reads `X-Forwarded-Host` instead, for a proxy that
//! cannot pass `Host` on.

mod auth;
mod dispatch;
mod error;
mod host;
mod layer;
#[cfg(feature = "login")]
mod login;
#[cfg(feature = "login")]
mod login_layer;
mod types;

pub use auth::{OidcAuth, OidcAuthBuilder};
pub use dispatch::UnknownHosts;
pub use error::{BuildError, BuildProblem};
pub use host::{BearerBuilder, Host, HostBuilder};
pub use layer::{BearerLayer, BearerService};
#[cfg(feature = "sessions")]
pub use login::StoredSessionBuilder;
#[cfg(feature = "login")]
pub use login::{LoginBuilder, SessionBuilder};
#[cfg(feature = "login")]
pub use login_layer::{LoginLayer, LoginService};
#[cfg(feature = "login")]
pub use types::{ClientId, ClientSecret, RedirectUri, SessionSecret};
pub use types::{DiscoveryUrl, HostName, ProviderUrl, ValueError};
