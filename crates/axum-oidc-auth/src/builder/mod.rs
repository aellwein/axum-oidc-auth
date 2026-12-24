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
//! This version takes exactly one host. The choice of the configuration by the host of the request
//! is still to come, and `build()` refuses more than one host until then.

mod auth;
mod error;
mod host;
mod layer;
#[cfg(feature = "login")]
mod login;
mod types;

pub use auth::{OidcAuth, OidcAuthBuilder};
pub use error::{BuildError, BuildProblem};
pub use host::{BearerBuilder, Host, HostBuilder};
pub use layer::{BearerLayer, BearerService};
#[cfg(feature = "sessions")]
pub use login::StoredSessionBuilder;
#[cfg(feature = "login")]
pub use login::{LoginBuilder, SessionBuilder};
#[cfg(feature = "login")]
pub use types::{ClientId, ClientSecret, RedirectUri, SessionSecret};
pub use types::{DiscoveryUrl, HostName, ProviderUrl, ValueError};
