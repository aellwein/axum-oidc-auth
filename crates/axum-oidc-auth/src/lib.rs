//! OpenID Connect for [Axum](https://github.com/tokio-rs/axum): bearer token validation for APIs and
//! browser login with sessions for web applications.
//!
//! One builder, [`OidcAuth::builder`], configures both. A [`Host`] has a configuration, and the
//! configuration has an identity provider: a host can validate bearer tokens, log browsers in, or
//! both, and one application can serve several hosts, each with its own provider, client, secrets
//! and sessions. `build()` checks the whole configuration when the server starts and reports every
//! problem at once. See the [`builder`] module.
//!
//! # Features
//!
//! - **Bearer token layer**: validates JWTs against the provider's keys, with issuer, audience,
//!   `exp` and `nbf` checks, and caches what it can.
//! - **Browser login** (cargo feature `login`): authorization code flow with PKCE, an encrypted
//!   session cookie and logout, see the `login` module.
//! - **Server-side sessions** (cargo feature `sessions`): the session lives in a store, so it can be
//!   revoked, and handlers can use the access token.
//! - **Pluggable cache**: a [`Cache`] trait, with an in-memory default.
//! - **Typed errors**: every failure maps to the right HTTP response.
//!
//! # Cargo features
//!
//! | Feature             | Default | What it adds                                                               |
//! |---------------------|---------|----------------------------------------------------------------------------|
//! | `login`             | off     | The login layer, `login::Session` and the settings of a login.             |
//! | `sessions`          | off     | Server-side sessions and the `login::SessionStore` trait. Implies `login`. |
//! | `store-conformance` | off     | The checks that every session store has to pass, for store authors.        |
//!
//! # What a token has to satisfy
//!
//! The bearer layer accepts a token only if all of this holds, and every check is on by default:
//!
//! - the signature verifies with a key from the provider's JWKS, and the algorithm is an
//!   asymmetric one (RSA, RSA-PSS, ECDSA or EdDSA),
//! - the issuer is the provider's issuer, bound to the provider URL: it must be the provider URL
//!   itself, unless [`HostBuilder::expected_issuer`] names another,
//! - the audience is one that [`BearerBuilder::audience`] names,
//! - `exp` has not passed and `nbf` has,
//! - the provider is reached over HTTPS (loopback hosts excepted).
//!
//! # Quick Start
//!
//! ```rust
//! use axum_oidc_auth::{Claims, Host, OidcAuth};
//!
//! let auth = OidcAuth::builder()
//!     .host(
//!         Host::builder("api.example")
//!             .provider("https://idp.example/realms/main")
//!             // Required: tokens must be issued for this audience.
//!             .bearer(|b| b.audience("my-api")),
//!     )
//!     .build()?;
//!
//! // Add it to a router with `.layer(layer)`. Handlers take `Claims` as an extractor.
//! let layer = auth.bearer_layer::<Claims>()?;
//! # let _ = layer;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use axum_core::extract::FromRequestParts;
use http::request::Parts;

// Module declarations
pub mod builder;
pub mod cache;
mod clock;
mod config;
pub mod error;
mod fetch;
mod jwks;
mod layer;
mod locks;
#[cfg(feature = "login")]
pub mod login;
mod token;
mod validation;

// Public re-exports for convenience
pub use builder::{
    BearerBuilder, BearerLayer, BearerService, BuildError, BuildProblem, Host, HostBuilder,
    OidcAuth, OidcAuthBuilder, UnknownHosts,
};
pub use cache::{Cache, CacheFuture, InMemoryCache};
pub use error::OidcError;

/// Default JWT claims structure.
///
/// This provides a basic claims structure that can be used out-of-the-box.
/// For custom claims, implement your own struct that derives `serde::Deserialize` and `serde::Serialize`.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct Claims {
    /// Subject (user identifier)
    pub sub: String,
}

impl<S: Sync> FromRequestParts<S> for Claims {
    type Rejection = OidcError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| {
                OidcError::ConfigurationError(
                    "the authentication layer is not installed for this route, or it was set up for other claims"
                        .to_string(),
                )
            })
    }
}
