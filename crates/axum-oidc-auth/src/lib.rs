//! Axum OIDC Authentication Layer
//!
//! This crate provides a configurable OIDC (OpenID Connect) authentication layer for Axum applications.
//! It supports JWT token validation with caching for improved performance and includes pluggable cache backends.
//!
//! # Features
//!
//! - **Automatic Token Validation**: Validates JWT tokens against OIDC provider's JWKS
//! - **Multi-tier Caching**: Caches OIDC configuration, individual JWK keys, and token validation results
//! - **Type-safe Cache Keys**: Prevents mixing different cache key types
//! - **Pluggable Cache Backends**: Implement custom cache strategies (Redis, database, etc.)
//! - **Configurable TTL**: Control cache lifetimes for different data types
//! - **Proper Error Handling**: Comprehensive error types with appropriate HTTP responses
//! - **Browser login** (cargo feature `login`): authorization code flow with PKCE and encrypted
//!   session cookies, see the `login` module
//!
//! # The builder
//!
//! [`OidcAuth::builder`] configures the bearer layer, the login and the sessions in one place, for
//! one host or for several, and `build()` reports every problem in the configuration at once. See
//! the [`builder`] module.
//!
//! # Cargo features
//!
//! | Feature | Default | What it adds                                                          |
//! |---------|---------|-----------------------------------------------------------------------|
//! | `login` | off     | The `login` module: `OidcLoginLayer`, `Session` and `LoginConfig`.    |
//!
//! # What a token has to satisfy
//!
//! The layer accepts a token only if all of this holds, and every check is on by default:
//!
//! - the signature verifies with a key from the provider's JWKS, and the algorithm is an
//!   asymmetric one (RSA, RSA-PSS, ECDSA or EdDSA),
//! - the issuer is the provider's issuer, bound to the provider URL: it must be the provider
//!   URL itself, unless [`AuthenticationConfigProvider::get_expected_issuer`] names another,
//! - the audience is one that [`AuthenticationConfigProvider::get_expected_audience`] names,
//! - `exp` has not passed and `nbf` has,
//! - the provider is reached over HTTPS (loopback hosts excepted).
//!
//! # Quick Start
//!
//! ```rust
//! use axum_oidc_auth::{OidcAuthenticationLayer, AuthenticationConfigProvider, Claims};
//! use std::time::Duration;
//!
//! #[derive(Clone)]
//! struct MyConfig;
//!
//! impl AuthenticationConfigProvider for MyConfig {
//!     fn get_provider_url(&self) -> String {
//!         "https://your-oidc-provider.com".to_string()
//!     }
//!     
//!     fn get_openid_configuration_url(&self) -> Option<String> {
//!         None // Uses default /.well-known/openid-configuration
//!     }
//!
//!     // Required: tokens must be issued for this audience.
//!     fn get_expected_audience(&self) -> Option<Vec<String>> {
//!         Some(vec!["my-api".to_string()])
//!     }
//! }
//!
//! let layer = OidcAuthenticationLayer::<MyConfig, Claims>::new(MyConfig);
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
pub mod config;
pub mod error;
mod fetch;
mod jwks;
pub mod layer;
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
pub use config::{AuthenticationConfigProvider, OidcConfiguration};
pub use error::OidcError;
pub use layer::{OidcAuthenticationLayer, OidcAuthenticationService};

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
