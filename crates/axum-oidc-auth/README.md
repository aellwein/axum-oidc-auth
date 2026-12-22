# Axum OIDC Auth

[![Crates.io](https://img.shields.io/crates/v/axum-oidc-auth.svg)](https://crates.io/crates/axum-oidc-auth)
[![Documentation](https://docs.rs/axum-oidc-auth/badge.svg)](https://docs.rs/axum-oidc-auth)
[![codecov](https://codecov.io/gh/aellwein/axum-oidc-auth/graph/badge.svg?token=oMsLz7f3UJ)](https://codecov.io/gh/aellwein/axum-oidc-auth)
[![License](https://img.shields.io/crates/l/axum-oidc-auth.svg)](LICENSE)

A configurable OIDC (OpenID Connect) authentication layer for [Axum](https://github.com/tokio-rs/axum) web applications. This crate provides JWT token validation with intelligent caching for optimal performance and supports pluggable cache backends.

> This crate is a maintained fork of [`axum-oidc-layer`](https://github.com/adiepenbrock/axum-oidc-layer)
> by Andreas Diepenbrock. It keeps the bearer token layer and adds a security review's fixes
> (see the changelog of the pull requests) and a browser login flow. Thanks to the original author.

## Features

- **Automatic JWT Validation**: Validates JWT tokens against OIDC provider's JWKS
- **Issuer and Audience Validation**: Validates `iss` and configured `aud` claims
- **Multi-Tier Caching**: 
  - OIDC configuration caching (24h default TTL)
  - Individual JWK key caching by `kid` (1h default TTL)
  - Token validation result caching (based on token expiration)
- **Type-Safe Cache Keys**: Prevents mixing different cache key types
- **Pluggable Cache Backends**: Implement custom strategies (Redis, database, etc.)
- **Configurable TTL**: Control cache lifetimes for different data types
- **Comprehensive Error Handling**: Detailed error types with appropriate HTTP responses
- **Rust Idiomatic**: Zero-cost abstractions with compile-time safety

## Quick Start

Add to your `Cargo.toml`:

```toml
[dependencies]
axum-oidc-auth = "0.1"
axum = "0.8"
tokio = { version = "1.0", features = ["full"] }
```

### Basic Usage

```rust
use axum::{routing::get, Router};
use axum_oidc_auth::{OidcAuthenticationLayer, AuthenticationConfigProvider, Claims};
use std::time::Duration;

#[derive(Clone)]
struct AppConfig {
    oidc_provider_url: String,
}

impl AuthenticationConfigProvider for AppConfig {
    fn get_provider_url(&self) -> String {
        self.oidc_provider_url.clone()
    }
    
    fn get_openid_configuration_url(&self) -> Option<String> {
        None // Uses /.well-known/openid-configuration
    }
    
    // Optional: customize cache TTL
    fn get_jwks_cache_ttl(&self) -> Duration {
        Duration::from_secs(3600) // 1 hour
    }

    fn get_expected_audience(&self) -> Option<Vec<String>> {
        Some(vec!["my-api".to_string()])
    }
}

async fn protected_handler(claims: Claims) -> String {
    format!("Hello, user {}!", claims.sub)
}

#[tokio::main]
async fn main() {
    let config = AppConfig {
        oidc_provider_url: "https://your-oidc-provider.com".to_string(),
    };

    let app = Router::new()
        .route("/protected", get(protected_handler))
        .layer(OidcAuthenticationLayer::<AppConfig, Claims>::new(config));

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

### Custom Claims

Define your own claims structure:

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
struct CustomClaims {
    sub: String,
    email: String,
    roles: Vec<String>,
    exp: usize,
}

// Use with the layer
let layer = OidcAuthenticationLayer::<AppConfig, CustomClaims>::new(config);
```

### Custom Cache Backend

Implement your own cache (e.g., Redis):

```rust
use axum_oidc_auth::{JwksCache, OidcAuthenticationLayer};
use std::time::Duration;

struct RedisCache {
    client: redis::Client,
}

impl JwksCache for RedisCache {
    fn get(&self, key: &str) -> Option<String> {
        // Your Redis GET implementation
        todo!()
    }
    
    fn set(&self, key: &str, value: String, ttl: Duration) {
        // Your Redis SET with TTL implementation
        todo!()
    }
}

// Use custom cache
let redis_cache = Arc::new(RedisCache::new("redis://localhost"));
let layer = OidcAuthenticationLayer::with_cache(config, redis_cache);
```

## Configuration

The issuer in the OIDC configuration document must equal the provider URL, as OIDC Discovery
requires. A trailing slash is ignored. If your provider publishes another issuer, for example
a tenant-specific one, return it from `get_expected_issuer`; the layer then uses it as is.

The provider URL, the configuration URL, and the JWKS URI must use HTTPS. Cleartext HTTP is
accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`), for local development.

### Audience (required)

Return the audience your tokens are issued for from `get_expected_audience`. A token is
accepted only if its `aud` claim names one of these values. Without it, a token that the
issuer minted for another client or API, or an ID token, would pass.

If no audience is configured, the layer rejects every request with a configuration error
(500). To accept any audience on purpose, for example for an issuer that is dedicated to
this service, return `true` from `allow_any_audience`.

### Environment-Based Configuration

```rust
#[derive(Clone)]
struct EnvConfig;

impl AuthenticationConfigProvider for EnvConfig {
    fn get_provider_url(&self) -> String {
        std::env::var("OIDC_PROVIDER_URL")
            .expect("OIDC_PROVIDER_URL must be set")
    }
    
    fn get_openid_configuration_url(&self) -> Option<String> {
        std::env::var("OIDC_CONFIG_URL").ok()
    }
    
    fn get_jwks_cache_ttl(&self) -> Duration {
        Duration::from_secs(
            std::env::var("JWKS_CACHE_TTL")
                .unwrap_or_else(|_| "3600".to_string())
                .parse()
                .unwrap_or(3600)
        )
    }
}
```

## Browser login (feature `login`)

The layers above validate bearer tokens. For a web application whose users log in with a
browser, enable the `login` feature:

```toml
axum-oidc-auth = { version = "0.1", features = ["login"] }
```

`OidcLoginLayer` serves the login itself: `/auth` sends the browser to the provider, the path
of the redirect URI completes the login, and `/auth/logout` ends the session. Handlers get the
user through the `Session<T>` and `OptionalSession<T>` extractors.

```rust,ignore
use axum_oidc_auth::login::{LoginConfig, OidcLoginLayer, Session};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct User {
    sub: String,
    email: Option<String>,
}

async fn me(session: Session<User>) -> String {
    session.claims.email.unwrap_or(session.claims.sub)
}

let config = LoginConfig::new(
    "https://idp.example/realms/main", // the issuer
    "my-client",                       // client ID, also the audience of the ID token
    "https://app.example/auth/callback", // registered at the provider
    std::env::var("SESSION_SECRET")?,  // at least 32 random bytes, shared by all instances
)?
.with_client_secret(std::env::var("CLIENT_SECRET")?)
.with_require_login(true); // send every visitor without a session to the login

let app = Router::new()
    .route("/me", get(me))
    .layer(OidcLoginLayer::<User>::new(config));
```

How it is secured:

- Authorization code flow with PKCE (`S256`), `state` and `nonce`. The login state is kept in a
  short-lived encrypted cookie and used up by the callback.
- ID tokens go through the same checks as bearer tokens (algorithm allow-list, signature,
  issuer, audience = client ID, `exp`, `nbf`). The nonce must match, and with several audiences
  `azp` must be the client.
- The session is stateless: an AES-256-GCM encrypted cookie that is `HttpOnly`, `SameSite=Lax`
  and, over HTTPS, `Secure` with the `__Host-` prefix. Cookies are bound to their purpose, so a
  login cookie is not accepted as a session.
- After the login the browser returns only to paths of your own site, never to another host.
- HTTPS is required for the provider and the redirect URI, loopback hosts excepted.

Limits to know about: a stateless session cannot be revoked before it ends, so keep
`with_session_max_age` short (default 30 minutes). Access and refresh tokens are not kept and
the session is not refreshed. Claims are a snapshot from the login. Logout by `GET` can be
triggered by any site and at most logs the user out.

### Popular OIDC Providers

<details>
<summary><b>Auth0</b></summary>

```rust
impl AuthenticationConfigProvider for Auth0Config {
    fn get_provider_url(&self) -> String {
        format!("https://{}.auth0.com", self.domain)
    }
    
    fn get_openid_configuration_url(&self) -> Option<String> {
        Some(format!("https://{}.auth0.com/.well-known/openid-configuration", self.domain))
    }
}
```
</details>

<details>
<summary><b>Keycloak</b></summary>

```rust
impl AuthenticationConfigProvider for KeycloakConfig {
    fn get_provider_url(&self) -> String {
        format!("{}/realms/{}", self.base_url, self.realm)
    }
    
    fn get_openid_configuration_url(&self) -> Option<String> {
        Some(format!("{}/realms/{}/.well-known/openid-configuration", 
                    self.base_url, self.realm))
    }
}
```
</details>

<details>
<summary><b>Google</b></summary>

```rust
impl AuthenticationConfigProvider for GoogleConfig {
    fn get_provider_url(&self) -> String {
        "https://accounts.google.com".to_string()
    }
    
    fn get_openid_configuration_url(&self) -> Option<String> {
        Some("https://accounts.google.com/.well-known/openid-configuration".to_string())
    }
}
```
</details>

## Contributing

See [CONTRIBUTING.md](https://github.com/aellwein/axum-oidc-auth/blob/main/CONTRIBUTING.md). Security problems are reported privately, see [SECURITY.md](https://github.com/aellwein/axum-oidc-auth/blob/main/SECURITY.md). Changes between releases are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
