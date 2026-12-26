# Axum OIDC Auth

[![Crates.io](https://img.shields.io/crates/v/axum-oidc-auth.svg)](https://crates.io/crates/axum-oidc-auth)
[![Documentation](https://docs.rs/axum-oidc-auth/badge.svg)](https://docs.rs/axum-oidc-auth)
[![codecov](https://codecov.io/gh/aellwein/axum-oidc-auth/graph/badge.svg?token=oMsLz7f3UJ)](https://codecov.io/gh/aellwein/axum-oidc-auth)
[![License](https://img.shields.io/crates/l/axum-oidc-auth.svg)](https://github.com/aellwein/axum-oidc-auth/blob/main/LICENSE)

A configurable OIDC (OpenID Connect) authentication layer for [Axum](https://github.com/tokio-rs/axum) web applications. This crate provides JWT token validation with intelligent caching for optimal performance and supports pluggable cache backends.

## Features

- **One builder**: `OidcAuth::builder()` configures bearer tokens, login and sessions for one host or
  several, and `build()` reports every mistake at once.
- **Bearer token layer**: validates JWTs against the provider's keys, with issuer, audience,
  `exp` and `nbf` checks, and caches what it can.
- **Browser login** (feature `login`): authorization code flow with PKCE, an encrypted session
  cookie and logout.
- **Server-side sessions** (feature `sessions`): keep the session in a store instead of the cookie,
  so it can be revoked, and use the access token in handlers. See
  [Browser login](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/login.md).
- **Shared sessions** ([axum-oidc-auth-redis](https://github.com/aellwein/axum-oidc-auth/tree/main/crates/axum-oidc-auth-redis)):
  a session store for Redis and Valkey, so several instances share their sessions.
  [axum-oidc-auth-postgres](https://github.com/aellwein/axum-oidc-auth/tree/main/crates/axum-oidc-auth-postgres)
  is the same for PostgreSQL.
- **Pluggable cache**: an async `Cache` trait, with a Redis and Valkey cache in `axum-oidc-auth-redis`, or your own backend.
- **Typed errors**: every failure maps to the right HTTP response.

## Quick start

Add the crate to your `Cargo.toml`:

```toml
[dependencies]
axum-oidc-auth = "2"
```

Validate bearer tokens on a route:

```rust
use axum::{routing::get, Router};
use axum_oidc_auth::{Claims, Host, OidcAuth};

async fn protected(claims: Claims) -> String {
    format!("Hello, user {}!", claims.sub)
}

let auth = OidcAuth::builder()
    .host(
        Host::builder("api.example")
            .provider("https://your-oidc-provider.com")
            .bearer(|b| b.audience("my-api")),
    )
    .build()?;

let app = Router::new()
    .route("/protected", get(protected))
    .layer(auth.bearer_layer::<Claims>()?);
```

The audience is required, and `build()` reports every mistake in the configuration when the server
starts. For users who log in with a browser, enable the `login` feature, see
[Browser login](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/login.md). One `OidcAuth`
can serve several hosts, each with its own provider and sessions, see
[The builder](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/builder.md). Coming from 1.x? See
[Migrating from 1.x](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/migration.md).

## Documentation

- [The builder](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/builder.md): how to configure bearer, login and sessions,
  and to serve several hosts from one application.
- [Migrating from 1.x](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/migration.md): where each 1.x call is in the builder.
- [Bearer token validation](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/bearer-tokens.md): usage, custom claims, issuer, audience and
  configuration.
- [Browser login](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/login.md): the `login` feature, how it is secured, server-side sessions and
  what the limits are.
- [Caching](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/caching.md): what is cached, for how long, and custom cache backends.
- [Providers](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/providers.md): settings for Auth0, Keycloak and Google.
- [Changelog](https://github.com/aellwein/axum-oidc-auth/blob/main/crates/axum-oidc-auth/CHANGELOG.md): what changed in each release.
- API reference on [docs.rs](https://docs.rs/axum-oidc-auth).

All documentation is in [docs](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/README.md). To contribute, see
[CONTRIBUTING.md](https://github.com/aellwein/axum-oidc-auth/blob/main/CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](https://github.com/aellwein/axum-oidc-auth/blob/main/SECURITY.md).

## License

Apache-2.0, see [LICENSE](https://github.com/aellwein/axum-oidc-auth/blob/main/LICENSE).
