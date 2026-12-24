# Bearer token validation

The bearer layer validates the JWT in the `Authorization: Bearer` header of every request against
the keys of your OpenID Connect provider and hands the claims to your handlers. For a web
application whose users log in with a browser, see [Browser login](login.md) instead. Both are
configured with [the builder](builder.md).

## Basic Usage

```rust
use axum::{routing::get, Router};
use axum_oidc_auth::{Claims, Host, OidcAuth};

async fn protected_handler(claims: Claims) -> String {
    format!("Hello, user {}!", claims.sub)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth = OidcAuth::builder()
        .host(
            Host::builder("api.example")
                .provider("https://your-oidc-provider.com")
                .bearer(|b| b.audience("my-api")),
        )
        .build()?;

    let app = Router::new()
        .route("/protected", get(protected_handler))
        .layer(auth.bearer_layer::<Claims>()?);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

## Custom Claims

Define your own claims structure and ask the layer for it:

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
struct CustomClaims {
    sub: String,
    email: String,
    roles: Vec<String>,
    exp: usize,
}

// Use with the layer, and take `CustomClaims` as the extractor of a handler.
let layer = auth.bearer_layer::<CustomClaims>()?;
```

## Configuration

The issuer in the OIDC configuration document must equal the provider URL, as OIDC Discovery
requires. A trailing slash is ignored. If your provider publishes another issuer, for example
a tenant-specific one, give it with `.expected_issuer(..)` on the host; the layer then uses it as is.

The provider URL, the configuration URL, and the JWKS URI must use HTTPS. Cleartext HTTP is
accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`), for local development.
`build()` refuses a cleartext provider, so the mistake shows when the server starts.

### Audience (required)

Name the audience your tokens are issued for with `bearer(|b| b.audience(..))`, and call it again
for more values. A token is accepted only if its `aud` claim names one of them. Without it, a token
that the issuer minted for another client or API, or an ID token, would pass.

If no audience is configured, `build()` fails. To accept any audience on purpose, for example for
an issuer that is dedicated to this service, call `allow_any_audience()` instead.

### Discovery and cache lifetimes

```rust
use std::time::Duration;

Host::builder("api.example")
    .provider("https://your-oidc-provider.com")
    // Where the configuration document is, if it is not under /.well-known.
    .discovery_url("https://your-oidc-provider.com/custom/openid-configuration")
    .jwks_cache_ttl(Duration::from_secs(3600))
    .bearer(|b| b.audience("my-api"))
```

### Configuration from the environment

Read the values yourself and hand them to the builder. A value that is missing or wrong is
reported by `build()` with its host and setting, or by your own code before:

```rust
let provider = std::env::var("OIDC_PROVIDER_URL")?;

let host = Host::builder("api.example")
    .provider(provider)
    .bearer(|b| b.audience(std::env::var("OIDC_AUDIENCE").unwrap_or_default()));
```

See also [Caching](caching.md) for the cache lifetimes and [Providers](providers.md) for
provider-specific settings.
