# Caching

The bearer token layer caches what it learns about the provider, so a request does not need a
network call to the provider in the normal case:

- the OpenID configuration (24 hours by default),
- each signing key by its `kid` (1 hour by default),
- the result of a token validation, until the token expires but at most for
  `token_cache_max_ttl` (5 minutes by default; a zero duration turns it off).

The cache keys are typed, so the different kinds cannot be mixed up. The lifetimes are set on the
host: `jwks_cache_ttl`, `config_cache_ttl` and `jwks_refresh_cooldown`, and on the bearer part
`token_cache_max_ttl`, see [Bearer token validation](bearer-tokens.md). One cache is shared by all
the hosts of an `OidcAuth`, and its keys keep the providers and audiences apart. It holds the claims
as the token has them, so layers with different claims types can use it.

Requests that need a signing key which is not cached wait for one download of the keys. A key that
the provider does not publish gets `401`, and there is at most one download per
`jwks_refresh_cooldown`. While the provider's keys cannot be downloaded, such requests get `500`.

## Redis and Valkey

The crate `axum-oidc-auth-redis` has `RedisCache`, a `Cache` for Redis and Valkey:

```rust
use std::sync::Arc;

use axum_oidc_auth::OidcAuth;
use axum_oidc_auth_redis::RedisCache;

let client = redis::Client::open("redis://valkey.internal:6379/0")?;
let manager = redis::aio::ConnectionManager::new(client).await?;

let auth = OidcAuth::builder()
    .cache(Arc::new(RedisCache::new(manager)))
    .host(host)
    .build()?;
```

A token that one instance has validated is accepted by the others without another signature check
until its cache entry expires. If the server cannot be reached, the layers go to the provider
instead. Set a response timeout on the connection, because the cache is used on the request path.
The login layer uses the same cache.

## Custom Cache Backend

The cache is the trait `Cache`. Its methods are async, so a backend that is shared by several
instances, such as Redis or Valkey, can serve it. The instances then fetch the OpenID
configuration and the signing keys once, and a token that one instance has validated is accepted
by the others without another signature check, for as long as it is cached.

```rust
use std::{sync::Arc, time::Duration};

use axum_oidc_auth::{Cache, CacheFuture, OidcAuth};

struct RedisCache {
    client: redis::Client,
}

impl Cache for RedisCache {
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<String>> {
        Box::pin(async move {
            // Your GET. An error is a miss.
            todo!()
        })
    }

    fn set<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheFuture<'a, ()> {
        Box::pin(async move {
            // Your SET with a TTL. An error drops the value.
            todo!()
        })
    }

    // Optional. The default checks and then sets. `SET key value NX PX <ttl>` does it in one step.
    // fn set_if_absent<'a>(...) -> CacheFuture<'a, bool>
}

// Use the custom cache
let redis_cache = Arc::new(RedisCache::new("redis://localhost"));
let auth = OidcAuth::builder().cache(redis_cache).host(host).build()?;
```

Rules for an implementation:

- `get` never returns an entry whose lifetime has passed.
- The methods cannot fail. A backend that is down answers a miss and drops what it is given, which
  only costs a request to the provider. Put a timeout on the backend: the methods run on the
  request path.
- The values hold the claims of validated tokens. Treat them like the tokens themselves, and
  protect a shared backend accordingly. The keys are SHA-256 digests, so they do not reveal a token.
