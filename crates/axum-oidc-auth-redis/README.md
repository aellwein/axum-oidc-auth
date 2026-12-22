# axum-oidc-auth-redis

A Redis and Valkey session store and cache for [axum-oidc-auth](https://github.com/aellwein/axum-oidc-auth).
Several instances of an application share their sessions, so a login, a refresh, a logout and a
back-channel logout hold for all of them.

```rust
let client = redis::Client::open("redis://valkey.internal:6379/0")?;
let manager = redis::aio::ConnectionManager::new(client).await?;

let config = LoginConfig::new(issuer, client_id, redirect_uri, secret)?
    .with_session_store(Arc::new(RedisSessionStore::new(manager).with_prefix("my-app")));
```

`RedisCache` is the same for the cache of the layers (the OpenID configuration, the signing keys and
validated tokens), so the instances fetch them once:

```rust
let layer = OidcAuthenticationLayer::<_, Claims>::with_cache(config, Arc::new(RedisCache::new(manager)));
```

The documentation on [docs.rs](https://docs.rs/axum-oidc-auth-redis) says how the sessions are
kept and what the server needs: no eviction of keys with an expiry, the primary only, and no
Redis Cluster. The store is tested against Valkey.

The crate is released together with axum-oidc-auth, under the same version.

## License

Apache-2.0, like axum-oidc-auth.
