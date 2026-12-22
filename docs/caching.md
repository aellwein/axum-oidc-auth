# Caching

The bearer token layer caches what it learns about the provider, so a request does not need a
network call to the provider in the normal case:

- the OpenID configuration (24 hours by default),
- each signing key by its `kid` (1 hour by default),
- the result of a token validation, until the token expires but at most for
  `get_token_cache_max_ttl` (5 minutes by default; a zero duration turns it off).

The cache keys are typed, so the different kinds cannot be mixed up. The lifetimes are configured
with the methods of `AuthenticationConfigProvider`, see [Bearer token validation](bearer-tokens.md).

## Custom Cache Backend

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
