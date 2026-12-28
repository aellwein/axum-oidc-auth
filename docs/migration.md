# Migrating from 2.x to 3.0

The builder, the layers and the sessions stay as they are. Users stay logged in. Only code that
implements a session store, or that looks into an `OidcError`, has to change. The crates of the
workspace are released together, so move all of them to 3.0.

## Session stores

`SessionStore::extend` is gone. Remove it from your store.

The futures now borrow their keys, so a store does not have to copy them:

```rust,ignore
// 2.x
fn load(&self, key: &str) -> StoreFuture<'_, Option<StoredSession>> {
    let key = key.to_owned();
    Box::pin(async move { self.fetch(&key).await })
}

// 3.0
fn load<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<StoredSession>> {
    Box::pin(async move { self.fetch(key).await })
}
```

A store with the old signatures still compiles once `extend` is removed. A store that wraps another
one and passes the key on needs the new signatures.

## Errors

The variants of `OidcError` that held a `String` hold an `ErrorDetail`. Matching with a wildcard,
such as `OidcError::JwksError(_)`, does not change. Code that built a variant from a `String`
uses `.into()`.

`Display` shows what failed, and no longer the cause. Walk the sources to see all of it:

```rust,ignore
let causes = std::iter::successors(std::error::Error::source(&error), |cause| cause.source());
for cause in causes {
    eprintln!("caused by: {cause}");
}
```

# Migrating from 1.x to 2.0

2.0 replaces the 1.x constructors with one builder, and removes them: `OidcAuthenticationLayer`,
`OidcAuthenticationService`, `AuthenticationConfigProvider`, `OidcLoginLayer`, `OidcLoginService`,
`LoginConfig` and `OidcConfiguration` are no longer public. The builder checks the whole configuration when
the server starts, reports every problem at once, and serves several hosts from one application.
This page maps each 1.x call to its place in the builder. For the concepts, see
[The builder](builder.md).

The sessions of the two versions do not mix: a session cookie of 1.x does not work with the builder,
because the keys of the builder are derived from the host as well (see
[Several hosts](builder.md#several-hosts)). Users log in once after the move.

## What is different

- **The host is part of the configuration.** `Host::builder("app.example")` names the host and port
  that the settings belong to. With a login, the host of the redirect URI must be this host.
- **Setters never fail.** A wrong value is reported by `build()`, together with all the others, with
  the host and the field.
- **Values that look alike are types.** A client ID, a client secret, a session secret and a redirect
  URI are `ClientId`, `ClientSecret`, `SessionSecret` and `RedirectUri`. A `&str` or a `String` works
  wherever one is wanted.
- **The audience is still required**, and so is a client for the login. The session secret must have
  at least 32 bytes.
- **The layers come from the built `OidcAuth`**: `auth.bearer_layer::<Claims>()?` and
  `auth.login_layer::<User>()?`.

## Bearer tokens

| 1.x                                             | 2.0                                                   |
|-------------------------------------------------|-------------------------------------------------------|
| `OidcAuthenticationLayer::new(config)`          | `OidcAuth::builder()...build()?.bearer_layer::<T>()?` |
| `OidcAuthenticationLayer::with_cache(c, cache)` | `OidcAuth::builder().cache(cache)`                    |
| `get_provider_url`                              | `Host::provider(url)`                                 |
| `get_openid_configuration_url`: `None`          | `Host::discovery_default()`                           |
| `get_openid_configuration_url`: `Some(url)`     | `Host::discovery_url(url)`                            |
| `get_expected_issuer`                           | `Host::expected_issuer(issuer)`                       |
| `get_jwks_cache_ttl`                            | `Host::jwks_cache_ttl(ttl)`                           |
| `get_config_cache_ttl`                          | `Host::config_cache_ttl(ttl)`                         |
| `get_jwks_refresh_cooldown`                     | `Host::jwks_refresh_cooldown(cooldown)`               |
| `get_token_cache_max_ttl`                       | `bearer(\|b\| b.token_cache_max_ttl(ttl))`            |
| `get_expected_audience`                         | `bearer(\|b\| b.audience(a))`, once per audience      |
| `allow_any_audience`                            | `bearer(\|b\| b.allow_any_audience())`                |

## Browser login

`LoginConfig` and its `with_*` methods become the closure of `Host::login`. The options that only a
session store has are on the builder that `session_store` hands to its closure.

| 1.x                                         | 2.0                                                  |
|---------------------------------------------|------------------------------------------------------|
| `OidcLoginLayer::new(config)`               | `OidcAuth::builder()...build()?.login_layer::<T>()?` |
| `OidcLoginLayer::with_cache(config, cache)` | `OidcAuth::builder().cache(cache)`                   |
| `LoginConfig::new(issuer, id, uri, secret)` | `Host::provider(issuer)` and `login(\|l\| ..)` below |
| `id`, `with_client_secret(s)`               | `l.confidential_client(id, s)`                       |
| `id` without a secret                       | `l.public_client(id)`                                |
| `redirect_uri`                              | `l.redirect_uri(uri)`                                |
| `secret` (session secret)                   | `l.session_secret(secret)`, at least 32 bytes        |
| `with_client_auth`                          | `l.client_auth(auth)`                                |
| `with_scopes`                               | `l.scopes(scopes)`                                   |
| `with_authorization_param`                  | `l.authorization_param(name, value)`                 |
| `with_login_path`, `with_logout_path`       | `l.login_path(p)`, `l.logout_path(p)`                |
| `with_post_logout_redirect`                 | `l.post_logout_redirect(target)`                     |
| `with_require_login`                        | `l.require_login(bool)`                              |
| `with_secure_cookies`                       | `l.secure_cookies(bool)`                             |
| `with_store_id_token_hint`                  | `l.store_id_token_hint(bool)`                        |
| `with_userinfo`                             | `l.userinfo(bool)`                                   |
| `with_expected_issuer`                      | `Host::expected_issuer(issuer)`                      |
| `with_openid_configuration_url`             | `Host::discovery_url(url)`                           |
| `with_session_max_age` (cookie)             | `l.session(\|s\| s.max_age(d))`                      |
| `with_session_store(store)`                 | `l.session_store(store, \|s\| ..)`                   |
| `with_session_max_age` (store)              | `s.max_age(d)` in `session_store`                    |
| `with_session_idle_timeout`                 | `s.idle_timeout(d)` in `session_store`               |
| `with_refresh_leeway`                       | `s.refresh_leeway(d)` in `session_store`             |
| `with_token_revocation`                     | `s.token_revocation(bool)` in `session_store`        |
| `with_backchannel_logout_path`              | `s.backchannel_logout_path(p)` in `session_store`    |

## Before and after

1.x:

```rust
let config = LoginConfig::new(
    "https://idp.example/realms/main",
    "my-client",
    "https://app.example/auth/callback",
    secret,
)?
.with_client_secret(client_secret)
.with_scopes(["openid", "profile"]);

let layer = OidcLoginLayer::<User>::new(config);
```

2.0:

```rust
let auth = OidcAuth::builder()
    .host(
        Host::builder("app.example")
            .provider("https://idp.example/realms/main")
            .login(|l| {
                l.confidential_client("my-client", client_secret)
                    .redirect_uri("https://app.example/auth/callback")
                    .session_secret(secret)
                    .scopes(["openid", "profile"])
            }),
    )
    .build()?;

let layer = auth.login_layer::<User>()?;
```

## What stays

`Claims`, `Session`, `OidcError`, the `Cache` and `SessionStore` traits, `InMemoryCache`,
`InMemorySessionStore` and the Redis and Valkey store keep their meaning. The routes and
the checks of the login are the same.
