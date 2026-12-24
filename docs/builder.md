# The builder

`OidcAuth::builder()` is the one place where the authentication of an application is configured, for
bearer tokens and for browser login. It follows the shape of the problem: a **host** has a
**configuration**, and the configuration has an **identity provider**.

```text
Host  ->  Config (bearer, login, sessions)  ->  IdP
```

## One host

```rust
use axum::{routing::get, Router};
use axum_oidc_auth::{Claims, Host, OidcAuth};

async fn protected(claims: Claims) -> String {
    format!("Hello, user {}!", claims.sub)
}

let auth = OidcAuth::builder()
    .host(
        Host::builder("api.example")
            .provider("https://idp.example/realms/main")
            .bearer(|b| b.audience("my-api")),
    )
    .build()?;

let app = Router::new()
    .route("/protected", get(protected))
    .layer(auth.bearer_layer::<Claims>()?);
```

- `Host::builder("api.example")` names the host (and port, if it is not the default) that the
  settings belong to.
- `.provider(..)` is the URL of the identity provider. It is the issuer, unless
  `.expected_issuer(..)` says otherwise, and the configuration is found at
  `/.well-known/openid-configuration` unless `.discovery_url(..)` says otherwise.
- `.bearer(|b| ..)` is the configuration of the bearer layer. The audience is required: a token is
  accepted only if its `aud` claim names one of the audiences, or if `allow_any_audience()` says that
  any will do.

The closures `bearer`, `login` and `session` receive a sub-builder and return it, so the options of
each part stay together and the part can be left out.

## Browser login

```rust
use axum_oidc_auth::{Host, OidcAuth, login::Session};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct User {
    sub: String,
}

let auth = OidcAuth::builder()
    .host(
        Host::builder("app.example")
            .provider("https://idp.example/realms/main")
            .login(|l| {
                l.confidential_client("my-client", std::env::var("CLIENT_SECRET")?)
                    .redirect_uri("https://app.example/auth/callback")
                    .session_secret(std::env::var("SESSION_SECRET")?)
                    .require_login(true)
            }),
    )
    .build()?;

let app = Router::new()
    .route("/me", get(me))
    .layer(auth.login_layer::<User>()?);
```

The host of the redirect URI must be the host that the settings belong to, because the callback has
to arrive where the login started. For the flow, the cookie and its limits, see
[Browser login](login.md). The 1.x calls of the login are listed with their builder counterparts in
[Migrating from 1.x](migration.md).

A host can have a bearer layer and a login. Both are made from the same `OidcAuth`, and a host
without bearer settings is not known to the bearer layer, and the other way round.

### Server-side sessions

With the feature `sessions`, `session_store` keeps the sessions in a store, and its closure has the
options that only a store has:

```rust
use std::{sync::Arc, time::Duration};
use axum_oidc_auth::login::InMemorySessionStore;

Host::builder("app.example")
    .provider("https://idp.example/realms/main")
    .login(|l| {
        l.confidential_client("my-client", client_secret)
            .redirect_uri("https://app.example/auth/callback")
            .session_secret(session_secret)
            .session_store(Arc::new(InMemorySessionStore::new()), |s| {
                s.idle_timeout(Duration::from_secs(1800))
                    .backchannel_logout_path("/auth/backchannel-logout")
            })
    })
```

Keeping the session in the cookie is the default. `session(|s| s.max_age(..))` sets its lifetime,
and it cannot be combined with `session_store`.

## Several hosts

One `OidcAuth` can serve several hosts. The host of the request chooses the configuration, and every
host has its own provider, client, secrets, routes and sessions.

```rust
use axum_oidc_auth::{Host, OidcAuth, UnknownHosts};

let auth = OidcAuth::builder()
    .host(
        Host::builder("app.example")
            .provider("https://idp.example/realms/main")
            .login(|l| l.confidential_client("client-a", secret_a)
                .redirect_uri("https://app.example/auth/callback")
                .session_secret(session_secret)),
    )
    .host(
        Host::builder("app.example.org")
            .provider("https://other-idp.example")
            .login(|l| l.confidential_client("client-b", secret_b)
                .redirect_uri("https://app.example.org/auth/callback")
                .session_secret(session_secret)),
    )
    .unknown_hosts(UnknownHosts::allow_paths(["/healthz"]))
    .build()?;
```

- **Matching.** The host is read from the authority of an absolute request URI, or else the `Host`
  header. It is compared in lower case and without the default port (`:443`, and `:80` for a host
  with a login on plain HTTP). There are no wildcard hosts, and two hosts that answer to the same
  name are refused by `build()`.
- **Unknown hosts.** With several hosts, `unknown_hosts(..)` is required. A request for a host that
  nobody declared gets `400`. `UnknownHosts::allow_paths([..])` also lets exactly the listed paths
  through for `GET` and `HEAD`, without a session or claims, for health probes that come with the
  address of the pod. Nothing else passes: the client chooses the `Host` header, so a pass-through of
  other routes would skip the authentication of the whole application. There is no catch-all host.
- **Behind a proxy.** `trust_forwarded_host()` reads `X-Forwarded-Host` instead of `Host`, for a proxy
  that cannot pass `Host` on. It is off by default, because a client can send the header itself. The
  header has to be there once, with one value, and the value must be a declared host. Use it only
  if the proxy sets the header and removes what the client sent.
- **Isolation.** The keys that seal the login state, the session cookie and the stored sessions are
  derived from the session secret and from the host, the provider and the client. A session of one
  host is refused on another, also with the same secret and the same store. A back-channel logout
  ends only the sessions of the host that it was sent to. A host leaves a stored record alone that it
  cannot open, because it may belong to another host that shares the store.
- **One host.** With a single host every request is served by it, and the `Host` header is not
  looked at.

## Mistakes are found at startup

Setters never fail. `build()` checks everything and returns all the problems, each with the host and
the field:

```rust
let error = OidcAuth::builder()
    .host(Host::builder("api.example").provider("http://idp.example").bearer(|b| b))
    .build()
    .unwrap_err();

// The cleartext provider and the missing audience are both reported.
assert_eq!(error.problems().len(), 2);
```

The layers are made from the checked `OidcAuth`, so a server that starts has a configuration that
passed all of this.

## Shared settings

- `OidcAuth::builder().cache(cache)` sets the `Cache` that the hosts share, see [Caching](caching.md).
  A cached token is keyed with its issuer and audiences, and the provider's documents with their
  URL, so hosts at different providers do not read each other's entries.
- The cache lifetimes of a host are on the host: `jwks_cache_ttl`, `config_cache_ttl` and
  `jwks_refresh_cooldown`.

## Adding options later

Options are methods with defaults, and the builder types are `#[non_exhaustive]`, so a new release
can add an option without breaking a configuration that was written before it. Traits such as `Cache`
and `SessionStore` get new methods only with a default.
