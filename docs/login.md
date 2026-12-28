# Browser login (feature `login`)

The bearer layer validates tokens. For a web application whose users log in with a browser,
enable the `login` feature and configure a login on the host, see [The builder](builder.md):

```toml
axum-oidc-auth = { version = "3", features = ["login"] }
```

The login layer serves the login itself: `/auth` sends the browser to the provider, the path
of the redirect URI completes the login, and `/auth/logout` ends the session. Handlers get the
user through the `Session<T>` and `OptionalSession<T>` extractors.

```rust,ignore
use axum_oidc_auth::{Host, OidcAuth, login::Session};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct User {
    sub: String,
    email: Option<String>,
}

async fn me(session: Session<User>) -> String {
    session.claims.email.unwrap_or(session.claims.sub)
}

let auth = OidcAuth::builder()
    .host(
        Host::builder("app.example")
            .provider("https://idp.example/realms/main") // the issuer
            .login(|l| {
                // The client ID is also the audience of the ID token.
                l.confidential_client("my-client", std::env::var("CLIENT_SECRET")?)
                    // Registered at the provider. Its host is the host above.
                    .redirect_uri("https://app.example/auth/callback")
                    // At least 32 random bytes, shared by all instances.
                    .session_secret(std::env::var("SESSION_SECRET")?)
                    // Send every visitor without a session to the login.
                    .require_login(true)
            }),
    )
    .build()?;

let app = Router::new()
    .route("/me", get(me))
    .layer(auth.login_layer::<User>()?);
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

Limits to know about: a stateless session cannot be revoked before it ends, so keep its
`max_age` (`login(|l| l.session(|s| s.max_age(..)))`) short (default 30 minutes). Access and refresh tokens are not kept and
the session is not refreshed. Claims are a snapshot from the login. The `sessions` feature,
below, lifts these two limits.

### Logout

Sign out with a `POST` to the logout path, from a page of your own origin:

```html
<form method="post" action="/auth/logout">
  <button>Sign out</button>
</form>
```

Another site cannot log your users out:

- A `GET`, like every method but `POST`, gets `405 Method Not Allowed` with `Allow: POST`.
- A `POST` from another origin gets `403 Forbidden`. The session stays and no cookie is cleared.
  `POST` alone would not be enough: the logout clears the cookie also for a request that carries
  none, which is what a cross-site `POST` looks like with `SameSite=Lax`.
- The origin is judged by `Sec-Fetch-Site` (`same-origin` or `none`), so another subdomain of
  your site is refused too. A browser that does not send it is judged by `Origin`, which has to
  be the origin of the redirect URI. A request with neither header does not come from a current
  browser and is accepted.
- The back-channel logout of the provider is not affected.

**Upgrading from 2.0:** a plain link to the logout path gets `405` since 2.1.0. Replace it with
the form above. `strict_logout(false)` brings back the old behavior, where a link or a form on any
site can log a user out.

### Claims from the userinfo endpoint

Many providers keep the profile, the groups or the email out of the ID token. With
`userinfo(true)` the login asks the provider's `userinfo_endpoint` with the access token and
merges the answer into the claims, before they are read as your claims type. It works with both
kinds of session.

- A claim of the answer replaces one of the same name, except the ones that describe the token
  or the authentication (`iss`, `aud`, `exp`, `iat`, `nbf`, `nonce`, `azp`, `at_hash`, `c_hash`,
  `auth_time`, `acr`, `amr`, `sid`, `sub`).
- The `sub` of the answer must be the one of the ID token. A signed answer
  (`application/jwt`) is not supported.
- A login is refused if the endpoint cannot be used, because the claims would be incomplete.
  Nothing is asked if the provider announces no `userinfo_endpoint`, or issued no access token.
- With a session store the claims are renewed the same way at every refresh. A refresh that
  cannot reach the endpoint keeps the claims and still renews the tokens, and an answer for
  another subject ends the session.

## Server-side sessions (feature `sessions`)

With the `sessions` feature (which implies `login`), the session can live in a store on the
server instead of in the cookie:

```toml
axum-oidc-auth = { version = "3", features = ["sessions"] }
```

```rust,ignore
use std::sync::Arc;
use axum_oidc_auth::login::InMemorySessionStore;

Host::builder("app.example")
    .provider(issuer)
    .login(|l| {
        l.confidential_client(client_id, client_secret)
            .redirect_uri(redirect_uri)
            .session_secret(secret)
            .session_store(Arc::new(InMemorySessionStore::new()), |s| s)
    })
```

The closure of `session_store` has the options that only a store has (`max_age`, `idle_timeout`,
`refresh_leeway`, `token_revocation` and `backchannel_logout_path`). Without `session_store`
nothing changes: the stateless cookie is used, and `session(|s| s.max_age(..))` sets its lifetime.

- The cookie holds only a random identifier of 256 bits. The claims and the tokens are in the
  store, encrypted with the key derived from your session secret. The store key is a hash of
  the identifier, so someone who reads the store gets neither tokens nor usable cookies.
- A session can be revoked. The logout deletes it, and a cookie that was kept is dead. The
  logout also revokes the refresh token and the access token at the provider (RFC 7009), if the
  provider announces a `revocation_endpoint`, so that they are not good for anything after the
  logout. A provider that is down or slow cannot hold up the logout: the revocation has a time
  limit of 5 seconds, and a failure is only logged. `token_revocation(false)` switches it
  off, for a provider that revokes more than you want, such as every session of the user.
- Every login gets a new identifier, and ends the session that the browser had before.
- A session ends at its absolute limit (`max_age`, 6 hours by default with a store),
  or when it has not been used for the idle timeout (`idle_timeout`, 30 minutes by
  default), whichever comes first.
- The access token is available to handlers with `Session::access_token()`, which returns an
  error once it has expired. It is checked against the `at_hash` claim of the ID token when the
  claim is there. The refresh token is kept, and the layer uses it (see below). Handlers never
  get it.
- A cookie of the stateless kind is ignored once a store is set, so switching logs everybody
  out once.

### Sharing sessions between instances (Redis and Valkey)

`InMemorySessionStore` is for one instance. With several instances, use the store of the crate
`axum-oidc-auth-redis`, which keeps the sessions in Redis or Valkey:

```toml
axum-oidc-auth = { version = "3", features = ["sessions"] }
axum-oidc-auth-redis = "3"
```

```rust,ignore
let client = redis::Client::open("redis://valkey.internal:6379/0")?;
let manager = redis::aio::ConnectionManager::new(client).await?;
let store = RedisSessionStore::new(manager).with_prefix("my-app");

// In the login of the host:
//     .session_store(Arc::new(store), |s| s)
```

All instances need the same session secret and the same prefix. Set the server up so that it does
not evict keys with an expiry (`noeviction`), and use the primary. The documentation of the crate
lists what to configure. The store is tested against Valkey, Redis Cluster is not supported.

### Sharing sessions between instances (PostgreSQL)

The crate `axum-oidc-auth-postgres` keeps the sessions in a table of a PostgreSQL database, for
an application that has a database already:

```toml
axum-oidc-auth = { version = "3", features = ["sessions"] }
axum-oidc-auth-postgres = "3"
```

```rust,ignore
let pool = PgPool::connect("postgres://app@db.internal/app").await?;
let store = PostgresSessionStore::new(pool);
store.create_table().await?;

// In the login of the host:
//     .session_store(Arc::new(store), |s| s)
```

PostgreSQL does not remove expired rows by itself, so call `delete_expired()` now and then. All
instances need the same session secret and the same table. The documentation of the crate shows
the sweeping task and lists what to set up, for example TLS and migrations of your own
(`schema_sql()`). There is no `Cache` for PostgreSQL.

### Back-channel logout

When the user logs out at the provider, or an administrator ends their session there, the
provider can tell the application with a back-channel logout (`OpenID Connect Back-Channel
Logout 1.0`). The layer then ends the matching sessions, whether or not the browser comes back.
It works with a session store only, because a session in a cookie cannot be ended from the
server.

1. Register the URL of the endpoint as the back-channel logout URI of the client at the
   provider, for example `https://app.example/auth/backchannel-logout`. The path is
   `backchannel_logout_path`, `/auth/backchannel-logout` by default. Some providers also
   want the client set to send the session ID (`sid`).
2. Make the endpoint reachable for the provider. It is a `POST` from the provider's servers, not
   from a browser, so no cookie comes with it.

What the layer does with a request:

- The `logout_token` is checked like an ID token (signature, issuer, audience, `exp`), and then:
  it has the back-channel logout event, a `jti`, an `iat` that is at most 5 minutes old, and a
  `sub` or a `sid`, and it has no `nonce`.
- If the token has a `sid`, only the sessions with that `sid` end. Otherwise all the sessions of
  the `sub` end. The `sid` is taken from the ID token at the login, so a session that was
  started without one is found by the `sub` only.
- A valid token gets `200`, also if no session matches. An invalid one gets `400` and
  `{"error":"invalid_request"}`, and the reason goes to the log at warn level. If the store
  fails, the answer is `500`, and the provider can send the token again.
- A token that was handled is remembered for the time it could still pass the age check, so a
  second delivery does nothing. It cannot end a session that the user started after the first
  one. The memory is per instance and holds up to 10,000 tokens.

The store finds the sessions by two values that it gets with each session
(`NewSession::with_index`). They are HMACs of the `sub` and of the `sid`, so the store does not
learn them. A store of your own has to implement `delete_by_subject` and `delete_by_sid`. The cargo feature
`store-conformance` adds the module `axum_oidc_auth::login::conformance`, with the checks that
every store has to pass. Run them from the tests of your store.

### Parameters of the authorization request

Providers have parameters of their own for the request that sends the browser to them. Add one
with `authorization_param(name, value)` of the login builder, for example Google's `access_type=offline`, or
`login_hint`, `prompt`, `max_age` and `acr_values`. A second value for the same name replaces the
first. The parameters that the flow sets itself (`response_type`, `client_id`, `redirect_uri`,
`scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`) cannot be changed, and an
attempt is a problem that `build()` reports. Scopes are set with `scopes`.

### Refreshing the access token

If the provider issued a refresh token, the layer refreshes the access token on the first request
that comes in within `refresh_leeway` (30 seconds by default) of its expiry, before the
handler runs. A session whose access token has no known expiry is not refreshed.

An application asks for a refresh token like this:

| Provider                      | How to get a refresh token                                             |
|-------------------------------|------------------------------------------------------------------------|
| Keycloak, Authentik, Entra ID | add the scope `offline_access` with `scopes`                           |
| Auth0, Okta                   | add the scope `offline_access`, and allow offline access for the API   |
| Google                        | `authorization_param("access_type", "offline")`                        |
|                               | and `("prompt", "consent")` to get one again for a user who has agreed |

- **Rotation.** A new refresh token from the provider replaces the old one. Without one, the old
  one stays in use.
- **ID token.** An ID token in the answer is optional. If there is one, it is validated like the
  one of the login, it must be for the same subject and, if it has an `at_hash`, for the new
  access token. Then the claims of the session are replaced. Without one the claims stay.
- **The end of the session.** A refresh never extends the session past its absolute limit. If the
  provider says how long the refresh token lives (`refresh_expires_in`, as Keycloak does), the
  session ends then, if that is earlier. A value of 0 means an offline token without an end.
- **One refresh at a time.** The requests of one process that come in together wait for one
  refresh. Instances that share a store are kept apart by the version check of the store: the
  first write wins, and the others use what it wrote.
- **A refused refresh token** (`invalid_grant`, or any error code that does not blame the client or
  the provider, since Keycloak and Rauthy answer with others) ends the session, and the user logs
  in again. So does an ID token that is not acceptable.
- **A failure that may pass** (the provider cannot be reached, a time-out, a `5xx`, `server_error`)
  keeps the session. The request is served, and `Session::access_token()` returns
  `AccessTokenError::RefreshFailed` once the token has expired, so a handler can tell a provider
  outage from a token that was never issued. The identity is still good until the session ends.
  The next try waits 5 seconds. The failure is logged at warn level with the `tracing` crate,
  without any token.

`InMemorySessionStore` is for a single instance. It forgets everything on a restart, and
instances do not share it. For several instances, implement `SessionStore` on a shared database.
The contract is on the trait.

With several hosts, every host has its own login, client, secrets and sessions, see
[Several hosts](builder.md#several-hosts).
