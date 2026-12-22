# Browser login (feature `login`)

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
