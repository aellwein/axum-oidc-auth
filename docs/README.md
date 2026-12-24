# axum-oidc-auth documentation

| Page                                        | What is in it                                                             |
|---------------------------------------------|---------------------------------------------------------------------------|
| [The builder](builder.md)                   | 2.0: one builder for bearer, login and sessions, and for several hosts    |
| [Migrating from 1.x](migration.md)          | 2.0: where each 1.x call is in the builder                                |
| [Bearer token validation](bearer-tokens.md) | The layer for APIs: usage, custom claims, issuer, audience, configuration |
| [Browser login](login.md)                   | The `login` feature: login, callback, logout, the session and its limits  |
| [Caching](caching.md)                       | What is cached, for how long, and how to plug in your own cache           |
| [Providers](providers.md)                   | Settings for Auth0, Keycloak and Google                                   |

The API reference is on [docs.rs](https://docs.rs/axum-oidc-auth). Changes between releases are in
the [changelog](../crates/axum-oidc-auth/CHANGELOG.md).
