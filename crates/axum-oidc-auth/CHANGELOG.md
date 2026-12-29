# Changelog

All notable changes to axum-oidc-auth are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/). While the version is below 1.0, a minor release can contain breaking changes. They are marked and explained.

## 3.0.1 - 2026-12-29

### Changed

- Dependencies are no longer required in one exact version. A newer compatible release is accepted: one of the same major version, or for `0.x` crates of the same minor version. Before, an application could not update such a dependency, for example `reqwest`, without a new release of this crate.

## 3.0.0 - 2026-12-28

See [Migrating from 2.x](https://github.com/aellwein/axum-oidc-auth/blob/main/docs/migration.md#migrating-from-2x-to-30).

### Removed

- **Breaking:** `SessionStore::extend`, which the login layer never called. A store drops its implementation.

### Changed

- **Breaking:** the futures of `SessionStore` borrow their keys, as the ones of `Cache` do. A caller can no longer keep a future longer than the key.
- **Breaking:** the variants of `OidcError` hold an `ErrorDetail` instead of a `String`. It carries the error that caused the failure, which `source()` returns. `Display` no longer repeats that cause.
- `store-conformance` no longer checks `extend`. It checks that a shorter session with the same index values does not shorten how long a longer one is found.
- `tokio` (only its `sync` feature) and `tracing` are now dependencies also without the `sessions` feature.
- The pages of a failed login no longer say why in detail: the reason can name internal addresses of the provider or show what a token contains. It is logged as a warning instead.
- A request that fails on the server side (configuration, keys, cache) is logged as an error. Before, only the generic `500` showed it.

### Fixed

- Layers with different claims types that share a cache no longer see each other's claims. The cache holds the claims as the token has them, so a field that one type lacks is no longer lost for another. The key of a validated token now also contains the JWKS URI.
- `BearerLayer` and `LoginLayer` call the inner service that `poll_ready` made ready. Before, a service such as `ConcurrencyLimit` inside them panicked.
- Requests that arrive while the signing keys are downloaded wait for the download instead of getting `401`. If the download fails, they get `500`, not `401 invalid_token`.
- A token whose `exp` is not a whole number is no longer cached past its expiry.
- A refresh is finished when the client of the request goes away. Before, a rotated refresh token could be lost, which ended the session.
- `InMemoryCache` gives validated tokens their own room, so many of them no longer push out the configuration, the keys and the cooldown.
- `store-conformance`: the expiry checks give their sessions 1 second instead of 150 milliseconds, so a slow database no longer fails them.

## 2.1.0 - 2026-12-26

### Changed

- **Action needed if your logout is a link:** the logout now takes only a `POST` from a page of the same origin, so another site cannot log a user out. A `GET` gets `405` with `Allow: POST`, and a cross-site `POST` gets `403` and neither clears the cookie nor ends the session. Sign out with `<form method="post" action="/auth/logout">`. This changes a default in a minor release, for the sake of security.
- The minimum Rust version is 1.94, up from 1.88.

### Added

- `LoginBuilder::strict_logout`: `strict_logout(false)` brings back the logout by `GET` and `POST` from anywhere.

## 2.0.0 - 2026-12-24

### Added

- A builder for the configuration, the first part of the 2.0 design (`docs/design/oidc-auth-builder.md`). `OidcAuth::builder()` takes a `Host` with its provider and its bearer settings, `build()` checks everything and reports every problem at once, and `OidcAuth::bearer_layer` makes the layer. The new types are `OidcAuth`, `OidcAuthBuilder`, `Host`, `HostBuilder`, `BearerBuilder`, `BearerLayer`, `BearerService`, `BuildError` and `BuildProblem`, and the values `HostName`, `ProviderUrl`, `DiscoveryUrl` and `ValueError` in the module `builder`.
- A setter never fails: a value that is not valid is remembered, and `build()` lists it with the host and the setting. Options that contradict each other (`discovery_default` and `discovery_url`, `audience` and `allow_any_audience`) are an error, and a missing audience is found when the server starts, not at the first request.
- The CI checks the public API against the last release with `cargo-semver-checks`.
- The browser login on the builder (feature `login`), the second part of the 2.0 design. `HostBuilder::login` takes a `LoginBuilder` for the client (`confidential_client` or `public_client`), the redirect URI, the session secret and the other settings of `LoginConfig`, and `OidcAuth::login_layer` makes the layer. A host can have bearer settings, login settings or both, and the layers share the cache. The new values are `ClientId`, `ClientSecret`, `RedirectUri` and `SessionSecret`. The secrets are never shown by `Debug`.
- The sessions on the builder (feature `sessions`): `LoginBuilder::session` takes a `SessionBuilder` for the lifetime of a session in the cookie, and `LoginBuilder::session_store` takes the store and a `StoredSessionBuilder` for what only makes sense with a store: the idle timeout, the refresh leeway, the token revocation and the back-channel logout path. The two are different types, so a stored-only option cannot be set without a store.
- `build()` finds mistakes that `LoginConfig` accepted silently: a redirect URI whose host is not the host of the configuration, routes that share a path or are not paths, an authorization parameter that the flow sets itself, a scope with whitespace, a session that lasts no time, a public client with a client authentication method, and a landing after the logout that is neither a path nor an HTTPS URL.
- Several hosts, the third part of the 2.0 design. With more than one `Host`, the host of the request chooses the configuration: its provider, client, secrets, routes and sessions. `UnknownHosts` says what happens to a request for a host nobody declared: `UnknownHosts::reject()` answers `400`, and `UnknownHosts::allow_paths` also lets exactly the listed paths through for `GET` and `HEAD`, for health probes. It is required with several hosts. There is no pass-through of other routes, and no catch-all host.
- `OidcAuthBuilder::trust_forwarded_host` reads the host from `X-Forwarded-Host` instead of `Host`, for a proxy that cannot pass `Host` on. It is off by default. The header has to be there once with one value, which has to be a declared host.
- What one host has sealed cannot be opened by another: the keys of the session cookie, the login state and the stored sessions are derived from the secret and from the host, the provider and the client. A session of one host is refused on another, also with the same secret and the same store, and a back-channel logout ends only the sessions of the host that it was sent to. A configuration from the builder leaves a stored record alone that it cannot open, because it may belong to another host that shares the store. A cookie of a 1.x `LoginConfig` does not work with the builder, because its key has no host: users log in once after the move.
- `login_layer` returns the new `LoginLayer`, which serves the hosts. A host that has a login on plain HTTP (loopback) also answers to its name with the port 80 written out. A comma is not valid in a host name.
- The cache lifetimes of the host (`jwks_cache_ttl`, `config_cache_ttl`, `jwks_refresh_cooldown`) apply to the login as well as to the bearer layer.

### Removed

- **Breaking:** the 1.x way to configure the layers. `OidcAuthenticationLayer`, `OidcAuthenticationService`, `AuthenticationConfigProvider`, `OidcLoginLayer`, `OidcLoginService`, `LoginConfig` and `OidcConfiguration` are no longer public, and the `config` and `layer` modules are private. Configure with `OidcAuth::builder()` instead, and make the layers with `OidcAuth::bearer_layer` and `OidcAuth::login_layer`. `docs/migration.md` maps each 1.x call to the builder.

### Changed

- **Breaking:** a session cookie of 1.x does not work with the builder, because its key is derived from the host as well. Users log in once after the move.
- A stored session record that a host cannot open is no session, and it is left alone instead of deleted: it may belong to another host that shares the store, and it expires with its session.
- The audience is checked when `build()` runs, and a cleartext provider is refused there too, so a mistake no longer shows up as `500` at the first request.
- Version 2.0.0 is released together with `axum-oidc-auth-redis` 2.0.0.

## 1.0.0 - 2026-12-23

The 1.0.0 release. The public API is frozen: from here on, a breaking change needs a new major version. The 0.x versions are discontinued, so move to 1.0.0. This release also adds server-side sessions with token refresh, token revocation, userinfo, back-channel logout, and the new crate `axum-oidc-auth-redis`, which is released together with this one.

### Upgrade from 0.1.0

- **Cache:** `JwksCache` is now `Cache`, and its methods return futures (`CacheFuture`). Box the body of each method with `Box::pin(async move { .. })`. A backend failure is answered with a miss, and `set_if_absent` is new, with a default.
- **Error types:** `AuthenticationError` is removed, and the `Claims` extractor rejects with `OidcError`. A request that the layer did not validate gets `500` and not `401`.
- **`match` on `OidcError`, `LoginRejection` and `ClientAuth`:** add a wildcard arm. The types are `#[non_exhaustive]`.
- **`OidcConfiguration`:** it is `#[non_exhaustive]` and has the new endpoints `revocation_endpoint` and `userinfo_endpoint`. Create it with `OidcConfiguration::new(jwks_uri, issuer)` and the `with_*` methods, not with a struct literal.
- **`SessionStore`** (only if you implemented it): add `delete_by_subject` and `delete_by_sid`, and keep `NewSession::subject_key` and `sid_key` with each session. Run the checks of the `store-conformance` feature.
- **Internals:** the modules `jwks`, `token` and `validation`, `config::resolve_expected_audience` and the cache key types are no longer public.
- **Dependency:** use `axum-oidc-auth = "1"`.

### Added

- The cargo feature `sessions`, which implies `login`. It adds the `SessionStore` trait for server-side sessions, with `NewSession`, `StoredSession`, `ReplaceOutcome` and `StoreError`, and `InMemorySessionStore`, a store for a single instance.
- `LoginConfig::with_session_store` keeps the sessions in a store. The cookie then holds only a random identifier, the claims and tokens are stored encrypted under a hash of it, a logout revokes the session, and every login gets a new identifier. `LoginConfig::with_session_idle_timeout` ends a stored session that is not used (30 minutes by default).
- `Session::access_token`, `Session::access_token_expires_at` and `Session::has_refresh_token` for sessions in a store, and `AccessTokenError`. The access token is checked against the `at_hash` claim of the ID token when the claim is there. The refresh token is kept, and used by the refresh.

- The layer refreshes the access token of a stored session with its refresh token, shortly before the access token expires (`LoginConfig::with_refresh_leeway`, 30 seconds by default). Requests that come in together cause one refresh, a rotated refresh token is kept, and a refresh never extends the absolute limit of the session. A refused refresh token ends the session. A failure that may pass keeps it, and `Session::access_token` then returns the new `AccessTokenError::RefreshFailed(RefreshFailure)`.
- `LoginConfig::with_authorization_param` adds a parameter of the provider to the authorization request, for example Google's `access_type=offline`, which Google needs to issue a refresh token. The parameters that the flow sets itself cannot be changed.
- `tracing` is an optional dependency of the `sessions` feature. The layer logs a failed refresh at warn level, without tokens.

- The logout of a stored session revokes its refresh token and its access token at the provider (RFC 7009), if the provider announces a `revocation_endpoint`. The session is deleted first, the revocation has a time limit of 5 seconds, and a failure is only logged. `LoginConfig::with_token_revocation(false)` switches it off.

- `LoginConfig::with_userinfo` completes the claims of a session from the userinfo endpoint, at the login and, with a session store, at every refresh. The answer must be for the subject of the ID token, and it cannot replace the claims that describe the token. A login is refused if the endpoint fails, and a refresh keeps the claims it has.

- Back-channel logout (`OpenID Connect Back-Channel Logout 1.0`) for sessions in a store. The layer serves `POST /auth/backchannel-logout` (`LoginConfig::with_backchannel_logout_path`), checks the logout token of the provider (signature, issuer, audience, `exp`, the logout event, `jti`, an `iat` of at most 5 minutes, `sub` or `sid`, no `nonce`), and ends the sessions of the `sid`, or of the `sub` if there is no `sid`. A token that was handled does nothing a second time. The store finds the sessions by HMAC index values (`NewSession::with_index`), so it never sees the `sub` or the `sid`.

- The cargo feature `store-conformance` and the public module `login::conformance`, with the checks that every `SessionStore` has to pass (`check_store_contract`, `check_store_expiry`, `check_store_index`, `check_store_index_expiry` and `check_store_racing_replaces`). The in-memory store runs them, and so can a store of your own. They are test support, they panic when a rule is broken, and they use keys of their own and clean up after themselves, so a shared server can be used.

### Fixed

- A lifetime that does not fit, such as `Duration::MAX` for a cache entry or a session of the store, no longer panics. It is cut to about 30 years. Sums of timestamps and sizes in the crate saturate instead of overflowing.

### Changed

- **Breaking:** the `SessionStore` trait has the new required methods `delete_by_subject` and `delete_by_sid`, and `NewSession` has the new fields `subject_key` and `sid_key` (set with `NewSession::with_index`). A store of your own has to keep the two values with each session and find the sessions by them. A store has to copy them if it builds its own `NewSession` from the one it gets.
- The workspace denies `clippy::unwrap_used`, `expect_used`, `panic`, `unreachable`, `todo`, `unimplemented`, `indexing_slicing` and `arithmetic_side_effects` for the library code, so a change cannot bring in a panic unnoticed. Tests are exempt.
- **Breaking:** `OidcConfiguration` has the new optional fields `revocation_endpoint` and `userinfo_endpoint`. Code that builds the struct with a literal has to set them (`None` is fine).
- `LoginConfig::with_session_max_age` is the absolute lifetime of a stored session, and defaults to 6 hours with a store. Without a store it stays at 30 minutes.
- When the token request of a login fails, the page names a general reason, for example "the provider refused the request", and no longer the HTTP status or the text of a transport error. Nothing the provider sent is shown.
- **Breaking:** API freeze: `OidcError`, `LoginRejection` and `ClientAuth` are `#[non_exhaustive]`, so a variant can be added without a breaking release. A `match` on them needs a wildcard arm.
- **Breaking:** the `Claims` extractor rejects with `OidcError`, and `AuthenticationError` is removed. A request that the layer did not validate now gets `500` (`OidcError::ConfigurationError`) and not `401`, because it means that the layer is not installed for the route.
- **Breaking:** `TokenCacheKey`, `ConfigCacheKey` and `JwkCacheKey` are no longer public. `Cache` takes plain `&str` keys, so an implementation never needed them.
- **Breaking:** the cache trait `JwksCache` is renamed to `Cache`, and its methods are async (`CacheFuture`), so a shared backend such as Redis can serve it. A new method `Cache::set_if_absent` has a default and replaces a process-wide lock in the JWKS refresh cooldown, which an async cache cannot use. Implementations return futures and answer a backend failure with a miss.
- **Breaking:** `OidcConfiguration` is `#[non_exhaustive]`, so an endpoint can be added without a breaking release. Create it with `OidcConfiguration::new(jwks_uri, issuer)` and the `with_*` methods for the optional endpoints.
- **Breaking:** the modules `jwks`, `token` and `validation` and the function `config::resolve_expected_audience` are no longer public. They are the internals of the layers: `extract_bearer_token`, `extract_token_ttl`, `validate_and_cache_token`, `get_oidc_config`, `resolve_expected_issuer`, `validate_token_with_jwk`, `fetch_and_cache_jwks` and `ALLOWED_ALGORITHMS`.


## 0.1.0 - 2026-12-20

The first release of axum-oidc-auth, a maintained fork of [`axum-oidc-layer`](https://github.com/adiepenbrock/axum-oidc-layer) 0.2.0 by Andreas Diepenbrock. It contains the fixes of a security review of that crate, a browser login flow, a test suite and complete API documentation.

### Added

- **Browser login** behind the new `login` cargo feature, which is off by default. `OidcLoginLayer` serves the login, the callback and the logout, and provides the session to handlers through the `Session` and `OptionalSession` extractors. It uses the authorization code flow with PKCE (`S256`), `state` and `nonce`, checks the ID token like a bearer token, and keeps the session in an AES-256-GCM encrypted cookie. See the README for the limits, in particular that sessions cannot be revoked before they end.
- `AuthenticationConfigProvider::get_jwks_refresh_cooldown`, the shortest time between two JWKS downloads. The default is 1 minute.
- `AuthenticationConfigProvider::get_token_cache_max_ttl`, the longest time a validated token stays in the cache. The default is 5 minutes, and a zero duration turns token caching off.
- `AuthenticationConfigProvider::allow_any_audience`, to opt out of the audience check explicitly.
- `OidcConfiguration` has the new optional fields `authorization_endpoint`, `token_endpoint` and `end_session_endpoint`.
- CI: a build workflow (format, clippy, tests), test coverage reported to Codecov, weekly Dependabot updates for Cargo and GitHub Actions, and CodeQL scanning. All GitHub Actions are pinned by commit.
- A release workflow. Pushing a signed version tag runs the checks, publishes the crate to crates.io, and creates a draft GitHub release with the crate, its GPG and Sigstore signatures and SLSA provenance.
- Tests for the bearer token layer, the login flow and the crate root, against a mock identity provider.
- API documentation for every public item, with examples that are compiled by the test suite. The `missing_docs` lint and a documentation build in CI keep it complete, and docs.rs builds it with all features.
- [SECURITY.md](https://github.com/aellwein/axum-oidc-auth/blob/main/SECURITY.md) with private vulnerability reporting, and [CONTRIBUTING.md](https://github.com/aellwein/axum-oidc-auth/blob/main/CONTRIBUTING.md).

### Security

These fix the findings of the security review. The ratings are the reviewer's own assessment.

- **High:** the token cache key was a 64-bit hash with a fixed, public key, so two tokens could collide and one user could be served the claims of another. The key is now a SHA-256 digest over length-prefixed fields.
- **High:** any unauthenticated request could make the layer download the JWKS, by sending a token with a made-up `kid`. The download is now limited to one per cooldown window. The provider requests also have timeouts, no redirects and a 1 MiB size limit, and an unknown `kid` returns 401 instead of 500.
- **High:** audience validation was off by default, so a token that the issuer minted for another client or API was accepted. The audience is now required.
- **Medium:** the signature algorithm came from the token header, and the `use` and `alg` of the key were ignored. Only asymmetric algorithms are accepted now, and a key must be meant for signatures and for the algorithm of the token.
- **Medium:** `nbf` was not enforced. A token that is not valid yet is refused.
- **Medium:** the issuer was taken from the discovery document without checking it against the provider URL, and provider documents could be fetched over cleartext HTTP. Both are fixed, see the upgrade notes.
- **Medium:** a validated token stayed in the cache for its whole lifetime, so a revoked token kept working, and every cache read took a write lock and swept the whole cache. The cache lifetime is capped, reads use a shared lock, and the in-memory cache holds at most 10,000 entries.
- **Low:** the `Authorization` header was parsed loosely. The scheme is now matched case-insensitively, followed by exactly one token. Responses with status 401 carry a `WWW-Authenticate` header. The crate forbids `unsafe` code.

### Changed

- The crate is renamed to `axum-oidc-auth` and starts at version 0.1.0. The original author stays in `authors`.
- Dependencies are updated to their latest releases and pinned to exact versions, including `jsonwebtoken` 12, `reqwest` 0.13 and `base64` 0.23. `jsonwebtoken` uses the `aws_lc_rs` backend, because it panics at the first signature check without one.
- The code is formatted with `rustfmt`.

### Removed

- The unused dependency `axum-extra`.

### Upgrade from axum-oidc-layer 0.2.0

Rename the dependency and the paths in your code from `axum_oidc_layer` to `axum_oidc_auth`. Then check these breaking changes:

- **Audience:** return the audience from `get_expected_audience`. Without it, every request is rejected with a configuration error (500). If your issuer is dedicated to your service and you accept any audience, return `true` from `allow_any_audience`.
- **Issuer:** the issuer in the discovery document must equal the provider URL, ignoring a trailing slash. If your provider publishes another issuer, which some multi-tenant setups do, set it with `get_expected_issuer`.
- **HTTPS:** the provider URL and the discovery document must use HTTPS. Cleartext HTTP is only accepted for loopback hosts, such as `localhost`.
- **Algorithms:** tokens signed with HMAC (`HS256`, `HS384`, `HS512`) are refused. A verifier that only holds public keys has no use for them.
- **Caching:** a token is checked again after at most 5 minutes, even if it is valid for longer. Change this with `get_token_cache_max_ttl`.
- **Key rotation:** a signing key that the layer has not seen yet is picked up after at most one cooldown, 1 minute by default. Change this with `get_jwks_refresh_cooldown`.
- **Struct literals:** `OidcConfiguration` has new fields. Code that builds it as a struct literal has to set them, for example to `None`. Code that only reads it from JSON is not affected.
- **Headers:** a lowercase `bearer` scheme is accepted, and a header such as `Bearer a b` is refused.
