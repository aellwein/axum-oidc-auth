# One builder for both layers, with a configuration per host

Status: implemented for 2.0.0, which is a breaking change. `HostResolver` and the other items of
"After 2.0" are not part of it. The questions of the first review are answered, see "Decisions" at
the end. The sections below describe the design as it was agreed, including the 1.x API that it
replaces.

## Why

The two layers are configured in two different ways, and both have traps:

- The bearer layer takes a type that the user writes, which implements `AuthenticationConfigProvider`
  (a dozen methods, most with defaults). The login layer takes a concrete `LoginConfig`.
- `LoginConfig::new(provider_url, client_id, redirect_uri, session_secret)` takes four values of
  almost the same type. Swapping two of them compiles.
- A configuration error can show up late. A bearer layer without an audience rejects every request
  with a configuration error, when the first request comes in, not when the server starts.
- The options are flat. `with_session_idle_timeout` is accepted without a session store, where it
  does nothing. Methods that can fail (`new`) sit next to methods that cannot.
- Constructors multiply with every option: `new(config)`, `with_cache(config, cache)`.
- One configuration serves one host name. An application that is reached under several host names
  cannot log in on more than one of them: the redirect URI is fixed, and the login cookies are bound
  to the exact host (`__Host-`). Several host names with different providers, clients or secrets are
  out of reach.

## Goals and non-goals

Goals:

- One builder for both layers, because they share the provider settings (URL, discovery, issuer,
  cache lifetimes) and the cache, and because one place to look means fewer misconfigurations.
- A configuration per host: the relation is host, then configuration, then provider.
- Mistakes should be impossible to write, or fail at `build()` with every problem listed, at
  startup. Nothing should fail on the first request.
- An API that can grow. A new credential type, store or provider feature must fit without another
  breaking release.

Non-goals: wildcard host patterns (a host is always named exactly), reading `X-Forwarded-Host`
unless it is switched on explicitly, a configuration that changes while the server runs (the
resolver trait leaves room for it), and new protocols.

## Public API

```rust
let auth = OidcAuth::builder()
    .cache(cache)                                    // optional, shared by all hosts and layers
    .host(
        Host::builder("app.example")
            .provider("https://idp.example/realms/main")   // required
            .discovery_default()                           // or .discovery_url("https://..")
            .bearer(|b| b.audience("my-api"))              // optional: validate bearer tokens
            .login(|l| {                                   // optional: browser login
                l.confidential_client("my-client", client_secret)
                    .redirect_uri("https://app.example/auth/callback")
                    .session_secret(session_secret)
                    .require_login(false)
                    .session_store(store, |s| s.idle_timeout(Duration::from_secs(1800)))
            }),
    )
    .host(Host::builder("www.app.example")/* the same IdP, another redirect URI */)
    .unknown_hosts(UnknownHosts::Reject)             // or Allow::paths([..]), always explicit
    .build()?;                                       // every problem at once

let bearer = auth.bearer_layer::<Claims>()?;         // Err if no host has bearer settings
let login = auth.login_layer::<User>()?;             // feature `login`
```

### The builder types

| Type                   | Created by                     | Example closure              |
|------------------------|--------------------------------|------------------------------|
| `OidcAuthBuilder`      | `OidcAuth::builder()`          |                              |
| `HostBuilder`          | `Host::builder("app.example")` |                              |
| `BearerBuilder`        | `HostBuilder::bearer`          | `\|b\| b.audience("my-api")` |
| `LoginBuilder`         | `HostBuilder::login`           | `\|l\| l.redirect_uri(..)`   |
| `SessionBuilder`       | `LoginBuilder::session`        | `\|s\| s.max_age(..)`        |
| `StoredSessionBuilder` | `LoginBuilder::session_store`  | `\|s\| s.idle_timeout(..)`   |

A sub-builder takes its closure by value and returns it:

```rust
impl HostBuilder {
    pub fn bearer(self, f: impl FnOnce(BearerBuilder) -> BearerBuilder) -> Self;
    pub fn login(self, f: impl FnOnce(LoginBuilder) -> LoginBuilder) -> Self;   // feature `login`
}
impl LoginBuilder {
    pub fn session(self, f: impl FnOnce(SessionBuilder) -> SessionBuilder) -> Self;
    pub fn session_store(
        self,
        store: Arc<dyn SessionStore>,
        f: impl FnOnce(StoredSessionBuilder) -> StoredSessionBuilder,
    ) -> Self;                                                                  // feature `sessions`
}
```

The host creates an empty sub-builder, hands it to the closure and keeps the result. The
sub-builders have no public constructor and no `build()`. They can only exist inside a `HostBuilder`,
so every error is reported with the host it belongs to, and the chain never needs a `?`. The editor
offers only the methods that fit in the closure.

The cost is reuse. A setup that is shared between hosts is a function
(`fn common_login(l: LoginBuilder) -> LoginBuilder`) that is passed as `.login(common_login)`, or a
closure kept in a variable. Passing a standalone builder value (`.login(Login::builder()..)`) was
considered. It is reusable, but it makes the sub-builders public types that can be passed around
half-configured, which is what this design avoids.

### Rules for the builder

- **Setters do not fail.** Every setter takes `impl TryInto<Newtype>` and returns the builder. An
  invalid value is recorded, and `build()` reports all of them together with the host and the field
  (`BuildError`, a `#[non_exhaustive]` struct with a list of `BuildProblem`s: host, setting, text).
  A chain is never interrupted by `?`.
- **Newtypes for the values that look alike:** `ProviderUrl`, `ClientId`, `ClientSecret` (redacted
  in `Debug`), `RedirectUri`, `SessionSecret` (at least 32 bytes, checked on creation), `HostName`.
  They implement `FromStr` and `TryFrom<&str>`, so plain strings still work in the setters, and a
  value that is built by hand cannot be put in the wrong place.
- **Either/or options are separate methods** (`discovery_default` and `discovery_url`;
  `public_client` and `confidential_client`; `audience` and `allow_any_audience`). Giving two
  contradicting options is a `build()` error, not "the last one wins".
- **Options live where they mean something.** Session timeouts, the refresh leeway and token
  revocation are on `StoredSessionBuilder`, a type of its own, so they cannot be set without a
  store: a `compile_fail` test shows that `SessionBuilder`, which configures the cookie session
  with `session(|s| s.max_age(..))`, has no `idle_timeout`. Using both `session` and `session_store`
  is an error. Cargo features gate the methods, as now.
- **Required values are required by `build()`:** the provider; a client and a redirect URI and a
  secret for login; an audience (or the explicit `allow_any_audience`) for bearer; at least one of
  bearer and login for every host.
- **Everything else has the defaults of today.**

### Hosts

- `Host::builder("app.example")` names the host and port the settings belong to. The host is
  compared in lower case, with the default port left out: 443 always, and for a host with a login on
  plain HTTP (loopback, for development) also 80, which a client may write out. With a login,
  `build()` refuses a host that is not the host of the redirect URI: the callback has to arrive
  where the login started. Two hosts that answer to the same name are refused.
- A request is matched by the authority of an absolute request URI, or else the `Host` header, and
  by `X-Forwarded-Host` only if it is switched on (below). A value with credentials, a path or a
  query matches nothing.
- Hosts are named exactly. There are no wildcard patterns such as `*.app.example`: every host has
  its own redirect URI, cookies and provider registration, so each one is declared.
- `.trust_forwarded_host()` on `OidcAuthBuilder` is for a proxy that cannot pass the original `Host`
  header on. It is off by default and has no implicit form: nothing enables it except this call.
  Then the host is read from `X-Forwarded-Host` and not from `Host`. A request without that
  header, with more than one such header, or with a comma-separated list, matches no host (the
  proxy is expected to set one value and to overwrite what a client sent). The value still has to
  be one of the declared hosts, so it can only choose among them. The documentation says that it
  must only be used when the proxy is the only way to reach the application.
- With exactly one host, the `Host` header is not looked at, as in 1.x. With several, it decides.
- `unknown_hosts` is mandatory when there are several hosts, so the choice is visible:
  - `UnknownHosts::Reject` answers every request with `400`.
  - `UnknownHosts::Allow(paths)` lets exactly the listed paths through (`GET` and `HEAD`), without
    a session or claims, for health probes that send the pod address as the host. Every other
    request still gets `400`.
  - There is no pass-through of other routes. The client chooses the `Host` header, so an unknown
    host that is let through would skip the authentication of the whole application.
  - There is no catch-all host and no default configuration for hosts that were not declared.
- Every host has its own session cookie, its own login state, its own paths and, if wanted, its own
  provider, client and secrets. Hosts may share a cache.

### Per-host state

`build()` creates one runtime for each host and keeps them in a `HashMap<HostName, HostRuntime>`.
`HostRuntime` holds everything that belongs to the host: its settings, its sealing keys for the
login state and the session cookie, its provider metadata, and its handle to the session store.
Nothing that is tied to a host can be reached except through the lookup by host name, so a key or
a session of one host is never at hand when another host is served.

- **Sessions:** hosts may share one `SessionStore`. The keys that seal the session cookie, the login
  state and the stored records are derived from the session secret and from the host name, the
  provider and the client ID, so a host cannot open what another one has sealed. Tests check that a
  session cookie of host A is refused on host B, also with the same secret and the same store. A
  record that a host cannot open is left alone and expires, because it may belong to another host
  that shares the store: with a store, a request on host B must not log the user out on host A.
- **Back-channel logout:** each host serves its own route and ends only its own sessions. A provider
  registers one logout URL per client, so every host gets its own client at the provider, which is
  also what its redirect URI requires. Hosts that share a client would have to share a store
  deliberately, and this is not a supported setup in 2.0.
- **Caches:** one `Cache` may serve all hosts. Its keys already contain the provider URL, the JWKS
  URI, the issuer and the audience, so different providers do not mix.
- **Lookup:** the host name is normalized once (lower case, default port removed), and the lookup is
  the only place where the request decides which host is meant.

### Extension points

- **`Cache`, `SessionStore`:** the traits of 1.x stay, with their conformance kit.
- **`HostResolver`:** not in 2.0.0, see "After 2.0". It would be `async fn resolve(&self, host:
  &str) -> Option<Arc<HostSettings>>`, with the built map as the default implementation, for hosts
  that are read from a database. `HostSettings` would be `#[non_exhaustive]` and made only by the
  builder.
- **New capabilities** (introspection of opaque tokens, DPoP, mTLS-bound tokens, `private_key_jwt`,
  PAR) arrive as a sub-builder on `Host`, validated in `build()`, with their settings in
  `HostSettings`. None of that changes an existing method.

### The paths through the API

The builder has to serve every combination that exists today, and the ones that are planned:

- bearer only; login only with the cookie session; login with a session store; bearer and login on
  the same host;
- a public client and a confidential client, with Basic or Post client authentication;
- the in-memory and the Redis caches, the in-memory and the Redis session stores;
- one host, several hosts with one provider, several hosts with different providers;
- planned: opaque token introspection, sender-constrained tokens, other client authentication
  methods, a configuration that is loaded at runtime.

## Compatibility rules

The builder exists so that the API can grow. From 2.0.0 on, a new capability is a minor release if
it follows these rules, and a review rejects a change that does not:

- **New options are methods.** A new setter on `HostBuilder`, `LoginBuilder`, `BearerBuilder` or
  `SessionBuilder`, or a new sub-builder on `HostBuilder`, is additive. The closures
  `FnOnce(X) -> X` keep working, because `X` only gains methods.
- **A new option has a default** that keeps the behavior of the release before. It is either off, or
  it has the value that was hard-coded before. A new option that `build()` requires is a breaking
  change.
- **A changed default is a breaking change,** also if the code still compiles.
- **Public types are `#[non_exhaustive]`:** `HostSettings`, `BuildError`, `BuildProblem`, and every
  option enum (`UnknownHosts`, `ClientAuth`, ...), so fields and variants can be added. There are
  no public fields and no struct literals: a value is made by a builder or a constructor.
- **Traits grow with default methods:** `Cache`, `SessionStore` and `HostResolver` get a new method
  only with a default implementation.
- **Required values are checked at runtime in `build()`,** not by typestate. A new required step
  would change the type of the builder and break every chain, so typestate is used only where an
  impossible state is removed for good, such as the session options that exist only with a store.
- **Features only add.** A cargo feature never changes what another feature does.

`cargo-semver-checks` runs in CI and compares the public API with the last release, so a breaking
change in a minor release fails the build. It comes with step 1 of the plan.

## Migration from 1.x

2.0.0 removes `AuthenticationConfigProvider` as the way to configure the layers, `LoginConfig` and the
constructors `OidcAuthenticationLayer::new/with_cache` and `OidcLoginLayer::new/with_cache`. There is
no compatibility layer: the changelog gets a table that shows each 1.x call next to its builder
form. 1.x gets fixes only. Types that are not about configuration (`Claims`, `Session`,
`OptionalSession`, `OidcError`, the cache and store traits) stay.

## Plan

1. The core: newtypes, `BuildError`, the provider settings, `Host` and `OidcAuth` with the bearer
   layer, and `cargo-semver-checks` in CI. Tests for every refusal in `build()`, and a compile-fail test for what must not compile.
2. Login and sessions on the builder, with the sub-builders for the client, the paths and the session.
3. Host dispatch, the per-host keys and state, `UnknownHosts`, `trust_forwarded_host`, and the
   per-host isolation tests (sessions, keys, back-channel logout, unknown hosts). `HostResolver` is
   not part of it, see "After 2.0".
4. Documentation, the migration table, the examples, and the release of 2.0.0.

## After 2.0

These are not blockers. Each of them is an addition under the compatibility rules, so it can come in
a minor release when someone needs it:

- **Hosts that are resolved at runtime (`HostResolver`):** a trait that looks the configuration up
  by host, for applications whose hosts live in a database. It needs a public settings type, a cache
  of the per-host state, and a rule for when that state is dropped, which is why it does not block
  2.0.0.
- **Several issuers for bearer tokens on one host:** a list of trusted issuers on the bearer
  sub-builder. The issuer is read from the token only to choose among the configured ones.
- **Several providers for login on one host:** named providers, each with its own callback route
  and its own cookie names.
- **A central login host,** where the callback host differs from the application host, or the
  cookies are shared between subdomains. The `__Host-` prefix forbids it, so this needs its own
  design.
- **Choosing the configuration by something other than the host,** such as a path prefix. The
  `HostResolver` trait can get a second method for the request head, with a default that calls the
  existing one.

## Decisions

- **Wildcard host patterns:** not supported. Every host is named exactly.
- **`X-Forwarded-Host`:** never read by default. `OidcAuthBuilder::trust_forwarded_host()` switches it
  on explicitly, for proxies that cannot pass `Host` on.
- **Claims type:** one per layer (`bearer_layer::<C>()`, `login_layer::<U>()`), not per host.
- **Name:** `OidcAuth` is the built value.
- **Unknown hosts:** never passed through. They are rejected, or only the listed health paths are
  served. There is no catch-all host.
- **State tied to a host:** kept in a map by host name, with store keys derived from host, issuer
  and client.
