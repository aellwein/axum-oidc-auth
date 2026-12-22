# Server-side sessions and refresh tokens

Status: design agreed, not implemented yet. The decisions of the review are in the text, and
the list of later work is at the end.

## Why

The browser login keeps the session in an encrypted cookie. That is simple, but it has limits that
the README lists:

- The session cannot be revoked before it ends.
- Access and refresh tokens are not kept, so the application cannot call APIs for the user, and
  the session cannot be renewed. After `session_max_age` the user logs in again.
- A refresh token does not fit in the cookie. The cookie is limited to about 4 KB, the claims and
  the ID token hint already use much of it, and a cookie that holds a long-lived credential is a
  worse target than an opaque session ID.

This note adds server-side sessions behind a `SessionStore` trait, and uses them to keep tokens and
to refresh them.

## Goals and non-goals

Goals:

- A new cargo feature `sessions` (implies `login`) with the trait, an in-memory store, token
  storage, the refresh grant and handler access to the access token.
- No new mandatory dependency, and no dependency on a session crate such as `tower-sessions`.
- The stateless cookie stays the behavior unless a store is configured. Enabling the feature must
  not change an application that does not call `with_session_store`.
- Safe with rotating refresh tokens, also when several requests, or several instances, refresh the
  same session at the same time.

Non-goals for the first step: refresh token revocation at logout (RFC 7009), back-channel logout,
Redis or SQL stores. The trait leaves room for them.

## Public API

```rust
// Configuration (feature `sessions`).
LoginConfig::with_session_store(store: Arc<dyn SessionStore>) -> Self
LoginConfig::with_session_idle_timeout(d: Duration) -> Self   // default 30 minutes
LoginConfig::with_session_max_age(d: Duration) -> Self        // existing; the absolute limit
LoginConfig::with_refresh_leeway(d: Duration) -> Self         // default 30 seconds
LoginConfig::with_authorization_param(k: &str, v: &str) -> Self // for example access_type=offline; feature `login`

// Handlers.
Session<T>::access_token(&self) -> Result<&str, AccessTokenError>
Session<T>::access_token_expires_at(&self) -> Option<u64>
Session<T>::has_refresh_token(&self) -> bool                  // never the token itself

#[non_exhaustive]
pub enum AccessTokenError {
    /// The provider issued no access token.
    NotIssued,
    /// The token expired and the session has no refresh token.
    Expired,
    /// The token expired and the last refresh failed for a reason that may pass.
    RefreshFailed(RefreshFailure),
}
#[non_exhaustive]
pub enum RefreshFailure { Network, Timeout, ProviderError { status: Option<u16> } }

// Stores.
pub trait SessionStore { ... }                                // see below
pub struct InMemorySessionStore                               // the built-in store
```

`with_session_max_age` keeps its name. Without a store it is the lifetime of the cookie, as today.
With a store it is the absolute lifetime of the session, whatever the refreshes do. The default with
a store is 6 hours. `Session::expires_at` is the time the session ends.

The refresh token is never handed to handlers. Only the layer uses it.

An application asks for a refresh token with the scope `offline_access` (Keycloak, Authentik,
Entra ID) through `with_scopes`, or with `access_type=offline` and `prompt=consent` (Google)
through `with_authorization_param`. The README gets a short table per provider.

## The store trait

The store is a dumb key-value store with an expiry and a version. It never sees tokens in clear
text, because the layer encrypts every record before it hands it over.

```rust
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

pub struct StoredSession { pub data: Vec<u8>, pub version: u64 }

pub enum ReplaceOutcome { Replaced { version: u64 }, VersionConflict, NotFound }

pub trait SessionStore: Send + Sync + 'static {
    /// Stores a new session. Fails if the key exists.
    fn create(&self, key: &str, session: NewSession) -> StoreFuture<'_, ()>;
    fn load(&self, key: &str) -> StoreFuture<'_, Option<StoredSession>>;
    /// Replaces the data if the stored version is `expected_version`. Keeps the expiry.
    /// Never creates a session that is gone.
    fn replace(&self, key: &str, expected_version: u64, data: Vec<u8>)
        -> StoreFuture<'_, ReplaceOutcome>;
    fn delete(&self, key: &str) -> StoreFuture<'_, ()>;
    /// Sets the expiry to `ttl` from now. Returns false if the session is gone or expired.
    fn extend(&self, key: &str, ttl: Duration) -> StoreFuture<'_, bool>;
    /// Back-channel logout: deletes the live sessions created with this index value.
    fn delete_by_subject(&self, subject_key: &str) -> StoreFuture<'_, usize>;
    fn delete_by_sid(&self, sid_key: &str) -> StoreFuture<'_, usize>;
}

#[non_exhaustive]
pub struct NewSession {
    pub data: Vec<u8>,
    pub ttl: Duration,
    pub subject_key: Option<String>,
    pub sid_key: Option<String>,
}
```

Decisions:

- **Boxed futures**, so the store is a trait object (`Arc<dyn SessionStore>`) and the layer needs
  no extra type parameter. The first cache trait (now `Cache`) was synchronous and could not
  serve Redis or SQL. It is async since the API freeze.
- **Version instead of a lock** across instances. `replace` is a compare-and-set, so a Redis store
  can use a script and an SQL store an `UPDATE ... WHERE version = ?`.
- **`replace` never resurrects** a session. A logout on one instance cannot be undone by a refresh
  that finishes later on another.
- **`NewSession` is `#[non_exhaustive]`**. Back-channel logout added the index values (an HMAC of
  `sub` and of `sid`, see "Back-channel logout") and the two methods that use them.
- The store key is the SHA-256 of the session ID, hex encoded. The cookie holds the ID. Someone who
  reads the store cannot build a valid cookie from it.

## The record

Serialized as JSON, then encrypted with the existing AES-256-GCM `SealingKey`, with the purpose
`session-record:<key>`. The purpose is the associated data, so a record cannot be copied to another
key, and a record cannot be used as a cookie.

```rust
struct SessionRecord {
    v: u8,                       // format version
    claims: serde_json::Value,   // T, as serialized at login or at the last refresh
    id_token_hint: Option<String>,
    created_at: u64,
    last_seen: u64,
    ends_at: u64,                // absolute limit
    tokens: Option<Tokens>,
}
struct Tokens {
    access_token: String,
    access_expires_at: Option<u64>,   // from expires_in, None if the provider omits it
    refresh_token: Option<String>,
    scope: Option<String>,
}
```

`Debug` for both structs redacts the tokens.

## The cookie

The session cookie keeps its name and flags (`__Host-` prefix over HTTPS, `HttpOnly`,
`SameSite=Lax`). Its value is the session ID: 32 random bytes from `aws-lc-rs`, base64url encoded.
The ID is unguessable, so the cookie is not encrypted. The cookie of the stateless mode has another
format and is ignored in store mode, so switching modes logs everybody out once.

## Request flow

For a request that is not a login route:

1. Read the cookie and compute the store key. No cookie or no record means no session.
2. Decrypt the record. A record that fails to open, or that is past `ends_at`, is deleted and
   treated as no session.
3. If the record has a refresh token and the access token ends within the leeway (or `expires_in`
   is unknown and the token is past its lifetime), refresh. See below.
4. Note the use: if more than a quarter of the idle timeout has passed since `last_seen`, `replace`
   the record with the new `last_seen`. This limits the writes to a few per idle period. The store
   lifetime stays the absolute lifetime and the layer checks the idle timeout itself, so there is
   one expiry to keep right. `extend` is not used by the layer.
5. Put the session in the request extensions, as today.

## Refresh

Runs under a per-session lock. The lock is an in-process map from key to
`Weak<tokio::sync::Mutex<()>>`, pruned when new locks are created. The lock makes the requests of one
process wait for one refresh. The version check covers other processes.

```text
lock(key)
record = load(key)                      // may differ from the one we started with
if gone                      -> no session
if record is fresh now       -> use it (someone else refreshed)
response = refresh grant (refresh_token)
match response:
  ok       -> validate, build the new record
              replace(key, record.version, new)
                Replaced        -> use the new record
                VersionConflict -> load again and use that record (another instance won)
                NotFound        -> no session (logged out meanwhile)
  refused  -> load(key) once more
                version changed -> use that record
                same            -> delete(key), no session
  failed   -> keep the record, serve the request with it, see "Transient failure"
```

Details:

- **The grant** is `grant_type=refresh_token` with the same client authentication as the code
  exchange. No `scope` is sent, so the provider keeps the granted scopes.
- **Rotation.** If the response has a new refresh token it replaces the old one. If it has none,
  the old one stays.
- **ID token.** Optional in the response. If present it is validated like the one at login (signature,
  issuer, audience, `exp`, `nbf`), without the nonce, and its `sub` must equal the session's. Then
  the claims in the record are replaced. If absent, the claims stay.
- **Session end.** A refreshed session never lives beyond `ends_at`. If the provider reports a
  refresh token lifetime (`refresh_expires_in`, as Keycloak does), `ends_at` is the earlier of the two.
- **Refused grant.** `invalid_grant`, and any other error code except `server_error`,
  `temporarily_unavailable` and the codes that blame the client (`invalid_client`,
  `invalid_request`, `unauthorized_client`, `unsupported_grant_type`, `invalid_scope`). Keycloak and
  Rauthy do not always answer `invalid_grant`, which is why unknown codes count as refused. A
  `5xx` and a `429` are never a refusal. An error without a code counts as refused only for a plain
  `400`, which is what the standard says for `invalid_grant`.
- **An ID token that is not acceptable** (signature, issuer, audience, times, another subject, a
  wrong `at_hash`) ends the session like a refusal, because what the provider sent cannot be
  trusted. If the keys cannot be fetched, that is a failure that may pass.
- **The subject** is kept in the record as `sub`, because the claims type of the application need
  not have such a field.
- **`refresh_expires_in`** of 0 is how Keycloak says that an offline token has no end, so it caps
  nothing.
- **After a refused grant** a browser `GET` is sent to the login and everything else gets 401, as
  for a missing session.
- **Errors need structure.** `fetch::post_form_limited` returns a `String` and drops the body of an
  error response. The refresh needs the HTTP status and the `error` field, so it gets its own error
  type, `TokenEndpointError`, with the variants `InsecureUrl`, `Transport`, `Timeout`,
  `Status { status, error }` and `Malformed`. It keeps only the status and the `error` code (cut
  down to letters, digits and `_-.`), never the body or the `error_description`. The login
  callback uses it too. The page shows a general reason and nothing the provider sent. The crate
  has no logging facade yet, so the detail is not logged anywhere. Adding `tracing` as an optional
  dependency of `sessions` belongs to the step that needs it, the refresh.

### Transient failure

A network error, a timeout, a `5xx` or `server_error` is not a refused grant, so the session stays.
The request is served with the session as it is, and the failure is not hidden:

- `Session::access_token()` returns `Err(AccessTokenError::RefreshFailed(..))` once the token has
  expired, so a handler can tell a provider outage from a token that was never issued, and decide
  what to do: retry, show a message, or answer `503`.
- The identity claims stay valid until `ends_at`, so pages that need no API call keep working.
- The layer logs the failure at warn level, with the reason and without any token.
- The next request tries again. The retries are throttled: after a failure the layer does not call
  the provider again for a few seconds (5 by default), so an outage does not turn into a stream of
  token requests.

## Login and logout

At the callback:

- Parse `access_token`, `refresh_token`, `expires_in`, `scope` and `refresh_expires_in` as well as
  the ID token. Validate the ID token as today.
- Create a new session ID, so a session ID that the browser had before can never carry over. If the
  request has a session cookie, delete the old record.
- A provider that sends no refresh token is allowed. The session then lasts until `ends_at` and the
  layer logs at info level that it cannot be refreshed.

At logout: delete the record, clear the cookie, revoke the tokens at the provider (RFC 7009, see
below), and end the session at the provider as today.

### Revocation

The record is deleted first, so the session is gone whatever the provider does. Then, if the
provider announces a `revocation_endpoint` in its discovery document and the configuration allows
it (`with_token_revocation`, on by default), the layer posts the refresh token and then the access
token with `token` and `token_type_hint`, and the client authentication of the token endpoint. The
answer to success is `200` with an empty body. Some providers do not end the access tokens of a
grant with its refresh token, which is why the access token is revoked too. A failure is logged at
warn level, and the whole revocation has a time limit of 5 seconds, so a provider that is down or
slow cannot hold up a logout. A session in a cookie has no tokens, so there is nothing to revoke.

## The in-memory store

- A `HashMap` behind a `std::sync::Mutex`, holding at most 10,000 sessions by default. When it is
  full, expired sessions go first, then the one that ends soonest. A warning is logged.
- No background task, so the store does not need a runtime. Expired sessions are dropped when they
  are read and in a sweep after every 256 inserts.
- It is correct for one instance. After a restart everybody logs in again. With several instances
  users are logged out at random. The documentation says so in the first paragraph.

## Dependencies

- `tokio` with the `sync` feature only, optional, enabled by `sessions`, for the lock. It is
  already in the tree through `reqwest`.
- Random IDs come from `aws-lc-rs`, which `login` already uses. No other new dependency.

## Security notes

- The store holds ciphertext only, and its keys are hashes. A leaked Redis or database does not
  leak refresh tokens or usable session IDs.
- Refresh tokens never reach handlers, logs or `Debug` output.
- A compare-and-set on every write keeps a stale refresh, or a refresh on another instance, from
  undoing a logout.
- A new ID at every login prevents session fixation.
- The absolute limit holds however often the session is refreshed.

## Tests

Extend the mock identity provider in `crates/axum-oidc-auth/tests/common` with: the refresh grant, rotation on and off,
a response without ID token, `invalid_grant`, `server_error`, and a delay.

- Login stores tokens, the cookie holds only an ID, and a stateless cookie is ignored in store mode.
- Refresh before expiry, with and without rotation, with and without ID token, with a `sub` that
  does not match (refused).
- Ten parallel requests on an expired session cause exactly one refresh at the provider.
- Two layers with one store, as two instances: one refresh wins, the other follows through the
  version conflict.
- Refused grant deletes the session. A refused grant after another request rotated the token does not.
- Logout during a refresh leaves the session deleted.
- A transient failure (network error, `503`, `server_error`) keeps the session, serves the request,
  makes `access_token()` return `RefreshFailed` once the token has expired, and is not retried
  within the throttle window.
- An ID token whose `at_hash` does not match the access token is refused at login and at refresh,
  and a matching one is accepted, for SHA-256, SHA-384 and SHA-512 algorithms.
- The absolute limit, the idle timeout, and the throttled `extend`.
- Store conformance: one test function over `dyn SessionStore` that every store must pass, so a
  Redis store later runs the same checks.

## Compatibility and release

- Without `sessions`, or with it and no store, nothing changes. The new `Session` accessors exist
  with the feature only.
- A minor release, with a changelog entry, a README section and a provider table for refresh tokens.
  `SECURITY.md` lists what the store protects and what it does not.

## Decisions of the review

- The core design is agreed: store trait, encrypted records, hashed keys, version-checked writes.
- `TokenEndpointError` is our own structured error.
- A transient refresh failure serves the request and reports the failure through
  `AccessTokenError`.
- Defaults: 6 hours absolute limit, 30 minutes idle timeout.
- The `at_hash` claim of an ID token is checked against the access token whenever the ID token has
  it, at login and at every refresh. The hash algorithm follows the `alg` of the ID token (SHA-256
  for `RS256`, `ES256` and `PS256`, SHA-384 for the `*384` algorithms, SHA-512 for `*512`). A
  mismatch refuses the login or the refresh.

## Userinfo

`LoginConfig::with_userinfo(true)` (off by default) asks the `userinfo_endpoint` with the access
token after the ID token is validated, at the login and, with a store, at every refresh. The
answer is merged into the claims as a JSON object before they are read as the claims type of the
application.

- The answer must be an object with a `sub` equal to the one of the ID token (Core, section
  5.3.2). A signed answer is not supported.
- The claims that describe the token or the authentication cannot be replaced, so the endpoint
  cannot change who the token was issued to or when it ends.
- At the login a failure refuses the login, because the application asked for these claims. At a
  refresh a failure that may pass keeps the claims and renews the tokens, and a wrong subject
  ends the session like a wrong subject in the ID token does.
- The endpoint is not asked when the token endpoint issued no access token.

## Back-channel logout

`OpenID Connect Back-Channel Logout 1.0`: when the user logs out at the provider, or an
administrator ends the session there, the provider POSTs a signed `logout_token` to the
application, which then ends the matching sessions. This needs the store: a cookie session
cannot be revoked, so the endpoint exists only with `with_session_store`.

### Endpoint

`POST` on `LoginConfig::with_backchannel_logout_path` (default `/auth/backchannel-logout`), with
`application/x-www-form-urlencoded` and the field `logout_token`. The application registers the
full URL as the back-channel logout URI of the client at the provider. The request comes from the
provider, not from a browser, so it has no cookie and no CSRF protection beyond the signature.

- A valid token ends the sessions and the answer is `200` with `Cache-Control: no-store`. A token
  that matches no session is a success too, because the provider may send it for a session that
  has ended.
- An invalid token gets `400` and `{"error":"invalid_request"}`. The reason is logged, and the
  answer says nothing about it. Other methods get `405`.
- The body is limited in size, like every other body that the crate reads.

### Validation

The logout token is a JWT. It goes through the same checks as an ID token (algorithm allow-list,
signature against the keys of the provider, issuer, audience = client ID, `exp`), and then:

- `events` has the member `http://schemas.openid.net/event/backchannel-logout`.
- `jti` is present, and `iat` is present and not older than 5 minutes or more than 1 minute in
  the future.
- `sub` or `sid` is present.
- `nonce` is absent. This is what tells a logout token from an ID token, so that an ID token
  cannot be replayed as a logout token.

If `sid` is present it decides, and only the sessions with this `sid` end. Otherwise the sessions
of the `sub` end. A provider that sends both means one session.

### Replay

An old logout token must not end a newer session of the same user. The `iat` window bounds that,
and the layer remembers each `jti` until the token would have been refused for its age, so a
second delivery of the same token is answered with `200` and does nothing. This memory is per
instance. Across instances a replay is possible within the 5 minutes, and it needs a token that
the provider signed, which an attacker does not have. The memory has a fixed capacity. When it is
full, new tokens are refused with `400`, and the provider sends them again.

### The store

The store has to find sessions by the subject and by the `sid`, and the keys of the store are
hashes of random identifiers, so it gets two more values per session. To keep the raw `sub` and
`sid` out of the store, they are not stored as they are. Each is an HMAC-SHA256 under a key
derived from the session secret, with its own purpose (`bcl-sub` and `bcl-sid`), as hex.

```rust
impl NewSession {
    /// The index values of the session. Both are opaque to the store.
    pub fn with_index(self, subject: Option<String>, sid: Option<String>) -> Self;
}

trait SessionStore {
    /// Deletes every live session that was created with this subject index. Returns how many.
    fn delete_by_subject(&self, subject_key: &str) -> StoreFuture<'_, usize>;
    /// Deletes every live session that was created with this `sid` index. Returns how many.
    fn delete_by_sid(&self, sid_key: &str) -> StoreFuture<'_, usize>;
}
```

Both methods are required, so a store cannot forget to support them, and a store that cannot
find sessions by an index is not a store for an application that wants this. A breaking change
for implementers of the trait is fine before 1.0.0. The in-memory store keeps the two values with
each entry and scans its entries, which is cheap for its limit of 10,000 sessions. A Redis store
would keep a set per index value.

The `sid` comes from the ID token of the login. Without it, a logout token with a `sid` ends
nothing here, and the provider is expected to send the `sub` as well. The session record is not
changed: the index values live only in the store entry.

### Tests

- Both kinds of logout token end the right sessions and no others, for one user with several
  sessions and for another user.
- Every refusal: wrong signature, issuer, audience, expired, `iat` too old or in the future,
  missing or wrong event, a `nonce`, no `sub` and no `sid`, no `jti`, and an ID token.
- A replayed token ends nothing the second time. A newer session survives it.
- The endpoint is not served without a store, and it refuses `GET`.
- A store contract test for `delete_by_subject` and `delete_by_sid`, including expired sessions.

## Redis store

A second crate, `axum-oidc-auth-redis` (`crates/axum-oidc-auth-redis`), with `RedisSessionStore`,
a `SessionStore` for several instances that share their sessions. The main crate does not depend
on it, and the crate depends on `axum-oidc-auth` with the `sessions` feature. All the crates of the
workspace have one version and are released together.

### Client and API

- The client is the `redis` crate, version 1.8.5 (exact pin, like the other dependencies), with
  the features `tokio-comp`, `connection-manager` and `script`. Its minimum Rust version is 1.88,
  the same as ours. Version 2 of the crate is a release candidate that needs Rust 1.96, so it is
  not used.
- `RedisSessionStore::new(manager: redis::aio::ConnectionManager)`. The application builds the
  manager, so TLS, passwords, the database and Sentinel stay its configuration, and the manager
  reconnects by itself. `with_prefix(prefix)` sets the prefix of all the keys (default
  `axum-oidc-auth`), for several applications in one Redis.
- A store is cheap to clone and `Arc` is what `with_session_store` takes, as for every store.
- The store is tested against Valkey. It uses plain commands and Lua scripts only, which Redis
  (6.0 or newer) has too, so it should work with Redis. Redis itself is not tested, and the
  documentation of the crate says so.
- Not supported in the first version: Redis Cluster. The scripts touch several keys, which sit in
  different slots in a cluster. It can come later, with hash tags.

### Keys

All keys start with the prefix and a letter that says what they are:

| Key                    | Type | Holds                                                    |
| ---------------------- | ---- | -------------------------------------------------------- |
| `<prefix>:s:<key>`     | hash | the session: `d` data, `v` version, `u` subject, `i` sid |
| `<prefix>:u:<subject>` | set  | the keys of the sessions with this subject index value   |
| `<prefix>:i:<sid>`     | set  | the keys of the sessions with this sid index value       |

`<key>`, `<subject>` and `<sid>` are the opaque values of the layer, which are hex strings of 64
characters, so they hold nothing that needs escaping. The data is binary-safe in a hash field.

The expiry of a session is the expiry of its key (`PEXPIRE`, in milliseconds, at least 1 and at
most what Redis takes). Redis ends the session, and the store has no sweep and no background task.

### Operations

Every write is one Lua script, so each operation is atomic. A script gets the session key in `KEYS`
and the prefix and the arguments in `ARGV`, and builds the keys of the index sets from the stored
index values. That is why the scripts do not work in a cluster.

- **`create`**: if the key exists, the answer is `AlreadyExists`, which is `StoreError::AlreadyExists`.
  Otherwise it writes the hash with version 1, sets the expiry, adds the key to the sets of its
  index values, and raises the expiry of each set to the one of the session if that is later.
- **`load`**: `HMGET d v`. A key that does not exist, or that has expired, is `None`. This is a
  plain command and needs no script.
- **`replace`**: if the key is gone, `NotFound`. If the stored version is not the expected one,
  `VersionConflict`. Otherwise it writes `d` and the version plus one, and leaves the expiry as it
  is. A replace never creates a session that is gone.
- **`delete`**: removes the key from the sets of its index values, and deletes the hash. A key
  that is not there is no error.
- **`extend`**: if the key exists, sets its expiry, raises the expiry of its index sets with it, and
  answers `true`. Otherwise `false`. The sets must not expire before their sessions, or a
  back-channel logout would miss a live session.
- **`delete_by_subject`, `delete_by_sid`**: reads the set, deletes each session in it that still
  exists and still has this index value, takes it out of its other set, deletes the set, and
  answers how many sessions it deleted. A member whose session has expired is skipped and not
  counted, because Redis drops the session without telling the set. The index value of the
  session is checked as well, because the key of an expired session can be in use for another
  one. The first version of the script left the deleted session in its other set. The test that
  checks that the conformance suite leaves nothing behind found it.

The sets can hold stale members for a while. They are no problem for the answers, and they go with
the set, which expires with its last session. The size of a set is the number of live sessions of
one user or one `sid`, which is small.

The scripts are loaded with `EVALSHA` and fall back to `EVAL` (the `Script` type of the client).

### Errors

An error of Redis or of the connection is `StoreError::backend`, with the error of the client as
its source. The text names no address, user or password, because the client does not put them in
its errors, and the layer logs only the text of the store error.

### What the operator has to do

These go into the documentation of the crate:

- The eviction policy must not drop sessions. A `volatile-*` policy evicts keys with an expiry,
  which is all of them, when the memory is full. Use `noeviction`, or a database of its own.
- Sessions that are not written to disk are lost when Redis restarts. Persistence (AOF) is the
  operator's choice, and a lost session means a login again.
- Use the primary. A replica can be behind, which breaks the compare-and-set of `replace`.
- The store holds sealed data. Redis does not see claims or tokens, and the index values are HMACs.

### The conformance suite

The checks that every store has to pass move from `tests/session_store.rs` into a public module
of `axum-oidc-auth`, behind the cargo feature `store-conformance` (it implies `sessions`):

```rust
pub async fn check_store_contract(store: &dyn SessionStore);
pub async fn check_store_expiry(store: &dyn SessionStore);
pub async fn check_store_index(store: &dyn SessionStore);
pub async fn check_store_index_expiry(store: &dyn SessionStore);
pub async fn check_store_racing_replaces(store: Arc<dyn SessionStore>);
```

The functions panic when a check fails, so they run in any test framework. The in-memory store,
the Redis store and the store of someone else run the same checks, and a store author finds the
contract in one place. The module is test support, so it may panic, and it is documented as not
for production use.

- Every run of a check uses keys and index values of its own, made unique, and deletes what it
  created. A store that is shared with other things, or that still holds the sessions of an
  earlier run (a Redis does), passes like an empty one.
- `check_store_racing_replaces` spawns tasks of the runtime, so the feature enables `tokio/rt`.
  It checks what makes a store safe for several instances: of many `replace` calls with the same
  version, one wins.
- A suite that cannot fail is worth nothing. `tests/conformance_catches_bugs.rs` runs the checks
  against stores that each break one rule (a replace that ignores the version, a delete that does
  nothing, an index that finds nothing, data that is cut at a zero byte, and so on), and every one
  has to be found.

### Tests

- The conformance suite against a Valkey. A store that is given one `ConnectionManager` is also
  run through the layer: login, refresh and back-channel logout against the mock provider.
- Two stores with the same server and the same prefix share the sessions, and with different
  prefixes they do not.
- A session that expires in the server is gone for `load`, `replace` and `delete_by_*`, and its index
  entries do not count. `extend` keeps the index sets alive as long as the session.
- A store with a closed connection answers with a backend error and does not panic.
- The tests read `REDIS_URL`, the address of a Valkey (the name is the one of the client). Without
  it they are skipped with a message, unless `REQUIRE_REDIS=1` is set, which CI sets, so a missing
  server cannot pass unnoticed. CI starts a Valkey service container, pinned by digest, in its own
  workflow (`integration.yml`), so the quick checks of `build.yml` stay quick. Its job is a required
  check of the `main` ruleset, which is added once the job has run, because a required check that
  has never reported blocks every pull request. On a computer, a Valkey in a container does.

### Release

The release workflow publishes more than one crate: the tag is checked against the version of
every crate and its changelog, the checks run for the whole workspace (the Redis store against a
Valkey), the crates are published in the order of their dependencies (`axum-oidc-auth` first), and
each crate is signed with GPG and Sigstore. The list of crates is one variable at the top of the
workflow, and the workflow fails if it is not the list of the workspace, so a new crate cannot be
forgotten. There is one SLSA provenance file for all crates, with one subject for each crate,
instead of a file for each crate: it attests the same, and the release has one file less to
verify. The first release with the new crate is the first test of the workflow.

## Later (TODO)

- Redis Cluster for the Redis store, with hash tags.
