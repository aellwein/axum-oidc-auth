# Changelog

All notable changes to axum-oidc-auth-redis are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/). The crate is released together with axum-oidc-auth, under the same version.

## 3.0.1 - 2026-12-29

### Changed

- Dependencies are no longer required in one exact version. A newer compatible release is accepted: one of the same major version, or for `0.x` crates of the same minor version. Before, an application could not update such a dependency, for example `reqwest`, without a new release of this crate. It still requires axum-oidc-auth in the same version.

## 3.0.0 - 2026-12-28

### Removed

- **Breaking:** `RedisSessionStore` has no `extend` any more, which left `SessionStore` of axum-oidc-auth 3.0.

## 2.1.0 - 2026-12-26

### Changed

- The minimum Rust version is 1.94, up from 1.88.

## 2.0.0 - 2026-12-24

### Changed

- Released as 2.0.0 together with axum-oidc-auth 2.0.0, whose types it implements. `RedisCache` and `RedisSessionStore` are unchanged. The examples use the builder: `OidcAuth::builder().cache(..)` for the cache and `LoginBuilder::session_store(..)` for the store.

## 1.0.0 - 2026-12-23

The first release of axum-oidc-auth-redis. It starts at 1.0.0, like axum-oidc-auth, with which it is released.

### Added

- `RedisCache`, a `Cache` of `axum-oidc-auth` for Redis and Valkey, so several instances share the OpenID configuration, the signing keys and validated tokens. Every entry is one string with the lifetime as its expiry, and `set_if_absent` is one `SET NX PX`. A server that cannot be reached is a miss. It is built from a `redis::aio::ConnectionManager` and takes a key prefix (`with_prefix`).
- `RedisSessionStore`, a `SessionStore` of `axum-oidc-auth` for Redis and Valkey, so several instances of an application share their sessions, including refresh and back-channel logout. It is built from a `redis::aio::ConnectionManager` and takes a key prefix (`with_prefix`). Every operation is one Lua script, so it is atomic. The tests run against Valkey. Redis Cluster is not supported.
- The crate re-exports `redis`, so an application builds the connection with exactly the version that `RedisSessionStore::new` takes.
