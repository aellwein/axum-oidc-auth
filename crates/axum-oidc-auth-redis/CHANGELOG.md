# Changelog

All notable changes to axum-oidc-auth-redis are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/). The crate is released together with axum-oidc-auth, under the same version.

## Unreleased

### Added

- `RedisSessionStore`, a `SessionStore` of `axum-oidc-auth` for Redis and Valkey, so several instances of an application share their sessions, including refresh and back-channel logout. It is built from a `redis::aio::ConnectionManager` and takes a key prefix (`with_prefix`). Every operation is one Lua script, so it is atomic. The tests run against Valkey. Redis Cluster is not supported.
- The crate re-exports `redis`, so an application builds the connection with exactly the version that `RedisSessionStore::new` takes.
