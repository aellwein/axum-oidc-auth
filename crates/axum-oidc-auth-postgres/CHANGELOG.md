# Changelog

All notable changes to axum-oidc-auth-postgres are listed here, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/). The crate is released together with axum-oidc-auth, under the same version.

## 3.0.0 - 2026-12-28

### Removed

- **Breaking:** `PostgresSessionStore` has no `extend` any more, which left `SessionStore` of axum-oidc-auth 3.0.

## 2.1.0 - 2026-12-26

### Added

- `PostgresSessionStore`, a `SessionStore` of `axum-oidc-auth` for PostgreSQL, so several instances of an application share their sessions, including refresh and back-channel logout. It is built from a `sqlx::PgPool`, keeps the sessions in one table (`with_table`), makes it with `create_table` or hands out the SQL (`schema_sql`), and removes expired rows with `delete_expired`. The tests run against PostgreSQL 18.
- The crate re-exports `sqlx` 0.9, so an application builds the pool with exactly the version that `PostgresSessionStore::new` takes. No TLS feature of `sqlx` is enabled: the application chooses one.
