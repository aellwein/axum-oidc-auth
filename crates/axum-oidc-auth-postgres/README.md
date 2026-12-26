# axum-oidc-auth-postgres

A PostgreSQL session store for [axum-oidc-auth](https://github.com/aellwein/axum-oidc-auth).
Several instances of an application share their sessions, so a login, a refresh, a logout and a
back-channel logout hold for all of them, and the sessions survive a restart.

```rust
let pool = PgPool::connect("postgres://app@db.internal/app").await?;
let store = PostgresSessionStore::new(pool);
store.create_table().await?;

// In the login of the host: .session_store(Arc::new(store), |s| s)
```

PostgreSQL does not remove expired rows by itself: call `delete_expired()` from a task or a job.

The documentation on [docs.rs](https://docs.rs/axum-oidc-auth-postgres) says how the sessions are
kept and what to set up: the table, the sweeping, TLS and the isolation level. The store is tested
against PostgreSQL 18.

The crate is released together with axum-oidc-auth, under the same version.

## License

Apache-2.0, like axum-oidc-auth.
