//! A PostgreSQL session store for [`axum-oidc-auth`](axum_oidc_auth).
//!
//! [`PostgresSessionStore`] implements [`SessionStore`] for several instances of an application
//! that share their sessions, and for sessions that survive a restart. A user who logs in at one
//! instance is logged in at all of them, and a refresh, a logout or a back-channel logout at one
//! instance holds for the others.
//!
//! ```no_run
//! use std::{sync::Arc, time::Duration};
//!
//! use axum_oidc_auth::{Host, OidcAuth};
//! use axum_oidc_auth_postgres::PostgresSessionStore;
//! use axum_oidc_auth_postgres::sqlx::PgPool;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // The application builds the pool, so the address, the password and TLS are its own business.
//! let pool = PgPool::connect("postgres://app@db.internal/app").await?;
//!
//! let store = PostgresSessionStore::new(pool);
//! store.create_table().await?;
//!
//! // PostgreSQL does not remove expired rows by itself.
//! let sweeper = store.clone();
//! tokio::spawn(async move {
//!     let mut interval = tokio::time::interval(Duration::from_secs(10 * 60));
//!     loop {
//!         interval.tick().await;
//!         if let Err(error) = sweeper.delete_expired().await {
//!             eprintln!("cannot remove expired sessions: {error}");
//!         }
//!     }
//! });
//!
//! let auth = OidcAuth::builder()
//!     .host(
//!         Host::builder("app.example")
//!             .provider("https://idp.example/realms/main")
//!             .login(|l| {
//!                 l.confidential_client("my-client", "a client secret, from a secret store")
//!                     .redirect_uri("https://app.example/auth/callback")
//!                     .session_secret("a session secret of at least 32 bytes, from a secret store")
//!                     .session_store(Arc::new(store), |s| s)
//!             }),
//!     )
//!     .build()?;
//! # let _ = auth;
//! # Ok(())
//! # }
//! ```
//!
//! # What is stored
//!
//! The layer encrypts every session before it gives it to the store, so the database holds sealed
//! bytes, a version, and two index values that are HMACs of the subject and of the `sid`. It never
//! sees the claims, the tokens or the user. There is one table, `axum_oidc_auth_sessions` unless
//! [`PostgresSessionStore::with_table`] names another one:
//!
//! | Column        | Type          | Holds                                 |
//! | ------------- | ------------- | ------------------------------------- |
//! | `key`         | `text`        | the key of the session, primary key   |
//! | `data`        | `bytea`       | the sealed session                    |
//! | `version`     | `bigint`      | raised by every replacement           |
//! | `expires_at`  | `timestamptz` | when the session ends                 |
//! | `subject_key` | `text`        | the index value of the subject        |
//! | `sid_key`     | `text`        | the index value of the `sid`          |
//!
//! Every operation that writes is one statement, so it is atomic, also when several instances use
//! the same session at once. All times are those of the database, so the clocks of the instances
//! do not have to agree.
//!
//! # What you have to set up
//!
//! * **The table.** Call [`PostgresSessionStore::create_table`] at startup, or put
//!   [`PostgresSessionStore::schema_sql`] into your own migrations. The second way suits a database
//!   role that may not create tables.
//! * **Sweeping.** An expired session is never returned, but its row stays until
//!   [`PostgresSessionStore::delete_expired`] removes it. Call that from a task or a job.
//! * **TLS.** This crate enables no TLS feature of `sqlx`. Add `sqlx` to your application with the
//!   one you want, for example `tls-rustls`, and the same version as this crate.
//! * **Use the primary.** A replica can be behind.
//! * **The default isolation level**, `read committed`. With a stricter one, sessions that are
//!   written at the same time fail with a serialization error instead of a version conflict.
//!
//! # Errors
//!
//! An error of the database or of the connection is a [`StoreError::Backend`]. The layer logs its
//! text and treats the session as not found, or fails the login.
//!
//! # Testing your own setup
//!
//! The store passes the checks of `axum_oidc_auth::login::conformance`, which the cargo feature
//! `store-conformance` of axum-oidc-auth adds. They are test support, and the tests of this crate
//! run them against a PostgreSQL.

#![warn(missing_docs)]

use std::{fmt, sync::Arc, time::Duration};

use axum_oidc_auth::login::{
    NewSession, ReplaceOutcome, SessionStore, StoreError, StoreFuture, StoredSession,
};
use sqlx::PgPool;

/// The `sqlx` crate that this store is built on. [`PostgresSessionStore::new`] takes a type of it,
/// so the version of the crate is part of the API of this crate. Use this re-export to build the
/// pool with exactly that version.
pub use sqlx;

/// The name of the table, if [`PostgresSessionStore::with_table`] is not used.
const DEFAULT_TABLE: &str = "axum_oidc_auth_sessions";

/// The longest name of a table. The names of its indexes add up to 12 characters, and PostgreSQL
/// cuts a name after 63.
const MAX_TABLE_LEN: usize = 51;

/// The longest lifetime that is sent to the database, in milliseconds: 100 years. A longer one,
/// for example `Duration::MAX`, is cut to this, because a timestamp cannot hold it.
const MAX_TTL_MS: i64 = 3_153_600_000_000;

/// The name of the table is not one that [`PostgresSessionStore::with_table`] accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidTableName(String);

impl fmt::Display for InvalidTableName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} is not a table name: use up to {MAX_TABLE_LEN} of a-z, 0-9 and _, \
             not starting with a digit",
            self.0
        )
    }
}

impl std::error::Error for InvalidTableName {}

/// The statements of the store for one table.
struct Statements {
    table: String,
    create: String,
    load: String,
    replace: String,
    exists: String,
    delete: String,
    extend: String,
    delete_by_subject: String,
    delete_by_sid: String,
    delete_expired: String,
}

impl Statements {
    /// `table` is put into the statements as it is, so it must be a checked name.
    fn new(table: &str) -> Self {
        // `$n * INTERVAL '1 millisecond'` is a lifetime counted from now.
        Self {
            table: table.to_owned(),
            create: format!(
                "INSERT INTO \"{table}\" AS s \
                 (key, data, version, expires_at, subject_key, sid_key) \
                 VALUES ($1, $2, 1, now() + $3 * INTERVAL '1 millisecond', $4, $5) \
                 ON CONFLICT (key) DO UPDATE SET data = EXCLUDED.data, version = 1, \
                 expires_at = EXCLUDED.expires_at, subject_key = EXCLUDED.subject_key, \
                 sid_key = EXCLUDED.sid_key \
                 WHERE s.expires_at <= now()"
            ),
            load: format!(
                "SELECT data, version FROM \"{table}\" WHERE key = $1 AND expires_at > now()"
            ),
            replace: format!(
                "UPDATE \"{table}\" SET data = $3, version = version + 1 \
                 WHERE key = $1 AND version = $2 AND expires_at > now() RETURNING version"
            ),
            exists: format!("SELECT 1 FROM \"{table}\" WHERE key = $1 AND expires_at > now()"),
            delete: format!("DELETE FROM \"{table}\" WHERE key = $1"),
            extend: format!(
                "UPDATE \"{table}\" SET expires_at = now() + $2 * INTERVAL '1 millisecond' \
                 WHERE key = $1 AND expires_at > now()"
            ),
            delete_by_subject: format!(
                "DELETE FROM \"{table}\" WHERE subject_key = $1 AND expires_at > now()"
            ),
            delete_by_sid: format!(
                "DELETE FROM \"{table}\" WHERE sid_key = $1 AND expires_at > now()"
            ),
            delete_expired: format!("DELETE FROM \"{table}\" WHERE expires_at <= now()"),
        }
    }

    /// The statements that make the table and its indexes. Each one does nothing if it is there.
    fn schema(&self) -> [String; 4] {
        let table = &self.table;
        [
            format!(
                "CREATE TABLE IF NOT EXISTS \"{table}\" (\
                 key text PRIMARY KEY, \
                 data bytea NOT NULL, \
                 version bigint NOT NULL, \
                 expires_at timestamptz NOT NULL, \
                 subject_key text, \
                 sid_key text)"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS \"{table}_subject_idx\" ON \"{table}\" (subject_key) \
                 WHERE subject_key IS NOT NULL"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS \"{table}_sid_idx\" ON \"{table}\" (sid_key) \
                 WHERE sid_key IS NOT NULL"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS \"{table}_expiry_idx\" ON \"{table}\" (expires_at)"
            ),
        ]
    }
}

/// A [`SessionStore`] in PostgreSQL.
///
/// See the [crate documentation](crate) for how it keeps the sessions and what the database needs.
/// A store is cheap to clone, and the clones share the pool.
#[derive(Clone)]
pub struct PostgresSessionStore {
    pool: PgPool,
    statements: Arc<Statements>,
}

impl fmt::Debug for PostgresSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The pool is not shown: its options may hold an address and a password.
        f.debug_struct("PostgresSessionStore")
            .field("table", &self.statements.table)
            .finish_non_exhaustive()
    }
}

impl PostgresSessionStore {
    /// Creates a store that uses the connections of `pool`, with the table
    /// `axum_oidc_auth_sessions`, see [`with_table`](Self::with_table).
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            statements: Arc::new(Statements::new(DEFAULT_TABLE)),
        }
    }

    /// Sets the name of the table. The default is `axum_oidc_auth_sessions`.
    ///
    /// Applications that share one database use tables of their own, so they do not see each
    /// other's sessions. All instances of one application need the same table. The table is looked
    /// up in the `search_path` of the connections, which is how to put it into another schema.
    ///
    /// # Errors
    /// [`InvalidTableName`] unless the name has 1 to 51 characters out of `a-z`, `0-9` and `_` and
    /// does not start with a digit. The name becomes part of the SQL, so nothing else is accepted.
    pub fn with_table(mut self, table: &str) -> Result<Self, InvalidTableName> {
        let valid = (1..=MAX_TABLE_LEN).contains(&table.len())
            && !table.starts_with(|c: char| c.is_ascii_digit())
            && table
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !valid {
            return Err(InvalidTableName(table.to_owned()));
        }
        self.statements = Arc::new(Statements::new(table));
        Ok(self)
    }

    /// The SQL that makes the table and its indexes, for the migrations of an application.
    ///
    /// It can be run again: what is there already stays as it is. A later version of this crate
    /// that needs another table says so in its changelog.
    #[must_use]
    pub fn schema_sql(&self) -> String {
        self.statements
            .schema()
            .map(|statement| format!("{statement};\n"))
            .concat()
    }

    /// Makes the table and its indexes if they are not there.
    ///
    /// Several instances may call it at the same time: an advisory lock makes them take turns.
    ///
    /// # Errors
    /// [`StoreError::Backend`] if the database fails, for example because the role may not create
    /// tables.
    pub async fn create_table(&self) -> Result<(), StoreError> {
        let mut transaction = self.pool.begin().await.map_err(backend)?;
        // `IF NOT EXISTS` alone fails when two sessions create the same table at once.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(&self.statements.table)
            .execute(&mut *transaction)
            .await
            .map_err(backend)?;
        for statement in self.statements.schema() {
            sqlx::query(&statement)
                .execute(&mut *transaction)
                .await
                .map_err(backend)?;
        }
        transaction.commit().await.map_err(backend)
    }

    /// Removes the rows of the sessions that have expired, and returns how many there were.
    ///
    /// They are not sessions any more, so this only frees space. Every instance may call it.
    ///
    /// # Errors
    /// [`StoreError::Backend`] if the database fails.
    pub async fn delete_expired(&self) -> Result<u64, StoreError> {
        let done = sqlx::query(&self.statements.delete_expired)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        Ok(done.rows_affected())
    }

    /// Deletes the live sessions of an index value with `statement`.
    fn delete_by_index<'a>(&'a self, statement: &'a str, value: &str) -> StoreFuture<'a, usize> {
        let value = value.to_owned();
        Box::pin(async move {
            let done = sqlx::query(statement)
                .bind(value)
                .execute(&self.pool)
                .await
                .map_err(backend)?;
            usize::try_from(done.rows_affected()).map_err(StoreError::backend)
        })
    }
}

/// The lifetime for the database, in milliseconds: at least 1, and at most [`MAX_TTL_MS`].
fn millis(ttl: Duration) -> i64 {
    i64::try_from(ttl.as_millis())
        .unwrap_or(i64::MAX)
        .clamp(1, MAX_TTL_MS)
}

fn backend(error: sqlx::Error) -> StoreError {
    StoreError::backend(error)
}

fn version_of(version: i64) -> Result<u64, StoreError> {
    u64::try_from(version)
        .map_err(|_| StoreError::backend("the stored version of a session is negative"))
}

impl SessionStore for PostgresSessionStore {
    fn create(&self, key: &str, session: NewSession) -> StoreFuture<'_, ()> {
        let key = key.to_owned();
        Box::pin(async move {
            let done = sqlx::query(&self.statements.create)
                .bind(key)
                .bind(session.data)
                .bind(millis(session.ttl))
                .bind(session.subject_key)
                .bind(session.sid_key)
                .execute(&self.pool)
                .await
                .map_err(backend)?;
            // No row was written: a live session has the key.
            if done.rows_affected() == 1 {
                Ok(())
            } else {
                Err(StoreError::AlreadyExists)
            }
        })
    }

    fn load(&self, key: &str) -> StoreFuture<'_, Option<StoredSession>> {
        let key = key.to_owned();
        Box::pin(async move {
            let row: Option<(Vec<u8>, i64)> = sqlx::query_as(&self.statements.load)
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .map_err(backend)?;
            row.map(|(data, version)| Ok(StoredSession::new(data, version_of(version)?)))
                .transpose()
        })
    }

    fn replace(
        &self,
        key: &str,
        expected_version: u64,
        data: Vec<u8>,
    ) -> StoreFuture<'_, ReplaceOutcome> {
        let key = key.to_owned();
        Box::pin(async move {
            // No stored version is negative, so one that does not fit matches nothing.
            let expected = i64::try_from(expected_version).unwrap_or(-1);
            let replaced: Option<(i64,)> = sqlx::query_as(&self.statements.replace)
                .bind(&key)
                .bind(expected)
                .bind(data)
                .fetch_optional(&self.pool)
                .await
                .map_err(backend)?;
            if let Some((version,)) = replaced {
                return Ok(ReplaceOutcome::Replaced {
                    version: version_of(version)?,
                });
            }
            // Nothing was written. This only says why.
            let there = sqlx::query(&self.statements.exists)
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .map_err(backend)?;
            Ok(match there {
                Some(_) => ReplaceOutcome::VersionConflict,
                None => ReplaceOutcome::NotFound,
            })
        })
    }

    fn delete(&self, key: &str) -> StoreFuture<'_, ()> {
        let key = key.to_owned();
        Box::pin(async move {
            sqlx::query(&self.statements.delete)
                .bind(key)
                .execute(&self.pool)
                .await
                .map_err(backend)?;
            Ok(())
        })
    }

    fn extend(&self, key: &str, ttl: Duration) -> StoreFuture<'_, bool> {
        let key = key.to_owned();
        Box::pin(async move {
            let done = sqlx::query(&self.statements.extend)
                .bind(key)
                .bind(millis(ttl))
                .execute(&self.pool)
                .await
                .map_err(backend)?;
            Ok(done.rows_affected() == 1)
        })
    }

    fn delete_by_subject(&self, subject_key: &str) -> StoreFuture<'_, usize> {
        self.delete_by_index(&self.statements.delete_by_subject, subject_key)
    }

    fn delete_by_sid(&self, sid_key: &str) -> StoreFuture<'_, usize> {
        self.delete_by_index(&self.statements.delete_by_sid, sid_key)
    }
}
