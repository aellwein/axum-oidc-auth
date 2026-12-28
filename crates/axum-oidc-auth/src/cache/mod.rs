//! Caching functionality for OIDC authentication.
//!
//! This module provides caching traits and type-safe cache key wrappers
//! to efficiently store OIDC configuration, JWKS keys, and token validation results.

use std::{fmt::Write as _, future::Future, pin::Pin, time::Duration};

use sha2::{Digest, Sha256};

pub mod memory;

pub use memory::InMemoryCache;

/// The start of the key of a validated token.
pub(crate) const TOKEN_KEY_PREFIX: &str = "token:";

/// The future that the methods of [`Cache`] return.
///
/// It is boxed so that a cache can be used as `Arc<dyn Cache>`.
pub type CacheFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where the layers keep what they learn about the provider.
///
/// A cache can be a local map or a shared backend such as Redis or Valkey, so that several
/// instances of an application share what one of them has fetched. The layers keep three kinds
/// of values in it, each under its own key: the discovery document, the individual signing
/// keys, and the claims of tokens that were validated.
///
/// # Implementing it
///
/// - [`get`](Self::get) must never return an entry whose time to live has passed. A validated
///   token that is served after it expired would be accepted without a check.
/// - The methods cannot fail. A cache that cannot reach its backend answers a miss from `get`
///   and drops the value in `set`: that only costs a request to the provider.
/// - [`set`](Self::set) may drop an entry, for example when the cache is full.
/// - The methods are called on the request path, so they must not take long. Set a timeout
///   on the backend.
/// - [`set_if_absent`](Self::set_if_absent) has a default that checks and sets in two steps. A
///   backend that can do it in one (`SET NX PX` in Redis) should override it.
/// - The values contain the claims of validated tokens. Treat them like the tokens
///   themselves: do not log them, and protect a shared backend such as Redis accordingly.
///   The keys are SHA-256 digests, so they do not reveal the token.
///
/// [`InMemoryCache`] is the default implementation.
pub trait Cache: Send + Sync {
    /// Retrieves a cached value by key.
    /// Returns `None` if the key doesn't exist or has expired.
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<String>>;

    /// Stores a value in the cache with the specified TTL.
    fn set<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheFuture<'a, ()>;

    /// Stores a value only if there is no live entry under the key, and tells whether it did.
    ///
    /// The layers use it to let one request in each cooldown window download the signing keys.
    /// The default checks and then sets, so two callers at the same moment can both succeed,
    /// which only costs one more download.
    fn set_if_absent<'a>(
        &'a self,
        key: &'a str,
        value: String,
        ttl: Duration,
    ) -> CacheFuture<'a, bool> {
        Box::pin(async move {
            if self.get(key).await.is_some() {
                return false;
            }
            self.set(key, value, ttl).await;
            true
        })
    }
}

/// Feeds one field into the hasher with a length prefix.
///
/// The prefix keeps field boundaries unambiguous, so `["ab", "c"]` and `["a", "bc"]` hash
/// differently.
fn hash_field(hasher: &mut Sha256, field: &str) {
    hasher.update((field.len() as u64).to_be_bytes());
    hasher.update(field.as_bytes());
}

/// Encodes `bytes` as lowercase hexadecimal.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        },
    )
}

/// Type-safe cache key for JWT tokens.
///
/// Prevents accidentally mixing token cache keys with other cache key types.
///
/// A cache hit skips signature verification, so the key must be collision resistant:
/// it is the SHA-256 digest of the token and its validation context.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct TokenCacheKey(String);

impl TokenCacheKey {
    /// Creates a cache key from a JWT token by hashing it with SHA-256.
    #[cfg(test)]
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        let mut hasher = Sha256::new();
        hash_field(&mut hasher, token);
        Self(format!("{TOKEN_KEY_PREFIX}{}", to_hex(&hasher.finalize())))
    }

    /// Creates a cache key from a token and validation context.
    ///
    /// The issuer and the audience list are part of the key, so a token validated for one
    /// context is never served for another.
    #[must_use]
    pub fn from_token_with_context(
        token: &str,
        jwks_uri: &str,
        issuer: Option<&str>,
        audience: Option<&[String]>,
    ) -> Self {
        let mut hasher = Sha256::new();
        hash_field(&mut hasher, token);
        hash_field(&mut hasher, jwks_uri);
        match issuer {
            Some(issuer) => {
                hasher.update([1_u8]);
                hash_field(&mut hasher, issuer);
            }
            None => hasher.update([0_u8]),
        }
        match audience {
            Some(audience) => {
                hasher.update([1_u8]);
                hasher.update((audience.len() as u64).to_be_bytes());
                for value in audience {
                    hash_field(&mut hasher, value);
                }
            }
            None => hasher.update([0_u8]),
        }
        Self(format!("{TOKEN_KEY_PREFIX}{}", to_hex(&hasher.finalize())))
    }

    /// Returns the cache key as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Type-safe cache key for OIDC configuration.
///
/// Prevents accidentally mixing config cache keys with other cache key types.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ConfigCacheKey(String);

impl ConfigCacheKey {
    /// Creates a cache key for OIDC configuration.
    #[must_use]
    pub fn from_url(url: &str) -> Self {
        Self(format!("config:{url}"))
    }

    /// Returns the cache key as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Type-safe cache key for individual JWK keys.
///
/// Prevents accidentally mixing JWK cache keys with other cache key types.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct JwkCacheKey(String);

impl JwkCacheKey {
    /// Creates a cache key for a specific JWK.
    #[must_use]
    pub fn from_jwks_uri_and_kid(jwks_uri: &str, kid: &str) -> Self {
        Self(format!("jwk:{jwks_uri}:{kid}"))
    }

    /// Returns the cache key as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audience(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn token_key_is_a_sha256_digest() {
        let key = TokenCacheKey::from_token("a.b.c");
        let digest = key.as_str().strip_prefix("token:").expect("prefix");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn token_key_is_deterministic_and_token_specific() {
        assert_eq!(
            TokenCacheKey::from_token("a.b.c"),
            TokenCacheKey::from_token("a.b.c")
        );
        assert_ne!(
            TokenCacheKey::from_token("a.b.c"),
            TokenCacheKey::from_token("a.b.d")
        );
    }

    #[test]
    fn context_key_separates_issuers() {
        let a =
            TokenCacheKey::from_token_with_context("t", "https://jwks", Some("https://a"), None);
        let b =
            TokenCacheKey::from_token_with_context("t", "https://jwks", Some("https://b"), None);
        let none = TokenCacheKey::from_token_with_context("t", "https://jwks", None, None);
        let empty = TokenCacheKey::from_token_with_context("t", "https://jwks", Some(""), None);
        assert_ne!(a, b);
        assert_ne!(none, empty);
    }

    #[test]
    fn context_key_has_unambiguous_audience_boundaries() {
        let ab_c = audience(&["ab", "c"]);
        let a_bc = audience(&["a", "bc"]);
        let a = TokenCacheKey::from_token_with_context("t", "https://jwks", None, Some(&ab_c));
        let b = TokenCacheKey::from_token_with_context("t", "https://jwks", None, Some(&a_bc));
        assert_ne!(a, b);
    }

    #[test]
    fn context_key_separates_absent_and_empty_audience() {
        let none = TokenCacheKey::from_token_with_context("t", "https://jwks", None, None);
        let empty = TokenCacheKey::from_token_with_context("t", "https://jwks", None, Some(&[]));
        assert_ne!(none, empty);
    }

    #[test]
    fn context_key_separates_token_from_issuer() {
        let a = TokenCacheKey::from_token_with_context("ab", "https://jwks", Some("c"), None);
        let b = TokenCacheKey::from_token_with_context("a", "https://jwks", Some("bc"), None);
        assert_ne!(a, b);
    }

    #[test]
    fn the_token_key_depends_on_the_jwks_uri() {
        let a = TokenCacheKey::from_token_with_context("t", "https://a/jwks", None, None);
        let b = TokenCacheKey::from_token_with_context("t", "https://b/jwks", None, None);
        assert_ne!(a, b);
    }
}
