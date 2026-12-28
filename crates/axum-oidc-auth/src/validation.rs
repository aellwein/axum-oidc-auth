//! High-level token validation and OIDC configuration management.

use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

use jsonwebtoken::{decode_header, jwk::Jwk};
use serde::de::DeserializeOwned;

use crate::{
    cache::{Cache, ConfigCacheKey, JwkCacheKey, TokenCacheKey},
    config::{AuthenticationConfigProvider, OidcConfiguration},
    error::{ErrorDetail, OidcError},
    fetch::{MAX_DOCUMENT_BYTES, get_json_limited},
    jwks::{fetch_and_cache_jwks, validate_token_with_jwk},
    locks::KeyedLocks,
    token::extract_token_ttl,
};

/// Returns whether the issuer in a discovery document is the provider URL it was found under.
///
/// OIDC Discovery 1.0, section 4.3, requires the two to be identical. A trailing slash is
/// ignored, since providers differ in whether they publish one.
fn issuer_matches_provider(issuer: &str, provider_url: &str) -> bool {
    issuer.trim_end_matches('/') == provider_url.trim_end_matches('/')
}

/// Determines the issuer that tokens must carry.
///
/// An issuer set with [`AuthenticationConfigProvider::get_expected_issuer`] is used as is.
/// Otherwise the issuer of the discovery document is used, but only if it matches the
/// provider URL. Without that check, whoever controls the discovery document, for example
/// by a wrong or hijacked configuration URL, decides which issuer is trusted.
///
/// # Errors
/// Returns [`OidcError::ConfigurationError`] if the discovery document names another issuer
/// than the provider URL and no expected issuer is configured.
pub(crate) fn resolve_expected_issuer<'a>(
    config: &'a impl AuthenticationConfigProvider,
    config_doc: &'a OidcConfiguration,
) -> Result<&'a str, OidcError> {
    if let Some(issuer) = config.get_expected_issuer() {
        return Ok(issuer);
    }
    if issuer_matches_provider(&config_doc.issuer, config.get_provider_url()) {
        Ok(&config_doc.issuer)
    } else {
        Err(OidcError::ConfigurationError(
            "issuer in the discovery document does not match the provider URL".into(),
        ))
    }
}

/// How long a validated token may stay in the cache: its remaining lifetime, but never
/// longer than the configured maximum.
fn token_cache_ttl(token: &str, config: &impl AuthenticationConfigProvider) -> Duration {
    extract_token_ttl(token).min(config.get_token_cache_max_ttl())
}

/// Claims the right to download the JWKS from `jwks_uri`.
///
/// Returns `true` for the first caller in each `cooldown` window and `false` for everyone
/// else. The claim is recorded before the download starts, so a slow or failing provider
/// is not hit again until the cooldown has passed.
async fn try_claim_jwks_refresh(
    cache: &Arc<dyn Cache>,
    jwks_uri: &str,
    cooldown: Duration,
) -> bool {
    let key = format!("jwks-refresh:{jwks_uri}");
    cache.set_if_absent(&key, "1".to_string(), cooldown).await
}

/// One download of a JWKS at a time in this process, for each JWKS URI.
static JWKS_LOCKS: LazyLock<KeyedLocks> = LazyLock::new(KeyedLocks::default);

/// What the cache says about the last download of a JWKS: it is running, it worked, or it
/// failed.
const JWKS_PENDING: &str = "pending";
const JWKS_OK: &str = "ok";
const JWKS_FAILED: &str = "failed";

fn jwks_state_key(jwks_uri: &str) -> String {
    format!("jwks-state:{jwks_uri}")
}

async fn cached_jwk(cache: &Arc<dyn Cache>, key: &JwkCacheKey) -> Result<Option<Jwk>, OidcError> {
    cache
        .get(key.as_str())
        .await
        .map(|jwk| {
            serde_json::from_str(&jwk).map_err(|e| {
                OidcError::CacheError(ErrorDetail::with_source(
                    "Failed to deserialize cached JWK",
                    e,
                ))
            })
        })
        .transpose()
}

/// Returns the key `kid` of `jwks_uri`, from the cache or by downloading the JWKS.
///
/// The kid comes from an unverified token, so anyone can force a miss. Requests that miss at the
/// same time wait for one download, and there is at most one download per cooldown.
///
/// # Errors
/// [`OidcError::InvalidToken`] if the provider does not publish the key, and
/// [`OidcError::JwksError`] if the provider's keys could not be downloaded.
async fn signing_key(
    cache: &Arc<dyn Cache>,
    jwks_uri: &str,
    kid: &str,
    config: &(impl AuthenticationConfigProvider + Send + Sync),
) -> Result<Jwk, OidcError> {
    let key = JwkCacheKey::from_jwks_uri_and_kid(jwks_uri, kid);
    if let Some(jwk) = cached_jwk(cache, &key).await? {
        return Ok(jwk);
    }

    let lock = JWKS_LOCKS.lock_for(jwks_uri);
    let _guard = lock.lock().await;
    // The request that held the lock may have downloaded it.
    if let Some(jwk) = cached_jwk(cache, &key).await? {
        return Ok(jwk);
    }

    let cooldown = config.get_jwks_refresh_cooldown();
    let state_key = jwks_state_key(jwks_uri);
    if !try_claim_jwks_refresh(cache, jwks_uri, cooldown).await {
        match cache.get(&state_key).await.as_deref() {
            Some(JWKS_OK) => {
                return Err(OidcError::InvalidToken("unknown signing key".into()));
            }
            Some(JWKS_FAILED) => {
                return Err(OidcError::JwksError(
                    "the last download of the JWKS failed".into(),
                ));
            }
            // Another instance that shares the cache is downloading, or a request was dropped
            // while it did. Nothing is known about this key yet, so it is not refused.
            _ => {}
        }
    }

    cache
        .set(&state_key, JWKS_PENDING.to_string(), cooldown)
        .await;
    let result = fetch_and_cache_jwks(cache, jwks_uri, config, kid).await;
    let state = match result {
        Err(OidcError::JwksError(_)) => JWKS_FAILED,
        _ => JWKS_OK,
    };
    cache.set(&state_key, state.to_string(), cooldown).await;
    result
}

/// Fetches or retrieves OIDC configuration from cache.
///
/// This function first checks the cache for existing OIDC configuration.
/// If not found or expired, it fetches the configuration from the provider's
/// well-known endpoint and caches it for future use.
///
/// # Arguments
/// * `cache` - The cache implementation to use
/// * `config_url` - The URL to fetch the OIDC configuration from
/// * `config` - Configuration provider for cache TTL settings
///
/// # Returns
/// The OIDC configuration containing the JWKS URI and other provider information
pub(crate) async fn get_oidc_config(
    cache: &Arc<dyn Cache>,
    config_url: &str,
    config: &(impl AuthenticationConfigProvider + Send + Sync),
) -> Result<OidcConfiguration, OidcError> {
    let config_cache_key = ConfigCacheKey::from_url(config_url);

    // Try cache first
    if let Some(cached_config) = cache.get(config_cache_key.as_str()).await {
        return serde_json::from_str(&cached_config).map_err(|e| {
            OidcError::CacheError(ErrorDetail::with_source(
                "Failed to deserialize cached config",
                e,
            ))
        });
    }

    // Cache miss - fetch from remote
    let config_doc: OidcConfiguration = get_json_limited(config_url, MAX_DOCUMENT_BYTES)
        .await
        .map_err(|e| {
            OidcError::ConfigurationError(ErrorDetail::with_source(
                "Failed to fetch OIDC config",
                e,
            ))
        })?;

    // Cache the result
    if let Ok(serialized) = serde_json::to_string(&config_doc) {
        cache
            .set(
                config_cache_key.as_str(),
                serialized,
                config.get_config_cache_ttl(),
            )
            .await;
    }

    Ok(config_doc)
}

/// Validates a JWT token and caches the validation result.
///
/// The cache holds the claims as the token has them, not as `T` serializes them, so layers with
/// different claims types can share it.
///
/// This is the main validation orchestration function that:
/// 1. Checks if the token's claims are already cached
/// 2. If not cached, extracts the key ID from the token header
/// 3. Retrieves the appropriate JWK (from cache or by fetching JWKS)
/// 4. Validates the token and caches the result
///
/// # Arguments
/// * `cache` - The cache implementation to use
/// * `token` - The JWT token to validate
/// * `jwks_uri` - The URI where JWKs can be fetched
/// * `expected_issuer` - The expected issuer for the token
/// * `expected_audience` - The expected audience values for the token
/// * `config` - Configuration provider for cache TTL settings
///
/// # Returns
/// The validated and deserialized token claims
pub(crate) async fn validate_and_cache_token<T>(
    cache: &Arc<dyn Cache>,
    token: &str,
    jwks_uri: &str,
    expected_issuer: Option<&str>,
    expected_audience: Option<&[String]>,
    config: &(impl AuthenticationConfigProvider + Send + Sync),
) -> Result<T, OidcError>
where
    T: DeserializeOwned,
{
    let token_cache_key =
        TokenCacheKey::from_token_with_context(token, jwks_uri, expected_issuer, expected_audience);

    // Check token cache first
    if let Some(cached_claims) = cache.get(token_cache_key.as_str()).await {
        let claims = serde_json::from_str(&cached_claims).map_err(|e| {
            OidcError::CacheError(ErrorDetail::with_source(
                "Failed to deserialize cached token",
                e,
            ))
        })?;
        return typed_claims(claims);
    }

    // Extract kid from token header
    let header = decode_header(token).map_err(|e| {
        OidcError::InvalidToken(ErrorDetail::with_source("Failed to decode JWT header", e))
    })?;

    let kid = header.kid.ok_or(OidcError::MissingKid)?;

    let jwk = signing_key(cache, jwks_uri, &kid, config).await?;

    // Validate token with JWK
    let claims = validate_token_with_jwk::<serde_json::Value>(
        token,
        &jwk,
        header.alg,
        expected_issuer,
        expected_audience,
    )
    .map_err(OidcError::ValidationError)?;

    // Cache the validated token
    let token_ttl = token_cache_ttl(token, config);
    if !token_ttl.is_zero()
        && let Ok(serialized) = serde_json::to_string(&claims)
    {
        cache
            .set(token_cache_key.as_str(), serialized, token_ttl)
            .await;
    }

    typed_claims(claims)
}

/// Reads the claims of a validated token as the type of the application.
fn typed_claims<T: DeserializeOwned>(claims: serde_json::Value) -> Result<T, OidcError> {
    serde_json::from_value(claims).map_err(|e| {
        OidcError::ValidationError(ErrorDetail::with_source("JWT validation failed", e))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthenticationConfigProvider, DEFAULT_CONFIG_TTL, DEFAULT_JWKS_TTL};
    use std::time::Duration;

    struct TestConfig;

    impl AuthenticationConfigProvider for TestConfig {
        fn get_provider_url(&self) -> &str {
            "https://example.com"
        }

        fn get_openid_configuration_url(&self) -> Option<&str> {
            None
        }

        fn get_jwks_cache_ttl(&self) -> Duration {
            DEFAULT_JWKS_TTL
        }

        fn get_config_cache_ttl(&self) -> Duration {
            DEFAULT_CONFIG_TTL
        }
    }

    #[test]
    fn test_token_cache_key_consistency() {
        let token = "test.token.here";
        let key1 = TokenCacheKey::from_token(token);
        let key2 = TokenCacheKey::from_token(token);
        assert_eq!(key1, key2);
    }

    /// Like `TestConfig`, but with an issuer that is set explicitly.
    struct PinnedIssuerConfig;

    impl AuthenticationConfigProvider for PinnedIssuerConfig {
        fn get_provider_url(&self) -> &str {
            "https://example.com"
        }

        fn get_openid_configuration_url(&self) -> Option<&str> {
            None
        }

        fn get_expected_issuer(&self) -> Option<&str> {
            Some("https://login.example.org/tenant")
        }
    }

    fn doc_with_issuer(issuer: &str) -> OidcConfiguration {
        OidcConfiguration {
            jwks_uri: "https://example.com/jwks".to_string(),
            issuer: issuer.to_string(),
            authorization_endpoint: None,
            token_endpoint: None,
            end_session_endpoint: None,
            revocation_endpoint: None,
            userinfo_endpoint: None,
        }
    }

    #[test]
    fn issuer_of_the_discovery_document_must_match_the_provider_url() {
        let ok = |issuer: &str| {
            resolve_expected_issuer(&TestConfig, &doc_with_issuer(issuer)).map(str::to_string)
        };
        assert_eq!(ok("https://example.com").unwrap(), "https://example.com");
        assert_eq!(ok("https://example.com/").unwrap(), "https://example.com/");

        for issuer in [
            "https://evil.example",
            "https://example.com.evil.example",
            "http://example.com",
            "https://example.com/other",
            "",
        ] {
            assert!(
                matches!(ok(issuer), Err(OidcError::ConfigurationError(_))),
                "{issuer}"
            );
        }
    }

    #[test]
    fn trailing_slash_of_the_provider_url_is_ignored() {
        assert!(issuer_matches_provider(
            "https://example.com",
            "https://example.com/"
        ));
        assert!(issuer_matches_provider(
            "https://example.com/",
            "https://example.com"
        ));
    }

    #[test]
    fn explicit_expected_issuer_is_used_as_is() {
        let doc = doc_with_issuer("https://some-other-issuer.example");
        assert_eq!(
            resolve_expected_issuer(&PinnedIssuerConfig, &doc).unwrap(),
            "https://login.example.org/tenant"
        );
    }

    /// Turns token caching off.
    struct NoTokenCacheConfig;

    impl AuthenticationConfigProvider for NoTokenCacheConfig {
        fn get_provider_url(&self) -> &str {
            "https://example.com"
        }

        fn get_openid_configuration_url(&self) -> Option<&str> {
            None
        }

        fn get_token_cache_max_ttl(&self) -> Duration {
            Duration::ZERO
        }
    }

    /// A syntactically valid JWT that expires `seconds` from now. The signature is never checked.
    fn token_expiring_in(seconds: u64) -> String {
        use base64::Engine;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time after epoch")
            .as_secs();
        let payload = engine.encode(format!(r#"{{"exp":{}}}"#, now + seconds));
        format!("e30.{payload}.AAAA")
    }

    #[test]
    fn the_test_settings_leave_the_discovery_url_to_the_default() {
        assert_eq!(TestConfig.get_openid_configuration_url(), None);
        for config in [
            &PinnedIssuerConfig as &dyn AuthenticationConfigProvider,
            &NoTokenCacheConfig,
        ] {
            assert_eq!(config.get_provider_url(), "https://example.com");
            assert_eq!(config.get_openid_configuration_url(), None);
        }
    }

    #[test]
    fn long_lived_tokens_are_cached_only_up_to_the_maximum() {
        let ttl = token_cache_ttl(&token_expiring_in(86_400), &TestConfig);
        assert_eq!(ttl, crate::config::DEFAULT_TOKEN_TTL);
    }

    #[test]
    fn short_lived_tokens_are_cached_until_they_expire() {
        let ttl = token_cache_ttl(&token_expiring_in(10), &TestConfig);
        assert!(ttl <= Duration::from_secs(10), "{ttl:?}");
        assert!(ttl > Duration::from_secs(5), "{ttl:?}");
    }

    #[test]
    fn a_zero_maximum_turns_token_caching_off() {
        let ttl = token_cache_ttl(&token_expiring_in(3600), &NoTokenCacheConfig);
        assert_eq!(ttl, Duration::ZERO);
    }

    fn memory_cache() -> Arc<dyn Cache> {
        Arc::new(crate::cache::InMemoryCache::new())
    }

    /// A syntactically valid JWT whose header names `kid`. The signature is never checked.
    fn token_with_kid(kid: &str) -> String {
        use base64::Engine;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#));
        format!("{header}.e30.AAAA")
    }

    #[tokio::test]
    async fn refresh_claim_is_granted_once_per_cooldown() {
        let cache = memory_cache();
        let cooldown = Duration::from_secs(60);
        assert!(try_claim_jwks_refresh(&cache, "https://a.example/jwks", cooldown).await);
        assert!(!try_claim_jwks_refresh(&cache, "https://a.example/jwks", cooldown).await);
        assert!(try_claim_jwks_refresh(&cache, "https://b.example/jwks", cooldown).await);
    }

    #[tokio::test]
    async fn refresh_claim_is_granted_again_without_a_cooldown() {
        let cache = memory_cache();
        assert!(try_claim_jwks_refresh(&cache, "https://a.example/jwks", Duration::ZERO).await);
        assert!(try_claim_jwks_refresh(&cache, "https://a.example/jwks", Duration::ZERO).await);
    }

    #[tokio::test]
    async fn unknown_kid_within_the_cooldown_is_rejected_without_a_download() {
        use axum_core::response::IntoResponse;

        let cache = memory_cache();
        // jwks_uri is unreachable: a download attempt would fail with a JwksError (500).
        let jwks_uri = "https://unreachable.invalid/jwks";
        assert!(try_claim_jwks_refresh(&cache, jwks_uri, Duration::from_secs(60)).await);
        cache
            .set(
                &jwks_state_key(jwks_uri),
                JWKS_OK.to_string(),
                Duration::from_secs(60),
            )
            .await;

        let token = token_with_kid("never-published");
        let result = validate_and_cache_token::<serde_json::Value>(
            &cache,
            &token,
            jwks_uri,
            Some("https://issuer.example"),
            Some(&["api".to_string()]),
            &TestConfig,
        )
        .await;

        let err = result.expect_err("unknown kid is rejected");
        assert!(matches!(err, OidcError::InvalidToken(_)));
        assert_eq!(err.into_response().status().as_u16(), 401);
    }

    #[tokio::test]
    async fn a_failed_download_is_a_server_error_and_not_an_invalid_token() {
        let cache = memory_cache();
        let jwks_uri = "https://unreachable-too.invalid/jwks";
        for _ in 0..2 {
            let result = validate_and_cache_token::<serde_json::Value>(
                &cache,
                &token_with_kid("k1"),
                jwks_uri,
                None,
                None,
                &TestConfig,
            )
            .await;
            assert!(matches!(result, Err(OidcError::JwksError(_))), "{result:?}");
        }
    }

    #[tokio::test]
    async fn a_download_that_someone_else_claimed_without_a_result_does_not_refuse_the_token() {
        let cache = memory_cache();
        let jwks_uri = "https://unreachable-claimed.invalid/jwks";
        assert!(try_claim_jwks_refresh(&cache, jwks_uri, Duration::from_secs(60)).await);

        let result = validate_and_cache_token::<serde_json::Value>(
            &cache,
            &token_with_kid("k1"),
            jwks_uri,
            None,
            None,
            &TestConfig,
        )
        .await;

        // It was downloaded, which fails here, instead of being refused as an unknown key.
        assert!(matches!(result, Err(OidcError::JwksError(_))), "{result:?}");
    }

    #[tokio::test]
    async fn token_without_kid_is_rejected() {
        use base64::Engine;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let token = format!(
            "{}.e30.AAAA",
            engine.encode(r#"{"alg":"RS256","typ":"JWT"}"#)
        );

        let result = validate_and_cache_token::<serde_json::Value>(
            &memory_cache(),
            &token,
            "https://unreachable.invalid/jwks",
            None,
            None,
            &TestConfig,
        )
        .await;
        assert!(matches!(result, Err(OidcError::MissingKid)));
    }
}
