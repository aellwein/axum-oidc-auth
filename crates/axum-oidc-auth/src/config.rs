//! Configuration types and traits for OIDC authentication.

use std::time::Duration;

use crate::error::OidcError;

/// Default TTL for token validation results (5 minutes)
pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(300);
/// Default TTL for JWKS keys (1 hour)
pub const DEFAULT_JWKS_TTL: Duration = Duration::from_secs(3600);
/// Default TTL for OIDC configuration (24 hours)
pub const DEFAULT_CONFIG_TTL: Duration = Duration::from_secs(86400);
/// Default minimum time between two JWKS downloads (1 minute)
pub const DEFAULT_JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

/// Trait for providing `OIDC` authentication configuration.
pub trait AuthenticationConfigProvider {
    /// Returns the URL of the `OIDC` provider.
    ///
    /// This URL should be the base URL of the `OIDC` provider, such as `https://example.com`.
    fn get_provider_url(&self) -> &str;

    /// Returns the URL for the `OpenID` Connect configuration.
    /// If `None`, the default URL will be constructed as `<provider_url>/.well-known/openid-configuration`.
    fn get_openid_configuration_url(&self) -> Option<&str>;

    /// Returns the TTL (time-to-live) for `JWKS` keys in the cache.
    /// Defaults to 1 hour if not implemented.
    fn get_jwks_cache_ttl(&self) -> Duration {
        DEFAULT_JWKS_TTL
    }

    /// Returns the longest time a validated token stays in the cache.
    ///
    /// A cache hit skips the signature check, so a token that was revoked, or whose signing
    /// key was withdrawn, is still accepted until its cache entry expires. The entry lives
    /// for the remaining lifetime of the token or this long, whichever is shorter. Defaults
    /// to 5 minutes. A zero duration turns token caching off.
    fn get_token_cache_max_ttl(&self) -> Duration {
        DEFAULT_TOKEN_TTL
    }

    /// Returns the minimum time between two JWKS downloads.
    ///
    /// A token whose `kid` is not in the cache makes the layer download the JWKS. Anyone can
    /// send such a token, so the layer downloads at most once per cooldown and rejects
    /// tokens with an unknown `kid` in between. A provider that rotates its signing keys
    /// is picked up after at most one cooldown. Defaults to 1 minute.
    fn get_jwks_refresh_cooldown(&self) -> Duration {
        DEFAULT_JWKS_REFRESH_COOLDOWN
    }

    /// Returns the TTL (time-to-live) for `OIDC` configuration in the cache.
    /// Defaults to 24 hours if not implemented.
    fn get_config_cache_ttl(&self) -> Duration {
        DEFAULT_CONFIG_TTL
    }

    /// Returns the expected issuer for tokens.
    ///
    /// If `None`, the issuer from the OIDC configuration document is used.
    fn get_expected_issuer(&self) -> Option<&str> {
        None
    }

    /// Returns the expected audience values for tokens.
    ///
    /// A token is accepted only if its `aud` claim names one of these values. This is what
    /// keeps a token that the issuer minted for another client or API, or an ID token, from
    /// being accepted here. The audience is required: if this returns `None` or an empty
    /// list, the layer rejects every request with a configuration error, unless
    /// [`allow_any_audience`](Self::allow_any_audience) opts out.
    fn get_expected_audience(&self) -> Option<&[String]> {
        None
    }

    /// Opts out of audience validation when no audience is configured.
    ///
    /// Defaults to `false`. Returning `true` while
    /// [`get_expected_audience`](Self::get_expected_audience) returns nothing accepts
    /// tokens that the issuer minted for any client or API, ID tokens included. Only do this
    /// when the issuer is dedicated to this service.
    fn allow_any_audience(&self) -> bool {
        false
    }
}

/// Returns the audiences to enforce, or an error if none are configured and the
/// configuration does not opt out.
///
/// `Ok(None)` means the configuration explicitly allows any audience.
///
/// # Errors
/// Returns [`OidcError::ConfigurationError`] if no audience is configured and
/// [`AuthenticationConfigProvider::allow_any_audience`] is `false`.
/// The settings that have a default, read from the trait that carries them, so that the default
/// of a setting is written in one place only.
pub(crate) struct DefaultSettings;

impl AuthenticationConfigProvider for DefaultSettings {
    fn get_provider_url(&self) -> &str {
        ""
    }

    fn get_openid_configuration_url(&self) -> Option<&str> {
        None
    }
}

pub(crate) fn resolve_expected_audience(
    config: &impl AuthenticationConfigProvider,
) -> Result<Option<&[String]>, OidcError> {
    match config.get_expected_audience().filter(|a| !a.is_empty()) {
        Some(audience) => Ok(Some(audience)),
        None if config.allow_any_audience() => Ok(None),
        None => Err(OidcError::ConfigurationError(
            "no expected audience configured".to_string(),
        )),
    }
}

/// OIDC provider configuration document.
///
/// The crate reads it from the discovery document of the provider. It is `#[non_exhaustive]`:
/// create it with [`OidcConfiguration::new`] and the `with_*` methods.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[non_exhaustive]
pub struct OidcConfiguration {
    /// URI where the JWKS can be retrieved.
    pub jwks_uri: String,
    /// Issuer identifier for the provider.
    pub issuer: String,
    /// Where the browser is sent to log in. Used by the login flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    /// Where an authorization code is exchanged for tokens. Used by the login flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    /// Where the browser is sent to end the provider session. Used by the login flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    /// Where tokens are revoked (RFC 7009). Used by the login flow to revoke the tokens of a
    /// stored session at logout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    /// Where the claims of a user are asked with the access token. Used by the login flow if
    /// `LoginConfig::with_userinfo` is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Config {
        audience: Option<Vec<String>>,
        allow_any: bool,
    }

    impl AuthenticationConfigProvider for Config {
        fn get_provider_url(&self) -> &str {
            "https://issuer.example"
        }

        fn get_openid_configuration_url(&self) -> Option<&str> {
            None
        }

        fn get_expected_audience(&self) -> Option<&[String]> {
            self.audience.as_deref()
        }

        fn allow_any_audience(&self) -> bool {
            self.allow_any
        }
    }

    fn audience(values: &[&str]) -> Option<Vec<String>> {
        Some(values.iter().map(|v| (*v).to_string()).collect())
    }

    #[test]
    fn the_settings_name_a_provider_only_if_one_is_configured() {
        assert_eq!(DefaultSettings.get_provider_url(), "");
        assert_eq!(DefaultSettings.get_openid_configuration_url(), None);
        assert_eq!(DefaultSettings.get_expected_audience(), None);

        let config = Config {
            audience: None,
            allow_any: false,
        };
        assert_eq!(config.get_provider_url(), "https://issuer.example");
        assert_eq!(config.get_openid_configuration_url(), None);
    }

    #[test]
    fn configured_audience_is_enforced() {
        let config = Config {
            audience: audience(&["api"]),
            allow_any: false,
        };
        assert_eq!(
            resolve_expected_audience(&config).unwrap(),
            audience(&["api"]).as_deref()
        );
    }

    #[test]
    fn configured_audience_wins_over_the_opt_out() {
        let config = Config {
            audience: audience(&["api"]),
            allow_any: true,
        };
        assert_eq!(
            resolve_expected_audience(&config).unwrap(),
            audience(&["api"]).as_deref()
        );
    }

    #[test]
    fn missing_audience_is_a_configuration_error() {
        let config = Config {
            audience: None,
            allow_any: false,
        };
        assert!(matches!(
            resolve_expected_audience(&config),
            Err(OidcError::ConfigurationError(_))
        ));
    }

    #[test]
    fn empty_audience_is_a_configuration_error() {
        let config = Config {
            audience: audience(&[]),
            allow_any: false,
        };
        assert!(matches!(
            resolve_expected_audience(&config),
            Err(OidcError::ConfigurationError(_))
        ));
    }

    #[test]
    fn opt_out_allows_any_audience() {
        for audience in [None, self::audience(&[])] {
            let config = Config {
                audience,
                allow_any: true,
            };
            assert_eq!(resolve_expected_audience(&config).unwrap(), None);
        }
    }
}
