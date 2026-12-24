//! The configuration of one host: its provider, and what is validated or logged in for it.

use std::{sync::Arc, time::Duration};

#[cfg(feature = "login")]
use super::login::{HostContext, LoginBuilder};
use super::{
    error::Problems,
    types::{DiscoveryUrl, HostName, ProviderUrl, ValueError},
};
use crate::config::{AuthenticationConfigProvider, DefaultSettings};
#[cfg(feature = "login")]
use crate::login::LoginConfig;

/// The entry point for the configuration of one host.
///
/// `Host` has no value. [`Host::builder`] starts the configuration, and the value that results is
/// given to [`OidcAuthBuilder::host`](super::OidcAuthBuilder::host).
#[derive(Debug)]
#[non_exhaustive]
pub struct Host;

impl Host {
    /// Starts the configuration of the host `name`: a host name with an optional port, such as
    /// `app.example` or `localhost:3000`. A name that is not valid is reported by `build()`
    /// together with the other problems, and the chain goes on.
    pub fn builder<N>(name: N) -> HostBuilder
    where
        N: TryInto<HostName>,
        N::Error: Into<ValueError>,
    {
        let mut builder = HostBuilder::empty();
        match name.try_into() {
            Ok(name) => builder.name = Some(name),
            Err(e) => builder.problem("name", e.into()),
        }
        builder
    }
}

/// The configuration of one host. Create it with [`Host::builder`].
///
/// A setter never fails. A value that is not valid is remembered, and `build()` reports it together
/// with every other problem, so that one start of the server shows them all.
#[derive(Debug)]
#[must_use]
pub struct HostBuilder {
    name: Option<HostName>,
    provider: Option<ProviderUrl>,
    discovery_default: bool,
    discovery_url: Option<DiscoveryUrl>,
    expected_issuer: Option<String>,
    jwks_cache_ttl: Option<Duration>,
    config_cache_ttl: Option<Duration>,
    jwks_refresh_cooldown: Option<Duration>,
    bearer: Option<BearerBuilder>,
    #[cfg(feature = "login")]
    login: Option<LoginBuilder>,
    problems: Vec<(&'static str, String)>,
}

impl HostBuilder {
    fn empty() -> Self {
        Self {
            name: None,
            provider: None,
            discovery_default: false,
            discovery_url: None,
            expected_issuer: None,
            jwks_cache_ttl: None,
            config_cache_ttl: None,
            jwks_refresh_cooldown: None,
            bearer: None,
            #[cfg(feature = "login")]
            login: None,
            problems: Vec::new(),
        }
    }

    fn problem(&mut self, field: &'static str, error: ValueError) {
        self.problems.push((field, error.message().to_string()));
    }

    /// Sets the URL of the OpenID provider, which is its issuer unless
    /// [`expected_issuer`](Self::expected_issuer) says otherwise. Required.
    ///
    /// It takes a [`ProviderUrl`] or text that is checked the same way: it must use HTTPS (a
    /// loopback host may use plain HTTP, for development) and have no credentials, query or
    /// fragment. A value that is refused is reported by `build()` as the problem `provider`, not
    /// here. The text is kept as it is written, because the issuer of the provider is compared with
    /// it, so a trailing slash counts.
    ///
    /// ```
    /// use axum_oidc_auth::{Host, OidcAuth};
    ///
    /// let error = OidcAuth::builder()
    ///     .host(Host::builder("api.example").provider("http://idp.example").bearer(|b| b.audience("a")))
    ///     .build()
    ///     .unwrap_err();
    /// assert_eq!(error.problems()[0].field(), "provider");
    /// ```
    pub fn provider<U>(mut self, url: U) -> Self
    where
        U: TryInto<ProviderUrl>,
        U::Error: Into<ValueError>,
    {
        match url.try_into() {
            Ok(url) => self.provider = Some(url),
            Err(e) => self.problem("provider", e.into()),
        }
        self
    }

    /// Looks the provider's configuration up at `<provider>/.well-known/openid-configuration`.
    /// This is what happens when neither this method nor [`discovery_url`](Self::discovery_url) is
    /// called. Calling both is an error.
    pub fn discovery_default(mut self) -> Self {
        self.discovery_default = true;
        self
    }

    /// Looks the provider's configuration up at this URL. Calling this and
    /// [`discovery_default`](Self::discovery_default) is an error.
    pub fn discovery_url<U>(mut self, url: U) -> Self
    where
        U: TryInto<DiscoveryUrl>,
        U::Error: Into<ValueError>,
    {
        match url.try_into() {
            Ok(url) => self.discovery_url = Some(url),
            Err(e) => self.problem("discovery_url", e.into()),
        }
        self
    }

    /// Sets the issuer that tokens must have, for a provider whose issuer is not its URL. Without
    /// it, the issuer of the discovery document is used, and it must be bound to the provider URL.
    pub fn expected_issuer(mut self, issuer: impl Into<String>) -> Self {
        let issuer = issuer.into();
        if issuer.is_empty() {
            self.problems
                .push(("expected_issuer", "must not be empty".to_string()));
        } else {
            self.expected_issuer = Some(issuer);
        }
        self
    }

    /// Sets how long a signing key of the provider stays in the cache. Defaults to 1 hour.
    ///
    /// A key that the provider has withdrawn is still used until its entry expires, so a shorter
    /// time picks up a revocation of a key sooner and costs more requests to the provider. A key
    /// that is not in the cache is downloaded at most once per
    /// [`jwks_refresh_cooldown`](Self::jwks_refresh_cooldown).
    pub fn jwks_cache_ttl(mut self, ttl: Duration) -> Self {
        self.jwks_cache_ttl = Some(ttl);
        self
    }

    /// Sets how long the provider's configuration document (its endpoints and its issuer) stays in
    /// the cache. Defaults to 24 hours. It changes rarely, so a long time is fine.
    pub fn config_cache_ttl(mut self, ttl: Duration) -> Self {
        self.config_cache_ttl = Some(ttl);
        self
    }

    /// Sets the shortest time between two downloads of the signing keys. Defaults to 1 minute.
    ///
    /// A token whose `kid` is not in the cache makes the layer download the keys. Anyone can send
    /// such a token, so the layer downloads at most once per cooldown and refuses tokens with an
    /// unknown `kid` in between. A provider that rotates its keys is picked up after at most one
    /// cooldown.
    pub fn jwks_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.jwks_refresh_cooldown = Some(cooldown);
        self
    }

    /// Validates bearer tokens for this host. `settings` receives an empty [`BearerBuilder`] and
    /// returns it configured.
    ///
    /// ```
    /// use axum_oidc_auth::{Host, OidcAuth};
    ///
    /// let auth = OidcAuth::builder()
    ///     .host(
    ///         Host::builder("api.example")
    ///             .provider("https://idp.example")
    ///             .bearer(|b| b.audience("my-api")),
    ///     )
    ///     .build();
    /// assert!(auth.is_ok());
    /// ```
    pub fn bearer(mut self, settings: impl FnOnce(BearerBuilder) -> BearerBuilder) -> Self {
        self.bearer = Some(settings(BearerBuilder::empty()));
        self
    }

    /// Logs users in with the browser login for this host (feature `login`). `settings` receives an
    /// empty [`LoginBuilder`] and returns it configured. The host can have bearer settings as well.
    ///
    /// The host of the redirect URI has to be the name of this host, because the cookies belong to
    /// one host.
    ///
    /// ```
    /// use axum_oidc_auth::{Host, OidcAuth};
    ///
    /// let auth = OidcAuth::builder()
    ///     .host(
    ///         Host::builder("app.example")
    ///             .provider("https://idp.example/realms/main")
    ///             .login(|l| {
    ///                 l.confidential_client("my-client", "client-secret")
    ///                     .redirect_uri("https://app.example/auth/callback")
    ///                     // At least 32 random bytes, read from a secret store in a real application.
    ///                     .session_secret("0123456789abcdef0123456789abcdef")
    ///             }),
    ///     )
    ///     .build();
    /// assert!(auth.is_ok());
    /// ```
    #[cfg(feature = "login")]
    pub fn login(mut self, settings: impl FnOnce(LoginBuilder) -> LoginBuilder) -> Self {
        self.login = Some(settings(LoginBuilder::empty()));
        self
    }

    /// Checks the configuration and returns what the layers need, or records every problem.
    pub(crate) fn finish(self, problems: &mut Problems) -> Option<HostSettings> {
        let label = self
            .name
            .as_ref()
            .map_or("<invalid name>".to_string(), |n| n.as_str().to_string());
        let host = Some(label.as_str());
        let before = problems.len();
        for (field, message) in &self.problems {
            problems.push(host, field, message);
        }
        if self.provider.is_none() && self.problems.iter().all(|(f, _)| *f != "provider") {
            problems.push(host, "provider", "required: call .provider(..)");
        }
        if self.discovery_default && self.discovery_url.is_some() {
            problems.push(
                host,
                "discovery",
                "discovery_default() and discovery_url() contradict each other, use one",
            );
        }
        let name_text = self.name.as_ref().map(HostName::as_str);
        let has_login = self.has_login();
        if self.bearer.is_none() && !has_login {
            problems.push(host, "settings", Self::NEEDS_SETTINGS);
        }
        let bearer = self.bearer.and_then(|b| b.finish(host, problems));
        #[cfg(feature = "login")]
        let login = self.login.and_then(|login| {
            login.finish(
                &HostContext {
                    name: name_text.unwrap_or_default(),
                    provider_url: self.provider.as_ref().map(ProviderUrl::as_str),
                    discovery_url: self.discovery_url.as_ref().map(DiscoveryUrl::as_str),
                    expected_issuer: self.expected_issuer.as_deref(),
                    jwks_cache_ttl: self.jwks_cache_ttl,
                    config_cache_ttl: self.config_cache_ttl,
                    jwks_refresh_cooldown: self.jwks_refresh_cooldown,
                },
                problems,
            )
        });
        let _ = name_text;
        if problems.len() != before {
            return None;
        }
        let defaults = DefaultSettings;
        Some(HostSettings {
            name: self.name?,
            provider_url: self.provider?.as_str().to_string(),
            openid_configuration_url: self.discovery_url.map(|u| u.as_str().to_string()),
            expected_issuer: self.expected_issuer,
            jwks_cache_ttl: self
                .jwks_cache_ttl
                .unwrap_or_else(|| defaults.get_jwks_cache_ttl()),
            config_cache_ttl: self
                .config_cache_ttl
                .unwrap_or_else(|| defaults.get_config_cache_ttl()),
            jwks_refresh_cooldown: self
                .jwks_refresh_cooldown
                .unwrap_or_else(|| defaults.get_jwks_refresh_cooldown()),
            bearer,
            #[cfg(feature = "login")]
            login,
        })
    }

    #[cfg(feature = "login")]
    const NEEDS_SETTINGS: &'static str =
        "the host needs bearer settings or login settings: call .bearer(..) or .login(..)";

    #[cfg(not(feature = "login"))]
    const NEEDS_SETTINGS: &'static str = "the host needs bearer settings: call .bearer(..)";

    #[cfg(feature = "login")]
    fn has_login(&self) -> bool {
        self.login.is_some()
    }

    #[cfg(not(feature = "login"))]
    fn has_login(&self) -> bool {
        false
    }
}

/// The settings for the validation of bearer tokens on one host. [`HostBuilder::bearer`] passes
/// one to the closure. It cannot be created anywhere else.
///
/// ```compile_fail,E0624
/// // The type can only be reached through `HostBuilder::bearer`.
/// let _ = axum_oidc_auth::builder::BearerBuilder::empty();
/// ```
#[derive(Debug)]
#[must_use]
pub struct BearerBuilder {
    audiences: Vec<String>,
    allow_any_audience: bool,
    token_cache_max_ttl: Option<Duration>,
    problems: Vec<(&'static str, String)>,
}

impl BearerBuilder {
    fn empty() -> Self {
        Self {
            audiences: Vec::new(),
            allow_any_audience: false,
            token_cache_max_ttl: None,
            problems: Vec::new(),
        }
    }

    /// Accepts tokens whose `aud` claim names this value. Call it again for more values. A token
    /// is accepted if it names at least one of them.
    ///
    /// One of this and [`allow_any_audience`](Self::allow_any_audience) is required. The audience is
    /// what keeps a token that was issued for another client or API from being accepted.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        let audience = audience.into();
        if audience.is_empty() {
            self.problems
                .push(("bearer.audience", "must not be empty".to_string()));
        } else {
            self.audiences.push(audience);
        }
        self
    }

    /// Accepts tokens whatever their `aud` claim says. Use it only when the provider issues tokens
    /// for this API alone. Giving it together with an audience is an error.
    pub fn allow_any_audience(mut self) -> Self {
        self.allow_any_audience = true;
        self
    }

    /// Sets the longest time a validated token stays in the cache. A zero duration turns the token
    /// cache off. Defaults to 5 minutes.
    pub fn token_cache_max_ttl(mut self, ttl: Duration) -> Self {
        self.token_cache_max_ttl = Some(ttl);
        self
    }

    fn finish(self, host: Option<&str>, problems: &mut Problems) -> Option<BearerSettings> {
        let before = problems.len();
        for (field, message) in &self.problems {
            problems.push(host, field, message);
        }
        if self.audiences.is_empty() && !self.allow_any_audience {
            problems.push(
                host,
                "bearer.audience",
                "required: call .audience(..), or .allow_any_audience() to accept every audience",
            );
        }
        if !self.audiences.is_empty() && self.allow_any_audience {
            problems.push(
                host,
                "bearer.audience",
                "audience(..) and allow_any_audience() contradict each other, use one",
            );
        }
        if problems.len() != before {
            return None;
        }
        Some(BearerSettings {
            audience: (!self.audiences.is_empty()).then_some(self.audiences),
            token_cache_max_ttl: self
                .token_cache_max_ttl
                .unwrap_or_else(|| DefaultSettings.get_token_cache_max_ttl()),
        })
    }
}

/// A host's settings as the layers use them. They are checked, so a layer cannot fail on them.
#[derive(Debug)]
pub(crate) struct HostSettings {
    pub(crate) name: HostName,
    provider_url: String,
    openid_configuration_url: Option<String>,
    expected_issuer: Option<String>,
    jwks_cache_ttl: Duration,
    config_cache_ttl: Duration,
    jwks_refresh_cooldown: Duration,
    pub(crate) bearer: Option<BearerSettings>,
    #[cfg(feature = "login")]
    pub(crate) login: Option<LoginConfig>,
}

/// The bearer settings of a host.
#[derive(Debug)]
pub(crate) struct BearerSettings {
    audience: Option<Vec<String>>,
    token_cache_max_ttl: Duration,
}

/// The settings of one host, shared by the layer and the services that it makes. The validation
/// code reads them through the trait that 1.x configurations implement.
#[derive(Debug, Clone)]
pub(crate) struct SharedSettings(pub(crate) Arc<HostSettings>);

impl AuthenticationConfigProvider for SharedSettings {
    fn get_provider_url(&self) -> String {
        self.0.provider_url.clone()
    }

    fn get_openid_configuration_url(&self) -> Option<String> {
        self.0.openid_configuration_url.clone()
    }

    fn get_jwks_cache_ttl(&self) -> Duration {
        self.0.jwks_cache_ttl
    }

    fn get_token_cache_max_ttl(&self) -> Duration {
        self.0.bearer.as_ref().map_or_else(
            || DefaultSettings.get_token_cache_max_ttl(),
            |bearer| bearer.token_cache_max_ttl,
        )
    }

    fn get_jwks_refresh_cooldown(&self) -> Duration {
        self.0.jwks_refresh_cooldown
    }

    fn get_config_cache_ttl(&self) -> Duration {
        self.0.config_cache_ttl
    }

    fn get_expected_issuer(&self) -> Option<String> {
        self.0.expected_issuer.clone()
    }

    fn get_expected_audience(&self) -> Option<Vec<String>> {
        self.0
            .bearer
            .as_ref()
            .and_then(|bearer| bearer.audience.clone())
    }

    fn allow_any_audience(&self) -> bool {
        // A host without bearer settings has no bearer layer, so this is only read for hosts that
        // have them.
        self.0
            .bearer
            .as_ref()
            .is_some_and(|bearer| bearer.audience.is_none())
    }
}
