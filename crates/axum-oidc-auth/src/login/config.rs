//! Configuration of the login flow.

use std::time::Duration;

#[cfg(feature = "sessions")]
use std::sync::Arc;

use crate::{
    ErrorDetail, OidcError,
    config::{AuthenticationConfigProvider, DefaultSettings},
};

use super::crypto::SealingKey;
#[cfg(feature = "sessions")]
use super::store::SessionStore;

/// The lifetime of a session in the cookie, when it is not set.
const DEFAULT_COOKIE_SESSION_MAX_AGE: Duration = Duration::from_secs(30 * 60);

/// The lifetime of a session in a store, when it is not set.
#[cfg(feature = "sessions")]
const DEFAULT_STORED_SESSION_MAX_AGE: Duration = Duration::from_secs(6 * 60 * 60);

/// How long a stored session may go unused before it ends, when it is not set.
#[cfg(feature = "sessions")]
const DEFAULT_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// The parameters of the authorization request that the flow sets itself.
const RESERVED_AUTHORIZATION_PARAMS: [&str; 8] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
];

/// How long before its expiry an access token is refreshed, by default.
#[cfg(feature = "sessions")]
const DEFAULT_REFRESH_LEEWAY: Duration = Duration::from_secs(30);

/// How the client authenticates itself at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ClientAuth {
    /// HTTP Basic authentication (`client_secret_basic`). Most providers expect this.
    #[default]
    Basic,
    /// The credentials in the request body (`client_secret_post`).
    Post,
}

/// Configuration of [`OidcLoginLayer`](super::OidcLoginLayer).
///
/// Create it with [`LoginConfig::new`] and adjust it with the `with_*` methods.
#[derive(Clone)]
pub struct LoginConfig {
    pub(super) provider_url: String,
    pub(super) openid_configuration_url: Option<String>,
    pub(super) expected_issuer: Option<String>,
    pub(super) client_id: String,
    pub(super) client_secret: Option<String>,
    pub(super) redirect_uri: String,
    pub(super) callback_path: String,
    pub(super) scopes: Vec<String>,
    pub(super) authorization_params: Vec<(String, String)>,
    pub(super) key: SealingKey,
    jwks_cache_ttl: Option<Duration>,
    config_cache_ttl: Option<Duration>,
    jwks_refresh_cooldown: Option<Duration>,
    session_max_age: Option<Duration>,
    #[cfg(feature = "sessions")]
    pub(super) session_idle_timeout: Duration,
    #[cfg(feature = "sessions")]
    pub(super) refresh_leeway: Duration,
    #[cfg(feature = "sessions")]
    pub(super) revoke_tokens: bool,
    #[cfg(feature = "sessions")]
    pub(super) session_store: Option<Arc<dyn SessionStore>>,
    pub(super) login_timeout: Duration,
    pub(super) login_path: String,
    pub(super) logout_path: String,
    pub(super) strict_logout: bool,
    #[cfg(feature = "sessions")]
    pub(super) backchannel_logout_path: String,
    pub(super) post_logout_redirect: String,
    pub(super) client_auth: ClientAuth,
    pub(super) secure_cookies: bool,
    pub(super) require_login: bool,
    pub(super) store_id_token_hint: bool,
    pub(super) userinfo: bool,
}

impl std::fmt::Debug for LoginConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginConfig")
            .field("provider_url", &self.provider_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "***"))
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            // The values can be personal, a login hint for example.
            .field(
                "authorization_params",
                &self
                    .authorization_params
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("login_path", &self.login_path)
            .field("logout_path", &self.logout_path)
            .field("require_login", &self.require_login)
            .finish_non_exhaustive()
    }
}

impl LoginConfig {
    /// Creates a configuration.
    ///
    /// * `provider_url`: the base URL of the provider, which is its issuer.
    /// * `client_id`: the client identifier registered at the provider. ID tokens must be
    ///   issued for it.
    /// * `redirect_uri`: the absolute URL the provider sends the browser back to, which must
    ///   be registered at the provider. Its path is where the layer serves the callback.
    ///   It must use HTTPS, except for loopback hosts.
    /// * `session_secret`: a secret of at least 32 random bytes. The session cookies are
    ///   encrypted with a key derived from it. Instances that serve the same users must
    ///   share it, and changing it logs everybody out.
    ///
    /// # Errors
    /// Returns [`OidcError::ConfigurationError`] if the redirect URI is not a valid HTTPS (or
    /// loopback HTTP) URL or if the secret is too short.
    pub fn new(
        provider_url: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        session_secret: impl AsRef<[u8]>,
    ) -> Result<Self, OidcError> {
        let redirect_uri = redirect_uri.into();
        crate::fetch::check_url_is_secure(&redirect_uri)
            .map_err(|e| OidcError::ConfigurationError(format!("redirect URI: {e}").into()))?;
        let parsed = reqwest::Url::parse(&redirect_uri).map_err(|e| {
            OidcError::ConfigurationError(ErrorDetail::with_source("redirect URI", e))
        })?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(OidcError::ConfigurationError(
                "redirect URI must not have a query or a fragment".into(),
            ));
        }
        let key = SealingKey::from_secret(session_secret.as_ref())
            .map_err(|e| OidcError::ConfigurationError(e.into()))?;

        Ok(Self {
            provider_url: provider_url.into().trim_end_matches('/').to_string(),
            openid_configuration_url: None,
            expected_issuer: None,
            client_id: client_id.into(),
            client_secret: None,
            callback_path: parsed.path().to_string(),
            secure_cookies: parsed.scheme() == "https",
            redirect_uri,
            scopes: ["openid", "profile", "email"].map(String::from).to_vec(),
            authorization_params: Vec::new(),
            key,
            jwks_cache_ttl: None,
            config_cache_ttl: None,
            jwks_refresh_cooldown: None,
            session_max_age: None,
            #[cfg(feature = "sessions")]
            session_idle_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
            #[cfg(feature = "sessions")]
            refresh_leeway: DEFAULT_REFRESH_LEEWAY,
            #[cfg(feature = "sessions")]
            revoke_tokens: true,
            #[cfg(feature = "sessions")]
            session_store: None,
            login_timeout: Duration::from_secs(10 * 60),
            login_path: "/auth".to_string(),
            logout_path: "/auth/logout".to_string(),
            strict_logout: true,
            #[cfg(feature = "sessions")]
            backchannel_logout_path: "/auth/backchannel-logout".to_string(),
            post_logout_redirect: "/".to_string(),
            client_auth: ClientAuth::default(),
            require_login: false,
            store_id_token_hint: true,
            userinfo: false,
        })
    }

    /// Sets the client secret of a confidential client.
    #[must_use]
    pub fn with_client_secret(mut self, secret: impl Into<String>) -> Self {
        self.client_secret = Some(secret.into());
        self
    }

    /// Sets how the client authenticates at the token endpoint. Defaults to HTTP Basic.
    #[must_use]
    pub fn with_client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.client_auth = client_auth;
        self
    }

    /// Sets the requested scopes. `openid` is always requested. Defaults to
    /// `openid profile email`.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        if !self.scopes.iter().any(|scope| scope == "openid") {
            self.scopes.insert(0, "openid".to_string());
        }
        self
    }

    /// Sets whether the logout revokes the tokens of a stored session at the provider (feature
    /// `sessions`). On by default. It only applies with a session store, and if the provider
    /// announces a `revocation_endpoint` (RFC 7009).
    ///
    /// Without it, a logout ends the session here, but the refresh token stays valid at the
    /// provider until it expires, and so does the access token. Switch it off if the provider
    /// revokes more than the application wants, for example all the sessions of the user.
    #[cfg(feature = "sessions")]
    #[must_use]
    pub fn with_token_revocation(mut self, revoke: bool) -> Self {
        self.revoke_tokens = revoke;
        self
    }

    /// Sets whether the claims of the session are completed from the userinfo endpoint (`OpenID`
    /// Connect Core, section 5.3). Off by default.
    ///
    /// Many providers keep the profile, the groups or the email out of the ID token. With this on,
    /// the login asks the userinfo endpoint with the access token and merges the answer into the
    /// claims, before they are read as the claims type of the application. A claim of the answer
    /// replaces one of the same name, except those that describe the token or the authentication
    /// (`iss`, `aud`, `exp`, `iat`, `nbf`, `nonce`, `azp`, `at_hash`, `c_hash`, `auth_time`,
    /// `acr`, `amr`, `sid` and `sub`). The answer must be for the subject of the ID token. A
    /// signed answer (`application/jwt`) is not supported.
    ///
    /// A login is refused if the endpoint fails, because the claims would be incomplete. With a
    /// session store, the claims are renewed the same way at every refresh. A refresh that cannot
    /// reach the endpoint keeps the claims it has and still renews the tokens, and an answer for
    /// another subject ends the session. Nothing is asked if the provider does not announce a
    /// `userinfo_endpoint`, or if the token endpoint issued no access token.
    #[must_use]
    pub fn with_userinfo(mut self, userinfo: bool) -> Self {
        self.userinfo = userinfo;
        self
    }

    /// Adds a parameter to the authorization request that sends the browser to the provider.
    ///
    /// Providers have parameters of their own. Google, for one, issues a refresh token only if
    /// the request has `access_type=offline` (and `prompt=consent` to get one again for a user
    /// who has agreed before). Others take `login_hint`, `prompt`, `max_age`, `ui_locales`,
    /// `acr_values` and `domain_hint`.
    ///
    /// A parameter with the name of one that is already added replaces it. The parameters that
    /// the flow sets itself cannot be changed, and an attempt is ignored: `response_type`,
    /// `client_id`, `redirect_uri`, `scope` (see [`with_scopes`](Self::with_scopes)), `state`,
    /// `nonce`, `code_challenge` and `code_challenge_method`.
    ///
    /// The parameters go to the authorization endpoint only, not to the token endpoint.
    #[must_use]
    pub fn with_authorization_param(mut self, name: &str, value: &str) -> Self {
        if RESERVED_AUTHORIZATION_PARAMS.contains(&name) {
            return self;
        }
        match self
            .authorization_params
            .iter_mut()
            .find(|(existing, _)| existing == name)
        {
            Some((_, existing)) => *existing = value.to_string(),
            None => self
                .authorization_params
                .push((name.to_string(), value.to_string())),
        }
        self
    }

    /// Sets how long a login lasts before the user has to log in again.
    ///
    /// Without a session store the cookie carries the session, so it cannot be revoked before it
    /// ends. Keep this short, the default is 30 minutes. With a session store (see
    /// `with_session_store`, feature `sessions`) this is the absolute lifetime of a session,
    /// whatever else happens to it, and the default is 6 hours.
    #[must_use]
    pub fn with_session_max_age(mut self, max_age: Duration) -> Self {
        self.session_max_age = Some(max_age);
        self
    }

    /// How long a login lasts: what was set, or the default for the way sessions are kept.
    pub(super) fn max_age(&self) -> Duration {
        #[cfg(feature = "sessions")]
        if self.session_store.is_some() {
            return self
                .session_max_age
                .unwrap_or(DEFAULT_STORED_SESSION_MAX_AGE);
        }
        self.session_max_age
            .unwrap_or(DEFAULT_COOKIE_SESSION_MAX_AGE)
    }

    /// Keeps the sessions in `store` instead of in the cookie (feature `sessions`).
    ///
    /// The cookie then holds only a random identifier. The store holds the claims and the tokens
    /// of the session, encrypted, so a session can be revoked, and the access token can be used by
    /// handlers. See [`SessionStore`] for what a store has to do, and
    /// [`InMemorySessionStore`](super::InMemorySessionStore) for a store for a single instance.
    ///
    /// A cookie of the stateless kind is ignored once a store is set, so switching logs everybody
    /// out once.
    #[cfg(feature = "sessions")]
    #[must_use]
    pub fn with_session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.session_store = Some(store);
        self
    }

    /// Sets how long a stored session may go unused before it ends (feature `sessions`).
    /// Defaults to 30 minutes. It only applies with a session store.
    ///
    /// The absolute limit of [`with_session_max_age`](Self::with_session_max_age) holds
    /// regardless.
    #[cfg(feature = "sessions")]
    #[must_use]
    pub fn with_session_idle_timeout(mut self, timeout: Duration) -> Self {
        self.session_idle_timeout = timeout;
        self
    }

    /// Sets how long before its expiry an access token is refreshed (feature `sessions`).
    /// Defaults to 30 seconds. It only applies with a session store, to a session that has a
    /// refresh token and an access token with a known expiry.
    ///
    /// The refresh happens on the first request that comes in during that time, so a handler gets
    /// a token that is good for at least about this long. A larger value refreshes earlier and
    /// more often.
    #[cfg(feature = "sessions")]
    #[must_use]
    pub fn with_refresh_leeway(mut self, leeway: Duration) -> Self {
        self.refresh_leeway = leeway;
        self
    }

    /// Sets the path that starts a login. Defaults to `/auth`.
    #[must_use]
    pub fn with_login_path(mut self, path: impl Into<String>) -> Self {
        self.login_path = path.into();
        self
    }

    /// Sets the path that logs out. Defaults to `/auth/logout`.
    #[must_use]
    pub fn with_logout_path(mut self, path: impl Into<String>) -> Self {
        self.logout_path = path.into();
        self
    }

    /// Sets whether the logout takes only a `POST` of this site. Defaults to `true`.
    #[must_use]
    pub fn with_strict_logout(mut self, strict: bool) -> Self {
        self.strict_logout = strict;
        self
    }

    /// Sets the path where the provider sends the logout tokens of a back-channel logout (feature
    /// `sessions`). Defaults to `/auth/backchannel-logout`.
    ///
    /// The endpoint is served only with a session store (`with_session_store`), because a
    /// session in a cookie cannot be ended from the server. Register the full URL of the path as
    /// the back-channel logout URI of the client at the provider. Without that registration the
    /// provider sends nothing, and the endpoint stays unused.
    ///
    /// The endpoint takes the `POST` of the provider, without a cookie. The logout token is a
    /// JWT that the provider signed, which is the only thing that lets it end a session.
    #[cfg(feature = "sessions")]
    #[must_use]
    pub fn with_backchannel_logout_path(mut self, path: impl Into<String>) -> Self {
        self.backchannel_logout_path = path.into();
        self
    }

    /// Sets where the browser lands after logging out. Defaults to `/`.
    ///
    /// A relative value is resolved against the redirect URI. For the redirect to work after
    /// the provider session ended, the provider must have it registered as a post logout
    /// redirect URI.
    #[must_use]
    pub fn with_post_logout_redirect(mut self, uri: impl Into<String>) -> Self {
        self.post_logout_redirect = uri.into();
        self
    }

    /// Makes every request without a session start a login, instead of leaving it to the
    /// handlers. Requests other than `GET` and `HEAD` get `401 Unauthorized`, since a
    /// browser cannot resume them after the login.
    #[must_use]
    pub fn with_require_login(mut self, require_login: bool) -> Self {
        self.require_login = require_login;
        self
    }

    /// Sets whether the cookies carry the `Secure` flag. Defaults to whether the redirect URI
    /// uses HTTPS, which is the right choice unless a proxy terminates TLS in front of a
    /// plain HTTP redirect URI.
    #[must_use]
    pub fn with_secure_cookies(mut self, secure: bool) -> Self {
        self.secure_cookies = secure;
        self
    }

    /// Sets whether the session keeps the ID token, to send it as `id_token_hint` when
    /// logging out at the provider. Defaults to `true`. It makes the cookie larger.
    #[must_use]
    pub fn with_store_id_token_hint(mut self, store: bool) -> Self {
        self.store_id_token_hint = store;
        self
    }

    /// Derives the keys of the cookies and the sessions from `secret` for `namespace`, for the
    /// builder. What is sealed in one namespace cannot be opened in another, also with the same
    /// secret, so the hosts of one application cannot use each other's sessions.
    pub(crate) fn with_key_namespace(
        mut self,
        secret: &[u8],
        namespace: &str,
    ) -> Result<Self, OidcError> {
        self.key = SealingKey::from_secret_in(secret, namespace)
            .map_err(|e| OidcError::ConfigurationError(e.into()))?;
        Ok(self)
    }

    /// The redirect URI that was configured.
    pub(crate) fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Sets the cache lifetimes of the provider's keys and configuration, for the builder. `None`
    /// keeps the default.
    pub(crate) fn with_provider_cache(
        mut self,
        jwks_cache_ttl: Option<Duration>,
        config_cache_ttl: Option<Duration>,
        jwks_refresh_cooldown: Option<Duration>,
    ) -> Self {
        self.jwks_cache_ttl = jwks_cache_ttl;
        self.config_cache_ttl = config_cache_ttl;
        self.jwks_refresh_cooldown = jwks_refresh_cooldown;
        self
    }

    /// Sets the issuer that ID tokens must carry. See
    /// [`AuthenticationConfigProvider::get_expected_issuer`].
    #[must_use]
    pub fn with_expected_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Sets the URL of the discovery document, if it is not at the default location.
    #[must_use]
    pub fn with_openid_configuration_url(mut self, url: impl Into<String>) -> Self {
        self.openid_configuration_url = Some(url.into());
        self
    }

    /// The URL of the discovery document.
    pub(super) fn configuration_url(&self) -> String {
        self.openid_configuration_url
            .clone()
            .unwrap_or_else(|| format!("{}/.well-known/openid-configuration", self.provider_url))
    }

    /// The prefix of the cookie names. Over HTTPS the `__Host-` prefix makes the browser accept
    /// the cookie only if it is `Secure`, has `Path=/` and has no `Domain`.
    fn cookie_prefix(&self) -> &'static str {
        if self.secure_cookies {
            "__Host-oidc-"
        } else {
            "oidc-"
        }
    }

    /// The name of the cookie that holds the session.
    pub(super) fn session_cookie_name(&self) -> String {
        format!("{}session", self.cookie_prefix())
    }

    /// The name of the cookie that holds the state of a login until the callback.
    pub(super) fn login_cookie_name(&self) -> String {
        format!("{}login", self.cookie_prefix())
    }
}

impl AuthenticationConfigProvider for LoginConfig {
    fn get_provider_url(&self) -> &str {
        &self.provider_url
    }

    fn get_openid_configuration_url(&self) -> Option<&str> {
        self.openid_configuration_url.as_deref()
    }

    fn get_expected_issuer(&self) -> Option<&str> {
        self.expected_issuer.as_deref()
    }

    fn get_expected_audience(&self) -> Option<&[String]> {
        Some(std::slice::from_ref(&self.client_id))
    }

    fn get_jwks_cache_ttl(&self) -> Duration {
        self.jwks_cache_ttl
            .unwrap_or_else(|| DefaultSettings.get_jwks_cache_ttl())
    }

    fn get_config_cache_ttl(&self) -> Duration {
        self.config_cache_ttl
            .unwrap_or_else(|| DefaultSettings.get_config_cache_ttl())
    }

    fn get_jwks_refresh_cooldown(&self) -> Duration {
        self.jwks_refresh_cooldown
            .unwrap_or_else(|| DefaultSettings.get_jwks_refresh_cooldown())
    }
}

/// Whether the flow sets the authorization parameter `name` itself, so that it cannot be added.
pub(crate) fn is_reserved_authorization_param(name: &str) -> bool {
    RESERVED_AUTHORIZATION_PARAMS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn config(redirect_uri: &str) -> Result<LoginConfig, OidcError> {
        LoginConfig::new("https://idp.example/", "client", redirect_uri, SECRET)
    }

    #[test]
    fn the_callback_path_comes_from_the_redirect_uri() {
        let config = config("https://app.example/auth/callback").unwrap();
        assert_eq!(config.callback_path, "/auth/callback");
        assert!(config.secure_cookies);
        assert_eq!(config.provider_url, "https://idp.example");
        assert_eq!(config.session_cookie_name(), "__Host-oidc-session");
    }

    #[test]
    fn a_cleartext_redirect_uri_is_only_allowed_on_loopback() {
        assert!(config("http://app.example/callback").is_err());
        let local = config("http://localhost:8080/callback").unwrap();
        assert!(!local.secure_cookies);
        assert_eq!(local.login_cookie_name(), "oidc-login");
    }

    #[test]
    fn a_redirect_uri_with_a_query_is_refused() {
        assert!(config("https://app.example/callback?x=1").is_err());
        assert!(config("not a url").is_err());
    }

    #[test]
    fn a_short_secret_is_refused() {
        let result = LoginConfig::new("https://idp.example", "c", "https://a.example/cb", "short");
        assert!(matches!(result, Err(OidcError::ConfigurationError(_))));
    }

    #[test]
    fn openid_is_always_requested() {
        let config = config("https://app.example/cb")
            .unwrap()
            .with_scopes(["email"]);
        assert_eq!(config.scopes, ["openid", "email"]);
    }

    #[test]
    fn an_authorization_parameter_is_added_and_a_second_value_replaces_it() {
        let config = config("https://app.example/cb")
            .unwrap()
            .with_authorization_param("prompt", "consent")
            .with_authorization_param("access_type", "offline")
            .with_authorization_param("prompt", "login");
        assert_eq!(
            config.authorization_params,
            [
                ("prompt".into(), "login".into()),
                ("access_type".into(), "offline".into())
            ]
        );
    }

    #[test]
    fn the_parameters_of_the_flow_cannot_be_set() {
        let mut config = config("https://app.example/cb").unwrap();
        for name in RESERVED_AUTHORIZATION_PARAMS {
            config = config.with_authorization_param(name, "x");
        }
        assert!(config.authorization_params.is_empty());
    }

    #[test]
    fn the_debug_output_names_the_parameters_but_not_their_values() {
        let config = config("https://app.example/cb")
            .unwrap()
            .with_authorization_param("login_hint", "person@example.com");
        let shown = format!("{config:?}");
        assert!(shown.contains("login_hint"), "{shown}");
        assert!(!shown.contains("person@example.com"), "{shown}");
    }

    #[test]
    fn debug_output_hides_the_secrets() {
        let config = config("https://app.example/cb")
            .unwrap()
            .with_client_secret("hunter2-hunter2");
        let debug = format!("{config:?}");
        // No message: a failed assertion would print the very text that must not leak.
        assert!(!debug.contains("hunter2"));
        assert!(!debug.contains(SECRET));
    }

    #[test]
    fn a_configured_discovery_url_is_reported() {
        let config = config("https://app.example/cb").unwrap();
        assert_eq!(config.get_openid_configuration_url(), None);

        let config = config.with_openid_configuration_url("https://idp.example/discovery");
        assert_eq!(
            config.get_openid_configuration_url(),
            Some("https://idp.example/discovery")
        );
    }

    #[test]
    fn the_audience_is_the_client_id() {
        let config = config("https://app.example/cb").unwrap();
        assert_eq!(
            config.get_expected_audience(),
            Some(&["client".to_string()][..])
        );
    }
}
