//! The settings of the browser login of one host.

use std::time::Duration;

#[cfg(feature = "sessions")]
use std::sync::Arc;

use super::{
    error::Problems,
    types::{ClientId, ClientSecret, RedirectUri, SessionSecret, ValueError},
};
#[cfg(feature = "sessions")]
use crate::login::SessionStore;
use crate::login::{ClientAuth, LoginConfig, is_reserved_authorization_param};

/// What `LoginBuilder::finish` needs to know about the host it belongs to.
pub(crate) struct HostContext<'a> {
    /// The host name for the messages, and the host name that the redirect URI has to have.
    pub(crate) name: &'a str,
    pub(crate) provider_url: Option<&'a str>,
    pub(crate) discovery_url: Option<&'a str>,
    pub(crate) expected_issuer: Option<&'a str>,
    pub(crate) jwks_cache_ttl: Option<Duration>,
    pub(crate) config_cache_ttl: Option<Duration>,
    pub(crate) jwks_refresh_cooldown: Option<Duration>,
}

/// The settings of the browser login on one host. [`HostBuilder::login`](super::HostBuilder::login)
/// passes one to the closure. It cannot be created anywhere else.
///
/// Required are a client ([`confidential_client`](Self::confidential_client) or
/// [`public_client`](Self::public_client)), the [`redirect_uri`](Self::redirect_uri) and the
/// [`session_secret`](Self::session_secret).
///
/// ```compile_fail,E0624
/// // The type can only be reached through `HostBuilder::login`.
/// let _ = axum_oidc_auth::builder::LoginBuilder::empty();
/// ```
#[must_use]
pub struct LoginBuilder {
    public_client: Option<ClientId>,
    confidential_client: Option<(ClientId, ClientSecret)>,
    client_auth: Option<ClientAuth>,
    redirect_uri: Option<RedirectUri>,
    session_secret: Option<SessionSecret>,
    scopes: Option<Vec<String>>,
    authorization_params: Vec<(String, String)>,
    login_path: Option<String>,
    logout_path: Option<String>,
    strict_logout: Option<bool>,
    post_logout_redirect: Option<String>,
    require_login: Option<bool>,
    secure_cookies: Option<bool>,
    store_id_token_hint: Option<bool>,
    userinfo: Option<bool>,
    session: Option<SessionBuilder>,
    #[cfg(feature = "sessions")]
    stored_session: Option<(Arc<dyn SessionStore>, StoredSessionBuilder)>,
    problems: Vec<(&'static str, String)>,
}

impl std::fmt::Debug for LoginBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Nothing of the secrets, and the store has no `Debug`.
        f.debug_struct("LoginBuilder")
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

impl LoginBuilder {
    pub(crate) fn empty() -> Self {
        Self {
            public_client: None,
            confidential_client: None,
            client_auth: None,
            redirect_uri: None,
            session_secret: None,
            scopes: None,
            authorization_params: Vec::new(),
            login_path: None,
            logout_path: None,
            strict_logout: None,
            post_logout_redirect: None,
            require_login: None,
            secure_cookies: None,
            store_id_token_hint: None,
            userinfo: None,
            session: None,
            #[cfg(feature = "sessions")]
            stored_session: None,
            problems: Vec::new(),
        }
    }

    fn problem(&mut self, field: &'static str, error: ValueError) {
        self.problems.push((field, error.message().to_string()));
    }

    /// Logs in as a confidential client, which has a secret. Most applications with a server are
    /// one. Calling this and [`public_client`](Self::public_client) is an error.
    pub fn confidential_client<I, S>(mut self, id: I, secret: S) -> Self
    where
        I: TryInto<ClientId>,
        I::Error: Into<ValueError>,
        S: TryInto<ClientSecret>,
        S::Error: Into<ValueError>,
    {
        match (id.try_into(), secret.try_into()) {
            (Ok(id), Ok(secret)) => self.confidential_client = Some((id, secret)),
            (id, secret) => {
                if let Err(e) = id {
                    self.problem("login.client", e.into());
                }
                if let Err(e) = secret {
                    self.problem("login.client", e.into());
                }
            }
        }
        self
    }

    /// Logs in as a public client, which has no secret and relies on PKCE alone. Calling this and
    /// [`confidential_client`](Self::confidential_client) is an error.
    pub fn public_client<I>(mut self, id: I) -> Self
    where
        I: TryInto<ClientId>,
        I::Error: Into<ValueError>,
    {
        match id.try_into() {
            Ok(id) => self.public_client = Some(id),
            Err(e) => self.problem("login.client", e.into()),
        }
        self
    }

    /// Sets how a confidential client authenticates at the token endpoint. Defaults to HTTP Basic.
    /// A public client has nothing to authenticate with, so this is an error for it.
    pub fn client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.client_auth = Some(client_auth);
        self
    }

    /// Sets the URL that the provider sends the browser back to. Required, and it has to be
    /// registered at the provider. Its host has to be the host of this configuration.
    pub fn redirect_uri<U>(mut self, uri: U) -> Self
    where
        U: TryInto<RedirectUri>,
        U::Error: Into<ValueError>,
    {
        match uri.try_into() {
            Ok(uri) => self.redirect_uri = Some(uri),
            Err(e) => self.problem("login.redirect_uri", e.into()),
        }
        self
    }

    /// Sets the secret that the session cookies are encrypted with: at least 32 random bytes.
    /// Required.
    pub fn session_secret<S>(mut self, secret: S) -> Self
    where
        S: TryInto<SessionSecret>,
        S::Error: Into<ValueError>,
    {
        match secret.try_into() {
            Ok(secret) => self.session_secret = Some(secret),
            Err(e) => self.problem("login.session_secret", e.into()),
        }
        self
    }

    /// Sets the scopes to request. `openid` is always requested. Defaults to `openid profile email`.
    ///
    /// A scope must not be empty or contain whitespace, which `build()` reports as `login.scopes`.
    /// A refresh token usually needs a scope of its own, such as `offline_access` (Keycloak, Auth0,
    /// Okta, Entra ID), see the page on browser login in the documentation.
    ///
    /// ```
    /// use axum_oidc_auth::{Host, OidcAuth};
    ///
    /// let host = Host::builder("app.example")
    ///     .provider("https://idp.example")
    ///     .login(|l| {
    ///         l.public_client("my-client")
    ///             .redirect_uri("https://app.example/auth/callback")
    ///             .session_secret("0123456789abcdef0123456789abcdef")
    ///             .scopes(["openid", "profile", "offline_access"])
    ///     });
    /// assert!(OidcAuth::builder().host(host).build().is_ok());
    /// ```
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
        if scopes
            .iter()
            .any(|scope| scope.is_empty() || scope.contains(char::is_whitespace))
        {
            self.problems.push((
                "login.scopes",
                "a scope must not be empty or contain whitespace".to_string(),
            ));
        } else {
            self.scopes = Some(scopes);
        }
        self
    }

    /// Adds a parameter of the provider to the authorization request, for example
    /// `access_type=offline`. A parameter that the flow sets itself (`response_type`, `client_id`,
    /// `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`) is an
    /// error, and a name that is added twice keeps the last value.
    pub fn authorization_param(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        let (name, value) = (name.into(), value.into());
        if name.is_empty() || is_reserved_authorization_param(&name) {
            self.problems.push((
                "login.authorization_param",
                format!("{name:?} is set by the flow itself or is not a name"),
            ));
        } else {
            self.authorization_params.push((name, value));
        }
        self
    }

    /// Sets the path that starts a login. Defaults to `/auth`.
    ///
    /// It takes `?return_to=<path>`, where the browser lands after the login, and only a path of
    /// this site is accepted. The paths of the login, the logout, the callback of the redirect URI
    /// and the back-channel logout must differ, and each must start with `/` and have no query or
    /// fragment. `build()` reports a path that is not valid under the name of the setting
    /// (`login.login_path`) and a clash as `login.paths`.
    pub fn login_path(mut self, path: impl Into<String>) -> Self {
        self.login_path = Some(path.into());
        self
    }

    /// Sets the path that logs out. Defaults to `/auth/logout`.
    pub fn logout_path(mut self, path: impl Into<String>) -> Self {
        self.logout_path = Some(path.into());
        self
    }

    /// Sets whether the logout takes only a `POST` that a page of this site sent. Off by default,
    /// because it breaks a plain link to the logout path.
    ///
    /// With it off, another site can log a user out, for example with a link or a form. With it
    /// on:
    ///
    /// * a `GET` and every other method get `405 Method Not Allowed` with `Allow: POST`,
    /// * a `POST` from another origin gets `403 Forbidden`. The session stays and no cookie is
    ///   cleared.
    ///
    /// The origin is judged by `Sec-Fetch-Site`, which has to be `same-origin` or `none`, so
    /// another subdomain of the same site is refused too. A browser that does not send it is
    /// judged by `Origin`, which then has to be the origin of the redirect URI. A request with
    /// neither header does not come from a current browser and is accepted.
    ///
    /// Sign out with a form: `<form method="post" action="/auth/logout">`. The back-channel logout
    /// of the provider is not affected.
    pub fn strict_logout(mut self, strict: bool) -> Self {
        self.strict_logout = Some(strict);
        self
    }

    /// Sets where the browser lands after logging out: a path of this site, or an absolute URL.
    /// Defaults to `/`.
    pub fn post_logout_redirect(mut self, target: impl Into<String>) -> Self {
        self.post_logout_redirect = Some(target.into());
        self
    }

    /// Makes every request without a session start a login, instead of leaving it to the handlers.
    /// Requests other than `GET` and `HEAD` get `401`. Off by default.
    pub fn require_login(mut self, require_login: bool) -> Self {
        self.require_login = Some(require_login);
        self
    }

    /// Sets whether the cookies are `Secure`. Defaults to whether the redirect URI uses HTTPS.
    ///
    /// A `Secure` cookie also gets the `__Host-` prefix, which ties it to this host and path. Switch
    /// it off only for development behind a proxy that ends TLS and passes plain HTTP on.
    pub fn secure_cookies(mut self, secure: bool) -> Self {
        self.secure_cookies = Some(secure);
        self
    }

    /// Sets whether the session keeps the ID token for the `id_token_hint` of the logout. On by
    /// default. It makes the cookie larger.
    pub fn store_id_token_hint(mut self, store: bool) -> Self {
        self.store_id_token_hint = Some(store);
        self
    }

    /// Sets whether the claims are completed from the userinfo endpoint. Off by default.
    ///
    /// Many providers keep the profile, the groups or the email out of the ID token. With this on,
    /// the login asks the `userinfo_endpoint` with the access token and merges the answer into the
    /// claims before they are read as your claims type. Claims that describe the token or the
    /// authentication (`iss`, `aud`, `exp`, `sub` and the like) are not replaced, and the `sub` of
    /// the answer must be the one of the ID token. A login is refused if the endpoint cannot be
    /// used, because the claims would be incomplete.
    pub fn userinfo(mut self, userinfo: bool) -> Self {
        self.userinfo = Some(userinfo);
        self
    }

    /// Keeps the session in the cookie, which is the default. Use it to set the session's lifetime.
    /// Calling this and `session_store` (feature `sessions`) is an error.
    pub fn session(mut self, settings: impl FnOnce(SessionBuilder) -> SessionBuilder) -> Self {
        self.session = Some(settings(SessionBuilder::empty()));
        self
    }

    /// Keeps the sessions in `store` instead of in the cookie (feature `sessions`). The options
    /// that only make sense with a store, such as the idle timeout and the token refresh, are on
    /// the [`StoredSessionBuilder`] that `settings` receives. Calling this and
    /// [`session`](Self::session) is an error.
    #[cfg(feature = "sessions")]
    pub fn session_store(
        mut self,
        store: Arc<dyn SessionStore>,
        settings: impl FnOnce(StoredSessionBuilder) -> StoredSessionBuilder,
    ) -> Self {
        self.stored_session = Some((store, settings(StoredSessionBuilder::empty())));
        self
    }

    /// Checks the settings and makes the configuration of the login, or records every problem.
    pub(crate) fn finish(
        self,
        host: &HostContext<'_>,
        problems: &mut Problems,
    ) -> Option<LoginConfig> {
        let label = Some(host.name);
        let before = problems.len();
        for (field, message) in &self.problems {
            problems.push(label, field, message);
        }
        let mut field = |field: &'static str, message: &str| problems.push(label, field, message);

        // The client.
        let client = match (&self.public_client, &self.confidential_client) {
            (Some(_), Some(_)) => {
                field(
                    "login.client",
                    "public_client() and confidential_client() contradict each other, use one",
                );
                None
            }
            (None, None) if !self.problems.iter().any(|(f, _)| *f == "login.client") => {
                field(
                    "login.client",
                    "required: call .confidential_client(..) or .public_client(..)",
                );
                None
            }
            (Some(id), None) => {
                if self.client_auth.is_some() {
                    field(
                        "login.client_auth",
                        "a public client has no secret to authenticate with",
                    );
                }
                Some((id, None))
            }
            (None, Some((id, secret))) => Some((id, Some(secret))),
            (None, None) => None,
        };

        // The redirect URI and the secret.
        if self.redirect_uri.is_none()
            && !self
                .problems
                .iter()
                .any(|(f, _)| *f == "login.redirect_uri")
        {
            field("login.redirect_uri", "required: call .redirect_uri(..)");
        }
        if self.session_secret.is_none()
            && !self
                .problems
                .iter()
                .any(|(f, _)| *f == "login.session_secret")
        {
            field(
                "login.session_secret",
                "required: call .session_secret(..), at least 32 random bytes",
            );
        }
        if let Some(uri) = self
            .redirect_uri
            .as_ref()
            .filter(|uri| uri.host_name().as_deref() != Some(host.name))
        {
            field(
                "login.redirect_uri",
                &format!(
                    "the host of the redirect URI is {}, not {}: a login has to end on the host where it started",
                    uri.host_name().unwrap_or_default(),
                    host.name
                ),
            );
        }

        // The routes of the layer must not take each other's requests.
        let callback = self.redirect_uri.as_ref().and_then(|uri| {
            reqwest::Url::parse(uri.as_str())
                .ok()
                .map(|url| url.path().to_string())
        });
        let login_path = self
            .login_path
            .clone()
            .unwrap_or_else(|| "/auth".to_string());
        let logout_path = self
            .logout_path
            .clone()
            .unwrap_or_else(|| "/auth/logout".to_string());
        #[cfg(feature = "sessions")]
        let backchannel = self.stored_session.as_ref().map(|(_, stored)| {
            (
                "login.session.backchannel_logout_path",
                stored
                    .backchannel_logout_path
                    .clone()
                    .unwrap_or_else(|| "/auth/backchannel-logout".to_string()),
            )
        });
        #[cfg(not(feature = "sessions"))]
        let backchannel: Option<(&'static str, String)> = None;
        let routes: Vec<(&'static str, String)> = [
            ("login.login_path", login_path),
            ("login.logout_path", logout_path),
        ]
        .into_iter()
        .chain(backchannel)
        .collect();
        for (name, path) in &routes {
            if !path.starts_with('/')
                || path.contains(['?', '#'])
                || path.contains(char::is_whitespace)
            {
                field(
                    name,
                    "must be a path that starts with / and has no query or fragment",
                );
            }
        }
        let mut all: Vec<(&str, &str)> = routes.iter().map(|(n, p)| (*n, p.as_str())).collect();
        if let Some(callback) = &callback {
            all.push(("the callback of the redirect URI", callback));
        }
        let mut seen: Vec<&str> = Vec::new();
        for (name, path) in &all {
            if seen.contains(path) {
                field(
                    "login.paths",
                    &format!("{name} has the same path {path} as another route"),
                );
            } else {
                seen.push(path);
            }
        }

        if let Some(target) = &self.post_logout_redirect {
            let is_path = target.starts_with('/') && !target.starts_with("//");
            if !is_path && crate::fetch::check_url_is_secure(target).is_err() {
                field(
                    "login.post_logout_redirect",
                    "must be a path of this site, or an HTTPS URL",
                );
            }
        }

        // The session.
        if self.session.is_some() && self.has_stored_session() {
            field(
                "login.session",
                "session(..) and session_store(..) contradict each other, use one",
            );
        }
        let session_max_age = self.session.as_ref().and_then(|s| s.max_age);
        if session_max_age.is_some_and(|d| d.is_zero()) {
            field("login.session.max_age", "must be longer than zero");
        }
        #[cfg(feature = "sessions")]
        if let Some((_, stored)) = &self.stored_session {
            for (name, value) in [
                ("login.session.max_age", stored.max_age),
                ("login.session.idle_timeout", stored.idle_timeout),
            ] {
                if value.is_some_and(|d| d.is_zero()) {
                    field(name, "must be longer than zero");
                }
            }
        }

        if problems.len() != before {
            return None;
        }
        let (
            Some((client_id, client_secret)),
            Some(redirect_uri),
            Some(secret),
            Some(provider_url),
        ) = (
            client,
            self.redirect_uri.as_ref(),
            self.session_secret.as_ref(),
            host.provider_url,
        )
        else {
            return None;
        };
        let mut config = match LoginConfig::new(
            provider_url,
            client_id.as_str(),
            redirect_uri.as_str(),
            secret.expose(),
        ) {
            Ok(config) => config,
            Err(error) => {
                problems.push(label, "login", error.to_string());
                return None;
            }
        };
        // The keys belong to this host, this provider and this client: a cookie or a stored session
        // of another host cannot be opened here, also with the same secret and the same store.
        let namespace = format!("{}\0{provider_url}\0{}", host.name, client_id.as_str());
        config = match config.with_key_namespace(secret.expose(), &namespace) {
            Ok(config) => config,
            Err(error) => {
                problems.push(label, "login", error.to_string());
                return None;
            }
        };
        if let Some(secret) = client_secret {
            config = config.with_client_secret(secret.expose());
        }
        if let Some(client_auth) = self.client_auth {
            config = config.with_client_auth(client_auth);
        }
        if let Some(scopes) = self.scopes {
            config = config.with_scopes(scopes);
        }
        for (name, value) in &self.authorization_params {
            config = config.with_authorization_param(name, value);
        }
        if let Some(path) = self.login_path {
            config = config.with_login_path(path);
        }
        if let Some(path) = self.logout_path {
            config = config.with_logout_path(path);
        }
        if let Some(value) = self.strict_logout {
            config = config.with_strict_logout(value);
        }
        if let Some(target) = self.post_logout_redirect {
            config = config.with_post_logout_redirect(target);
        }
        if let Some(value) = self.require_login {
            config = config.with_require_login(value);
        }
        if let Some(value) = self.secure_cookies {
            config = config.with_secure_cookies(value);
        }
        if let Some(value) = self.store_id_token_hint {
            config = config.with_store_id_token_hint(value);
        }
        if let Some(value) = self.userinfo {
            config = config.with_userinfo(value);
        }
        if let Some(max_age) = session_max_age {
            config = config.with_session_max_age(max_age);
        }
        #[cfg(feature = "sessions")]
        if let Some((store, stored)) = self.stored_session {
            config = config.with_session_store(store);
            if let Some(max_age) = stored.max_age {
                config = config.with_session_max_age(max_age);
            }
            if let Some(timeout) = stored.idle_timeout {
                config = config.with_session_idle_timeout(timeout);
            }
            if let Some(leeway) = stored.refresh_leeway {
                config = config.with_refresh_leeway(leeway);
            }
            if let Some(revoke) = stored.token_revocation {
                config = config.with_token_revocation(revoke);
            }
            if let Some(path) = stored.backchannel_logout_path {
                config = config.with_backchannel_logout_path(path);
            }
        }
        if let Some(url) = host.discovery_url {
            config = config.with_openid_configuration_url(url);
        }
        if let Some(issuer) = host.expected_issuer {
            config = config.with_expected_issuer(issuer);
        }
        Some(config.with_provider_cache(
            host.jwks_cache_ttl,
            host.config_cache_ttl,
            host.jwks_refresh_cooldown,
        ))
    }

    #[cfg(feature = "sessions")]
    fn has_stored_session(&self) -> bool {
        self.stored_session.is_some()
    }

    #[cfg(not(feature = "sessions"))]
    fn has_stored_session(&self) -> bool {
        false
    }
}

/// The settings of a session that is kept in the cookie. It is passed to the closure of
/// [`LoginBuilder::session`].
///
/// The options of a stored session, such as the idle timeout, do not exist here:
///
/// ```compile_fail,E0599
/// use axum_oidc_auth::builder::LoginBuilder;
/// fn settings(login: LoginBuilder) -> LoginBuilder {
///     login.session(|s| s.idle_timeout(std::time::Duration::from_secs(60)))
/// }
/// ```
#[derive(Debug)]
#[must_use]
pub struct SessionBuilder {
    max_age: Option<Duration>,
}

impl SessionBuilder {
    fn empty() -> Self {
        Self { max_age: None }
    }

    /// Sets how long a login lasts before the user has to log in again. Defaults to 30 minutes.
    /// The cookie carries the session, so it cannot be revoked before it ends: keep this short.
    ///
    /// A duration of zero is refused by `build()` as `login.session.max_age`. The session is
    /// renewed only by a new login.
    pub fn max_age(mut self, max_age: Duration) -> Self {
        self.max_age = Some(max_age);
        self
    }
}

/// The settings of a session that is kept in a store (feature `sessions`). It is passed to the
/// closure of [`LoginBuilder::session_store`].
#[cfg(feature = "sessions")]
#[derive(Debug)]
#[must_use]
pub struct StoredSessionBuilder {
    max_age: Option<Duration>,
    idle_timeout: Option<Duration>,
    refresh_leeway: Option<Duration>,
    token_revocation: Option<bool>,
    backchannel_logout_path: Option<String>,
}

#[cfg(feature = "sessions")]
impl StoredSessionBuilder {
    fn empty() -> Self {
        Self {
            max_age: None,
            idle_timeout: None,
            refresh_leeway: None,
            token_revocation: None,
            backchannel_logout_path: None,
        }
    }

    /// Sets the absolute lifetime of a session, whatever else happens to it. Defaults to 6 hours.
    ///
    /// A refresh of the tokens never extends a session past this limit. A duration of zero is
    /// refused by `build()`.
    pub fn max_age(mut self, max_age: Duration) -> Self {
        self.max_age = Some(max_age);
        self
    }

    /// Sets how long a session may go unused before it ends. Defaults to 30 minutes.
    ///
    /// A request with the session cookie counts as use. The idle timeout and
    /// [`max_age`](Self::max_age) both apply, and whichever comes first ends the session.
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = Some(timeout);
        self
    }

    /// Sets how long before its expiry an access token is refreshed. Defaults to 30 seconds.
    ///
    /// The first request that comes in within this time of the expiry refreshes the token, before
    /// the handler runs. It needs a refresh token, which the provider issues if the scopes ask for
    /// it. Zero refreshes only when the token has expired.
    pub fn refresh_leeway(mut self, leeway: Duration) -> Self {
        self.refresh_leeway = Some(leeway);
        self
    }

    /// Sets whether a logout revokes the tokens at the provider, if it announces a revocation
    /// endpoint. On by default.
    pub fn token_revocation(mut self, revoke: bool) -> Self {
        self.token_revocation = Some(revoke);
        self
    }

    /// Sets the path where the provider sends the logout tokens of a back-channel logout. Defaults
    /// to `/auth/backchannel-logout`. Register its full URL at the provider.
    pub fn backchannel_logout_path(mut self, path: impl Into<String>) -> Self {
        self.backchannel_logout_path = Some(path.into());
        self
    }
}
