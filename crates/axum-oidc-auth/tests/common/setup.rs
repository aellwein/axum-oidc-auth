//! The settings of a login in the tests, made through the builder.
//!
//! The methods keep the names that the tests have always used for the settings of a login. The
//! layer is built by `OidcAuth::builder()`, so the old suites run against the builder.
//!
//! A test file includes it with `#[path = "common/setup.rs"] mod setup;` next to `mod common;`.
#![allow(dead_code)]

use std::{sync::Arc, time::Duration};

#[cfg(feature = "sessions")]
use axum_oidc_auth::login::SessionStore;
use axum_oidc_auth::{Cache, Host, OidcAuth, builder::LoginLayer, login::ClientAuth};

use crate::common::CLIENT_ID;

/// What a test sets for a login. A client without a secret is a public client.
pub struct Setup {
    provider: String,
    redirect: String,
    secret: String,
    client_secret: Option<String>,
    client_auth: Option<ClientAuth>,
    params: Vec<(String, String)>,
    require_login: Option<bool>,
    store_id_token_hint: Option<bool>,
    userinfo: Option<bool>,
    post_logout_redirect: Option<String>,
    session_max_age: Option<Duration>,
    cache: Option<Arc<dyn Cache>>,
    #[cfg(feature = "sessions")]
    store: Option<Arc<dyn SessionStore>>,
    #[cfg(feature = "sessions")]
    idle_timeout: Option<Duration>,
    #[cfg(feature = "sessions")]
    refresh_leeway: Option<Duration>,
    #[cfg(feature = "sessions")]
    token_revocation: Option<bool>,
    #[cfg(feature = "sessions")]
    backchannel_path: Option<String>,
}

impl Setup {
    /// A public client of the test provider.
    pub fn new(provider: &str, redirect: &str, secret: &str) -> Self {
        Self {
            provider: provider.to_string(),
            redirect: redirect.to_string(),
            secret: secret.to_string(),
            client_secret: None,
            client_auth: None,
            params: Vec::new(),
            require_login: None,
            store_id_token_hint: None,
            userinfo: None,
            post_logout_redirect: None,
            session_max_age: None,
            cache: None,
            #[cfg(feature = "sessions")]
            store: None,
            #[cfg(feature = "sessions")]
            idle_timeout: None,
            #[cfg(feature = "sessions")]
            refresh_leeway: None,
            #[cfg(feature = "sessions")]
            token_revocation: None,
            #[cfg(feature = "sessions")]
            backchannel_path: None,
        }
    }

    pub fn with_client_secret(mut self, secret: &str) -> Self {
        self.client_secret = Some(secret.to_string());
        self
    }

    pub fn with_client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.client_auth = Some(client_auth);
        self
    }

    pub fn with_authorization_param(mut self, name: &str, value: &str) -> Self {
        self.params.push((name.to_string(), value.to_string()));
        self
    }

    pub fn with_require_login(mut self, require_login: bool) -> Self {
        self.require_login = Some(require_login);
        self
    }

    pub fn with_store_id_token_hint(mut self, store: bool) -> Self {
        self.store_id_token_hint = Some(store);
        self
    }

    pub fn with_userinfo(mut self, userinfo: bool) -> Self {
        self.userinfo = Some(userinfo);
        self
    }

    pub fn with_post_logout_redirect(mut self, target: &str) -> Self {
        self.post_logout_redirect = Some(target.to_string());
        self
    }

    pub fn with_session_max_age(mut self, max_age: Duration) -> Self {
        self.session_max_age = Some(max_age);
        self
    }

    #[cfg(feature = "sessions")]
    pub fn with_session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.store = Some(store);
        self
    }

    #[cfg(feature = "sessions")]
    pub fn with_session_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = Some(timeout);
        self
    }

    #[cfg(feature = "sessions")]
    pub fn with_refresh_leeway(mut self, leeway: Duration) -> Self {
        self.refresh_leeway = Some(leeway);
        self
    }

    #[cfg(feature = "sessions")]
    pub fn with_token_revocation(mut self, revoke: bool) -> Self {
        self.token_revocation = Some(revoke);
        self
    }

    #[cfg(feature = "sessions")]
    pub fn with_backchannel_logout_path(mut self, path: &str) -> Self {
        self.backchannel_path = Some(path.to_string());
        self
    }

    pub fn with_cache(mut self, cache: Arc<dyn Cache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// The layer that the builder makes from these settings, for the host of the redirect URI.
    pub fn layer<T>(mut self) -> LoginLayer<T> {
        let cache = self.cache.take();
        let host = self
            .redirect
            .split_once("://")
            .map_or(self.redirect.as_str(), |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or_default()
            .to_string();
        let provider = self.provider.clone();
        let host = Host::builder(host.as_str())
            .provider(provider.as_str())
            .login(move |login| self.apply(login));
        let builder = match cache {
            Some(cache) => OidcAuth::builder().cache(cache),
            None => OidcAuth::builder(),
        };
        builder
            .host(host)
            .build()
            .unwrap()
            .login_layer::<T>()
            .unwrap()
    }

    fn apply(
        self,
        login: axum_oidc_auth::builder::LoginBuilder,
    ) -> axum_oidc_auth::builder::LoginBuilder {
        let mut login = match &self.client_secret {
            Some(secret) => login.confidential_client(CLIENT_ID, secret.as_str()),
            None => login.public_client(CLIENT_ID),
        }
        .redirect_uri(self.redirect.as_str())
        .session_secret(self.secret.as_str());
        if let Some(client_auth) = self.client_auth {
            login = login.client_auth(client_auth);
        }
        for (name, value) in &self.params {
            login = login.authorization_param(name.as_str(), value.as_str());
        }
        if let Some(value) = self.require_login {
            login = login.require_login(value);
        }
        if let Some(value) = self.store_id_token_hint {
            login = login.store_id_token_hint(value);
        }
        if let Some(value) = self.userinfo {
            login = login.userinfo(value);
        }
        if let Some(target) = &self.post_logout_redirect {
            login = login.post_logout_redirect(target.as_str());
        }
        #[cfg(feature = "sessions")]
        if let Some(store) = self.store.clone() {
            return login.session_store(store, |mut s| {
                if let Some(max_age) = self.session_max_age {
                    s = s.max_age(max_age);
                }
                if let Some(timeout) = self.idle_timeout {
                    s = s.idle_timeout(timeout);
                }
                if let Some(leeway) = self.refresh_leeway {
                    s = s.refresh_leeway(leeway);
                }
                if let Some(revoke) = self.token_revocation {
                    s = s.token_revocation(revoke);
                }
                if let Some(path) = &self.backchannel_path {
                    s = s.backchannel_logout_path(path.as_str());
                }
                s
            });
        }
        match self.session_max_age {
            Some(max_age) => login.session(|s| s.max_age(max_age)),
            None => login,
        }
    }
}
