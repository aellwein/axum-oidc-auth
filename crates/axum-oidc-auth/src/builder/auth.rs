//! The builder for the whole configuration, and the value it builds.

use std::{collections::HashSet, sync::Arc};

use super::{
    dispatch::{Dispatcher, HostSource, UnknownHosts},
    error::{BuildError, Problems},
    host::{HostBuilder, SharedSettings},
    layer::BearerLayer,
};
use crate::cache::{Cache, InMemoryCache};
#[cfg(feature = "login")]
use {super::login_layer::LoginLayer, crate::login::OidcLoginLayer};

/// Builds [`OidcAuth`], the configuration of every layer of an application.
///
/// ```
/// use axum_oidc_auth::{Claims, Host, OidcAuth};
///
/// let auth = OidcAuth::builder()
///     .host(
///         Host::builder("api.example")
///             .provider("https://idp.example")
///             .bearer(|b| b.audience("my-api")),
///     )
///     .build()?;
///
/// let layer = auth.bearer_layer::<Claims>()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub struct OidcAuthBuilder {
    cache: Option<Arc<dyn Cache>>,
    hosts: Vec<HostBuilder>,
    unknown_hosts: Option<UnknownHosts>,
    trust_forwarded_host: bool,
}

impl std::fmt::Debug for OidcAuthBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcAuthBuilder")
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

impl OidcAuthBuilder {
    pub(crate) fn new() -> Self {
        Self {
            cache: None,
            hosts: Vec::new(),
            unknown_hosts: None,
            trust_forwarded_host: false,
        }
    }

    /// Uses this cache for the provider configuration, the signing keys and the validated tokens,
    /// for every host and every layer. Without it, each [`OidcAuth`] has a cache in memory.
    pub fn cache(mut self, cache: Arc<dyn Cache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Adds a host. At least one is required.
    ///
    /// With one host, every request is served by it, whatever its `Host` header says. With
    /// several, the host of the request chooses the configuration, and every host has its own
    /// provider, client, secrets, routes and sessions. A host is named exactly: there are no
    /// wildcard patterns.
    pub fn host(mut self, host: HostBuilder) -> Self {
        self.hosts.push(host);
        self
    }

    /// Says what happens to a request for a host that has no configuration. Required when there
    /// are several hosts, so that the choice is visible. With one host it is not used.
    ///
    /// ```
    /// use axum_oidc_auth::{Host, OidcAuth, UnknownHosts};
    ///
    /// let host = |name: &str| {
    ///     Host::builder(name)
    ///         .provider("https://idp.example")
    ///         .bearer(|b| b.audience("api"))
    /// };
    /// let auth = OidcAuth::builder()
    ///     .host(host("api.example"))
    ///     .host(host("api.example.org"))
    ///     // Health probes send the address of the pod as the host.
    ///     .unknown_hosts(UnknownHosts::allow_paths(["/healthz"]))
    ///     .build();
    /// assert!(auth.is_ok());
    /// ```
    pub fn unknown_hosts(mut self, unknown_hosts: UnknownHosts) -> Self {
        self.unknown_hosts = Some(unknown_hosts);
        self
    }

    /// Reads the host of a request from the `X-Forwarded-Host` header instead of `Host`.
    ///
    /// Use it only behind a proxy that cannot pass the original `Host` on, and only if the proxy is
    /// the one way to reach the application: a client that can reach the application directly
    /// chooses the header itself. It is off by default, and nothing but this call turns it on.
    ///
    /// The header must be there exactly once, and hold one value that is one of the hosts. A
    /// request without it, with it twice, or with a list matches no host. The header can only
    /// choose among the hosts that were declared. It has no effect with a single host.
    pub fn trust_forwarded_host(mut self) -> Self {
        self.trust_forwarded_host = true;
        self
    }

    /// Checks the whole configuration and builds it.
    ///
    /// # Errors
    /// Returns a [`BuildError`] with every problem that was found: a missing or invalid value, a
    /// contradiction, or a host that is named twice.
    pub fn build(self) -> Result<OidcAuth, BuildError> {
        let mut problems = Problems::default();
        let mut settings: Vec<SharedSettings> = Vec::new();
        if self.hosts.is_empty() {
            problems.push(None, "host", "required: call .host(..)");
        }
        let given = self.hosts.len();
        for host in self.hosts {
            if let Some(found) = host.finish(&mut problems) {
                if settings.iter().any(|known| known.0.name == found.name) {
                    problems.push(
                        Some(found.name.as_str()),
                        "name",
                        "the host is configured twice",
                    );
                } else {
                    settings.push(SharedSettings(Arc::new(found)));
                }
            }
        }
        if given > 1 && self.unknown_hosts.is_none() {
            problems.push(
                None,
                "unknown_hosts",
                "required with several hosts: call .unknown_hosts(..), UnknownHosts::reject() if unsure",
            );
        }
        if let Some(UnknownHosts::Allow(paths)) = &self.unknown_hosts {
            for path in paths {
                if !path.starts_with('/')
                    || path.contains(['?', '#'])
                    || path.contains(char::is_whitespace)
                {
                    problems.push(
                        None,
                        "unknown_hosts",
                        format!(
                            "{path:?} is not a path that starts with / and has no query or fragment"
                        ),
                    );
                }
            }
        }
        let mut seen = HashSet::new();
        for host in &settings {
            for name in host_names(host) {
                if !seen.insert(name.clone()) {
                    problems.push(
                        Some(host.0.name.as_str()),
                        "name",
                        format!("the host answers to {name}, which another host uses too"),
                    );
                }
            }
        }
        problems.into_result()?;
        Ok(OidcAuth {
            inner: Arc::new(Inner {
                cache: self.cache.unwrap_or_else(|| Arc::new(InMemoryCache::new())),
                hosts: settings,
                unknown_hosts: self.unknown_hosts.unwrap_or(UnknownHosts::Reject),
                source: if self.trust_forwarded_host {
                    HostSource::ForwardedHost
                } else {
                    HostSource::Host
                },
            }),
        })
    }
}

struct Inner {
    cache: Arc<dyn Cache>,
    hosts: Vec<SharedSettings>,
    unknown_hosts: UnknownHosts,
    source: HostSource,
}

/// The names that a host answers to: its own, and with a login on plain HTTP also the name with the
/// default port, which a client may write out.
fn host_names(host: &SharedSettings) -> Vec<String> {
    let name = host.0.name.as_str().to_string();
    let alias = default_port_alias(host, &name);
    std::iter::once(name).chain(alias).collect()
}

/// The name of a host on plain HTTP with the default port written out, if it has none.
#[cfg(feature = "login")]
fn default_port_alias(host: &SharedSettings, name: &str) -> Option<String> {
    let plain_http = host
        .0
        .login
        .as_ref()
        .is_some_and(|login| login.redirect_uri().starts_with("http://"));
    let has_port = name
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()));
    (plain_http && !has_port).then(|| format!("{name}:80"))
}

#[cfg(not(feature = "login"))]
fn default_port_alias(_host: &SharedSettings, _name: &str) -> Option<String> {
    None
}

/// The checked configuration of an application. Build it with [`OidcAuth::builder`], then make the
/// layers from it. It is cheap to clone.
#[derive(Clone)]
pub struct OidcAuth {
    inner: Arc<Inner>,
}

impl OidcAuth {
    /// Starts the configuration of an application.
    ///
    /// Add a [`Host`](super::Host) for every host the application serves, then call
    /// [`build`](OidcAuthBuilder::build). Nothing is checked before that: a setter never fails, and
    /// `build()` reports every problem at once.
    ///
    /// ```
    /// use axum_oidc_auth::{Claims, Host, OidcAuth};
    ///
    /// let auth = OidcAuth::builder()
    ///     .host(
    ///         Host::builder("api.example")
    ///             .provider("https://idp.example")
    ///             .bearer(|b| b.audience("my-api")),
    ///     )
    ///     .build()?;
    /// let layer = auth.bearer_layer::<Claims>()?;
    /// # let _ = layer;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn builder() -> OidcAuthBuilder {
        OidcAuthBuilder::new()
    }

    /// The layer that validates bearer tokens, with claims of type `T`. Every layer made from the
    /// same `OidcAuth` shares its cache. With several hosts, the host of the request chooses the
    /// configuration.
    ///
    /// # Errors
    /// Returns a [`BuildError`] if no host has bearer settings.
    pub fn bearer_layer<T>(&self) -> Result<BearerLayer<T>, BuildError> {
        let entries: Vec<_> = self
            .inner
            .hosts
            .iter()
            .filter(|host| host.0.bearer.is_some())
            .map(|host| (host_names(host), host.clone()))
            .collect();
        if entries.is_empty() {
            return Err(BuildError::single(
                None,
                "bearer",
                "no host has bearer settings",
            ));
        }
        Ok(BearerLayer::new(
            Arc::new(self.dispatcher(entries)),
            Arc::clone(&self.inner.cache),
        ))
    }

    /// The layer that logs users in with the browser login, with claims of type `T` (feature
    /// `login`). It shares the cache of this `OidcAuth` with the other layers. With several hosts,
    /// the host of the request chooses the login, and what one host has sealed cannot be opened by
    /// another.
    ///
    /// # Errors
    /// Returns a [`BuildError`] if no host has login settings.
    #[cfg(feature = "login")]
    pub fn login_layer<T>(&self) -> Result<LoginLayer<T>, BuildError> {
        let entries: Vec<_> = self
            .inner
            .hosts
            .iter()
            .filter_map(|host| {
                host.0.login.as_ref().map(|config| {
                    (
                        host_names(host),
                        OidcLoginLayer::with_cache(config.clone(), Arc::clone(&self.inner.cache)),
                    )
                })
            })
            .collect();
        if entries.is_empty() {
            return Err(BuildError::single(
                None,
                "login",
                "no host has login settings",
            ));
        }
        Ok(LoginLayer::new(Arc::new(self.dispatcher(entries))))
    }

    /// The rule that picks one of `entries` for a request.
    fn dispatcher<V>(&self, entries: Vec<(Vec<String>, V)>) -> Dispatcher<V> {
        Dispatcher::new(
            entries,
            self.inner.hosts.len() == 1,
            self.inner.source,
            self.inner.unknown_hosts.clone(),
        )
    }
}

impl std::fmt::Debug for OidcAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcAuth")
            .field("hosts", &self.inner.hosts)
            .finish_non_exhaustive()
    }
}
