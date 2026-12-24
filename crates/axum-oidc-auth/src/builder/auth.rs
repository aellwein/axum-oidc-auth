//! The builder for the whole configuration, and the value it builds.

use std::sync::Arc;

use super::{
    error::{BuildError, Problems},
    host::{HostBuilder, SharedSettings},
    layer::BearerLayer,
};
use crate::cache::{Cache, InMemoryCache};
#[cfg(feature = "login")]
use crate::login::OidcLoginLayer;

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
        }
    }

    /// Uses this cache for the provider configuration, the signing keys and the validated tokens,
    /// for every host and every layer. Without it, each [`OidcAuth`] has a cache in memory.
    pub fn cache(mut self, cache: Arc<dyn Cache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Adds a host. At least one is required.
    pub fn host(mut self, host: HostBuilder) -> Self {
        self.hosts.push(host);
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
        if given > 1 {
            problems.push(
                None,
                "host",
                "more than one host is not supported yet: the choice of the configuration by host is still to come",
            );
        }
        problems.into_result()?;
        Ok(OidcAuth {
            inner: Arc::new(Inner {
                cache: self.cache.unwrap_or_else(|| Arc::new(InMemoryCache::new())),
                hosts: settings,
            }),
        })
    }
}

struct Inner {
    cache: Arc<dyn Cache>,
    hosts: Vec<SharedSettings>,
}

/// The checked configuration of an application. Build it with [`OidcAuth::builder`], then make the
/// layers from it. It is cheap to clone.
#[derive(Clone)]
pub struct OidcAuth {
    inner: Arc<Inner>,
}

impl OidcAuth {
    /// Starts the configuration.
    pub fn builder() -> OidcAuthBuilder {
        OidcAuthBuilder::new()
    }

    /// The layer that validates bearer tokens, with claims of type `T`. Every layer made from the
    /// same `OidcAuth` shares its cache.
    ///
    /// # Errors
    /// Returns a [`BuildError`] if no host has bearer settings.
    pub fn bearer_layer<T>(&self) -> Result<BearerLayer<T>, BuildError> {
        let Some(settings) = self.inner.hosts.iter().find(|host| host.0.bearer.is_some()) else {
            return Err(BuildError::single(
                None,
                "bearer",
                "no host has bearer settings",
            ));
        };
        Ok(BearerLayer::new(
            settings.clone(),
            Arc::clone(&self.inner.cache),
        ))
    }

    /// The layer that logs users in with the browser login, with claims of type `T` (feature
    /// `login`). It shares the cache of this `OidcAuth` with the other layers.
    ///
    /// # Errors
    /// Returns a [`BuildError`] if no host has login settings.
    #[cfg(feature = "login")]
    pub fn login_layer<T>(&self) -> Result<OidcLoginLayer<T>, BuildError> {
        let Some(config) = self
            .inner
            .hosts
            .iter()
            .find_map(|host| host.0.login.as_ref())
        else {
            return Err(BuildError::single(
                None,
                "login",
                "no host has login settings",
            ));
        };
        Ok(OidcLoginLayer::with_cache(
            config.clone(),
            Arc::clone(&self.inner.cache),
        ))
    }
}

impl std::fmt::Debug for OidcAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcAuth")
            .field("hosts", &self.inner.hosts)
            .finish_non_exhaustive()
    }
}
