//! The layer that serves the login routes and provides the session to the handlers.

use std::{future::Future, marker::PhantomData, pin::Pin, sync::Arc};

use axum_core::{extract::Request, response::Response};
use http::Method;
use serde::{Serialize, de::DeserializeOwned};
use tower::{BoxError, Layer, Service};

use crate::cache::Cache;

use super::{
    config::LoginConfig,
    flow::{
        Shared, cross_site, handle_callback, handle_logout, is_from_this_origin, load_session,
        login_url, method_not_allowed, redirect_to, start_login, unauthorized,
    },
    session::LoginContext,
};

/// A layer that logs users in with the OpenID Connect authorization code flow.
///
/// It serves three routes itself, whatever the inner service does with them:
///
/// * the login path (default `/auth`) sends the browser to the provider,
/// * the callback path (the path of the redirect URI) completes the login and
/// * the logout path (default `/auth/logout`) ends the session.
///
/// For all other requests it reads the session cookie and makes the session available to
/// the [`Session`](super::Session) and [`OptionalSession`](super::OptionalSession)
/// extractors. With [`LoginConfig::with_require_login`], requests without a session are
/// sent to the login before they reach the inner service.
///
/// `T` is the type the claims of the ID token are read into. The session cookie carries
/// them, so keep it small.
pub struct OidcLoginLayer<T> {
    shared: Arc<Shared>,
    _claims: PhantomData<fn() -> T>,
}

impl<T> Clone for OidcLoginLayer<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            _claims: PhantomData,
        }
    }
}

impl<T> OidcLoginLayer<T> {
    /// Creates the layer with a custom cache for the provider's configuration and keys.
    #[must_use]
    pub fn with_cache(config: LoginConfig, cache: Arc<dyn Cache>) -> Self {
        Self {
            shared: Arc::new(Shared {
                config,
                cache,
                #[cfg(feature = "sessions")]
                refresher: super::refresh::Refresher::default(),
                #[cfg(feature = "sessions")]
                logout_tokens: super::backchannel::SeenTokens::default(),
            }),
            _claims: PhantomData,
        }
    }
}

impl<S, T> Layer<S> for OidcLoginLayer<T> {
    type Service = OidcLoginService<S, T>;

    fn layer(&self, inner: S) -> Self::Service {
        OidcLoginService {
            inner,
            shared: Arc::clone(&self.shared),
            _claims: PhantomData,
        }
    }
}

/// The service created by [`OidcLoginLayer`].
pub struct OidcLoginService<S, T> {
    inner: S,
    shared: Arc<Shared>,
    _claims: PhantomData<fn() -> T>,
}

impl<S: Clone, T> Clone for OidcLoginService<S, T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            shared: Arc::clone(&self.shared),
            _claims: PhantomData,
        }
    }
}

impl<S, T> Service<Request> for OidcLoginService<S, T>
where
    S: Service<Request, Response = Response> + Send + Clone + 'static,
    S::Future: Send + 'static,
    S::Error: Into<BoxError>,
    T: DeserializeOwned + Serialize + Clone + Send + Sync + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request) -> Self::Future {
        // Call the service that was made ready, and leave a fresh clone behind.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let shared = Arc::clone(&self.shared);

        Box::pin(async move {
            let config = &shared.config;
            let path = req.uri().path();

            if path == config.login_path {
                return Ok(if req.method() == Method::GET {
                    start_login(&shared, req.uri().query()).await
                } else {
                    method_not_allowed("GET")
                });
            }
            if path == config.callback_path {
                return Ok(if req.method() == Method::GET {
                    handle_callback::<T>(&shared, req.uri().query(), req.headers()).await
                } else {
                    method_not_allowed("GET")
                });
            }
            #[cfg(feature = "sessions")]
            if path == config.backchannel_logout_path
                && let Some(store) = config.session_store.as_deref()
            {
                return Ok(super::backchannel::handle(&shared, store, req).await);
            }
            if path == config.logout_path {
                return Ok(match *req.method() {
                    Method::POST if config.strict_logout => {
                        if is_from_this_origin(config, req.headers()) {
                            handle_logout::<T>(&shared, req.headers()).await
                        } else {
                            cross_site()
                        }
                    }
                    _ if config.strict_logout => method_not_allowed("POST"),
                    Method::GET | Method::POST => handle_logout::<T>(&shared, req.headers()).await,
                    _ => method_not_allowed("GET"),
                });
            }

            let session = load_session::<T>(&shared, req.headers()).await;
            let login_url = login_url(
                config,
                req.uri().path_and_query().map_or("/", |pq| pq.as_str()),
            );

            if config.require_login && session.is_none() {
                return Ok(if matches!(*req.method(), Method::GET | Method::HEAD) {
                    redirect_to(&login_url)
                } else {
                    unauthorized()
                });
            }

            req.extensions_mut()
                .insert(LoginContext { session, login_url });
            inner.call(req).await
        })
    }
}
