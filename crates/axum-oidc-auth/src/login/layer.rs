//! The layer that serves the login routes and provides the session to the handlers.

use std::{future::Future, marker::PhantomData, pin::Pin, sync::Arc};

use axum_core::{extract::Request, response::Response};
use http::Method;
use serde::{Serialize, de::DeserializeOwned};
use tower::Service;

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
/// * the logout path (default `/auth/logout`) ends the session, on a `POST` of this site.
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
    /// Serves a request: a login route, or `inner` with the session of the request.
    ///
    /// `inner` is called without `poll_ready`, so it has to be the service that was made ready.
    pub(crate) fn serve<S>(
        &self,
        mut inner: S,
        mut req: Request,
    ) -> Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>
    where
        S: Service<Request, Response = Response> + Send + 'static,
        S::Future: Send + 'static,
        T: DeserializeOwned + Serialize + Clone + Send + Sync + 'static,
    {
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
