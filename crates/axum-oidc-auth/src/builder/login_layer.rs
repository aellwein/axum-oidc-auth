//! The login layer that [`OidcAuth`](super::OidcAuth) makes.

use std::{future::Future, marker::PhantomData, pin::Pin, sync::Arc};

use axum_core::{extract::Request, response::Response};
use serde::{Serialize, de::DeserializeOwned};
use tower::{BoxError, Layer, Service};

use super::{
    dispatch::{Dispatch, Dispatcher, unknown_host_response},
    layer::take_ready,
};
use crate::login::OidcLoginLayer;

/// A layer that logs users in, with claims of type `T`. Make it with
/// [`OidcAuth::login_layer`](super::OidcAuth::login_layer).
///
/// Every host has its own login: its provider, its client, its routes and its keys. The host of the
/// request chooses which one serves it, and what a host has sealed (the login state, the session
/// cookie, the sessions in a store) cannot be opened by another host. A request for a host that has
/// no login gets the answer that [`UnknownHosts`](super::UnknownHosts) says.
pub struct LoginLayer<T> {
    hosts: Arc<Dispatcher<OidcLoginLayer<T>>>,
    _claims: PhantomData<fn() -> T>,
}

impl<T> LoginLayer<T> {
    pub(crate) fn new(hosts: Arc<Dispatcher<OidcLoginLayer<T>>>) -> Self {
        Self {
            hosts,
            _claims: PhantomData,
        }
    }
}

impl<T> Clone for LoginLayer<T> {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.hosts))
    }
}

impl<T> std::fmt::Debug for LoginLayer<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginLayer").finish_non_exhaustive()
    }
}

impl<S: Clone, T> Layer<S> for LoginLayer<T> {
    type Service = LoginService<S, T>;

    fn layer(&self, inner: S) -> Self::Service {
        LoginService {
            inner,
            hosts: Arc::clone(&self.hosts),
        }
    }
}

/// The service of a [`LoginLayer`], which wraps the service of your application.
///
/// For a request it serves the login routes of the host that the request was sent to, or passes
/// the request on with the session of that host, as the settings of the host say. A request for a
/// host that nobody declared gets the answer that [`UnknownHosts`](super::UnknownHosts) says.
pub struct LoginService<S, T> {
    inner: S,
    hosts: Arc<Dispatcher<OidcLoginLayer<T>>>,
}

impl<S: Clone, T> Clone for LoginService<S, T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            hosts: Arc::clone(&self.hosts),
        }
    }
}

impl<S, T> Service<Request> for LoginService<S, T>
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

    fn call(&mut self, req: Request) -> Self::Future {
        match self.hosts.dispatch(&req) {
            // The login of the host serves the request with the inner service that is ready.
            Dispatch::Host(layer) => layer.serve(take_ready(&mut self.inner), req),
            // A health probe for an unknown host: no session, and only the paths that were listed.
            Dispatch::Open => {
                let mut inner = take_ready(&mut self.inner);
                Box::pin(async move { inner.call(req).await })
            }
            Dispatch::Refused => Box::pin(async { Ok(unknown_host_response()) }),
        }
    }
}
