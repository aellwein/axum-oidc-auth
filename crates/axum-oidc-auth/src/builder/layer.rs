//! The bearer layer that [`OidcAuth`](super::OidcAuth) makes.

use std::{future::Future, marker::PhantomData, pin::Pin, sync::Arc};

use axum_core::{extract::Request, response::Response};
use serde::de::DeserializeOwned;
use tower::{BoxError, Layer, Service};

use super::{
    dispatch::{Dispatch, Dispatcher, unknown_host_response},
    host::SharedSettings,
};
use crate::{cache::Cache, layer::authenticate};

/// A layer that validates bearer tokens and gives the claims of type `T` to the handlers. Make it
/// with [`OidcAuth::bearer_layer`](super::OidcAuth::bearer_layer).
///
/// It validates the token of every request against the provider of the host, and puts the claims
/// into the request extensions. With several hosts, the host of the request chooses the
/// configuration: its provider and its audience. A request for a host that has none gets the
/// answer that [`UnknownHosts`](super::UnknownHosts) says.
pub struct BearerLayer<T> {
    hosts: Arc<Dispatcher<SharedSettings>>,
    cache: Arc<dyn Cache>,
    _claims: PhantomData<fn() -> T>,
}

impl<T> BearerLayer<T> {
    pub(crate) fn new(hosts: Arc<Dispatcher<SharedSettings>>, cache: Arc<dyn Cache>) -> Self {
        Self {
            hosts,
            cache,
            _claims: PhantomData,
        }
    }
}

impl<T> Clone for BearerLayer<T> {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.hosts), Arc::clone(&self.cache))
    }
}

impl<T> std::fmt::Debug for BearerLayer<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BearerLayer").finish_non_exhaustive()
    }
}

impl<S, T> Layer<S> for BearerLayer<T> {
    type Service = BearerService<S, T>;

    fn layer(&self, inner: S) -> Self::Service {
        BearerService {
            inner,
            layer: self.clone(),
        }
    }
}

/// The service of a [`BearerLayer`], which wraps the service of your application.
///
/// A request is validated against the host that it was sent to. A request with a valid token
/// reaches the inner service with the claims in its extensions (the [`Claims`](crate::Claims)
/// extractor or your own type reads them). A request for a host that nobody declared gets the
/// answer that [`UnknownHosts`](super::UnknownHosts) says.
pub struct BearerService<S, T> {
    inner: S,
    layer: BearerLayer<T>,
}

impl<S: Clone, T> Clone for BearerService<S, T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            layer: self.layer.clone(),
        }
    }
}

/// Takes the service that `poll_ready` made ready and leaves a clone behind. The clone is not
/// ready, so it must not be called before it was polled itself.
pub(super) fn take_ready<S: Clone>(inner: &mut S) -> S {
    let clone = inner.clone();
    std::mem::replace(inner, clone)
}

impl<S, T> Service<Request> for BearerService<S, T>
where
    S: Service<Request, Response = Response> + Send + Clone + 'static,
    S::Future: Send + 'static,
    S::Error: Into<BoxError>,
    T: DeserializeOwned + serde::Serialize + Clone + Send + Sync + 'static,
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
        match self.layer.hosts.dispatch(&req) {
            Dispatch::Host(settings) => Box::pin(authenticate::<S, SharedSettings, T>(
                take_ready(&mut self.inner),
                req,
                Arc::clone(&self.layer.cache),
                settings.clone(),
            )),
            // A health probe for an unknown host: no claims, and only the paths that were listed.
            Dispatch::Open => {
                let mut inner = take_ready(&mut self.inner);
                Box::pin(async move { inner.call(req).await })
            }
            Dispatch::Refused => Box::pin(async { Ok(unknown_host_response()) }),
        }
    }
}
