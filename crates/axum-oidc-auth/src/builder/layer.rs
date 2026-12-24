//! The bearer layer that [`OidcAuth`](super::OidcAuth) makes.

use std::{future::Future, marker::PhantomData, pin::Pin, sync::Arc};

use axum_core::{extract::Request, response::Response};
use serde::de::DeserializeOwned;
use tower::{BoxError, Layer, Service};

use super::host::SharedSettings;
use crate::{cache::Cache, layer::authenticate};

/// A layer that validates bearer tokens and gives the claims of type `T` to the handlers. Make it
/// with [`OidcAuth::bearer_layer`](super::OidcAuth::bearer_layer).
///
/// It does the same as [`OidcAuthenticationLayer`](crate::OidcAuthenticationLayer), with the
/// configuration of the builder.
pub struct BearerLayer<T> {
    settings: SharedSettings,
    cache: Arc<dyn Cache>,
    _claims: PhantomData<fn() -> T>,
}

impl<T> BearerLayer<T> {
    pub(crate) fn new(settings: SharedSettings, cache: Arc<dyn Cache>) -> Self {
        Self {
            settings,
            cache,
            _claims: PhantomData,
        }
    }
}

impl<T> Clone for BearerLayer<T> {
    fn clone(&self) -> Self {
        Self::new(self.settings.clone(), Arc::clone(&self.cache))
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

/// The service of a [`BearerLayer`].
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
        Box::pin(authenticate::<S, SharedSettings, T>(
            self.inner.clone(),
            req,
            Arc::clone(&self.layer.cache),
            self.layer.settings.clone(),
        ))
    }
}
