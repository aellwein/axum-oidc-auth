//! The path of a request through the bearer layer.

use std::{borrow::Cow, sync::Arc};

use axum_core::{
    extract::Request,
    response::{IntoResponse, Response},
};
use serde::de::DeserializeOwned;
use tower::Service;

use crate::{
    cache::Cache,
    config::{AuthenticationConfigProvider, resolve_expected_audience},
    token::extract_bearer_token,
    validation::{get_oidc_config, resolve_expected_issuer, validate_and_cache_token},
};

/// Validates the token of a request and calls `inner` with the claims in the request extensions,
/// or answers with the error. This is the whole path of a request.
pub(crate) async fn authenticate<S, C, T>(
    mut inner: S,
    mut req: Request,
    cache: Arc<dyn Cache>,
    config: C,
) -> Result<Response, S::Error>
where
    S: Service<Request, Response = Response>,
    C: AuthenticationConfigProvider + Send + Sync,
    T: DeserializeOwned + serde::Serialize + Clone + Send + Sync + 'static,
{
    // Extract token early and return error if missing
    let token = match extract_bearer_token(&req) {
        Ok(token) => token,
        Err(err) => return Ok(err.into_response()),
    };

    // The audience is required. Fail closed before any network access.
    let expected_audience = match resolve_expected_audience(&config) {
        Ok(audience) => audience,
        Err(err) => return Ok(err.into_response()),
    };

    // Determine the OIDC configuration URL
    let config_url = match config.get_openid_configuration_url() {
        Some(url) => Cow::Borrowed(url),
        None => Cow::Owned(format!(
            "{}/.well-known/openid-configuration",
            config.get_provider_url()
        )),
    };

    // Get OIDC configuration from cache or fetch from provider
    let config_doc = match get_oidc_config(&cache, &config_url, &config).await {
        Ok(doc) => doc,
        Err(err) => return Ok(err.into_response()),
    };

    let expected_issuer = match resolve_expected_issuer(&config, &config_doc) {
        Ok(issuer) => issuer,
        Err(err) => return Ok(err.into_response()),
    };

    // Validate token and extract claims
    let data: T = match validate_and_cache_token(
        &cache,
        &token,
        &config_doc.jwks_uri,
        Some(expected_issuer),
        expected_audience,
        &config,
    )
    .await
    {
        Ok(claims) => claims,
        Err(err) => return Ok(err.into_response()),
    };

    // Insert validated claims into request extensions
    req.extensions_mut().insert(data);

    // Call the inner service with the authenticated request
    inner.call(req).await
}
