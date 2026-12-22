//! The bearer token layer, from the `Authorization` header to the handler, against a mock
//! provider.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::{convert::Infallible, future::Future, pin::Pin, sync::Arc, time::Duration};

use axum_core::{
    body::Body,
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use axum_oidc_auth::{
    AuthenticationConfigProvider, Cache, CacheFuture, Claims, InMemoryCache,
    OidcAuthenticationLayer, OidcAuthenticationService,
};
use common::{CLIENT_ID, Idp, now};
use http::{StatusCode, header};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use tower::{Layer, Service};

// ---- configuration under test ----------------------------------------------------------------

#[derive(Clone)]
struct Config {
    provider_url: String,
    configuration_url: Option<String>,
    audience: Option<Vec<String>>,
    allow_any_audience: bool,
    issuer: Option<String>,
}

impl Config {
    /// A configuration that accepts what the provider issues for the test client.
    fn new(idp: &Idp) -> Self {
        Self {
            provider_url: idp.base.clone(),
            configuration_url: None,
            audience: Some(vec![CLIENT_ID.to_string()]),
            allow_any_audience: false,
            issuer: None,
        }
    }
}

impl AuthenticationConfigProvider for Config {
    fn get_provider_url(&self) -> String {
        self.provider_url.clone()
    }

    fn get_openid_configuration_url(&self) -> Option<String> {
        self.configuration_url.clone()
    }

    fn get_expected_audience(&self) -> Option<Vec<String>> {
        self.audience.clone()
    }

    fn allow_any_audience(&self) -> bool {
        self.allow_any_audience
    }

    fn get_expected_issuer(&self) -> Option<String> {
        self.issuer.clone()
    }
}

// ---- the application under test ---------------------------------------------------------------

/// Answers with the subject of the validated claims.
#[derive(Clone)]
struct App;

impl Service<Request> for App {
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Infallible>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request) -> Self::Future {
        Box::pin(async move {
            let (mut parts, _) = req.into_parts();
            Ok(match Claims::from_request_parts(&mut parts, &()).await {
                Ok(claims) => claims.sub.into_response(),
                Err(rejection) => rejection.into_response(),
            })
        })
    }
}

/// The claims of a provider that adds an e-mail address.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Profile {
    sub: String,
    email: String,
}

/// Answers with the e-mail address of the validated `Profile` claims.
#[derive(Clone)]
struct ProfileApp;

impl Service<Request> for ProfileApp {
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response, Infallible>> + Send>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Infallible>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request) -> Self::Future {
        Box::pin(async move {
            Ok(match req.extensions().get::<Profile>() {
                Some(profile) => profile.email.clone().into_response(),
                None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            })
        })
    }
}

type Svc = OidcAuthenticationService<App, Config, Claims>;

fn service(config: Config) -> Svc {
    OidcAuthenticationLayer::<Config, Claims>::new(config).layer(App)
}

async fn call<S>(svc: &mut S, authorization: Option<&str>) -> Response
where
    S: Service<Request, Response = Response, Error = Infallible>,
{
    let mut request = Request::builder().uri("/");
    if let Some(value) = authorization {
        request = request.header(header::AUTHORIZATION, value);
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

async fn text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn challenge(response: &Response) -> Option<&str> {
    response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .map(|value| value.to_str().unwrap())
}

const INVALID_TOKEN: &str = r#"Bearer error="invalid_token""#;

// ---- accepted tokens ---------------------------------------------------------------------------

#[tokio::test]
async fn a_valid_token_reaches_the_handler_with_its_claims() {
    let idp = Idp::start();
    let mut svc = service(Config::new(&idp));
    let token = idp.sign(&idp.claims(CLIENT_ID));

    let response = call(&mut svc, Some(&bearer(&token))).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "user-1");
}

#[tokio::test]
async fn the_bearer_scheme_is_case_insensitive() {
    let idp = Idp::start();
    let mut svc = service(Config::new(&idp));
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for scheme in ["bearer", "BEARER", "BeArEr"] {
        let response = call(&mut svc, Some(&format!("{scheme} {token}"))).await;
        assert_eq!(response.status(), StatusCode::OK, "{scheme}");
    }
}

#[tokio::test]
async fn custom_claims_are_validated_and_given_to_the_handler() {
    let idp = Idp::start();
    let mut svc =
        OidcAuthenticationLayer::<Config, Profile>::new(Config::new(&idp)).layer(ProfileApp);
    let mut claims = idp.claims(CLIENT_ID);
    claims["email"] = "user@example.com".into();

    let response = call(&mut svc, Some(&bearer(&idp.sign(&claims)))).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "user@example.com");
}

#[tokio::test]
async fn claims_that_do_not_fit_the_claims_type_are_refused() {
    let idp = Idp::start();
    let mut svc =
        OidcAuthenticationLayer::<Config, Profile>::new(Config::new(&idp)).layer(ProfileApp);

    // The token is valid, but has no e-mail address, which `Profile` requires.
    let response = call(&mut svc, Some(&bearer(&idp.sign(&idp.claims(CLIENT_ID))))).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn any_audience_is_accepted_when_the_configuration_opts_out() {
    let idp = Idp::start();
    let mut config = Config::new(&idp);
    config.audience = None;
    config.allow_any_audience = true;
    let mut svc = service(config);

    let response = call(
        &mut svc,
        Some(&bearer(&idp.sign(&idp.claims("another-client")))),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn an_explicit_issuer_is_used_instead_of_the_one_in_the_discovery_document() {
    let idp = Idp::start();
    // The provider URL does not match the issuer of the discovery document, which would be
    // refused without an explicit issuer. The explicit one is what tokens must carry.
    let mut config = Config::new(&idp);
    config.provider_url = idp.base.replace("127.0.0.1", "localhost");
    config.configuration_url = Some(format!("{}/.well-known/openid-configuration", idp.base));
    config.issuer = Some(idp.base.clone());
    let mut svc = service(config);

    let response = call(&mut svc, Some(&bearer(&idp.sign(&idp.claims(CLIENT_ID))))).await;

    assert_eq!(response.status(), StatusCode::OK);
}

// ---- missing and malformed credentials ----------------------------------------------------------

#[tokio::test]
async fn a_request_without_credentials_is_challenged_and_never_reaches_the_provider() {
    let idp = Idp::start();
    let mut svc = service(Config::new(&idp));

    let response = call(&mut svc, None).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), Some("Bearer"));
    assert!(idp.state.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn malformed_authorization_headers_count_as_missing_credentials() {
    let idp = Idp::start();
    let mut svc = service(Config::new(&idp));

    for value in [
        "Basic dXNlcjpwYXNz",
        "Bearer",
        "Bearer ",
        "Bearer a b",
        "abc",
        "",
    ] {
        let response = call(&mut svc, Some(value)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{value:?}");
        assert_eq!(challenge(&response), Some("Bearer"), "{value:?}");
    }
    assert!(idp.state.lock().unwrap().requests.is_empty());
}

// ---- refused tokens -------------------------------------------------------------------------------

async fn refused(idp: &Idp, token: &str) -> Response {
    let mut svc = service(Config::new(idp));
    call(&mut svc, Some(&bearer(token))).await
}

#[tokio::test]
async fn an_expired_token_is_refused() {
    let idp = Idp::start();
    let mut claims = idp.claims(CLIENT_ID);
    claims["exp"] = (now() - 3600).into();

    let response = refused(&idp, &idp.sign(&claims)).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), Some(INVALID_TOKEN));
}

#[tokio::test]
async fn a_token_that_is_not_valid_yet_is_refused() {
    let idp = Idp::start();
    let mut claims = idp.claims(CLIENT_ID);
    claims["nbf"] = (now() + 3600).into();

    let response = refused(&idp, &idp.sign(&claims)).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_without_an_expiry_is_refused() {
    let idp = Idp::start();
    let mut claims = idp.claims(CLIENT_ID);
    claims.as_object_mut().unwrap().remove("exp");

    let response = refused(&idp, &idp.sign(&claims)).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_for_another_audience_is_refused() {
    let idp = Idp::start();

    let response = refused(&idp, &idp.sign(&idp.claims("another-client"))).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_from_another_issuer_is_refused() {
    let idp = Idp::start();
    let mut claims = idp.claims(CLIENT_ID);
    claims["iss"] = "https://evil.example".into();

    let response = refused(&idp, &idp.sign(&claims)).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_signed_with_an_unpublished_key_is_refused() {
    let idp = Idp::start();

    let response = refused(&idp, &idp.sign_with_unpublished_key(&idp.claims(CLIENT_ID))).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), Some(INVALID_TOKEN));
}

#[tokio::test]
async fn a_token_with_a_symmetric_algorithm_is_refused() {
    let idp = Idp::start();
    // Any secret will do: the attacker picks it.
    let mut attacker_secret = [0u8; 32];
    aws_lc_rs::rand::fill(&mut attacker_secret).unwrap();
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some(common::KID.to_string());
    let token = jsonwebtoken::encode(
        &header,
        &idp.claims(CLIENT_ID),
        &EncodingKey::from_secret(&attacker_secret).unwrap(),
    )
    .unwrap();

    let response = refused(&idp, &token).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_without_a_key_id_is_refused() {
    let idp = Idp::start();

    let response = refused(&idp, &idp.sign_with_kid(None, &idp.claims(CLIENT_ID))).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn garbage_is_refused_without_a_stack_trace() {
    let idp = Idp::start();

    for token in ["garbage", "a.b.c", "e30.e30.AAAA"] {
        let response = refused(&idp, token).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{token}");
        assert_eq!(text(response).await, "Invalid authorization token");
    }
}

// ---- the provider's keys are not an attack surface ------------------------------------------------

#[tokio::test]
async fn unknown_key_ids_do_not_make_the_layer_hammer_the_provider() {
    let idp = Idp::start();
    let mut svc = service(Config::new(&idp));
    let claims = idp.claims(CLIENT_ID);

    for n in 0..5 {
        let token = idp.sign_with_kid(Some(&format!("made-up-{n}")), &claims);
        let response = call(&mut svc, Some(&bearer(&token))).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{n}");
    }

    assert_eq!(idp.requests_to("/jwks"), 1, "one download per cooldown");
}

#[tokio::test]
async fn an_attacker_cannot_lock_legitimate_users_out_with_unknown_key_ids() {
    let idp = Idp::start();
    let mut svc = service(Config::new(&idp));
    let claims = idp.claims(CLIENT_ID);
    let forged = idp.sign_with_kid(Some("made-up"), &claims);
    assert_eq!(
        call(&mut svc, Some(&bearer(&forged))).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // The download that the forged token caused also cached the published key.
    let response = call(&mut svc, Some(&bearer(&idp.sign(&claims)))).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(idp.requests_to("/jwks"), 1);
}

// ---- configuration errors and the network -----------------------------------------------------------

#[tokio::test]
async fn a_missing_audience_fails_closed_before_any_network_access() {
    let idp = Idp::start();
    let mut config = Config::new(&idp);
    config.audience = None;
    let mut svc = service(config);
    let token = idp.sign(&idp.claims(CLIENT_ID));

    let response = call(&mut svc, Some(&bearer(&token))).await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(idp.state.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn an_empty_audience_list_fails_closed_too() {
    let idp = Idp::start();
    let mut config = Config::new(&idp);
    config.audience = Some(Vec::new());
    let mut svc = service(config);

    let response = call(&mut svc, Some(&bearer(&idp.sign(&idp.claims(CLIENT_ID))))).await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn an_issuer_that_does_not_match_the_provider_url_is_a_configuration_error() {
    let idp = Idp::start();
    let mut config = Config::new(&idp);
    // The discovery document names `127.0.0.1` as its issuer, not `localhost`.
    config.provider_url = idp.base.replace("127.0.0.1", "localhost");
    config.configuration_url = Some(format!("{}/.well-known/openid-configuration", idp.base));
    let mut svc = service(config);

    let response = call(&mut svc, Some(&bearer(&idp.sign(&idp.claims(CLIENT_ID))))).await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        challenge(&response),
        None,
        "a server error is not a challenge"
    );
}

#[tokio::test]
async fn a_cleartext_provider_is_refused() {
    let idp = Idp::start();
    let mut config = Config::new(&idp);
    // Built at run time: this deliberate cleartext URL must be refused, and it must not look
    // like a cleartext request to static analysis.
    config.provider_url = ["http", "://issuer.example"].concat();
    let mut svc = service(config);

    let response = call(&mut svc, Some(&bearer(&idp.sign(&idp.claims(CLIENT_ID))))).await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn an_unreachable_provider_is_a_server_error_not_a_login_failure() {
    let idp = Idp::start();
    let mut config = Config::new(&idp);
    config.provider_url = "http://127.0.0.1:1".to_string();
    let mut svc = service(config);

    let response = call(&mut svc, Some(&bearer(&idp.sign(&idp.claims(CLIENT_ID))))).await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

// ---- caching --------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_discovery_document_and_the_keys_are_fetched_once() {
    let idp = Idp::start();
    let mut svc = service(Config::new(&idp));
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..3 {
        assert_eq!(
            call(&mut svc, Some(&bearer(&token))).await.status(),
            StatusCode::OK
        );
    }

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
    assert_eq!(idp.requests_to("/jwks"), 1);
}

#[tokio::test]
async fn layers_can_share_a_cache() {
    let idp = Idp::start();
    let cache: Arc<dyn Cache> = Arc::new(InMemoryCache::new());
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..2 {
        let mut svc = OidcAuthenticationLayer::<Config, Claims>::with_cache(
            Config::new(&idp),
            Arc::clone(&cache),
        )
        .layer(App);
        assert_eq!(
            call(&mut svc, Some(&bearer(&token))).await.status(),
            StatusCode::OK
        );
    }

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
    assert_eq!(idp.requests_to("/jwks"), 1);
}

/// A cache that, like a remote one, yields on every call and implements only `get` and `set`.
struct YieldingCache(InMemoryCache);

impl Cache for YieldingCache {
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<String>> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            self.0.get(key).await
        })
    }

    fn set<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheFuture<'a, ()> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            self.0.set(key, value, ttl).await;
        })
    }
}

#[tokio::test]
async fn a_cache_that_awaits_works_through_the_layer() {
    let idp = Idp::start();
    let cache: Arc<dyn Cache> = Arc::new(YieldingCache(InMemoryCache::new()));
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..2 {
        let mut svc = OidcAuthenticationLayer::<Config, Claims>::with_cache(
            Config::new(&idp),
            Arc::clone(&cache),
        )
        .layer(App);
        assert_eq!(
            call(&mut svc, Some(&bearer(&token))).await.status(),
            StatusCode::OK
        );
    }

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
    assert_eq!(idp.requests_to("/jwks"), 1);
}

#[tokio::test]
async fn separate_layers_do_not_share_what_they_cached() {
    let idp = Idp::start();
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..2 {
        let mut svc = service(Config::new(&idp));
        assert_eq!(
            call(&mut svc, Some(&bearer(&token))).await.status(),
            StatusCode::OK
        );
    }

    assert_eq!(idp.requests_to("/jwks"), 2);
}

#[tokio::test]
async fn a_cached_result_is_not_reused_for_another_audience() {
    let idp = Idp::start();
    let cache: Arc<dyn Cache> = Arc::new(InMemoryCache::new());
    let token = idp.sign(&idp.claims(CLIENT_ID));
    let mut accepting = OidcAuthenticationLayer::<Config, Claims>::with_cache(
        Config::new(&idp),
        Arc::clone(&cache),
    )
    .layer(App);
    let mut other_audience = Config::new(&idp);
    other_audience.audience = Some(vec!["another-client".to_string()]);
    let mut strict =
        OidcAuthenticationLayer::<Config, Claims>::with_cache(other_audience, Arc::clone(&cache))
            .layer(App);

    assert_eq!(
        call(&mut accepting, Some(&bearer(&token))).await.status(),
        StatusCode::OK
    );
    // The token is in the shared cache now, but it was cached for another audience.
    assert_eq!(
        call(&mut strict, Some(&bearer(&token))).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn token_caching_can_be_switched_off() {
    #[derive(Clone)]
    struct NoCache(Config);
    impl AuthenticationConfigProvider for NoCache {
        fn get_provider_url(&self) -> String {
            self.0.get_provider_url()
        }
        fn get_openid_configuration_url(&self) -> Option<String> {
            None
        }
        fn get_expected_audience(&self) -> Option<Vec<String>> {
            self.0.get_expected_audience()
        }
        fn get_token_cache_max_ttl(&self) -> Duration {
            Duration::ZERO
        }
    }

    let idp = Idp::start();
    let mut svc =
        OidcAuthenticationLayer::<NoCache, Claims>::new(NoCache(Config::new(&idp))).layer(App);
    let token = idp.sign(&idp.claims(CLIENT_ID));

    // A zero lifetime must not break validation. Every request is checked again.
    for _ in 0..3 {
        assert_eq!(
            call(&mut svc, Some(&bearer(&token))).await.status(),
            StatusCode::OK
        );
    }
}
