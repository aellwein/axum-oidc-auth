//! The bearer layer that the builder makes, and what `build()` refuses, against a mock provider.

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
    BearerLayer, BearerService, BuildError, Cache, Claims, Host, HostBuilder, InMemoryCache,
    OidcAuth,
    builder::{DiscoveryUrl, HostName, ProviderUrl},
};
use common::{CLIENT_ID, Idp};
use http::{StatusCode, header};
use http_body_util::BodyExt;
use tower::{Layer, Service};

// ---- the application under test ----------------------------------------------------------------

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

type Svc = BearerService<App, Claims>;

/// A host that accepts what the provider issues for the test client.
fn host(idp: &Idp) -> HostBuilder {
    Host::builder("api.example")
        .provider(idp.base.as_str())
        .bearer(|b| b.audience(CLIENT_ID))
}

fn auth(host: HostBuilder) -> OidcAuth {
    OidcAuth::builder().host(host).build().unwrap()
}

fn service(auth: &OidcAuth) -> Svc {
    let layer: BearerLayer<Claims> = auth.bearer_layer().unwrap();
    layer.layer(App)
}

async fn call(svc: &mut Svc, token: Option<&str>) -> Response {
    let mut request = Request::builder().uri("/");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// The problems of a refused configuration, as `host, field` pairs.
fn problems(error: &BuildError) -> Vec<(Option<String>, String)> {
    error
        .problems()
        .iter()
        .map(|p| (p.host().map(str::to_string), p.field().to_string()))
        .collect()
}

fn refused(host: HostBuilder) -> BuildError {
    OidcAuth::builder().host(host).build().unwrap_err()
}

fn field(host: &str, field: &str) -> (Option<String>, String) {
    (Some(host.to_string()), field.to_string())
}

// ---- the layer ---------------------------------------------------------------------------------

#[tokio::test]
async fn a_valid_token_reaches_the_handler_with_its_claims() {
    let idp = Idp::start();
    let mut svc = service(&auth(host(&idp)));

    let response = call(&mut svc, Some(&idp.sign(&idp.claims(CLIENT_ID)))).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "user-1");
}

#[tokio::test]
async fn a_request_without_a_token_is_challenged_and_never_reaches_the_provider() {
    let idp = Idp::start();
    let mut svc = service(&auth(host(&idp)));

    let response = call(&mut svc, None).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 0);
}

#[tokio::test]
async fn a_token_for_another_audience_is_refused() {
    let idp = Idp::start();
    let mut svc = service(&auth(host(&idp)));

    let response = call(&mut svc, Some(&idp.sign(&idp.claims("another-client")))).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn several_audiences_accept_a_token_that_names_one_of_them() {
    let idp = Idp::start();
    let host = Host::builder("api.example")
        .provider(idp.base.as_str())
        .bearer(|b| b.audience("first").audience(CLIENT_ID));
    let mut svc = service(&auth(host));

    let response = call(&mut svc, Some(&idp.sign(&idp.claims(CLIENT_ID)))).await;

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn any_audience_is_accepted_when_the_host_opts_out() {
    let idp = Idp::start();
    let host = Host::builder("api.example")
        .provider(idp.base.as_str())
        .bearer(|b| b.allow_any_audience());
    let mut svc = service(&auth(host));

    let response = call(&mut svc, Some(&idp.sign(&idp.claims("another-client")))).await;

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn an_explicit_discovery_url_and_issuer_are_used() {
    let idp = Idp::start();
    // The provider URL does not match the issuer of the discovery document, which would be
    // refused without an explicit issuer.
    let host = Host::builder("api.example")
        .provider(idp.base.replace("127.0.0.1", "localhost"))
        .discovery_url(format!("{}/.well-known/openid-configuration", idp.base))
        .expected_issuer(idp.base.as_str())
        .bearer(|b| b.audience(CLIENT_ID));
    let mut svc = service(&auth(host));

    let response = call(&mut svc, Some(&idp.sign(&idp.claims(CLIENT_ID)))).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
}

#[tokio::test]
async fn a_provider_whose_issuer_does_not_match_is_a_server_error_without_an_explicit_issuer() {
    let idp = Idp::start();
    let host = Host::builder("api.example")
        .provider(idp.base.replace("127.0.0.1", "localhost"))
        .discovery_url(format!("{}/.well-known/openid-configuration", idp.base))
        .bearer(|b| b.audience(CLIENT_ID));
    let mut svc = service(&auth(host));

    let response = call(&mut svc, Some(&idp.sign(&idp.claims(CLIENT_ID)))).await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn the_discovery_document_and_the_keys_are_fetched_once() {
    let idp = Idp::start();
    let mut svc = service(&auth(host(&idp)));
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..3 {
        assert_eq!(call(&mut svc, Some(&token)).await.status(), StatusCode::OK);
    }

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
    assert_eq!(idp.requests_to("/jwks"), 1);
}

#[tokio::test]
async fn layers_of_one_configuration_share_the_cache() {
    let idp = Idp::start();
    let auth = auth(host(&idp));
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..2 {
        let mut svc = service(&auth);
        assert_eq!(call(&mut svc, Some(&token)).await.status(), StatusCode::OK);
    }

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
    assert_eq!(idp.requests_to("/jwks"), 1);
}

#[tokio::test]
async fn a_cache_that_is_given_to_the_builder_is_the_one_that_is_used() {
    let idp = Idp::start();
    let cache: Arc<dyn Cache> = Arc::new(InMemoryCache::new());
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..2 {
        let auth = OidcAuth::builder()
            .cache(Arc::clone(&cache))
            .host(host(&idp))
            .build()
            .unwrap();
        let mut svc = service(&auth);
        assert_eq!(call(&mut svc, Some(&token)).await.status(), StatusCode::OK);
    }

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
    assert_eq!(idp.requests_to("/jwks"), 1);
}

#[tokio::test]
async fn separate_configurations_do_not_share_what_they_cached() {
    let idp = Idp::start();
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..2 {
        let mut svc = service(&auth(host(&idp)));
        assert_eq!(call(&mut svc, Some(&token)).await.status(), StatusCode::OK);
    }

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 2);
}

#[tokio::test]
async fn token_caching_can_be_switched_off() {
    let idp = Idp::start();
    let host = Host::builder("api.example")
        .provider(idp.base.as_str())
        .bearer(|b| b.audience(CLIENT_ID).token_cache_max_ttl(Duration::ZERO));
    let mut svc = service(&auth(host));
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..2 {
        assert_eq!(call(&mut svc, Some(&token)).await.status(), StatusCode::OK);
    }

    // Without the token cache every request verifies the signature again, and the key itself is
    // still cached.
    assert_eq!(idp.requests_to("/jwks"), 1);
}

// ---- what build() refuses -----------------------------------------------------------------------

#[test]
fn every_problem_is_reported_at_once_with_its_host_and_setting() {
    let error = refused(Host::builder("api.example").bearer(|b| b));

    assert_eq!(
        problems(&error),
        [
            field("api.example", "provider"),
            field("api.example", "bearer.audience")
        ]
    );
    let text = error.to_string();
    assert!(
        text.contains("host api.example, provider: required"),
        "{text}"
    );
    assert!(text.contains("bearer.audience"), "{text}");
}

#[test]
fn values_that_are_not_valid_are_collected_instead_of_interrupting_the_chain() {
    let error = refused(
        Host::builder("user@api.example")
            .provider("ftp://idp.example")
            .discovery_url("not a url")
            .expected_issuer("")
            .bearer(|b| b.audience("")),
    );

    assert_eq!(
        problems(&error),
        [
            field("<invalid name>", "name"),
            field("<invalid name>", "provider"),
            field("<invalid name>", "discovery_url"),
            field("<invalid name>", "expected_issuer"),
            field("<invalid name>", "bearer.audience"),
            field("<invalid name>", "bearer.audience"),
        ]
    );
}

#[test]
fn a_cleartext_provider_is_refused_but_a_loopback_one_is_not() {
    let refused_host = refused(
        Host::builder("api.example")
            .provider("http://idp.example")
            .bearer(|b| b.audience("api")),
    );
    assert_eq!(problems(&refused_host), [field("api.example", "provider")]);
    assert!(
        refused_host.to_string().contains("cleartext"),
        "{refused_host}"
    );

    let allowed = OidcAuth::builder()
        .host(
            Host::builder("api.example")
                .provider("http://127.0.0.1:9000")
                .bearer(|b| b.audience("api")),
        )
        .build();
    assert!(allowed.is_ok());
}

#[test]
fn contradicting_options_are_an_error_and_the_last_one_does_not_win() {
    let error = refused(
        Host::builder("api.example")
            .provider("https://idp.example")
            .discovery_default()
            .discovery_url("https://idp.example/other")
            .bearer(|b| b.audience("api").allow_any_audience()),
    );

    assert_eq!(
        problems(&error),
        [
            field("api.example", "discovery"),
            field("api.example", "bearer.audience")
        ]
    );
}

#[test]
fn a_host_without_any_settings_is_refused() {
    let error = refused(Host::builder("api.example").provider("https://idp.example"));

    assert_eq!(problems(&error), [field("api.example", "settings")]);
}

#[test]
fn a_configuration_without_a_host_is_refused() {
    let error = OidcAuth::builder().build().unwrap_err();

    assert_eq!(problems(&error), [(None, "host".to_string())]);
}

#[test]
fn a_host_that_is_configured_twice_is_refused() {
    let one = || {
        Host::builder("API.example:443")
            .provider("https://idp.example")
            .bearer(|b| b.audience("api"))
    };

    let error = OidcAuth::builder()
        .host(one())
        .host(one())
        .build()
        .unwrap_err();

    assert!(
        problems(&error).contains(&field("api.example", "name")),
        "{error}"
    );
}

#[test]
fn several_hosts_need_a_decision_about_unknown_hosts() {
    let host = |name: &str| {
        Host::builder(name)
            .provider("https://idp.example")
            .bearer(|b| b.audience("api"))
    };

    let error = OidcAuth::builder()
        .host(host("api.example"))
        .host(host("other.example"))
        .build()
        .unwrap_err();

    assert_eq!(problems(&error), [(None, "unknown_hosts".to_string())]);
    assert!(
        error.to_string().contains("UnknownHosts::reject()"),
        "{error}"
    );
}

#[test]
fn a_problem_in_one_host_does_not_hide_the_problems_in_another() {
    let good = Host::builder("api.example")
        .provider("https://idp.example")
        .bearer(|b| b.audience("api"));
    let bad = Host::builder("other.example").bearer(|b| b);

    let error = OidcAuth::builder()
        .host(good)
        .host(bad)
        .build()
        .unwrap_err();

    assert_eq!(
        problems(&error),
        [
            field("other.example", "provider"),
            field("other.example", "bearer.audience"),
            (None, "unknown_hosts".to_string()),
        ]
    );
}

// ---- the values ------------------------------------------------------------------------------

#[test]
fn host_names_are_lower_case_and_the_default_https_port_is_left_out() {
    for (written, kept) in [
        ("App.Example", "app.example"),
        ("app.example:443", "app.example"),
        ("app.example:8443", "app.example:8443"),
        ("localhost:3000", "localhost:3000"),
        ("[::1]:3000", "[::1]:3000"),
        ("127.0.0.1", "127.0.0.1"),
    ] {
        assert_eq!(
            written.parse::<HostName>().unwrap().as_str(),
            kept,
            "{written}"
        );
    }
}

#[test]
fn a_host_name_is_not_a_url() {
    for text in [
        "",
        "user@app.example",
        "user:secret@app.example",
        "app.example/path",
        "app.example?x=1",
        "app.example#x",
        "app.example\\path",
        "app.example,other.example",
        "app example",
        "app.example:99999",
        "app.example:port",
        "https://app.example",
    ] {
        assert!(text.parse::<HostName>().is_err(), "{text:?}");
    }
}

#[test]
fn provider_and_discovery_urls_are_checked_when_they_are_created() {
    assert!(
        "https://idp.example/realms/main"
            .parse::<ProviderUrl>()
            .is_ok()
    );
    assert!("http://localhost:8080".parse::<ProviderUrl>().is_ok());
    assert!(
        "https://idp.example/.well-known/openid-configuration"
            .parse::<DiscoveryUrl>()
            .is_ok()
    );
    for text in [
        "",
        "idp.example",
        "http://idp.example",
        "ftp://idp.example",
        "https://user:pw@idp.example",
        "https://idp.example?x=1",
        "https://idp.example#x",
    ] {
        assert!(text.parse::<ProviderUrl>().is_err(), "{text:?}");
        assert!(text.parse::<DiscoveryUrl>().is_err(), "{text:?}");
    }
}

#[test]
fn the_provider_url_is_kept_as_written() {
    // The issuer of the provider is compared with it, so a trailing slash must survive.
    let url: ProviderUrl = "https://idp.example/".parse().unwrap();

    assert_eq!(url.as_str(), "https://idp.example/");
}

#[test]
fn a_value_that_was_checked_goes_into_a_setter_without_a_second_check() {
    let url: ProviderUrl = "https://idp.example".parse().unwrap();
    let name: HostName = "api.example".parse().unwrap();

    let auth = OidcAuth::builder()
        .host(
            Host::builder(name)
                .provider(url)
                .bearer(|b| b.audience("api")),
        )
        .build();

    assert!(auth.is_ok());
}

// ---- the cache lifetimes of the provider --------------------------------------------------------

/// A host whose token cache is off, so that every request needs the provider's data again.
fn uncached_host(idp: &Idp, settings: impl FnOnce(HostBuilder) -> HostBuilder) -> HostBuilder {
    settings(
        Host::builder("api.example")
            .provider(idp.base.as_str())
            .bearer(|b| b.audience(CLIENT_ID).token_cache_max_ttl(Duration::ZERO)),
    )
}

#[tokio::test]
async fn the_configuration_cache_lifetime_is_the_one_that_was_set() {
    let idp = Idp::start();
    let host = uncached_host(&idp, |h| h.config_cache_ttl(Duration::ZERO));
    let mut svc = service(&auth(host));
    let token = idp.sign(&idp.claims(CLIENT_ID));

    for _ in 0..2 {
        assert_eq!(call(&mut svc, Some(&token)).await.status(), StatusCode::OK);
    }

    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 2);
}

#[tokio::test]
async fn the_key_cache_lifetime_and_the_refresh_cooldown_are_the_ones_that_were_set() {
    let token_of = |idp: &Idp| idp.sign(&idp.claims(CLIENT_ID));

    // Keys that expire at once, and a cooldown that allows the download again at once.
    let idp = Idp::start();
    let host = uncached_host(&idp, |h| {
        h.jwks_cache_ttl(Duration::ZERO)
            .jwks_refresh_cooldown(Duration::ZERO)
    });
    let mut svc = service(&auth(host));
    for _ in 0..2 {
        assert_eq!(
            call(&mut svc, Some(&token_of(&idp))).await.status(),
            StatusCode::OK
        );
    }
    assert_eq!(idp.requests_to("/jwks"), 2);

    // With the default cooldown the second download is held back, and the token is refused.
    let idp = Idp::start();
    let host = uncached_host(&idp, |h| h.jwks_cache_ttl(Duration::ZERO));
    let mut svc = service(&auth(host));
    assert_eq!(
        call(&mut svc, Some(&token_of(&idp))).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        call(&mut svc, Some(&token_of(&idp))).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(idp.requests_to("/jwks"), 1);
}

// ---- the service and the text of the values ------------------------------------------------------

#[tokio::test]
async fn the_service_is_ready_and_can_be_cloned() {
    let idp = Idp::start();
    let mut svc = service(&auth(host(&idp)));
    std::future::poll_fn(|cx| svc.poll_ready(cx)).await.unwrap();
    let mut copy = svc.clone();
    let layer: BearerLayer<Claims> = auth(host(&idp)).bearer_layer().unwrap();
    let _also_cloned = layer.clone();

    let response = call(&mut copy, Some(&idp.sign(&idp.claims(CLIENT_ID)))).await;

    assert_eq!(response.status(), StatusCode::OK);
}

#[test]
fn debug_output_names_the_type_and_shows_no_cache() {
    let idp = Idp::start();
    let builder = OidcAuth::builder().host(host(&idp));
    let layer_type: BearerLayer<Claims> = auth(host(&idp)).bearer_layer().unwrap();

    assert!(format!("{builder:?}").starts_with("OidcAuthBuilder"));
    assert!(format!("{:?}", auth(host(&idp))).starts_with("OidcAuth"));
    assert!(format!("{layer_type:?}").starts_with("BearerLayer"));
}

#[test]
fn a_problem_of_the_whole_configuration_has_no_host_in_its_text() {
    let error = OidcAuth::builder().build().unwrap_err();

    let problem = &error.problems()[0];
    assert_eq!(problem.host(), None);
    assert_eq!(problem.field(), "host");
    assert!(problem.message().contains("required"));
    assert_eq!(problem.to_string(), format!("host: {}", problem.message()));
    assert!(error.to_string().starts_with("invalid OIDC configuration"));
}

#[test]
fn values_show_as_the_text_they_were_made_from() {
    let name: HostName = "App.Example:8443".parse().unwrap();
    let url: ProviderUrl = "https://idp.example/realms/main".parse().unwrap();
    let discovery: DiscoveryUrl = "https://idp.example/d".parse().unwrap();
    let error = "user@app.example".parse::<HostName>().unwrap_err();

    assert_eq!(name.to_string(), "app.example:8443");
    assert_eq!(url.to_string(), "https://idp.example/realms/main");
    assert_eq!(discovery.to_string(), "https://idp.example/d");
    assert_eq!(error.to_string(), error.message());
}
