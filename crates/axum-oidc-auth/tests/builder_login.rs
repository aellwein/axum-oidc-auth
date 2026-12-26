//! The browser login that the builder makes, and what `build()` refuses, against a mock provider.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::{convert::Infallible, future::Future, pin::Pin, time::Duration};

use axum_core::{
    body::Body,
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use axum_oidc_auth::{
    BuildError, Claims, Host, HostBuilder, OidcAuth,
    builder::{ClientSecret, LoginBuilder, LoginService, SessionSecret},
    login::{ClientAuth, Session},
};
use common::{CLIENT_ID, CODE, Idp};
use http::{Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use tower::{Layer, Service};

const HOST: &str = "127.0.0.1:3000";
const REDIRECT: &str = "http://127.0.0.1:3000/auth/callback";
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const CLIENT_SECRET: &str = "client-secret-for-tests";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct User {
    sub: String,
    email: Option<String>,
}

/// A handler that needs a session and reports who it is.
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
            if parts.uri.path() == "/open" {
                return Ok("open".into_response());
            }
            Ok(
                match Session::<User>::from_request_parts(&mut parts, &()).await {
                    Ok(session) => format!(
                        "{} {}",
                        session.claims.sub,
                        session.claims.email.unwrap_or_default()
                    )
                    .into_response(),
                    Err(rejection) => rejection.into_response(),
                },
            )
        })
    }
}

type Svc = LoginService<App, User>;

// ---- building ------------------------------------------------------------------------------

/// The settings every test starts from: a confidential client on the test host.
fn good(login: LoginBuilder) -> LoginBuilder {
    login
        .confidential_client(CLIENT_ID, CLIENT_SECRET)
        .redirect_uri(REDIRECT)
        .session_secret(SECRET)
}

fn host_with(idp: &Idp, login: impl FnOnce(LoginBuilder) -> LoginBuilder) -> HostBuilder {
    Host::builder(HOST).provider(idp.base.as_str()).login(login)
}

fn auth(host: HostBuilder) -> OidcAuth {
    OidcAuth::builder().host(host).build().unwrap()
}

fn service(auth: &OidcAuth) -> Svc {
    auth.login_layer::<User>().unwrap().layer(App)
}

/// A service with the standard settings and one change.
fn service_with(idp: &Idp, login: impl FnOnce(LoginBuilder) -> LoginBuilder) -> Svc {
    service(&auth(host_with(idp, |l| login(good(l)))))
}

/// The problems of a refused configuration, as `host, field` pairs.
fn problems(error: &BuildError) -> Vec<(Option<String>, String)> {
    error
        .problems()
        .iter()
        .map(|p| (p.host().map(str::to_string), p.field().to_string()))
        .collect()
}

fn field(field: &str) -> (Option<String>, String) {
    (Some(HOST.to_string()), field.to_string())
}

/// What `build()` says about the standard settings with one change.
fn refused(login: impl FnOnce(LoginBuilder) -> LoginBuilder) -> BuildError {
    let host = Host::builder(HOST)
        .provider("https://idp.example")
        .login(|l| login(good(l)));
    OidcAuth::builder().host(host).build().unwrap_err()
}

// ---- the browser's side --------------------------------------------------------------------

async fn get(svc: &mut Svc, uri: &str, cookies: &[&str]) -> Response {
    let mut request = Request::builder().method(Method::GET).uri(uri);
    if !cookies.is_empty() {
        request = request.header(header::COOKIE, cookies.join("; "));
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn location(response: &Response) -> String {
    response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string()
}

fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

/// The `name=value` part of the `Set-Cookie` header for `name`, if the response sets it.
fn cookie_pair(response: &Response, name: &str) -> Option<String> {
    set_cookies(response)
        .into_iter()
        .find(|c| c.starts_with(&format!("{name}=")))
        .and_then(|c| c.split(';').next().map(str::to_string))
}

fn param(url: &str, key: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// Starts a login, tells the provider what the browser asked for, and completes it. Returns the
/// response of the callback and the address that the browser was sent to.
async fn log_in(svc: &mut Svc, idp: &Idp) -> (Response, String) {
    let start = get(svc, "/auth?return_to=/me", &[]).await;
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    let target = location(&start);
    {
        let mut state = idp.state.lock().unwrap();
        state.nonce = param(&target, "nonce").unwrap();
        state.challenge = param(&target, "code_challenge").unwrap();
    }
    let login = cookie_pair(&start, "oidc-login").expect("login cookie");
    let callback = format!(
        "/auth/callback?code={CODE}&state={}",
        param(&target, "state").unwrap()
    );
    (get(svc, &callback, &[&login]).await, target)
}

fn token_requests(idp: &Idp) -> Vec<String> {
    idp.state.lock().unwrap().token_requests.clone()
}

// ---- the login ------------------------------------------------------------------------------

#[tokio::test]
async fn a_login_through_the_builder_creates_a_session() {
    let idp = Idp::start();
    let mut svc = service_with(&idp, |l| l);

    let (response, _) = log_in(&mut svc, &idp).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/me");
    let session = cookie_pair(&response, "oidc-session").expect("session cookie");
    let me = get(&mut svc, "/me", &[&session]).await;
    assert_eq!(text(me).await, "user-1 user@example.com");
}

#[tokio::test]
async fn a_confidential_client_authenticates_with_basic_unless_the_form_is_chosen() {
    let idp = Idp::start();
    let mut basic = service_with(&idp, |l| l);
    log_in(&mut basic, &idp).await;
    let request = token_requests(&idp)[0].to_ascii_lowercase();
    assert!(request.contains("authorization: basic"), "{request}");
    assert!(!request.contains("client_secret="), "{request}");

    let idp = Idp::start();
    let mut form = service_with(&idp, |l| l.client_auth(ClientAuth::Post));
    log_in(&mut form, &idp).await;
    let request = token_requests(&idp)[0].to_ascii_lowercase();
    assert!(!request.contains("authorization: basic"), "{request}");
    assert!(
        request.contains(&format!("client_secret={CLIENT_SECRET}")),
        "{request}"
    );
}

#[tokio::test]
async fn a_public_client_sends_only_its_id() {
    let idp = Idp::start();
    let host = host_with(&idp, |l| {
        l.public_client(CLIENT_ID)
            .redirect_uri(REDIRECT)
            .session_secret(SECRET)
    });
    let mut svc = service(&auth(host));

    log_in(&mut svc, &idp).await;

    let request = token_requests(&idp)[0].to_ascii_lowercase();
    assert!(!request.contains("authorization:"), "{request}");
    assert!(!request.contains("client_secret"), "{request}");
    assert!(
        request.contains(&format!("client_id={CLIENT_ID}")),
        "{request}"
    );
}

#[tokio::test]
async fn scopes_and_parameters_reach_the_authorization_request() {
    let idp = Idp::start();
    let mut svc = service_with(&idp, |l| {
        l.scopes(["profile", "groups"])
            .authorization_param("access_type", "offline")
            .authorization_param("prompt", "consent")
            .authorization_param("prompt", "login")
    });

    let (_, target) = log_in(&mut svc, &idp).await;

    assert_eq!(
        param(&target, "scope").unwrap(),
        "openid profile groups",
        "openid is always requested"
    );
    assert_eq!(param(&target, "access_type").unwrap(), "offline");
    assert_eq!(
        param(&target, "prompt").unwrap(),
        "login",
        "the last value wins"
    );
}

#[tokio::test]
async fn the_provider_settings_of_the_host_reach_the_login() {
    let idp = Idp::start();
    // The provider URL leads nowhere. The login works only if it uses the discovery URL, and the
    // issuer of the discovery document does not match the provider URL, so it also needs the
    // explicit issuer.
    let host = Host::builder(HOST)
        .provider("http://127.0.0.1:1")
        .discovery_url(format!("{}/.well-known/openid-configuration", idp.base))
        .expected_issuer(idp.base.as_str())
        .login(good);
    let mut svc = service(&auth(host));

    let (response, _) = log_in(&mut svc, &idp).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(cookie_pair(&response, "oidc-session").is_some());
}

#[tokio::test]
async fn the_cache_lifetimes_of_the_host_reach_the_login() {
    let discoveries = |config_cache_ttl: Option<Duration>| async move {
        let idp = Idp::start();
        let mut host = host_with(&idp, good);
        if let Some(ttl) = config_cache_ttl {
            host = host.config_cache_ttl(ttl);
        }
        let mut svc = service(&auth(host));
        log_in(&mut svc, &idp).await;
        idp.requests_to("/.well-known/openid-configuration")
    };

    assert_eq!(discoveries(None).await, 1);
    assert!(discoveries(Some(Duration::ZERO)).await > 1);
}

#[tokio::test]
async fn the_routes_can_be_moved() {
    let idp = Idp::start();
    let mut svc = service_with(&idp, |l| l.login_path("/signin").logout_path("/signout"));

    let start = get(&mut svc, "/signin", &[]).await;
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    assert!(
        location(&start).starts_with(&idp.base),
        "{}",
        location(&start)
    );

    // The logout sends the browser to the end of the provider's session, even without a session.
    let out = get(&mut svc, "/signout", &[]).await;
    assert_eq!(out.status(), StatusCode::SEE_OTHER);
    assert!(
        location(&out).starts_with(&format!("{}/logout", idp.base)),
        "{}",
        location(&out)
    );
}

#[tokio::test]
async fn the_logout_lands_where_it_was_told_and_can_leave_out_the_id_token_hint() {
    let idp = Idp::start();
    let mut svc = service_with(&idp, |l| {
        l.post_logout_redirect("/bye").store_id_token_hint(false)
    });
    let (response, _) = log_in(&mut svc, &idp).await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let out = get(&mut svc, "/auth/logout", &[&session]).await;

    let target = location(&out);
    assert_eq!(
        param(&target, "post_logout_redirect_uri").unwrap(),
        "http://127.0.0.1:3000/bye"
    );
    assert_eq!(param(&target, "id_token_hint"), None);
}

#[tokio::test]
async fn login_can_be_required_and_cookies_can_be_marked_secure() {
    let idp = Idp::start();
    let mut optional = service_with(&idp, |l| l);
    let open = get(&mut optional, "/open", &[]).await;
    assert_eq!(
        open.status(),
        StatusCode::OK,
        "a route without a session need is open"
    );

    let mut svc = service_with(&idp, |l| l.require_login(true).secure_cookies(true));
    let response = get(&mut svc, "/open", &[]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/auth?return_to=%2Fopen");
    let start = get(&mut svc, &location(&response), &[]).await;
    assert!(
        location(&start).starts_with(&idp.base),
        "{}",
        location(&start)
    );
    let cookie = set_cookies(&start).pop().unwrap();
    assert!(cookie.contains("; Secure"), "{cookie}");
    assert!(cookie.starts_with("__Host-oidc-login="), "{cookie}");
}

#[tokio::test]
async fn the_userinfo_endpoint_is_asked_when_it_is_switched_on() {
    let idp = Idp::start();
    let mut svc = service_with(&idp, |l| l.userinfo(true));

    let (response, _) = log_in(&mut svc, &idp).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(idp.state.lock().unwrap().userinfos.len(), 1);

    let idp = Idp::start();
    let mut svc = service_with(&idp, |l| l);
    log_in(&mut svc, &idp).await;
    assert!(idp.state.lock().unwrap().userinfos.is_empty());
}

#[tokio::test]
async fn the_session_of_the_cookie_lasts_as_long_as_it_was_told() {
    let idp = Idp::start();
    let max_age = |response: &Response| {
        set_cookies(response)
            .into_iter()
            .find(|c| c.starts_with("oidc-session="))
            .and_then(|c| c.split("Max-Age=").nth(1).map(str::to_string))
            .map(|v| v.split(';').next().unwrap().to_string())
            .unwrap()
    };

    let mut default = service_with(&idp, |l| l);
    assert_eq!(max_age(&log_in(&mut default, &idp).await.0), "1800");
    let mut short = service_with(&idp, |l| l.session(|s| s.max_age(Duration::from_secs(120))));
    assert_eq!(max_age(&log_in(&mut short, &idp).await.0), "120");
}

// ---- both layers, and one of them ---------------------------------------------------------

#[tokio::test]
async fn a_host_can_have_bearer_and_login_and_the_layers_share_the_cache() {
    let idp = Idp::start();
    let host = Host::builder(HOST)
        .provider(idp.base.as_str())
        .bearer(|b| b.audience(CLIENT_ID))
        .login(good);
    let auth = auth(host);
    let mut login = service(&auth);
    let bearer = auth.bearer_layer::<Claims>().unwrap();
    let mut api = bearer.layer(tower::service_fn(|_: Request| async {
        Ok::<_, Infallible>(StatusCode::OK.into_response())
    }));

    log_in(&mut login, &idp).await;
    let token = idp.sign(&idp.claims(CLIENT_ID));
    let request = Request::builder()
        .uri("/")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = api.call(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(idp.requests_to("/.well-known/openid-configuration"), 1);
}

#[test]
fn a_layer_that_no_host_has_settings_for_is_an_error() {
    let login_only = auth(
        Host::builder(HOST)
            .provider("https://idp.example")
            .login(good),
    );
    let error = login_only.bearer_layer::<Claims>().unwrap_err();
    assert_eq!(problems(&error), [(None, "bearer".to_string())]);

    let bearer_only = auth(
        Host::builder("api.example")
            .provider("https://idp.example")
            .bearer(|b| b.audience("api")),
    );
    let Err(error) = bearer_only.login_layer::<User>() else {
        panic!("a host without login settings made a login layer");
    };
    assert_eq!(problems(&error), [(None, "login".to_string())]);
}

// ---- what build() refuses ------------------------------------------------------------------

#[test]
fn every_missing_login_setting_is_reported() {
    let host = Host::builder(HOST)
        .provider("https://idp.example")
        .login(|l| l);

    let error = OidcAuth::builder().host(host).build().unwrap_err();

    assert_eq!(
        problems(&error),
        [
            field("login.client"),
            field("login.redirect_uri"),
            field("login.session_secret")
        ]
    );
}

#[test]
fn a_host_that_is_not_the_one_of_the_redirect_uri_is_refused() {
    for uri in [
        "http://localhost:3000/auth/callback",
        "http://127.0.0.1:3001/auth/callback",
    ] {
        let error = refused(|l| l.redirect_uri(uri));
        assert_eq!(problems(&error), [field("login.redirect_uri")], "{uri}");
        assert!(error.to_string().contains("where it started"), "{error}");
    }
}

#[test]
fn a_default_port_in_the_redirect_uri_is_the_same_host() {
    let host = Host::builder("app.example")
        .provider("https://idp.example")
        .login(|l| {
            l.public_client(CLIENT_ID)
                .redirect_uri("https://app.example:443/auth/callback")
                .session_secret(SECRET)
        });

    assert!(OidcAuth::builder().host(host).build().is_ok());
}

#[test]
fn values_that_are_not_valid_do_not_stop_the_chain() {
    let error = refused(|l| {
        l.redirect_uri("http://app.example/auth/callback")
            .session_secret("too short")
            .confidential_client("", "")
    });

    let fields: Vec<String> = problems(&error).into_iter().map(|(_, f)| f).collect();
    assert!(
        fields.contains(&"login.redirect_uri".to_string()),
        "{fields:?}"
    );
    assert!(
        fields.contains(&"login.session_secret".to_string()),
        "{fields:?}"
    );
    assert!(fields.contains(&"login.client".to_string()), "{fields:?}");
    assert!(error.to_string().contains("at least 32 bytes"), "{error}");
}

#[test]
fn a_value_that_is_not_valid_is_reported_once_and_not_as_missing() {
    let host = Host::builder(HOST)
        .provider("https://idp.example")
        .login(|l| {
            l.public_client("")
                .redirect_uri("not a url")
                .session_secret("short")
        });

    let error = OidcAuth::builder().host(host).build().unwrap_err();

    assert_eq!(
        problems(&error),
        [
            field("login.client"),
            field("login.redirect_uri"),
            field("login.session_secret")
        ]
    );
    assert!(!error.to_string().contains("required"), "{error}");
}

#[test]
fn a_confidential_client_needs_an_id_and_a_secret() {
    let no_secret = refused(|l| l.confidential_client(CLIENT_ID, ""));
    let no_id = refused(|l| l.confidential_client("", CLIENT_SECRET));
    let neither = refused(|l| l.confidential_client("", ""));

    assert_eq!(problems(&no_secret), [field("login.client")]);
    assert_eq!(problems(&no_id), [field("login.client")]);
    assert_eq!(
        problems(&neither),
        [field("login.client"), field("login.client")]
    );
}

#[test]
fn a_host_without_a_provider_is_refused_whatever_its_login_says() {
    let error = OidcAuth::builder()
        .host(Host::builder(HOST).login(good))
        .build()
        .unwrap_err();

    assert_eq!(problems(&error), [field("provider")]);
}

#[test]
fn a_client_secret_can_be_made_from_a_string() {
    assert!(ClientSecret::try_from(CLIENT_SECRET.to_string()).is_ok());
    assert!(ClientSecret::try_from(String::new()).is_err());
    assert!(ClientSecret::try_from(CLIENT_SECRET).is_ok());
}

#[test]
fn contradicting_clients_are_an_error() {
    let error = refused(|l| l.public_client("other"));

    assert_eq!(problems(&error), [field("login.client")]);
}

#[test]
fn a_public_client_has_nothing_to_authenticate_with() {
    let host = Host::builder(HOST)
        .provider("https://idp.example")
        .login(|l| {
            l.public_client(CLIENT_ID)
                .client_auth(ClientAuth::Post)
                .redirect_uri(REDIRECT)
                .session_secret(SECRET)
        });

    let error = OidcAuth::builder().host(host).build().unwrap_err();

    assert_eq!(problems(&error), [field("login.client_auth")]);
}

#[test]
fn what_the_flow_sets_itself_cannot_be_added_as_a_parameter() {
    for name in [
        "state",
        "nonce",
        "redirect_uri",
        "scope",
        "code_challenge",
        "",
    ] {
        let error = refused(|l| l.authorization_param(name, "x"));
        assert_eq!(
            problems(&error),
            [field("login.authorization_param")],
            "{name:?}"
        );
    }
}

#[test]
fn a_scope_with_whitespace_is_refused() {
    for scopes in [["a b"], [""]] {
        let error = refused(|l| l.scopes(scopes));
        assert_eq!(problems(&error), [field("login.scopes")], "{scopes:?}");
    }
}

#[test]
fn routes_must_be_paths_and_must_not_share_a_path() {
    for (what, error) in [
        (
            "login path without a slash",
            refused(|l| l.login_path("signin")),
        ),
        (
            "logout path with a query",
            refused(|l| l.logout_path("/out?x=1")),
        ),
        (
            "logout path with whitespace",
            refused(|l| l.logout_path("/o ut")),
        ),
        (
            "login = logout",
            refused(|l| l.login_path("/same").logout_path("/same")),
        ),
        (
            "login = callback",
            refused(|l| l.login_path("/auth/callback")),
        ),
        (
            "logout = callback",
            refused(|l| l.logout_path("/auth/callback")),
        ),
    ] {
        assert!(!error.problems().is_empty(), "{what}");
        let fields: Vec<&str> = error.problems().iter().map(|p| p.field()).collect();
        assert!(
            fields.iter().all(|f| f.starts_with("login.")),
            "{what}: {fields:?}"
        );
    }
    let collision = refused(|l| l.login_path("/auth/callback"));
    assert_eq!(problems(&collision), [field("login.paths")]);
}

#[test]
fn the_landing_after_the_logout_is_a_path_or_an_https_url() {
    for target in [
        "/",
        "/bye",
        "https://app.example/bye",
        "http://localhost:3000/bye",
    ] {
        let host = Host::builder(HOST)
            .provider("https://idp.example")
            .login(|l| good(l).post_logout_redirect(target));
        assert!(OidcAuth::builder().host(host).build().is_ok(), "{target}");
    }
    for target in [
        "bye",
        "//evil.example/",
        "http://evil.example/",
        "javascript:alert(1)",
    ] {
        let error = refused(|l| l.post_logout_redirect(target));
        assert_eq!(
            problems(&error),
            [field("login.post_logout_redirect")],
            "{target}"
        );
    }
}

#[test]
fn a_session_that_lasts_no_time_is_refused() {
    let error = refused(|l| l.session(|s| s.max_age(Duration::ZERO)));

    assert_eq!(problems(&error), [field("login.session.max_age")]);
}

// ---- the secrets stay secret ---------------------------------------------------------------

#[test]
fn the_secrets_do_not_show_in_debug_output() {
    // The messages are fixed texts: a test that guards secrets must not print them when it fails.
    let idp = Idp::start();
    let builder = OidcAuth::builder().host(host_with(&idp, good));
    let values = [
        format!("{:?}", CLIENT_SECRET.parse::<ClientSecret>().unwrap()),
        format!("{:?}", SECRET.parse::<SessionSecret>().unwrap()),
    ];
    let secrets = [CLIENT_SECRET, SECRET];

    let leaks = |shown: &str| secrets.iter().any(|secret| shown.contains(secret));
    assert!(
        !leaks(&format!("{builder:?}")),
        "the Debug output of the builder shows a secret"
    );
    assert!(
        !leaks(&format!("{:?}", builder.build().unwrap())),
        "the Debug output of the configuration shows a secret"
    );
    for shown in &values {
        assert!(!leaks(shown), "the Debug output of a secret value shows it");
        assert!(
            shown.contains("***"),
            "the Debug output of a secret value is not redacted"
        );
    }
}

#[test]
fn a_secret_value_has_to_be_long_and_not_empty_enough() {
    assert!("".parse::<ClientSecret>().is_err());
    assert!("x".parse::<ClientSecret>().is_ok());
    assert!("short".parse::<SessionSecret>().is_err());
    assert!(SECRET.parse::<SessionSecret>().is_ok());
    assert!(SessionSecret::try_from(SECRET.as_bytes()).is_ok());
    assert!(SessionSecret::try_from(SECRET.as_bytes().to_vec()).is_ok());
    assert!(SessionSecret::try_from(SECRET.to_string()).is_ok());
    assert!(SessionSecret::try_from(&b"short"[..]).is_err());
}

// ---- the strict logout -----------------------------------------------------------------------

async fn logout(
    svc: &mut Svc,
    method: Method,
    headers: &[(&str, &str)],
    session: &str,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri("/auth/logout")
        .header(header::COOKIE, session);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// A service with the strict logout, and the cookie of somebody who is logged in.
async fn strict_and_logged_in(idp: &Idp) -> (Svc, String) {
    let mut svc = service_with(idp, |l| l.strict_logout(true));
    let (response, _) = log_in(&mut svc, idp).await;
    let session = cookie_pair(&response, "oidc-session").unwrap();
    (svc, session)
}

#[tokio::test]
async fn a_strict_logout_takes_only_post() {
    let idp = Idp::start();
    let (mut svc, session) = strict_and_logged_in(&idp).await;

    for method in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
        let response = logout(&mut svc, method.clone(), &[], &session).await;
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
        assert_eq!(response.headers()[header::ALLOW], "POST", "{method}");
        assert_eq!(set_cookies(&response), Vec::<String>::new(), "{method}");
    }
}

#[tokio::test]
async fn a_strict_logout_refuses_a_post_of_another_origin() {
    let idp = Idp::start();
    let (mut svc, session) = strict_and_logged_in(&idp).await;
    let own = "http://127.0.0.1:3000";

    for headers in [
        &[("sec-fetch-site", "cross-site")][..],
        &[("sec-fetch-site", "same-site")],
        &[("sec-fetch-site", "cross-site"), ("origin", own)],
        &[
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-site", "cross-site"),
        ],
        &[("origin", "https://evil.example")],
        &[("origin", "null")],
        // Another scheme or port is another origin.
        &[("origin", "https://127.0.0.1:3000")],
        &[("origin", "http://127.0.0.1:3001")],
        &[("origin", own), ("origin", "https://evil.example")],
    ] {
        let response = logout(&mut svc, Method::POST, headers, &session).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{headers:?}");
        assert_eq!(set_cookies(&response), Vec::<String>::new(), "{headers:?}");
    }
}

#[tokio::test]
async fn a_strict_logout_takes_a_post_of_this_origin() {
    let idp = Idp::start();
    let (mut svc, session) = strict_and_logged_in(&idp).await;

    for headers in [
        &[("sec-fetch-site", "same-origin")][..],
        &[("sec-fetch-site", "none")],
        // A referrer policy can blank the origin of a request of this site.
        &[("sec-fetch-site", "same-origin"), ("origin", "null")],
        &[("origin", "http://127.0.0.1:3000")],
        &[],
    ] {
        let response = logout(&mut svc, Method::POST, headers, &session).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{headers:?}");
        assert!(
            set_cookies(&response)
                .iter()
                .any(|c| c.starts_with("oidc-session=;")),
            "{headers:?}"
        );
    }
}

#[tokio::test]
async fn without_the_strict_logout_another_site_can_still_log_out() {
    let idp = Idp::start();
    let mut svc = service_with(&idp, |l| l.strict_logout(false));
    let cross = [("sec-fetch-site", "cross-site")];

    for method in [Method::GET, Method::POST] {
        let response = logout(&mut svc, method, &cross, "").await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }
}
