//! Several hosts in one application: the host of the request chooses the configuration, and what
//! one host has sealed is of no use on another.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::{convert::Infallible, future::Future, pin::Pin};

use axum_core::{
    body::Body,
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use axum_oidc_auth::{
    BuildError, Claims, Host, HostBuilder, OidcAuth, UnknownHosts,
    builder::{BearerService, LoginService},
    login::Session,
};
use common::{CLIENT_ID, CODE, Idp};
use http::{Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use tower::{Layer, Service};

const A: &str = "127.0.0.1:3001";
const B: &str = "localhost:3001";
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const CLIENT_SECRET: &str = "client-secret-for-tests";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct User {
    sub: String,
}

/// Needs a session on every path but two: `/healthz` and `/open` answer without one.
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
            if matches!(parts.uri.path(), "/healthz" | "/open") {
                return Ok("ok".into_response());
            }
            Ok(
                match Session::<User>::from_request_parts(&mut parts, &()).await {
                    Ok(session) => format!("user:{}", session.claims.sub).into_response(),
                    Err(rejection) => rejection.into_response(),
                },
            )
        })
    }
}

/// Answers with the subject of the validated claims, and passes `/healthz` without any.
#[derive(Clone)]
struct ClaimsApp;

impl Service<Request> for ClaimsApp {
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
            if parts.uri.path() == "/healthz" {
                return Ok("ok".into_response());
            }
            Ok(match Claims::from_request_parts(&mut parts, &()).await {
                Ok(claims) => claims.sub.into_response(),
                Err(rejection) => rejection.into_response(),
            })
        })
    }
}

type Login = LoginService<App, User>;
type Bearer = BearerService<ClaimsApp, Claims>;

// ---- building -------------------------------------------------------------------------------

/// A host with a login and with bearer validation, at the provider `idp`.
fn host(name: &str, idp: &Idp) -> HostBuilder {
    let redirect = format!("http://{name}/auth/callback");
    Host::builder(name)
        .provider(idp.base.as_str())
        .bearer(|b| b.audience(CLIENT_ID))
        .login(|l| {
            l.confidential_client(CLIENT_ID, CLIENT_SECRET)
                .redirect_uri(redirect)
                .session_secret(SECRET)
        })
}

fn two_hosts(a: &Idp, b: &Idp) -> OidcAuth {
    OidcAuth::builder()
        .host(host(A, a))
        .host(host(B, b))
        .unknown_hosts(UnknownHosts::allow_paths(["/healthz"]))
        .build()
        .unwrap()
}

fn login(auth: &OidcAuth) -> Login {
    auth.login_layer::<User>().unwrap().layer(App)
}

fn bearer(auth: &OidcAuth) -> Bearer {
    auth.bearer_layer::<Claims>().unwrap().layer(ClaimsApp)
}

// ---- the browser's side ---------------------------------------------------------------------

/// A request with this `Host` header, if there is one.
fn request(method: Method, host: Option<&str>, uri: &str, cookies: &[&str]) -> Request {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(host) = host {
        request = request.header(header::HOST, host);
    }
    if !cookies.is_empty() {
        request = request.header(header::COOKIE, cookies.join("; "));
    }
    request.body(Body::empty()).unwrap()
}

async fn get(svc: &mut Login, host: Option<&str>, uri: &str, cookies: &[&str]) -> Response {
    svc.call(request(Method::GET, host, uri, cookies))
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

fn cookie_pair(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|c| c.starts_with(&format!("{name}=")))
        .and_then(|c| c.split(';').next().map(str::to_string))
}

fn param(url: &str, key: &str) -> String {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .unwrap()
        .1
        .into_owned()
}

/// Starts a login on `host` at the provider `idp`, and returns the answer of `/auth`.
async fn start(svc: &mut Login, host: &str, idp: &Idp) -> Response {
    let response = get(svc, Some(host), "/auth", &[]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "{host}");
    let target = location(&response);
    let mut state = idp.state.lock().unwrap();
    state.nonce = param(&target, "nonce");
    state.challenge = param(&target, "code_challenge");
    response
}

fn callback_of(start: &Response) -> String {
    format!(
        "/auth/callback?code={CODE}&state={}",
        param(&location(start), "state")
    )
}

/// Logs in on `host`, and returns the session cookie.
async fn log_in(svc: &mut Login, host: &str, idp: &Idp) -> String {
    let started = start(svc, host, idp).await;
    let login_cookie = cookie_pair(&started, "oidc-login").unwrap();
    let done = get(svc, Some(host), &callback_of(&started), &[&login_cookie]).await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER, "{host}");
    cookie_pair(&done, "oidc-session").expect("session cookie")
}

// ---- the choice of the host -----------------------------------------------------------------

#[tokio::test]
async fn every_host_logs_in_at_its_own_provider() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));

    let on_a = start(&mut svc, A, &idp_a).await;
    let on_b = start(&mut svc, B, &idp_b).await;

    assert!(
        location(&on_a).starts_with(&idp_a.base),
        "{}",
        location(&on_a)
    );
    assert!(
        location(&on_b).starts_with(&idp_b.base),
        "{}",
        location(&on_b)
    );
    assert_eq!(
        param(&location(&on_a), "redirect_uri"),
        format!("http://{A}/auth/callback")
    );
    assert_eq!(
        param(&location(&on_b), "redirect_uri"),
        format!("http://{B}/auth/callback")
    );
}

#[tokio::test]
async fn every_host_has_its_own_session() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));

    let cookie_a = log_in(&mut svc, A, &idp_a).await;
    let cookie_b = log_in(&mut svc, B, &idp_b).await;

    for (host, cookie) in [(A, &cookie_a), (B, &cookie_b)] {
        let me = get(&mut svc, Some(host), "/me", &[cookie]).await;
        assert_eq!(text(me).await, "user:user-1", "{host}");
    }
}

#[tokio::test]
async fn the_session_of_one_host_is_no_use_on_another_also_with_the_same_secret() {
    // The same provider, the same client and the same secret: only the host differs.
    let idp = Idp::start();
    let mut svc = login(&two_hosts(&idp, &idp));
    let cookie_a = log_in(&mut svc, A, &idp).await;
    assert_eq!(
        text(get(&mut svc, Some(A), "/me", &[&cookie_a]).await).await,
        "user:user-1"
    );

    let replayed = get(&mut svc, Some(B), "/me", &[&cookie_a]).await;

    assert_eq!(replayed.status(), StatusCode::SEE_OTHER, "no session on B");
    assert!(
        location(&replayed).starts_with("/auth"),
        "{}",
        location(&replayed)
    );
}

#[tokio::test]
async fn the_login_of_one_host_cannot_be_completed_on_another() {
    let idp = Idp::start();
    let mut svc = login(&two_hosts(&idp, &idp));
    let started = start(&mut svc, A, &idp).await;
    let login_cookie = cookie_pair(&started, "oidc-login").unwrap();

    let done = get(&mut svc, Some(B), &callback_of(&started), &[&login_cookie]).await;

    assert_eq!(done.status(), StatusCode::BAD_REQUEST);
    assert!(cookie_pair(&done, "oidc-session").is_none());
    assert!(idp.state.lock().unwrap().token_requests.is_empty());
}

#[tokio::test]
async fn host_names_are_compared_in_lower_case_and_without_the_https_port() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));

    for host in ["LOCALHOST:3001", "Localhost:3001"] {
        let response = get(&mut svc, Some(host), "/auth", &[]).await;
        assert!(location(&response).starts_with(&idp_b.base), "{host}");
    }
    let response = get(&mut svc, Some("127.0.0.1:3001"), "/auth", &[]).await;
    assert!(location(&response).starts_with(&idp_a.base));
}

#[tokio::test]
async fn the_default_port_of_plain_http_may_be_written_out() {
    let idp = Idp::start();
    let other = Idp::start();
    let auth = OidcAuth::builder()
        .host(
            Host::builder("localhost")
                .provider(idp.base.as_str())
                .login(|l| {
                    l.public_client(CLIENT_ID)
                        .redirect_uri("http://localhost/auth/callback")
                        .session_secret(SECRET)
                }),
        )
        .host(host(A, &other))
        .unknown_hosts(UnknownHosts::reject())
        .build()
        .unwrap();
    let mut svc = login(&auth);

    for host in ["localhost", "localhost:80"] {
        let response = get(&mut svc, Some(host), "/auth", &[]).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{host}");
        assert!(location(&response).starts_with(&idp.base), "{host}");
    }
    let other_port = get(&mut svc, Some("localhost:8080"), "/auth", &[]).await;
    assert_eq!(other_port.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_authority_of_an_absolute_uri_wins_over_the_host_header() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));

    let response = get(&mut svc, Some(A), &format!("http://{B}/auth"), &[]).await;

    assert!(
        location(&response).starts_with(&idp_b.base),
        "{}",
        location(&response)
    );
}

#[tokio::test]
async fn a_single_host_serves_every_request_whatever_the_host_says() {
    let idp = Idp::start();
    let auth = OidcAuth::builder().host(host(A, &idp)).build().unwrap();
    let mut svc = login(&auth);

    for host in [Some("evil.example"), Some(B), None] {
        let response = get(&mut svc, host, "/auth", &[]).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{host:?}");
    }
}

// ---- the host that nobody knows -------------------------------------------------------------

#[tokio::test]
async fn an_unknown_host_is_refused_without_a_trace() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));

    for host in [
        Some("evil.example"),
        Some("localhost:4000"),
        Some("localhost"),
        None,
    ] {
        let response = get(&mut svc, host, "/auth", &[]).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{host:?}");
        assert!(
            response.headers().get(header::LOCATION).is_none(),
            "{host:?}"
        );
        assert!(
            response.headers().get(header::SET_COOKIE).is_none(),
            "{host:?}"
        );
        let body = text(response).await;
        assert!(!body.contains("evil"), "the host is not echoed: {body}");
    }
    assert_eq!(idp_a.requests_to("/.well-known/openid-configuration"), 0);
    assert_eq!(idp_b.requests_to("/.well-known/openid-configuration"), 0);
}

#[tokio::test]
async fn a_host_header_that_is_more_than_a_host_is_unknown() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));

    for host in [
        "user@localhost:3001",
        "localhost:3001/path",
        "localhost:3001?x=1",
        "localhost:3001#x",
        "localhost:3001,127.0.0.1:3001",
        "localhost:99999",
        "",
    ] {
        let response = get(&mut svc, Some(host), "/open", &[]).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{host:?}");
    }
}

#[tokio::test]
async fn two_host_headers_are_ambiguous_and_match_no_host() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));
    let mut twice = request(Method::GET, None, "/open", &[]);
    twice.headers_mut().append(header::HOST, A.parse().unwrap());
    twice.headers_mut().append(header::HOST, B.parse().unwrap());

    let response = svc.call(twice).await.unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn only_the_listed_paths_pass_for_an_unknown_host_and_only_for_get_and_head() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));
    let pod = Some("10.1.2.3:8080");

    let probe = get(&mut svc, pod, "/healthz", &[]).await;
    assert_eq!(probe.status(), StatusCode::OK);
    assert_eq!(text(probe).await, "ok");
    let head = svc
        .call(request(Method::HEAD, pod, "/healthz", &[]))
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);

    for refused in [
        get(&mut svc, pod, "/open", &[]).await,
        get(&mut svc, pod, "/healthz/", &[]).await,
        get(&mut svc, pod, "/healthz2", &[]).await,
        svc.call(request(Method::POST, pod, "/healthz", &[]))
            .await
            .unwrap(),
    ] {
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn without_a_list_every_request_for_an_unknown_host_is_refused() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let auth = OidcAuth::builder()
        .host(host(A, &idp_a))
        .host(host(B, &idp_b))
        .unknown_hosts(UnknownHosts::reject())
        .build()
        .unwrap();
    let mut svc = login(&auth);

    let probe = get(&mut svc, Some("10.1.2.3:8080"), "/healthz", &[]).await;

    assert_eq!(probe.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_login_service_is_ready_and_can_be_cloned() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let auth = two_hosts(&idp_a, &idp_b);
    let layer = auth.login_layer::<User>().unwrap();
    assert!(format!("{layer:?}").starts_with("LoginLayer"));
    let mut svc = layer.clone().layer(App);
    std::future::poll_fn(|cx| svc.poll_ready(cx)).await.unwrap();
    let mut copy = svc.clone();

    let response = get(&mut copy, Some(A), "/auth", &[]).await;

    assert!(
        location(&response).starts_with(&idp_a.base),
        "{}",
        location(&response)
    );
}

// ---- the host in a header of a proxy --------------------------------------------------------

fn forwarded(host: &str, forwarded: &[&str]) -> Request {
    let mut request = request(Method::GET, Some(host), "/auth", &[]);
    for value in forwarded {
        request
            .headers_mut()
            .append("x-forwarded-host", value.parse().unwrap());
    }
    request
}

#[tokio::test]
async fn x_forwarded_host_is_not_read_unless_it_is_trusted() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = login(&two_hosts(&idp_a, &idp_b));

    let chosen_by_host = svc.call(forwarded(A, &[B])).await.unwrap();
    assert!(location(&chosen_by_host).starts_with(&idp_a.base));

    let unknown = svc.call(forwarded("evil.example", &[B])).await.unwrap();
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_trusted_x_forwarded_host_chooses_the_host_and_the_host_header_does_not() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let auth = OidcAuth::builder()
        .host(host(A, &idp_a))
        .host(host(B, &idp_b))
        .unknown_hosts(UnknownHosts::reject())
        .trust_forwarded_host()
        .build()
        .unwrap();
    let mut svc = login(&auth);

    let response = svc.call(forwarded("pod.internal", &[B])).await.unwrap();
    assert!(
        location(&response).starts_with(&idp_b.base),
        "{}",
        location(&response)
    );
    // The header of the proxy decides, even if `Host` names another declared host.
    let response = svc.call(forwarded(B, &[A])).await.unwrap();
    assert!(
        location(&response).starts_with(&idp_a.base),
        "{}",
        location(&response)
    );
}

#[tokio::test]
async fn a_trusted_x_forwarded_host_must_be_there_once_and_be_a_single_value() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let auth = OidcAuth::builder()
        .host(host(A, &idp_a))
        .host(host(B, &idp_b))
        .unknown_hosts(UnknownHosts::reject())
        .trust_forwarded_host()
        .build()
        .unwrap();
    let mut svc = login(&auth);

    for (what, values) in [
        ("missing", vec![]),
        ("twice", vec![A, B]),
        ("a list", vec!["localhost:3001, 127.0.0.1:3001"]),
        ("not declared", vec!["evil.example"]),
        ("with credentials", vec!["user@localhost:3001"]),
    ] {
        let response = svc.call(forwarded(B, &values)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
    }
}

// ---- bearer tokens --------------------------------------------------------------------------

async fn call_bearer(svc: &mut Bearer, host: Option<&str>, token: Option<&str>) -> Response {
    let mut request = request(Method::GET, host, "/me", &[]);
    if let Some(token) = token {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
    }
    svc.call(request).await.unwrap()
}

#[tokio::test]
async fn a_token_is_valid_only_at_the_provider_of_the_host() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = bearer(&two_hosts(&idp_a, &idp_b));
    let token_a = idp_a.sign(&idp_a.claims(CLIENT_ID));
    let token_b = idp_b.sign(&idp_b.claims(CLIENT_ID));

    assert_eq!(
        call_bearer(&mut svc, Some(A), Some(&token_a))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        call_bearer(&mut svc, Some(B), Some(&token_b))
            .await
            .status(),
        StatusCode::OK
    );
    // Each token at the other host is refused: another issuer, another keys.
    assert_eq!(
        call_bearer(&mut svc, Some(A), Some(&token_b))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call_bearer(&mut svc, Some(B), Some(&token_a))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn bearer_tokens_do_not_pass_for_an_unknown_host() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = bearer(&two_hosts(&idp_a, &idp_b));
    let token = idp_a.sign(&idp_a.claims(CLIENT_ID));

    let valid_token = call_bearer(&mut svc, Some("evil.example"), Some(&token)).await;
    let no_token = call_bearer(&mut svc, Some("evil.example"), None).await;

    assert_eq!(valid_token.status(), StatusCode::BAD_REQUEST);
    assert_eq!(no_token.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_probe_for_an_unknown_host_passes_the_bearer_layer_without_claims() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let mut svc = bearer(&two_hosts(&idp_a, &idp_b));

    let probe = svc
        .call(request(Method::GET, Some("10.1.2.3:8080"), "/healthz", &[]))
        .await
        .unwrap();
    let other = call_bearer(&mut svc, Some("10.1.2.3:8080"), None).await;

    assert_eq!(probe.status(), StatusCode::OK);
    assert_eq!(other.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_host_without_bearer_settings_is_unknown_to_the_bearer_layer() {
    let (idp_a, idp_b) = (Idp::start(), Idp::start());
    let login_only = Host::builder(B).provider(idp_b.base.as_str()).login(|l| {
        l.public_client(CLIENT_ID)
            .redirect_uri(format!("http://{B}/auth/callback"))
            .session_secret(SECRET)
    });
    let auth = OidcAuth::builder()
        .host(host(A, &idp_a))
        .host(login_only)
        .unknown_hosts(UnknownHosts::reject())
        .build()
        .unwrap();
    let mut svc = bearer(&auth);
    let token = idp_a.sign(&idp_a.claims(CLIENT_ID));

    assert_eq!(
        call_bearer(&mut svc, Some(A), Some(&token)).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        call_bearer(&mut svc, Some(B), Some(&token)).await.status(),
        StatusCode::BAD_REQUEST
    );
}

// ---- what build() refuses -------------------------------------------------------------------

fn problems(error: &BuildError) -> Vec<(Option<String>, String)> {
    error
        .problems()
        .iter()
        .map(|p| (p.host().map(str::to_string), p.field().to_string()))
        .collect()
}

#[test]
fn the_paths_of_unknown_hosts_must_be_paths() {
    let idp = Idp::start();
    for path in ["healthz", "/health?x=1", "/a#b", "/a b", ""] {
        let error = OidcAuth::builder()
            .host(host(A, &idp))
            .host(host(B, &idp))
            .unknown_hosts(UnknownHosts::allow_paths([path]))
            .build()
            .unwrap_err();

        assert_eq!(
            problems(&error),
            [(None, "unknown_hosts".to_string())],
            "{path:?}"
        );
    }
}

#[test]
fn two_hosts_cannot_answer_to_the_same_name() {
    let idp = Idp::start();
    let plain = Host::builder("localhost")
        .provider(idp.base.as_str())
        .login(|l| {
            l.public_client(CLIENT_ID)
                .redirect_uri("http://localhost/auth/callback")
                .session_secret(SECRET)
        });
    // On plain HTTP, `localhost` also answers to `localhost:80`.
    let with_port = Host::builder("localhost:80")
        .provider(idp.base.as_str())
        .bearer(|b| b.audience(CLIENT_ID));

    let error = OidcAuth::builder()
        .host(plain)
        .host(with_port)
        .unknown_hosts(UnknownHosts::reject())
        .build()
        .unwrap_err();

    // The second host is the one that collides.
    assert_eq!(
        problems(&error),
        [(Some("localhost:80".to_string()), "name".to_string())]
    );
}

#[test]
fn a_decision_about_unknown_hosts_is_accepted_with_one_host_and_not_used() {
    let idp = Idp::start();

    let auth = OidcAuth::builder()
        .host(host(A, &idp))
        .unknown_hosts(UnknownHosts::reject())
        .trust_forwarded_host()
        .build();

    assert!(auth.is_ok());
}
