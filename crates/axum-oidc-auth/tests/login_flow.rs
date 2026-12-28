//! The login flow from the first redirect to the session, against a mock provider.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;
#[path = "common/setup.rs"]
mod setup;

use std::{convert::Infallible, future::Future, pin::Pin};

use axum_core::{
    body::Body,
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use axum_oidc_auth::{
    Host, OidcAuth,
    builder::LoginService,
    login::{ClientAuth, OptionalSession, Session},
};
use common::{CLIENT_ID, CODE, Idp};
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use setup::Setup;
use tower::{Layer, Service};

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const CLIENT_SECRET: &str = "client-secret-for-tests";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct User {
    sub: String,
    email: Option<String>,
}

// ---- the application under test ----------------------------------------------------------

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
                let optional = OptionalSession::<User>::from_request_parts(&mut parts, &())
                    .await
                    .unwrap();
                let who = optional.0.map_or("anonymous".to_string(), |s| s.claims.sub);
                return Ok(who.into_response());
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

fn config(idp: &Idp) -> Setup {
    config_for(&idp.base)
}

fn config_for(provider_url: &str) -> Setup {
    Setup::new(provider_url, "http://127.0.0.1:3000/auth/callback", SECRET)
        .with_client_secret(CLIENT_SECRET)
}

fn service(config: Setup) -> Svc {
    config.layer::<User>().layer(App)
}

async fn send(svc: &mut Svc, method: Method, uri: &str, cookies: &[&str]) -> Response {
    let mut request = Request::builder().method(method).uri(uri);
    if !cookies.is_empty() {
        request = request.header(header::COOKIE, cookies.join("; "));
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn get(svc: &mut Svc, uri: &str, cookies: &[&str]) -> Response {
    send(svc, Method::GET, uri, cookies).await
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
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .map(|cookie| cookie.split(';').next().unwrap().to_string())
}

fn query_of(url: &str) -> Vec<(String, String)> {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn param(pairs: &[(String, String)], key: &str) -> String {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .unwrap_or_else(|| panic!("missing {key}"))
        .1
        .clone()
}

/// Starts a login, and tells the provider what the browser asked it for. Returns the login
/// cookie and the state.
async fn begin_login(svc: &mut Svc, idp: &Idp, uri: &str) -> (String, String) {
    let response = get(svc, uri, &[]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let pairs = query_of(&location(&response));
    {
        let mut state = idp.state.lock().unwrap();
        state.nonce = param(&pairs, "nonce");
        state.challenge = param(&pairs, "code_challenge");
    }
    (
        cookie_pair(&response, "oidc-login").expect("login cookie"),
        param(&pairs, "state"),
    )
}

async fn log_in(svc: &mut Svc, idp: &Idp, return_to: &str) -> (Response, String) {
    let (login_cookie, state) =
        begin_login(svc, idp, &format!("/auth?return_to={return_to}")).await;
    let callback = format!("/auth/callback?code={CODE}&state={state}");
    (get(svc, &callback, &[&login_cookie]).await, login_cookie)
}

// ---- tests ---------------------------------------------------------------------------------

#[tokio::test]
async fn the_login_redirects_to_the_provider_with_pkce_state_and_nonce() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));

    let response = get(&mut svc, "/auth?return_to=/docs", &[]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let target = location(&response);
    assert!(
        target.starts_with(&format!("{}/authorize?", idp.base)),
        "{target}"
    );
    let pairs = query_of(&target);
    assert_eq!(param(&pairs, "response_type"), "code");
    assert_eq!(param(&pairs, "client_id"), CLIENT_ID);
    assert_eq!(
        param(&pairs, "redirect_uri"),
        "http://127.0.0.1:3000/auth/callback"
    );
    assert_eq!(param(&pairs, "scope"), "openid profile email");
    assert_eq!(param(&pairs, "code_challenge_method"), "S256");
    assert_eq!(param(&pairs, "code_challenge").len(), 43);
    assert!(param(&pairs, "state").len() >= 43);
    assert!(param(&pairs, "nonce").len() >= 43);

    let cookie = set_cookies(&response).pop().unwrap();
    assert!(cookie.starts_with("oidc-login="), "{cookie}");
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    assert!(!cookie.contains("Secure"), "plain http on loopback");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn extra_authorization_parameters_go_to_the_provider() {
    let idp = Idp::start();
    let mut svc = service(
        config(&idp)
            .with_authorization_param("access_type", "offline")
            .with_authorization_param("prompt", "consent")
            .with_authorization_param("login_hint", "ann smith@example.com"),
    );

    let response = get(&mut svc, "/auth", &[]).await;

    let pairs = query_of(&location(&response));
    assert_eq!(param(&pairs, "access_type"), "offline");
    assert_eq!(param(&pairs, "prompt"), "consent");
    assert_eq!(param(&pairs, "login_hint"), "ann smith@example.com");
    assert_eq!(param(&pairs, "scope"), "openid profile email");
}

#[tokio::test]
async fn every_login_uses_fresh_secrets() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let first = query_of(&location(&get(&mut svc, "/auth", &[]).await));
    let second = query_of(&location(&get(&mut svc, "/auth", &[]).await));
    for key in ["state", "nonce", "code_challenge"] {
        assert_ne!(param(&first, key), param(&second, key), "{key}");
    }
}

#[tokio::test]
async fn a_completed_login_creates_a_session_and_returns_to_the_target() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));

    let (response, _) = log_in(&mut svc, &idp, "/docs%3Fpage%3D2").await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/docs?page=2");
    let cookies = set_cookies(&response);
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("oidc-login=;") && c.contains("Max-Age=0")),
        "the login state is used up: {cookies:?}"
    );
    let session = cookie_pair(&response, "oidc-session").expect("session cookie");
    let attributes = set_cookies(&response)
        .into_iter()
        .find(|c| c.starts_with("oidc-session="))
        .unwrap();
    assert!(attributes.contains("HttpOnly") && attributes.contains("SameSite=Lax"));
    assert!(attributes.contains("Max-Age=1800"), "{attributes}");
    assert!(
        !session.contains("user@example.com"),
        "the cookie is encrypted"
    );

    let me = get(&mut svc, "/me", &[&session]).await;
    assert_eq!(me.status(), StatusCode::OK);
    assert_eq!(text(me).await, "user-1 user@example.com");
}

#[tokio::test]
async fn the_code_is_exchanged_with_pkce_and_client_authentication() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let requests = idp.state.lock().unwrap().token_requests.clone();
    assert_eq!(requests.len(), 1);
    let request = requests[0].to_ascii_lowercase();
    assert!(request.contains("authorization: basic"), "{request}");
    assert!(request.contains("code_verifier="));
    assert!(request.contains("redirect_uri=http%3a%2f%2f127.0.0.1%3a3000%2fauth%2fcallback"));
    assert!(
        !request.contains("client_secret"),
        "basic auth keeps it out of the body"
    );
}

#[tokio::test]
async fn client_secret_post_sends_the_credentials_in_the_body() {
    let idp = Idp::start();
    let mut svc = service(config(&idp).with_client_auth(ClientAuth::Post));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let request = idp.state.lock().unwrap().token_requests[0].to_ascii_lowercase();
    assert!(!request.contains("authorization:"), "{request}");
    assert!(request.contains("client_id=notes"));
    assert!(request.contains("client_secret=client-secret-for-tests"));
}

#[tokio::test]
async fn a_public_client_sends_only_its_id() {
    let idp = Idp::start();
    let public = Setup::new(&idp.base, "http://127.0.0.1:3000/auth/callback", SECRET);
    let mut svc = service(public);
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let request = idp.state.lock().unwrap().token_requests[0].to_ascii_lowercase();
    assert!(!request.contains("authorization:"));
    assert!(request.contains("client_id=notes"));
}

#[tokio::test]
async fn a_return_target_on_another_site_is_ignored() {
    let idp = Idp::start();
    for target in [
        "//evil.example",
        "https%3A%2F%2Fevil.example%2F",
        "/%5Cevil.example",
    ] {
        let mut svc = service(config(&idp));
        let (response, _) = log_in(&mut svc, &idp, target).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{target}");
        assert_eq!(location(&response), "/", "{target}");
    }
}

#[tokio::test]
async fn a_callback_with_the_wrong_state_is_refused() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, _) = begin_login(&mut svc, &idp, "/auth").await;

    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state=forged"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(cookie_pair(&response, "oidc-session").is_none());
    assert!(
        idp.state.lock().unwrap().token_requests.is_empty(),
        "no code is exchanged"
    );
}

#[tokio::test]
async fn a_callback_without_the_login_cookie_is_refused() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (_, state) = begin_login(&mut svc, &idp, "/auth").await;

    // The response arrives in another browser than the one that started the login.
    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state={state}"),
        &[],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(idp.state.lock().unwrap().token_requests.is_empty());
}

#[tokio::test]
async fn a_login_cookie_of_another_deployment_is_refused() {
    let idp = Idp::start();
    let mut other = service(Setup::new(
        &idp.base,
        "http://127.0.0.1:3000/auth/callback",
        "another-secret-another-secret-12",
    ));
    let (foreign_cookie, state) = begin_login(&mut other, &idp, "/auth").await;

    let mut svc = service(config(&idp));
    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state={state}"),
        &[&foreign_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_id_token_with_the_wrong_nonce_is_refused() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;
    idp.state.lock().unwrap().nonce_override = Some("another-nonce".to_string());

    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn an_id_token_for_another_client_is_refused() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;
    idp.state.lock().unwrap().audience = Some("another-client".to_string());

    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn an_id_token_signed_with_an_unknown_key_is_refused() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;
    idp.state.lock().unwrap().sign_with_other_key = true;

    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn a_rejected_code_does_not_log_in() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;

    let response = get(
        &mut svc,
        &format!("/auth/callback?code=wrong&state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body = text(response).await;
    assert!(body.contains("token request failed"), "{body}");
    assert!(
        !body.contains("invalid_grant"),
        "the provider's answer is not echoed: {body}"
    );
}

#[tokio::test]
async fn a_failing_token_endpoint_gives_a_bad_gateway_without_echoing_its_answer() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;
    idp.state.lock().unwrap().token_response = Some((
        "500 Internal Server Error".to_string(),
        r#"{"error":"server_error","error_description":"database password is hunter2"}"#
            .to_string(),
    ));

    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(cookie_pair(&response, "oidc-session").is_none());
    let body = text(response).await;
    assert_eq!(
        body,
        "The token request failed: the provider refused the request."
    );
}

#[tokio::test]
async fn a_token_answer_that_is_not_json_gives_a_bad_gateway() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;
    idp.state.lock().unwrap().token_response =
        Some(("200 OK".to_string(), "<html>login page</html>".to_string()));

    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body = text(response).await;
    assert_eq!(
        body,
        "The token request failed: the answer of the provider cannot be used."
    );
}

#[tokio::test]
async fn a_pkce_verifier_that_does_not_match_is_refused_by_the_provider() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;
    // The provider remembers another challenge than the one the layer sent.
    idp.state.lock().unwrap().challenge = "something-else".to_string();

    let response = get(
        &mut svc,
        &format!("/auth/callback?code={CODE}&state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn an_error_from_the_provider_shows_only_the_error_code() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;

    let response = get(
        &mut svc,
        &format!("/auth/callback?error=access_denied&error_description=%3Cscript%3E&state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = text(response).await;
    assert_eq!(body, "Login failed: access_denied");
}

#[tokio::test]
async fn a_forged_or_altered_session_cookie_is_ignored() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let mut altered = session.clone();
    altered.pop();
    altered.push(if session.ends_with('A') { 'B' } else { 'A' });
    for cookie in [altered.as_str(), "oidc-session=garbage", "oidc-session="] {
        let response = get(&mut svc, "/open", &[cookie]).await;
        assert_eq!(text(response).await, "anonymous", "{cookie}");
    }
}

#[tokio::test]
async fn the_login_cookie_does_not_work_as_a_session() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, _) = begin_login(&mut svc, &idp, "/auth").await;
    let as_session = login_cookie.replace("oidc-login=", "oidc-session=");

    let response = get(&mut svc, "/open", &[&as_session]).await;

    assert_eq!(text(response).await, "anonymous");
}

#[tokio::test]
async fn a_session_of_another_deployment_is_ignored() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let mut other = service(Setup::new(
        &idp.base,
        "http://127.0.0.1:3000/auth/callback",
        "another-secret-another-secret-12",
    ));
    let response = get(&mut other, "/open", &[&session]).await;

    assert_eq!(text(response).await, "anonymous");
}

#[tokio::test]
async fn an_expired_session_is_ignored() {
    let idp = Idp::start();
    let mut svc = service(config(&idp).with_session_max_age(std::time::Duration::from_secs(1)));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;

    let response = get(&mut svc, "/open", &[&session]).await;

    assert_eq!(text(response).await, "anonymous");
}

#[tokio::test]
async fn the_extractor_sends_a_visitor_to_the_login_and_back() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));

    let response = get(&mut svc, "/me?tab=2", &[]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/auth?return_to=%2Fme%3Ftab%3D2");
    let post = send(&mut svc, Method::POST, "/me", &[]).await;
    assert_eq!(post.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn required_login_protects_every_route() {
    let idp = Idp::start();
    let mut svc = service(config(&idp).with_require_login(true));

    let response = get(&mut svc, "/open", &[]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/auth?return_to=%2Fopen");
    let post = send(&mut svc, Method::POST, "/open", &[]).await;
    assert_eq!(post.status(), StatusCode::UNAUTHORIZED);

    // The login routes themselves stay reachable.
    let login = get(&mut svc, "/auth", &[]).await;
    assert!(location(&login).starts_with(&idp.base));

    let (response, _) = log_in(&mut svc, &idp, "/open").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();
    let open = get(&mut svc, "/open", &[&session]).await;
    assert_eq!(text(open).await, "user-1");
}

#[tokio::test]
async fn logout_clears_the_session_and_ends_the_provider_session() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let response = send(&mut svc, Method::POST, "/auth/logout", &[&session]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let target = location(&response);
    assert!(
        target.starts_with(&format!("{}/logout?", idp.base)),
        "{target}"
    );
    let pairs = query_of(&target);
    assert_eq!(param(&pairs, "client_id"), CLIENT_ID);
    assert_eq!(
        param(&pairs, "post_logout_redirect_uri"),
        "http://127.0.0.1:3000/"
    );
    assert_eq!(param(&pairs, "id_token_hint").split('.').count(), 3);
    assert!(
        set_cookies(&response)
            .iter()
            .any(|c| c.starts_with("oidc-session=;") && c.contains("Max-Age=0"))
    );

    // POST works too, and a logout without a session still clears and redirects.
    let post = send(&mut svc, Method::POST, "/auth/logout", &[]).await;
    assert_eq!(post.status(), StatusCode::SEE_OTHER);
    assert!(
        !query_of(&location(&post))
            .iter()
            .any(|(k, _)| k == "id_token_hint")
    );
}

#[tokio::test]
async fn the_id_token_hint_can_be_left_out_of_the_session() {
    let idp = Idp::start();
    let mut svc = service(config(&idp).with_store_id_token_hint(false));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let response = send(&mut svc, Method::POST, "/auth/logout", &[&session]).await;

    assert!(
        !query_of(&location(&response))
            .iter()
            .any(|(k, _)| k == "id_token_hint")
    );
}

#[tokio::test]
async fn the_login_routes_only_accept_get() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    for path in ["/auth", "/auth/callback"] {
        let response = send(&mut svc, Method::POST, path, &[]).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
    }
}

#[tokio::test]
async fn secure_cookies_use_the_host_prefix_over_https() {
    let idp = Idp::start();
    let config = Setup::new(&idp.base, "https://app.example/auth/callback", SECRET);
    let mut svc = service(config);

    let response = get(&mut svc, "/auth", &[]).await;

    let cookie = set_cookies(&response).pop().unwrap();
    assert!(cookie.starts_with("__Host-oidc-login="), "{cookie}");
    assert!(cookie.contains("; Secure"));
    assert!(cookie.contains("Path=/") && !cookie.contains("Domain"));
}

#[tokio::test]
async fn an_unreachable_provider_gives_a_bad_gateway() {
    let mut svc = service(config_for("http://127.0.0.1:1"));

    let response = get(&mut svc, "/auth", &[]).await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

// ---- a provider that cannot do what the flow needs ---------------------------------------------

fn without(idp: &Idp, endpoint: &str) {
    idp.state.lock().unwrap().without_endpoints = vec![endpoint.to_string()];
}

#[tokio::test]
async fn a_provider_without_an_authorization_endpoint_gives_a_bad_gateway() {
    let idp = Idp::start();
    without(&idp, "authorization_endpoint");
    let mut svc = service(config(&idp));

    let response = get(&mut svc, "/auth", &[]).await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(cookie_pair(&response, "oidc-login").is_none());
}

#[tokio::test]
async fn a_callback_without_a_code_is_refused() {
    let idp = Idp::start();
    let mut svc = service(config(&idp));
    let (login_cookie, state) = begin_login(&mut svc, &idp, "/auth").await;

    let response = get(
        &mut svc,
        &format!("/auth/callback?state={state}"),
        &[&login_cookie],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(cookie_pair(&response, "oidc-session").is_none());
    assert!(idp.state.lock().unwrap().token_requests.is_empty());
}

#[tokio::test]
async fn a_provider_without_a_token_endpoint_does_not_log_anybody_in() {
    let idp = Idp::start();
    without(&idp, "token_endpoint");
    let mut svc = service(config(&idp));

    let (response, _) = log_in(&mut svc, &idp, "/").await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn an_answer_without_an_id_token_does_not_log_anybody_in() {
    let idp = Idp::start();
    idp.state.lock().unwrap().omit_id_token = true;
    let mut svc = service(config(&idp));

    let (response, _) = log_in(&mut svc, &idp, "/").await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn an_id_token_without_a_subject_does_not_log_anybody_in() {
    let idp = Idp::start();
    idp.state.lock().unwrap().drop_claims = vec!["sub".to_string()];
    let mut svc = service(config(&idp));

    let (response, _) = log_in(&mut svc, &idp, "/").await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn claims_that_do_not_fit_the_claims_type_do_not_log_anybody_in() {
    let idp = Idp::start();
    // `email` is text in `User`, and a number here.
    idp.state.lock().unwrap().extra_claims = vec![("email".to_string(), serde_json::json!(42))];
    let mut svc = service(config(&idp));

    let (response, _) = log_in(&mut svc, &idp, "/").await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn a_logout_without_an_end_session_endpoint_ends_only_the_local_session() {
    let idp = Idp::start();
    without(&idp, "end_session_endpoint");
    let mut svc = service(config(&idp));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let response = send(&mut svc, Method::POST, "/auth/logout", &[&session]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/");
    let cleared = set_cookies(&response)
        .into_iter()
        .any(|c| c.starts_with("oidc-session=;") || c.contains("Max-Age=0"));
    assert!(cleared, "{:?}", set_cookies(&response));
}

#[tokio::test]
async fn the_post_logout_target_is_used_when_the_provider_has_no_end_session_endpoint() {
    let idp = Idp::start();
    without(&idp, "end_session_endpoint");
    let mut svc = service(config(&idp).with_post_logout_redirect("/goodbye"));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let response = send(&mut svc, Method::POST, "/auth/logout", &[&session]).await;

    assert_eq!(location(&response), "/goodbye");
}

#[tokio::test]
async fn an_absolute_post_logout_target_is_not_followed_without_an_end_session_endpoint() {
    let idp = Idp::start();
    without(&idp, "end_session_endpoint");
    let mut svc = service(config(&idp).with_post_logout_redirect("https://elsewhere.example/bye"));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let response = send(&mut svc, Method::POST, "/auth/logout", &[&session]).await;

    // The browser is not sent to another site by the application itself.
    assert_eq!(location(&response), "/");
}

#[tokio::test]
async fn a_logout_still_works_when_the_provider_cannot_be_reached() {
    let mut svc = service(config_for("http://127.0.0.1:1"));

    let response = send(&mut svc, Method::POST, "/auth/logout", &[]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/");
}

#[test]
fn header_values_stay_valid() {
    // Guards the helper above: a redirect target is a valid header value.
    assert!(HeaderValue::from_str("/auth?return_to=%2Fdocs").is_ok());
}

#[tokio::test]
async fn the_page_does_not_name_the_address_of_a_provider_that_cannot_be_reached() {
    // A port that was free a moment ago, so nothing answers.
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let provider = format!("http://{address}");
    let mut svc = Setup::new(&provider, "http://127.0.0.1:3000/auth/callback", SECRET)
        .layer::<User>()
        .layer(App);

    let request = Request::builder().uri("/auth").body(Body::empty()).unwrap();
    let response = svc.call(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(!body.contains(&address), "{body}");
}

/// The login of a host whose discovery document is somewhere else than the provider.
fn service_with_discovery(provider: &str, discovery_url: &str) -> Svc {
    OidcAuth::builder()
        .host(
            Host::builder("127.0.0.1:3000")
                .provider(provider)
                .discovery_url(discovery_url)
                .login(|login| {
                    login
                        .public_client(CLIENT_ID)
                        .redirect_uri("http://127.0.0.1:3000/auth/callback")
                        .session_secret(SECRET)
                }),
        )
        .build()
        .unwrap()
        .login_layer::<User>()
        .unwrap()
        .layer(App)
}

const UNAVAILABLE: &str = "The login provider is not available. Please try again.";

#[tokio::test]
async fn a_callback_for_a_provider_with_another_issuer_is_refused_without_details() {
    let idp = Idp::start();
    // The issuer of the document is `idp.base`, which is not the provider URL.
    let mut svc = service_with_discovery(
        "https://provider.example",
        &format!("{}/.well-known/openid-configuration", idp.base),
    );

    let (response, _) = log_in(&mut svc, &idp, "/").await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(text(response).await, UNAVAILABLE);
}

#[tokio::test]
async fn a_callback_while_the_provider_cannot_be_reached_is_refused_without_details() {
    let idp = Idp::start();
    let mut reachable = service_with_discovery(
        &idp.base,
        &format!("{}/.well-known/openid-configuration", idp.base),
    );
    let (login_cookie, state) = begin_login(&mut reachable, &idp, "/auth").await;
    // A port that was free a moment ago, so nothing answers.
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    // The same deployment, so it opens the login cookie, but it cannot get the document.
    let mut unreachable = service_with_discovery(&idp.base, &format!("http://{address}/"));

    let callback = format!("/auth/callback?code={CODE}&state={state}");
    let response = get(&mut unreachable, &callback, &[&login_cookie]).await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(text(response).await, UNAVAILABLE);
}
