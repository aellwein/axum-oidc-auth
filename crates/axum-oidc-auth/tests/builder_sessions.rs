//! The sessions in a store, set up with the builder, against a mock provider.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::{convert::Infallible, future::Future, pin::Pin, sync::Arc, thread, time::Duration};

use axum_core::{
    body::Body,
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use axum_oidc_auth::{
    BuildError, Host, HostBuilder, OidcAuth, UnknownHosts,
    builder::{LoginBuilder, LoginService, StoredSessionBuilder},
    login::{InMemorySessionStore, Session, SessionStore},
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
}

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
            Ok(
                match Session::<User>::from_request_parts(&mut parts, &()).await {
                    Ok(session) => format!("user:{}", session.claims.sub).into_response(),
                    Err(rejection) => rejection.into_response(),
                },
            )
        })
    }
}

type Svc = LoginService<App, User>;

// ---- building -------------------------------------------------------------------------------

fn good(login: LoginBuilder) -> LoginBuilder {
    login
        .confidential_client(CLIENT_ID, CLIENT_SECRET)
        .redirect_uri(REDIRECT)
        .session_secret(SECRET)
}

/// A service whose sessions are in `store`, with `settings` for the session.
fn service(
    idp: &Idp,
    store: &Arc<InMemorySessionStore>,
    settings: impl FnOnce(StoredSessionBuilder) -> StoredSessionBuilder,
) -> Svc {
    let store: Arc<dyn SessionStore> = store.clone();
    let host = Host::builder(HOST)
        .provider(idp.base.as_str())
        .login(|l| good(l).session_store(store, settings));
    OidcAuth::builder()
        .host(host)
        .build()
        .unwrap()
        .login_layer::<User>()
        .unwrap()
        .layer(App)
}

fn refused(login: impl FnOnce(LoginBuilder) -> LoginBuilder) -> BuildError {
    let host: HostBuilder = Host::builder(HOST)
        .provider("https://idp.example")
        .login(|l| login(good(l)));
    OidcAuth::builder().host(host).build().unwrap_err()
}

fn fields(error: &BuildError) -> Vec<String> {
    error
        .problems()
        .iter()
        .map(|p| p.field().to_string())
        .collect()
}

fn new_store() -> Arc<InMemorySessionStore> {
    Arc::new(InMemorySessionStore::new())
}

// ---- the browser's side ---------------------------------------------------------------------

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

fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

fn cookie_pair(response: &Response, name: &str) -> Option<String> {
    set_cookies(response)
        .into_iter()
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

/// Logs in and returns the response of the callback.
async fn log_in(svc: &mut Svc, idp: &Idp) -> Response {
    let start = get(svc, "/auth", &[]).await;
    let target = start.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    {
        let mut state = idp.state.lock().unwrap();
        state.nonce = param(&target, "nonce");
        state.challenge = param(&target, "code_challenge");
    }
    let login = cookie_pair(&start, "oidc-login").unwrap();
    let callback = format!(
        "/auth/callback?code={CODE}&state={}",
        param(&target, "state")
    );
    get(svc, &callback, &[&login]).await
}

async fn session_cookie(svc: &mut Svc, idp: &Idp) -> String {
    cookie_pair(&log_in(svc, idp).await, "oidc-session").expect("session cookie")
}

fn max_age(response: &Response) -> String {
    set_cookies(response)
        .into_iter()
        .find(|c| c.starts_with("oidc-session="))
        .and_then(|c| c.split("Max-Age=").nth(1).map(str::to_string))
        .map(|v| v.split(';').next().unwrap().to_string())
        .unwrap()
}

fn idp_with_refresh(expires_in: u64) -> Idp {
    let idp = Idp::start();
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_token = Some("refresh-0".to_string());
        state.expires_in = Some(serde_json::json!(expires_in));
    }
    idp
}

// ---- the store ------------------------------------------------------------------------------

#[tokio::test]
async fn the_session_is_kept_in_the_store_and_the_cookie_is_only_an_identifier() {
    let idp = Idp::start();
    let store = new_store();
    let mut svc = service(&idp, &store, |s| s);

    let cookie = session_cookie(&mut svc, &idp).await;

    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );
    assert!(!cookie.contains("user-1"), "{cookie}");
    assert!(
        cookie.len() < 120,
        "an identifier, not the session: {cookie}"
    );
}

#[tokio::test]
async fn the_lifetime_of_a_stored_session_is_the_one_that_was_set() {
    let idp = Idp::start();

    let mut default = service(&idp, &new_store(), |s| s);
    assert_eq!(max_age(&log_in(&mut default, &idp).await), "21600");
    let mut short = service(&idp, &new_store(), |s| s.max_age(Duration::from_secs(120)));
    assert_eq!(max_age(&log_in(&mut short, &idp).await), "120");
}

#[tokio::test]
async fn a_session_ends_after_the_idle_timeout_that_was_set() {
    let idp = Idp::start();
    let store = new_store();
    let mut svc = service(&idp, &store, |s| s.idle_timeout(Duration::from_secs(1)));
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );

    thread::sleep(Duration::from_millis(2100));

    assert_eq!(
        get(&mut svc, "/me", &[&cookie]).await.status(),
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn the_refresh_leeway_that_was_set_decides_when_the_token_is_renewed() {
    // An access token that lives 60 seconds is not due with the default leeway of 30 seconds,
    // but it is with a leeway of 120, which is longer than the life of the token.
    let idp = idp_with_refresh(60);
    let mut default = service(&idp, &new_store(), |s| s);
    let cookie = session_cookie(&mut default, &idp).await;
    get(&mut default, "/me", &[&cookie]).await;
    assert_eq!(idp.state.lock().unwrap().refreshes, 0);

    let idp = idp_with_refresh(60);
    let mut early = service(&idp, &new_store(), |s| {
        s.refresh_leeway(Duration::from_secs(120))
    });
    let cookie = session_cookie(&mut early, &idp).await;
    get(&mut early, "/me", &[&cookie]).await;
    assert_eq!(idp.state.lock().unwrap().refreshes, 1);
}

#[tokio::test]
async fn a_logout_revokes_the_tokens_unless_it_was_switched_off() {
    let idp = idp_with_refresh(3600);
    let mut svc = service(&idp, &new_store(), |s| s);
    let cookie = session_cookie(&mut svc, &idp).await;
    get(&mut svc, "/auth/logout", &[&cookie]).await;
    assert_eq!(idp.state.lock().unwrap().revocations.len(), 2);

    let idp = idp_with_refresh(3600);
    let mut svc = service(&idp, &new_store(), |s| s.token_revocation(false));
    let cookie = session_cookie(&mut svc, &idp).await;
    get(&mut svc, "/auth/logout", &[&cookie]).await;
    assert!(idp.state.lock().unwrap().revocations.is_empty());
}

#[tokio::test]
async fn the_back_channel_logout_is_served_where_it_was_told() {
    let idp = Idp::start();
    let mut svc = service(&idp, &new_store(), |s| {
        s.backchannel_logout_path("/hooks/logout")
    });
    let post = |path: &'static str| {
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("logout_token=garbage"))
            .unwrap()
    };

    let moved = svc.call(post("/hooks/logout")).await.unwrap();
    let old = svc.call(post("/auth/backchannel-logout")).await.unwrap();

    assert_eq!(
        moved.status(),
        StatusCode::BAD_REQUEST,
        "the endpoint answers"
    );
    assert_ne!(
        old.status(),
        StatusCode::BAD_REQUEST,
        "the old path is not the endpoint"
    );
}

// ---- what build() refuses -------------------------------------------------------------------

#[test]
fn a_cookie_session_and_a_stored_session_contradict_each_other() {
    let store: Arc<dyn SessionStore> = new_store();

    let error = refused(|l| {
        l.session(|s| s.max_age(Duration::from_secs(60)))
            .session_store(store, |s| s)
    });

    assert_eq!(fields(&error), ["login.session"]);
}

#[test]
fn a_stored_session_that_lasts_no_time_is_refused() {
    let store = || -> Arc<dyn SessionStore> { new_store() };

    let max = refused(|l| l.session_store(store(), |s| s.max_age(Duration::ZERO)));
    let idle = refused(|l| l.session_store(store(), |s| s.idle_timeout(Duration::ZERO)));

    assert_eq!(fields(&max), ["login.session.max_age"]);
    assert_eq!(fields(&idle), ["login.session.idle_timeout"]);
}

#[test]
fn the_back_channel_path_is_checked_like_the_other_routes() {
    let store = || -> Arc<dyn SessionStore> { new_store() };

    let not_a_path = refused(|l| l.session_store(store(), |s| s.backchannel_logout_path("hook")));
    let same_as_login =
        refused(|l| l.session_store(store(), |s| s.backchannel_logout_path("/auth")));

    assert_eq!(
        fields(&not_a_path),
        ["login.session.backchannel_logout_path"]
    );
    assert_eq!(fields(&same_as_login), ["login.paths"]);
}

#[test]
fn zero_is_a_valid_refresh_leeway() {
    let store: Arc<dyn SessionStore> = new_store();
    let host = Host::builder(HOST)
        .provider("https://idp.example")
        .login(|l| good(l).session_store(store, |s| s.refresh_leeway(Duration::ZERO)));

    assert!(OidcAuth::builder().host(host).build().is_ok());
}

// ---- two hosts that share a store -------------------------------------------------------------

const HOST_B: &str = "localhost:3000";
const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Two hosts at the same provider with the same client and the same secret, and one store for
/// both: the worst case for keeping them apart.
fn shared_store_service(idp: &Idp, store: &Arc<InMemorySessionStore>) -> Svc {
    let host = |name: &str| {
        let store: Arc<dyn SessionStore> = store.clone();
        let redirect = format!("http://{name}/auth/callback");
        Host::builder(name).provider(idp.base.as_str()).login(|l| {
            l.confidential_client(CLIENT_ID, CLIENT_SECRET)
                .redirect_uri(redirect)
                .session_secret(SECRET)
                .session_store(store, |s| s)
        })
    };
    OidcAuth::builder()
        .host(host(HOST))
        .host(host(HOST_B))
        .unknown_hosts(UnknownHosts::reject())
        .build()
        .unwrap()
        .login_layer::<User>()
        .unwrap()
        .layer(App)
}

async fn get_on(svc: &mut Svc, host: &str, uri: &str, cookies: &[&str]) -> Response {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, host);
    if !cookies.is_empty() {
        request = request.header(header::COOKIE, cookies.join("; "));
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn log_in_on(svc: &mut Svc, idp: &Idp, host: &str) -> String {
    let start = get_on(svc, host, "/auth", &[]).await;
    let target = start.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    {
        let mut state = idp.state.lock().unwrap();
        state.nonce = param(&target, "nonce");
        state.challenge = param(&target, "code_challenge");
        state.sid = Some("sid-1".to_string());
    }
    let login = cookie_pair(&start, "oidc-login").unwrap();
    let callback = format!(
        "/auth/callback?code={CODE}&state={}",
        param(&target, "state")
    );
    let done = get_on(svc, host, &callback, &[&login]).await;
    cookie_pair(&done, "oidc-session").expect("session cookie")
}

async fn alive_on(svc: &mut Svc, host: &str, cookie: &str) -> bool {
    get_on(svc, host, "/me", &[cookie]).await.status() == StatusCode::OK
}

#[tokio::test]
async fn a_stored_session_of_one_host_is_no_use_on_another_with_the_same_store_and_secret() {
    let idp = Idp::start();
    let store = new_store();
    let mut svc = shared_store_service(&idp, &store);
    let cookie = log_in_on(&mut svc, &idp, HOST).await;
    assert!(alive_on(&mut svc, HOST, &cookie).await);

    // The record is in the store, and the other host cannot open it.
    let (key, _) = cookie.split_once('=').unwrap();
    assert!(!key.is_empty());
    assert!(!alive_on(&mut svc, HOST_B, &cookie).await);
    assert!(
        alive_on(&mut svc, HOST, &cookie).await,
        "the first host still has it"
    );
}

#[tokio::test]
async fn a_back_channel_logout_ends_the_sessions_of_the_host_that_it_was_sent_to_and_no_other() {
    let idp = Idp::start();
    let store = new_store();
    let mut svc = shared_store_service(&idp, &store);
    let on_a = log_in_on(&mut svc, &idp, HOST).await;
    let on_b = log_in_on(&mut svc, &idp, HOST_B).await;
    let post = |host: &'static str| {
        let token = idp.sign(&serde_json::json!({
            "iss": idp.base,
            "aud": CLIENT_ID,
            "iat": common::now(),
            "exp": common::now() + 120,
            "jti": format!("jti-{host}"),
            "sub": "user-1",
            "sid": "sid-1",
            "events": { EVENT: {} },
        }));
        Request::builder()
            .method(Method::POST)
            .uri("/auth/backchannel-logout")
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("logout_token={token}")))
            .unwrap()
    };

    let answer = svc.call(post(HOST_B)).await.unwrap();

    assert_eq!(answer.status(), StatusCode::OK);
    assert!(
        !alive_on(&mut svc, HOST_B, &on_b).await,
        "the host that was told"
    );
    assert!(
        alive_on(&mut svc, HOST, &on_a).await,
        "the other host is not touched"
    );

    let answer = svc.call(post(HOST)).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(!alive_on(&mut svc, HOST, &on_a).await);
}

#[tokio::test]
async fn a_refused_logout_keeps_the_stored_session() {
    let idp = Idp::start();
    let host = Host::builder(HOST).provider(idp.base.as_str()).login(|l| {
        good(l)
            .strict_logout(true)
            .session_store(new_store(), |session| session)
    });
    let mut svc = OidcAuth::builder()
        .host(host)
        .build()
        .unwrap()
        .login_layer::<User>()
        .unwrap()
        .layer(App);
    let cookie = session_cookie(&mut svc, &idp).await;
    let logout = |site: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/auth/logout")
            .header(header::COOKIE, cookie.as_str())
            .header("sec-fetch-site", site)
            .body(Body::empty())
            .unwrap()
    };

    let refused = svc.call(logout("cross-site")).await.unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        get(&mut svc, "/me", &[&cookie]).await.status(),
        StatusCode::OK
    );

    let accepted = svc.call(logout("same-origin")).await.unwrap();
    assert_eq!(accepted.status(), StatusCode::SEE_OTHER);
    assert_ne!(
        get(&mut svc, "/me", &[&cookie]).await.status(),
        StatusCode::OK
    );
}
