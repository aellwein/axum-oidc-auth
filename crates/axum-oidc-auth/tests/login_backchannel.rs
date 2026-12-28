//! Back-channel logout (feature `sessions`), against a mock provider.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![allow(dead_code)]

#[path = "common/broken_cache.rs"]
mod broken_cache;
mod common;
#[path = "common/setup.rs"]
mod setup;

use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use axum_core::{
    body::Body,
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use axum_oidc_auth::builder::LoginService;
use axum_oidc_auth::login::{
    InMemorySessionStore, NewSession, ReplaceOutcome, Session, SessionStore, StoreError,
    StoreFuture, StoredSession,
};
use broken_cache::BrokenCache;
use common::{CLIENT_ID, CODE, Idp, now};
use http::{Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use setup::Setup;
use tower::{Layer, Service};

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const PATH: &str = "/auth/backchannel-logout";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct User {
    sub: String,
}

// ---- the application under test ----------------------------------------------------------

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
            let session = match Session::<User>::from_request_parts(&mut parts, &()).await {
                Ok(session) => session,
                Err(rejection) => return Ok(rejection.into_response()),
            };
            Ok(format!("user:{}", session.claims.sub).into_response())
        })
    }
}

type Svc = LoginService<App, User>;

fn config_for(idp: &Idp) -> Setup {
    Setup::new(&idp.base, "http://127.0.0.1:3000/auth/callback", SECRET)
        .with_client_secret("client-secret-for-tests")
}

fn service(config: Setup) -> Svc {
    config.layer::<User>().layer(App)
}

fn store_service(idp: &Idp) -> (Svc, Arc<InMemorySessionStore>) {
    let store = Arc::new(InMemorySessionStore::new());
    (
        service(config_for(idp).with_session_store(store.clone())),
        store,
    )
}

async fn get(svc: &mut Svc, uri: &str, cookies: &[&str]) -> Response {
    let mut request = Request::builder().method(Method::GET).uri(uri);
    if !cookies.is_empty() {
        request = request.header(header::COOKIE, cookies.join("; "));
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Sends what the provider sends: a `POST` without a cookie, with a form.
async fn post(svc: &mut Svc, path: &str, content_type: &str, body: String) -> Response {
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .unwrap();
    svc.call(request).await.unwrap()
}

async fn send_token(svc: &mut Svc, token: &str) -> Response {
    let body = reqwest::Url::parse_with_params("http://x/", [("logout_token", token)])
        .unwrap()
        .query()
        .unwrap()
        .to_string();
    post(svc, PATH, "application/x-www-form-urlencoded", body).await
}

async fn text(response: Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn cookie_pair(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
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
    pairs.iter().find(|(k, _)| k == key).unwrap().1.clone()
}

/// Logs in as `sub`, with `sid` in the ID token if there is one. Returns the session cookie.
async fn log_in(svc: &mut Svc, idp: &Idp, sub: &str, sid: Option<&str>) -> String {
    {
        let mut state = idp.state.lock().unwrap();
        state.sub = Some(sub.to_string());
        state.sid = sid.map(str::to_string);
    }
    let response = get(svc, "/auth?return_to=/me", &[]).await;
    let location = response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    let pairs = query_of(&location);
    {
        let mut state = idp.state.lock().unwrap();
        state.nonce = param(&pairs, "nonce");
        state.challenge = param(&pairs, "code_challenge");
    }
    let login_cookie = cookie_pair(&response, "oidc-login").expect("login cookie");
    let callback = format!(
        "/auth/callback?code={CODE}&state={}",
        param(&pairs, "state")
    );
    let response = get(svc, &callback, &[&login_cookie]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    cookie_pair(&response, "oidc-session").expect("session cookie")
}

/// Whether the session of this cookie still works.
async fn alive(svc: &mut Svc, cookie: &str) -> bool {
    let response = get(svc, "/me", &[cookie]).await;
    response.status() == StatusCode::OK
}

/// A logout token that the provider would send, which a test can then change.
fn logout_token(idp: &Idp, change: impl FnOnce(&mut Value)) -> String {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let mut claims = json!({
        "iss": idp.base,
        "aud": CLIENT_ID,
        "iat": now(),
        "exp": now() + 120,
        "jti": format!("jti-{}", COUNTER.fetch_add(1, Ordering::SeqCst)),
        "sub": "user-1",
        "sid": "sid-1",
        "events": { EVENT: {} },
    });
    change(&mut claims);
    idp.sign(&claims)
}

fn remove(claims: &mut Value, name: &str) {
    claims.as_object_mut().unwrap().remove(name);
}

// ---- what a logout token ends ---------------------------------------------------------------

#[tokio::test]
async fn a_logout_token_with_a_sid_ends_that_session_and_no_other_of_the_user() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let first = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let second = log_in(&mut svc, &idp, "user-1", Some("sid-2")).await;
    assert!(alive(&mut svc, &first).await && alive(&mut svc, &second).await);

    // The token has the sub as well. The sid decides.
    let token = logout_token(&idp, |_| {});
    let response = send_token(&mut svc, &token).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!alive(&mut svc, &first).await);
    assert!(alive(&mut svc, &second).await);
}

#[tokio::test]
async fn a_logout_token_with_only_a_sub_ends_all_the_sessions_of_the_user() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let first = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let second = log_in(&mut svc, &idp, "user-1", None).await;
    let other = log_in(&mut svc, &idp, "user-2", Some("sid-9")).await;

    let token = logout_token(&idp, |claims| remove(claims, "sid"));
    let response = send_token(&mut svc, &token).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(!alive(&mut svc, &first).await);
    assert!(!alive(&mut svc, &second).await);
    assert!(alive(&mut svc, &other).await);
}

#[tokio::test]
async fn a_logout_token_with_only_a_sid_ends_the_session_of_that_sid() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let first = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let other = log_in(&mut svc, &idp, "user-2", Some("sid-9")).await;

    let token = logout_token(&idp, |claims| remove(claims, "sub"));
    send_token(&mut svc, &token).await;

    assert!(!alive(&mut svc, &first).await);
    assert!(alive(&mut svc, &other).await);
}

#[tokio::test]
async fn a_session_without_a_sid_is_not_found_by_a_sid() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let cookie = log_in(&mut svc, &idp, "user-1", None).await;

    let response = send_token(&mut svc, &logout_token(&idp, |_| {})).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(alive(&mut svc, &cookie).await);
}

#[tokio::test]
async fn a_logout_token_for_no_session_is_a_success() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let cookie = log_in(&mut svc, &idp, "user-2", Some("sid-9")).await;

    let response = send_token(&mut svc, &logout_token(&idp, |_| {})).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(alive(&mut svc, &cookie).await);
}

#[tokio::test]
async fn the_index_values_depend_on_the_secret_of_the_application() {
    // The store gets HMAC values, not the sub and the sid: with another secret the same token
    // finds nothing.
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(config_for(&idp).with_session_store(store.clone()));
    let cookie = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let other_config = Setup::new(
        &idp.base,
        "http://127.0.0.1:3000/auth/callback",
        "another-secret-another-secret-12",
    )
    .with_session_store(store);
    let mut other = service(other_config);

    send_token(&mut other, &logout_token(&idp, |_| {})).await;

    assert!(alive(&mut svc, &cookie).await);
}

// ---- what is refused ----------------------------------------------------------------------

#[tokio::test]
async fn a_token_that_is_not_acceptable_ends_nothing_and_gets_a_400() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let cookie = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;

    let cases: Vec<(&str, String)> = vec![
        (
            "signed with another key",
            idp.sign_with_unpublished_key(&json!({
                "iss": idp.base, "aud": CLIENT_ID, "iat": now(), "exp": now() + 120,
                "jti": "k1", "sub": "user-1", "sid": "sid-1", "events": { EVENT: {} },
            })),
        ),
        (
            "wrong issuer",
            logout_token(&idp, |c| c["iss"] = json!("https://evil.example")),
        ),
        (
            "wrong audience",
            logout_token(&idp, |c| c["aud"] = json!("another-client")),
        ),
        (
            "expired",
            logout_token(&idp, |c| {
                c["iat"] = json!(now() - 3600);
                c["exp"] = json!(now() - 3000);
            }),
        ),
        ("no exp", logout_token(&idp, |c| remove(c, "exp"))),
        (
            "too old",
            logout_token(&idp, |c| c["iat"] = json!(now() - 400)),
        ),
        (
            "from the future",
            logout_token(&idp, |c| c["iat"] = json!(now() + 600)),
        ),
        ("no iat", logout_token(&idp, |c| remove(c, "iat"))),
        ("no jti", logout_token(&idp, |c| remove(c, "jti"))),
        ("no events", logout_token(&idp, |c| remove(c, "events"))),
        (
            "another event",
            logout_token(&idp, |c| c["events"] = json!({"http://other": {}})),
        ),
        ("a nonce", logout_token(&idp, |c| c["nonce"] = json!("n"))),
        (
            "no sub and no sid",
            logout_token(&idp, |c| {
                remove(c, "sub");
                remove(c, "sid");
            }),
        ),
        (
            "an ID token",
            idp.sign(&json!({
                "iss": idp.base, "aud": CLIENT_ID, "iat": now(), "exp": now() + 300,
                "sub": "user-1", "sid": "sid-1", "nonce": "n",
            })),
        ),
        ("garbage", "not.a.jwt".to_string()),
    ];
    for (what, token) in cases {
        let response = send_token(&mut svc, &token).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            text(response).await,
            r#"{"error":"invalid_request"}"#,
            "{what}"
        );
        assert!(alive(&mut svc, &cookie).await, "{what}");
    }
}

#[tokio::test]
async fn a_request_that_is_not_a_form_with_a_logout_token_is_refused() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let cookie = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let token = logout_token(&idp, |_| {});

    for (what, content_type, body) in [
        (
            "json",
            "application/json",
            format!(r#"{{"logout_token":"{token}"}}"#),
        ),
        (
            "a form body with another content type",
            "text/plain",
            reqwest::Url::parse_with_params("http://x/", [("logout_token", token.as_str())])
                .unwrap()
                .query()
                .unwrap()
                .to_string(),
        ),
        (
            "no field",
            "application/x-www-form-urlencoded",
            "other=1".to_string(),
        ),
        (
            "an empty field",
            "application/x-www-form-urlencoded",
            "logout_token=".to_string(),
        ),
        (
            "too large",
            "application/x-www-form-urlencoded",
            format!("logout_token={}", "a".repeat(64 * 1024)),
        ),
    ] {
        let response = post(&mut svc, PATH, content_type, body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
        assert!(alive(&mut svc, &cookie).await, "{what}");
    }
}

#[tokio::test]
async fn the_content_type_may_have_parameters() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let cookie = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let body = reqwest::Url::parse_with_params(
        "http://x/",
        [("logout_token", logout_token(&idp, |_| {}))],
    )
    .unwrap()
    .query()
    .unwrap()
    .to_string();

    let response = post(
        &mut svc,
        PATH,
        "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
        body,
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(!alive(&mut svc, &cookie).await);
}

#[tokio::test]
async fn only_post_is_taken() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let cookie = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;

    let response = get(&mut svc, PATH, &[]).await;

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.headers()[header::ALLOW], "POST");
    assert!(alive(&mut svc, &cookie).await);
}

// ---- replay ------------------------------------------------------------------------------

#[tokio::test]
async fn a_token_that_is_delivered_again_does_nothing_the_second_time() {
    let idp = Idp::start();
    let (mut svc, _) = store_service(&idp);
    let old = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let token = logout_token(&idp, |_| {});
    assert_eq!(send_token(&mut svc, &token).await.status(), StatusCode::OK);
    assert!(!alive(&mut svc, &old).await);

    // The user logs in again, and the old token comes again.
    let newer = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let again = send_token(&mut svc, &token).await;

    assert_eq!(again.status(), StatusCode::OK);
    assert!(alive(&mut svc, &newer).await);
}

// ---- configuration ------------------------------------------------------------------------

#[tokio::test]
async fn the_endpoint_is_not_served_without_a_store() {
    let idp = Idp::start();
    let mut svc = service(config_for(&idp));

    let response = send_token(&mut svc, &logout_token(&idp, |_| {})).await;

    // The request reaches the application, which wants a session.
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_path_can_be_changed() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(
        config_for(&idp)
            .with_session_store(store)
            .with_backchannel_logout_path("/hooks/logout"),
    );
    let cookie = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let token = logout_token(&idp, |_| {});
    let body = reqwest::Url::parse_with_params("http://x/", [("logout_token", token)])
        .unwrap()
        .query()
        .unwrap()
        .to_string();

    // The default path is no endpoint any more.
    let wrong = post(
        &mut svc,
        PATH,
        "application/x-www-form-urlencoded",
        body.clone(),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert!(alive(&mut svc, &cookie).await);

    let right = post(
        &mut svc,
        "/hooks/logout",
        "application/x-www-form-urlencoded",
        body,
    )
    .await;
    assert_eq!(right.status(), StatusCode::OK);
    assert!(!alive(&mut svc, &cookie).await);
}

// ---- a store that fails --------------------------------------------------------------------

/// A store whose index deletes can be made to fail.
struct FlakyStore {
    inner: InMemorySessionStore,
    fail: AtomicBool,
}

impl SessionStore for FlakyStore {
    fn create<'a>(&'a self, key: &'a str, session: NewSession) -> StoreFuture<'a, ()> {
        self.inner.create(key, session)
    }
    fn load<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<StoredSession>> {
        self.inner.load(key)
    }
    fn replace<'a>(
        &'a self,
        key: &'a str,
        version: u64,
        data: Vec<u8>,
    ) -> StoreFuture<'a, ReplaceOutcome> {
        self.inner.replace(key, version, data)
    }
    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        self.inner.delete(key)
    }
    fn delete_by_subject<'a>(&'a self, subject_key: &'a str) -> StoreFuture<'a, usize> {
        if self.fail.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StoreError::backend("db-password-hunter2 down")) });
        }
        self.inner.delete_by_subject(subject_key)
    }
    fn delete_by_sid<'a>(&'a self, sid_key: &'a str) -> StoreFuture<'a, usize> {
        if self.fail.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StoreError::backend("db-password-hunter2 down")) });
        }
        self.inner.delete_by_sid(sid_key)
    }
}

#[tokio::test]
async fn a_store_that_fails_gets_a_500_and_the_same_token_works_when_it_is_sent_again() {
    let idp = Idp::start();
    let store = Arc::new(FlakyStore {
        inner: InMemorySessionStore::new(),
        fail: AtomicBool::new(true),
    });
    let mut svc = service(config_for(&idp).with_session_store(store.clone()));
    let cookie = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    let token = logout_token(&idp, |_| {});

    let failed = send_token(&mut svc, &token).await;

    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = text(failed).await;
    assert_eq!(body, r#"{"error":"server_error"}"#);
    assert!(alive(&mut svc, &cookie).await);

    store.fail.store(false, Ordering::SeqCst);
    let again = send_token(&mut svc, &token).await;

    assert_eq!(again.status(), StatusCode::OK);
    assert!(!alive(&mut svc, &cookie).await);
}

#[tokio::test]
async fn a_logout_token_that_cannot_be_checked_gets_a_500_and_ends_nothing() {
    let idp = Idp::start();
    let cache = Arc::new(BrokenCache::default());
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(
        config_for(&idp)
            .with_session_store(store)
            .with_cache(cache.clone()),
    );
    let cookie = log_in(&mut svc, &idp, "user-1", Some("sid-1")).await;
    cache.garble_keys();

    let response = send_token(&mut svc, &logout_token(&idp, |_| {})).await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(alive(&mut svc, &cookie).await);
}
