//! The login with a session store (feature `sessions`), against a mock provider.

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

use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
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
use common::{AtHash, CLIENT_ID, CODE, Idp};
use http::{Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use setup::Setup;
use sha2::{Digest, Sha256};
use tower::{Layer, Service};

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const CLIENT_SECRET: &str = "client-secret-for-tests";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct User {
    sub: String,
    email: Option<String>,
}

// ---- the application under test ----------------------------------------------------------

/// A handler that reports what the session knows.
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
            let body = match parts.uri.path() {
                "/token" => match session.access_token() {
                    Ok(token) => format!("token:{token}"),
                    Err(error) => format!("error:{error}"),
                },
                "/expires" => format!(
                    "{:?} refresh:{}",
                    session.access_token_expires_at(),
                    session.has_refresh_token()
                ),
                "/debug" => format!("{session:?}"),
                _ => format!("user:{}", session.claims.sub),
            };
            Ok(body.into_response())
        })
    }
}

type Svc = LoginService<App, User>;

fn config_for(idp: &Idp) -> Setup {
    Setup::new(&idp.base, "http://127.0.0.1:3000/auth/callback", SECRET)
        .with_client_secret(CLIENT_SECRET)
}

fn store_config(idp: &Idp, store: &Arc<InMemorySessionStore>) -> Setup {
    config_for(idp).with_session_store(store.clone())
}

fn service(config: Setup) -> Svc {
    config.layer::<User>().layer(App)
}

async fn sign_out(svc: &mut Svc, uri: &str, cookies: &[&str]) -> Response {
    let mut request = Request::builder().method(Method::POST).uri(uri);
    if !cookies.is_empty() {
        request = request.header(header::COOKIE, cookies.join("; "));
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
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
    pairs.iter().find(|(k, _)| k == key).unwrap().1.clone()
}

/// Starts a login, tells the provider what the browser asked for, and completes it. Cookies
/// that the browser already has are sent to the callback. Returns the response of the callback.
async fn log_in_with(svc: &mut Svc, idp: &Idp, cookies: &[&str]) -> Response {
    let response = get(svc, "/auth?return_to=/me", &[]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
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
    let mut all = vec![login_cookie.as_str()];
    all.extend_from_slice(cookies);
    get(svc, &callback, &all).await
}

async fn log_in(svc: &mut Svc, idp: &Idp) -> Response {
    log_in_with(svc, idp, &[]).await
}

/// The session cookie (`name=value`) of a successful login.
async fn session_cookie(svc: &mut Svc, idp: &Idp) -> String {
    let response = log_in(svc, idp).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    cookie_pair(&response, "oidc-session").expect("session cookie")
}

fn value_of(cookie_pair: &str) -> &str {
    cookie_pair.split_once('=').unwrap().1
}

/// The key a store holds the session of this cookie under.
fn key_of(cookie_pair: &str) -> String {
    Sha256::digest(value_of(cookie_pair).as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_redirect_to_login(response: &Response) -> bool {
    response.status() == StatusCode::SEE_OTHER
        && response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with("/auth")
}

// ---- tests -------------------------------------------------------------------------------

#[tokio::test]
async fn a_login_with_a_store_puts_only_an_identifier_in_the_cookie() {
    let idp = Idp::start();
    idp.state.lock().unwrap().refresh_token = Some("refresh-secret-value".to_string());
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));

    let response = log_in(&mut svc, &idp).await;
    let cookie = cookie_pair(&response, "oidc-session").expect("session cookie");

    // 32 random bytes in base64url, nothing of the claims.
    let id = value_of(&cookie);
    assert_eq!(id.len(), 43, "{id}");
    assert!(
        id.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    );

    // The record is in the store, under the hash of the identifier, and it is encrypted.
    let stored = store.load(&key_of(&cookie)).await.unwrap().expect("stored");
    assert_eq!(stored.version, 1);
    let data = String::from_utf8_lossy(&stored.data).to_string();
    let readable = [
        "user@example.com",
        "user-1",
        "access",
        "refresh-secret-value",
    ]
    .iter()
    .filter(|value| data.contains(**value))
    .count();
    assert_eq!(
        readable, 0,
        "values of the session are readable in the store"
    );
    assert!(
        store.load(id).await.unwrap().is_none(),
        "the identifier is not the key"
    );
}

#[tokio::test]
async fn the_session_is_read_from_the_store() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let response = get(&mut svc, "/me", &[&cookie]).await;

    assert_eq!(text(response).await, "user:user-1");
}

#[tokio::test]
async fn handlers_get_the_access_token_and_its_expiry() {
    let idp = Idp::start();
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_token = Some("refresh".to_string());
        state.expires_in = Some(serde_json::json!(3600));
    }
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access"
    );
    let expires = text(get(&mut svc, "/expires", &[&cookie]).await).await;
    assert!(
        expires.starts_with("Some(") && expires.ends_with(" refresh:true"),
        "{expires}"
    );
}

#[tokio::test]
async fn an_expires_in_that_is_a_text_is_understood() {
    let idp = Idp::start();
    idp.state.lock().unwrap().expires_in = Some(serde_json::json!("3600"));
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let expires = text(get(&mut svc, "/expires", &[&cookie]).await).await;

    assert!(expires.starts_with("Some("), "{expires}");
    assert!(expires.ends_with(" refresh:false"), "{expires}");
}

#[tokio::test]
async fn an_expires_in_that_makes_no_sense_does_not_fail_the_login() {
    let idp = Idp::start();
    idp.state.lock().unwrap().expires_in = Some(serde_json::json!({"nested": true}));
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));

    let cookie = session_cookie(&mut svc, &idp).await;

    let expires = text(get(&mut svc, "/expires", &[&cookie]).await).await;
    assert_eq!(expires, "None refresh:false");
    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access"
    );
}

#[tokio::test]
async fn an_expired_access_token_is_reported_but_the_session_lives() {
    let idp = Idp::start();
    idp.state.lock().unwrap().expires_in = Some(serde_json::json!(0));
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "error:the access token has expired"
    );
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );
}

#[tokio::test]
async fn a_provider_without_an_access_token_gives_not_issued() {
    let idp = Idp::start();
    idp.state.lock().unwrap().omit_access_token = true;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "error:the session has no access token"
    );
}

#[tokio::test]
async fn the_debug_output_of_a_session_hides_the_access_token() {
    let idp = Idp::start();
    idp.state.lock().unwrap().access_token = Some("s3cret-access-value".to_string());
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let shown = text(get(&mut svc, "/debug", &[&cookie]).await).await;

    assert!(!shown.contains("s3cret-access-value"), "{shown}");
    assert!(shown.contains("***"), "{shown}");
}

#[tokio::test]
async fn logging_out_revokes_the_session_even_for_someone_who_kept_the_cookie() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_some());

    let response = sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    assert!(response.status().is_redirection());
    assert!(
        set_cookies(&response)
            .iter()
            .any(|c| c.starts_with("oidc-session=;") || c.contains("Max-Age=0"))
    );
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
    // The cookie is still in the hands of the user, and does not work any more.
    let response = get(&mut svc, "/me", &[&cookie]).await;
    assert!(is_redirect_to_login(&response));
}

#[tokio::test]
async fn the_logout_still_sends_the_id_token_hint_to_the_provider() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let response = sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    // The hint comes from the record, which is deleted by the same request.
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let target = response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        target.starts_with(&format!("{}/logout?", idp.base)),
        "{target}"
    );
    let hint = param(&query_of(&target), "id_token_hint");
    assert_eq!(hint.split('.').count(), 3, "{hint}");
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
}

#[tokio::test]
async fn a_new_login_ends_the_session_the_browser_had_and_gets_a_new_identifier() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let old = session_cookie(&mut svc, &idp).await;

    let response = log_in_with(&mut svc, &idp, &[&old]).await;
    let new = cookie_pair(&response, "oidc-session").expect("session cookie");

    assert_ne!(value_of(&old), value_of(&new));
    assert!(
        store.load(&key_of(&old)).await.unwrap().is_none(),
        "the old session lives on"
    );
    assert!(store.load(&key_of(&new)).await.unwrap().is_some());
    assert!(is_redirect_to_login(&get(&mut svc, "/me", &[&old]).await));
}

#[tokio::test]
async fn a_cookie_of_the_stateless_kind_is_ignored_once_there_is_a_store() {
    let idp = Idp::start();
    let mut stateless = service(config_for(&idp));
    let sealed = session_cookie(&mut stateless, &idp).await;
    assert_eq!(
        text(get(&mut stateless, "/me", &[&sealed]).await).await,
        "user:user-1"
    );

    let store = Arc::new(InMemorySessionStore::new());
    let mut stored = service(store_config(&idp, &store));
    let response = get(&mut stored, "/me", &[&sealed]).await;

    assert!(is_redirect_to_login(&response));
}

#[tokio::test]
async fn an_identifier_the_store_does_not_know_is_no_session() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));

    for cookie in [
        "oidc-session=never-issued",
        "oidc-session=",
        &format!("oidc-session={}", "x".repeat(5000)),
    ] {
        assert!(
            is_redirect_to_login(&get(&mut svc, "/me", &[cookie]).await),
            "{cookie:.40}"
        );
    }
}

#[tokio::test]
async fn a_record_copied_to_another_key_is_not_accepted() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    // Someone with access to the store copies the record under the key of an identifier they
    // made up.
    let record = store.load(&key_of(&cookie)).await.unwrap().unwrap();
    let forged = "oidc-session=made-up-identifier";
    store
        .create(
            &key_of(forged),
            NewSession::new(record.data, Duration::from_secs(600)),
        )
        .await
        .unwrap();

    assert!(is_redirect_to_login(&get(&mut svc, "/me", &[forged]).await));
}

#[tokio::test]
async fn a_session_ends_after_the_idle_timeout() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let config = store_config(&idp, &store).with_session_idle_timeout(Duration::from_secs(1));
    let mut svc = service(config);
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );

    thread::sleep(Duration::from_millis(2100));

    assert!(is_redirect_to_login(
        &get(&mut svc, "/me", &[&cookie]).await
    ));
    assert!(
        store.load(&key_of(&cookie)).await.unwrap().is_none(),
        "the record is deleted"
    );
}

#[tokio::test]
async fn a_session_ends_at_its_absolute_limit() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let config = store_config(&idp, &store).with_session_max_age(Duration::from_secs(1));
    let mut svc = service(config);
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );

    thread::sleep(Duration::from_millis(2100));

    assert!(is_redirect_to_login(
        &get(&mut svc, "/me", &[&cookie]).await
    ));
}

#[tokio::test]
async fn a_used_session_is_written_back_after_a_quarter_of_the_idle_timeout() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let config = store_config(&idp, &store).with_session_idle_timeout(Duration::from_secs(4));
    let mut svc = service(config);
    let cookie = session_cookie(&mut svc, &idp).await;

    // Right away, nothing is written.
    get(&mut svc, "/me", &[&cookie]).await;
    assert_eq!(
        store.load(&key_of(&cookie)).await.unwrap().unwrap().version,
        1
    );

    // After a second the use is recorded, which keeps the session from going idle.
    thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );
    assert_eq!(
        store.load(&key_of(&cookie)).await.unwrap().unwrap().version,
        2
    );
}

#[tokio::test]
async fn the_default_lifetimes_depend_on_where_the_session_is_kept() {
    let idp = Idp::start();
    let max_age = |response: &Response| {
        set_cookies(response)
            .into_iter()
            .find(|c| c.starts_with("oidc-session="))
            .and_then(|c| {
                c.split("Max-Age=")
                    .nth(1)
                    .map(|v| v.split(';').next().unwrap().to_string())
            })
            .unwrap()
    };
    let store = Arc::new(InMemorySessionStore::new());

    let mut stored = service(store_config(&idp, &store));
    assert_eq!(max_age(&log_in(&mut stored, &idp).await), "21600");

    let mut stateless = service(config_for(&idp));
    assert_eq!(max_age(&log_in(&mut stateless, &idp).await), "1800");

    let mut explicit =
        service(store_config(&idp, &store).with_session_max_age(Duration::from_secs(120)));
    assert_eq!(max_age(&log_in(&mut explicit, &idp).await), "120");
}

#[tokio::test]
async fn an_access_token_that_does_not_fit_the_at_hash_refuses_the_login() {
    let idp = Idp::start();
    idp.state.lock().unwrap().at_hash = AtHash::Wrong;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));

    let response = log_in(&mut svc, &idp).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_pair(&response, "oidc-session").is_none());
    assert!(text(response).await.contains("at_hash"));
}

#[tokio::test]
async fn an_access_token_that_fits_the_at_hash_is_accepted() {
    let idp = Idp::start();
    idp.state.lock().unwrap().at_hash = AtHash::Correct;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));

    let cookie = session_cookie(&mut svc, &idp).await;

    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access"
    );
}

#[tokio::test]
async fn the_at_hash_is_not_checked_when_no_token_is_kept() {
    // Without a store the access token is thrown away, so a wrong claim cannot hurt.
    let idp = Idp::start();
    idp.state.lock().unwrap().at_hash = AtHash::Wrong;
    let mut svc = service(config_for(&idp));

    let response = log_in(&mut svc, &idp).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

// ---- stores that misbehave --------------------------------------------------------------

/// A store that ignores the lifetime it is given, so only the layer can end a session.
struct ForgetfulStore(InMemorySessionStore);

impl SessionStore for ForgetfulStore {
    fn create<'a>(&'a self, key: &'a str, session: NewSession) -> StoreFuture<'a, ()> {
        let forever = NewSession::new(session.data, Duration::from_secs(24 * 3600))
            .with_index(session.subject_key, session.sid_key);
        self.0.create(key, forever)
    }
    fn load<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<StoredSession>> {
        self.0.load(key)
    }
    fn replace<'a>(
        &'a self,
        key: &'a str,
        version: u64,
        data: Vec<u8>,
    ) -> StoreFuture<'a, ReplaceOutcome> {
        self.0.replace(key, version, data)
    }
    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        self.0.delete(key)
    }
    fn delete_by_subject<'a>(&'a self, subject_key: &'a str) -> StoreFuture<'a, usize> {
        self.0.delete_by_subject(subject_key)
    }
    fn delete_by_sid<'a>(&'a self, sid_key: &'a str) -> StoreFuture<'a, usize> {
        self.0.delete_by_sid(sid_key)
    }
}

#[tokio::test]
async fn the_layer_ends_a_session_at_its_limit_even_if_the_store_does_not() {
    let idp = Idp::start();
    let config = config_for(&idp)
        .with_session_store(Arc::new(ForgetfulStore(InMemorySessionStore::new())))
        .with_session_max_age(Duration::from_secs(1));
    let mut svc = service(config);
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );

    thread::sleep(Duration::from_millis(2100));

    assert!(is_redirect_to_login(
        &get(&mut svc, "/me", &[&cookie]).await
    ));
}

/// A store that cannot create sessions.
struct FailingStore;

impl SessionStore for FailingStore {
    fn create(&self, _: &str, _: NewSession) -> StoreFuture<'_, ()> {
        Box::pin(async { Err(StoreError::backend("db-password-hunter2 refused")) })
    }
    fn load(&self, _: &str) -> StoreFuture<'_, Option<StoredSession>> {
        Box::pin(async { Err(StoreError::backend("down")) })
    }
    fn replace(&self, _: &str, _: u64, _: Vec<u8>) -> StoreFuture<'_, ReplaceOutcome> {
        Box::pin(async { Err(StoreError::backend("down")) })
    }
    fn delete(&self, _: &str) -> StoreFuture<'_, ()> {
        Box::pin(async { Err(StoreError::backend("down")) })
    }
    fn delete_by_subject(&self, _: &str) -> StoreFuture<'_, usize> {
        Box::pin(async { Err(StoreError::backend("down")) })
    }
    fn delete_by_sid(&self, _: &str) -> StoreFuture<'_, usize> {
        Box::pin(async { Err(StoreError::backend("down")) })
    }
}

/// A store that answers every load with bytes that are not a session, and counts the deletes.
struct GarbageStore(Arc<AtomicUsize>);

impl SessionStore for GarbageStore {
    fn create(&self, _: &str, _: NewSession) -> StoreFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn load(&self, _: &str) -> StoreFuture<'_, Option<StoredSession>> {
        Box::pin(async { Ok(Some(StoredSession::new(b"garbage".to_vec(), 1))) })
    }
    fn replace(&self, _: &str, _: u64, _: Vec<u8>) -> StoreFuture<'_, ReplaceOutcome> {
        Box::pin(async { Ok(ReplaceOutcome::NotFound) })
    }
    fn delete(&self, _: &str) -> StoreFuture<'_, ()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
    fn delete_by_subject(&self, _: &str) -> StoreFuture<'_, usize> {
        Box::pin(async { Ok(0) })
    }
    fn delete_by_sid(&self, _: &str) -> StoreFuture<'_, usize> {
        Box::pin(async { Ok(0) })
    }
}

#[tokio::test]
async fn a_store_that_cannot_create_the_session_fails_the_login_without_a_cookie() {
    let idp = Idp::start();
    let mut svc = service(config_for(&idp).with_session_store(Arc::new(FailingStore)));

    let response = log_in(&mut svc, &idp).await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(cookie_pair(&response, "oidc-session").is_none());
    let body = text(response).await;
    assert!(
        !body.contains("hunter2") && !body.contains("db-password"),
        "{body}"
    );
}

#[tokio::test]
async fn a_store_that_fails_to_load_means_no_session() {
    let idp = Idp::start();
    let mut svc = service(config_for(&idp).with_session_store(Arc::new(FailingStore)));

    let response = get(&mut svc, "/me", &["oidc-session=anything"]).await;

    assert!(is_redirect_to_login(&response));
}

#[tokio::test]
async fn a_record_that_cannot_be_opened_is_no_session_and_is_left_to_its_owner() {
    let idp = Idp::start();
    let deletes = Arc::new(AtomicUsize::new(0));
    let mut svc =
        service(config_for(&idp).with_session_store(Arc::new(GarbageStore(deletes.clone()))));

    let response = get(&mut svc, "/me", &["oidc-session=anything"]).await;

    assert!(is_redirect_to_login(&response));
    // It may be the record of another host that shares the store, so it is not deleted. It
    // expires with its session.
    assert_eq!(deletes.load(Ordering::SeqCst), 0);
}

// ---- revoking the tokens at logout ---------------------------------------------------------

fn revocations(idp: &Idp) -> Vec<String> {
    idp.state.lock().unwrap().revocations.clone()
}

/// A provider whose logins give a refresh token.
fn idp_with_refresh_token() -> Idp {
    let idp = Idp::start();
    idp.state.lock().unwrap().refresh_token = Some("refresh-0".to_string());
    idp
}

#[tokio::test]
async fn a_logout_revokes_the_refresh_token_and_the_access_token_at_the_provider() {
    let idp = idp_with_refresh_token();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let response = sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let sent = revocations(&idp);
    assert_eq!(sent.len(), 2, "{sent:?}");
    // The refresh token goes first, because it is the one that can get new tokens.
    assert!(sent[0].contains("token=refresh-0"), "{}", sent[0]);
    assert!(
        sent[0].contains("token_type_hint=refresh_token"),
        "{}",
        sent[0]
    );
    assert!(sent[1].contains("token=access&"), "{}", sent[1]);
    assert!(
        sent[1].contains("token_type_hint=access_token"),
        "{}",
        sent[1]
    );
    // The client authenticates, as at the token endpoint.
    assert!(
        sent[0]
            .to_ascii_lowercase()
            .contains("authorization: basic ")
    );
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
}

#[tokio::test]
async fn a_client_that_sends_its_secret_in_the_form_does_so_for_the_revocation_too() {
    let idp = idp_with_refresh_token();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(
        store_config(&idp, &store).with_client_auth(axum_oidc_auth::login::ClientAuth::Post),
    );
    let cookie = session_cookie(&mut svc, &idp).await;

    sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    let sent = revocations(&idp);
    assert!(
        sent[0].contains("client_secret=client-secret-for-tests"),
        "{}",
        sent[0]
    );
    assert!(
        sent[0].contains(&format!("client_id={CLIENT_ID}")),
        "{}",
        sent[0]
    );
    assert!(
        !sent[0].to_ascii_lowercase().contains("authorization:"),
        "{}",
        sent[0]
    );
}

#[tokio::test]
async fn a_public_client_names_itself_without_a_secret() {
    let idp = idp_with_refresh_token();
    let store = Arc::new(InMemorySessionStore::new());
    let config = Setup::new(&idp.base, "http://127.0.0.1:3000/auth/callback", SECRET)
        .with_session_store(store.clone());
    let mut svc = service(config);
    let cookie = session_cookie(&mut svc, &idp).await;

    sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    let sent = revocations(&idp);
    assert_eq!(sent.len(), 2);
    assert!(
        sent[0].contains(&format!("client_id={CLIENT_ID}")),
        "{}",
        sent[0]
    );
    assert!(!sent[0].contains("client_secret"), "{}", sent[0]);
}

#[tokio::test]
async fn without_a_refresh_token_only_the_access_token_is_revoked() {
    let idp = Idp::start();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    let sent = revocations(&idp);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(
        sent[0].contains("token_type_hint=access_token"),
        "{}",
        sent[0]
    );
}

#[tokio::test]
async fn nothing_is_revoked_when_there_are_no_tokens_or_no_session() {
    // The provider issued no access token and no refresh token.
    let idp = Idp::start();
    idp.state.lock().unwrap().omit_access_token = true;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    sign_out(&mut svc, "/auth/logout", &[&cookie]).await;
    assert!(revocations(&idp).is_empty());

    // A logout without a session, and with a cookie that names none.
    let idp = idp_with_refresh_token();
    let mut svc = service(store_config(&idp, &store));
    sign_out(&mut svc, "/auth/logout", &[]).await;
    sign_out(&mut svc, "/auth/logout", &["oidc-session=never-issued"]).await;
    assert!(revocations(&idp).is_empty());
}

#[tokio::test]
async fn a_session_in_a_cookie_has_no_tokens_to_revoke() {
    let idp = idp_with_refresh_token();
    let mut svc = service(config_for(&idp));
    let cookie = session_cookie(&mut svc, &idp).await;

    let response = sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(revocations(&idp).is_empty());
}

#[tokio::test]
async fn the_revocation_can_be_switched_off() {
    let idp = idp_with_refresh_token();
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store).with_token_revocation(false));
    let cookie = session_cookie(&mut svc, &idp).await;

    sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    assert!(revocations(&idp).is_empty());
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
}

#[tokio::test]
async fn a_provider_that_refuses_the_revocation_does_not_stop_the_logout() {
    let idp = idp_with_refresh_token();
    idp.state.lock().unwrap().revoke_response = Some((
        "503 Service Unavailable".to_string(),
        r#"{"error":"temporarily_unavailable"}"#.to_string(),
    ));
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let response = sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let target = response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        target.starts_with(&format!("{}/logout?", idp.base)),
        "{target}"
    );
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
    assert_eq!(revocations(&idp).len(), 2, "both tokens are tried");
    assert!(is_redirect_to_login(
        &get(&mut svc, "/me", &[&cookie]).await
    ));
}

#[tokio::test]
async fn a_provider_that_is_too_slow_to_revoke_does_not_hold_up_the_logout() {
    let idp = idp_with_refresh_token();
    idp.state.lock().unwrap().revoke_delay_ms = 8000;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let started = std::time::Instant::now();
    let response = sign_out(&mut svc, "/auth/logout", &[&cookie]).await;

    assert!(
        started.elapsed() < Duration::from_secs(7),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
}

#[tokio::test]
async fn the_session_is_gone_before_the_provider_is_asked() {
    // A store that fails the load after the first one cannot show the order, so the check is
    // that the cookie does not work while the provider is still busy with the revocation.
    let idp = idp_with_refresh_token();
    idp.state.lock().unwrap().revoke_delay_ms = 500;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    let mut other = svc.clone();
    let cookie_of_other = cookie.clone();

    let logout = tokio::spawn(async move {
        sign_out(&mut svc, "/auth/logout", &[&cookie])
            .await
            .status()
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    let during = get(&mut other, "/me", &[&cookie_of_other]).await;

    assert!(
        is_redirect_to_login(&during),
        "the session lived on during the revocation"
    );
    assert_eq!(logout.await.unwrap(), StatusCode::SEE_OTHER);
}
