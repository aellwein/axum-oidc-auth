//! The refresh of the tokens of a stored session (feature `sessions`), against a mock provider.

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
use broken_cache::BrokenCache;
use common::{AtHash, CODE, Idp};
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
                "/token-debug" => format!("{:?}", session.access_token()),
                "/email" => format!("email:{:?}", session.claims.email),
                "/ends-at" => session.expires_at.to_string(),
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

// ---- helpers for the refresh ---------------------------------------------------------------

/// A provider whose logins give a refresh token and an access token that lives `expires_in`
/// seconds. With the default leeway of 30 seconds, 20 means that the token is due right away,
/// and 3600 that it is not.
fn idp_with_refresh(expires_in: u64) -> Idp {
    let idp = Idp::start();
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_token = Some("refresh-0".to_string());
        state.expires_in = Some(serde_json::json!(expires_in));
    }
    idp
}

fn refreshes(idp: &Idp) -> usize {
    idp.state.lock().unwrap().refreshes
}

fn token_requests(idp: &Idp) -> usize {
    idp.state.lock().unwrap().token_requests.len()
}

/// What happens to the store when the layer uses it, to play what other instances do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Plain,
    /// Another instance writes the session just before the n-th load.
    BumpBeforeLoad(usize),
    /// Another instance writes the session just before the first replace.
    BumpBeforeReplace,
    /// The session is deleted (a logout) just before the first replace.
    DeleteBeforeReplace,
    /// Every replace fails.
    FailReplace,
}

struct Hooked {
    inner: InMemorySessionStore,
    mode: Mode,
    loads: AtomicUsize,
    bumped: AtomicUsize,
}

impl Hooked {
    fn new(mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            inner: InMemorySessionStore::new(),
            mode,
            loads: AtomicUsize::new(0),
            bumped: AtomicUsize::new(0),
        })
    }

    /// Writes the session as it is, which raises its version.
    async fn bump(&self, key: &str) {
        if let Ok(Some(stored)) = self.inner.load(key).await {
            let _ = self.inner.replace(key, stored.version, stored.data).await;
        }
    }
}

impl SessionStore for Hooked {
    fn create<'a>(&'a self, key: &'a str, session: NewSession) -> StoreFuture<'a, ()> {
        self.inner.create(key, session)
    }
    fn load<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<StoredSession>> {
        let key = key.to_string();
        Box::pin(async move {
            let n = self.loads.fetch_add(1, Ordering::SeqCst) + 1;
            if self.mode == Mode::BumpBeforeLoad(n) {
                self.bump(&key).await;
            }
            self.inner.load(&key).await
        })
    }
    fn replace<'a>(
        &'a self,
        key: &'a str,
        version: u64,
        data: Vec<u8>,
    ) -> StoreFuture<'a, ReplaceOutcome> {
        let key = key.to_string();
        Box::pin(async move {
            // The first replace of the layer is the refresh. Later ones come from the layer
            // noting a use, and from the bump itself.
            let first = self.bumped.fetch_add(1, Ordering::SeqCst) == 0;
            match self.mode {
                Mode::BumpBeforeReplace if first => self.bump(&key).await,
                Mode::DeleteBeforeReplace if first => {
                    let _ = self.inner.delete(&key).await;
                }
                Mode::FailReplace => return Err(StoreError::backend("down")),
                _ => {}
            }
            self.inner.replace(&key, version, data).await
        })
    }
    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        self.inner.delete(key)
    }
    fn delete_by_subject<'a>(&'a self, subject_key: &'a str) -> StoreFuture<'a, usize> {
        self.inner.delete_by_subject(subject_key)
    }
    fn delete_by_sid<'a>(&'a self, sid_key: &'a str) -> StoreFuture<'a, usize> {
        self.inner.delete_by_sid(sid_key)
    }
}

// ---- the refresh ---------------------------------------------------------------------------

#[tokio::test]
async fn a_token_that_is_about_to_expire_is_refreshed_before_the_handler_runs() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(refreshes(&idp), 0);

    let first = text(get(&mut svc, "/token", &[&cookie]).await).await;
    let second = text(get(&mut svc, "/token", &[&cookie]).await).await;

    assert_eq!(first, "token:access-refreshed-1");
    assert_eq!(second, "token:access-refreshed-1");
    assert_eq!(refreshes(&idp), 1, "the second request needs no refresh");
}

#[tokio::test]
async fn the_refresh_sends_the_refresh_token_and_authenticates_the_client() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store).with_client_secret(CLIENT_SECRET));
    let cookie = session_cookie(&mut svc, &idp).await;

    get(&mut svc, "/token", &[&cookie]).await;

    let requests = idp.state.lock().unwrap().token_requests.clone();
    let refresh = requests.last().unwrap();
    assert!(refresh.contains("grant_type=refresh_token"), "{refresh}");
    assert!(refresh.contains("refresh_token=refresh-0"), "{refresh}");
    assert!(
        refresh
            .to_ascii_lowercase()
            .contains("authorization: basic "),
        "{refresh}"
    );
    // No scope is sent, so the provider keeps the scopes that were granted.
    assert!(!refresh.contains("scope="), "{refresh}");
}

#[tokio::test]
async fn the_refreshed_session_is_stored_encrypted_and_the_next_instance_uses_it() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut first = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut first, &idp).await;
    get(&mut first, "/token", &[&cookie]).await;
    assert_eq!(refreshes(&idp), 1);

    let stored = store.load(&key_of(&cookie)).await.unwrap().unwrap();
    assert_eq!(stored.version, 2);
    assert!(!String::from_utf8_lossy(&stored.data).contains("access-refreshed-1"));

    // Another instance with the same store finds the new token and has nothing to refresh.
    let mut second = service(store_config(&idp, &store));
    assert_eq!(
        text(get(&mut second, "/token", &[&cookie]).await).await,
        "token:access-refreshed-1"
    );
    assert_eq!(refreshes(&idp), 1);
}

#[tokio::test]
async fn a_refresh_token_that_is_not_rotated_stays_in_use() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    // The token of the first refresh is due again right away, the one of the second is not.
    idp.state.lock().unwrap().refresh_expires_in = Some(serde_json::json!(20));
    get(&mut svc, "/token", &[&cookie]).await;
    idp.state.lock().unwrap().refresh_expires_in = None;
    get(&mut svc, "/token", &[&cookie]).await;
    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access-refreshed-2"
    );

    let requests = idp.state.lock().unwrap().token_requests.clone();
    let used: Vec<&String> = requests
        .iter()
        .filter(|r| r.contains("grant_type=refresh_token"))
        .collect();
    assert_eq!(used.len(), 2);
    assert!(used.iter().all(|r| r.contains("refresh_token=refresh-0")));
}

#[tokio::test]
async fn a_rotated_refresh_token_replaces_the_old_one() {
    let idp = idp_with_refresh(20);
    idp.state.lock().unwrap().refresh_rotate = true;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().refresh_expires_in = Some(serde_json::json!(20));
    get(&mut svc, "/token", &[&cookie]).await;
    idp.state.lock().unwrap().refresh_expires_in = None;
    get(&mut svc, "/token", &[&cookie]).await;
    get(&mut svc, "/token", &[&cookie]).await;

    let requests = idp.state.lock().unwrap().token_requests.clone();
    let used: Vec<&String> = requests
        .iter()
        .filter(|r| r.contains("grant_type=refresh_token"))
        .collect();
    assert_eq!(used.len(), 2);
    assert!(used[0].contains("refresh_token=refresh-0"));
    assert!(used[1].contains("refresh_token=refresh-1"), "{}", used[1]);
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );
}

#[tokio::test]
async fn a_session_without_a_known_expiry_or_without_a_refresh_token_is_never_refreshed() {
    // No expires_in: nothing says when the token ends.
    let idp = Idp::start();
    idp.state.lock().unwrap().refresh_token = Some("refresh-0".to_string());
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access"
    );

    // An expired token and no refresh token: nothing to refresh with.
    let idp = Idp::start();
    idp.state.lock().unwrap().expires_in = Some(serde_json::json!(0));
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "error:the access token has expired"
    );
    assert_eq!(refreshes(&idp), 0);
    assert_eq!(token_requests(&idp), 1, "only the login asked the provider");
}

#[tokio::test]
async fn the_leeway_decides_how_early_the_token_is_refreshed() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store).with_refresh_leeway(Duration::ZERO));
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access"
    );
    assert_eq!(refreshes(&idp), 0);

    let idp = idp_with_refresh(3600);
    let mut svc =
        service(store_config(&idp, &store).with_refresh_leeway(Duration::from_secs(2 * 3600)));
    let cookie = session_cookie(&mut svc, &idp).await;
    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access-refreshed-1"
    );
}

#[tokio::test]
async fn the_claims_stay_when_the_answer_has_no_id_token() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    get(&mut svc, "/token", &[&cookie]).await;

    assert_eq!(refreshes(&idp), 1);
    assert_eq!(
        text(get(&mut svc, "/email", &[&cookie]).await).await,
        r#"email:Some("user@example.com")"#
    );
}

#[tokio::test]
async fn the_claims_are_renewed_from_the_id_token_of_a_refresh() {
    let idp = idp_with_refresh(20);
    idp.state.lock().unwrap().refresh_id_token = true;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    get(&mut svc, "/token", &[&cookie]).await;

    assert_eq!(
        text(get(&mut svc, "/email", &[&cookie]).await).await,
        r#"email:Some("renewed@example.com")"#
    );
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );
}

#[tokio::test]
async fn an_id_token_for_another_subject_ends_the_session() {
    let idp = idp_with_refresh(20);
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_id_token = true;
        state.refresh_sub = Some("someone-else".to_string());
    }
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let response = get(&mut svc, "/me", &[&cookie]).await;

    assert!(is_redirect_to_login(&response));
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
}

#[tokio::test]
async fn an_id_token_of_a_refresh_with_a_wrong_at_hash_ends_the_session() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_id_token = true;
        state.at_hash = AtHash::Wrong;
    }

    let response = get(&mut svc, "/me", &[&cookie]).await;

    assert!(is_redirect_to_login(&response));
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
}

#[tokio::test]
async fn an_id_token_of_a_refresh_with_a_right_at_hash_is_accepted() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_id_token = true;
        state.at_hash = AtHash::Correct;
    }

    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access-refreshed-1"
    );
}

#[tokio::test]
async fn an_id_token_that_is_not_signed_by_the_provider_ends_the_session() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_id_token = true;
        // The ID token of a refresh is for another client.
        state.audience = Some("another-client".to_string());
    }

    assert!(is_redirect_to_login(
        &get(&mut svc, "/me", &[&cookie]).await
    ));
}

#[tokio::test]
async fn the_lifetime_of_the_refresh_token_caps_the_end_of_the_session() {
    let idp = idp_with_refresh(20);
    idp.state.lock().unwrap().refresh_token_lifetime = Some(serde_json::json!(100));
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let after: u64 = text(get(&mut svc, "/ends-at", &[&cookie]).await)
        .await
        .parse()
        .unwrap();

    assert!(after <= common::now() + 100, "{after}");
    assert!(after > common::now() + 90, "{after}");
}

#[tokio::test]
async fn a_lifetime_of_zero_is_an_offline_token_without_an_end() {
    let idp = idp_with_refresh(20);
    idp.state.lock().unwrap().refresh_token_lifetime = Some(serde_json::json!(0));
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    get(&mut svc, "/token", &[&cookie]).await;

    let ends_at: u64 = text(get(&mut svc, "/ends-at", &[&cookie]).await)
        .await
        .parse()
        .unwrap();
    assert!(ends_at > common::now() + 5 * 3600, "{ends_at}");
}

#[tokio::test]
async fn a_refresh_never_extends_the_absolute_limit() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let config = store_config(&idp, &store).with_session_max_age(Duration::from_secs(100));
    let mut svc = service(config);
    let cookie = session_cookie(&mut svc, &idp).await;
    let logged_in = common::now();
    // A refresh that started the session again would end it later than that.
    thread::sleep(Duration::from_millis(1100));

    get(&mut svc, "/token", &[&cookie]).await;

    assert_eq!(refreshes(&idp), 1);
    let ends_at: u64 = text(get(&mut svc, "/ends-at", &[&cookie]).await)
        .await
        .parse()
        .unwrap();
    assert!(ends_at <= logged_in + 100, "{ends_at} {logged_in}");
}

// ---- refused grants ------------------------------------------------------------------------

#[tokio::test]
async fn a_refused_refresh_token_ends_the_session() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    // The refresh token was revoked at the provider.
    idp.state.lock().unwrap().valid_refresh_token = None;

    let response = get(&mut svc, "/me", &[&cookie]).await;

    assert!(is_redirect_to_login(&response));
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
    // A request that is no GET is answered with 401, as for any missing session.
    assert!(is_redirect_to_login(
        &get(&mut svc, "/me", &[&cookie]).await
    ));
}

#[tokio::test]
async fn an_error_code_that_is_not_invalid_grant_is_a_refusal_too() {
    for body in [r#"{"error":"invalid_token"}"#, "{}"] {
        let idp = idp_with_refresh(20);
        let store = Arc::new(InMemorySessionStore::new());
        let mut svc = service(store_config(&idp, &store));
        let cookie = session_cookie(&mut svc, &idp).await;
        idp.state.lock().unwrap().token_response =
            Some(("400 Bad Request".to_string(), body.to_string()));

        let response = get(&mut svc, "/me", &[&cookie]).await;

        assert!(is_redirect_to_login(&response), "{body}");
        assert!(
            store.load(&key_of(&cookie)).await.unwrap().is_none(),
            "{body}"
        );
    }
}

#[tokio::test]
async fn a_refusal_after_another_instance_rotated_the_token_does_not_end_the_session() {
    let idp = idp_with_refresh(20);
    // The refresh is refused because the token was rotated since this instance read it.
    // The store shows that: the session was written between the grant and the next look.
    let store = Hooked::new(Mode::BumpBeforeLoad(3));
    let mut svc = service(config_for(&idp).with_session_store(store.clone()));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().valid_refresh_token = None;

    let response = get(&mut svc, "/me", &[&cookie]).await;

    assert_eq!(text(response).await, "user:user-1");
    assert!(store.inner.load(&key_of(&cookie)).await.unwrap().is_some());
}

// ---- failures that may pass ----------------------------------------------------------------

#[tokio::test]
async fn a_provider_that_is_down_keeps_the_session_and_reports_the_failure() {
    let idp = idp_with_refresh(0);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().token_response =
        Some(("503 Service Unavailable".to_string(), "{}".to_string()));

    let token = text(get(&mut svc, "/token-debug", &[&cookie]).await).await;

    assert_eq!(
        token,
        "Err(RefreshFailed(ProviderError { status: Some(503) }))"
    );
    // The identity is still good, and the record was not touched.
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_some());
}

#[tokio::test]
async fn a_server_error_code_is_no_refusal() {
    let idp = idp_with_refresh(0);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().token_response = Some((
        "400 Bad Request".to_string(),
        r#"{"error":"temporarily_unavailable"}"#.to_string(),
    ));

    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );
}

#[tokio::test]
async fn the_display_of_the_failure_tells_what_went_wrong() {
    let idp = idp_with_refresh(0);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().token_response =
        Some(("503 Service Unavailable".to_string(), "{}".to_string()));

    let shown = text(get(&mut svc, "/token", &[&cookie]).await).await;

    assert!(shown.starts_with("error:the access token has expired and could not be refreshed"));
    assert!(shown.contains("503"), "{shown}");
}

#[tokio::test]
async fn a_failed_refresh_is_not_tried_again_right_away_but_after_a_while() {
    let idp = idp_with_refresh(0);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().token_response =
        Some(("503 Service Unavailable".to_string(), "{}".to_string()));
    let after_login = token_requests(&idp);

    for _ in 0..5 {
        get(&mut svc, "/token", &[&cookie]).await;
    }
    assert_eq!(
        token_requests(&idp),
        after_login + 1,
        "one try, the rest is held back"
    );

    // The provider recovers, and the next try after the waiting time works.
    idp.state.lock().unwrap().token_response = None;
    thread::sleep(Duration::from_millis(5200));
    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access-refreshed-1"
    );
}

#[tokio::test]
async fn an_answer_without_an_access_token_is_a_failure_that_may_pass() {
    let idp = idp_with_refresh(0);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().token_response = Some((
        "200 OK".to_string(),
        r#"{"token_type":"Bearer"}"#.to_string(),
    ));

    assert_eq!(
        text(get(&mut svc, "/token-debug", &[&cookie]).await).await,
        "Err(RefreshFailed(ProviderError { status: None }))"
    );
    assert_eq!(
        text(get(&mut svc, "/me", &[&cookie]).await).await,
        "user:user-1"
    );
}

// ---- several requests and several instances ------------------------------------------------

#[tokio::test]
async fn parallel_requests_cause_one_refresh() {
    let idp = idp_with_refresh(20);
    idp.state.lock().unwrap().refresh_delay_ms = 300;
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    let mut requests = Vec::new();
    for _ in 0..10 {
        let mut svc = svc.clone();
        let cookie = cookie.clone();
        requests.push(tokio::spawn(async move {
            text(get(&mut svc, "/token", &[&cookie]).await).await
        }));
    }
    for request in requests {
        assert_eq!(request.await.unwrap(), "token:access-refreshed-1");
    }

    assert_eq!(refreshes(&idp), 1);
}

#[tokio::test]
async fn two_instances_that_refresh_at_once_end_with_one_session_that_works() {
    let idp = idp_with_refresh(20);
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_rotate = true;
        state.refresh_delay_ms = 200;
    }
    let store = Arc::new(InMemorySessionStore::new());
    let mut a = service(store_config(&idp, &store));
    let mut b = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut a, &idp).await;

    let (cookie_a, cookie_b) = (cookie.clone(), cookie.clone());
    let one = tokio::spawn(async move { text(get(&mut a, "/token", &[&cookie_a]).await).await });
    let two = tokio::spawn(async move { text(get(&mut b, "/token", &[&cookie_b]).await).await });

    // The provider rotates, so only one of the refreshes works. The other instance finds out
    // that the token it used is spent, and takes the session the first one stored.
    assert_eq!(one.await.unwrap(), "token:access-refreshed-1");
    assert_eq!(two.await.unwrap(), "token:access-refreshed-1");
    assert_eq!(refreshes(&idp), 1);
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_some());
}

#[tokio::test]
async fn the_tokens_of_the_instance_that_loses_the_write_are_not_stored() {
    let idp = idp_with_refresh(20);
    let store = Hooked::new(Mode::BumpBeforeReplace);
    let mut svc = service(config_for(&idp).with_session_store(store.clone()));
    let cookie = session_cookie(&mut svc, &idp).await;

    // The write of the refresh loses against another one. The session of the other one is used.
    let token = text(get(&mut svc, "/token", &[&cookie]).await).await;

    assert_eq!(token, "token:access");
    let stored = store.inner.load(&key_of(&cookie)).await.unwrap().unwrap();
    assert_eq!(stored.version, 2, "only the other write is in the store");
}

#[tokio::test]
async fn a_logout_during_the_refresh_leaves_the_session_deleted() {
    let idp = idp_with_refresh(20);
    let store = Hooked::new(Mode::DeleteBeforeReplace);
    let mut svc = service(config_for(&idp).with_session_store(store.clone()));
    let cookie = session_cookie(&mut svc, &idp).await;

    let response = get(&mut svc, "/me", &[&cookie]).await;

    assert!(is_redirect_to_login(&response));
    assert!(
        store.inner.load(&key_of(&cookie)).await.unwrap().is_none(),
        "the refresh brought the session back"
    );
}

#[tokio::test]
async fn a_store_that_cannot_write_the_refresh_still_serves_the_request() {
    let idp = idp_with_refresh(20);
    let store = Hooked::new(Mode::FailReplace);
    let mut svc = service(config_for(&idp).with_session_store(store.clone()));
    let cookie = session_cookie(&mut svc, &idp).await;

    assert_eq!(
        text(get(&mut svc, "/token", &[&cookie]).await).await,
        "token:access-refreshed-1"
    );
}

// ---- the userinfo endpoint -----------------------------------------------------------------

fn userinfo_config(idp: &Idp, store: &Arc<InMemorySessionStore>) -> Setup {
    store_config(idp, store).with_userinfo(true)
}

fn userinfos(idp: &Idp) -> Vec<String> {
    idp.state.lock().unwrap().userinfos.clone()
}

#[tokio::test]
async fn the_login_completes_the_claims_from_the_userinfo_endpoint() {
    let idp = idp_with_refresh(3600);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(userinfo_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    assert_eq!(
        text(get(&mut svc, "/email", &[&cookie]).await).await,
        r#"email:Some("info@example.com")"#
    );
    let requests = userinfos(&idp);
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /userinfo "));
    assert!(
        requests[0]
            .to_lowercase()
            .contains("authorization: bearer access\r\n")
    );
}

#[tokio::test]
async fn the_userinfo_endpoint_is_not_asked_unless_it_is_switched_on() {
    let idp = idp_with_refresh(3600);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;

    assert!(userinfos(&idp).is_empty());
    assert_eq!(
        text(get(&mut svc, "/email", &[&cookie]).await).await,
        r#"email:Some("user@example.com")"#
    );
}

#[tokio::test]
async fn a_session_in_a_cookie_gets_the_userinfo_claims_too() {
    let idp = Idp::start();
    let mut svc = service(config_for(&idp).with_userinfo(true));
    let cookie = session_cookie(&mut svc, &idp).await;

    assert_eq!(
        text(get(&mut svc, "/email", &[&cookie]).await).await,
        r#"email:Some("info@example.com")"#
    );
}

#[tokio::test]
async fn nothing_is_asked_when_the_provider_issued_no_access_token() {
    let idp = Idp::start();
    idp.state.lock().unwrap().omit_access_token = true;
    let mut svc = service(config_for(&idp).with_userinfo(true));
    let cookie = session_cookie(&mut svc, &idp).await;

    assert!(userinfos(&idp).is_empty());
    assert_eq!(
        text(get(&mut svc, "/email", &[&cookie]).await).await,
        r#"email:Some("user@example.com")"#
    );
}

#[tokio::test]
async fn a_login_is_refused_when_the_userinfo_endpoint_fails() {
    let idp = Idp::start();
    idp.state.lock().unwrap().userinfo_response = Some((
        "503 Service Unavailable".to_string(),
        r#"{"error":"temporarily_unavailable"}"#.to_string(),
    ));
    let mut svc = service(config_for(&idp).with_userinfo(true));

    let response = log_in(&mut svc, &idp).await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn a_login_is_refused_when_the_userinfo_answer_is_for_another_subject() {
    let idp = Idp::start();
    idp.state.lock().unwrap().userinfo_response = Some((
        "200 OK".to_string(),
        r#"{"sub":"someone-else","email":"evil@example.com"}"#.to_string(),
    ));
    let mut svc = service(config_for(&idp).with_userinfo(true));

    let response = log_in(&mut svc, &idp).await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(cookie_pair(&response, "oidc-session").is_none());
}

#[tokio::test]
async fn a_userinfo_answer_without_a_subject_or_that_is_no_object_is_refused() {
    for answer in [
        r#"{"email":"a@example.com"}"#,
        r#"["user-1"]"#,
        "eyJhbGciOi.signed.jwt",
    ] {
        let idp = Idp::start();
        idp.state.lock().unwrap().userinfo_response =
            Some(("200 OK".to_string(), answer.to_string()));
        let mut svc = service(config_for(&idp).with_userinfo(true));

        let response = log_in(&mut svc, &idp).await;

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{answer}");
    }
}

#[tokio::test]
async fn the_refresh_renews_the_claims_from_the_userinfo_endpoint() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(userinfo_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().userinfo_response = Some((
        "200 OK".to_string(),
        r#"{"sub":"user-1","email":"later@example.com"}"#.to_string(),
    ));

    get(&mut svc, "/token", &[&cookie]).await;

    assert_eq!(refreshes(&idp), 1);
    let requests = userinfos(&idp);
    assert_eq!(requests.len(), 2);
    assert!(
        requests[1]
            .to_lowercase()
            .contains("authorization: bearer access-refreshed-1\r\n")
    );
    assert_eq!(
        text(get(&mut svc, "/email", &[&cookie]).await).await,
        r#"email:Some("later@example.com")"#
    );
}

#[tokio::test]
async fn a_refresh_keeps_the_claims_when_the_userinfo_endpoint_fails() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(userinfo_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().userinfo_response =
        Some(("500 Internal Server Error".to_string(), String::new()));

    let token = text(get(&mut svc, "/token", &[&cookie]).await).await;

    assert_eq!(token, "token:access-refreshed-1");
    assert_eq!(
        text(get(&mut svc, "/email", &[&cookie]).await).await,
        r#"email:Some("info@example.com")"#
    );
}

#[tokio::test]
async fn a_userinfo_answer_for_another_subject_ends_the_session_at_a_refresh() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(userinfo_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    idp.state.lock().unwrap().userinfo_response = Some((
        "200 OK".to_string(),
        r#"{"sub":"someone-else","email":"evil@example.com"}"#.to_string(),
    ));

    let response = get(&mut svc, "/me", &[&cookie]).await;

    assert!(is_redirect_to_login(&response));
    assert!(store.load(&key_of(&cookie)).await.unwrap().is_none());
}

// ---- dropped requests and the tower contract -----------------------------------------------

#[tokio::test]
async fn a_refresh_is_finished_when_its_request_is_dropped() {
    let idp = idp_with_refresh(20);
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store));
    let cookie = session_cookie(&mut svc, &idp).await;
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_rotate = true;
        state.refresh_delay_ms = 300;
    }

    // The client gives up while the provider answers.
    let cookies = [cookie.as_str()];
    let request = get(&mut svc, "/me", &cookies);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), request)
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(600)).await;

    let response = get(&mut svc, "/token", &[&cookie]).await;
    assert_eq!(text(response).await, "token:access-refreshed-1");
    assert_eq!(idp.state.lock().unwrap().refreshes, 1);
}

#[tokio::test]
async fn the_inner_service_that_was_made_ready_is_the_one_that_is_called() {
    let idp = Idp::start();
    // Panics if it is called without `poll_ready`.
    let mut svc = config_for(&idp)
        .layer::<User>()
        .layer(tower::limit::ConcurrencyLimit::new(App, 1));

    for _ in 0..2 {
        std::future::poll_fn(|cx| Service::<Request>::poll_ready(&mut svc, cx))
            .await
            .unwrap();
        let request = Request::builder().uri("/me").body(Body::empty()).unwrap();
        let response = svc.call(request).await.unwrap();
        assert!(is_redirect_to_login(&response));
    }
}

/// A refresh that returns an ID token which then cannot be checked, because of what the cache
/// answers. The provider did its part, but the user gets no token, only the general failure.
async fn refresh_with_a_broken_cache(spoil: fn(&BrokenCache)) {
    let idp = idp_with_refresh(0);
    idp.state.lock().unwrap().refresh_id_token = true;
    let cache = Arc::new(BrokenCache::default());
    let store = Arc::new(InMemorySessionStore::new());
    let mut svc = service(store_config(&idp, &store).with_cache(cache.clone()));
    let cookie = session_cookie(&mut svc, &idp).await;
    spoil(&cache);

    let shown = text(get(&mut svc, "/token", &[&cookie]).await).await;

    assert_eq!(refreshes(&idp), 1);
    assert!(
        shown.starts_with("error:the access token has expired and could not be refreshed"),
        "{shown}"
    );
}

#[tokio::test]
async fn a_refresh_whose_id_token_cannot_be_checked_gives_no_token() {
    refresh_with_a_broken_cache(BrokenCache::garble_keys).await;
}

#[tokio::test]
async fn a_refresh_with_an_unexpected_issuer_gives_no_token() {
    refresh_with_a_broken_cache(BrokenCache::change_issuer).await;
}
