//! The store behind the real login layer, with two "instances" that share one database: a login, a
//! refresh, a logout and a back-channel logout, against the mock provider of the main crate.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![allow(dead_code)]

#[path = "../../axum-oidc-auth/tests/common/mod.rs"]
mod common;
mod support;

use std::{convert::Infallible, future::Future, pin::Pin, sync::Arc};

use axum_core::{
    body::Body,
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use axum_oidc_auth::{Host, OidcAuth, builder::LoginService, login::Session};
use axum_oidc_auth_postgres::PostgresSessionStore;
use common::{CLIENT_ID, CODE, Idp};
use http::{Method, StatusCode, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use support::Db;
use tower::{Layer, Service};

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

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
            let session = match Session::<User>::from_request_parts(&mut parts, &()).await {
                Ok(session) => session,
                Err(rejection) => return Ok(rejection.into_response()),
            };
            let body = match parts.uri.path() {
                "/token" => match session.access_token() {
                    Ok(token) => format!("token:{token}"),
                    Err(error) => format!("error:{error}"),
                },
                _ => format!("user:{}", session.claims.sub),
            };
            Ok(body.into_response())
        })
    }
}

type Svc = LoginService<App, User>;

/// An instance of the application: its own layer, and the store that all instances share.
fn instance(idp: &Idp, store: &PostgresSessionStore) -> Svc {
    let host = Host::builder("127.0.0.1:3000")
        .provider(idp.base.as_str())
        .login(|l| {
            l.confidential_client(CLIENT_ID, "client-secret-for-tests")
                .redirect_uri("http://127.0.0.1:3000/auth/callback")
                .session_secret(SECRET)
                .session_store(Arc::new(store.clone()), |s| s)
        });
    OidcAuth::builder()
        .host(host)
        .build()
        .unwrap()
        .login_layer::<User>()
        .unwrap()
        .layer(App)
}

async fn get(svc: &mut Svc, uri: &str, cookie: Option<&str>) -> Response {
    let mut request = Request::builder().method(Method::GET).uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    svc.call(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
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

fn param(url: &str, key: &str) -> String {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .unwrap()
        .1
        .into_owned()
}

/// Logs in at `svc` and returns the session cookie.
async fn log_in(svc: &mut Svc, idp: &Idp) -> String {
    let response = get(svc, "/auth?return_to=/me", None).await;
    let location = response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string();
    {
        let mut state = idp.state.lock().unwrap();
        state.nonce = param(&location, "nonce");
        state.challenge = param(&location, "code_challenge");
    }
    let login_cookie = cookie_pair(&response, "oidc-login").unwrap();
    let callback = format!(
        "/auth/callback?code={CODE}&state={}",
        param(&location, "state")
    );
    let response = get(svc, &callback, Some(&login_cookie)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    cookie_pair(&response, "oidc-session").unwrap()
}

async fn alive(svc: &mut Svc, cookie: &str) -> bool {
    get(svc, "/me", Some(cookie)).await.status() == StatusCode::OK
}

/// How many rows the table has.
async fn sessions_in_server(db: &Db) -> i64 {
    db.count().await
}

#[tokio::test]
async fn a_login_at_one_instance_is_a_login_at_the_other() {
    let Some(db) = support::database("layer_login").await else {
        return;
    };
    let store = db.store.clone();
    let idp = Idp::start();
    let (mut a, mut b) = (instance(&idp, &store), instance(&idp, &store));

    let cookie = log_in(&mut a, &idp).await;

    assert_eq!(sessions_in_server(&db).await, 1);
    assert_eq!(
        text(get(&mut b, "/me", Some(&cookie)).await).await,
        "user:user-1"
    );
    assert!(alive(&mut a, &cookie).await);
    db.drop_table().await;
}

#[tokio::test]
async fn a_logout_at_one_instance_ends_the_session_at_the_other() {
    let Some(db) = support::database("layer_logout").await else {
        return;
    };
    let store = db.store.clone();
    let idp = Idp::start();
    let (mut a, mut b) = (instance(&idp, &store), instance(&idp, &store));
    let cookie = log_in(&mut a, &idp).await;

    let response = get(&mut b, "/auth/logout", Some(&cookie)).await;

    assert!(response.status().is_redirection());
    assert!(!alive(&mut a, &cookie).await);
    assert_eq!(sessions_in_server(&db).await, 0);
    db.drop_table().await;
}

#[tokio::test]
async fn the_refresh_of_one_instance_is_used_by_the_other() {
    let Some(db) = support::database("layer_refresh").await else {
        return;
    };
    let store = db.store.clone();
    let idp = Idp::start();
    {
        let mut state = idp.state.lock().unwrap();
        state.refresh_token = Some("refresh-0".to_string());
        // Due at once with the default leeway of 30 seconds.
        state.expires_in = Some(json!(20));
    }
    let (mut a, mut b) = (instance(&idp, &store), instance(&idp, &store));
    let cookie = log_in(&mut a, &idp).await;

    let first = text(get(&mut a, "/token", Some(&cookie)).await).await;
    let second = text(get(&mut b, "/token", Some(&cookie)).await).await;

    assert_eq!(first, "token:access-refreshed-1");
    assert_eq!(second, "token:access-refreshed-1");
    assert_eq!(
        idp.state.lock().unwrap().refreshes,
        1,
        "one refresh for both"
    );
    db.drop_table().await;
}

#[tokio::test]
async fn a_back_channel_logout_at_one_instance_ends_the_sessions_of_all() {
    let Some(db) = support::database("layer_bcl").await else {
        return;
    };
    let store = db.store.clone();
    let idp = Idp::start();
    idp.state.lock().unwrap().sid = Some("sid-1".to_string());
    let (mut a, mut b) = (instance(&idp, &store), instance(&idp, &store));
    let first = log_in(&mut a, &idp).await;
    let second = log_in(&mut b, &idp).await;
    idp.state.lock().unwrap().sid = Some("sid-2".to_string());
    let other = log_in(&mut a, &idp).await;
    assert_eq!(sessions_in_server(&db).await, 3);

    let token = idp.sign(&json!({
        "iss": idp.base, "aud": CLIENT_ID, "iat": common::now(), "exp": common::now() + 120,
        "jti": "jti-1", "sid": "sid-1", "events": { EVENT: {} },
    }));
    let body = reqwest::Url::parse_with_params("http://x/", [("logout_token", token)])
        .unwrap()
        .query()
        .unwrap()
        .to_string();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/backchannel-logout")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let response = b.call(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(!alive(&mut a, &first).await);
    assert!(!alive(&mut b, &second).await);
    assert!(alive(&mut a, &other).await);
    assert_eq!(sessions_in_server(&db).await, 1);
    db.drop_table().await;
}
