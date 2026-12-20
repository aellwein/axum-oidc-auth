//! The login flow from the first redirect to the session, against a mock provider.

use std::{
    convert::Infallible,
    future::Future,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    pin::Pin,
    sync::{Arc, Mutex},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use axum_core::{
    body::Body,
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use axum_oidc_auth::login::{
    ClientAuth, LoginConfig, OidcLoginLayer, OidcLoginService, OptionalSession, Session,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tower::{Layer, Service};

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const CLIENT_ID: &str = "notes";
const CLIENT_SECRET: &str = "client-secret-for-tests";
const CODE: &str = "the-code";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct User {
    sub: String,
    email: Option<String>,
}

// ---- mock provider ---------------------------------------------------------------------

#[derive(Default)]
struct IdpState {
    nonce: String,
    challenge: String,
    nonce_override: Option<String>,
    audience: Option<String>,
    sign_with_other_key: bool,
    token_requests: Vec<String>,
}

struct Idp {
    base: String,
    state: Arc<Mutex<IdpState>>,
}

fn url_encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn generate_key() -> (Vec<u8>, Vec<u8>) {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key generation");
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .expect("key parsing");
    (pkcs8.as_ref().to_vec(), pair.public_key().as_ref().to_vec())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn read_request(stream: &mut TcpStream) -> (String, String, String) {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "connection closed early");
        data.extend_from_slice(&chunk[..read]);
        if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let head = String::from_utf8_lossy(&data[..head_end]).to_string();
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|value| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while data.len() < head_end + length {
        let read = stream.read(&mut chunk).unwrap();
        data.extend_from_slice(&chunk[..read]);
    }
    let body = String::from_utf8_lossy(&data[head_end..head_end + length]).to_string();
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
    (head, path, body)
}

fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

fn start_idp() -> Idp {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (signing_key, public_key) = generate_key();
    let (other_signing_key, _) = generate_key();
    let jwks = serde_json::json!({"keys": [{
        "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
        "x": url_encode_b64(&public_key[1..33]),
        "y": url_encode_b64(&public_key[33..65]),
    }]})
    .to_string();
    let discovery = serde_json::json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "end_session_endpoint": format!("{base}/logout"),
        "jwks_uri": format!("{base}/jwks"),
    })
    .to_string();

    let state = Arc::new(Mutex::new(IdpState::default()));
    let shared = Arc::clone(&state);
    let issuer = base.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let (head, path, body) = read_request(&mut stream);
            match path.as_str() {
                "/.well-known/openid-configuration" => respond(&mut stream, "200 OK", &discovery),
                "/jwks" => respond(&mut stream, "200 OK", &jwks),
                "/token" => {
                    let mut state = shared.lock().unwrap();
                    state.token_requests.push(format!("{head}{body}"));
                    let form: Vec<(String, String)> =
                        reqwest::Url::parse(&format!("http://x/?{body}"))
                            .unwrap()
                            .query_pairs()
                            .map(|(k, v)| (k.into_owned(), v.into_owned()))
                            .collect();
                    let get = |key: &str| {
                        form.iter()
                            .find(|(k, _)| k == key)
                            .map(|(_, v)| v.as_str())
                            .unwrap_or_default()
                    };
                    let verifier_matches =
                        url_encode_b64(&Sha256::digest(get("code_verifier"))) == state.challenge;
                    if get("grant_type") != "authorization_code"
                        || get("code") != CODE
                        || !verifier_matches
                    {
                        respond(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"error":"invalid_grant"}"#,
                        );
                        continue;
                    }
                    let claims = serde_json::json!({
                        "iss": issuer,
                        "sub": "user-1",
                        "aud": state.audience.clone().unwrap_or_else(|| CLIENT_ID.to_string()),
                        "email": "user@example.com",
                        "nonce": state.nonce_override.clone().unwrap_or_else(|| state.nonce.clone()),
                        "iat": now(),
                        "exp": now() + 300,
                    });
                    let mut header = Header::new(Algorithm::ES256);
                    header.kid = Some("k1".to_string());
                    let key = if state.sign_with_other_key {
                        &other_signing_key
                    } else {
                        &signing_key
                    };
                    let id_token =
                        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_ec_der(key))
                            .unwrap();
                    let body = serde_json::json!({
                        "id_token": id_token,
                        "access_token": "access",
                        "token_type": "Bearer",
                    })
                    .to_string();
                    respond(&mut stream, "200 OK", &body);
                }
                _ => respond(&mut stream, "404 Not Found", "{}"),
            }
        }
    });

    Idp { base, state }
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

type Svc = OidcLoginService<App, User>;

fn config(idp: &Idp) -> LoginConfig {
    LoginConfig::new(
        &idp.base,
        CLIENT_ID,
        "http://127.0.0.1:3000/auth/callback",
        SECRET,
    )
    .unwrap()
    .with_client_secret(CLIENT_SECRET)
}

fn service(config: LoginConfig) -> Svc {
    OidcLoginLayer::<User>::new(config).layer(App)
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
    let idp = start_idp();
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
async fn every_login_uses_fresh_secrets() {
    let idp = start_idp();
    let mut svc = service(config(&idp));
    let first = query_of(&location(&get(&mut svc, "/auth", &[]).await));
    let second = query_of(&location(&get(&mut svc, "/auth", &[]).await));
    for key in ["state", "nonce", "code_challenge"] {
        assert_ne!(param(&first, key), param(&second, key), "{key}");
    }
}

#[tokio::test]
async fn a_completed_login_creates_a_session_and_returns_to_the_target() {
    let idp = start_idp();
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
    let idp = start_idp();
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
    let idp = start_idp();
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
    let idp = start_idp();
    let public = LoginConfig::new(
        &idp.base,
        CLIENT_ID,
        "http://127.0.0.1:3000/auth/callback",
        SECRET,
    )
    .unwrap();
    let mut svc = service(public);
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let request = idp.state.lock().unwrap().token_requests[0].to_ascii_lowercase();
    assert!(!request.contains("authorization:"));
    assert!(request.contains("client_id=notes"));
}

#[tokio::test]
async fn a_return_target_on_another_site_is_ignored() {
    let idp = start_idp();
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
    let idp = start_idp();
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
    let idp = start_idp();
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
    let idp = start_idp();
    let mut other = service(
        LoginConfig::new(
            &idp.base,
            CLIENT_ID,
            "http://127.0.0.1:3000/auth/callback",
            "another-secret-another-secret-12",
        )
        .unwrap(),
    );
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
    let idp = start_idp();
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
    let idp = start_idp();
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
    let idp = start_idp();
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
    let idp = start_idp();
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
async fn a_pkce_verifier_that_does_not_match_is_refused_by_the_provider() {
    let idp = start_idp();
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
    let idp = start_idp();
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
    let idp = start_idp();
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
    let idp = start_idp();
    let mut svc = service(config(&idp));
    let (login_cookie, _) = begin_login(&mut svc, &idp, "/auth").await;
    let as_session = login_cookie.replace("oidc-login=", "oidc-session=");

    let response = get(&mut svc, "/open", &[&as_session]).await;

    assert_eq!(text(response).await, "anonymous");
}

#[tokio::test]
async fn a_session_of_another_deployment_is_ignored() {
    let idp = start_idp();
    let mut svc = service(config(&idp));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let mut other = service(
        LoginConfig::new(
            &idp.base,
            CLIENT_ID,
            "http://127.0.0.1:3000/auth/callback",
            "another-secret-another-secret-12",
        )
        .unwrap(),
    );
    let response = get(&mut other, "/open", &[&session]).await;

    assert_eq!(text(response).await, "anonymous");
}

#[tokio::test]
async fn an_expired_session_is_ignored() {
    let idp = start_idp();
    let mut svc = service(config(&idp).with_session_max_age(std::time::Duration::ZERO));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let response = get(&mut svc, "/open", &[&session]).await;

    assert_eq!(text(response).await, "anonymous");
}

#[tokio::test]
async fn the_extractor_sends_a_visitor_to_the_login_and_back() {
    let idp = start_idp();
    let mut svc = service(config(&idp));

    let response = get(&mut svc, "/me?tab=2", &[]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/auth?return_to=%2Fme%3Ftab%3D2");
    let post = send(&mut svc, Method::POST, "/me", &[]).await;
    assert_eq!(post.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn required_login_protects_every_route() {
    let idp = start_idp();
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
    let idp = start_idp();
    let mut svc = service(config(&idp));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let response = get(&mut svc, "/auth/logout", &[&session]).await;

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
    let idp = start_idp();
    let mut svc = service(config(&idp).with_store_id_token_hint(false));
    let (response, _) = log_in(&mut svc, &idp, "/").await;
    let session = cookie_pair(&response, "oidc-session").unwrap();

    let response = get(&mut svc, "/auth/logout", &[&session]).await;

    assert!(
        !query_of(&location(&response))
            .iter()
            .any(|(k, _)| k == "id_token_hint")
    );
}

#[tokio::test]
async fn the_login_routes_only_accept_get() {
    let idp = start_idp();
    let mut svc = service(config(&idp));
    for path in ["/auth", "/auth/callback"] {
        let response = send(&mut svc, Method::POST, path, &[]).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
    }
}

#[tokio::test]
async fn secure_cookies_use_the_host_prefix_over_https() {
    let idp = start_idp();
    let config = LoginConfig::new(
        &idp.base,
        CLIENT_ID,
        "https://app.example/auth/callback",
        SECRET,
    )
    .unwrap();
    let mut svc = service(config);

    let response = get(&mut svc, "/auth", &[]).await;

    let cookie = set_cookies(&response).pop().unwrap();
    assert!(cookie.starts_with("__Host-oidc-login="), "{cookie}");
    assert!(cookie.contains("; Secure"));
    assert!(cookie.contains("Path=/") && !cookie.contains("Domain"));
}

#[tokio::test]
async fn an_unreachable_provider_gives_a_bad_gateway() {
    let idp = Idp {
        base: "http://127.0.0.1:1".to_string(),
        state: Arc::default(),
    };
    let mut svc = service(config(&idp));

    let response = get(&mut svc, "/auth", &[]).await;

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[test]
fn header_values_stay_valid() {
    // Guards the helper above: a redirect target is a valid header value.
    assert!(HeaderValue::from_str("/auth?return_to=%2Fdocs").is_ok());
}
