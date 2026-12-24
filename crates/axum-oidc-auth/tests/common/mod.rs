//! Test support shared by the integration tests: a mock OpenID provider.
//!
//! The provider serves a discovery document, a JWKS and a token endpoint on a loopback port.
//! Its signing keys are generated when it starts, so no private key is committed. Each test
//! binary uses a different part of it.
#![allow(dead_code)]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use sha2::{Digest, Sha256};

/// The client ID that the provider issues ID tokens for by default.
pub const CLIENT_ID: &str = "notes";
/// The authorization code that the token endpoint accepts.
pub const CODE: &str = "the-code";
/// The `kid` of the published signing key.
pub const KID: &str = "k1";

/// What the ID token says about the access token that comes with it (`at_hash`).
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum AtHash {
    /// The ID token has no `at_hash`.
    #[default]
    Absent,
    /// The `at_hash` belongs to the access token.
    Correct,
    /// The `at_hash` belongs to another access token.
    Wrong,
}

/// What the tests can change about the provider's behaviour, and what it recorded.
#[derive(Default)]
pub struct IdpState {
    pub nonce: String,
    pub challenge: String,
    pub nonce_override: Option<String>,
    pub audience: Option<String>,
    pub sign_with_other_key: bool,
    /// Status line and body that the token endpoint sends for every request, whatever it gets.
    pub token_response: Option<(String, String)>,
    /// The access token the token endpoint issues. `access` if not set.
    pub access_token: Option<String>,
    /// Do not issue an access token at all.
    pub omit_access_token: bool,
    /// The refresh token the token endpoint issues, if any.
    pub refresh_token: Option<String>,
    /// The `expires_in` the token endpoint sends, as it is sent (a number or a text).
    pub expires_in: Option<serde_json::Value>,
    pub at_hash: AtHash,
    /// The refresh token the token endpoint accepts. A login sets it to the refresh token it
    /// issued, and a rotation replaces it. Any other refresh token gets `invalid_grant`.
    pub valid_refresh_token: Option<String>,
    /// Issue a new refresh token with every refresh, and stop accepting the old one.
    pub refresh_rotate: bool,
    /// Send an ID token with the answer to a refresh.
    pub refresh_id_token: bool,
    /// The `sub` of the ID token of a refresh. `user-1` if not set.
    pub refresh_sub: Option<String>,
    /// How long the token endpoint takes to answer a refresh, in milliseconds.
    pub refresh_delay_ms: u64,
    /// The `expires_in` of the answer to a refresh, as it is sent. 3600 if not set.
    pub refresh_expires_in: Option<serde_json::Value>,
    /// The `refresh_expires_in` of the answer to a refresh, as Keycloak sends it.
    pub refresh_token_lifetime: Option<serde_json::Value>,
    /// How many refreshes the token endpoint has served.
    pub refreshes: usize,
    /// Status line and body that the revocation endpoint sends. `200 OK` and nothing if not set.
    pub revoke_response: Option<(String, String)>,
    /// How long the revocation endpoint takes to answer, in milliseconds.
    pub revoke_delay_ms: u64,
    /// Head and body of every request to the revocation endpoint.
    pub revocations: Vec<String>,
    /// The `sid` claim of the ID token of a login, if any.
    pub sid: Option<String>,
    /// The `sub` of the ID token of a login. `user-1` if not set.
    pub sub: Option<String>,
    /// Status line and body that the userinfo endpoint sends. A `200 OK` with the claims of
    /// `user-1` if not set.
    pub userinfo_response: Option<(String, String)>,
    /// Head of every request to the userinfo endpoint.
    pub userinfos: Vec<String>,
    /// Head and body of every request to the token endpoint.
    pub token_requests: Vec<String>,
    /// The path of every request the provider received.
    pub requests: Vec<String>,
    /// Keys of the discovery document that the provider leaves out, for example
    /// `token_endpoint`.
    pub without_endpoints: Vec<String>,
    /// Answer the login without an ID token.
    pub omit_id_token: bool,
    /// Claims that the ID token of a login leaves out, for example `sub`.
    pub drop_claims: Vec<String>,
    /// Claims that the ID token of a login has in addition, or with another value.
    pub extra_claims: Vec<(String, serde_json::Value)>,
}

pub struct Idp {
    pub base: String,
    pub state: Arc<Mutex<IdpState>>,
    signing_key: Arc<Vec<u8>>,
    other_signing_key: Arc<Vec<u8>>,
}

pub fn url_encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generates an ES256 key. Returns the PKCS#8 private key and the uncompressed public point.
pub fn generate_key() -> (Vec<u8>, Vec<u8>) {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key generation");
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .expect("key parsing");
    (pkcs8.as_ref().to_vec(), pair.public_key().as_ref().to_vec())
}

pub fn now() -> u64 {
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

impl Idp {
    /// Starts a provider on a free loopback port. It runs until the test process ends.
    pub fn start() -> Idp {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (signing_key, public_key) = generate_key();
        let (other_signing_key, _) = generate_key();
        let jwks = serde_json::json!({"keys": [{
            "kty": "EC", "crv": "P-256", "kid": KID, "use": "sig", "alg": "ES256",
            "x": url_encode_b64(&public_key[1..33]),
            "y": url_encode_b64(&public_key[33..65]),
        }]})
        .to_string();
        let discovery = serde_json::json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "end_session_endpoint": format!("{base}/logout"),
            "revocation_endpoint": format!("{base}/revoke"),
            "userinfo_endpoint": format!("{base}/userinfo"),
            "jwks_uri": format!("{base}/jwks"),
        })
        .to_string();

        let idp = Idp {
            base: base.clone(),
            state: Arc::new(Mutex::new(IdpState::default())),
            signing_key: Arc::new(signing_key),
            other_signing_key: Arc::new(other_signing_key),
        };

        let shared = Arc::clone(&idp.state);
        let signer = (
            Arc::clone(&idp.signing_key),
            Arc::clone(&idp.other_signing_key),
        );
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (head, path, body) = read_request(&mut stream);
                shared.lock().unwrap().requests.push(path.clone());
                match path.as_str() {
                    "/.well-known/openid-configuration" => {
                        let mut doc: serde_json::Value = serde_json::from_str(&discovery).unwrap();
                        for key in &shared.lock().unwrap().without_endpoints {
                            doc.as_object_mut().unwrap().remove(key);
                        }
                        respond(&mut stream, "200 OK", &doc.to_string());
                    }
                    "/jwks" => respond(&mut stream, "200 OK", &jwks),
                    "/userinfo" => {
                        let mut state = shared.lock().unwrap();
                        state.userinfos.push(head);
                        let (status, answer) =
                            state.userinfo_response.clone().unwrap_or_else(|| {
                                (
                                    "200 OK".to_string(),
                                    r#"{"sub":"user-1","email":"info@example.com"}"#.to_string(),
                                )
                            });
                        respond(&mut stream, &status, &answer);
                    }
                    "/revoke" => {
                        let delay = {
                            let mut state = shared.lock().unwrap();
                            state.revocations.push(format!("{head}{body}"));
                            state.revoke_delay_ms
                        };
                        if delay > 0 {
                            thread::sleep(std::time::Duration::from_millis(delay));
                        }
                        let (status, answer) = shared
                            .lock()
                            .unwrap()
                            .revoke_response
                            .clone()
                            .unwrap_or_else(|| ("200 OK".to_string(), String::new()));
                        respond(&mut stream, &status, &answer);
                    }
                    "/token" => {
                        let mut state = shared.lock().unwrap();
                        state.token_requests.push(format!("{head}{body}"));
                        if let Some((status, body)) = state.token_response.clone() {
                            respond(&mut stream, &status, &body);
                            continue;
                        }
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
                        if get("grant_type") == "refresh_token" {
                            let delay = state.refresh_delay_ms;
                            let presented = get("refresh_token").to_string();
                            if delay > 0 {
                                drop(state);
                                thread::sleep(std::time::Duration::from_millis(delay));
                                state = shared.lock().unwrap();
                            }
                            if state.valid_refresh_token.as_deref() != Some(presented.as_str()) {
                                respond(
                                    &mut stream,
                                    "400 Bad Request",
                                    r#"{"error":"invalid_grant"}"#,
                                );
                                continue;
                            }
                            state.refreshes += 1;
                            let n = state.refreshes;
                            let access_token = format!("access-refreshed-{n}");
                            let mut body = serde_json::json!({
                                "access_token": access_token,
                                "token_type": "Bearer",
                                "expires_in": state
                                    .refresh_expires_in
                                    .clone()
                                    .unwrap_or_else(|| 3600.into()),
                            });
                            if state.refresh_rotate {
                                let rotated = format!("refresh-{n}");
                                state.valid_refresh_token = Some(rotated.clone());
                                body["refresh_token"] = rotated.into();
                            }
                            if let Some(lifetime) = &state.refresh_token_lifetime {
                                body["refresh_expires_in"] = lifetime.clone();
                            }
                            if state.refresh_id_token {
                                let mut claims = serde_json::json!({
                                    "iss": base,
                                    "sub": state.refresh_sub.clone().unwrap_or_else(|| "user-1".to_string()),
                                    "aud": state.audience.clone().unwrap_or_else(|| CLIENT_ID.to_string()),
                                    "email": "renewed@example.com",
                                    "iat": now(),
                                    "exp": now() + 300,
                                });
                                let hash = |token: &str| {
                                    url_encode_b64(&Sha256::digest(token.as_bytes())[..16])
                                };
                                match state.at_hash {
                                    AtHash::Absent => {}
                                    AtHash::Correct => {
                                        claims["at_hash"] = hash(&access_token).into()
                                    }
                                    AtHash::Wrong => {
                                        claims["at_hash"] = hash("another-token").into()
                                    }
                                }
                                body["id_token"] = sign_es256(&signer.0, &claims).into();
                            }
                            let body = body.to_string();
                            respond(&mut stream, "200 OK", &body);
                            continue;
                        }
                        let verifier_matches =
                            url_encode_b64(&Sha256::digest(get("code_verifier")))
                                == state.challenge;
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
                        let access_token = state
                            .access_token
                            .clone()
                            .unwrap_or_else(|| "access".to_string());
                        let at_hash_of =
                            |token: &str| url_encode_b64(&Sha256::digest(token.as_bytes())[..16]);
                        let mut claims = serde_json::json!({
                            "iss": base,
                            "sub": state.sub.clone().unwrap_or_else(|| "user-1".to_string()),
                            "aud": state.audience.clone().unwrap_or_else(|| CLIENT_ID.to_string()),
                            "email": "user@example.com",
                            "nonce": state.nonce_override.clone().unwrap_or_else(|| state.nonce.clone()),
                            "iat": now(),
                            "exp": now() + 300,
                        });
                        if let Some(sid) = state.sid.clone() {
                            claims["sid"] = sid.into();
                        }
                        for name in &state.drop_claims {
                            claims.as_object_mut().unwrap().remove(name);
                        }
                        for (name, value) in &state.extra_claims {
                            claims[name.as_str()] = value.clone();
                        }
                        match state.at_hash {
                            AtHash::Absent => {}
                            AtHash::Correct => claims["at_hash"] = at_hash_of(&access_token).into(),
                            AtHash::Wrong => claims["at_hash"] = at_hash_of("another-token").into(),
                        }
                        let key = if state.sign_with_other_key {
                            &signer.1
                        } else {
                            &signer.0
                        };
                        let id_token = sign_es256(key, &claims);
                        let mut body = serde_json::json!({ "token_type": "Bearer" });
                        if !state.omit_id_token {
                            body["id_token"] = id_token.into();
                        }
                        if !state.omit_access_token {
                            body["access_token"] = access_token.into();
                        }
                        if let Some(refresh_token) = state.refresh_token.clone() {
                            body["refresh_token"] = refresh_token.clone().into();
                            state.valid_refresh_token = Some(refresh_token);
                        }
                        if let Some(expires_in) = &state.expires_in {
                            body["expires_in"] = expires_in.clone();
                        }
                        let body = body.to_string();
                        respond(&mut stream, "200 OK", &body);
                    }
                    _ => respond(&mut stream, "404 Not Found", "{}"),
                }
            }
        });

        idp
    }

    /// How often the provider received a request for `path`.
    pub fn requests_to(&self, path: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|requested| requested.as_str() == path)
            .count()
    }

    /// Claims of a valid token from this provider for `audience`. The tests change what they
    /// want to break.
    pub fn claims(&self, audience: &str) -> serde_json::Value {
        serde_json::json!({
            "iss": self.base,
            "sub": "user-1",
            "aud": audience,
            "iat": now(),
            "exp": now() + 300,
        })
    }

    /// Signs `claims` with the published key.
    pub fn sign(&self, claims: &serde_json::Value) -> String {
        sign_es256(&self.signing_key, claims)
    }

    /// Signs `claims` with a key that the provider does not publish, under the published `kid`.
    pub fn sign_with_unpublished_key(&self, claims: &serde_json::Value) -> String {
        sign_es256(&self.other_signing_key, claims)
    }

    /// Signs `claims` with the published key under another `kid`.
    pub fn sign_with_kid(&self, kid: Option<&str>, claims: &serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = kid.map(str::to_string);
        jsonwebtoken::encode(
            &header,
            claims,
            &EncodingKey::from_ec_der(&self.signing_key),
        )
        .unwrap()
    }
}

fn sign_es256(key: &[u8], claims: &serde_json::Value) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(KID.to_string());
    jsonwebtoken::encode(&header, claims, &EncodingKey::from_ec_der(key)).unwrap()
}
