//! The steps of the login: start, callback and logout.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum_core::{body::Body, response::Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, StatusCode, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::error::report;
use crate::{
    cache::Cache,
    config::OidcConfiguration,
    fetch::check_url_is_secure,
    validation::{get_oidc_config, resolve_expected_issuer, validate_and_cache_token},
};

#[cfg(feature = "sessions")]
use super::stored::{self, SessionRecord, Tokens};
use super::{
    config::{ClientAuth, LoginConfig},
    cookie::{clear_cookie, get_cookie, set_cookie},
    crypto::{random_token, secrets_match},
    session::{Session, SessionPayload},
    token_endpoint::{TokenEndpointError, post_form},
};

/// Largest response accepted from the token endpoint.
const MAX_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;

/// Largest size of a cookie value we dare to send. Browsers accept 4096 bytes for the name,
/// the value and the attributes together.
const MAX_COOKIE_VALUE_LEN: usize = 3800;

/// Longest `return_to` that is accepted.
const MAX_RETURN_TO_LEN: usize = 2048;

const LOGIN_COOKIE_PURPOSE: &str = "login";
const SESSION_COOKIE_PURPOSE: &str = "session";

/// The state of a login that has started and not yet come back from the provider.
#[derive(Serialize, Deserialize)]
struct LoginState {
    state: String,
    nonce: String,
    verifier: String,
    return_to: String,
    expires_at: u64,
}

/// What the layer needs to serve the login routes.
pub(super) struct Shared {
    pub config: LoginConfig,
    pub cache: Arc<dyn Cache>,
    #[cfg(feature = "sessions")]
    pub refresher: super::refresh::Refresher,
    #[cfg(feature = "sessions")]
    pub logout_tokens: super::backchannel::SeenTokens,
}

/// The current time in seconds since the Unix epoch, or 0 if the clock is before it.
pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

// ---- small helpers -------------------------------------------------------------------

/// Parses the query string of a request.
pub(super) fn parse_query(query: &str) -> Vec<(String, String)> {
    reqwest::Url::parse(&format!("http://localhost/?{query}")).map_or_else(
        |_| Vec::new(),
        |url| {
            url.query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect()
        },
    )
}

/// The first value of `key` in the parsed query `pairs`.
fn query_value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// Encodes `pairs` as a query string.
pub(super) fn encode_query(pairs: &[(&str, &str)]) -> String {
    reqwest::Url::parse("http://localhost/").map_or_else(
        |_| String::new(),
        |mut url| {
            url.query_pairs_mut().extend_pairs(pairs);
            url.query().unwrap_or_default().to_string()
        },
    )
}

/// Adds `pairs` to the query of `base`.
fn url_with_query(base: &str, pairs: &[(&str, &str)]) -> Result<String, String> {
    let mut url = reqwest::Url::parse(base).map_err(|e| format!("invalid URL {base}: {e}"))?;
    url.query_pairs_mut().extend_pairs(pairs);
    Ok(url.into())
}

/// Percent-encodes a client credential for HTTP Basic, as RFC 6749, section 2.3.1, requires.
fn form_encode(value: &str) -> String {
    encode_query(&[("x", value)])
        .strip_prefix("x=")
        .unwrap_or_default()
        .to_string()
}

/// Returns whether `value` is a path of this site that is safe to redirect to after the
/// login. It must not lead to another site, which would make the login an open redirect.
pub(super) fn is_safe_return_to(value: &str) -> bool {
    value.len() <= MAX_RETURN_TO_LEN
        && value.starts_with('/')
        && !value.starts_with("//")
        && !value.contains('\\')
        && !value.chars().any(char::is_control)
}

/// Returns the URL that starts a login and returns to `path_and_query`.
pub(super) fn login_url(config: &LoginConfig, path_and_query: &str) -> String {
    if is_safe_return_to(path_and_query) && path_and_query != "/" {
        format!(
            "{}?{}",
            config.login_path,
            encode_query(&[("return_to", path_and_query)])
        )
    } else {
        config.login_path.clone()
    }
}

/// The PKCE code challenge for `verifier` (RFC 7636, `S256`).
fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Builds a response that must not be cached. Falls back to a bare 500 if a header is invalid.
fn response(status: StatusCode, body: &str, headers: &[(header::HeaderName, &str)]) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    for (name, value) in headers {
        builder = builder.header(name, *value);
    }
    builder
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| {
            let mut fallback = Response::new(Body::empty());
            *fallback.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            fallback
        })
}

/// Builds a `303 See Other` to `location` that sets `cookies` and must not be cached.
fn redirect(location: &str, cookies: &[String]) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store");
    for cookie in cookies {
        builder = builder.header(header::SET_COOKIE, cookie);
    }
    builder.body(Body::empty()).unwrap_or_else(|_| {
        let mut fallback = Response::new(Body::empty());
        *fallback.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        fallback
    })
}

/// Builds a plain text error page that sets `cookies` and must not be cached.
fn failure(status: StatusCode, message: &str, cookies: &[String]) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    for cookie in cookies {
        builder = builder.header(header::SET_COOKIE, cookie);
    }
    builder
        .body(Body::from(message.to_string()))
        .unwrap_or_else(|_| {
            let mut fallback = Response::new(Body::empty());
            *fallback.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            fallback
        })
}

/// Fetches the discovery document and checks the endpoints the browser is sent to.
pub(super) async fn discover(shared: &Shared) -> Result<OidcConfiguration, String> {
    let doc = get_oidc_config(
        &shared.cache,
        &shared.config.configuration_url(),
        &shared.config,
    )
    .await
    .map_err(|e| format!("provider configuration unavailable: {}", report(&e)))?;
    for endpoint in [
        &doc.authorization_endpoint,
        &doc.token_endpoint,
        &doc.end_session_endpoint,
        &doc.revocation_endpoint,
        &doc.userinfo_endpoint,
    ]
    .into_iter()
    .flatten()
    {
        check_url_is_secure(endpoint).map_err(|e| format!("endpoint {endpoint}: {e}"))?;
    }
    Ok(doc)
}

/// Logs why a login failed and returns what the page says about it. The reason can name internal
/// addresses of the provider or show what a token contains, so the visitor does not get it.
fn logged(shown: &'static str, reason: impl std::fmt::Display) -> &'static str {
    tracing::warn!(%reason, "{shown}");
    shown
}

const UNAVAILABLE: &str = "The login provider is not available. Please try again.";

// ---- reading the session -------------------------------------------------------------

/// Reads the session from the request cookies. Returns `None` for a missing, altered or
/// expired session.
pub(super) fn read_session<T: DeserializeOwned>(
    config: &LoginConfig,
    headers: &HeaderMap,
) -> Option<Session<T>> {
    let sealed = get_cookie(headers, &config.session_cookie_name())?;
    let plaintext = config.key.open(SESSION_COOKIE_PURPOSE, sealed)?;
    let payload: SessionPayload<T> = serde_json::from_slice(&plaintext).ok()?;
    (payload.expires_at > unix_now()).then_some(Session {
        claims: payload.claims,
        expires_at: payload.expires_at,
        id_token_hint: payload.id_token_hint,
        #[cfg(feature = "sessions")]
        tokens: None,
    })
}

/// Reads the session of a request, from the store if the layer has one, else from the cookie.
///
/// A stored session whose access token is about to expire is refreshed first.
pub(super) async fn load_session<T: DeserializeOwned + Serialize + Send + 'static>(
    shared: &Arc<Shared>,
    headers: &HeaderMap,
) -> Option<Session<T>> {
    #[cfg(feature = "sessions")]
    if let Some(store) = shared.config.session_store.as_ref() {
        return super::refresh::load(shared, store, headers).await;
    }
    read_session(&shared.config, headers)
}

/// Seals the session. The ID token is left out if the cookie would get too large with it.
fn seal_session<T: Serialize>(
    config: &LoginConfig,
    claims: &T,
    expires_at: u64,
    id_token: &str,
) -> Result<String, String> {
    let mut payload = SessionPayload {
        claims,
        expires_at,
        id_token_hint: config.store_id_token_hint.then(|| id_token.to_string()),
    };
    for _ in 0..2 {
        let json = serde_json::to_vec(&payload).map_err(|e| format!("session: {e}"))?;
        let sealed = config.key.seal(SESSION_COOKIE_PURPOSE, &json)?;
        if sealed.len() <= MAX_COOKIE_VALUE_LEN {
            return Ok(sealed);
        }
        if payload.id_token_hint.take().is_none() {
            break;
        }
    }
    Err("the session is too large for a cookie".to_string())
}

// ---- start ---------------------------------------------------------------------------

/// Starts a login: sends the browser to the provider's authorization endpoint.
///
/// A fresh `state`, `nonce` and PKCE verifier are generated for every login and kept in the
/// login cookie. The `return_to` query parameter says where the browser lands afterwards. It
/// is honored only if it is a path of this site, otherwise the browser lands on `/`.
pub(super) async fn start_login(shared: &Shared, query: Option<&str>) -> Response {
    let config = &shared.config;
    let params = parse_query(query.unwrap_or_default());
    let return_to = query_value(&params, "return_to")
        .filter(|value| is_safe_return_to(value))
        .unwrap_or("/");

    let doc = match discover(shared).await {
        Ok(doc) => doc,
        Err(reason) => {
            return failure(StatusCode::BAD_GATEWAY, logged(UNAVAILABLE, reason), &[]);
        }
    };
    let Some(authorization_endpoint) = doc.authorization_endpoint.as_deref() else {
        return failure(
            StatusCode::BAD_GATEWAY,
            "the provider does not announce an authorization endpoint",
            &[],
        );
    };

    let (state, nonce, verifier) = match (random_token(32), random_token(32), random_token(32)) {
        (Ok(state), Ok(nonce), Ok(verifier)) => (state, nonce, verifier),
        _ => return failure(StatusCode::INTERNAL_SERVER_ERROR, "no random data", &[]),
    };
    let challenge = code_challenge(&verifier);
    let scope = config.scopes.join(" ");

    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", config.client_id.as_str()),
        ("redirect_uri", config.redirect_uri.as_str()),
        ("scope", scope.as_str()),
        ("state", state.as_str()),
        ("nonce", nonce.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    pairs.extend(
        config
            .authorization_params
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    let location = match url_with_query(authorization_endpoint, &pairs) {
        Ok(location) => location,
        Err(message) => return failure(StatusCode::BAD_GATEWAY, &message, &[]),
    };

    let login = LoginState {
        state,
        nonce,
        verifier,
        return_to: return_to.to_string(),
        expires_at: unix_now().saturating_add(config.login_timeout.as_secs()),
    };
    let sealed = match serde_json::to_vec(&login)
        .map_err(|e| e.to_string())
        .and_then(|json| config.key.seal(LOGIN_COOKIE_PURPOSE, &json))
    {
        Ok(sealed) => sealed,
        Err(message) => return failure(StatusCode::INTERNAL_SERVER_ERROR, &message, &[]),
    };

    redirect(
        &location,
        &[set_cookie(
            &config.login_cookie_name(),
            &sealed,
            config.login_timeout,
            config.secure_cookies,
        )],
    )
}

// ---- callback ------------------------------------------------------------------------

/// What the token endpoint answers to a code exchange or a refresh.
#[derive(Deserialize)]
pub(super) struct TokenResponse {
    pub id_token: Option<String>,
    #[cfg_attr(not(feature = "sessions"), allow(dead_code))]
    pub access_token: Option<String>,
    #[cfg_attr(not(feature = "sessions"), allow(dead_code))]
    pub refresh_token: Option<String>,
    #[serde(default, deserialize_with = "lenient_seconds")]
    #[cfg_attr(not(feature = "sessions"), allow(dead_code))]
    pub expires_in: Option<u64>,
    /// How long the refresh token lives, which Keycloak says (0 for an offline token, which has
    /// no end).
    #[serde(default, deserialize_with = "lenient_seconds")]
    #[cfg_attr(not(feature = "sessions"), allow(dead_code))]
    pub refresh_expires_in: Option<u64>,
    #[cfg_attr(not(feature = "sessions"), allow(dead_code))]
    pub scope: Option<String>,
}

/// Reads a number of seconds that a provider sends as a number or, some do, as a text. A value
/// that is neither is ignored instead of failing the whole login.
fn lenient_seconds<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    })
}

/// Exchanges the authorization `code` for tokens at the token endpoint.
///
/// The request carries the PKCE `verifier`. A confidential client authenticates with the
/// configured [`ClientAuth`] method, and a public client sends only its ID.
async fn exchange_code(
    config: &LoginConfig,
    token_endpoint: &str,
    code: &str,
    verifier: &str,
) -> Result<TokenResponse, TokenEndpointError> {
    let form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", config.redirect_uri.as_str()),
        ("code_verifier", verifier),
    ];
    request_tokens(config, token_endpoint, form).await
}

/// Sends a request to the token endpoint, with the client authentication of the configuration.
pub(super) async fn request_tokens(
    config: &LoginConfig,
    token_endpoint: &str,
    form: Vec<(&str, &str)>,
) -> Result<TokenResponse, TokenEndpointError> {
    let request = ClientRequest::new(config, form);
    post_form(
        token_endpoint,
        &request.form,
        request.basic_auth(),
        MAX_TOKEN_RESPONSE_BYTES,
    )
    .await
}

/// A form for the token endpoint or the revocation endpoint, with the authentication of the
/// client added the way the configuration says.
pub(super) struct ClientRequest<'a> {
    pub form: Vec<(&'a str, &'a str)>,
    /// The ID and the secret for HTTP Basic, already encoded.
    basic: Option<(String, String)>,
}

impl<'a> ClientRequest<'a> {
    pub(super) fn new(config: &'a LoginConfig, mut form: Vec<(&'a str, &'a str)>) -> Self {
        let mut basic = None;
        match (&config.client_secret, config.client_auth) {
            (Some(secret), ClientAuth::Basic) => {
                basic = Some((form_encode(&config.client_id), form_encode(secret)));
            }
            (Some(secret), ClientAuth::Post) => {
                form.push(("client_id", config.client_id.as_str()));
                form.push(("client_secret", secret.as_str()));
            }
            (None, _) => form.push(("client_id", config.client_id.as_str())),
        }
        Self { form, basic }
    }

    pub(super) fn basic_auth(&self) -> Option<(&str, &str)> {
        self.basic
            .as_ref()
            .map(|(user, password)| (user.as_str(), password.as_str()))
    }
}

/// Checks what only the login flow can check about an ID token, after its signature, issuer,
/// audience and times were validated: the nonce, the authorized party and the subject.
fn check_id_token_claims(
    claims: &serde_json::Value,
    nonce: &str,
    client_id: &str,
) -> Result<(), String> {
    let token_nonce = claims
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .ok_or("the ID token has no nonce")?;
    if !secrets_match(token_nonce, nonce) {
        return Err("the nonce of the ID token does not match the login".to_string());
    }
    if claims
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err("the ID token has no subject".to_string());
    }
    check_authorized_party(claims, client_id)
}

/// OpenID Connect Core, section 3.1.3.7: with several audiences, the token must name this client
/// as the authorized party.
pub(super) fn check_authorized_party(
    claims: &serde_json::Value,
    client_id: &str,
) -> Result<(), String> {
    if claims
        .get("aud")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|audiences| audiences.len() > 1)
        && claims.get("azp").and_then(serde_json::Value::as_str) != Some(client_id)
    {
        return Err("the ID token was issued to another authorized party".to_string());
    }
    Ok(())
}

/// Completes a login when the provider sends the browser back.
///
/// The login cookie is cleared whatever happens, so a login can be completed only once. The
/// `state` must match the one in the login cookie, the code is exchanged with the PKCE
/// verifier, and the ID token is validated: signature, issuer, audience and times as for any
/// token, then the nonce, the subject and the authorized party. On success the claims are
/// stored in the session cookie and the browser is redirected to where the login started.
pub(super) async fn handle_callback<T>(
    shared: &Shared,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Response
where
    T: DeserializeOwned + Serialize + Clone + Send + Sync + 'static,
{
    let config = &shared.config;
    // The login state is used up by this request, whatever the outcome.
    let clear_login = clear_cookie(&config.login_cookie_name(), config.secure_cookies);
    let fail = |status, message: &str| failure(status, message, std::slice::from_ref(&clear_login));

    let params = parse_query(query.unwrap_or_default());

    let Some(login) = get_cookie(headers, &config.login_cookie_name())
        .and_then(|sealed| config.key.open(LOGIN_COOKIE_PURPOSE, sealed))
        .and_then(|json| serde_json::from_slice::<LoginState>(&json).ok())
        .filter(|login| login.expires_at > unix_now())
    else {
        return fail(
            StatusCode::BAD_REQUEST,
            "The login expired or did not start in this browser. Please try again.",
        );
    };

    let returned_state = query_value(&params, "state").unwrap_or_default();
    if returned_state.is_empty() || !secrets_match(returned_state, &login.state) {
        return fail(
            StatusCode::BAD_REQUEST,
            "The login response does not belong to this login. Please try again.",
        );
    }

    if let Some(error) = query_value(&params, "error") {
        // Only the error code is shown. The description is chosen by whoever built the link.
        let code: String = error
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(64)
            .collect();
        return fail(StatusCode::UNAUTHORIZED, &format!("Login failed: {code}"));
    }
    let Some(code) = query_value(&params, "code").filter(|code| !code.is_empty()) else {
        return fail(StatusCode::BAD_REQUEST, "The login response has no code.");
    };

    let doc = match discover(shared).await {
        Ok(doc) => doc,
        Err(reason) => return fail(StatusCode::BAD_GATEWAY, logged(UNAVAILABLE, reason)),
    };
    let Some(token_endpoint) = doc.token_endpoint.as_deref() else {
        return fail(
            StatusCode::BAD_GATEWAY,
            "the provider does not announce a token endpoint",
        );
    };

    let tokens = match exchange_code(config, token_endpoint, code, &login.verifier).await {
        Ok(tokens) => tokens,
        Err(error) => {
            // The reason shown is general. What the provider answered stays out of the page.
            return fail(
                StatusCode::BAD_GATEWAY,
                &format!("The token request failed: {}.", error.user_reason()),
            );
        }
    };
    #[cfg_attr(not(feature = "sessions"), allow(unused_variables))]
    let TokenResponse {
        id_token,
        access_token,
        refresh_token,
        expires_in,
        scope,
        ..
    } = tokens;
    let Some(id_token) = id_token else {
        return fail(
            StatusCode::BAD_GATEWAY,
            "The provider returned no ID token.",
        );
    };

    let issuer = match resolve_expected_issuer(config, &doc) {
        Ok(issuer) => issuer,
        Err(e) => return fail(StatusCode::BAD_GATEWAY, logged(UNAVAILABLE, report(&e))),
    };
    let audience = [config.client_id.clone()];
    let mut claims: serde_json::Value = match validate_and_cache_token(
        &shared.cache,
        &id_token,
        &doc.jwks_uri,
        Some(issuer),
        Some(&audience),
        config,
    )
    .await
    {
        Ok(claims) => claims,
        Err(e) => {
            return fail(
                StatusCode::UNAUTHORIZED,
                logged("The ID token was refused.", report(&e)),
            );
        }
    };
    if let Err(message) = check_id_token_claims(&claims, &login.nonce, &config.client_id) {
        return fail(StatusCode::UNAUTHORIZED, &message);
    }
    // The access token is kept with a stored session, so it has to belong to this ID token.
    #[cfg(feature = "sessions")]
    if config.session_store.is_some()
        && let Some(access_token) = access_token.as_deref()
    {
        let checked = jsonwebtoken::decode_header(&id_token)
            .map_err(|e| format!("the ID token header: {e}"))
            .and_then(|header| stored::check_access_token_hash(&claims, header.alg, access_token));
        if let Err(message) = checked {
            return fail(
                StatusCode::UNAUTHORIZED,
                &format!("The login was refused: {message}"),
            );
        }
    }
    if config.userinfo
        && let (Some(endpoint), Some(access_token)) =
            (doc.userinfo_endpoint.as_deref(), access_token.as_deref())
    {
        let subject = claims
            .get("sub")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        match super::userinfo::fetch(endpoint, access_token, subject).await {
            Ok(info) => super::userinfo::merge(&mut claims, info),
            Err(
                super::userinfo::UserinfoError::Refused(reason)
                | super::userinfo::UserinfoError::Failed(reason),
            ) => {
                return fail(
                    StatusCode::BAD_GATEWAY,
                    logged(
                        "The login was refused: the user data could not be read.",
                        reason,
                    ),
                );
            }
        }
    }
    #[cfg(feature = "sessions")]
    let subject = claims
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    #[cfg(feature = "sessions")]
    let sid = claims
        .get("sid")
        .and_then(serde_json::Value::as_str)
        .filter(|sid| !sid.is_empty() && sid.len() <= super::backchannel::MAX_SID_LEN)
        .map(str::to_string);
    let claims: T = match serde_json::from_value(claims) {
        Ok(claims) => claims,
        Err(e) => {
            return fail(
                StatusCode::UNAUTHORIZED,
                logged("The ID token does not have the expected claims.", e),
            );
        }
    };

    #[cfg(feature = "sessions")]
    if let Some(store) = config.session_store.as_deref() {
        let issued = IssuedTokens {
            sid,
            access_token,
            refresh_token,
            expires_in,
            scope,
        };
        let session_id = match serde_json::to_value(&claims) {
            Ok(claims) => {
                start_stored_session(config, store, headers, claims, subject, &id_token, issued)
                    .await
            }
            Err(e) => Err(format!("session: {e}")),
        };
        return match session_id {
            Ok(id) => redirect(
                &login.return_to,
                &[
                    clear_login.clone(),
                    set_cookie(
                        &config.session_cookie_name(),
                        &id,
                        config.max_age(),
                        config.secure_cookies,
                    ),
                ],
            ),
            // What went wrong is the store's business, and not for the page.
            Err(_) => fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The session could not be started. Please try again.",
            ),
        };
    }

    let expires_at = unix_now().saturating_add(config.max_age().as_secs());
    let sealed = match seal_session(config, &claims, expires_at, &id_token) {
        Ok(sealed) => sealed,
        Err(message) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &message),
    };

    redirect(
        &login.return_to,
        &[
            clear_login.clone(),
            set_cookie(
                &config.session_cookie_name(),
                &sealed,
                config.max_age(),
                config.secure_cookies,
            ),
        ],
    )
}

/// What the login got besides the ID token: what the token endpoint issued, and the `sid` of the
/// ID token, by which a back-channel logout finds the session.
#[cfg(feature = "sessions")]
struct IssuedTokens {
    sid: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
}

/// Starts the stored session of a login and returns its identifier, which goes into the cookie.
///
/// The session of the request, if it has one, is deleted first, so a session identifier that the
/// browser had before the login does not live on, and the new session gets an identifier of its
/// own.
#[cfg(feature = "sessions")]
async fn start_stored_session(
    config: &LoginConfig,
    store: &dyn super::store::SessionStore,
    headers: &HeaderMap,
    claims: serde_json::Value,
    subject: Option<String>,
    id_token: &str,
    issued: IssuedTokens,
) -> Result<String, String> {
    stored::delete(config, store, headers).await;
    let now = unix_now();
    let tokens = issued.access_token.map(|access_token| Tokens {
        access_token,
        access_expires_at: issued.expires_in.map(|seconds| now.saturating_add(seconds)),
        refresh_token: issued.refresh_token,
        scope: issued.scope,
    });
    let record = SessionRecord::new(
        claims,
        subject,
        config.store_id_token_hint.then(|| id_token.to_string()),
        now.saturating_add(config.max_age().as_secs()),
        tokens,
    );
    stored::create(config, store, &record, issued.sid.as_deref()).await
}

// ---- logout --------------------------------------------------------------------------

/// Ends the session of the request on this side and returns the ID token it holds, which the
/// provider wants as a hint to end its own session.
async fn end_session_of<T: DeserializeOwned>(config: &LoginConfig, headers: &HeaderMap) -> Ended {
    #[cfg(feature = "sessions")]
    if let Some(store) = config.session_store.as_deref() {
        let (id_token_hint, tokens) = stored::end(config, store, headers).await;
        return Ended {
            id_token_hint,
            tokens,
        };
    }
    Ended {
        id_token_hint: read_session::<T>(config, headers).and_then(|session| session.id_token_hint),
        #[cfg(feature = "sessions")]
        tokens: None,
    }
}

/// What a session that was ended leaves behind for the logout.
struct Ended {
    id_token_hint: Option<String>,
    /// The tokens of a stored session, to be revoked at the provider.
    #[cfg(feature = "sessions")]
    tokens: Option<Tokens>,
}

/// Ends the session: clears the session cookie, and sends the browser to the provider's end
/// session endpoint if it announces one, so the provider session ends too. Without such an
/// endpoint, only the session of this application ends.
pub(super) async fn handle_logout<T>(shared: &Shared, headers: &HeaderMap) -> Response
where
    T: DeserializeOwned,
{
    let config = &shared.config;
    let clear = [clear_cookie(
        &config.session_cookie_name(),
        config.secure_cookies,
    )];
    let ended = end_session_of::<T>(config, headers).await;
    let hint = ended.id_token_hint;

    let landing = reqwest::Url::parse(&config.redirect_uri)
        .and_then(|base| base.join(&config.post_logout_redirect))
        .map_or_else(|_| "/".to_string(), String::from);

    let doc = discover(shared).await.ok();
    // The session is gone already. The provider is told that its tokens are not needed any more,
    // as far as it can be, and a failure does not hold up the logout.
    #[cfg(feature = "sessions")]
    if let (Some(tokens), Some(doc)) = (ended.tokens, doc.as_ref()) {
        super::revoke::revoke_tokens(config, doc, tokens).await;
    }
    // Without the provider's logout endpoint, only this application's session ends.
    let end_session = doc.and_then(|doc| doc.end_session_endpoint);
    let Some(end_session) = end_session else {
        let local = if config.post_logout_redirect.starts_with('/') {
            config.post_logout_redirect.as_str()
        } else {
            "/"
        };
        return redirect(local, &clear);
    };

    let mut pairs = vec![
        ("client_id", config.client_id.as_str()),
        ("post_logout_redirect_uri", landing.as_str()),
    ];
    if let Some(hint) = hint.as_deref() {
        pairs.push(("id_token_hint", hint));
    }
    match url_with_query(&end_session, &pairs) {
        Ok(location) => redirect(&location, &clear),
        Err(_) => redirect("/", &clear),
    }
}

/// The answer to a login route that is called with a method it does not take.
pub(super) fn method_not_allowed(allowed: &'static str) -> Response {
    response(
        StatusCode::METHOD_NOT_ALLOWED,
        "method not allowed",
        &[(header::ALLOW, allowed)],
    )
}

/// The answer to a logout that another origin sent.
pub(super) fn cross_site() -> Response {
    response(StatusCode::FORBIDDEN, "cross-site request refused", &[])
}

/// Whether a request was sent by a page of this application, or by no page at all.
///
/// Browsers set both headers themselves, a page cannot change them. `Sec-Fetch-Site` comes
/// first: it also holds where a referrer policy turns `Origin` into `null`. A request without
/// either does not come from a browser that another site could use.
pub(super) fn is_from_this_origin(config: &LoginConfig, headers: &HeaderMap) -> bool {
    let mut sites = headers.get_all("sec-fetch-site").iter().peekable();
    if sites.peek().is_some() {
        return sites.all(|site| matches!(site.to_str(), Ok("same-origin" | "none")));
    }
    // The redirect URI was parsed when the configuration was made. Without an origin of its
    // own, no origin matches.
    let own = reqwest::Url::parse(&config.redirect_uri)
        .ok()
        .map(|url| url.origin().ascii_serialization());
    headers.get_all(header::ORIGIN).iter().all(|origin| {
        own.as_deref()
            .is_some_and(|own| origin.to_str().is_ok_and(|origin| origin == own))
    })
}

/// The answer to a request that needs a session, when a browser cannot repeat it after a
/// login (anything other than `GET` or `HEAD`).
pub(super) fn unauthorized() -> Response {
    response(StatusCode::UNAUTHORIZED, "login required", &[])
}

/// Redirects to `location` without setting any cookie.
pub(super) fn redirect_to(location: &str) -> Response {
    redirect(location, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pkce_challenge_matches_the_rfc_7636_example() {
        assert_eq!(
            code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn only_paths_of_this_site_are_safe_return_targets() {
        for safe in ["/", "/docs/page?x=1#top", "/a/b"] {
            assert!(is_safe_return_to(safe), "{safe}");
        }
        for unsafe_target in [
            "",
            "docs",
            "//evil.example",
            "/\\evil.example",
            "https://evil.example/",
            "javascript:alert(1)",
            "/ok\r\nSet-Cookie: x=y",
            "/tab\there",
        ] {
            assert!(!is_safe_return_to(unsafe_target), "{unsafe_target:?}");
        }
        assert!(!is_safe_return_to(&format!("/{}", "a".repeat(3000))));
    }

    #[test]
    fn query_strings_round_trip() {
        let encoded = encode_query(&[("return_to", "/a b?x=1&y=2"), ("k", "v")]);
        let parsed = parse_query(&encoded);
        assert_eq!(query_value(&parsed, "return_to"), Some("/a b?x=1&y=2"));
        assert_eq!(query_value(&parsed, "k"), Some("v"));
        assert_eq!(query_value(&parsed, "missing"), None);
    }

    #[test]
    fn url_with_query_keeps_the_existing_query() {
        let url = url_with_query("https://idp.example/auth?tenant=a", &[("state", "s 1")]).unwrap();
        assert_eq!(url, "https://idp.example/auth?tenant=a&state=s+1");
    }

    #[test]
    fn credentials_are_form_encoded_for_basic_auth() {
        assert_eq!(form_encode("a b:c/d"), "a+b%3Ac%2Fd");
    }

    #[test]
    fn claims_must_carry_the_nonce_of_the_login() {
        let nonce = random_token(16).unwrap();
        let other = random_token(16).unwrap();
        let ok = serde_json::json!({"sub": "u", "nonce": nonce, "aud": ["c"]});
        assert!(check_id_token_claims(&ok, &nonce, "c").is_ok());
        assert!(check_id_token_claims(&ok, &other, "c").is_err());
        let without_nonce = serde_json::json!({"sub": "u"});
        assert!(check_id_token_claims(&without_nonce, &nonce, "c").is_err());
    }

    #[test]
    fn claims_must_carry_a_subject() {
        let nonce = random_token(16).unwrap();
        let claims = serde_json::json!({ "nonce": nonce });
        assert!(check_id_token_claims(&claims, &nonce, "c").is_err());
        let empty = serde_json::json!({"sub": "", "nonce": nonce});
        assert!(check_id_token_claims(&empty, &nonce, "c").is_err());
    }

    #[test]
    fn several_audiences_need_this_client_as_authorized_party() {
        let nonce = random_token(16).unwrap();
        let base = |azp: serde_json::Value| serde_json::json!({"sub": "u", "nonce": nonce, "aud": ["c", "other"], "azp": azp});
        assert!(check_id_token_claims(&base("c".into()), &nonce, "c").is_ok());
        assert!(check_id_token_claims(&base("other".into()), &nonce, "c").is_err());
        assert!(check_id_token_claims(&base(serde_json::Value::Null), &nonce, "c").is_err());
    }

    #[test]
    fn the_login_url_returns_to_safe_targets_only() {
        let config = LoginConfig::new(
            "https://idp.example",
            "c",
            "https://app.example/cb",
            "0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        assert_eq!(login_url(&config, "/"), "/auth");
        assert_eq!(login_url(&config, "//evil.example"), "/auth");
        assert_eq!(
            login_url(&config, "/docs?a=1"),
            "/auth?return_to=%2Fdocs%3Fa%3D1"
        );
    }

    #[test]
    fn a_session_cookie_that_is_too_large_is_refused_or_loses_its_hint() {
        let config = LoginConfig::new(
            "https://idp.example",
            "c",
            "https://app.example/cb",
            "0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let hint = "h".repeat(3000);

        // The hint does not fit with these claims, so it is dropped.
        let sealed = seal_session(&config, &"x".repeat(500), 1, &hint).unwrap();
        let json = config.key.open("session", &sealed).unwrap();
        assert!(!String::from_utf8(json).unwrap().contains("\"h\""));

        // The claims alone do not fit.
        assert!(seal_session(&config, &"x".repeat(5000), 1, &hint).is_err());
    }
}
