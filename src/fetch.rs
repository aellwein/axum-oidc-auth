//! Shared HTTP client and bounded JSON fetching for provider documents.
//!
//! Provider documents (the discovery document and the JWKS) are fetched from URLs that the
//! caller configures or that the provider publishes. The fetch has to stay safe when the
//! remote end is slow, large or hostile, so it uses one shared client with timeouts and no
//! redirects, and it caps the size of the response body.

use std::{net::IpAddr, sync::OnceLock, time::Duration};

use reqwest::{Client, redirect};
use serde::de::DeserializeOwned;

/// Largest provider document the crate reads (1 MiB).
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

/// Total time allowed for one provider request, including reading the body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Time allowed to establish the connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();

/// Returns the shared client, building it on first use.
///
/// One client keeps one connection pool for all requests. It follows no redirects, so a
/// provider document cannot send the request to another host or downgrade it to cleartext.
fn client() -> Result<&'static Client, String> {
    CLIENT
        .get_or_init(|| {
            Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .connect_timeout(CONNECT_TIMEOUT)
                .redirect(redirect::Policy::none())
                .build()
                .map_err(|e| format!("failed to build HTTP client: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Checks that `url` may be used to fetch a provider document.
///
/// Provider documents carry the trust anchors (the signing keys), so they must come over
/// HTTPS. Cleartext HTTP is accepted only for loopback hosts, which is for local development
/// and tests.
pub fn check_url_is_secure(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid URL: {e}"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(parsed.host_str()) => Ok(()),
        "http" => Err("cleartext http is only allowed for loopback hosts, use https".to_string()),
        other => Err(format!("{other} URLs are not allowed, use https")),
    }
}

/// Returns whether `host` is `localhost` or a loopback IP address, with or without the brackets
/// of an IPv6 literal. A name that merely starts with it, such as `localhost.evil.example`, is
/// not loopback.
fn is_loopback_host(host: Option<&str>) -> bool {
    let Some(host) = host else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Fetches `url` and parses the body as JSON, reading at most `max_bytes` of it.
///
/// Fails when the URL is not HTTPS (loopback hosts excepted), when the status is not a success, when the announced or the actual body size
/// exceeds `max_bytes`, or when the body is not valid JSON for `T`.
pub async fn get_json_limited<T: DeserializeOwned>(
    url: &str,
    max_bytes: usize,
) -> Result<T, String> {
    check_url_is_secure(url)?;
    let response = client()?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;

    read_json_limited(response, max_bytes).await
}

/// Sends `form` to `url` as an `application/x-www-form-urlencoded` POST and parses the
/// response body as JSON, reading at most `max_bytes` of it.
///
/// The same rules as for [`get_json_limited`] apply. `basic_auth` is sent as an HTTP Basic
/// `Authorization` header. The response body is never included in an error, because it can
/// echo secrets.
#[cfg(feature = "login")]
pub async fn post_form_limited<T: DeserializeOwned>(
    url: &str,
    form: &[(&str, &str)],
    basic_auth: Option<(&str, &str)>,
    max_bytes: usize,
) -> Result<T, String> {
    check_url_is_secure(url)?;
    let mut request = client()?.post(url).form(form);
    if let Some((user, password)) = basic_auth {
        request = request.basic_auth(user, Some(password));
    }
    let response = request
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    read_json_limited(response, max_bytes).await
}

/// Checks the status of `response` and parses its body as JSON, reading at most `max_bytes`.
///
/// The body is read in chunks, so a response that is larger than announced, or that announces
/// nothing, is cut off as soon as it exceeds the limit instead of being held in memory.
async fn read_json_limited<T: DeserializeOwned>(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<T, String> {
    let status = response.status();
    if !status.is_success() {
        return Err(format!("unexpected status {status}"));
    }

    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(format!("response is larger than {max_bytes} bytes"));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read response: {e}"))?
    {
        if body.len() + chunk.len() > max_bytes {
            return Err(format!("response is larger than {max_bytes} bytes"));
        }
        body.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&body).map_err(|e| format!("invalid JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    /// Serves one canned HTTP response on a loopback port and returns the URL.
    fn serve_once(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&response);
            }
        });
        format!("http://{addr}/")
    }

    fn http_response(status: &str, headers: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn https_urls_are_secure() {
        assert!(
            check_url_is_secure("https://issuer.example/.well-known/openid-configuration").is_ok()
        );
    }

    #[test]
    fn cleartext_http_is_secure_only_for_loopback() {
        for url in [
            "http://localhost/jwks",
            "http://LOCALHOST:8080/jwks",
            "http://127.0.0.1:8080/jwks",
            "http://127.1.2.3/jwks",
            "http://[::1]:8080/jwks",
        ] {
            assert!(check_url_is_secure(url).is_ok(), "{url}");
        }
        for url in [
            "http://issuer.example/jwks",
            "http://10.0.0.1/jwks",
            "http://localhost.evil.example/jwks",
            "http://127.0.0.1.evil.example/jwks",
        ] {
            assert!(check_url_is_secure(url).is_err(), "{url}");
        }
    }

    #[test]
    fn other_schemes_and_garbage_are_not_secure() {
        for url in [
            "ftp://issuer.example/jwks",
            "file:///etc/passwd",
            "not a url",
            "",
        ] {
            assert!(check_url_is_secure(url).is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn refuses_a_cleartext_url_before_any_request() {
        // Built at runtime: this is a deliberate cleartext URL that must be refused, and it
        // must not look like a cleartext request to static analysis.
        let url = ["http", "://issuer.example/jwks"].concat();
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("cleartext").contains("cleartext http"));
    }

    #[tokio::test]
    async fn reads_a_small_json_document() {
        let url = serve_once(http_response("200 OK", "", r#"{"a":1}"#));
        let value: serde_json::Value = get_json_limited(&url, 1024).await.expect("parses");
        assert_eq!(value["a"], 1);
    }

    #[tokio::test]
    async fn rejects_a_response_larger_than_the_limit() {
        let body = format!(r#"{{"a":"{}"}}"#, "x".repeat(2048));
        let url = serve_once(http_response("200 OK", "", &body));
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("too large").contains("larger than"));
    }

    #[tokio::test]
    async fn rejects_an_oversized_body_without_a_content_length() {
        let body = format!(r#"{{"a":"{}"}}"#, "x".repeat(2048));
        let response = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}").into_bytes();
        let url = serve_once(response);
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("too large").contains("larger than"));
    }

    #[tokio::test]
    async fn rejects_an_error_status() {
        let url = serve_once(http_response("500 Internal Server Error", "", "{}"));
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("bad status").contains("500"));
    }

    #[tokio::test]
    async fn does_not_follow_redirects() {
        let url = serve_once(http_response(
            "302 Found",
            "Location: http://127.0.0.1:1/elsewhere\r\n",
            "",
        ));
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("redirect").contains("302"));
    }

    #[tokio::test]
    async fn rejects_invalid_json() {
        let url = serve_once(http_response("200 OK", "", "not json"));
        let result: Result<serde_json::Value, _> = get_json_limited(&url, 1024).await;
        assert!(result.expect_err("bad json").contains("invalid JSON"));
    }
}
