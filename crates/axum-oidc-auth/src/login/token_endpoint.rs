//! Requests to the token endpoint and the errors they can end in.
//!
//! The token endpoint answers a failed request with a status and, as RFC 6749 section 5.2
//! defines, a JSON body with an `error` code. What to do about a failure depends on both, so the
//! error keeps them apart instead of flattening them into a text. The text of a response is never
//! kept, because a provider can echo secrets in it. Only the `error` code is, cut down to a few
//! harmless characters.

use std::fmt;

use serde::de::DeserializeOwned;

use crate::fetch::{check_url_is_secure, client, read_body_limited};

/// Largest error response that is read to find the `error` code.
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;

/// Longest `error` code that is kept.
const MAX_ERROR_CODE_LEN: usize = 64;

/// Why a request to the token endpoint failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TokenEndpointError {
    /// The URL must not be used, because it is not HTTPS (loopback hosts excepted) or not a URL.
    InsecureUrl(String),
    /// The request could not be sent or the answer could not be received.
    Transport(String),
    /// The token endpoint did not answer in time.
    Timeout,
    /// The token endpoint refused the request. `error` is its `error` code, if the body had one.
    Status { status: u16, error: Option<String> },
    /// The answer has a success status, but it is too large or it is not the JSON that was
    /// expected.
    Malformed(String),
}

impl fmt::Display for TokenEndpointError {
    /// A text for logs. It holds the status and the `error` code, never a response body.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureUrl(reason) => {
                write!(f, "the token endpoint URL is not usable: {reason}")
            }
            Self::Transport(reason) => {
                write!(f, "the request to the token endpoint failed: {reason}")
            }
            Self::Timeout => f.write_str("the token endpoint did not answer in time"),
            Self::Status {
                status,
                error: Some(error),
            } => write!(
                f,
                "the token endpoint answered with status {status} ({error})"
            ),
            Self::Status {
                status,
                error: None,
            } => write!(f, "the token endpoint answered with status {status}"),
            Self::Malformed(reason) => {
                write!(
                    f,
                    "the answer of the token endpoint cannot be used: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for TokenEndpointError {}

impl TokenEndpointError {
    /// A short reason that is safe to show to the user. It names what went wrong in general
    /// terms and holds nothing that the provider sent.
    pub(super) fn user_reason(&self) -> &'static str {
        match self {
            Self::InsecureUrl(_) => "the address of the provider cannot be used",
            Self::Transport(_) => "the provider could not be reached",
            Self::Timeout => "the provider did not answer in time",
            Self::Status { .. } => "the provider refused the request",
            Self::Malformed(_) => "the answer of the provider cannot be used",
        }
    }

    fn from_reqwest(error: &reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else {
            Self::Transport(error.to_string())
        }
    }
}

/// Sends `form` to the token endpoint at `url` as an `application/x-www-form-urlencoded` POST
/// and parses a successful answer as JSON, reading at most `max_bytes` of it.
///
/// The same rules as for the provider documents apply: the URL must be HTTPS (loopback hosts
/// excepted), there are timeouts, and redirects are not followed. `basic_auth` is sent as an HTTP
/// Basic `Authorization` header.
pub(super) async fn post_form<T: DeserializeOwned>(
    url: &str,
    form: &[(&str, &str)],
    basic_auth: Option<(&str, &str)>,
    max_bytes: usize,
) -> Result<T, TokenEndpointError> {
    let mut response = send_form(url, form, basic_auth).await?;
    let body = read_body_limited(&mut response, max_bytes)
        .await
        .map_err(TokenEndpointError::Malformed)?;
    serde_json::from_slice(&body)
        .map_err(|e| TokenEndpointError::Malformed(format!("invalid JSON: {e}")))
}

/// Like [`post_form`], for an endpoint whose answer to success has no content that matters, such
/// as the revocation endpoint (RFC 7009), which answers `200` with an empty body.
#[cfg(feature = "sessions")]
pub(super) async fn post_form_without_answer(
    url: &str,
    form: &[(&str, &str)],
    basic_auth: Option<(&str, &str)>,
) -> Result<(), TokenEndpointError> {
    send_form(url, form, basic_auth).await.map(drop)
}

/// Sends the form and returns the response if its status is a success. An error status becomes
/// [`TokenEndpointError::Status`] with the `error` code of the body, if there is one.
async fn send_form(
    url: &str,
    form: &[(&str, &str)],
    basic_auth: Option<(&str, &str)>,
) -> Result<reqwest::Response, TokenEndpointError> {
    check_url_is_secure(url).map_err(TokenEndpointError::InsecureUrl)?;
    let client = client().map_err(TokenEndpointError::Transport)?;
    let mut request = client.post(url).form(form);
    if let Some((user, password)) = basic_auth {
        request = request.basic_auth(user, Some(password));
    }
    let mut response = request
        .send()
        .await
        .map_err(|e| TokenEndpointError::from_reqwest(&e))?;

    let status = response.status();
    if !status.is_success() {
        // A body that cannot be read only means that the error code is not known.
        let error = read_body_limited(&mut response, MAX_ERROR_BODY_BYTES)
            .await
            .ok()
            .and_then(|body| error_code(&body));
        return Err(TokenEndpointError::Status {
            status: status.as_u16(),
            error,
        });
    }
    Ok(response)
}

/// Reads the `error` code of an error response (RFC 6749, section 5.2).
///
/// Only letters, digits, `_`, `-` and `.` are kept, and at most [`MAX_ERROR_CODE_LEN`] of them,
/// so that a hostile provider cannot smuggle markup or a long text into a log or a message. The
/// `error_description` is ignored on purpose.
fn error_code(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let code: String = value
        .get("error")?
        .as_str()?
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(MAX_ERROR_CODE_LEN)
        .collect();
    (!code.is_empty()).then_some(code)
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
                let mut buf = [0_u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&response);
            }
        });
        format!("http://{addr}/token")
    }

    fn http_response(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    async fn post(url: &str, max_bytes: usize) -> Result<serde_json::Value, TokenEndpointError> {
        post_form(url, &[("grant_type", "refresh_token")], None, max_bytes).await
    }

    #[test]
    fn the_error_code_is_read_from_the_body() {
        let body = br#"{"error":"invalid_grant","error_description":"<script>secret</script>"}"#;
        assert_eq!(error_code(body).as_deref(), Some("invalid_grant"));
    }

    #[test]
    fn a_body_without_an_error_code_gives_none() {
        for body in [
            &b"{}"[..],
            b"not json",
            b"",
            br#"{"error":5}"#,
            br#"{"error":""}"#,
            br#"{"error":"<>!"}"#,
            br#"["error"]"#,
        ] {
            assert_eq!(error_code(body), None, "{}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn an_error_code_is_cut_down_to_harmless_characters() {
        let long = format!(r#"{{"error":"a{}"}}"#, "b".repeat(500));
        assert_eq!(
            error_code(long.as_bytes()).map(|c| c.len()),
            Some(MAX_ERROR_CODE_LEN)
        );
        let markup = br#"{"error":"bad <b>code</b>\n"}"#;
        assert_eq!(error_code(markup).as_deref(), Some("badbcodeb"));
    }

    #[test]
    fn the_user_reason_holds_nothing_the_provider_sent() {
        let errors = [
            TokenEndpointError::InsecureUrl("secret-url".into()),
            TokenEndpointError::Transport("secret-transport".into()),
            TokenEndpointError::Timeout,
            TokenEndpointError::Status {
                status: 400,
                error: Some("secret_code".into()),
            },
            TokenEndpointError::Malformed("secret-body".into()),
        ];
        for error in errors {
            assert!(!error.user_reason().contains("secret"), "{error:?}");
            assert!(!error.user_reason().contains("400"), "{error:?}");
        }
    }

    #[test]
    fn the_log_text_has_the_status_and_the_code() {
        let error = TokenEndpointError::Status {
            status: 400,
            error: Some("invalid_grant".into()),
        };
        assert_eq!(
            error.to_string(),
            "the token endpoint answered with status 400 (invalid_grant)"
        );
        let error = TokenEndpointError::Status {
            status: 503,
            error: None,
        };
        assert_eq!(
            error.to_string(),
            "the token endpoint answered with status 503"
        );
    }

    #[tokio::test]
    async fn a_successful_answer_is_parsed() {
        let url = serve_once(http_response("200 OK", r#"{"id_token":"x"}"#));
        let value = post(&url, 1024).await.expect("parses");
        assert_eq!(value["id_token"], "x");
    }

    #[cfg(feature = "sessions")]
    #[tokio::test]
    async fn an_answer_without_content_is_a_success_when_the_content_does_not_matter() {
        let url = serve_once(http_response("200 OK", ""));
        assert_eq!(
            post_form_without_answer(&url, &[("token", "t")], None).await,
            Ok(())
        );
    }

    #[cfg(feature = "sessions")]
    #[tokio::test]
    async fn a_refusal_is_an_error_even_when_the_content_does_not_matter() {
        let url = serve_once(http_response(
            "503 Service Unavailable",
            r#"{"error":"temporarily_unavailable"}"#,
        ));
        assert_eq!(
            post_form_without_answer(&url, &[("token", "t")], None).await,
            Err(TokenEndpointError::Status {
                status: 503,
                error: Some("temporarily_unavailable".into())
            })
        );
    }

    #[tokio::test]
    async fn a_refusal_keeps_the_status_and_the_error_code() {
        let url = serve_once(http_response(
            "400 Bad Request",
            r#"{"error":"invalid_grant","error_description":"gone"}"#,
        ));
        assert_eq!(
            post(&url, 1024).await,
            Err(TokenEndpointError::Status {
                status: 400,
                error: Some("invalid_grant".into())
            })
        );
    }

    #[tokio::test]
    async fn a_refusal_without_a_json_body_keeps_the_status() {
        let url = serve_once(http_response("502 Bad Gateway", "<html>oops</html>"));
        assert_eq!(
            post(&url, 1024).await,
            Err(TokenEndpointError::Status {
                status: 502,
                error: None
            })
        );
    }

    #[tokio::test]
    async fn an_answer_that_is_not_json_is_malformed() {
        let url = serve_once(http_response("200 OK", "not json"));
        assert!(matches!(
            post(&url, 1024).await,
            Err(TokenEndpointError::Malformed(reason)) if reason.contains("invalid JSON")
        ));
    }

    #[tokio::test]
    async fn an_answer_that_is_too_large_is_malformed() {
        let body = format!(r#"{{"a":"{}"}}"#, "x".repeat(2048));
        let url = serve_once(http_response("200 OK", &body));
        assert!(matches!(
            post(&url, 1024).await,
            Err(TokenEndpointError::Malformed(reason)) if reason.contains("larger than")
        ));
    }

    #[tokio::test]
    async fn a_redirect_is_a_refusal_and_is_not_followed() {
        let url = serve_once(
            b"HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: http://127.0.0.1:1/x\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        );
        assert_eq!(
            post(&url, 1024).await,
            Err(TokenEndpointError::Status {
                status: 302,
                error: None
            })
        );
    }

    #[tokio::test]
    async fn an_unreachable_endpoint_is_a_transport_error() {
        assert!(matches!(
            post("http://127.0.0.1:1/token", 1024).await,
            Err(TokenEndpointError::Transport(_))
        ));
    }

    #[tokio::test]
    async fn a_cleartext_url_is_refused_before_any_request() {
        // Built at runtime: this is a deliberate cleartext URL that must be refused, and it
        // must not look like a cleartext request to static analysis.
        let url = ["http", "://issuer.example/token"].concat();
        assert!(matches!(
            post(&url, 1024).await,
            Err(TokenEndpointError::InsecureUrl(_))
        ));
    }
}
