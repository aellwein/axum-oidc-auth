//! Reading and writing the few cookies the login flow needs.

use std::time::Duration;

use http::{HeaderMap, header::COOKIE};

/// Returns the value of the cookie `name` from the request headers.
///
/// The first cookie of that name wins.
pub fn get_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(cookie, _)| *cookie == name)
        .map(|(_, value)| value)
}

/// Builds a `Set-Cookie` value for a cookie that scripts cannot read and that is sent along
/// with top-level navigations from other sites (`SameSite=Lax`), which the redirect back
/// from the provider needs.
pub fn set_cookie(name: &str, value: &str, max_age: Duration, secure: bool) -> String {
    let mut cookie = format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        max_age.as_secs()
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Builds a `Set-Cookie` value that removes the cookie.
pub fn clear_cookie(name: &str, secure: bool) -> String {
    set_cookie(name, "", Duration::ZERO, secure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(COOKIE, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn finds_a_cookie_among_others() {
        let headers = headers(&["a=1; session=abc; b=2"]);
        assert_eq!(get_cookie(&headers, "session"), Some("abc"));
    }

    #[test]
    fn finds_a_cookie_in_a_second_header() {
        let headers = headers(&["a=1", "session=abc"]);
        assert_eq!(get_cookie(&headers, "session"), Some("abc"));
    }

    #[test]
    fn does_not_match_a_cookie_by_suffix() {
        let headers = headers(&["xsession=abc"]);
        assert_eq!(get_cookie(&headers, "session"), None);
    }

    #[test]
    fn the_first_cookie_of_a_name_wins() {
        let headers = headers(&["session=first; session=second"]);
        assert_eq!(get_cookie(&headers, "session"), Some("first"));
    }

    #[test]
    fn a_missing_cookie_is_none() {
        assert_eq!(get_cookie(&HeaderMap::new(), "session"), None);
    }

    #[test]
    fn secure_cookies_carry_the_secure_flag() {
        let cookie = set_cookie("n", "v", Duration::from_secs(60), true);
        assert_eq!(
            cookie,
            "n=v; Path=/; HttpOnly; SameSite=Lax; Max-Age=60; Secure"
        );
        assert!(!set_cookie("n", "v", Duration::from_secs(60), false).contains("Secure"));
    }

    #[test]
    fn clearing_expires_the_cookie_immediately() {
        let cookie = clear_cookie("n", true);
        assert!(cookie.starts_with("n=;"));
        assert!(cookie.contains("Max-Age=0"));
    }
}
