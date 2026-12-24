//! Values of the configuration that are checked when they are created.
//!
//! Each value has its own type, so that a provider URL cannot be given where a discovery URL is
//! expected, and a value that was built cannot be wrong. A setter takes the value or a plain
//! string, which is checked on the way in.

use std::{convert::Infallible, fmt, str::FromStr};

/// Why a value was refused. The text is for the person who writes the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueError(String);

impl ValueError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// What is wrong with the value.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ValueError {}

impl From<Infallible> for ValueError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

/// Defines a text value with a checking constructor and the usual conversions.
macro_rules! checked_text {
    ($(#[$meta:meta])* $name:ident, $check:path) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            /// The value as text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = ValueError;

            fn from_str(text: &str) -> Result<Self, ValueError> {
                $check(text).map(Self)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = ValueError;

            fn try_from(text: &str) -> Result<Self, ValueError> {
                text.parse()
            }
        }

        impl TryFrom<String> for $name {
            type Error = ValueError;

            fn try_from(text: String) -> Result<Self, ValueError> {
                text.parse()
            }
        }
    };
}

checked_text! {
    /// The name of a host as a client writes it in the `Host` header: a host name, an IP address or
    /// an IPv6 literal in brackets, with an optional port. It is kept in lower case, and the default
    /// port of HTTPS (443) is left out.
    ///
    /// Credentials, a path, a query or a fragment are refused.
    HostName, check_host_name
}

checked_text! {
    /// The URL of the OpenID provider, such as `https://idp.example/realms/main`. It must use
    /// HTTPS (a loopback host may use HTTP) and has no credentials, query or fragment.
    ///
    /// The text is kept as it is written. A trailing slash counts, because the issuer of the
    /// provider is compared with it.
    ProviderUrl, check_provider_url
}

checked_text! {
    /// The URL of the discovery document of a provider, when it is not
    /// `<provider>/.well-known/openid-configuration`. The same rules as for [`ProviderUrl`] apply.
    DiscoveryUrl, check_discovery_url
}

fn check_host_name(text: &str) -> Result<String, ValueError> {
    let refused = || {
        ValueError::new(format!(
            "{text:?} is not a host name with an optional port, such as app.example or localhost:3000"
        ))
    };
    if text.is_empty() || text.contains(['/', '\\', '?', '#', '@', ' ']) {
        return Err(refused());
    }
    let url = reqwest::Url::parse(&format!("https://{text}")).map_err(|_| refused())?;
    let host = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(refused)?;
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

fn check_url(text: &str, what: &str) -> Result<String, ValueError> {
    crate::fetch::check_url_is_secure(text)
        .map_err(|why| ValueError::new(format!("{what}: {why}")))?;
    let url = reqwest::Url::parse(text).map_err(|e| ValueError::new(format!("{what}: {e}")))?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ValueError::new(format!(
            "{what}: must not have a query or a fragment"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ValueError::new(format!(
            "{what}: must not have credentials"
        )));
    }
    Ok(text.to_string())
}

fn check_provider_url(text: &str) -> Result<String, ValueError> {
    check_url(text, "provider URL")
}

fn check_discovery_url(text: &str) -> Result<String, ValueError> {
    check_url(text, "discovery URL")
}
