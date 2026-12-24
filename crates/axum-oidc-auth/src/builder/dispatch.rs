//! The choice of the configuration by the host of the request.

use std::collections::HashMap;

use axum_core::{
    extract::Request,
    response::{IntoResponse, Response},
};
use http::{HeaderMap, Method, StatusCode, Uri, header};

use super::types::HostName;

/// What happens to a request for a host that has no configuration.
///
/// The client chooses the `Host` header, so a request for an unknown host must never reach the
/// application as if it were authenticated. There is no pass-through of other routes, and no
/// catch-all configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnknownHosts {
    /// Answers every request with `400 Bad Request`.
    Reject,
    /// Lets `GET` and `HEAD` requests for exactly these paths through, without a session or
    /// claims, for health probes that send the address of the pod as the host. Every other request
    /// is answered with `400 Bad Request`.
    Allow(Vec<String>),
}

impl UnknownHosts {
    /// Rejects every request for an unknown host with `400 Bad Request`.
    ///
    /// ```
    /// use axum_oidc_auth::UnknownHosts;
    ///
    /// let unknown = UnknownHosts::reject();
    /// # let _ = unknown;
    /// ```
    #[must_use]
    pub fn reject() -> Self {
        Self::Reject
    }

    /// Lets exactly these paths through for an unknown host, such as `/healthz`.
    ///
    /// Only `GET` and `HEAD` requests pass, the path must match exactly (no prefix, no trailing
    /// slash), and the request reaches the application without a session or claims. Every other
    /// request is answered with `400`. A path that does not start with `/`, or has a query or a
    /// fragment, is refused by `build()` as `unknown_hosts`.
    ///
    /// ```
    /// use axum_oidc_auth::UnknownHosts;
    ///
    /// let unknown = UnknownHosts::allow_paths(["/healthz", "/readyz"]);
    /// # let _ = unknown;
    /// ```
    #[must_use]
    pub fn allow_paths<I, S>(paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Allow(paths.into_iter().map(Into::into).collect())
    }

    /// Whether a request for an unknown host may pass.
    fn lets_through(&self, request: &Request) -> bool {
        match self {
            Self::Reject => false,
            Self::Allow(paths) => {
                matches!(*request.method(), Method::GET | Method::HEAD)
                    && paths.iter().any(|path| path == request.uri().path())
            }
        }
    }
}

/// How the host of a request is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostSource {
    /// The authority of an absolute request URI, or else the `Host` header.
    Host,
    /// The `X-Forwarded-Host` header, for a proxy that cannot pass `Host` on.
    ForwardedHost,
}

/// The configurations of the hosts, and the rule that picks one for a request.
pub(crate) struct Dispatcher<V> {
    items: Vec<V>,
    by_host: HashMap<String, usize>,
    /// There is exactly one host in the application: the host of the request is not looked at.
    single: bool,
    source: HostSource,
    unknown: UnknownHosts,
}

/// The answer to a request for a host that is not known.
pub(crate) fn unknown_host_response() -> Response {
    (StatusCode::BAD_REQUEST, "Unknown host").into_response()
}

/// What the dispatcher makes of a request.
pub(crate) enum Dispatch<'a, V> {
    /// The configuration of the host.
    Host(&'a V),
    /// An unknown host, and the path is one that may pass.
    Open,
    /// An unknown host.
    Refused,
}

impl<V> Dispatcher<V> {
    /// `entries` are the configurations with the names they are known by.
    pub(crate) fn new(
        entries: Vec<(Vec<String>, V)>,
        single: bool,
        source: HostSource,
        unknown: UnknownHosts,
    ) -> Self {
        let mut items = Vec::with_capacity(entries.len());
        let mut by_host = HashMap::new();
        for (names, item) in entries {
            let index = items.len();
            items.push(item);
            for name in names {
                by_host.insert(name, index);
            }
        }
        Self {
            items,
            by_host,
            single,
            source,
            unknown,
        }
    }

    /// The configuration for `request`, or what to do instead.
    pub(crate) fn dispatch(&self, request: &Request) -> Dispatch<'_, V> {
        if self.single {
            return match self.items.first() {
                Some(item) => Dispatch::Host(item),
                None => Dispatch::Refused,
            };
        }
        let found = host_of(self.source, request.uri(), request.headers())
            .and_then(|host| self.by_host.get(host.as_str()))
            .and_then(|index| self.items.get(*index));
        match found {
            Some(item) => Dispatch::Host(item),
            None if self.unknown.lets_through(request) => Dispatch::Open,
            None => Dispatch::Refused,
        }
    }

    /// The same hosts with something else made from each configuration.
    #[cfg(feature = "login")]
    pub(crate) fn map<W>(&self, mut f: impl FnMut(&V) -> W) -> Dispatcher<W> {
        Dispatcher {
            items: self.items.iter().map(&mut f).collect(),
            by_host: self.by_host.clone(),
            single: self.single,
            source: self.source,
            unknown: self.unknown.clone(),
        }
    }
}

/// The host that a request is for, in the form that the configurations are known by. `None` if
/// there is no host, or if it is more than a host name with a port: a value with credentials, a
/// path or a query is not a host. Two values for the header, or a list, are ambiguous and count as
/// none.
fn host_of(source: HostSource, uri: &Uri, headers: &HeaderMap) -> Option<HostName> {
    let text = match source {
        HostSource::ForwardedHost => single_header(headers, "x-forwarded-host")?,
        HostSource::Host => match uri.authority() {
            Some(authority) => authority.as_str().to_string(),
            None => single_header(headers, header::HOST.as_str())?,
        },
    };
    text.parse().ok()
}

/// The text of a header that is present exactly once.
fn single_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok().map(str::to_string)
}
