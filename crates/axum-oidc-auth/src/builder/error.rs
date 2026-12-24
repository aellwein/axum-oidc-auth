//! The error of `build()`: every problem of a configuration, listed together.

use std::fmt;

/// One problem of a configuration: which host and which setting it is about, and what is wrong.
///
/// ```
/// use axum_oidc_auth::{Host, OidcAuth};
///
/// let error = OidcAuth::builder()
///     .host(Host::builder("api.example").provider("https://idp.example").bearer(|b| b))
///     .build()
///     .unwrap_err();
/// let problem = &error.problems()[0];
/// assert_eq!(problem.host(), Some("api.example"));
/// assert_eq!(problem.field(), "bearer.audience");
/// assert!(!problem.message().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildProblem {
    host: Option<String>,
    field: &'static str,
    message: String,
}

impl BuildProblem {
    /// The host the problem belongs to, or `None` for a problem of the whole configuration.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// The name of the setting, such as `provider` or `bearer.audience`.
    #[must_use]
    pub fn field(&self) -> &str {
        self.field
    }

    /// What is wrong, for the person who writes the configuration.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for BuildProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Some(host) => write!(f, "host {host}, {}: {}", self.field, self.message),
            None => write!(f, "{}: {}", self.field, self.message),
        }
    }
}

/// The configuration cannot be built. It lists every problem that was found, not only the first,
/// so that one start of the server is enough to fix them all.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildError {
    problems: Vec<BuildProblem>,
}

impl BuildError {
    /// The problems, in the order in which they were found. There is at least one. The
    /// [`Display`](std::fmt::Display) of the error lists all of them, one per line.
    #[must_use]
    pub fn problems(&self) -> &[BuildProblem] {
        &self.problems
    }
}

impl BuildError {
    /// An error with one problem.
    pub(crate) fn single(host: Option<&str>, field: &'static str, message: &str) -> Self {
        let mut problems = Problems::default();
        problems.push(host, field, message);
        Self {
            problems: problems.0,
        }
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid OIDC configuration")?;
        for problem in &self.problems {
            write!(f, "\n  - {problem}")?;
        }
        Ok(())
    }
}

impl std::error::Error for BuildError {}

/// Collects the problems while a configuration is checked.
#[derive(Debug, Default)]
pub(crate) struct Problems(Vec<BuildProblem>);

impl Problems {
    /// Records a problem. `host` is `None` for a problem of the whole configuration.
    pub(crate) fn push(
        &mut self,
        host: Option<&str>,
        field: &'static str,
        message: impl Into<String>,
    ) {
        self.0.push(BuildProblem {
            host: host.map(str::to_string),
            field,
            message: message.into(),
        });
    }

    /// How many problems were recorded.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// `Ok` if nothing was recorded, else the error with all of it.
    pub(crate) fn into_result(self) -> Result<(), BuildError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(BuildError { problems: self.0 })
        }
    }
}
