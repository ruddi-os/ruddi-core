//! Errors as RFC 9457 problem documents.

use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::Serialize;
use utoipa::ToSchema;

/// The sign-in challenge expired, was used, or had too many wrong codes.
pub const LOGIN_CHALLENGE_EXPIRED: &str = "/problems/login-challenge-expired";
/// An app code failed while the device clock is not set.
pub const CLOCK_UNSYNCED: &str = "/problems/clock-unsynced";
/// Another daemon on the device does not answer.
pub const UNAVAILABLE: &str = "/problems/unavailable";

/// RFC 9457 problem details
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    /// Problem type URI (RFC 9457)
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = "uri-reference", nullable = false)]
    pub kind: Option<&'static str>,
    /// Short text for people
    #[schema(value_type = String)]
    pub title: String,
    #[schema(minimum = 100, maximum = 599)]
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub detail: Option<String>,
    /// Field errors for 400 responses
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub errors: Vec<FieldError>,
    #[serde(skip)]
    #[schema(ignore)]
    pub retry_after: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct FieldError {
    /// JSON pointer to the field in the request, or `/name` of a query
    /// parameter
    pub pointer: String,
    pub detail: String,
}

pub type Result<T> = std::result::Result<T, Problem>;

impl Problem {
    pub fn new(status: StatusCode, title: impl Into<String>) -> Self {
        Self {
            kind: None,
            title: title.into(),
            status: status.as_u16(),
            detail: None,
            errors: Vec::new(),
            retry_after: None,
        }
    }

    #[must_use]
    pub fn kind(mut self, kind: &'static str) -> Self {
        self.kind = Some(kind);
        self
    }

    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub fn retry_after(mut self, secs: u32) -> Self {
        self.retry_after = Some(secs.max(1));
        self
    }

    pub fn bad_request(title: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, title)
    }

    pub fn unauthorized(title: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, title)
    }

    pub fn forbidden(title: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, title)
    }

    pub fn not_found(title: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, title)
    }

    pub fn conflict(title: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, title)
    }

    pub fn too_many(title: impl Into<String>, retry_after: u32) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, title).retry_after(retry_after)
    }

    /// Something failed inside; the journal has the cause.
    pub fn internal(cause: impl std::fmt::Display) -> Self {
        tracing::error!("{cause}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong on the device",
        )
    }

    /// A daemon this one depends on does not answer.
    pub fn unavailable(what: &str, cause: impl std::fmt::Display) -> Self {
        tracing::warn!("{what}: {cause}");
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("The {what} is not answering"),
        )
        .kind(UNAVAILABLE)
        .retry_after(5)
    }
}

/// Collects field errors and turns them into one 400.
#[derive(Debug, Clone, Default)]
pub struct Invalid(Vec<FieldError>);

impl Invalid {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn one(pointer: &str, detail: impl Into<String>) -> Problem {
        let mut e = Self::new();
        e.push(pointer, detail);
        e.problem()
    }

    pub fn push(&mut self, pointer: &str, detail: impl Into<String>) {
        self.0.push(FieldError {
            pointer: pointer.to_owned(),
            detail: detail.into(),
        });
    }

    /// Adds the error of a failed check.
    pub fn check(&mut self, pointer: &str, result: std::result::Result<(), String>) {
        if let Err(detail) = result {
            self.push(pointer, sentence(&detail));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn problem(self) -> Problem {
        let details: Vec<_> = self.0.iter().map(|e| e.detail.as_str()).collect();
        let mut p = Problem::bad_request("Invalid input").detail(details.join(" "));
        p.errors = self.0;
        p
    }

    pub fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(self.problem())
        }
    }
}

/// Capital first letter and a full stop: `must be short` becomes
/// `Must be short.`
pub fn sentence(message: &str) -> String {
    let mut chars = message.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out: String = first.to_uppercase().chain(chars).collect();
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&self).unwrap_or_default();
        let mut r = (status, body).into_response();
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(secs) = self.retry_after {
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        r
    }
}

impl From<JsonRejection> for Problem {
    fn from(r: JsonRejection) -> Self {
        match r {
            // Names the field, for example "role: unknown variant".
            JsonRejection::JsonDataError(e) => {
                let text = e.body_text();
                let cause = text
                    .split_once(": ")
                    .map_or(text.as_str(), |(_, cause)| cause)
                    .to_owned();
                let (field, detail) = match cause.split_once(": ") {
                    Some((field, detail)) if !field.contains(' ') => (field, detail),
                    _ => ("", cause.as_str()),
                };
                let field: String = field
                    .split(['.', '['])
                    .map(|p| p.trim_end_matches(']'))
                    .filter(|p| !p.is_empty())
                    .map(|p| format!("/{p}"))
                    .collect();
                // Without " at line 1 column 5".
                let detail = detail.split(" at line ").next().unwrap_or(detail);
                Invalid::one(&field, detail)
            }
            other if other.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Problem::new(other.status(), "This is too long")
            }
            other => Problem::new(other.status(), "The request is not valid JSON")
                .detail(other.body_text()),
        }
    }
}

impl From<QueryRejection> for Problem {
    fn from(r: QueryRejection) -> Self {
        Problem::bad_request("Invalid query parameter").detail(r.body_text())
    }
}

impl From<PathRejection> for Problem {
    fn from(_: PathRejection) -> Self {
        Problem::not_found("No such thing")
    }
}

impl From<crate::crypto::NoRandom> for Problem {
    fn from(e: crate::crypto::NoRandom) -> Self {
        Problem::internal(e)
    }
}

impl From<crate::password::PasswordError> for Problem {
    fn from(e: crate::password::PasswordError) -> Self {
        match e {
            crate::password::PasswordError::Busy => {
                Problem::too_many("Too many sign-ins at once", 3)
            }
            crate::password::PasswordError::Failed => Problem::internal(e),
        }
    }
}

impl From<tokio::task::JoinError> for Problem {
    fn from(e: tokio::task::JoinError) -> Self {
        Problem::internal(format!("a task failed: {e}"))
    }
}
