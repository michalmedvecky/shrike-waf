//! Problem details (RFC 9457, C3 "Errors").

use serde_json::{Map, Value};

/// A problem type (C3 `Problem`): `urn:shrike:problem:` + the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemType {
    /// 400.
    BadRequest,
    /// 401.
    Unauthorized,
    /// 403.
    ForbiddenOrigin,
    /// 404.
    NotFound,
    /// 405.
    MethodNotAllowed,
    /// 409, a file-origin resource or a packaged artifact.
    ReadOnly,
    /// 409, referenced by others.
    InUse,
    /// 412.
    PreconditionFailed,
    /// 413.
    PayloadTooLarge,
    /// 415.
    UnsupportedMediaType,
    /// 422.
    ValidationFailed,
    /// 422, an event read over its time budget.
    QueryTooBroad,
    /// 429.
    RateLimited,
    /// 500.
    InternalError,
    /// 503.
    Unavailable,
}

impl ProblemType {
    /// `(name, status, title)`, fixed per type.
    pub fn parts(self) -> (&'static str, u16, &'static str) {
        match self {
            ProblemType::BadRequest => ("bad-request", 400, "The request is malformed"),
            ProblemType::Unauthorized => ("unauthorized", 401, "Authentication is required"),
            ProblemType::ForbiddenOrigin => {
                ("forbidden-origin", 403, "Cross-origin requests are refused")
            }
            ProblemType::NotFound => ("not-found", 404, "The resource does not exist"),
            ProblemType::MethodNotAllowed => {
                ("method-not-allowed", 405, "The method is not allowed here")
            }
            ProblemType::ReadOnly => (
                "read-only",
                409,
                "The resource is read-only through the API",
            ),
            ProblemType::InUse => ("in-use", 409, "The resource is in use"),
            ProblemType::PreconditionFailed => {
                ("precondition-failed", 412, "The resource has changed")
            }
            ProblemType::PayloadTooLarge => {
                ("payload-too-large", 413, "The request body is too large")
            }
            ProblemType::UnsupportedMediaType => (
                "unsupported-media-type",
                415,
                "The content type is not supported",
            ),
            ProblemType::ValidationFailed => {
                ("validation-failed", 422, "The configuration is invalid")
            }
            ProblemType::QueryTooBroad => (
                "query-too-broad",
                422,
                "The query reads too much of the event store",
            ),
            ProblemType::RateLimited => (
                "rate-limited",
                429,
                "Too many failed authentication attempts",
            ),
            ProblemType::InternalError => ("internal-error", 500, "Internal error"),
            ProblemType::Unavailable => ("unavailable", 503, "The daemon cannot serve verdicts"),
        }
    }

    /// The HTTP status.
    pub fn status(self) -> u16 {
        self.parts().1
    }
}

/// One error response.
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    /// The type.
    pub kind: ProblemType,
    /// What failed, where and what to do.
    pub detail: String,
    /// Extension members (`errors`, `file`, `referrers`, `revisions`).
    pub extra: Map<String, Value>,
    /// Extra response headers (`WWW-Authenticate`, `Retry-After`,
    /// `Allow`).
    pub headers: Vec<(&'static str, String)>,
}

impl Problem {
    /// A problem of `kind` with `detail`.
    pub fn new(kind: ProblemType, detail: impl Into<String>) -> Self {
        Problem {
            kind,
            detail: detail.into(),
            extra: Map::new(),
            headers: Vec::new(),
        }
    }

    /// Adds an extension member.
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.extra.insert(key.into(), value.into());
        self
    }

    /// Adds a response header.
    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    /// `400 bad-request`.
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Problem::new(ProblemType::BadRequest, detail)
    }

    /// `404 not-found`.
    pub fn not_found(detail: impl Into<String>) -> Self {
        Problem::new(ProblemType::NotFound, detail)
    }

    /// `500 internal-error`.
    pub fn internal(detail: impl Into<String>) -> Self {
        Problem::new(ProblemType::InternalError, detail)
    }

    /// The JSON body.
    pub fn body(&self) -> Value {
        let (name, status, title) = self.kind.parts();
        let mut m = Map::new();
        m.insert("type".into(), format!("urn:shrike:problem:{name}").into());
        m.insert("title".into(), title.into());
        m.insert("status".into(), status.into());
        m.insert("detail".into(), self.detail.clone().into());
        for (k, v) in &self.extra {
            m.insert(k.clone(), v.clone());
        }
        Value::Object(m)
    }
}
