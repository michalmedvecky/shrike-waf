//! Exit codes and errors (design section 5).
//!
//! Every failure has a human message (stderr in `--output human`) and a
//! problem details object (stderr in `--output json` and `redacted`). An
//! API problem keeps the daemon's object unchanged; failures on the client
//! side get a `urn:shrike:problem:` type of their own ([`ClientProblem`]).

use serde_json::{Value, json};
use shrike_admin_client::Error;

use crate::discovery::{Target, TokenSource};

/// Done; for `status`: reachable, and every engine `ready`.
pub const EXIT_OK: i32 = 0;
/// Error; for `status`: degraded or unreachable.
pub const EXIT_ERROR: i32 = 1;
/// Usage error: unknown command or flag, bad value.
pub const EXIT_USAGE: i32 = 2;
/// Not done: confirmation declined, or needed and no terminal to ask.
pub const EXIT_NOT_DONE: i32 = 3;

const PREFIX: &str = "urn:shrike:problem:";

/// Problem types that only `shrikectl` produces (no HTTP response).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientProblem {
    /// The daemon could not be reached.
    DaemonUnreachable,
    /// The token file could not be read.
    TokenUnreadable,
    /// `shriked.yaml` exists but could not be read or parsed.
    ConfigUnreadable,
    /// The command line is invalid.
    UsageError,
    /// `status`: the daemon answers, but an engine is not `ready`.
    NotReady,
    /// `status --wait`: the control plane link is not `connected` (a state
    /// that needs the operator, the wait ran out, or no link configured).
    NotConnected,
    /// A success response the contract does not describe.
    UnexpectedResponse,
    /// The request could not be built.
    ClientError,
    /// A change needs confirmation: declined, or no terminal and no
    /// `--yes` (exit 3).
    ConfirmationRequired,
    /// A file given to `apply -f` or `artifacts upload` cannot be read or
    /// is not YAML resources.
    InvalidFile,
}

impl ClientProblem {
    fn name(self) -> &'static str {
        match self {
            Self::DaemonUnreachable => "daemon-unreachable",
            Self::TokenUnreadable => "token-unreadable",
            Self::ConfigUnreadable => "config-unreadable",
            Self::UsageError => "usage-error",
            Self::NotReady => "not-ready",
            Self::NotConnected => "not-connected",
            Self::UnexpectedResponse => "unexpected-response",
            Self::ClientError => "client-error",
            Self::ConfirmationRequired => "confirmation-required",
            Self::InvalidFile => "invalid-file",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::DaemonUnreachable => "The daemon cannot be reached",
            Self::TokenUnreadable => "The API token cannot be read",
            Self::ConfigUnreadable => "The daemon configuration cannot be read",
            Self::UsageError => "The command line is invalid",
            Self::NotReady => "An engine is not ready",
            Self::NotConnected => "The control plane link is not connected",
            Self::UnexpectedResponse => "The response does not match the contract",
            Self::ClientError => "The request cannot be built",
            Self::ConfirmationRequired => "The change was not confirmed",
            Self::InvalidFile => "The file cannot be read as resources",
        }
    }
}

/// Why a command did not succeed.
#[derive(Debug, Clone)]
pub struct Failure {
    /// The exit code.
    pub exit: i32,
    /// What failed, where and what to do (conventions, "Messages").
    pub message: String,
    /// The problem details object.
    pub problem: Value,
}

impl Failure {
    /// A failure on the client side; `message` is also the `detail`.
    pub fn client(kind: ClientProblem, message: String) -> Self {
        let exit = match kind {
            ClientProblem::UsageError => EXIT_USAGE,
            ClientProblem::ConfirmationRequired => EXIT_NOT_DONE,
            _ => EXIT_ERROR,
        };
        let problem = json!({
            "type": format!("{PREFIX}{}", kind.name()),
            "title": kind.title(),
            "detail": message,
        });
        Failure {
            exit,
            message,
            problem,
        }
    }

    /// A usage error (exit 2).
    pub fn usage(message: String) -> Self {
        Self::client(ClientProblem::UsageError, message)
    }

    /// Maps an error of the API client to the message table of section 5.
    pub fn from_api(e: Error, target: &Target) -> Self {
        match e {
            Error::Transport(_) if target.endpoint.starts_with("https://") => Self::client(
                ClientProblem::ClientError,
                format!(
                    "cannot reach shriked at {}: shrikectl does not support https yet; \
                     api.tls is set in {} (or the endpoint was given as https)",
                    target.endpoint,
                    crate::discovery::CONFIG_PATH
                ),
            ),
            Error::Transport(reason) => Self::client(
                ClientProblem::DaemonUnreachable,
                format!(
                    "cannot reach shriked at {}: {}; is it running? (systemctl status shriked)",
                    target.endpoint,
                    transport_reason(&reason)
                ),
            ),
            Error::Encode(e) => Self::client(
                ClientProblem::ClientError,
                format!("cannot encode the request: {e}"),
            ),
            Error::Decode { status, message } => Self::client(
                ClientProblem::UnexpectedResponse,
                format!(
                    "shriked answered {status} with a body shrikectl cannot read ({message}); \
                     are shrikectl and shriked the same version?"
                ),
            ),
            Error::Api { status, body, .. } => Self::from_problem_body(status, &body, target),
        }
    }

    /// An HTTP error response. The body is the problem object when it is
    /// one; otherwise an `about:blank` problem stands in for it.
    pub fn from_problem_body(status: u16, body: &[u8], target: &Target) -> Self {
        let problem = match serde_json::from_slice::<Value>(body) {
            Ok(v @ Value::Object(_)) => v,
            _ => {
                json!({"type": "about:blank", "title": format!("HTTP {status}"), "status": status})
            }
        };
        Failure {
            exit: EXIT_ERROR,
            message: api_message(status, &problem, target),
            problem,
        }
    }
}

/// The reason of a transport error, in the conventions' lowercase style.
fn transport_reason(reason: &str) -> String {
    let lower = reason.to_lowercase();
    for known in [
        "connection refused",
        "timed out",
        "connection reset",
        "host not found",
    ] {
        if lower.contains(known) {
            return known.to_owned();
        }
    }
    lower
}

fn str_field<'a>(problem: &'a Value, key: &str) -> Option<&'a str> {
    problem
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The human message for an API problem (design section 5).
fn api_message(status: u16, problem: &Value, target: &Target) -> String {
    let kind = str_field(problem, "type")
        .and_then(|t| t.strip_prefix(PREFIX))
        .unwrap_or("");
    let detail = str_field(problem, "detail");
    let d = detail.unwrap_or("no detail given");
    match kind {
        "unauthorized" => match &target.token {
            TokenSource::File(p) => format!(
                "the API token was rejected ({}); if the daemon was reinstalled, its token changed",
                p.display()
            ),
            TokenSource::Env => "the API token was rejected (SHRIKE_TOKEN); check its value".into(),
            TokenSource::None => format!(
                "the API requires a token, but api.auth is none in {}; restart shriked after \
                 changing api.auth",
                crate::discovery::CONFIG_PATH
            ),
        },
        "rate-limited" => {
            "too many failed logins to the API; wait a second and check the token".into()
        }
        "forbidden-origin" => "the API refused the request's Host or Origin; use the address in \
                               api.listen, not a host name"
            .into(),
        "read-only" if str_field(problem, "file").is_some() => {
            format!("{d}; edit the file, then: shrikectl reload")
        }
        // Delivered by the control plane (the detail says where to change
        // it) or a packaged artifact: there is no file to edit.
        "read-only" => d.to_owned(),
        "precondition-failed" => format!("{d}; run the command again"),
        "validation-failed" => validation_lines(problem).unwrap_or_else(|| d.to_owned()),
        "payload-too-large" => "the artifact is larger than the API accepts (256 MiB)".into(),
        "unavailable" => {
            format!("shriked is up but cannot serve verdicts: {d}; see journalctl -u shriked")
        }
        "internal-error" => {
            format!("shriked failed: {d}; nothing was changed. See journalctl -u shriked")
        }
        "not-found" | "in-use" if detail.is_some() => d.to_owned(),
        _ => {
            let title = str_field(problem, "title").unwrap_or("error");
            match detail {
                Some(d) => format!("the API answered {status}: {title}: {d}"),
                None => format!("the API answered {status}: {title}"),
            }
        }
    }
}

/// One line per `errors[]` entry: `file line N: Kind "name" path: message`.
fn validation_lines(problem: &Value) -> Option<String> {
    let errors = problem.get("errors")?.as_array()?;
    if errors.is_empty() {
        return None;
    }
    let lines: Vec<String> = errors
        .iter()
        .map(|e| {
            let s = |k| e.get(k).and_then(Value::as_str);
            let mut line = String::new();
            if let Some(f) = s("file") {
                line.push_str(f);
                if let Some(n) = e.get("line").and_then(Value::as_u64) {
                    line.push_str(&format!(" line {n}"));
                }
                line.push_str(": ");
            }
            if let (Some(k), Some(n)) = (s("kind"), s("name")) {
                line.push_str(&format!("{k} \"{n}\" "));
            }
            if let Some(p) = s("path").filter(|p| !p.is_empty()) {
                line.push_str(&format!("{p}: "));
            }
            line.push_str(s("message").unwrap_or("invalid"));
            line
        })
        .collect();
    Some(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn target() -> Target {
        Target {
            endpoint: "http://127.0.0.1:7480".into(),
            token: TokenSource::File(PathBuf::from("/etc/shrike/api-token")),
        }
    }

    fn problem(kind: &str, status: u16, detail: &str) -> Failure {
        let body = json!({"type": format!("{PREFIX}{kind}"), "title": "T", "status": status, "detail": detail});
        Failure::from_problem_body(status, body.to_string().as_bytes(), &target())
    }

    #[test]
    fn exit_codes_are_those_of_the_design() {
        assert_eq!(
            (EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_NOT_DONE),
            (0, 1, 2, 3)
        );
        assert_eq!(Failure::usage("x".into()).exit, EXIT_USAGE);
        assert_eq!(
            Failure::client(ClientProblem::TokenUnreadable, "x".into()).exit,
            EXIT_ERROR
        );
        assert_eq!(problem("unauthorized", 401, "d").exit, EXIT_ERROR);
        assert_eq!(
            Failure::client(ClientProblem::ConfirmationRequired, "x".into()).exit,
            EXIT_NOT_DONE
        );
    }

    #[test]
    fn unreachable_names_the_endpoint_and_the_next_step() {
        let f = Failure::from_api(
            Error::Transport("io: Connection refused (os error 111)".into()),
            &target(),
        );
        assert_eq!(
            f.message,
            "cannot reach shriked at http://127.0.0.1:7480: connection refused; is it running? (systemctl status shriked)"
        );
        assert_eq!(f.problem["type"], "urn:shrike:problem:daemon-unreachable");
        assert_eq!(f.problem["detail"], f.message.as_str());
    }

    #[test]
    fn https_says_it_is_not_supported_yet() {
        let mut t = target();
        t.endpoint = "https://127.0.0.1:7480".into();
        let f = Failure::from_api(Error::Transport("tls: unsupported".into()), &t);
        assert!(
            f.message.contains("does not support https yet"),
            "{}",
            f.message
        );
        assert!(!f.message.contains("is it running"));
    }

    #[test]
    fn each_problem_type_maps_to_its_message() {
        let cases = [
            (
                "unauthorized",
                401,
                "the API token was rejected (/etc/shrike/api-token); if the daemon was reinstalled, its token changed",
            ),
            (
                "rate-limited",
                429,
                "too many failed logins to the API; wait a second and check the token",
            ),
            (
                "forbidden-origin",
                403,
                "the API refused the request's Host or Origin; use the address in api.listen, not a host name",
            ),
            ("not-found", 404, "D"),
            ("in-use", 409, "D"),
            ("read-only", 409, "D"),
            ("precondition-failed", 412, "D; run the command again"),
            (
                "payload-too-large",
                413,
                "the artifact is larger than the API accepts (256 MiB)",
            ),
            (
                "unavailable",
                503,
                "shriked is up but cannot serve verdicts: D; see journalctl -u shriked",
            ),
            (
                "internal-error",
                500,
                "shriked failed: D; nothing was changed. See journalctl -u shriked",
            ),
            ("method-not-allowed", 405, "the API answered 405: T: D"),
        ];
        for (kind, status, want) in cases {
            let f = problem(kind, status, "D");
            assert_eq!(f.message, want, "{kind}");
            // The daemon's object is kept unchanged.
            assert_eq!(f.problem["type"], format!("{PREFIX}{kind}"));
            assert_eq!(f.problem["detail"], "D");
        }
    }

    #[test]
    fn read_only_suggests_reload_only_for_a_file() {
        let t = target();
        let msg = |extra: Value| {
            let mut body = json!({"type": format!("{PREFIX}read-only"), "title": "T",
                                  "status": 409, "detail": "D"});
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            Failure::from_problem_body(409, body.to_string().as_bytes(), &t).message
        };
        assert_eq!(
            msg(json!({"file": "/etc/shrike/resources/edge.yaml"})),
            "D; edit the file, then: shrikectl reload"
        );
        assert_eq!(
            msg(json!({"control_plane": {"url": "https://cp.example", "config_set": "edge"}})),
            "D"
        );
        assert_eq!(msg(json!({})), "D", "a packaged artifact");
    }

    #[test]
    fn unauthorized_names_the_token_source() {
        let mut t = target();
        t.token = TokenSource::Env;
        let body =
            br#"{"type":"urn:shrike:problem:unauthorized","title":"T","status":401,"detail":"d"}"#;
        assert!(
            Failure::from_problem_body(401, body, &t)
                .message
                .contains("SHRIKE_TOKEN")
        );
    }

    #[test]
    fn validation_failed_is_one_line_per_error() {
        let body = json!({
            "type": "urn:shrike:problem:validation-failed", "title": "T", "status": 422,
            "detail": "2 errors",
            "errors": [
                {"file": "web.yaml", "line": 9, "kind": "Policy", "name": "default",
                 "path": "/engines/0/mode", "message": "\"detct\" must be off, detect or block"},
                {"path": "", "message": "no Site"}
            ]
        });
        let f = Failure::from_problem_body(422, body.to_string().as_bytes(), &target());
        assert_eq!(
            f.message,
            "web.yaml line 9: Policy \"default\" /engines/0/mode: \"detct\" must be off, detect or block\nno Site"
        );
    }

    #[test]
    fn a_body_that_is_no_problem_gets_a_stand_in() {
        let f = Failure::from_problem_body(502, b"<html>bad gateway</html>", &target());
        assert_eq!(f.problem["type"], "about:blank");
        assert_eq!(f.problem["status"], 502);
        assert_eq!(f.message, "the API answered 502: HTTP 502");
    }
}
