//! Exceptions: scoped exemptions the pipeline applies before it calls an
//! engine (spec 6.4, `Exception` in the admin API contract C3).

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;

use crate::normalised::{FieldRef, LocationKind, NormalisedView};

/// The rule broken by a `skip_engine` exception with a field condition,
/// without the key: the daemon prints it after the key path
/// (`/match/field: <rule>`), [`Exception::new`] after `match.field`.
macro_rules! skip_engine_with_field {
    () => {
        "is not allowed with action skip_engine (a client could send the field \
         to skip inspection): use action exclude_field to ignore this field, \
         or remove match.field and skip by path or method"
    };
}

/// The longest path value of a [`PathMatch`], in bytes (C3 `maxLength`).
pub const MAX_PATH_MATCH_BYTES: usize = 2048;

/// What an exception does to the engine configs it lists (spec 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExceptionAction {
    /// The configs are not called for matching requests.
    SkipEngine,
    /// The matching field is hidden from the configs: it is listed in
    /// [`EngineCx::excluded`](crate::EngineCx::excluded).
    ExcludeField,
}

impl ExceptionAction {
    /// The name used in resources and the API: `skip_engine`,
    /// `exclude_field`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ExceptionAction::SkipEngine => "skip_engine",
            ExceptionAction::ExcludeField => "exclude_field",
        }
    }
}

impl fmt::Display for ExceptionAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A condition on the normalised `path` field (spec 3.2), never on the raw
/// target (C3 `PathMatch`).
///
/// A path that contains a `.` or `..` segment never matches, whatever the
/// kind, so such a request is always inspected: otherwise
/// `/health/../admin` would match the prefix `/health/` (C3, issue #49).
/// Segments are split at `/` and at `\` (Windows backends), and each is cut
/// at its first `;` (path parameters, which Tomcat and Spring drop before
/// they resolve dots), so `/health/..;/admin` and `/health/..\admin` never
/// match either. The rule is applied conservatively: it only ever makes
/// more requests inspected.
#[derive(Clone, PartialEq, Eq)]
pub struct PathMatch {
    kind: PathMatchKind,
    value: Bytes,
    /// For `pattern`: the value split at every `*`.
    parts: Vec<Bytes>,
}

/// How a [`PathMatch`] compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathMatchKind {
    /// The whole path equals the value.
    Exact,
    /// The path starts with the value.
    Prefix,
    /// The whole path matches the value, where `*` matches any run of
    /// bytes, `/` included.
    Pattern,
}

impl PathMatchKind {
    /// The name used in resources and the API: `exact`, `prefix`,
    /// `pattern`.
    pub const fn as_str(self) -> &'static str {
        match self {
            PathMatchKind::Exact => "exact",
            PathMatchKind::Prefix => "prefix",
            PathMatchKind::Pattern => "pattern",
        }
    }
}

impl PathMatch {
    /// A path condition. The value starts with `/` and is 1 to
    /// [`MAX_PATH_MATCH_BYTES`] bytes long, as C3 requires. The limit counts
    /// bytes, not characters.
    pub fn new(kind: PathMatchKind, value: impl Into<Bytes>) -> Result<Self, InvalidException> {
        let value = value.into();
        if value.first() != Some(&b'/') {
            return Err(InvalidException("match.path.value must start with /"));
        }
        if value.len() > MAX_PATH_MATCH_BYTES {
            return Err(InvalidException(
                "match.path.value is longer than 2048 bytes",
            ));
        }
        let parts = match kind {
            PathMatchKind::Pattern => {
                let mut parts = Vec::new();
                let mut start = 0;
                for (i, b) in value.iter().enumerate() {
                    if *b == b'*' {
                        parts.push(value.slice(start..i));
                        start = i + 1;
                    }
                }
                parts.push(value.slice(start..));
                parts
            }
            PathMatchKind::Exact | PathMatchKind::Prefix => Vec::new(),
        };
        Ok(PathMatch { kind, value, parts })
    }

    /// How the path is compared.
    pub fn kind(&self) -> PathMatchKind {
        self.kind
    }

    /// The value compared against.
    pub fn value(&self) -> &Bytes {
        &self.value
    }

    /// Whether `path`, the decoded `path` field, matches.
    pub fn matches(&self, path: &[u8]) -> bool {
        if has_dot_segment(path) {
            return false;
        }
        match self.kind {
            PathMatchKind::Exact => path == &self.value[..],
            PathMatchKind::Prefix => path.starts_with(&self.value),
            PathMatchKind::Pattern => glob(&self.parts, path),
        }
    }
}

impl fmt::Debug for PathMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The value is operator configuration, not request data.
        f.debug_struct("PathMatch")
            .field("kind", &self.kind)
            .field("value", &String::from_utf8_lossy(&self.value))
            .finish()
    }
}

/// Whether `path` has a dot segment: a segment, split at `/` or `\` and
/// cut at its first `;`, that is `.` or `..`.
pub(crate) fn has_dot_segment(path: &[u8]) -> bool {
    path.split(|b| *b == b'/' || *b == b'\\').any(|seg| {
        let seg = seg.split(|b| *b == b';').next().unwrap_or(seg);
        seg == b"." || seg == b".."
    })
}

/// Matches `s` against a pattern split at its `*`s (`parts.len()` is the
/// number of `*` plus one). Leftmost matching of the middle parts is enough
/// because `*` is the only wildcard.
fn glob(parts: &[Bytes], s: &[u8]) -> bool {
    let (first, rest) = match parts.split_first() {
        Some(p) => p,
        None => return s.is_empty(),
    };
    let Some((last, middle)) = rest.split_last() else {
        return s == &first[..];
    };
    if s.len() < first.len() + last.len() || !s.starts_with(first) || !s.ends_with(last) {
        return false;
    }
    let mut hay = &s[first.len()..s.len() - last.len()];
    for part in middle {
        if part.is_empty() {
            continue;
        }
        match find(hay, part) {
            Some(i) => hay = &hay[i + part.len()..],
            None => return false,
        }
    }
    true
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Which requests, and for `exclude_field` which field, an exception
/// matches (C3 `ExceptionMatch`). Every condition given must hold; at least
/// one is required.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExceptionMatch {
    /// A condition on the decoded `path` field.
    pub path: Option<PathMatch>,
    /// The request method, compared exactly (C3: `^[A-Z]{1,16}$`).
    pub method: Option<Bytes>,
    /// The field to hide. Only `exclude_field` takes one: a field condition
    /// on `skip_engine` would let any client switch inspection off by
    /// sending the field (issue #57).
    pub field: Option<FieldRef>,
}

impl ExceptionMatch {
    /// Whether the path and method conditions hold. The field is not
    /// checked here.
    pub(crate) fn matches_request(&self, method: &[u8], path: Option<&[u8]>) -> bool {
        if let Some(m) = &self.method
            && m[..] != *method
        {
            return false;
        }
        if let Some(p) = &self.path {
            return path.is_some_and(|path| p.matches(path));
        }
        true
    }
}

/// An exception as the pipeline applies it (spec 6.4).
///
/// The daemon builds one per `Exception` resource and hands each [`Site`]
/// the exceptions whose `site` names it.
///
/// [`Site`]: super::Site
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    name: Arc<str>,
    configs: Vec<Arc<str>>,
    matcher: ExceptionMatch,
    action: ExceptionAction,
}

impl Exception {
    /// An exception named `name` for the engine configs `configs` (C3:
    /// `configs` holds EngineConfig names, at least one).
    ///
    /// Fails when `configs` is empty, `matcher` has no condition, the
    /// exception has no field but uses `exclude_field` (spec 6.4), or it has
    /// a field and uses `skip_engine` (C3, a departure from spec 6.4).
    ///
    /// It does not enforce the rest of the C3 schema (the `method` pattern,
    /// unique `configs`, the name): the daemon validates resources against
    /// the schema first, and turns an [`InvalidException`] into a 422 that
    /// names the resource.
    pub fn new(
        name: impl Into<Arc<str>>,
        configs: Vec<Arc<str>>,
        matcher: ExceptionMatch,
        action: ExceptionAction,
    ) -> Result<Self, InvalidException> {
        if configs.is_empty() {
            return Err(InvalidException("configs is empty"));
        }
        if matcher.path.is_none() && matcher.method.is_none() && matcher.field.is_none() {
            return Err(InvalidException("match has no condition"));
        }
        if matcher.field.is_none() && action == ExceptionAction::ExcludeField {
            return Err(InvalidException(
                "an exception without match.field must use action skip_engine",
            ));
        }
        if matcher.field.is_some() && action == ExceptionAction::SkipEngine {
            return Err(InvalidException(concat!(
                "match.field ",
                skip_engine_with_field!()
            )));
        }
        Ok(Exception {
            name: name.into(),
            configs,
            matcher,
            action,
        })
    }

    /// The exception's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The engine config names it applies to.
    pub fn configs(&self) -> &[Arc<str>] {
        &self.configs
    }

    /// What it matches.
    pub fn matcher(&self) -> &ExceptionMatch {
        &self.matcher
    }

    /// What it does.
    pub fn action(&self) -> ExceptionAction {
        self.action
    }
}

/// The message for a `skip_engine` exception with a field condition, to
/// print after the key path. Shared with the daemon's resource validation
/// so the two cannot drift.
pub const SKIP_ENGINE_WITH_FIELD: &str = skip_engine_with_field!();

/// The error returned for an exception that breaks a rule of spec 6.4 or
/// C3. The message names the offending key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidException(&'static str);

impl fmt::Display for InvalidException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid exception: {}", self.0)
    }
}

impl std::error::Error for InvalidException {}

/// The decoded value of the view's `path` field, if it has one.
pub(crate) fn path_of(view: &NormalisedView) -> Option<&[u8]> {
    view.fields()
        .iter()
        .find(|f| f.kind == LocationKind::Path)
        .map(|f| &f.decoded[..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pm(kind: PathMatchKind, v: &'static str) -> PathMatch {
        PathMatch::new(kind, Bytes::from_static(v.as_bytes())).unwrap()
    }

    #[test]
    fn exact_and_prefix() {
        let e = pm(PathMatchKind::Exact, "/health");
        assert!(e.matches(b"/health"));
        assert!(!e.matches(b"/health/"));
        assert!(!e.matches(b"/healthz"));
        let p = pm(PathMatchKind::Prefix, "/health/");
        assert!(p.matches(b"/health/"));
        assert!(p.matches(b"/health/live"));
        assert!(!p.matches(b"/health"));
        assert!(!p.matches(b"/admin"));
    }

    #[test]
    fn dot_segments_never_match() {
        let p = pm(PathMatchKind::Prefix, "/health/");
        for path in [
            &b"/health/../admin"[..],
            b"/health/./x",
            b"/health/..",
            b"/health/.",
            b"/health/a/../../admin",
        ] {
            assert!(!p.matches(path), "{}", String::from_utf8_lossy(path));
        }
        let any = pm(PathMatchKind::Pattern, "/*");
        assert!(!any.matches(b"/a/../b"));
        assert!(!pm(PathMatchKind::Exact, "/a/../b").matches(b"/a/../b"));
        // Path parameters and backslashes (C3, issue #49).
        for path in [
            &b"/health/..;/admin"[..],
            b"/health/..;x=1/admin",
            b"/health/.;/x",
            b"/health/..\\admin",
            b"/health/x\\..\\..\\admin",
            b"/health/..;",
        ] {
            assert!(!p.matches(path), "{}", String::from_utf8_lossy(path));
        }
        // Dots inside a segment are ordinary characters.
        assert!(p.matches(b"/health/.well-known"));
        assert!(p.matches(b"/health/a..b"));
        assert!(p.matches(b"/health/..."));
        assert!(
            p.matches(b"/health/a;..;b"),
            "dots after the first ; are a parameter"
        );
        assert!(p.matches(b"/health/;.."));
    }

    #[test]
    fn dot_segment_detection() {
        assert!(has_dot_segment(b"."));
        assert!(has_dot_segment(b"/.."));
        assert!(has_dot_segment(b"/a/./"));
        assert!(!has_dot_segment(b"/"));
        assert!(!has_dot_segment(b"/.a/b./..c"));
        assert!(!has_dot_segment(b""));
        assert!(has_dot_segment(b"/a/..;/b"));
        assert!(has_dot_segment(b"\\..\\b"));
        assert!(has_dot_segment(b"/a/.;x/b"));
        assert!(!has_dot_segment(b"/a/..x;/b"));
    }

    #[test]
    fn patterns() {
        let cases: &[(&str, &str, bool)] = &[
            ("/static/*", "/static/", true),
            ("/static/*", "/static/a/b.css", true),
            ("/static/*", "/stati", false),
            ("/api/*/status", "/api/v1/status", true),
            ("/api/*/status", "/api/v1/x/status", true),
            ("/api/*/status", "/api/status", false),
            ("/api/*/status", "/api/v1/status/x", false),
            ("/a*b*c", "/abc", true),
            ("/a*b*c", "/a-b-b-c", true),
            ("/a*b*c", "/acb", false),
            ("/a**", "/a", true),
            ("/no-star", "/no-star", true),
            ("/no-star", "/no-star/", false),
            ("/*.php", "/x/y.php", true),
            ("/*.php", "/x/y.phps", false),
            ("/ab*ba", "/aba", false),
            ("/ab*ba", "/abba", true),
        ];
        for (pat, path, want) in cases {
            assert_eq!(
                pm(PathMatchKind::Pattern, pat).matches(path.as_bytes()),
                *want,
                "{pat} vs {path}"
            );
        }
    }

    #[test]
    fn path_match_validation() {
        assert!(PathMatch::new(PathMatchKind::Exact, &b"health"[..]).is_err());
        assert!(PathMatch::new(PathMatchKind::Exact, &b""[..]).is_err());
        assert!(PathMatch::new(PathMatchKind::Prefix, vec![b'/'; 2048]).is_ok());
        let err = PathMatch::new(PathMatchKind::Prefix, vec![b'/'; 2049]).unwrap_err();
        assert!(err.to_string().contains("2048"), "{err}");
        assert_eq!(PathMatchKind::Pattern.as_str(), "pattern");
        assert!(format!("{:?}", pm(PathMatchKind::Exact, "/x")).contains("/x"));
    }

    #[test]
    fn exception_rules() {
        let configs = vec![Arc::from("ml-default")];
        let none = ExceptionMatch::default();
        assert!(
            Exception::new("a", configs.clone(), none, ExceptionAction::SkipEngine).is_err(),
            "no condition"
        );
        let method = ExceptionMatch {
            method: Some(Bytes::from_static(b"OPTIONS")),
            ..Default::default()
        };
        assert!(Exception::new("a", vec![], method.clone(), ExceptionAction::SkipEngine).is_err());
        let err = Exception::new(
            "a",
            configs.clone(),
            method.clone(),
            ExceptionAction::ExcludeField,
        )
        .unwrap_err();
        assert!(err.to_string().contains("skip_engine"), "{err}");
        let ok = Exception::new("a", configs, method, ExceptionAction::SkipEngine).unwrap();
        assert_eq!(ok.name(), "a");
        assert_eq!(&*ok.configs()[0], "ml-default");
        assert_eq!(ok.action().to_string(), "skip_engine");
        assert!(ok.matcher().method.is_some());
    }

    #[test]
    fn skip_engine_rejects_a_field_condition() {
        let configs = vec![Arc::from("ml-default")];
        let field = || Some(FieldRef::new(LocationKind::Query, &b"debug"[..]).unwrap());
        let path = || Some(pm(PathMatchKind::Prefix, "/api/"));
        let method = || Some(Bytes::from_static(b"POST"));
        // Rejected alone and with path or method conditions.
        for matcher in [
            ExceptionMatch {
                field: field(),
                ..Default::default()
            },
            ExceptionMatch {
                path: path(),
                method: method(),
                field: field(),
            },
        ] {
            let err = Exception::new("a", configs.clone(), matcher, ExceptionAction::SkipEngine)
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("invalid exception: match.field {SKIP_ENGINE_WITH_FIELD}")
            );
            assert!(SKIP_ENGINE_WITH_FIELD.starts_with("is not allowed"));
            assert!(SKIP_ENGINE_WITH_FIELD.contains("exclude_field"));
            assert!(SKIP_ENGINE_WITH_FIELD.contains("skip by path or method"));
        }
        // Still valid: skip_engine on path or method, exclude_field on a field.
        for matcher in [
            ExceptionMatch {
                path: path(),
                ..Default::default()
            },
            ExceptionMatch {
                method: method(),
                ..Default::default()
            },
            ExceptionMatch {
                path: path(),
                method: method(),
                field: None,
            },
        ] {
            assert!(
                Exception::new("a", configs.clone(), matcher, ExceptionAction::SkipEngine).is_ok()
            );
        }
        for matcher in [
            ExceptionMatch {
                field: field(),
                ..Default::default()
            },
            ExceptionMatch {
                path: path(),
                method: method(),
                field: field(),
            },
        ] {
            assert!(
                Exception::new("a", configs.clone(), matcher, ExceptionAction::ExcludeField)
                    .is_ok()
            );
        }
    }

    #[test]
    fn request_conditions() {
        let m = ExceptionMatch {
            path: Some(pm(PathMatchKind::Prefix, "/api/")),
            method: Some(Bytes::from_static(b"POST")),
            field: None,
        };
        assert!(m.matches_request(b"POST", Some(b"/api/x")));
        assert!(
            !m.matches_request(b"post", Some(b"/api/x")),
            "method is exact"
        );
        assert!(!m.matches_request(b"GET", Some(b"/api/x")));
        assert!(!m.matches_request(b"POST", Some(b"/web/x")));
        assert!(!m.matches_request(b"POST", None), "no path field, no match");
        let method_only = ExceptionMatch {
            method: Some(Bytes::from_static(b"OPTIONS")),
            ..Default::default()
        };
        assert!(method_only.matches_request(b"OPTIONS", None));
        assert!(
            method_only.matches_request(b"OPTIONS", Some(b"/a/../b")),
            "the dot segment rule is a rule of path conditions"
        );
    }
}
