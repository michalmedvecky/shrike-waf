//! What an engine returns for one phase of one transaction (spec 3.4).
//!
//! Events and the local API carry decisions as JSON, in exactly this shape:
//!
//! ```json
//! {"verdict":"block","score":0.97,"reason":"ml.sqli","message":"…",
//!  "findings":[{"field":{"kind":"query","name":"id"},"class":"sqli","score":0.97,
//!               "range":{"start":0,"end":12}}],
//!  "tags":["partial_inspection"]}
//! ```

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;
use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::normalised::FieldRef;

/// An engine's opinion about a transaction (spec 3.4). Not to be confused
/// with the transaction's final [`Action`](crate::Action).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// No opinion: the chain continues.
    Pass,
    /// Block the request.
    Block,
    /// Stop the chain and let the request through, for allow lists.
    Allow,
}

impl Verdict {
    /// The name used in API, metrics labels and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Block => "block",
            Verdict::Allow => "allow",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A confidence that a request is an attack: a finite number from 0.0 to 1.0
/// inclusive.
///
/// Scores are totally ordered, so engines can take the highest one with
/// [`Iterator::max`]. `-0.0` is stored as `0.0`. Serialized as a JSON number;
/// deserializing rejects values outside the range.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f32", into = "f32")]
pub struct Score(f32);

impl Score {
    /// The lowest score: certainly not an attack.
    pub const ZERO: Score = Score(0.0);
    /// The highest score: certainly an attack.
    pub const ONE: Score = Score(1.0);

    /// A score, if `value` is finite and within 0.0 to 1.0 inclusive.
    pub fn new(value: f32) -> Result<Self, InvalidScore> {
        if (0.0..=1.0).contains(&value) {
            // Adding 0.0 turns -0.0 into 0.0, keeping Eq and Ord consistent.
            Ok(Score(value + 0.0))
        } else {
            Err(InvalidScore(value))
        }
    }

    /// The score as a number.
    pub const fn get(self) -> f32 {
        self.0
    }
}

impl Eq for Score {}

impl PartialOrd for Score {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Score {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl TryFrom<f32> for Score {
    type Error = InvalidScore;

    fn try_from(value: f32) -> Result<Self, Self::Error> {
        Score::new(value)
    }
}

impl From<Score> for f32 {
    fn from(score: Score) -> Self {
        score.0
    }
}

impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The error returned for a score that is not finite or not within 0.0 to
/// 1.0.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InvalidScore(f32);

impl fmt::Display for InvalidScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid score {}: must be from 0.0 to 1.0", self.0)
    }
}

impl std::error::Error for InvalidScore {}

/// The longest reason accepted, in bytes.
const REASON_MAX_LEN: usize = 64;

/// A stable machine-readable code for why an engine decided as it did, such
/// as `ml.sqli` or `modsec.942100` (spec 3.4).
///
/// The format is `<engine>.<code>`: the engine kind (a lowercase ASCII
/// letter, then lowercase letters, digits or `_`), one dot, and a code of one
/// or more lowercase letters, digits or `_`. At most 64 bytes. Events and
/// metrics filter on reasons, so an engine never puts request data in one.
///
/// Serialized as a JSON string; deserializing validates it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Reason(Cow<'static, str>);

impl Reason {
    /// A reason, if `code` has the format `<engine>.<code>`.
    pub fn new(code: impl Into<Cow<'static, str>>) -> Result<Self, InvalidReason> {
        let code = code.into();
        if is_valid_reason(code.as_bytes()) {
            Ok(Reason(code))
        } else {
            Err(InvalidReason(code.into_owned()))
        }
    }

    /// A reason from a string constant, checked at compile time when used in
    /// a constant:
    ///
    /// ```
    /// use shrike_core::Reason;
    /// const SQLI: Reason = Reason::from_static("ml.sqli");
    /// assert_eq!(SQLI.as_str(), "ml.sqli");
    /// ```
    ///
    /// # Panics
    ///
    /// If `code` is not a valid reason. In a `const` item that is a compile
    /// error; use [`Reason::new`] for values not known at compile time.
    pub const fn from_static(code: &'static str) -> Self {
        assert!(
            is_valid_reason(code.as_bytes()),
            "invalid reason: expected <engine>.<code> in lowercase"
        );
        Reason(Cow::Borrowed(code))
    }

    /// The reason as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The engine part, before the dot.
    pub fn engine(&self) -> &str {
        self.0.split_once('.').map_or("", |(engine, _)| engine)
    }
}

const fn is_valid_reason(b: &[u8]) -> bool {
    if b.is_empty() || b.len() > REASON_MAX_LEN || !b[0].is_ascii_lowercase() {
        return false;
    }
    let mut dot = None;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'.' {
            if dot.is_some() {
                return false;
            }
            dot = Some(i);
        } else if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') {
            return false;
        }
        i += 1;
    }
    // A dot with something on both sides; b[0] is a letter, so the engine
    // part is never empty.
    matches!(dot, Some(d) if d + 1 < b.len())
}

impl TryFrom<String> for Reason {
    type Error = InvalidReason;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Reason::new(value)
    }
}

impl From<Reason> for String {
    fn from(reason: Reason) -> Self {
        reason.0.into_owned()
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The error returned for a string that is not a valid [`Reason`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidReason(String);

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid reason {:?}: expected <engine>.<code> in lowercase letters, digits and _, at most {REASON_MAX_LEN} bytes",
            self.0
        )
    }
}

impl std::error::Error for InvalidReason {}

/// One field that contributed to a decision (spec 3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// The field, by location kind and name.
    pub field: FieldRef,
    /// The attack class, such as `sqli` or `xss`; the ML engine uses its
    /// model's class names (spec 9.2).
    pub class: Cow<'static, str>,
    /// The engine's confidence for this field.
    pub score: Score,
    /// The byte range that triggered the finding, as offsets into the
    /// field's decoded value (`start..end`, `end` exclusive). Serialized as
    /// `{"start":0,"end":12}`.
    pub range: Range<usize>,
}

/// One engine's decision for one phase of one transaction (spec 3.4).
///
/// Serialized as `{"verdict":…,"score":…,"reason":…,"message":…,
/// "findings":[…],"tags":[…]}`; see the [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// The engine's opinion.
    pub verdict: Verdict,
    /// The engine's confidence that the request is an attack.
    pub score: Score,
    /// Why, as a stable code. Every decision has one, a `pass` too (such as
    /// `ml.benign`), so that events can always be filtered by reason.
    pub reason: Reason,
    /// One human-readable sentence. Never contains request data, because it
    /// goes to logs (spec 6.9).
    pub message: Cow<'static, str>,
    /// The fields that contributed, if any.
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// Free-form strings for filtering events.
    ///
    /// Conditions that are not worth a field of their own are tags. One tag
    /// is defined by the spec: [`Decision::PARTIAL_INSPECTION`], set when an
    /// engine inspected only part of the request (spec 9.1).
    #[serde(default)]
    pub tags: Vec<Cow<'static, str>>,
}

impl Decision {
    /// The tag of a decision made on part of the request only, because the
    /// engine hit its own budget (spec 9.1, `max_windows`).
    pub const PARTIAL_INSPECTION: &'static str = "partial_inspection";

    /// A decision without findings or tags.
    pub fn new(
        verdict: Verdict,
        score: Score,
        reason: Reason,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        Decision {
            verdict,
            score,
            reason,
            message: message.into(),
            findings: Vec::new(),
            tags: Vec::new(),
        }
    }

    /// Whether the decision carries `tag`.
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalised::LocationKind;

    #[test]
    fn score_accepts_the_closed_unit_range() {
        for v in [0.0, 0.5, 0.97, 1.0] {
            assert_eq!(Score::new(v).unwrap().get(), v);
        }
        assert_eq!(Score::ZERO.get(), 0.0);
        assert_eq!(Score::ONE.get(), 1.0);
    }

    #[test]
    fn score_rejects_out_of_range_and_non_finite() {
        for v in [
            -0.01,
            1.000_001,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            -1.0,
        ] {
            let err = Score::new(v).unwrap_err();
            assert!(err.to_string().starts_with("invalid score"), "{err}");
        }
    }

    #[test]
    fn score_negative_zero_equals_zero() {
        let z = Score::new(-0.0).unwrap();
        assert_eq!(z, Score::ZERO);
        assert_eq!(z.cmp(&Score::ZERO), Ordering::Equal);
        assert!(z.get().is_sign_positive());
    }

    #[test]
    fn score_orders_and_converts() {
        let a = Score::new(0.2).unwrap();
        let b = Score::try_from(0.9).unwrap();
        assert!(a < b);
        assert_eq!([a, b, Score::ZERO].into_iter().max(), Some(b));
        assert_eq!(f32::from(b), 0.9);
        assert_eq!(b.to_string(), "0.9");
        assert_eq!(a.partial_cmp(&b), Some(Ordering::Less));
    }

    #[test]
    fn score_serde_validates() {
        assert_eq!(
            serde_json::to_string(&Score::new(0.97).unwrap()).unwrap(),
            "0.97"
        );
        assert_eq!(serde_json::from_str::<Score>("0.25").unwrap().get(), 0.25);
        assert!(serde_json::from_str::<Score>("1.5").is_err());
        assert!(serde_json::from_str::<Score>("-0.5").is_err());
    }

    #[test]
    fn reason_accepts_engine_dot_code() {
        for ok in [
            "ml.sqli",
            "modsec.942100",
            "ml.budget",
            "ip_filter.deny_list",
            "a.b",
            "x9.0",
        ] {
            let r = Reason::new(ok).unwrap();
            assert_eq!(r.as_str(), ok);
            assert_eq!(r.to_string(), ok);
        }
        assert_eq!(
            Reason::new(String::from("modsec.942100")).unwrap().engine(),
            "modsec"
        );
    }

    #[test]
    fn reason_rejects_other_shapes() {
        let too_long = format!("ml.{}", "a".repeat(62));
        assert_eq!(too_long.len(), 65);
        assert!(
            Reason::new(format!("ml.{}", "a".repeat(61))).is_ok(),
            "64 bytes is fine"
        );
        for bad in [
            "",
            "ml",
            "ml.",
            ".sqli",
            "ML.sqli",
            "ml.SQLi",
            "ml.sqli.extra",
            "ml-x.sqli",
            "9ml.sqli",
            "_ml.sqli",
            "ml.sq li",
            "ml.sqlí",
            too_long.as_str(),
        ] {
            let err = Reason::new(bad.to_owned()).unwrap_err();
            assert!(
                err.to_string().starts_with("invalid reason"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn reason_from_static_in_const() {
        const R: Reason = Reason::from_static("noop.pass");
        assert_eq!(R.engine(), "noop");
    }

    #[test]
    #[should_panic(expected = "invalid reason")]
    fn reason_from_static_panics_at_runtime_on_invalid() {
        let code: &'static str = Box::leak(String::from("Bad").into_boxed_str());
        let _ = Reason::from_static(code);
    }

    #[test]
    fn reason_serde_validates() {
        let r: Reason = serde_json::from_str("\"ml.xss\"").unwrap();
        assert_eq!(serde_json::to_string(&r).unwrap(), "\"ml.xss\"");
        assert_eq!(String::from(r), "ml.xss");
        assert!(serde_json::from_str::<Reason>("\"ML.XSS\"").is_err());
    }

    #[test]
    fn verdict_names() {
        for v in [Verdict::Pass, Verdict::Block, Verdict::Allow] {
            assert_eq!(serde_json::to_string(&v).unwrap(), format!("\"{v}\""));
        }
    }

    const AGREED_JSON: &str = r#"{"verdict":"block","score":0.97,"reason":"ml.sqli","message":"SQL injection in query parameter","findings":[{"field":{"kind":"query","name":"id"},"class":"sqli","score":0.97,"range":{"start":0,"end":12}}],"tags":["partial_inspection"]}"#;

    fn agreed_decision() -> Decision {
        let score = Score::new(0.97).unwrap();
        let mut d = Decision::new(
            Verdict::Block,
            score,
            Reason::from_static("ml.sqli"),
            "SQL injection in query parameter",
        );
        d.findings.push(Finding {
            field: FieldRef::new(LocationKind::Query, "id"),
            class: Cow::Borrowed("sqli"),
            score,
            range: 0..12,
        });
        d.tags.push(Cow::Borrowed(Decision::PARTIAL_INSPECTION));
        d
    }

    #[test]
    fn decision_serializes_to_the_agreed_shape() {
        assert_eq!(
            serde_json::to_string(&agreed_decision()).unwrap(),
            AGREED_JSON
        );
    }

    #[test]
    fn decision_round_trips() {
        let d: Decision = serde_json::from_str(AGREED_JSON).unwrap();
        assert_eq!(d, agreed_decision());
        assert!(d.has_tag(Decision::PARTIAL_INSPECTION));
        assert!(!d.has_tag("other"));
    }

    #[test]
    fn decision_findings_and_tags_default_to_empty() {
        let d: Decision = serde_json::from_str(
            r#"{"verdict":"pass","score":0,"reason":"ml.benign","message":"no attack found"}"#,
        )
        .unwrap();
        assert!(d.findings.is_empty() && d.tags.is_empty());
        assert_eq!(
            serde_json::to_string(&d).unwrap(),
            r#"{"verdict":"pass","score":0.0,"reason":"ml.benign","message":"no attack found","findings":[],"tags":[]}"#
        );
    }

    #[test]
    fn decision_rejects_invalid_values() {
        let bad_score = AGREED_JSON.replacen("0.97", "1.97", 1);
        assert!(serde_json::from_str::<Decision>(&bad_score).is_err());
        let bad_reason = AGREED_JSON.replace("ml.sqli", "SQLi");
        assert!(serde_json::from_str::<Decision>(&bad_reason).is_err());
        let bad_kind = AGREED_JSON.replace("\"query\"", "\"querystring\"");
        assert!(serde_json::from_str::<Decision>(&bad_kind).is_err());
    }
}
