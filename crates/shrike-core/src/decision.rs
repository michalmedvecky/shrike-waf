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
///
/// Non-exhaustive: deceptive responses (spec 15.9) will add a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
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
/// An `f64`, so that a score compares exactly with thresholds, API filters
/// such as `min_score=0.7` and SQLite `REAL` columns, which are all doubles.
/// Scores are totally ordered, so engines can take the highest one with
/// [`Iterator::max`]. `-0.0` is stored as `0.0`. Serialized as a JSON number;
/// deserializing rejects values outside the range.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct Score(f64);

impl Score {
    /// The lowest score: certainly not an attack.
    pub const ZERO: Score = Score(0.0);
    /// The highest score: certainly an attack.
    pub const ONE: Score = Score(1.0);

    /// A score, if `value` is finite and within 0.0 to 1.0 inclusive.
    pub fn new(value: f64) -> Result<Self, InvalidScore> {
        if (0.0..=1.0).contains(&value) {
            // Adding 0.0 turns -0.0 into 0.0, keeping Eq and Ord consistent.
            Ok(Score(value + 0.0))
        } else {
            Err(InvalidScore(value))
        }
    }

    /// The score as a number.
    pub const fn get(self) -> f64 {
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

impl TryFrom<f64> for Score {
    type Error = InvalidScore;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Score::new(value)
    }
}

impl From<Score> for f64 {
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
pub struct InvalidScore(f64);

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
///
/// Built with [`Finding::new`], which checks it; deserializing checks the
/// same. Serialized as
/// `{"field":{…},"class":"sqli","score":0.97,"range":{"start":0,"end":12}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "FindingJson")]
pub struct Finding {
    field: FieldRef,
    class: Cow<'static, str>,
    score: Score,
    range: Range<usize>,
}

#[derive(Deserialize)]
struct FindingJson {
    field: FieldRef,
    class: Cow<'static, str>,
    score: Score,
    range: Range<usize>,
}

impl TryFrom<FindingJson> for Finding {
    type Error = InvalidFinding;

    fn try_from(j: FindingJson) -> Result<Self, Self::Error> {
        Finding::new(j.field, j.class, j.score, j.range)
    }
}

impl Finding {
    /// The class of the finding an engine adds when it ran out of budget
    /// (spec 9.1, `ml.budget`): placed on the first field the engine could
    /// not score, with range `0..0` and the engine's detect threshold as its
    /// score.
    ///
    /// It is not evidence against that field, which was never inspected:
    /// consumers that derive exceptions from findings (labelling an event as
    /// legitimate, spec 7.3 rule 4) skip findings of this class.
    pub const BUDGET_CLASS: &'static str = "budget";

    /// A finding, if `class` is not empty and `range.start <= range.end`.
    ///
    /// `range` is a byte range into the field's **decoded** value
    /// ([`Field::decoded`](crate::Field::decoded)), `end` exclusive. This
    /// crate cannot check it against the value's length, so consumers (event
    /// redaction, spec 6.7) clamp it to the value they hold.
    pub fn new(
        field: FieldRef,
        class: impl Into<Cow<'static, str>>,
        score: Score,
        range: Range<usize>,
    ) -> Result<Self, InvalidFinding> {
        let class = class.into();
        if class.is_empty() {
            return Err(InvalidFinding("class is empty"));
        }
        if range.start > range.end {
            return Err(InvalidFinding("range start is after its end"));
        }
        Ok(Finding {
            field,
            class,
            score,
            range,
        })
    }

    /// The field, by location kind and name.
    pub fn field(&self) -> &FieldRef {
        &self.field
    }

    /// The attack class, such as `sqli` or `xss`; the ML engine uses its
    /// model's class names (spec 9.2), plus [`Finding::BUDGET_CLASS`].
    pub fn class(&self) -> &str {
        &self.class
    }

    /// The engine's confidence for this field.
    pub fn score(&self) -> Score {
        self.score
    }

    /// The byte range into the field's decoded value that triggered the
    /// finding, `end` exclusive.
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }
}

/// The error returned for an invalid [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidFinding(&'static str);

impl fmt::Display for InvalidFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid finding: {}", self.0)
    }
}

impl std::error::Error for InvalidFinding {}

/// One engine's decision for one phase of one transaction (spec 3.4).
///
/// Serialized as `{"verdict":…,"score":…,"reason":…,"message":…,
/// "findings":[…],"tags":[…]}`; see the [module docs](self).
///
/// # Detections
///
/// A decision is a **detection**, worth an event (spec 6.7), when its verdict
/// is not `pass` or it has at least one finding; see
/// [`is_detection`](Self::is_detection). Engines therefore add a finding for
/// every field at or above their detect threshold. The ML engine's
/// `ml.budget` decision (spec 9.1), which has no field to blame, carries one
/// finding of class [`Finding::BUDGET_CLASS`] on the first field it could not
/// score, scored at the detect threshold, so the rule holds without a
/// separate flag.
///
/// # Size limits
///
/// So that event pages stay memory-bounded, `message` holds at most
/// [`MAX_MESSAGE_BYTES`](Self::MAX_MESSAGE_BYTES) and is truncated at a
/// character boundary beyond that, both when built and when deserialized.
/// `tags` holds at most [`MAX_TAGS`](Self::MAX_TAGS) entries of 1 to
/// [`MAX_TAG_BYTES`](Self::MAX_TAG_BYTES) bytes; [`add_tag`](Self::add_tag)
/// rejects anything else, and so does deserializing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "DecisionJson")]
pub struct Decision {
    /// The engine's opinion.
    pub verdict: Verdict,
    /// The engine's confidence that the request is an attack.
    pub score: Score,
    /// Why, as a stable code. Every decision has one, a `pass` too (such as
    /// `ml.benign`), so that events can always be filtered by reason.
    pub reason: Reason,
    message: Cow<'static, str>,
    /// The fields that contributed, if any. Every field at or above the
    /// engine's detect threshold has a finding.
    pub findings: Vec<Finding>,
    tags: Vec<Cow<'static, str>>,
}

#[derive(Deserialize)]
struct DecisionJson {
    verdict: Verdict,
    score: Score,
    reason: Reason,
    message: Cow<'static, str>,
    #[serde(default)]
    findings: Vec<Finding>,
    #[serde(default)]
    tags: Vec<Cow<'static, str>>,
}

impl TryFrom<DecisionJson> for Decision {
    type Error = InvalidTag;

    fn try_from(j: DecisionJson) -> Result<Self, Self::Error> {
        let mut d = Decision::new(j.verdict, j.score, j.reason, j.message);
        d.findings = j.findings;
        for tag in j.tags {
            d.add_tag(tag)?;
        }
        Ok(d)
    }
}

impl Decision {
    /// The tag of a decision made on part of the request only, because the
    /// engine hit its own budget (spec 9.1, `max_windows`).
    pub const PARTIAL_INSPECTION: &'static str = "partial_inspection";
    /// The longest message kept, in bytes.
    pub const MAX_MESSAGE_BYTES: usize = 512;
    /// The most tags a decision holds.
    pub const MAX_TAGS: usize = 16;
    /// The longest tag accepted, in bytes.
    pub const MAX_TAG_BYTES: usize = 64;

    /// A decision without findings or tags. `message` is truncated to
    /// [`MAX_MESSAGE_BYTES`](Self::MAX_MESSAGE_BYTES).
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
            message: truncate(message.into(), Self::MAX_MESSAGE_BYTES),
            findings: Vec::new(),
            tags: Vec::new(),
        }
    }

    /// One human-readable sentence.
    ///
    /// It MUST NOT contain request data (values, names chosen by the client,
    /// the target), because it goes to logs and to the API (spec 6.9). Put
    /// the evidence in findings, which events redact.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Free-form strings for filtering events.
    ///
    /// Conditions that are not worth a field of their own are tags. One tag
    /// is defined by the spec: [`Decision::PARTIAL_INSPECTION`], set when an
    /// engine inspected only part of the request (spec 9.1).
    pub fn tags(&self) -> &[Cow<'static, str>] {
        &self.tags
    }

    /// Adds a tag. Adding a tag already present does nothing.
    ///
    /// Fails, leaving the decision unchanged, if the tag is empty or longer
    /// than [`MAX_TAG_BYTES`](Self::MAX_TAG_BYTES), or if the decision
    /// already holds [`MAX_TAGS`](Self::MAX_TAGS) tags.
    pub fn add_tag(&mut self, tag: impl Into<Cow<'static, str>>) -> Result<(), InvalidTag> {
        let tag = tag.into();
        if tag.is_empty() || tag.len() > Self::MAX_TAG_BYTES {
            return Err(InvalidTag("a tag must be 1 to 64 bytes"));
        }
        if self.has_tag(&tag) {
            return Ok(());
        }
        if self.tags.len() >= Self::MAX_TAGS {
            return Err(InvalidTag("a decision holds at most 16 tags"));
        }
        self.tags.push(tag);
        Ok(())
    }

    /// Whether the decision carries `tag`.
    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    /// Whether the decision is a detection: its verdict is not `pass`, or it
    /// has at least one finding. The pipeline writes an event when any
    /// engine's decision is a detection (spec 6.7).
    pub fn is_detection(&self) -> bool {
        self.verdict != Verdict::Pass || !self.findings.is_empty()
    }
}

fn truncate(s: Cow<'static, str>, max: usize) -> Cow<'static, str> {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    match s {
        Cow::Borrowed(b) => Cow::Borrowed(&b[..end]),
        Cow::Owned(mut o) => {
            o.truncate(end);
            Cow::Owned(o)
        }
    }
}

/// The error returned for a tag that does not fit a [`Decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTag(&'static str);

impl fmt::Display for InvalidTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid tag: {}", self.0)
    }
}

impl std::error::Error for InvalidTag {}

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
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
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
        assert_eq!(f64::from(b), 0.9);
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
    fn score_compares_exactly_with_doubles() {
        let s = Score::new(0.7).unwrap();
        assert_eq!(serde_json::to_value(s).unwrap(), serde_json::json!(0.7));
        assert!(s.get() >= 0.7, "min_score=0.7 includes a score of 0.7");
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

    #[test]
    fn finding_validates() {
        let f = FieldRef::new(LocationKind::Query, "id").unwrap();
        let ok = Finding::new(f.clone(), "sqli", Score::ONE, 3..3).unwrap();
        assert_eq!(ok.field(), &f);
        assert_eq!(ok.class(), "sqli");
        assert_eq!(ok.score(), Score::ONE);
        assert_eq!(ok.range(), 3..3);
        let err = Finding::new(f.clone(), "", Score::ONE, 0..1).unwrap_err();
        assert_eq!(err.to_string(), "invalid finding: class is empty");
        #[allow(clippy::reversed_empty_ranges)]
        let backwards = 9..2;
        assert!(Finding::new(f, "sqli", Score::ONE, backwards).is_err());
    }

    #[test]
    fn finding_deserialize_validates() {
        let bad = r#"{"field":{"kind":"query","name":"id"},"class":"","score":0.5,"range":{"start":9,"end":2}}"#;
        assert!(serde_json::from_str::<Finding>(bad).is_err());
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
        d.findings.push(
            Finding::new(
                FieldRef::new(LocationKind::Query, "id").unwrap(),
                "sqli",
                score,
                0..12,
            )
            .unwrap(),
        );
        d.add_tag(Decision::PARTIAL_INSPECTION).unwrap();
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
        assert_eq!(d.message(), "SQL injection in query parameter");
        assert_eq!(d.tags().len(), 1);
    }

    #[test]
    fn decision_findings_and_tags_default_to_empty() {
        let d: Decision = serde_json::from_str(
            r#"{"verdict":"pass","score":0,"reason":"ml.benign","message":"no attack found"}"#,
        )
        .unwrap();
        assert!(d.findings.is_empty() && d.tags().is_empty());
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
        let bad_tag = AGREED_JSON.replace("partial_inspection", "");
        assert!(serde_json::from_str::<Decision>(&bad_tag).is_err());
    }

    #[test]
    fn detection_rule() {
        let r = Reason::from_static("ml.benign");
        let pass = Decision::new(Verdict::Pass, Score::ZERO, r.clone(), "no attack found");
        assert!(!pass.is_detection());
        assert!(
            Decision::new(Verdict::Allow, Score::ZERO, r.clone(), "allow listed").is_detection()
        );

        let mut budget = Decision::new(
            Verdict::Pass,
            Score::new(0.62).unwrap(),
            Reason::from_static("ml.budget"),
            "window budget exceeded",
        );
        budget.findings.push(
            Finding::new(
                FieldRef::new(LocationKind::Json, "items[40]").unwrap(),
                Finding::BUDGET_CLASS,
                Score::new(0.62).unwrap(),
                0..0,
            )
            .unwrap(),
        );
        assert!(budget.is_detection());
        assert!(agreed_decision().is_detection());
    }

    #[test]
    fn message_is_truncated_at_a_char_boundary() {
        let long = "é".repeat(300); // 600 bytes
        let d = Decision::new(Verdict::Pass, Score::ZERO, Reason::from_static("a.b"), long);
        assert_eq!(d.message().len(), 512);
        let s: &'static str = Box::leak("x€".repeat(200).into_boxed_str()); // 800 bytes
        let d = Decision::new(Verdict::Pass, Score::ZERO, Reason::from_static("a.b"), s);
        assert!(d.message().len() <= 512 && d.message().len() > 508);
        assert!(s.starts_with(d.message()));

        let json = format!(
            r#"{{"verdict":"pass","score":0,"reason":"a.b","message":"{}"}}"#,
            "m".repeat(2000)
        );
        let d: Decision = serde_json::from_str(&json).unwrap();
        assert_eq!(d.message().len(), 512);
    }

    #[test]
    fn tags_are_bounded() {
        let mut d = Decision::new(Verdict::Pass, Score::ZERO, Reason::from_static("a.b"), "m");
        assert!(d.add_tag("").is_err());
        assert!(d.add_tag("t".repeat(65)).is_err());
        assert!(d.add_tag("t".repeat(64)).is_ok());
        for i in 1..16 {
            d.add_tag(format!("tag{i}")).unwrap();
        }
        assert_eq!(d.tags().len(), 16);
        assert!(d.add_tag("tag1").is_ok(), "a duplicate is a no-op");
        let err = d.add_tag("one_more").unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid tag: a decision holds at most 16 tags"
        );
        assert_eq!(d.tags().len(), 16);

        let tags: Vec<String> = (0..17).map(|i| format!("\"t{i}\"")).collect();
        let json = format!(
            r#"{{"verdict":"pass","score":0,"reason":"a.b","message":"m","tags":[{}]}}"#,
            tags.join(",")
        );
        assert!(serde_json::from_str::<Decision>(&json).is_err());
    }
}
