//! Values the pipeline works with: modes, fail modes, final actions and
//! failure reasons (spec 3.5, 3.6, 6.8 and the glossary in
//! `dev-docs/conventions.md`).
//!
//! The resources that carry these values (`Site`, `Policy`) belong to the
//! daemon and are not defined here.

use std::fmt;

use serde::{Deserialize, Serialize};

/// How a policy applies an engine (spec 3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// The engine is not called.
    Off,
    /// The engine is called and its decision recorded. A `block` is logged as
    /// `would_block` and not enforced; an `allow` does not stop the chain.
    Detect,
    /// The engine is called and its `block` or `allow` is enforced.
    Block,
}

/// What a site does when the daemon cannot reach a verdict in time or an
/// engine fails (spec 3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    /// Allow the request. The default.
    #[default]
    Open,
    /// Block the request with status 503.
    Closed,
}

/// The final outcome of a transaction (glossary: `action`). Not to be
/// confused with an engine's [`Verdict`](crate::Verdict).
///
/// Non-exhaustive: deceptive responses (spec 15.9) will add an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Action {
    /// The request was let through by the engines' verdicts.
    Allow,
    /// The request was blocked by an enforced verdict.
    Block,
    /// The fail mode `open` applied: the request was let through.
    FailOpen,
    /// The fail mode `closed` applied: the request was blocked.
    FailClosed,
}

/// Why a fail mode applied (spec 3.6, metric `shrike_failures_total`).
///
/// Non-exhaustive: new failure causes may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FailureReason {
    /// The transaction deadline passed before the engines answered.
    Deadline,
    /// An engine returned an error, panicked, or reported itself `failed`.
    EngineError,
    /// The daemon or an engine shed load.
    Overloaded,
}

macro_rules! names {
    ($ty:ty { $($variant:ident => $name:literal),+ $(,)? }) => {
        impl $ty {
            /// The name used in config, API, metrics labels and logs.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(<$ty>::$variant => $name,)+
                }
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

names!(Mode { Off => "off", Detect => "detect", Block => "block" });
names!(FailMode { Open => "open", Closed => "closed" });
names!(Action {
    Allow => "allow",
    Block => "block",
    FailOpen => "fail_open",
    FailClosed => "fail_closed",
});
names!(FailureReason {
    Deadline => "deadline",
    EngineError => "engine_error",
    Overloaded => "overloaded",
});

#[cfg(test)]
mod tests {
    use super::*;

    fn check<T>(values: &[T])
    where
        T: Copy + PartialEq + fmt::Debug + fmt::Display + Serialize + for<'de> Deserialize<'de>,
    {
        for v in values {
            let json = serde_json::to_string(v).unwrap();
            assert_eq!(json, format!("\"{v}\""));
            assert_eq!(serde_json::from_str::<T>(&json).unwrap(), *v);
        }
    }

    #[test]
    fn names_match_serde() {
        check(&[Mode::Off, Mode::Detect, Mode::Block]);
        check(&[FailMode::Open, FailMode::Closed]);
        check(&[
            Action::Allow,
            Action::Block,
            Action::FailOpen,
            Action::FailClosed,
        ]);
        check(&[
            FailureReason::Deadline,
            FailureReason::EngineError,
            FailureReason::Overloaded,
        ]);
        assert_eq!(Action::FailClosed.as_str(), "fail_closed");
    }

    #[test]
    fn fail_mode_defaults_to_open() {
        assert_eq!(FailMode::default(), FailMode::Open);
    }
}
