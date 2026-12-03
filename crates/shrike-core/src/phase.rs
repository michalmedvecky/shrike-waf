//! Phases of a transaction (spec 3.3).

use std::fmt;

use serde::{Deserialize, Serialize};

/// A point in a transaction at which engines are called (spec 3.3).
///
/// Serialized as its lowercase name, such as `"request_headers"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The request line and headers are available.
    RequestHeaders,
    /// The body, or its inspected prefix, is available.
    RequestBody,
    /// Reserved: present in the interface and the protocol, not implemented
    /// in the MVP. The pipeline never calls an engine in this phase yet.
    ResponseHeaders,
    /// Reserved: present in the interface and the protocol, not implemented
    /// in the MVP. The pipeline never calls an engine in this phase yet.
    ResponseBody,
    /// After the verdict is sent, off the request path. An engine that
    /// declares it gets [`Engine::observe`](crate::Engine::observe) calls,
    /// never [`Engine::inspect`](crate::Engine::inspect) calls.
    Log,
}

impl Phase {
    /// Every phase, in the order a transaction passes through them.
    pub const ALL: [Phase; 5] = [
        Phase::RequestHeaders,
        Phase::RequestBody,
        Phase::ResponseHeaders,
        Phase::ResponseBody,
        Phase::Log,
    ];

    /// The name used in config, API, metrics labels and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Phase::RequestHeaders => "request_headers",
            Phase::RequestBody => "request_body",
            Phase::ResponseHeaders => "response_headers",
            Phase::ResponseBody => "response_body",
            Phase::Log => "log",
        }
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A set of [`Phase`]s, returned by [`Engine::phases`](crate::Engine::phases).
///
/// A small copyable bitset. Every method is `const`, so an engine can keep
/// its set in a constant:
///
/// ```
/// use shrike_core::{Phase, PhaseSet};
///
/// const PHASES: PhaseSet = PhaseSet::single(Phase::RequestHeaders).with(Phase::RequestBody);
/// assert!(PHASES.contains(Phase::RequestBody));
/// assert!(!PHASES.contains(Phase::Log));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PhaseSet(u8);

impl PhaseSet {
    /// The empty set. An engine that returns it is never called.
    pub const EMPTY: PhaseSet = PhaseSet(0);

    /// A set holding one phase.
    pub const fn single(phase: Phase) -> Self {
        PhaseSet(phase.bit())
    }

    /// This set with `phase` added.
    #[must_use]
    pub const fn with(self, phase: Phase) -> Self {
        PhaseSet(self.0 | phase.bit())
    }

    /// The union of two sets.
    #[must_use]
    pub const fn union(self, other: PhaseSet) -> Self {
        PhaseSet(self.0 | other.0)
    }

    /// Whether `phase` is in the set.
    pub const fn contains(self, phase: Phase) -> bool {
        self.0 & phase.bit() != 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The phases in the set, in the order of [`Phase::ALL`].
    pub fn iter(self) -> impl Iterator<Item = Phase> {
        Phase::ALL.into_iter().filter(move |p| self.contains(*p))
    }
}

impl FromIterator<Phase> for PhaseSet {
    fn from_iter<I: IntoIterator<Item = Phase>>(iter: I) -> Self {
        iter.into_iter().fold(PhaseSet::EMPTY, PhaseSet::with)
    }
}

impl fmt::Debug for PhaseSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_set_contains_nothing() {
        assert!(PhaseSet::EMPTY.is_empty());
        assert_eq!(PhaseSet::default(), PhaseSet::EMPTY);
        for p in Phase::ALL {
            assert!(!PhaseSet::EMPTY.contains(p));
        }
        assert_eq!(PhaseSet::EMPTY.iter().count(), 0);
    }

    #[test]
    fn every_phase_has_its_own_bit() {
        for p in Phase::ALL {
            let set = PhaseSet::single(p);
            assert!(!set.is_empty());
            for q in Phase::ALL {
                assert_eq!(set.contains(q), p == q, "{p} vs {q}");
            }
        }
    }

    #[test]
    fn with_union_and_iter_agree() {
        let a = PhaseSet::single(Phase::Log).with(Phase::RequestHeaders);
        let b = PhaseSet::single(Phase::RequestBody);
        let all = a.union(b);
        assert_eq!(
            all.iter().collect::<Vec<_>>(),
            [Phase::RequestHeaders, Phase::RequestBody, Phase::Log]
        );
        assert_eq!(all, all.iter().collect::<PhaseSet>());
        assert_eq!(a.with(Phase::Log), a, "adding twice is idempotent");
        assert_eq!(
            Phase::ALL.into_iter().collect::<PhaseSet>().iter().count(),
            5
        );
    }

    #[test]
    fn debug_lists_phases() {
        let set = PhaseSet::single(Phase::RequestBody).with(Phase::Log);
        assert_eq!(format!("{set:?}"), "{RequestBody, Log}");
    }

    #[test]
    fn names_match_serde() {
        for p in Phase::ALL {
            let json = serde_json::to_string(&p).unwrap();
            assert_eq!(json, format!("\"{}\"", p.as_str()));
            assert_eq!(p.to_string(), p.as_str());
            assert_eq!(serde_json::from_str::<Phase>(&json).unwrap(), p);
        }
    }
}
