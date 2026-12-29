//! Structural rules engine (decision 0019): fixed facts about a request that
//! the ML engine's input does not carry, checked beside the model.
//!
//! Three rules, all in detect mode only:
//!
//! | Reason | Rule | Finding on |
//! | --- | --- | --- |
//! | `rules.redirect_fetch` | R1: a redirect or fetch parameter whose value is an internal, metadata or non-web-scheme URL (from a public `Host` only), or an absolute URL to another site ([`r1`]). Finding class `redirect_fetch_internal` or `redirect_fetch_external`. | the parameter's value field (`query`, `form`, `json`, `multipart`) |
//! | `rules.script_upload` | R2: a multipart file part, or a file-name parameter, whose file name is a server-side script's. | the `multipart_filename` field, or the parameter's value field (`query`, `form`, `json`, `multipart`) |
//! | `rules.loader_variable` | R3: a parameter name that is a dynamic-loader or interpreter variable. | the name field (`query_name`, `form_name`, `json_name`, `multipart_name`) |
//!
//! R1 needs the public suffix list ([`psl`]), read at run time from the
//! system or the Shrike package. Without it, R1 flags nothing (fail open).
//!
//! # What the engine returns
//!
//! When a rule matches, the decision is `block` with score 1.0, the reason of
//! the first match in field order, and one finding per matching field (at
//! most [`MAX_FINDINGS`]). The finding's class is the rule's code
//! (`script_upload`, `loader_variable`; for R1 with its kind,
//! `redirect_fetch_internal` or `redirect_fetch_external`); its field names
//! the parameter and its location kind. Otherwise the decision is `pass`
//! with reason `rules.pass`.
//!
//! The engine is meant to run in mode `detect`, where a `block` is recorded
//! as `would_block` and never enforced (decision 0019 rule 2). The daemon
//! refuses a policy that puts it in mode `block`; a rule moves to block by
//! its own pull request.
//!
//! # Config
//!
//! None (decision 0019 rule 6): the `spec` is an empty object.
//!
//! # Cost
//!
//! One pass over the fields new in each phase, comparing names and the ends
//! of values; R1 reads a value only under one of its 19 names. No
//! allocation unless a rule matches or an R1 value is a URL. It never returns an error
//! and never waits, so it cannot miss the deadline on its own account.

use std::ops::Range;
use std::sync::Arc;

pub mod psl;
pub mod r1;

use psl::PublicSuffixList;
use r1::Host;

use serde_json::{Value, json};
use shrike_core::{
    ConfigError, Decision, Engine, EngineCx, EngineDeps, EngineError, EngineFactory, Field,
    Finding, Health, LocationKind, Phase, PhaseSet, Reason, Score, Transaction, Verdict,
    async_trait,
};

/// The engine kind.
pub const KIND: &str = "rules";

/// The most findings one decision carries. A request with more matching
/// fields still gets the same verdict and reason; the rest are not listed,
/// so the event stays small (contract C7, large events).
pub const MAX_FINDINGS: usize = 16;

/// Reason of R1.
pub const REDIRECT_FETCH: Reason = Reason::from_static("rules.redirect_fetch");
/// Reason and finding class of R2.
pub const SCRIPT_UPLOAD: Reason = Reason::from_static("rules.script_upload");
/// Reason and finding class of R3.
pub const LOADER_VARIABLE: Reason = Reason::from_static("rules.loader_variable");
/// Reason of a decision with no match.
pub const PASS: Reason = Reason::from_static("rules.pass");

/// The fixed list of R3, besides the `LD_` and `DYLD_` prefixes: team 2's
/// list, written down before measuring (#202, issuecomment-8146667322).
/// Matched in exact case. `PATH`, `ENV`, `HOME`, `IFS`, `SHELL` and `TERM`
/// are left out on purpose: they are ordinary parameter names.
pub const LOADER_NAMES: [&str; 28] = [
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONWARNINGS",
    "PYTHONBREAKPOINT",
    "RUBYOPT",
    "RUBYLIB",
    "NODE_OPTIONS",
    "NODE_PATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "BASH_ENV",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "GCONV_PATH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "MALLOC_CHECK_",
    "LUA_INIT",
    "LUA_PATH",
    "TCLLIBPATH",
    "PROMPT_COMMAND",
];

/// The rule a finding belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// R1, `rules.redirect_fetch`, internal kind.
    RedirectInternal,
    /// R1, `rules.redirect_fetch`, external kind.
    RedirectExternal,
    /// R2, `rules.script_upload`.
    ScriptUpload,
    /// R3, `rules.loader_variable`.
    LoaderVariable,
}

impl Rule {
    /// The decision's reason.
    pub fn reason(self) -> Reason {
        match self {
            Rule::RedirectInternal | Rule::RedirectExternal => REDIRECT_FETCH,
            Rule::ScriptUpload => SCRIPT_UPLOAD,
            Rule::LoaderVariable => LOADER_VARIABLE,
        }
    }

    /// The finding's class: the reason without `rules.`, and for R1 the
    /// kind of match.
    pub fn class(self) -> &'static str {
        match self {
            Rule::RedirectInternal => "redirect_fetch_internal",
            Rule::RedirectExternal => "redirect_fetch_external",
            Rule::ScriptUpload => "script_upload",
            Rule::LoaderVariable => "loader_variable",
        }
    }
}

/// R3: whether a parameter name is a loader or interpreter variable. Exact
/// case: `LD_` or `DYLD_` followed by anything, or one of [`LOADER_NAMES`].
pub fn is_loader_variable(name: &[u8]) -> bool {
    // Every name on the list starts with an upper-case letter or `_`, so
    // ordinary lower-case names are out after one comparison.
    if !matches!(name.first(), Some(b'A'..=b'Z' | b'_')) {
        return false;
    }
    name.starts_with(b"LD_")
        || name.starts_with(b"DYLD_")
        || LOADER_NAMES.iter().any(|n| n.as_bytes() == name)
}

/// `labels.FILE_NAME` of the training pipeline, exactly: a parameter name
/// that names a file.
///
/// ```text
/// ^(?:file_?name|name|new_?name|n|target_?name|dest(?:ination)?)$   (ASCII case ignored)
/// ```
///
/// As in Python, `$` also matches before one final `\n`.
pub fn is_file_name_parameter(name: &[u8]) -> bool {
    const NAMES: [&[u8]; 10] = [
        b"filename",
        b"file_name",
        b"name",
        b"newname",
        b"new_name",
        b"n",
        b"targetname",
        b"target_name",
        b"dest",
        b"destination",
    ];
    let name = strip_final_newline(name);
    NAMES.iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// `labels.SCRIPT_FILE` of the training pipeline, exactly, as `search`: the
/// byte range of the match when `value` ends in a server-side script's
/// extension, optionally followed by `:` and word characters (elFinder's
/// `x.php:aaa`).
///
/// ```text
/// \.(?:php[0-9]?|phtml|phar|jspx?|aspx?|ashx|asmx|cfml?|cgi|sh)(?::\w*)?$   (ASCII case ignored)
/// ```
///
/// As in Python, `$` also matches before one final `\n`; `\w` is
/// `[A-Za-z0-9_]` (a bytes pattern).
pub fn script_extension(value: &[u8]) -> Option<Range<usize>> {
    const EXTENSIONS: [&[u8]; 23] = [
        b".php", b".php0", b".php1", b".php2", b".php3", b".php4", b".php5", b".php6", b".php7",
        b".php8", b".php9", b".phtml", b".phar", b".jsp", b".jspx", b".asp", b".aspx", b".ashx",
        b".asmx", b".cfm", b".cfml", b".cgi", b".sh",
    ];
    let s = strip_final_newline(value);
    // The end of the extension: the end of `s`, or the last `:` when only
    // word characters follow it.
    let mut ends = [Some(s.len()), None];
    if let Some(colon) = s.iter().rposition(|&b| b == b':')
        && s[colon + 1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        ends[1] = Some(colon);
    }
    for end in ends.into_iter().flatten() {
        // An extension holds no dot after its own, so it can only start at
        // the last dot, within the longest extension's length of the end.
        let base = &s[..end];
        let tail = base.len().saturating_sub(6);
        let Some(dot) = base[tail..]
            .iter()
            .rposition(|&b| b == b'.')
            .map(|p| tail + p)
        else {
            continue;
        };
        if EXTENSIONS
            .iter()
            .any(|ext| base[dot..].eq_ignore_ascii_case(ext))
        {
            return Some(dot..s.len());
        }
    }
    None
}

/// The file name a value holds, with its offset: the value itself, or, for
/// an absolute or protocol-relative URL (`http://host/x`, `//host/x`), what
/// follows the host. So `dest=http://interact.sh` names no file: `.sh` there
/// is a top-level domain, not an extension.
fn file_name(value: &[u8]) -> (usize, &[u8]) {
    let after_scheme = {
        let scheme_len = value
            .iter()
            .position(|&b| !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.'));
        match scheme_len {
            Some(n)
                if n > 0 && value[0].is_ascii_alphabetic() && value[n..].starts_with(b"://") =>
            {
                Some(n + 3)
            }
            _ if value.starts_with(b"//") => Some(2),
            _ => None,
        }
    };
    let Some(host) = after_scheme else {
        return (0, value);
    };
    let end = value[host..]
        .iter()
        .position(|&b| matches!(b, b'/' | b'\\' | b'?' | b'#'))
        .map_or(value.len(), |p| host + p);
    (end, &value[end..])
}

/// R2 on one file name: the range of the script extension in `value`.
fn script_file(value: &[u8]) -> Option<Range<usize>> {
    let (offset, name) = file_name(value);
    script_extension(name).map(|r| r.start + offset..r.end + offset)
}

fn strip_final_newline(b: &[u8]) -> &[u8] {
    b.strip_suffix(b"\n").unwrap_or(b)
}

/// The name kind whose field comes right before a value field of `kind`, if
/// `kind` is a parameter value the rules read.
fn name_kind_of(kind: LocationKind) -> Option<LocationKind> {
    match kind {
        LocationKind::Query => Some(LocationKind::QueryName),
        LocationKind::Form => Some(LocationKind::FormName),
        LocationKind::Json => Some(LocationKind::JsonName),
        LocationKind::Multipart => Some(LocationKind::MultipartName),
        _ => None,
    }
}

fn is_parameter_name(kind: LocationKind) -> bool {
    matches!(
        kind,
        LocationKind::QueryName
            | LocationKind::FormName
            | LocationKind::JsonName
            | LocationKind::MultipartName
    )
}

/// One rule match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The rule.
    pub rule: Rule,
    /// Index of the field in the view.
    pub field: usize,
    /// The matching bytes in the field's decoded value.
    pub range: Range<usize>,
}

/// What R1 needs besides the fields: the list and the request's own host.
#[derive(Debug, Clone, Copy)]
pub struct R1Input<'a> {
    /// The public suffix list.
    pub psl: &'a PublicSuffixList,
    /// The request's own host ([`r1::request_host`]).
    pub host: Option<&'a Host>,
}

/// Runs the rules over `fields[from..]`, skipping fields `cx` excludes, and
/// returns at most [`MAX_FINDINGS`] hits in field order. R1 runs only with
/// `r1` (the list was found).
///
/// For R2 and R3, a parameter value's name is the field right before it, as
/// the normaliser writes them (`query_name` then `query`; contract C5). For
/// JSON that is the key itself, not the whole path, as in the training
/// pipeline. R1 reads the last key segment of the value field's own name
/// (decision 0015).
pub fn scan(fields: &[Field], from: usize, cx: &EngineCx<'_>, r1: Option<R1Input<'_>>) -> Vec<Hit> {
    let mut hits = Vec::new();
    for (i, f) in fields.iter().enumerate().skip(from) {
        if hits.len() >= MAX_FINDINGS {
            break;
        }
        let redirect = r1
            .and_then(|r| r1::check(f, r.host, r.psl))
            .map(|(kind, range)| {
                let rule = match kind {
                    r1::Kind::Internal => Rule::RedirectInternal,
                    r1::Kind::External => Rule::RedirectExternal,
                };
                (rule, range)
            });
        let range = match f.kind {
            LocationKind::MultipartFilename => {
                script_file(&f.decoded).map(|r| (Rule::ScriptUpload, r))
            }
            k if is_parameter_name(k) => {
                is_loader_variable(&f.decoded).then(|| (Rule::LoaderVariable, 0..f.decoded.len()))
            }
            k => name_kind_of(k).and_then(|name_kind| {
                let prev = i.checked_sub(1).map(|p| &fields[p])?;
                if prev.kind != name_kind || !is_file_name_parameter(&prev.decoded) {
                    return None;
                }
                script_file(&f.decoded).map(|r| (Rule::ScriptUpload, r))
            }),
        };
        if (range.is_some() || redirect.is_some()) && cx.is_excluded(f) {
            continue;
        }
        for (rule, range) in range.into_iter().chain(redirect) {
            if hits.len() < MAX_FINDINGS {
                hits.push(Hit {
                    rule,
                    field: i,
                    range,
                });
            }
        }
    }
    hits
}

/// The decision for `hits` (from [`scan`] over `fields`).
pub fn decision(fields: &[Field], hits: &[Hit]) -> Decision {
    let Some(first) = hits.first() else {
        return Decision::new(
            Verdict::Pass,
            Score::ZERO,
            PASS,
            "no structural rule matched",
        );
    };
    let mut d = Decision::new(
        Verdict::Block,
        Score::ONE,
        first.rule.reason(),
        "structural rule matched (decision 0019, detect mode only)",
    );
    d.findings = hits
        .iter()
        .filter_map(|h| {
            Finding::new(
                fields[h.field].field_ref(),
                h.rule.class(),
                Score::ONE,
                h.range.clone(),
            )
            .ok()
        })
        .collect();
    d
}

/// The factory of the `rules` engine kind.
#[derive(Debug, Default, Clone, Copy)]
pub struct RulesFactory;

impl EngineFactory for RulesFactory {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn config_schema(&self) -> Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "rules engine config",
            "description": "Structural rules (decision 0019): redirect and fetch parameters, script uploads and loader variables, detect mode only. No settings.",
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        })
    }

    fn build(&self, spec: &Value, deps: &EngineDeps) -> Result<Arc<dyn Engine>, ConfigError> {
        let engine = RulesEngine::from_spec(spec)?;
        // The list R1 uses is part of what the engine runs: its source and
        // version go to the log at every build (#202).
        match psl::system() {
            Ok(l) => tracing::info!(
                parent: &deps.span,
                path = %l.path.display(),
                version = l.list.version().unwrap_or("unknown"),
                commit = l.list.commit().unwrap_or("unknown"),
                rules = l.list.len(),
                "public suffix list loaded for rule R1"
            ),
            Err(errors) => tracing::warn!(
                parent: &deps.span,
                tried = %errors
                    .iter()
                    .map(|(p, e)| format!("{}: {e}", p.display()))
                    .collect::<Vec<_>>()
                    .join("; "),
                "no public suffix list: rule R1 flags nothing"
            ),
        }
        Ok(Arc::new(engine))
    }
}

/// An instance of the `rules` engine.
#[derive(Debug, Default)]
pub struct RulesEngine {
    /// The public suffix list; without it R1 flags nothing.
    psl: Option<Arc<PublicSuffixList>>,
}

/// Per-transaction state kept between phases: fields already scanned. The
/// view after the body starts with exactly the headers-only fields (C1).
struct Seen(usize);

impl RulesEngine {
    /// Builds an instance with the system's public suffix list
    /// ([`psl::system`]). The `spec` must be an empty object (or null):
    /// every key is reported as unknown.
    pub fn from_spec(spec: &Value) -> Result<Self, ConfigError> {
        let list = psl::system().as_ref().ok().map(|l| Arc::clone(&l.list));
        Self::with_list(spec, list)
    }

    /// Builds an instance with `list` as R1's public suffix list (`None`:
    /// R1 flags nothing).
    pub fn with_list(
        spec: &Value,
        list: Option<Arc<PublicSuffixList>>,
    ) -> Result<Self, ConfigError> {
        let engine = RulesEngine { psl: list };
        match spec {
            Value::Null => Ok(engine),
            Value::Object(m) if m.is_empty() => Ok(engine),
            Value::Object(m) => Err(ConfigError::new(
                m.keys()
                    .map(|k| shrike_core::ConfigIssue {
                        path: format!("/{k}"),
                        message: "unknown key: the rules engine has no settings".to_owned(),
                    })
                    .collect(),
            )),
            _ => Err(ConfigError::single("", "must be an object")),
        }
    }
}

#[async_trait]
impl Engine for RulesEngine {
    fn phases(&self) -> PhaseSet {
        PhaseSet::single(Phase::RequestHeaders).with(Phase::RequestBody)
    }

    async fn inspect(
        &self,
        _phase: Phase,
        tx: &Transaction,
        cx: &mut EngineCx<'_>,
    ) -> Result<Decision, EngineError> {
        let fields = tx.parsed().fields();
        let from = cx.scratch::<Seen>().map_or(0, |s| s.0).min(fields.len());
        cx.set_scratch(Seen(fields.len()));
        let host = self
            .psl
            .as_ref()
            .and_then(|_| r1::request_host(tx.request()));
        let r1 = self.psl.as_deref().map(|psl| R1Input {
            psl,
            host: host.as_ref(),
        });
        let hits = scan(fields, from, cx, r1);
        Ok(decision(fields, &hits))
    }

    fn health(&self) -> Health {
        Health::Ready
    }
}

#[cfg(test)]
mod tests;
