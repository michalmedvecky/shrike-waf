//! Every write: preview, confirmation, the write, and its revision and
//! undo (design sections 4 and 6).
//!
//! A write is first sent with `dry_run=true`. `--dry-run` stops there.
//! When the change needs confirmation, the preview is shown and the
//! question asked on the terminal; `--yes` skips it, and with no terminal
//! and no `--yes` nothing is written and the exit code is 3. The write
//! then sends the same request without `dry_run`; writes to one resource
//! carry `If-Match` with the `ETag` read before the preview, so what was
//! approved is what is changed.

use std::io::{BufRead, IsTerminal, Write};

use clap::Args;
use shrike_admin_client::types::WriteResult;

use crate::Output;
use crate::api::Body;
use crate::problem::{ClientProblem, Failure};
use crate::redact::Rule;

/// `--dry-run` and `--yes`, on every write.
#[derive(Debug, Clone, Copy, Default, Args)]
pub struct WriteFlags {
    /// Validate and show what would change; change nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Do not ask for confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

/// What `--output redacted` shows of `WriteResult` and `RollbackResult`:
/// all of it (revision numbers, resource kinds and names, operations, the
/// origin of a `replaced` change, the kind and name of each `skipped`).
pub static WRITE_RESULT: Rule = Rule::Object(&[
    ("revision", Rule::Scalar),
    ("dry_run", Rule::Scalar),
    ("changes", Rule::Array(&crate::config::CHANGE)),
    (
        "skipped",
        Rule::Array(&Rule::Object(&[
            ("kind", Rule::Scalar),
            ("name", Rule::Name),
        ])),
    ),
]);

/// How a write is undone, printed after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undo {
    /// Roll back to the revision that was active before.
    Rollback,
    /// As `Rollback`, for a write sent without `If-Match` (`apply`,
    /// `revisions rollback`): another write can land between the preview
    /// and this one, and the rollback undoes it too, so the output says so.
    RollbackUnguarded,
    /// `reload`: file-origin resources are undone in the files.
    Files,
}

/// Asks a yes/no question. `None`: there is no terminal to ask on.
pub trait Prompt {
    /// Asks `question`; `Some(true)` only for an explicit yes.
    fn ask(&mut self, question: &str) -> Option<bool>;
}

/// The real prompt: the question on stderr, the answer from stdin, only
/// when stdin is a terminal.
pub struct Terminal<'a> {
    /// Where the question is written.
    pub err: &'a mut dyn Write,
}

impl Prompt for Terminal<'_> {
    fn ask(&mut self, question: &str) -> Option<bool> {
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            return None;
        }
        let _ = write!(self.err, "{question} [y/N] ");
        let _ = self.err.flush();
        let mut line = String::new();
        stdin.lock().read_line(&mut line).ok()?;
        Some(answer_is_yes(&line))
    }
}

/// `y` or `yes`, any case; anything else, an empty line included, is no.
pub fn answer_is_yes(line: &str) -> bool {
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// One write, as the commands describe it to [`run`].
pub struct Plan<'a> {
    /// `--dry-run`, `--yes`.
    pub flags: WriteFlags,
    /// The question, when the change needs confirmation (section 6).
    pub question: Option<String>,
    /// Lines shown before the preview in human mode (what is changed and
    /// any preflight).
    pub intro: String,
    /// How it is undone.
    pub undo: Undo,
    /// Sends the write; the argument is `dry_run`.
    pub send: &'a dyn Fn(bool) -> Result<Body<WriteResult>, Failure>,
}

/// Runs a write and prints its result.
pub fn run(
    plan: Plan<'_>,
    mode: Output,
    out: &mut dyn Write,
    prompt: &mut dyn Prompt,
) -> Result<(), Failure> {
    let preview = (plan.send)(true)?;
    let before = *preview.value.revision;
    let print_intro = |out: &mut dyn Write| {
        if mode == Output::Human {
            let _ = out.write_all(plan.intro.as_bytes());
        }
    };
    if plan.flags.dry_run || preview.value.changes.is_empty() {
        print_intro(out);
        crate::emit(out, mode, &preview.raw, &WRITE_RESULT, || {
            render_preview(&preview.value) + &skipped_text(&preview.raw)
        })?;
        return Ok(());
    }
    if let Some(question) = &plan.question
        && !plan.flags.yes
    {
        print_intro(out);
        crate::emit(out, mode, &preview.raw, &WRITE_RESULT, || {
            render_preview(&preview.value) + &skipped_text(&preview.raw)
        })?;
        match prompt.ask(question) {
            Some(true) => {}
            Some(false) => {
                return Err(Failure::client(
                    ClientProblem::ConfirmationRequired,
                    "not confirmed; nothing was changed".into(),
                ));
            }
            None => {
                return Err(Failure::client(
                    ClientProblem::ConfirmationRequired,
                    "this change needs confirmation and there is no terminal to ask on; nothing \
                     was changed. Run it again with --yes once the change above is approved"
                        .into(),
                ));
            }
        }
    } else {
        print_intro(out);
    }
    let done = (plan.send)(false)?;
    crate::emit(out, mode, &done.raw, &WRITE_RESULT, || {
        render_done(&done.value, before, plan.undo) + &skipped_text(&done.raw)
    })?;
    Ok(())
}

fn change_lines(r: &WriteResult) -> Vec<String> {
    let mut lines: Vec<String> = r
        .changes
        .iter()
        .map(|c| match &c.origin {
            Some(o) => format!(
                "{} {} {} (by {})",
                c.kind,
                c.name.as_str(),
                c.operation,
                o.0
            ),
            None => format!("{} {} {}", c.kind, c.name.as_str(), c.operation),
        })
        .collect();
    lines.sort();
    lines
}

/// A rollback's `skipped` (C10): api-origin resources of the target
/// revision that stay shadowed by a file or the control plane. Empty for
/// other writes, which have no `skipped`.
pub fn skipped_text(raw: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(raw).unwrap_or_default();
    let mut names: Vec<String> = v["skipped"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            let f = |k| r[k].as_str().unwrap_or("-");
            format!("  {} {}\n", f("kind"), f("name"))
        })
        .collect();
    if names.is_empty() {
        return String::new();
    }
    names.sort();
    format!(
        "skipped, defined by a file or the control plane now:\n{}",
        names.concat()
    )
}

/// A dry run or a write that changes nothing.
pub fn render_preview(r: &WriteResult) -> String {
    let lines = change_lines(r);
    if lines.is_empty() {
        return format!("no change; revision {} stays active\n", *r.revision);
    }
    let mut text = String::from("would change:\n");
    for l in lines {
        text.push_str(&format!("  {l}\n"));
    }
    text.push_str(&format!(
        "dry run: nothing was changed; revision {} stays active\n",
        *r.revision
    ));
    text
}

/// A write that was made: the new revision, what changed, the undo.
pub fn render_done(r: &WriteResult, before: std::num::NonZeroU64, undo: Undo) -> String {
    let lines = change_lines(r);
    let mut text = match lines.as_slice() {
        [] => return format!("no change; revision {} stays active\n", *r.revision),
        [one] => format!("revision {}: {one}\n", *r.revision),
        many => {
            let mut t = format!("revision {}:\n", *r.revision);
            for l in many {
                t.push_str(&format!("  {l}\n"));
            }
            t
        }
    };
    match undo {
        Undo::Rollback if *r.revision != before => {
            text.push_str(&format!("undo: shrikectl revisions rollback {before}\n"));
        }
        Undo::RollbackUnguarded if *r.revision != before => {
            text.push_str(&format!(
                "undo: shrikectl revisions rollback {before}\n\
                 (it also undoes any other write made since the preview)\n"
            ));
        }
        Undo::Rollback | Undo::RollbackUnguarded => {}
        Undo::Files => text.push_str("undo: revert the files, then: shrikectl reload\n"),
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn result(rev: u64, changes: serde_json::Value) -> WriteResult {
        serde_json::from_value(json!({"revision": rev, "dry_run": false, "changes": changes}))
            .unwrap()
    }

    #[test]
    fn answers() {
        for y in ["y\n", "Y", " yes \n", "YES"] {
            assert!(answer_is_yes(y), "{y}");
        }
        for n in ["", "\n", "n", "no", "yess", "sure"] {
            assert!(!answer_is_yes(n), "{n}");
        }
    }

    #[test]
    fn done_shows_revision_and_undo() {
        let one = result(
            8,
            json!([{"kind": "Policy", "name": "default", "operation": "updated"}]),
        );
        let before = std::num::NonZeroU64::new(7).unwrap();
        assert_eq!(
            render_done(&one, before, Undo::Rollback),
            "revision 8: Policy default updated\nundo: shrikectl revisions rollback 7\n"
        );
        let two = result(
            9,
            json!([{"kind": "Site", "name": "shop", "operation": "created"},
                   {"kind": "Policy", "name": "default", "operation": "updated"}]),
        );
        assert_eq!(
            render_done(&two, before, Undo::Files),
            "revision 9:\n  Policy default updated\n  Site shop created\n\
             undo: revert the files, then: shrikectl reload\n"
        );
        assert_eq!(
            render_done(&one, before, Undo::RollbackUnguarded),
            "revision 8: Policy default updated\nundo: shrikectl revisions rollback 7\n\
             (it also undoes any other write made since the preview)\n"
        );
        assert_eq!(
            render_preview(&result(7, json!([]))),
            "no change; revision 7 stays active\n"
        );
    }

    #[test]
    fn rollback_lists_skipped_and_redacted_keeps_origin_and_skipped() {
        let raw = json!({"revision": 9, "dry_run": false,
            "changes": [{"kind": "Policy", "name": "edge", "operation": "replaced",
                         "origin": "control_plane", "future": "CANARY-1"}],
            "skipped": [{"kind": "Site", "name": "shop", "future": "CANARY-2"},
                        {"kind": "Exception", "name": "event-01JDZ3K7Q4R8S6T2V9W5X1Y0AB-query-1a2b3c4d"}]});
        let bytes = raw.to_string().into_bytes();
        let r: WriteResult = serde_json::from_value(raw.clone()).unwrap();
        let before = std::num::NonZeroU64::new(7).unwrap();
        assert_eq!(
            render_done(&r, before, Undo::Rollback) + &skipped_text(&bytes),
            "revision 9: Policy edge replaced (by control_plane)\n\
             undo: shrikectl revisions rollback 7\n\
             skipped, defined by a file or the control plane now:\n\
             \x20 Exception event-01JDZ3K7Q4R8S6T2V9W5X1Y0AB-query-1a2b3c4d\n\
             \x20 Site shop\n"
        );
        assert_eq!(skipped_text(b"{\"skipped\": []}"), "");
        assert_eq!(skipped_text(b"{}"), "");

        let red = crate::redact::document(&raw, &WRITE_RESULT);
        assert!(!red.to_string().contains("CANARY"), "{red}");
        assert_eq!(red["changes"][0]["origin"], "control_plane");
        assert_eq!(
            red["skipped"],
            json!([{"kind": "Site", "name": "shop"},
                   {"kind": "Exception", "name": "event-01JDZ3K7Q4R8S6T2V9W5X1Y0AB-query-{h}"}])
        );
    }

    struct Scripted(Option<bool>, usize);
    impl Prompt for Scripted {
        fn ask(&mut self, _: &str) -> Option<bool> {
            self.1 += 1;
            self.0
        }
    }

    #[test]
    fn confirmation_decides_whether_the_write_is_sent() {
        use std::cell::RefCell;
        let sent = RefCell::new(Vec::new());
        let send = |dry: bool| {
            sent.borrow_mut().push(dry);
            let raw = json!({"revision": if dry {7} else {8}, "dry_run": dry,
                "changes": [{"kind": "Policy", "name": "p", "operation": "updated"}]});
            Ok(Body {
                value: serde_json::from_value(raw.clone()).unwrap(),
                raw: raw.to_string().into_bytes(),
                etag: None,
            })
        };
        let plan = |yes| Plan {
            flags: WriteFlags {
                dry_run: false,
                yes,
            },
            question: Some("go?".into()),
            intro: String::new(),
            undo: Undo::Rollback,
            send: &send,
        };
        for (answer, yes, want_sent, want_exit) in [
            (None, false, vec![true], Some(3)),
            (Some(false), false, vec![true], Some(3)),
            (Some(true), false, vec![true, false], None),
            (None, true, vec![true, false], None),
        ] {
            sent.borrow_mut().clear();
            let mut p = Scripted(answer, 0);
            let mut out = Vec::new();
            let r = run(plan(yes), Output::Human, &mut out, &mut p);
            assert_eq!(*sent.borrow(), want_sent, "{answer:?} {yes}");
            assert_eq!(r.err().map(|f| f.exit), want_exit);
            assert_eq!(p.1, usize::from(!yes));
        }
    }
}
