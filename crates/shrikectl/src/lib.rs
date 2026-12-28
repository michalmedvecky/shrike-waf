//! `shrikectl`, the command line client of the Shrike admin API
//! (design: `dev-docs/ux/shrikectl.md`).
//!
//! The binary is a thin `main` around [`run`]; everything it touches on
//! the host (environment, the path of `shriked.yaml`, standard output and
//! error) comes in through [`Host`] and the two writers, so that tests run
//! the whole command in-process.

mod api;
mod artifacts;
mod cli;
mod config;
mod discovery;
mod engines;
mod events;
mod problem;
pub mod redact;
mod resources;
mod status;
mod write;
mod yaml;

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use clap::Parser;

pub use cli::Output;
pub use config::APPLY_PATH;
pub use problem::{EXIT_ERROR, EXIT_NOT_DONE, EXIT_OK, EXIT_USAGE, Failure};

/// Looks up an environment variable.
pub type EnvLookup = Box<dyn Fn(&str) -> Option<String>>;

/// What `shrikectl` reads from the host besides its arguments.
pub struct Host {
    /// Looks up an environment variable.
    pub env: EnvLookup,
    /// The daemon's configuration file, read for `api.*`.
    pub config_path: PathBuf,
}

impl Host {
    /// The real host: the process environment and
    /// `/etc/shrike/shriked.yaml`.
    pub fn system() -> Self {
        Host {
            env: Box::new(|name| std::env::var(name).ok()),
            config_path: PathBuf::from(discovery::CONFIG_PATH),
        }
    }
}

/// Runs one `shrikectl` command line (`args` includes the program name)
/// and returns the exit code (0, 1, 2 or 3; design section 5).
pub fn run<I>(args: I, host: &Host, out: &mut dyn Write, err: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = OsString>,
{
    let args: Vec<OsString> = args.into_iter().collect();
    let scan = cli::scan_output(&args);
    // The mode errors are printed in: the one asked for, if it is valid.
    let mode = scan.value.unwrap_or(Output::Human);
    if scan.count > 1 {
        return report(
            &Failure::usage("--output was given more than once; give it once".into()),
            mode,
            err,
        );
    }
    let cli = match cli::Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(e) => {
            use clap::error::ErrorKind;
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let _ = write!(out, "{e}");
                return EXIT_OK;
            }
            if mode == Output::Human {
                let _ = write!(err, "{e}");
                return EXIT_USAGE;
            }
            return report(&Failure::usage(cli::first_line(&e)), mode, err);
        }
    };
    let mode = cli.output.unwrap_or(Output::Human);
    let result = execute(
        &cli,
        host,
        mode,
        out,
        &mut write::Terminal { err: &mut *err },
    );
    match result {
        Ok(()) => EXIT_OK,
        Err(f) => report(&f, mode, err),
    }
}

fn execute(
    cli: &cli::Cli,
    host: &Host,
    mode: Output,
    out: &mut dyn Write,
    prompt: &mut dyn write::Prompt,
) -> Result<(), Failure> {
    let flags = discovery::Flags {
        endpoint: cli.endpoint.clone(),
        token_file: cli.token_file.clone(),
        redacted: mode == Output::Redacted,
    };
    let target = discovery::resolve(&flags, &*host.env, &|| {
        discovery::load_config(&host.config_path)
    })?;
    let token = discovery::load_token(&target.token, &*host.env)?;
    let api = api::Api::connect(target, token.as_deref());
    match &cli.command {
        cli::Command::Status { wait } => status::run(&api, mode, *wait, out),
        cli::Command::Engines(cli::EnginesCommand::List { limit, cursor }) => {
            engines::list(&api, mode, *limit, cursor.clone(), out)
        }
        cli::Command::Events(cmd) => events::run(&api, mode, cmd, out),
        cli::Command::Engines(cli::EnginesCommand::Schema { kind }) => {
            engines::schema(&api, mode, kind, out)
        }
        cli::Command::Sites(c) => resources::run(&api, resources::Kind::Site, c, mode, out, prompt),
        cli::Command::Policies(resources::PolicyCommand::Common(c)) => {
            resources::run(&api, resources::Kind::Policy, c, mode, out, prompt)
        }
        cli::Command::Policies(resources::PolicyCommand::SetMode {
            mode: target,
            policy,
            config,
            write,
        }) => resources::set_mode(
            &api,
            *target,
            policy,
            config.as_deref(),
            *write,
            mode,
            out,
            prompt,
        ),
        cli::Command::EngineConfigs(c) => {
            resources::run(&api, resources::Kind::EngineConfig, c, mode, out, prompt)
        }
        cli::Command::Exceptions(c) => {
            resources::run(&api, resources::Kind::Exception, c, mode, out, prompt)
        }
        cli::Command::Apply { file, write } => config::apply(&api, file, *write, mode, out, prompt),
        cli::Command::Reload { dry_run } => config::reload(&api, *dry_run, mode, out, prompt),
        cli::Command::Revisions(c) => config::revisions(&api, c, mode, out, prompt),
        cli::Command::Artifacts(c) => artifacts::run(&api, c, mode, out),
    }
}

/// Writes `failure` to stderr in the shape of `mode` and returns its exit
/// code.
fn report(failure: &Failure, mode: Output, err: &mut dyn Write) -> i32 {
    let _ = match mode {
        Output::Human => writeln!(err, "error: {}", failure.message),
        Output::Json => writeln!(err, "{}", failure.problem),
        Output::Redacted => writeln!(err, "{}", redact::problem(&failure.problem)),
    };
    failure.exit
}

/// Prints a response: the human view, the raw JSON unchanged, or the JSON
/// redacted by `rule`. In redacted mode a body that is not JSON is an
/// `unexpected-response` failure, never an empty redacted document.
fn emit(
    out: &mut dyn Write,
    mode: Output,
    raw: &[u8],
    rule: &redact::Rule,
    human: impl FnOnce() -> String,
) -> Result<(), Failure> {
    let written = match mode {
        Output::Human => out.write_all(human().as_bytes()),
        Output::Json => out.write_all(raw).and_then(|()| {
            if raw.ends_with(b"\n") {
                Ok(())
            } else {
                out.write_all(b"\n")
            }
        }),
        Output::Redacted => {
            let value: serde_json::Value = serde_json::from_slice(raw).map_err(|_| {
                Failure::client(
                    problem::ClientProblem::UnexpectedResponse,
                    "shriked answered with a body that is not JSON; are shrikectl and shriked \
                     the same version?"
                        .into(),
                )
            })?;
            writeln!(out, "{}", redact::document(&value, rule))
        }
    };
    // A closed stdout (`shrikectl status | head -0`) is not worth a message.
    let _ = written;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    static ANY: redact::Rule = redact::Rule::Object(&[("a", redact::Rule::Scalar)]);

    #[test]
    fn redacted_output_of_a_body_that_is_not_json_is_an_error() {
        let mut out = Vec::new();
        let f = emit(
            &mut out,
            Output::Redacted,
            b"<html>CANARY",
            &ANY,
            String::new,
        )
        .expect_err("not JSON");
        assert_eq!(f.exit, EXIT_ERROR);
        assert_eq!(f.problem["type"], "urn:shrike:problem:unexpected-response");
        assert!(out.is_empty());
        emit(&mut out, Output::Redacted, br#"{"a":1}"#, &ANY, String::new).expect("JSON");
        assert_eq!(out, b"{\"a\":1,\"redacted\":true}\n");
    }
}
