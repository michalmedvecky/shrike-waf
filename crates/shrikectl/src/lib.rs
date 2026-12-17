//! `shrikectl`, the command line client of the Shrike admin API
//! (design: `dev-docs/ux/shrikectl.md`).
//!
//! The binary is a thin `main` around [`run`]; everything it touches on
//! the host (environment, the path of `shriked.yaml`, standard output and
//! error) comes in through [`Host`] and the two writers, so that tests run
//! the whole command in-process.

mod api;
mod cli;
mod discovery;
mod engines;
mod problem;
pub mod redact;
mod status;

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use clap::Parser;

pub use cli::Output;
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
    match execute(&cli, host, mode, out) {
        Ok(()) => EXIT_OK,
        Err(f) => report(&f, mode, err),
    }
}

fn execute(cli: &cli::Cli, host: &Host, mode: Output, out: &mut dyn Write) -> Result<(), Failure> {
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
        cli::Command::Status => status::run(&api, mode, out),
        cli::Command::Engines(cli::EnginesCommand::List { limit, cursor }) => {
            engines::list(&api, mode, *limit, cursor.clone(), out)
        }
    }
}

/// Writes `failure` to stderr in the shape of `mode` and returns its exit
/// code.
fn report(failure: &Failure, mode: Output, err: &mut dyn Write) -> i32 {
    let _ = match mode {
        Output::Human => writeln!(err, "error: {}", failure.message),
        Output::Json | Output::Redacted => writeln!(err, "{}", failure.problem),
    };
    failure.exit
}

/// Prints a response: the human view, the raw JSON unchanged, or the JSON
/// redacted by `rule`.
fn emit(
    out: &mut dyn Write,
    mode: Output,
    raw: &[u8],
    rule: &redact::Rule,
    human: impl FnOnce() -> String,
) {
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
            // The body decoded as the contract says, so it is JSON.
            let value = serde_json::from_slice(raw).unwrap_or(serde_json::Value::Null);
            writeln!(out, "{}", redact::document(&value, rule))
        }
    };
    // A closed stdout (`shrikectl status | head -0`) is not worth a message.
    let _ = written;
}
