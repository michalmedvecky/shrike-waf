//! The command tree (design section 3): noun, then verb. Later slices add
//! nouns to [`Command`] and verbs to their own enums, like
//! [`EnginesCommand`].

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// `--output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Output {
    /// Tables and sentences for a person.
    Human,
    /// The API's JSON, unchanged.
    Json,
    /// The API's JSON with everything that came from clients or the
    /// application removed (decision 0013), for AI agents.
    Redacted,
}

impl Output {
    fn parse(s: &str) -> Option<Self> {
        <Self as ValueEnum>::from_str(s, false).ok()
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "shrikectl",
    version,
    about = "Operate a Shrike WAF daemon (shriked) through its admin API.",
    after_help = "Endpoint and token are found without flags: --endpoint and --token-file, then \
SHRIKE_ENDPOINT and SHRIKE_TOKEN, then api.* in /etc/shrike/shriked.yaml, then \
http://127.0.0.1:7480 and /etc/shrike/api-token. With --output redacted, only the file and the \
defaults are used.\n\nExit codes: 0 done, 1 error, 2 usage error, 3 not done."
)]
pub struct Cli {
    /// Output format; give it at most once.
    #[arg(long, global = true, value_enum, value_name = "FORMAT")]
    pub output: Option<Output>,
    /// The admin API's base URL (not with --output redacted).
    #[arg(long, global = true, value_name = "URL")]
    pub endpoint: Option<String>,
    /// A file holding the API token (not with --output redacted).
    #[arg(long, global = true, value_name = "PATH")]
    pub token_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show whether shriked is running and ready (GET /v1/status, /healthz).
    Status {
        /// Wait up to this long (`60s`, `2m`, `1h`) while the control plane
        /// link is enrolling or connecting; exit 1 unless it is connected.
        #[arg(long, value_name = "DURATION", value_parser = crate::status::parse_wait)]
        wait: Option<std::time::Duration>,
    },
    /// Engine kinds compiled into shriked.
    #[command(subcommand)]
    Engines(EnginesCommand),
    /// Events: what the engines decided about requests.
    #[command(subcommand)]
    Events(Box<crate::events::EventsCommand>),
    /// Sites: a connector's site name bound to a policy.
    #[command(subcommand)]
    Sites(crate::resources::ResourceCommand),
    /// Policies: the engines a site runs and their modes.
    #[command(subcommand)]
    Policies(crate::resources::PolicyCommand),
    /// Engine configs: engine-specific settings.
    #[command(subcommand)]
    EngineConfigs(crate::resources::ResourceCommand),
    /// Exceptions: what an engine does not inspect.
    #[command(subcommand)]
    Exceptions(crate::resources::ResourceCommand),
    /// Create or replace the resources of a YAML file as one change
    /// (POST /v1/apply).
    Apply {
        /// The file of resources (`-`: stdin), the same YAML as the files
        /// in /etc/shrike/resources/.
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: PathBuf,
        #[command(flatten)]
        write: crate::write::WriteFlags,
    },
    /// Re-read /etc/shrike/resources/ and print what is invalid
    /// (POST /v1/reload).
    Reload {
        /// Validate the files and show what would change; change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Configuration revisions and rollback.
    #[command(subcommand)]
    Revisions(crate::config::RevisionsCommand),
    /// Artifacts: immutable files such as model bundles.
    #[command(subcommand)]
    Artifacts(crate::artifacts::ArtifactsCommand),
}

#[derive(Debug, Subcommand)]
pub enum EnginesCommand {
    /// List the registered engine kinds (GET /v1/engines).
    List {
        /// The most items on the page.
        #[arg(long, value_name = "N")]
        limit: Option<u64>,
        /// The page to read, from a previous page's next_cursor.
        #[arg(long, value_name = "C")]
        cursor: Option<String>,
    },
    /// Print the JSON Schema of an engine kind's config spec
    /// (GET /v1/engines/{kind}/schema).
    Schema {
        /// The engine kind, as `engines list` shows it.
        kind: String,
    },
}

/// What a scan of the raw arguments found about `--output`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OutputScan {
    /// How many times `--output` appears.
    pub count: usize,
    /// The first valid value given.
    pub value: Option<Output>,
}

/// Finds every `--output` in `args` (program name first), before clap
/// parses them. `--output` is sticky (design section 4): a second one
/// would let `--output redacted --output json` escape the agent's sudoers
/// rule, so it is refused whatever clap would make of it.
pub fn scan_output(args: &[OsString]) -> OutputScan {
    let mut scan = OutputScan::default();
    let mut it = args.iter().skip(1).map(|a| a.to_string_lossy());
    while let Some(arg) = it.next() {
        if arg == "--" {
            break;
        }
        let value = if arg == "--output" {
            it.next().map(|v| v.into_owned())
        } else if let Some(v) = arg.strip_prefix("--output=") {
            Some(v.to_owned())
        } else {
            continue;
        };
        scan.count += 1;
        if scan.value.is_none() {
            scan.value = value.as_deref().and_then(Output::parse);
        }
    }
    scan
}

/// The first line of a clap error, without its `error: ` prefix.
pub fn first_line(e: &clap::Error) -> String {
    let s = e.to_string();
    let line = s.lines().next().unwrap_or_default();
    line.strip_prefix("error: ").unwrap_or(line).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<OsString> {
        std::iter::once("shrikectl")
            .chain(s.split_whitespace())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn output_once_is_found_in_either_spelling_and_place() {
        for line in [
            "--output redacted status",
            "--output=redacted status",
            "status --output redacted",
        ] {
            assert_eq!(
                scan_output(&args(line)),
                OutputScan {
                    count: 1,
                    value: Some(Output::Redacted)
                },
                "{line}"
            );
        }
        assert_eq!(scan_output(&args("status")), OutputScan::default());
    }

    #[test]
    fn output_twice_is_counted_even_when_equal_or_invalid() {
        for line in [
            "--output redacted --output json status",
            "--output redacted status --output=json",
            "--output json --output json status",
            "--output redacted --output bogus status",
        ] {
            let scan = scan_output(&args(line));
            assert_eq!(scan.count, 2, "{line}");
        }
        // The first valid value decides the error format.
        assert_eq!(
            scan_output(&args("--output redacted --output json status")).value,
            Some(Output::Redacted)
        );
    }

    #[test]
    fn arguments_after_double_dash_are_not_options() {
        assert_eq!(scan_output(&args("status -- --output json")).count, 0);
    }

    #[test]
    fn clap_tree_parses() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let cli = Cli::try_parse_from(args("engines list --limit 5 --output json")).unwrap();
        assert_eq!(cli.output, Some(Output::Json));
        assert!(matches!(
            cli.command,
            Command::Engines(EnginesCommand::List { limit: Some(5), .. })
        ));
    }

    #[test]
    fn clap_also_refuses_a_repeated_output() {
        assert!(Cli::try_parse_from(args("--output json --output json status")).is_err());
    }
}
