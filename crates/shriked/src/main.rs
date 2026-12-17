//! `shriked`: the Shrike daemon (spec 6). See the crate README.

use std::path::PathBuf;
use std::process::ExitCode;

use shriked::config::{DEFAULT_PATH, WorkerThreads};
use shriked::events::{Events, export_command};
use shriked::{Daemon, DaemonConfig, Options, api, log, notify};
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "usage: shriked [--check] [--config <path>]\n       shriked events export --out DIR [--since TIME] [--until TIME] [--config FILE] [--output json]\n       shriked --version\n";

fn main() -> ExitCode {
    let all: Vec<String> = std::env::args().skip(1).collect();
    if all.first().map(String::as_str) == Some("events") {
        return match all.get(1).map(String::as_str) {
            Some("export") => ExitCode::from(export_command(&all[2..], DEFAULT_PATH) as u8),
            _ => usage("unknown events command (only export)"),
        };
    }
    let mut args = all.into_iter();
    let mut config: Option<PathBuf> = None;
    let mut check_only = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => match args.next() {
                Some(p) => config = Some(PathBuf::from(p)),
                None => return usage("--config needs a path"),
            },
            "--check" => check_only = true,
            "--version" => {
                println!("shriked {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => return usage(&format!("unknown argument {other:?}")),
        }
    }
    if let Err(m) = check_cpu() {
        eprintln!("{m}");
        return ExitCode::FAILURE;
    }
    let (path, required) = match config {
        Some(p) => (p, true),
        None => (PathBuf::from(DEFAULT_PATH), false),
    };
    let cfg = match DaemonConfig::load(&path, required) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if check_only {
        return check(&path, &cfg);
    }
    log::init();
    log::install_panic_hook();
    let events = Events::start(&cfg);

    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all().thread_name("shriked-worker");
    if let WorkerThreads::Fixed(n) = cfg.runtime.worker_threads {
        rt.worker_threads(n);
    }
    let rt = match rt.build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = rt.block_on(run(cfg, events));
    // Tasks still running after the drain timeout are dropped here.
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    code
}

/// `shriked --check`: validates `shriked.yaml` (already done by the
/// caller), the resources and the engines they build, without writing a
/// revision or binding a socket, like `nginx -t`. Errors go to stderr.
fn check(path: &std::path::Path, cfg: &DaemonConfig) -> ExitCode {
    match Daemon::check(cfg, Options::default()) {
        Ok(n) => {
            println!(
                "shriked: configuration ok: {} and {n} resources (resources_dir {})",
                path.display(),
                cfg.resources_dir.display()
            );
            ExitCode::SUCCESS
        }
        Err(errors) => {
            for e in &errors {
                eprintln!("{e}");
            }
            eprintln!(
                "shriked: configuration invalid: {} error{}",
                errors.len(),
                if errors.len() == 1 { "" } else { "s" }
            );
            ExitCode::FAILURE
        }
    }
}

fn usage(msg: &str) -> ExitCode {
    eprint!("shriked: {msg}\n{USAGE}");
    ExitCode::from(2)
}

async fn run(cfg: DaemonConfig, events: Events) -> ExitCode {
    let signals = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::hangup()),
    );
    let (Ok(mut term), Ok(mut int), Ok(mut hup)) = signals else {
        tracing::error!("cannot install signal handlers");
        return ExitCode::FAILURE;
    };
    // Start order: configuration, event store (already started, in
    // `main`), admin API, connectors. Stop order is the reverse.
    let options = Options {
        sink: events.sink(),
        ..Options::default()
    };
    let mut daemon = match Daemon::open(&cfg, options).await {
        Ok(d) => d,
        Err(e) => return cannot_start(&e, None, None, events).await,
    };
    // The status line shows why the last reload was refused, whether
    // SIGHUP or POST /v1/reload asked for it, and is cleared by one that
    // succeeds.
    daemon
        .manager()
        .on_reload(|result| notify::notify(&notify::reload_status(result)));
    // The admin API and metrics (W6).
    let api = match api::start(&cfg, &daemon, Some(events.clone())).await {
        Ok(a) => a,
        Err(e) => return cannot_start(&e, Some(daemon), None, events).await,
    };
    if let Err(e) = daemon.listen().await {
        return cannot_start(&e, Some(daemon), Some(api), events).await;
    }
    notify::notify("READY=1");
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = hup.recv() => {
                notify::notify("RELOADING=1");
                events.warn_if_unredacted();
                let _ = daemon.reload().await;
                notify::notify("READY=1");
            }
        }
    }
    notify::notify("STOPPING=1");
    stop(Some(daemon), Some(api), events).await;
    ExitCode::SUCCESS
}

/// Logs why the daemon cannot start, stops what did start, and fails.
async fn cannot_start(
    error: &str,
    daemon: Option<Daemon>,
    api: Option<shrike_api::Server>,
    events: Events,
) -> ExitCode {
    tracing::error!(error, "shriked cannot start");
    stop(daemon, api, events).await;
    ExitCode::FAILURE
}

/// Stops in the reverse of the start order: connectors (with the drain),
/// then the admin API, then the event store, last, off the runtime's
/// worker threads because it waits for the writer thread.
async fn stop(daemon: Option<Daemon>, api: Option<shrike_api::Server>, events: Events) {
    if let Some(daemon) = daemon {
        daemon.stop().await;
    }
    if let Some(api) = api {
        api.stop().await;
    }
    let _ =
        tokio::task::spawn_blocking(move || events.shutdown(shrike_events::queue::SHUTDOWN_WAIT))
            .await;
}

/// Spec 2.4: on x86-64, a CPU without AVX2 is refused at start.
fn check_cpu() -> Result<(), String> {
    #[cfg(target_arch = "x86_64")]
    if !std::arch::is_x86_feature_detected!("avx2") {
        return Err(
            "shriked needs a CPU with AVX2 on x86-64, and this CPU has none; use a newer CPU or an ARM64 machine"
                .into(),
        );
    }
    Ok(())
}
