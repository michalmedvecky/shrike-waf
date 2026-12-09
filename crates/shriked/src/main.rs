//! `shriked`: the Shrike daemon (spec 6). See the crate README.

use std::path::PathBuf;
use std::process::ExitCode;

use shriked::config::{DEFAULT_PATH, WorkerThreads};
use shriked::{Daemon, DaemonConfig, Options, api, log, notify};
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "usage: shriked [--config <path>]\n       shriked --version\n";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut config: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => match args.next() {
                Some(p) => config = Some(PathBuf::from(p)),
                None => return usage("--config needs a path"),
            },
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
    log::init();
    log::install_panic_hook();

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
    let code = rt.block_on(run(cfg));
    // Tasks still running after the drain timeout are dropped here.
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    code
}

fn usage(msg: &str) -> ExitCode {
    eprint!("shriked: {msg}\n{USAGE}");
    ExitCode::from(2)
}

async fn run(cfg: DaemonConfig) -> ExitCode {
    let signals = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::hangup()),
    );
    let (Ok(mut term), Ok(mut int), Ok(mut hup)) = signals else {
        tracing::error!("cannot install signal handlers");
        return ExitCode::FAILURE;
    };
    let daemon = match Daemon::start(&cfg, Options::default()).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = e.as_str(), "shriked cannot start");
            return ExitCode::FAILURE;
        }
    };
    // The admin API and metrics (W6).
    let api = match api::start(&cfg, &daemon).await {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = e.as_str(), "shriked cannot start");
            daemon.stop().await;
            return ExitCode::FAILURE;
        }
    };
    notify::notify("READY=1");
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = hup.recv() => {
                notify::notify("RELOADING=1");
                let _ = daemon.reload().await;
                notify::notify("READY=1");
            }
        }
    }
    notify::notify("STOPPING=1");
    api.stop().await;
    daemon.stop().await;
    ExitCode::SUCCESS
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
