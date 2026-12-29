//! komari-agent-rs: the Komari agent for Linux, written in Rust.
//!
//! It speaks the same v2 protocol as the Go agent and has the same features
//! on Linux (metrics, ping tasks, web terminal, remote commands, file
//! management, panel-driven updates) with a smaller memory footprint.

#[macro_use]
mod logging;
mod agent;
mod cli;
mod config;
mod disk_extra;
mod dns;
mod file_stream;
mod files;
mod gpu;
mod http;
mod metrics;
mod motd;
mod netio;
mod netstatic;
mod ping;
mod scope;
mod secrets;
mod task;
mod terminal;
mod timefmt;
mod tmux;
mod update;
mod ws;

use std::process::ExitCode;
use std::thread;
use std::time::Duration;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO: &str = "wugan666/komari-agent-rs";

/// Version string reported to the panel. The "rs-" prefix keeps the panel from
/// comparing it with Go agent versions and offering a Go upgrade.
pub fn reported_version() -> String {
    format!("rs-{VERSION}")
}

fn main() -> ExitCode {
    let _ = rustls::crypto::CryptoProvider::install_default((*netio::provider()).clone());
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let command = match args.first().map(String::as_str) {
        Some(c @ ("list-disk" | "check-mem")) => {
            let c = c.to_string();
            args.remove(0);
            Some(c)
        }
        _ => None,
    };
    let cfg = match config::load(&args) {
        Ok(config::Loaded::Run(cfg)) => cfg,
        Ok(config::Loaded::Exit(code)) => return ExitCode::from(code),
        Err(err) => {
            log!("{err}");
            return ExitCode::from(1);
        }
    };
    logging::set_secret(&cfg.token);
    logging::set_secret(&cfg.auto_discovery_key);
    dns::set_custom_server(&cfg.custom_dns);
    if let Some(command) = command {
        let cfg = config::freeze(cfg);
        metrics::init(cfg);
        match command.as_str() {
            "list-disk" => cli::list_disk(cfg),
            _ => cli::check_mem(cfg),
        }
        return ExitCode::SUCCESS;
    }

    // A token in the service file or the process arguments is readable by every
    // local user; move it into a root-only config file like the Go agent does.
    if secrets::protect_service_secrets(&cfg) {
        return ExitCode::SUCCESS;
    }

    log!("Komari Agent (Rust) {}", VERSION);
    log!("Repository: {}", REPO);
    handle_signals();
    motd::migrate_legacy();

    let mut cfg = cfg;
    if !cfg.auto_discovery_key.is_empty() {
        if let Err(err) = agent::auto_discovery(&mut cfg) {
            log!("auto-discovery failed: {err}");
            return ExitCode::from(1);
        }
        logging::set_secret(&cfg.token);
    }
    if cfg.token.is_empty() || cfg.endpoint.is_empty() {
        log!("both --endpoint and --token (or --auto-discovery) are required");
        return ExitCode::from(1);
    }
    let cfg = config::freeze(cfg);
    metrics::init(cfg);
    log!("Monitoring Mountpoints: {:?}", metrics::disk_list(cfg));
    log!("Monitoring Interfaces: {:?}", metrics::interface_list(cfg));

    if !cfg.disable_auto_update {
        spawn("update", move || update::run(cfg));
    }
    spawn("basic-info", move || agent::basic_info_loop(cfg));
    loop {
        agent::run_connection(cfg);
        thread::sleep(Duration::from_secs(1));
    }
}

/// Saves state that must survive a restart, then exits.
pub fn shutdown(code: i32) -> ! {
    netstatic::stop();
    std::process::exit(code)
}

/// SIGINT/SIGTERM end the agent gracefully (traffic statistics are saved).
/// The signals are blocked before any thread starts and taken by sigwait;
/// child processes get a clean signal mask from std::process.
fn handle_signals() {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        spawn("signals", move || {
            let mut sig = 0;
            if libc::sigwait(&set, &mut sig) == 0 {
                log!("shutting down gracefully...");
                shutdown(0);
            }
        });
    }
}

/// Spawns a named worker thread with a modest stack.
pub fn spawn<F: FnOnce() + Send + 'static>(name: &str, f: F) {
    let _ = thread::Builder::new()
        .name(name.to_string())
        .stack_size(512 * 1024)
        .spawn(f);
}
