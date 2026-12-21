//! komari-agent-rs: a slim Linux agent for Komari.
//!
//! It reports metrics, basic host information and ping results over the same
//! v2 protocol as the Go agent, and deliberately implements no remote control:
//! no terminal, no command execution, no file management.

#[macro_use]
mod logging;
mod agent;
mod config;
mod metrics;
mod netio;
mod ping;
mod secrets;
mod timefmt;
mod update;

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
    let args: Vec<String> = std::env::args().skip(1).collect();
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

    // A token in the service file or the process arguments is readable by every
    // local user; move it into a root-only config file like the Go agent does.
    if secrets::protect_service_secrets(&cfg) {
        return ExitCode::SUCCESS;
    }

    log!("Komari Agent (Rust) {}", VERSION);
    log!("Repository: {}", REPO);
    config::warn_unsupported(&cfg);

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

/// Spawns a named worker thread with a modest stack.
pub fn spawn<F: FnOnce() + Send + 'static>(name: &str, f: F) {
    let _ = thread::Builder::new()
        .name(name.to_string())
        .stack_size(512 * 1024)
        .spawn(f);
}
