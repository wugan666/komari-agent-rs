//! Configuration with the same flags, environment variables and JSON config
//! keys as the Go agent, so an existing service definition keeps working.

use serde_json::{Map, Value};
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Str,
    Bool,
    Int,
    Float,
}

enum FieldMut<'a> {
    Str(&'a mut String),
    Bool(&'a mut bool),
    Int(&'a mut i64),
    Float(&'a mut f64),
}

pub struct Field {
    pub key: &'static str,
    pub env: &'static str,
    pub flags: &'static [&'static str],
    pub kind: Kind,
}

macro_rules! config_fields {
    ($( $field:ident : $kind:ident = $default:expr, env = $env:expr, flags = [$($flag:expr),*] ; )*) => {
        #[derive(Clone, Debug)]
        pub struct Config { $( pub $field: config_fields!(@ty $kind), )* }

        impl Default for Config {
            fn default() -> Self {
                Config { $( $field: config_fields!(@default $kind $default), )* }
            }
        }

        pub const FIELDS: &[Field] = &[
            $( Field { key: stringify!($field), env: $env, flags: &[$($flag),*], kind: Kind::$kind }, )*
        ];

        impl Config {
            fn field_mut(&mut self, key: &str) -> Option<FieldMut<'_>> {
                match key {
                    $( stringify!($field) => Some(config_fields!(@mut $kind self.$field)), )*
                    _ => None,
                }
            }

            pub fn to_json(&self) -> Map<String, Value> {
                let mut map = Map::new();
                $( map.insert(stringify!($field).to_string(), Value::from(self.$field.clone())); )*
                map
            }
        }
    };
    (@ty Str) => { String };
    (@ty Bool) => { bool };
    (@ty Int) => { i64 };
    (@ty Float) => { f64 };
    (@default Str $d:expr) => { String::from($d) };
    (@default $k:ident $d:expr) => { $d };
    (@mut Str $e:expr) => { FieldMut::Str(&mut $e) };
    (@mut Bool $e:expr) => { FieldMut::Bool(&mut $e) };
    (@mut Int $e:expr) => { FieldMut::Int(&mut $e) };
    (@mut Float $e:expr) => { FieldMut::Float(&mut $e) };
}

config_fields! {
    auto_discovery_key: Str = "", env = "AGENT_AUTO_DISCOVERY_KEY", flags = ["--auto-discovery"];
    disable_auto_update: Bool = false, env = "AGENT_DISABLE_AUTO_UPDATE", flags = ["--disable-auto-update"];
    disable_web_ssh: Bool = false, env = "AGENT_DISABLE_WEB_SSH", flags = ["--disable-web-ssh"];
    memory_mode_available: Bool = false, env = "AGENT_MEMORY_MODE_AVAILABLE", flags = [];
    token: Str = "", env = "AGENT_TOKEN", flags = ["-t", "--token"];
    endpoint: Str = "", env = "AGENT_ENDPOINT", flags = ["-e", "--endpoint"];
    interval: Float = 3.0, env = "AGENT_INTERVAL", flags = ["-i", "--interval"];
    ignore_unsafe_cert: Bool = false, env = "AGENT_IGNORE_UNSAFE_CERT", flags = ["-u", "--ignore-unsafe-cert"];
    max_retries: Int = 3, env = "AGENT_MAX_RETRIES", flags = ["-r", "--max-retries"];
    reconnect_interval: Int = 5, env = "AGENT_RECONNECT_INTERVAL", flags = ["-c", "--reconnect-interval"];
    info_report_interval: Int = 5, env = "AGENT_INFO_REPORT_INTERVAL", flags = ["--info-report-interval"];
    include_nics: Str = "", env = "AGENT_INCLUDE_NICS", flags = ["--include-nics"];
    exclude_nics: Str = "", env = "AGENT_EXCLUDE_NICS", flags = ["--exclude-nics"];
    include_mountpoints: Str = "", env = "AGENT_INCLUDE_MOUNTPOINTS", flags = ["--include-mountpoint"];
    zfs_pools: Str = "", env = "AGENT_ZFS_POOLS", flags = ["--zfs-pools"];
    disk_total: Str = "", env = "AGENT_DISK_TOTAL", flags = ["--disk-total"];
    disable_btrfs_quota: Bool = false, env = "AGENT_DISABLE_BTRFS_QUOTA", flags = ["--disable-btrfs-quota"];
    month_rotate: Int = 0, env = "AGENT_MONTH_ROTATE", flags = ["--month-rotate"];
    memory_include_cache: Bool = false, env = "AGENT_MEMORY_INCLUDE_CACHE", flags = ["--memory-include-cache"];
    cgroup_cpu: Bool = false, env = "AGENT_CGROUP_CPU", flags = ["--cgroup-cpu"];
    memory_report_raw_used: Bool = false, env = "AGENT_MEMORY_REPORT_RAW_USED", flags = ["--memory-exclude-bcf"];
    custom_dns: Str = "", env = "AGENT_CUSTOM_DNS", flags = ["--custom-dns"];
    enable_gpu: Bool = false, env = "AGENT_ENABLE_GPU", flags = ["--gpu"];
    show_warning: Bool = false, env = "AGENT_SHOW_WARNING", flags = ["--show-warning"];
    custom_ipv4: Str = "", env = "AGENT_CUSTOM_IPV4", flags = ["--custom-ipv4"];
    custom_ipv6: Str = "", env = "AGENT_CUSTOM_IPV6", flags = ["--custom-ipv6"];
    get_ip_addr_from_nic: Bool = false, env = "AGENT_GET_IP_ADDR_FROM_NIC", flags = ["--get-ip-addr-from-nic"];
    host_proc: Str = "", env = "HOST_PROC", flags = [];
    config_file: Str = "", env = "AGENT_CONFIG_FILE", flags = ["--config"];
    disable_compression: Bool = false, env = "AGENT_DISABLE_COMPRESSION", flags = ["--disable-compression"];
    prefer_ip_version: Str = "", env = "AGENT_PREFER_IP_VERSION", flags = ["--prefer-ip-version"];
}

/// Hidden flags the Go agent accepts for its notification helper; they are
/// only echoed back in the startup configuration.
static EXTRAS: OnceLock<(String, String)> = OnceLock::new();

pub enum Loaded {
    Run(Config),
    Exit(u8),
}

fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

impl Config {
    /// Sets a field from a command-line value; invalid values are errors.
    fn set_cli(&mut self, key: &str, value: &str) -> Result<(), String> {
        match self.field_mut(key) {
            Some(FieldMut::Str(v)) => *v = value.to_string(),
            Some(FieldMut::Bool(v)) => *v = parse_go_bool(value).ok_or("invalid syntax")?,
            Some(FieldMut::Int(v)) => *v = value.parse().map_err(|_| "invalid syntax")?,
            Some(FieldMut::Float(v)) => *v = value.parse().map_err(|_| "invalid syntax")?,
            None => {}
        }
        Ok(())
    }

    /// Environment values override flags; like the Go agent, a boolean can
    /// only be switched on and unparsable numbers are ignored.
    fn apply_env(&mut self) {
        for field in FIELDS {
            let Ok(value) = std::env::var(field.env) else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            match self.field_mut(field.key) {
                Some(FieldMut::Str(v)) => *v = value,
                Some(FieldMut::Bool(v)) => {
                    if value.eq_ignore_ascii_case("true") || value == "1" {
                        *v = true;
                    }
                }
                Some(FieldMut::Int(v)) => {
                    if let Ok(n) = value.parse() {
                        *v = n;
                    }
                }
                Some(FieldMut::Float(v)) => {
                    if let Ok(n) = value.parse() {
                        *v = n;
                    }
                }
                None => {}
            }
        }
    }

    /// JSON config keys override everything else (keys match case-insensitively
    /// as with Go's encoding/json).
    fn apply_json(&mut self, map: &Map<String, Value>) -> Result<(), String> {
        for (key, value) in map {
            let lower = key.to_ascii_lowercase();
            let Some(field) = self.field_mut(&lower) else {
                continue;
            };
            if value.is_null() {
                continue;
            }
            let ok = match field {
                FieldMut::Str(v) => value.as_str().map(|s| *v = s.to_string()).is_some(),
                FieldMut::Bool(v) => value.as_bool().map(|b| *v = b).is_some(),
                FieldMut::Int(v) => value.as_i64().map(|n| *v = n).is_some(),
                FieldMut::Float(v) => value.as_f64().map(|n| *v = n).is_some(),
            };
            if !ok {
                return Err(format!(
                    "failed to parse config file: wrong type for field {key:?}"
                ));
            }
        }
        Ok(())
    }

    /// The flat effective configuration returned to the panel on request.
    pub fn startup_config(&self) -> Map<String, Value> {
        let mut map = self.to_json();
        let (host, user) = EXTRAS.get().cloned().unwrap_or_default();
        map.insert("warning_panel_host".into(), Value::from(host));
        map.insert("warning_run_as_user".into(), Value::from(user));
        map
    }
}

fn print_help() {
    println!(
        "komari-agent-rs {} - slim Komari agent (metrics and ping only)\n",
        crate::VERSION
    );
    println!("Usage: komari-agent-rs -e <endpoint> -t <token> [flags]\n");
    println!("Flags (same names, environment variables and JSON keys as the Go agent):");
    for field in FIELDS {
        if field.flags.is_empty() {
            continue;
        }
        println!(
            "  {:<34} env {:<30} json {}",
            field.flags.join(", "),
            field.env,
            field.key
        );
    }
    println!("  {:<34} print the version", "-v, --version");
    println!("\nNot supported (accepted and ignored): remote terminal, command execution,");
    println!("file management, --month-rotate, --gpu, --zfs-pools, --disk-total, --custom-dns.");
}

pub fn load(args: &[String]) -> Result<Loaded, String> {
    let mut cfg = Config::default();
    let mut extras = (String::new(), String::new());
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].clone();
        i += 1;
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            continue;
        }
        match arg.as_str() {
            "-autoUpdate" | "--autoUpdate" => {
                log!(
                    "WARNING: The -autoUpdate flag is deprecated. Use --disable-auto-update to configure auto-update behavior."
                );
                continue;
            }
            "-memory-mode-available" | "--memory-mode-available" => {
                log!(
                    "WARNING: The --memory-mode-available flag is deprecated. Use --memory-include-cache."
                );
                continue;
            }
            "-h" | "--help" => {
                print_help();
                return Ok(Loaded::Exit(0));
            }
            "-v" | "--version" => {
                println!(
                    "komari-agent-rs version {} ({})",
                    crate::VERSION,
                    crate::REPO
                );
                return Ok(Loaded::Exit(0));
            }
            _ => {}
        }
        let (name, inline): (String, Option<String>) = if let Some(rest) = arg.strip_prefix("--") {
            match rest.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_string())),
                None => (arg.clone(), None),
            }
        } else {
            let rest = &arg[1..];
            let first = rest.chars().next().unwrap_or('-');
            let tail = &rest[first.len_utf8()..];
            let name = format!("-{first}");
            if tail.is_empty() {
                (name, None)
            } else {
                (
                    name,
                    Some(tail.strip_prefix('=').unwrap_or(tail).to_string()),
                )
            }
        };
        let take_value = |i: &mut usize, inline: Option<String>| -> Result<String, String> {
            if let Some(v) = inline {
                return Ok(v);
            }
            if *i < args.len() {
                *i += 1;
                return Ok(args[*i - 1].clone());
            }
            Err(format!("flag needs an argument: {name}"))
        };
        if name == "--warning-panel-host" {
            extras.0 = take_value(&mut i, inline)?;
            continue;
        }
        if name == "--warning-run-as-user" {
            extras.1 = take_value(&mut i, inline)?;
            continue;
        }
        match FIELDS.iter().find(|f| f.flags.contains(&name.as_str())) {
            Some(field) => {
                let value = if field.kind == Kind::Bool {
                    inline.unwrap_or_else(|| "true".to_string())
                } else {
                    take_value(&mut i, inline)?
                };
                cfg.set_cli(field.key, &value)
                    .map_err(|e| format!("invalid argument {value:?} for {name} flag: {e}"))?;
            }
            None => {
                // Unknown flags are ignored like the Go agent's whitelist; a
                // following non-flag word is taken as their value.
                if inline.is_none() && i < args.len() && !args[i].starts_with('-') {
                    i += 1;
                }
            }
        }
    }
    cfg.apply_env();
    if !cfg.config_file.is_empty() {
        let raw = std::fs::read_to_string(&cfg.config_file)
            .map_err(|e| format!("failed to read config file: {e}"))?;
        let value: Value =
            serde_json::from_str(&raw).map_err(|e| format!("failed to parse config file: {e}"))?;
        let map = value
            .as_object()
            .ok_or("failed to parse config file: not a JSON object")?;
        cfg.apply_json(map)?;
    }
    if !cfg.prefer_ip_version.is_empty()
        && cfg.prefer_ip_version != "4"
        && cfg.prefer_ip_version != "6"
    {
        return Err(format!(
            "invalid --prefer-ip-version value {:?}: expected 4 or 6",
            cfg.prefer_ip_version
        ));
    }
    cfg.endpoint = cfg.endpoint.trim().trim_end_matches('/').to_string();
    let _ = EXTRAS.set(extras);
    Ok(Loaded::Run(cfg))
}

pub fn warn_unsupported(cfg: &Config) {
    let mut ignored = Vec::new();
    if cfg.month_rotate != 0 {
        ignored.push("--month-rotate (the panel's traffic ledger covers monthly totals)");
    }
    if cfg.enable_gpu {
        ignored.push("--gpu");
    }
    if !cfg.zfs_pools.is_empty() {
        ignored.push("--zfs-pools");
    }
    if !cfg.disk_total.is_empty() {
        ignored.push("--disk-total");
    }
    if !cfg.custom_dns.is_empty() {
        ignored.push("--custom-dns (the system resolver is used)");
    }
    if cfg.cgroup_cpu {
        ignored.push("--cgroup-cpu");
    }
    for option in ignored {
        log!("WARNING: {option} is not supported by komari-agent-rs and is ignored");
    }
    log!("Remote control (terminal, commands, files) is not available in komari-agent-rs");
}

/// Makes the configuration available to every thread for the process lifetime.
pub fn freeze(cfg: Config) -> &'static Config {
    Box::leak(Box::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_go_style_flags() {
        let Ok(Loaded::Run(cfg)) = load(&args(&[
            "-e",
            "https://panel.example/",
            "-t",
            "abc",
            "--interval=1.5",
            "--disable-web-ssh",
            "--unknown-flag",
            "value",
            "-r5",
            "--prefer-ip-version",
            "4",
            "--month-rotate",
            "1",
        ])) else {
            panic!("parse failed")
        };
        assert_eq!(cfg.endpoint, "https://panel.example");
        assert_eq!(cfg.token, "abc");
        assert_eq!(cfg.interval, 1.5);
        assert!(cfg.disable_web_ssh);
        assert_eq!(cfg.max_retries, 5);
        assert_eq!(cfg.prefer_ip_version, "4");
        assert_eq!(cfg.month_rotate, 1);
    }

    #[test]
    fn rejects_bad_values() {
        assert!(load(&args(&["--max-retries", "x"])).is_err());
        assert!(load(&args(&["--prefer-ip-version", "5"])).is_err());
    }

    #[test]
    fn json_overrides() {
        let mut cfg = Config::default();
        let v: Value = serde_json::from_str(r#"{"token":"x","Interval":2,"unknown":1}"#).unwrap();
        cfg.apply_json(v.as_object().unwrap()).unwrap();
        assert_eq!(cfg.token, "x");
        assert_eq!(cfg.interval, 2.0);
        let bad: Value = serde_json::from_str(r#"{"max_retries":"3"}"#).unwrap();
        assert!(cfg.apply_json(bad.as_object().unwrap()).is_err());
    }
}
