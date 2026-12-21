//! Moves a node token passed on the command line into a root-only config
//! file, rewriting only a service definition that provably runs this binary
//! (same rules as the Go agent's protectServiceSecrets).

use crate::config::Config;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".komari-{}-{}.tmp",
        std::process::id(),
        crate::timefmt::unix_nanos()
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Finds "<ws>(flag)(=|<ws>)value<terminator>" occurrences; returns the byte
/// range from the leading whitespace to the end of the value.
fn find_option(content: &str, flags: &[&str], value: &str) -> Vec<(usize, usize)> {
    let b = content.as_bytes();
    let is_ws = |c: u8| c == b' ' || c == b'\t';
    let mut found = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !is_ws(b[i]) || (i > 0 && is_ws(b[i - 1])) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < b.len() && is_ws(b[j]) {
            j += 1;
        }
        let mut matched = None;
        for flag in flags {
            if !content[j..].starts_with(flag) {
                continue;
            }
            let mut k = j + flag.len();
            if k < b.len() && b[k] == b'=' {
                k += 1;
            } else if k < b.len() && is_ws(b[k]) {
                while k < b.len() && is_ws(b[k]) {
                    k += 1;
                }
            } else {
                continue;
            }
            if !content[k..].starts_with(value) {
                continue;
            }
            let end = k + value.len();
            if end == b.len() || matches!(b[end], b' ' | b'\t' | b'"' | b'\r' | b'\n') {
                matched = Some(end);
                break;
            }
        }
        match matched {
            Some(end) => {
                found.push((i, end));
                i = end;
            }
            None => i = j,
        }
    }
    found
}

fn move_secrets_to_config(
    content: &str,
    secrets: &[(&str, &str)],
    config_path: &str,
) -> Option<String> {
    let mut content = content.to_string();
    let mut replacement = format!(" --config {config_path}");
    for (key, value) in secrets {
        let flags: &[&str] = if *key == "token" {
            &["-t", "--token"]
        } else {
            &["--auto-discovery"]
        };
        let hits = find_option(&content, flags, value);
        if hits.len() != 1 {
            return None;
        }
        let (start, end) = hits[0];
        content = format!("{}{}{}", &content[..start], replacement, &content[end..]);
        replacement.clear();
        if content.contains(value) {
            return None;
        }
    }
    (replacement.is_empty() && content.matches("--config ").count() == 1).then_some(content)
}

/// Returns the systemd unit file or OpenRC script this process runs as.
fn current_service_file() -> Option<(PathBuf, Option<String>)> {
    let ppid = unsafe { libc::getppid() };
    if let Ok(parent) = std::fs::read(format!("/proc/{ppid}/cmdline")) {
        let args: Vec<String> = parent
            .split(|b| *b == 0)
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if args.len() > 1
            && Path::new(&args[0])
                .file_name()
                .map(|n| n == "supervise-daemon")
                .unwrap_or(false)
        {
            let name = &args[1];
            let script = Path::new("/etc/init.d").join(name);
            let head = std::fs::read(&script).ok()?;
            if !name.contains('/') && head.starts_with(b"#!/sbin/openrc-run") {
                return Some((script, Some(name.clone())));
            }
            return None;
        }
    }
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in cgroups.trim().lines() {
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.len() != 3 {
            continue;
        }
        let unit = parts[2].rsplit('/').next().unwrap_or("");
        if unit.ends_with(".service") && !unit.starts_with("user@") {
            return Some((Path::new("/etc/systemd/system").join(unit), None));
        }
    }
    None
}

/// Returns true when the process should exit so the service manager restarts
/// it with the rewritten arguments.
pub fn protect_service_secrets(cfg: &Config) -> bool {
    if unsafe { libc::geteuid() } != 0 || !cfg.config_file.is_empty() {
        return false;
    }
    let args: Vec<String> = std::env::args().collect();
    let mut secrets: Vec<(&str, &str)> = Vec::new();
    if !cfg.token.is_empty() && args.iter().any(|a| a == &cfg.token) {
        secrets.push(("token", &cfg.token));
    }
    if !cfg.auto_discovery_key.is_empty() && args.iter().any(|a| a == &cfg.auto_discovery_key) {
        secrets.push(("auto_discovery_key", &cfg.auto_discovery_key));
    }
    if secrets.is_empty() {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_str = exe.to_string_lossy().into_owned();
    let config_path = exe
        .parent()
        .unwrap_or(Path::new("/"))
        .join("agent-secrets.json");
    let config_str = config_path.to_string_lossy().into_owned();
    if config_str.contains([' ', '\t', '"', '\'', '\\', '$']) {
        return false;
    }
    let Some((service, openrc)) = current_service_file() else {
        return false;
    };
    let Ok(meta) = std::fs::symlink_metadata(&service) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let Ok(original) = std::fs::read_to_string(&service) else {
        return false;
    };
    if !original.contains(&exe_str) {
        return false;
    }
    let Some(rewritten) = move_secrets_to_config(&original, &secrets, &config_str) else {
        return false;
    };
    let mut map = serde_json::Map::new();
    for (key, value) in &secrets {
        map.insert(key.to_string(), serde_json::Value::from(*value));
    }
    let encoded = serde_json::Value::Object(map).to_string();
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o7777;
    if let Err(e) = write_atomic(&config_path, encoded.as_bytes(), 0o600) {
        log!("Could not protect the service token: {e}");
        return false;
    }
    if let Err(e) = write_atomic(&service, rewritten.as_bytes(), mode) {
        log!("Could not protect the service token: {e}");
        return false;
    }
    log!(
        "Moved the node token out of {} into {} (root only); restarting the service.",
        service.display(),
        config_path.display()
    );
    if let Some(name) = openrc {
        let _ = Command::new("setsid")
            .args(["rc-service", &name, "restart"])
            .spawn();
        return false;
    }
    match Command::new("systemctl").arg("daemon-reload").status() {
        Ok(status) if status.success() => true,
        _ => {
            log!("systemctl daemon-reload failed; the new arguments apply after the next reload");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_token() {
        let unit =
            "[Service]\nExecStart=/opt/komari/agent -e https://p -t abc123 --disable-web-ssh\n";
        let out = move_secrets_to_config(
            unit,
            &[("token", "abc123")],
            "/opt/komari/agent-secrets.json",
        )
        .unwrap();
        assert_eq!(
            out,
            "[Service]\nExecStart=/opt/komari/agent -e https://p --config /opt/komari/agent-secrets.json --disable-web-ssh\n"
        );
        let unit = "ExecStart=/opt/komari/agent --token=abc123\n";
        let out = move_secrets_to_config(unit, &[("token", "abc123")], "/x.json").unwrap();
        assert_eq!(out, "ExecStart=/opt/komari/agent --config /x.json\n");
    }

    #[test]
    fn refuses_ambiguous() {
        let unit = "ExecStart=/a -t abc123 -t abc123\n";
        assert!(move_secrets_to_config(unit, &[("token", "abc123")], "/x.json").is_none());
        let unit = "ExecStart=/a -t abc123\nEnvironment=X=abc123\n";
        assert!(move_secrets_to_config(unit, &[("token", "abc123")], "/x.json").is_none());
    }
}
