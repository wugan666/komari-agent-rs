//! Self-update from GitHub releases. The panel is deliberately not an update
//! source: this agent grants the panel no code execution, so the panel must
//! not be able to replace the binary either.

use crate::config::Config;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
const MAX_ASSET: u64 = 64 << 20;

pub fn run(_cfg: &'static Config) {
    std::thread::sleep(Duration::from_secs(30));
    loop {
        match check_and_update() {
            Ok(true) => {
                log!("komari-agent-rs updated; restarting");
                std::process::exit(42);
            }
            Ok(false) => {}
            Err(e) => log!("[ERROR] update check failed: {e}"),
        }
        std::thread::sleep(CHECK_EVERY);
    }
}

fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches('v');
    let core = v.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((it.next()??, it.next()??, it.next()??))
}

fn get(url: &str, accept: &str, limit: u64) -> Result<Vec<u8>, String> {
    let mut resp = crate::netio::verified_agent()
        .get(url)
        .header("Accept", accept)
        .header("User-Agent", "komari-agent-rs")
        .call()
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    if status != 200 {
        return Err(format!("{url}: status {status}"));
    }
    resp.body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| e.to_string())
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn check_and_update() -> Result<bool, String> {
    let api = format!(
        "https://api.github.com/repos/{}/releases/latest",
        crate::REPO
    );
    let release: Value =
        serde_json::from_slice(&get(&api, "application/vnd.github+json", 4 << 20)?)
            .map_err(|e| format!("bad release JSON: {e}"))?;
    if release["draft"] == true || release["prerelease"] == true {
        return Ok(false);
    }
    let tag = release["tag_name"].as_str().ok_or("release has no tag")?;
    let latest = parse_version(tag).ok_or_else(|| format!("unrecognised release tag {tag:?}"))?;
    let current = parse_version(crate::VERSION).unwrap_or((0, 0, 0));
    if latest <= current {
        return Ok(false);
    }
    let name = format!("komari-agent-rs-linux-{}", crate::metrics::arch());
    let assets = release["assets"]
        .as_array()
        .ok_or("release has no assets")?;
    let find = |n: &str| assets.iter().find(|a| a["name"] == n);
    let asset = find(&name).ok_or_else(|| format!("release {tag} has no asset {name}"))?;
    let url = asset["browser_download_url"]
        .as_str()
        .ok_or("asset has no download URL")?;
    let expected = match asset["digest"]
        .as_str()
        .and_then(|d| d.strip_prefix("sha256:"))
    {
        Some(d) => d.to_ascii_lowercase(),
        None => {
            let sums = find(&format!("{name}.sha256")).ok_or("release publishes no checksum")?;
            let sums_url = sums["browser_download_url"]
                .as_str()
                .ok_or("checksum has no URL")?;
            let text = String::from_utf8_lossy(&get(sums_url, "application/octet-stream", 4096)?)
                .into_owned();
            text.split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
        }
    };
    if !is_sha256(&expected) {
        return Err("release publishes an invalid checksum".into());
    }
    log!("Updating komari-agent-rs {} -> {tag}", crate::VERSION);
    let data = get(url, "application/octet-stream", MAX_ASSET)?;
    let actual: String = Sha256::digest(&data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual != expected {
        return Err(format!("checksum mismatch for {name}"));
    }
    replace_executable(&data)?;
    Ok(true)
}

fn replace_executable(data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = PathBuf::from(
        exe.to_string_lossy()
            .trim_end_matches(" (deleted)")
            .to_string(),
    );
    let dir = exe.parent().ok_or("executable has no directory")?;
    let tmp = dir.join(format!(".komari-update-{}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &exe)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot replace {}: {e}", exe.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.1.0-rc1"), Some((0, 1, 0)));
        assert_eq!(parse_version("snapshot"), None);
        assert!(parse_version("0.2.0") > parse_version("0.1.9"));
    }
}
