//! Self-update, ported from the Go agent's update package. A panel that is
//! allowed remote control already controls the agent, so its /download/agent
//! (VERSION-rs and komari-agent-rs-* files) is the preferred source when the
//! endpoint is HTTPS. GitHub releases are used otherwise, and always when
//! remote control is disabled. Scheduled checks stay on the current
//! major.minor line; the panel can switch to any version line.

use crate::config::Config;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
const MAX_ASSET: usize = 64 << 20;

static UPDATE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

fn cmp_pre(a: &[String], b: &[String]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        _ => {}
    }
    for (x, y) in a.iter().zip(b) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(n), Ok(m)) => n.cmp(&m),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            _ => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| cmp_pre(&self.pre, &other.pre))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Tolerant SemVer parsing ("v1.2", "rs-0.2.0", "1.2.3-rc.1+build").
pub fn parse_version(v: &str) -> Option<Version> {
    let v = v.trim();
    let v = v.strip_prefix("rs-").unwrap_or(v);
    let v = v.trim_start_matches(['v', 'V']);
    let v = v.split('+').next()?;
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, p.split('.').map(str::to_string).collect()),
        None => (v, Vec::new()),
    };
    let nums: Vec<u64> = core
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    if nums.is_empty() || nums.len() > 3 {
        return None;
    }
    Some(Version {
        major: nums[0],
        minor: *nums.get(1).unwrap_or(&0),
        patch: *nums.get(2).unwrap_or(&0),
        pre,
    })
}

#[derive(Debug, PartialEq)]
enum Target {
    Latest,
    CurrentLine(Version),
    Major(u64),
    Minor(u64, u64),
    Exact(Version),
}

fn parse_target(input: &str) -> Result<Target, String> {
    let input = input.trim();
    let bare = input.strip_prefix("rs-").unwrap_or(input);
    match bare.to_ascii_lowercase().as_str() {
        "latest" | "*" => return Ok(Target::Latest),
        s if s == "snapshot" || s.starts_with("snapshot-") => {
            return Err(format!(
                "snapshot builds are not published for komari-agent-rs ({input:?})"
            ));
        }
        _ => {}
    }
    let v = bare.trim_start_matches(['v', 'V']);
    let wildcard = v.ends_with(".*");
    let prefix = v.strip_suffix(".*").unwrap_or(v);
    if wildcard || prefix.matches('.').count() == 1 {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() > 2 {
            return Err(format!("invalid version prefix {prefix:?}"));
        }
        let major = parts[0]
            .parse()
            .map_err(|_| format!("invalid major version in {prefix:?}"))?;
        return match parts.get(1) {
            Some(minor) => Ok(Target::Minor(
                major,
                minor
                    .parse()
                    .map_err(|_| format!("invalid minor version in {prefix:?}"))?,
            )),
            None => Ok(Target::Major(major)),
        };
    }
    if !v.contains('.') {
        return Err(format!("invalid update target {input:?}"));
    }
    parse_version(v)
        .map(Target::Exact)
        .ok_or_else(|| format!("invalid update target {input:?}"))
}

impl Target {
    fn matches(&self, v: &Version) -> bool {
        match self {
            Target::Latest => true,
            Target::CurrentLine(c) => c.major == v.major && c.minor == v.minor,
            Target::Major(m) => *m == v.major,
            Target::Minor(m, n) => *m == v.major && *n == v.minor,
            Target::Exact(e) => e.to_string() == v.to_string(),
        }
    }

    fn needs_update(&self, current: Option<&Version>, latest: &Version) -> bool {
        if !self.matches(latest) {
            return false;
        }
        if let Target::Exact(e) = self {
            return current.is_none_or(|c| e.to_string() != c.to_string());
        }
        let Some(current) = current else {
            return true;
        };
        if latest == current {
            return false;
        }
        match self {
            Target::Latest | Target::CurrentLine(_) => latest > current,
            Target::Major(m) => *m != current.major || latest > current,
            Target::Minor(m, n) => {
                !(*m == current.major && *n == current.minor) || latest > current
            }
            Target::Exact(_) => false,
        }
    }
}

struct Asset {
    name: String,
    url: String,
    digest: Option<String>,
}

struct Release {
    tag: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
    from_panel: bool,
}

fn asset_name() -> String {
    format!("komari-agent-rs-linux-{}", crate::metrics::arch())
}

fn get(url: &str, accept: &str, limit: usize) -> Result<Vec<u8>, String> {
    // Always verify certificates here, even with --ignore-unsafe-cert.
    let resp = crate::http::Request::get(url)
        .header("Accept", accept)
        .header("User-Agent", "komari-agent-rs")
        .total(Duration::from_secs(300))
        .send(&crate::netio::Opts::verified(Duration::from_secs(60)))
        .map_err(|e| e.to_string())?;
    if resp.status != 200 {
        return Err(format!("status {}", resp.status));
    }
    resp.into_vec(limit).map_err(|e| e.to_string())
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn panel_base(cfg: &Config) -> Option<String> {
    let endpoint = cfg.endpoint.trim().trim_end_matches('/');
    if cfg.disable_web_ssh || !endpoint.starts_with("https://") {
        return None;
    }
    Some(format!("{endpoint}/download/agent"))
}

/// The single build hosted by the panel, described as a release.
fn panel_release(cfg: &Config) -> Option<Release> {
    let base = panel_base(cfg)?;
    let version =
        String::from_utf8_lossy(&get(&format!("{base}/VERSION-rs"), "text/plain", 128).ok()?)
            .trim()
            .to_string();
    let name = asset_name();
    let sums = get(&format!("{base}/{name}.sha256"), "text/plain", 4096).ok()?;
    let valid_version = !version.is_empty()
        && version.len() <= 64
        && version
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'));
    if !valid_version {
        return None;
    }
    let sum = String::from_utf8_lossy(&sums)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if !is_sha256(&sum) {
        log!(
            "WARNING: panel serves an invalid checksum for {name}; ignoring the panel as update source"
        );
        return None;
    }
    Some(Release {
        tag: version,
        draft: false,
        prerelease: false,
        assets: vec![Asset {
            url: format!("{base}/{name}"),
            name,
            digest: Some(sum),
        }],
        from_panel: true,
    })
}

fn github_releases() -> Result<Vec<Release>, String> {
    let url = format!(
        "https://api.github.com/repos/{}/releases?per_page=100",
        crate::REPO
    );
    let list: Value = serde_json::from_slice(&get(&url, "application/vnd.github+json", 8 << 20)?)
        .map_err(|e| format!("bad release JSON: {e}"))?;
    let list = list.as_array().ok_or("release list is not an array")?;
    Ok(list
        .iter()
        .map(|r| Release {
            tag: r["tag_name"].as_str().unwrap_or("").to_string(),
            draft: r["draft"] == true,
            prerelease: r["prerelease"] == true,
            assets: r["assets"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|x| Asset {
                            name: x["name"].as_str().unwrap_or("").to_string(),
                            url: x["browser_download_url"].as_str().unwrap_or("").to_string(),
                            digest: x["digest"]
                                .as_str()
                                .and_then(|d| d.strip_prefix("sha256:"))
                                .map(|d| d.to_ascii_lowercase()),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            from_panel: false,
        })
        .collect())
}

fn list_releases(cfg: &Config) -> Result<Vec<Release>, String> {
    if let Some(release) = panel_release(cfg) {
        return Ok(vec![release]);
    }
    github_releases().map_err(|e| format!("failed to check for updates: {e}"))
}

fn select<'a>(
    releases: &'a [Release],
    name: &str,
    target: &Target,
) -> Option<(&'a Release, &'a Asset, Version)> {
    let mut best: Option<(&Release, &Asset, Version)> = None;
    for release in releases {
        if release.draft {
            continue;
        }
        let Some(version) = parse_version(&release.tag) else {
            continue;
        };
        if !target.matches(&version) {
            continue;
        }
        if release.prerelease || !version.pre.is_empty() {
            let exact_pre = matches!(target, Target::Exact(e) if !e.pre.is_empty());
            if !exact_pre {
                continue;
            }
        }
        let Some(asset) = release.assets.iter().find(|a| a.name == name) else {
            continue;
        };
        if best.as_ref().is_none_or(|(_, _, b)| version > *b) {
            best = Some((release, asset, version));
        }
    }
    best
}

/// Installs the best release for the target; Ok(true) when a restart is due.
fn check_target(cfg: &Config, target: Target, input: &str) -> Result<bool, String> {
    let _guard = UPDATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let current = parse_version(crate::VERSION);
    let releases = list_releases(cfg)?;
    let name = asset_name();
    let Some((release, asset, version)) = select(&releases, &name, &target) else {
        if let Target::CurrentLine(c) = &target {
            log!(
                "No stable release asset was found for {name} in {}.{}.*.",
                c.major,
                c.minor
            );
            return Ok(false);
        }
        return Err(format!(
            "no stable release matching {input:?} was found for {name}"
        ));
    };
    if !target.needs_update(current.as_ref(), &version) {
        log!("Current stable version is up-to-date: {}", crate::VERSION);
        return Ok(false);
    }
    let expected = match &asset.digest {
        Some(d) => d.clone(),
        None => {
            let sums = release
                .assets
                .iter()
                .find(|a| a.name == format!("{name}.sha256"))
                .ok_or("release publishes no checksum")?;
            String::from_utf8_lossy(&get(&sums.url, "application/octet-stream", 4096)?)
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
        }
    };
    if !is_sha256(&expected) {
        return Err("release publishes an invalid checksum".into());
    }
    let source = if release.from_panel {
        "panel"
    } else {
        "GitHub"
    };
    log!(
        "Updating komari-agent-rs {} -> {} (from {source})",
        crate::VERSION,
        release.tag
    );
    let data = get(&asset.url, "application/octet-stream", MAX_ASSET)?;
    if data.is_empty() {
        return Err("empty agent binary".into());
    }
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

fn restart() -> ! {
    crate::shutdown(42)
}

pub fn run(cfg: &'static Config) {
    std::thread::sleep(Duration::from_secs(30));
    loop {
        log!("Checking update...");
        match parse_version(crate::VERSION) {
            Some(current) => {
                let input = current.to_string();
                match check_target(cfg, Target::CurrentLine(current), &input) {
                    Ok(true) => {
                        log!("komari-agent-rs updated; restarting");
                        restart();
                    }
                    Ok(false) => {}
                    Err(e) => log!("[ERROR] {e}"),
                }
            }
            None => {
                log!(
                    "WARNING: cannot parse current version {:?}; automatic updates are disabled",
                    crate::VERSION
                );
                return;
            }
        }
        std::thread::sleep(CHECK_EVERY);
    }
}

/// Handles agent.switchVersion from the panel.
pub fn switch_version(cfg: &Config, version: &str) {
    if cfg.disable_web_ssh {
        log!("Ignoring v2 switch version request because remote control is disabled");
        return;
    }
    match parse_target(version).and_then(|t| check_target(cfg, t, version)) {
        Ok(true) => {
            log!("Agent version switch to {version:?} installed; restarting");
            restart();
        }
        Ok(false) => log!("Agent version switch to {version:?} completed without restart"),
        Err(e) => log!("Failed to switch agent version to {version:?}: {e}"),
    }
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

    fn v(s: &str) -> Version {
        parse_version(s).unwrap()
    }

    #[test]
    fn versions() {
        assert_eq!(v("v1.2.3").to_string(), "1.2.3");
        assert_eq!(v("rs-0.2.0").to_string(), "0.2.0");
        assert_eq!(v("1.2").to_string(), "1.2.0");
        assert!(v("0.1.0-rc1") < v("0.1.0"));
        assert!(v("0.2.0") > v("0.1.9"));
        assert!(parse_version("snapshot").is_none());
    }

    #[test]
    fn targets() {
        assert_eq!(parse_target("latest"), Ok(Target::Latest));
        assert_eq!(parse_target("rs-0.2.1"), Ok(Target::Exact(v("0.2.1"))));
        assert_eq!(parse_target("0.2.*"), Ok(Target::Minor(0, 2)));
        assert_eq!(parse_target("1.*"), Ok(Target::Major(1)));
        assert_eq!(parse_target("0.3"), Ok(Target::Minor(0, 3)));
        assert!(parse_target("snapshot").is_err());
        assert!(parse_target("7").is_err());
        let line = Target::CurrentLine(v("0.2.0"));
        assert!(line.needs_update(Some(&v("0.2.0")), &v("0.2.1")));
        assert!(!line.matches(&v("0.3.0")));
        assert!(Target::Exact(v("0.1.0")).needs_update(Some(&v("0.2.0")), &v("0.1.0")));
        assert!(!Target::Latest.needs_update(Some(&v("0.2.0")), &v("0.2.0")));
    }
}
