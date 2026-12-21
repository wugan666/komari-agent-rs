//! Linux disk accounting extras ported from the Go agent
//! (monitoring/unit/disk_btrfs_linux.go, disk_zfs.go, disk_quota*.go):
//! btrfs qgroup quotas, ZFS pool capacity via `zpool list` and the
//! `--disk-total` quota mode that scans used bytes in the background.

use std::collections::HashSet;
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, Once};
use std::thread;
use std::time::{Duration, Instant};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// strconv.ParseUint(s, 10, 64): unlike str::parse, a leading '+' is invalid.
fn parse_dec(s: &str) -> Option<u64> {
    if s.starts_with('+') {
        None
    } else {
        s.parse().ok()
    }
}

// ---------------------------------------------------------------- btrfs

// Container/tenant quotas on btrfs live on the subvolume's qgroup, which statfs
// does not see. Newer kernels expose every qgroup in sysfs as
// /sys/fs/btrfs/<fsid>/qgroups/<level>_<id>/{referenced,exclusive,max_*,limit_flags}
// and the subvolume id is in /proc/self/mountinfo, so no privileges are needed.

const BTRFS_MOUNTINFO: &str = "/proc/self/mountinfo";
const BTRFS_SYSFS_ROOT: &str = "/sys/fs/btrfs";
const QGROUP_LIMIT_MAX_RFER: u64 = 1 << 0;
const QGROUP_LIMIT_MAX_EXCL: u64 = 1 << 1;

/// (limit, used) bytes of the qgroup limit on the btrfs subvolume mounted at
/// `mountpoint`; None when it is not btrfs, nothing is limited or anything
/// is unclear, so the caller keeps the statfs figures.
pub fn btrfs_quota_for(mountpoint: &str, disable_btrfs_quota: bool) -> Option<(u64, u64)> {
    if disable_btrfs_quota {
        return None;
    }
    btrfs_quota_in(
        Path::new(BTRFS_MOUNTINFO),
        Path::new(BTRFS_SYSFS_ROOT),
        mountpoint,
    )
}

fn btrfs_quota_in(mountinfo: &Path, sysfs: &Path, mountpoint: &str) -> Option<(u64, u64)> {
    let dir = btrfs_qgroup_dir(sysfs, &btrfs_subvol_id(mountinfo, mountpoint)?)?;
    let read = |name: &str| btrfs_read_uint(&dir.join(name));
    let flags = read("limit_flags")?;
    let (limit, used) = if flags & QGROUP_LIMIT_MAX_RFER != 0 {
        (read("max_referenced")?, read("referenced")?)
    } else if flags & QGROUP_LIMIT_MAX_EXCL != 0 {
        (read("max_exclusive")?, read("exclusive")?)
    } else {
        return None;
    };
    (limit != 0).then_some((limit, used))
}

/// subvolid= of the btrfs mount at `mountpoint`; the last (topmost) one wins.
fn btrfs_subvol_id(mountinfo: &Path, mountpoint: &str) -> Option<String> {
    let text = fs::read(mountinfo).ok()?;
    let want = clean_path(mountpoint);
    let mut id = None;
    // ... <mountpoint> <opts> [optional...] - <fstype> <source> <super options>
    for line in String::from_utf8_lossy(&text).lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre: Vec<&str> = pre.split_whitespace().collect();
        let post: Vec<&str> = post.split_whitespace().collect();
        if pre.len() < 5 || post.len() < 3 || post[0] != "btrfs" {
            continue;
        }
        if clean_path(&unescape_mountinfo(pre[4])) != want {
            continue;
        }
        for opt in post[2].split(',') {
            if let Some(v) = opt.strip_prefix("subvolid=")
                && !v.is_empty()
            {
                id = Some(v.to_string());
            }
        }
    }
    id
}

/// The only <sysfs>/*/qgroups/0_<id>; none or several (same id on different
/// filesystems) is ambiguous.
fn btrfs_qgroup_dir(sysfs: &Path, subvol_id: &str) -> Option<PathBuf> {
    parse_dec(subvol_id)?;
    let name = format!("0_{subvol_id}");
    let mut found = fs::read_dir(sysfs)
        .ok()?
        .flatten()
        .map(|e| e.path().join("qgroups").join(&name))
        .filter(|p| fs::symlink_metadata(p).is_ok());
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn btrfs_read_uint(path: &Path) -> Option<u64> {
    parse_uint_base0(fs::read_to_string(path).ok()?.trim())
}

/// strconv.ParseUint(s, 0, 64): 0x/0o/0b prefixes, a leading 0 means octal.
fn parse_uint_base0(s: &str) -> Option<u64> {
    let lower = s.to_ascii_lowercase();
    let (digits, radix) = match lower.as_bytes() {
        [b'0', b'x', ..] => (&lower[2..], 16),
        [b'0', b'o', ..] => (&lower[2..], 8),
        [b'0', b'b', ..] => (&lower[2..], 2),
        [b'0', _, ..] => (&lower[1..], 8),
        _ => (&lower[..], 10),
    };
    if digits.starts_with('+') {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

/// Undoes mountinfo's octal escapes (\040 space, \011 tab, \012 newline, \134 backslash).
fn unescape_mountinfo(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            let oct = &b[i + 1..i + 4];
            if oct.iter().all(|c| (b'0'..=b'7').contains(c)) {
                let n = oct.iter().fold(0u16, |a, c| a * 8 + u16::from(c - b'0'));
                if let Ok(n) = u8::try_from(n) {
                    out.push(n);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Go's filepath.Clean.
fn clean_path(p: &str) -> String {
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." if parts.last().is_some_and(|l| *l != "..") => {
                parts.pop();
            }
            ".." if rooted => {}
            s => parts.push(s),
        }
    }
    let joined = parts.join("/");
    if rooted {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

/// Go QuotaOrStatfs: the quota only applies when it is positive and smaller
/// than the filesystem, so detection never reports more than really exists.
pub fn quota_or_statfs(total: u64, used: u64, limit: u64, qused: u64) -> (u64, u64) {
    if limit > 0 && limit < total {
        (limit, qused)
    } else {
        (total, used)
    }
}

// ---------------------------------------------------------------- zfs

const ZPOOL_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
// systemd services (Proxmox VE, Debian) often run with a minimal PATH.
const ZPOOL_CANDIDATES: [&str; 4] = [
    "/sbin/zpool",
    "/usr/sbin/zpool",
    "/usr/local/sbin/zpool",
    "/usr/bin/zpool",
];

static LAST_ZFS_WARN: Mutex<String> = Mutex::new(String::new());

/// One line of `zpool list -Hp -o name,size,alloc,free`.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct ZfsPoolStat {
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
}

#[derive(Debug)]
pub enum ZpoolError {
    /// No zpool binary (Go exec.ErrNotFound); list-disk stays quiet about it.
    NotFound,
    Failed(String),
}

impl fmt::Display for ZpoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZpoolError::NotFound => f.write_str("executable file not found in $PATH"),
            ZpoolError::Failed(msg) => f.write_str(msg),
        }
    }
}

/// Go parseZfsPoolsFlag: names split on ',' or ';', deduplicated in order;
/// "*" anywhere selects every pool.
fn parse_zfs_pools_flag(raw: &str) -> (Vec<String>, bool) {
    let mut pools: Vec<String> = Vec::new();
    for name in raw
        .split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if name == "*" {
            return (Vec::new(), true);
        }
        if !pools.iter().any(|p| p == name) {
            pools.push(name.to_string());
        }
    }
    (pools, false)
}

pub fn has_zfs_pools_config(raw: &str) -> bool {
    let (pools, wildcard) = parse_zfs_pools_flag(raw);
    wildcard || !pools.is_empty()
}

fn parse_zpool_list_output(output: &str) -> Vec<ZfsPoolStat> {
    let mut stats: Vec<ZfsPoolStat> = Vec::new();
    for line in output.split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || stats.iter().any(|s| s.name == f[0]) {
            continue;
        }
        let (Some(size), Some(alloc)) = (parse_dec(f[1]), parse_dec(f[2])) else {
            continue;
        };
        let free = f
            .get(3)
            .and_then(|v| parse_dec(v))
            .unwrap_or(size.saturating_sub(alloc));
        stats.push(ZfsPoolStat {
            name: f[0].to_string(),
            size,
            alloc,
            free,
        });
    }
    stats
}

/// Go ZfsPoolList: the pools `zpool list` reports, with a 5 s timeout.
pub fn zfs_pool_list() -> Result<Vec<ZfsPoolStat>, ZpoolError> {
    let bin = resolve_zpool_binary().ok_or(ZpoolError::NotFound)?;
    run_zpool_list(&bin)
        .map(|out| parse_zpool_list_output(&out))
        .map_err(ZpoolError::Failed)
}

fn run_zpool_list(bin: &Path) -> Result<String, String> {
    let mut child = Command::new(bin)
        .args(["list", "-Hp", "-o", "name,size,alloc,free"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("fork/exec {}: {e}", bin.display()))?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = Instant::now() + ZPOOL_COMMAND_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                break child.wait();
            }
            Err(e) => break Err(e),
        }
    }
    .map_err(|e| e.to_string())?;
    let join =
        |h: Option<thread::JoinHandle<Vec<u8>>>| h.and_then(|h| h.join().ok()).unwrap_or_default();
    let (stdout, stderr) = (join(stdout), join(stderr));
    if status.success() {
        return Ok(String::from_utf8_lossy(&stdout).into_owned());
    }
    let reason = match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit status {code}"),
        (_, Some(libc::SIGKILL)) => "signal: killed".to_string(),
        _ => status.to_string(),
    };
    let msg = String::from_utf8_lossy(&stderr).trim().to_string();
    Err(if msg.is_empty() {
        reason
    } else {
        format!("zpool list failed ({msg}): {reason}")
    })
}

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Option<thread::JoinHandle<Vec<u8>>> {
    let mut pipe = pipe?;
    thread::Builder::new()
        .stack_size(64 << 10)
        .spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
        .ok()
}

fn resolve_zpool_binary() -> Option<PathBuf> {
    look_path("zpool").or_else(|| {
        ZPOOL_CANDIDATES.iter().map(PathBuf::from).find(|p| {
            fs::metadata(p).is_ok_and(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

/// Go exec.LookPath: the first executable match in $PATH; a match relative to
/// the working directory is an error (exec.ErrDot).
fn look_path(file: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(&std::env::var_os("PATH")?) {
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        let candidate = dir.join(file);
        if is_executable(&candidate) {
            return candidate.is_absolute().then_some(candidate);
        }
    }
    None
}

/// Go's findExecutable: eaccess(X_OK), falling back to the mode bits where
/// that is unavailable or blocked (ENOSYS, EPERM under seccomp).
fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if meta.is_dir() {
        return false;
    }
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: c is a valid NUL-terminated path.
    if unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::X_OK, libc::AT_EACCESS) } == 0 {
        return true;
    }
    let errno = std::io::Error::last_os_error().raw_os_error();
    matches!(errno, Some(libc::ENOSYS | libc::EPERM)) && meta.permissions().mode() & 0o111 != 0
}

fn select_zfs_pools<'a>(raw: &str, all: &'a [ZfsPoolStat]) -> (Vec<&'a ZfsPoolStat>, Vec<String>) {
    let (requested, wildcard) = parse_zfs_pools_flag(raw);
    let mut matched: Vec<&ZfsPoolStat> = Vec::new();
    if wildcard {
        for stat in all {
            if !matched.iter().any(|m| m.name == stat.name) {
                matched.push(stat);
            }
        }
        return (matched, Vec::new());
    }
    let mut missing = Vec::new();
    for name in requested {
        match all.iter().find(|s| s.name == name) {
            Some(stat) => matched.push(stat),
            None => missing.push(name),
        }
    }
    (matched, missing)
}

/// Go zfsPoolDiskUsage: (total, used, warning) summed over the selected pools;
/// the warning is empty when every requested pool was found.
pub fn zfs_pool_disk_usage(raw: &str) -> Result<(u64, u64, String), String> {
    let pools = zfs_pool_list().map_err(|e| e.to_string())?;
    Ok(zfs_usage_of(raw, &pools))
}

fn zfs_usage_of(raw: &str, pools: &[ZfsPoolStat]) -> (u64, u64, String) {
    let (matched, missing) = select_zfs_pools(raw, pools);
    let (total, used) = matched
        .iter()
        .fold((0, 0), |(t, u), p| (t + p.size, u + p.alloc));
    let warning = if !missing.is_empty() {
        format!(
            "ZFS pool(s) not found or unavailable: {}",
            missing.join(", ")
        )
    } else if parse_zfs_pools_flag(raw).1 && matched.is_empty() {
        "no active ZFS pools found".to_string()
    } else {
        String::new()
    };
    (total, used, warning)
}

/// The ZFS half of Go's DiskList: "<pool> (zfs pool)" per selected pool,
/// logging (every time, like Go) the requested pools that are missing.
pub fn zfs_disk_list(raw: &str) -> Result<Vec<String>, String> {
    let pools = zfs_pool_list().map_err(|e| e.to_string())?;
    Ok(zfs_disk_entries(raw, &pools))
}

fn zfs_disk_entries(raw: &str, pools: &[ZfsPoolStat]) -> Vec<String> {
    let (matched, missing) = select_zfs_pools(raw, pools);
    if !missing.is_empty() {
        log!(
            "WARNING: ZFS pool(s) not found or unavailable: {}",
            missing.join(", ")
        );
    }
    matched
        .iter()
        .map(|p| format!("{} (zfs pool)", p.name))
        .collect()
}

/// Logs a ZFS warning unless it repeats the previous one.
pub fn log_zfs_warning(msg: &str) {
    if msg.is_empty() {
        return;
    }
    let mut last = lock(&LAST_ZFS_WARN);
    if *last == msg {
        return;
    }
    *last = msg.to_string();
    drop(last);
    log!("WARNING: {msg}");
}

pub fn clear_zfs_warning() {
    lock(&LAST_ZFS_WARN).clear();
}

// ---------------------------------------------------------------- --disk-total

/// Scanning is far more expensive than statfs; the report loop reuses results this long.
const DISK_SCAN_TTL: Duration = Duration::from_secs(5 * 60);
/// A scan running longer is abandoned and statfs's used space is kept.
const DISK_SCAN_BUDGET: Duration = Duration::from_secs(2 * 60);

struct ScanCache {
    key: String,
    used: Option<u64>,
    updated: Option<Instant>,
    refreshing: bool,
}

static SCAN_CACHE: Mutex<ScanCache> = Mutex::new(ScanCache {
    key: String::new(),
    used: None,
    updated: None,
    refreshing: false,
});
static DISK_TOTAL_WARN: Once = Once::new();
static DISK_SCAN_WARN: Once = Once::new();

/// Go ParseDiskSize: "1G", "512M", "1.5GiB", "1073741824"; K/M/G/T/P are
/// 1024-based and may carry i / iB / B, no suffix means bytes.
fn parse_disk_size(s: &str) -> Result<u64, String> {
    let raw = s.trim();
    if raw.is_empty() {
        return Err("empty size".to_string());
    }
    let lower = raw.to_lowercase();
    let v = lower.strip_suffix('b').unwrap_or(&lower);
    let mut v = v.strip_suffix('i').unwrap_or(v);
    let mult: u64 = match v.as_bytes().last() {
        Some(b'k') => 1 << 10,
        Some(b'm') => 1 << 20,
        Some(b'g') => 1 << 30,
        Some(b't') => 1 << 40,
        Some(b'p') => 1 << 50,
        _ => 1,
    };
    if mult != 1 {
        v = &v[..v.len() - 1];
    }
    let num = v
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
        .ok_or_else(|| format!("invalid size {raw:?}"))?;
    if num <= 0.0 {
        return Err(format!("size must be positive: {raw:?}"));
    }
    let bytes = num * mult as f64;
    if bytes >= u64::MAX as f64 {
        return Err(format!("size too large: {raw:?}"));
    }
    Ok(bytes as u64)
}

/// Go applyDiskTotal: with --disk-total the total is the given size and the
/// used space is a (cached, background) scan of the monitored mountpoints,
/// because statfs reports the whole pool on btrfs quotas and some container
/// storage. `mounts` is Go's DiskMountpoints(), evaluated only for a valid
/// size; an empty list (or an error) keeps the statfs figures unchanged.
pub fn apply_disk_total(
    total: u64,
    used: u64,
    raw: &str,
    mounts: impl FnOnce() -> Vec<String>,
) -> (u64, u64) {
    let quota = match parse_disk_size(raw) {
        Ok(quota) => quota,
        Err(err) => {
            DISK_TOTAL_WARN.call_once(|| log!("Ignoring --disk-total: {err}"));
            return (total, used);
        }
    };
    let mounts = mounts();
    if mounts.is_empty() {
        return (total, used);
    }
    // Until a scan has finished, keep statfs's used space (capped at the quota).
    let used = scan_used_cached(mounts).unwrap_or(used);
    (quota, used.min(quota))
}

/// The cached scan result; scans always run in the background so callers never
/// block. Stale results are refreshed after DISK_SCAN_TTL while still served.
fn scan_used_cached(mounts: Vec<String>) -> Option<u64> {
    let key = mounts.join("\0");
    let mut cache = lock(&SCAN_CACHE);
    let mut used = None;
    if cache.key == key
        && let Some(updated) = cache.updated
    {
        used = cache.used;
        if updated.elapsed() < DISK_SCAN_TTL {
            return used;
        }
    }
    if !cache.refreshing {
        cache.refreshing = true;
        let spawned = thread::Builder::new().name("disk-scan".into()).spawn(move || {
            let scanned = scan_used(&mounts, Instant::now() + DISK_SCAN_BUDGET);
            if scanned.is_none() {
                DISK_SCAN_WARN.call_once(|| {
                    log!(
                        "Disk usage scan did not finish within {}s (or nothing could be scanned); falling back to statfs used space. Use --include-mountpoint to restrict the scan to a smaller mount point.",
                        DISK_SCAN_BUDGET.as_secs()
                    )
                });
            }
            *lock(&SCAN_CACHE) =
                ScanCache { key, used: scanned, updated: Some(Instant::now()), refreshing: false };
        });
        if spawned.is_err() {
            cache.refreshing = false;
        }
    }
    used
}

/// Go WaitForDiskScan: waits for the first background scan result (for
/// one-shot commands such as list-disk); false if none arrived in time.
pub fn wait_for_disk_scan(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if lock(&SCAN_CACHE).updated.is_some() {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Bytes allocated to files under the mountpoints, like `du -x`: st_blocks*512,
/// hard links once, never crossing filesystems or following symlinks. None
/// past the deadline or when no mountpoint could be scanned.
fn scan_used(mountpoints: &[String], deadline: Instant) -> Option<u64> {
    let mut total = 0u64;
    let mut scanned = false;
    let mut seen = HashSet::new();
    for root in mountpoints {
        let Ok(meta) = fs::symlink_metadata(root) else {
            continue;
        };
        let root_dev = meta.dev();
        scanned = true;
        let mut stack = vec![(PathBuf::from(root), meta.is_dir(), Some(meta))];
        while let Some((path, is_dir, meta)) = stack.pop() {
            if Instant::now() > deadline {
                return None;
            }
            if let Some(st) = meta.or_else(|| fs::symlink_metadata(&path).ok()) {
                if st.dev() != root_dev {
                    continue;
                }
                if st.nlink() > 1 && !is_dir && !seen.insert((st.dev(), st.ino())) {
                    continue;
                }
                total += st.blocks() * 512;
            }
            if !is_dir {
                continue;
            }
            // An unreadable directory (permissions, ...) is skipped.
            let Ok(entries) = fs::read_dir(&path).and_then(|rd| rd.collect::<Result<Vec<_>, _>>())
            else {
                if Instant::now() > deadline {
                    return None;
                }
                continue;
            };
            for entry in entries {
                let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
                stack.push((entry.path(), is_dir, None));
            }
        }
    }
    scanned.then_some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("disk-extra-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // ------------------------------------------------------------ btrfs

    /// A fake mountinfo and /sys/fs/btrfs inside a temporary directory.
    struct FakeBtrfs {
        dir: TempDir,
        lines: Vec<&'static str>,
    }

    impl FakeBtrfs {
        fn new() -> Self {
            FakeBtrfs {
                dir: TempDir::new(),
                lines: Vec::new(),
            }
        }

        fn mount(&mut self, line: &'static str) {
            self.lines.push(line);
        }

        fn qgroup(&self, fsid: &str, id: &str, files: &[(&str, &str)]) {
            let dir = self
                .dir
                .0
                .join("sys-fs-btrfs")
                .join(fsid)
                .join("qgroups")
                .join(format!("0_{id}"));
            fs::create_dir_all(&dir).unwrap();
            for (name, val) in files {
                fs::write(dir.join(name), format!("{val}\n")).unwrap();
            }
        }

        fn quota(&self, mountpoint: &str) -> Option<(u64, u64)> {
            let mountinfo = self.dir.0.join("mountinfo");
            fs::write(
                &mountinfo,
                self.lines
                    .iter()
                    .map(|l| format!("{l}\n"))
                    .collect::<String>(),
            )
            .unwrap();
            btrfs_quota_in(&mountinfo, &self.dir.0.join("sys-fs-btrfs"), mountpoint)
        }
    }

    // Modelled on an unprivileged LXC container (btrfs subvolume + qgroup quota); all values are examples.
    const EXAMPLE_CONTAINER_ROOT: &str = "100 50 0:60 /containers/EXAMPLE/rootfs / rw,relatime,idmapped shared:11 master:12 - btrfs /dev/loop0 rw,discard=async,space_cache=v2,user_subvol_rm_allowed,subvolid=1234,subvol=/containers/EXAMPLE";
    const LIMITED: &[(&str, &str)] = &[
        ("referenced", "5"),
        ("max_referenced", "100"),
        ("limit_flags", "1"),
    ];

    #[test]
    fn btrfs_quota_container_layout() {
        let mut f = FakeBtrfs::new();
        f.mount(EXAMPLE_CONTAINER_ROOT);
        f.mount("101 100 0:61 / /dev rw,nosuid - tmpfs tmpfs rw,size=492k");
        let fsid = "00000000-0000-4000-8000-000000000001";
        f.qgroup(
            fsid,
            "1234",
            &[
                ("referenced", "70000000"),
                ("exclusive", "40000000"),
                ("max_referenced", "1000000000"),
                ("max_exclusive", "0"),
                ("limit_flags", "1"),
            ],
        );
        f.qgroup(
            fsid,
            "300",
            &[
                ("referenced", "1"),
                ("max_referenced", "0"),
                ("limit_flags", "0"),
            ],
        );
        assert_eq!(f.quota("/"), Some((1_000_000_000, 70_000_000)));
    }

    #[test]
    fn btrfs_quota_no_limit() {
        let mut f = FakeBtrfs::new();
        f.mount(EXAMPLE_CONTAINER_ROOT);
        f.qgroup(
            "fs1",
            "1234",
            &[
                ("referenced", "10"),
                ("max_referenced", "0"),
                ("limit_flags", "0"),
            ],
        );
        assert_eq!(f.quota("/"), None, "limit_flags=0 means no limit");
    }

    #[test]
    fn btrfs_quota_exclusive_only() {
        let mut f = FakeBtrfs::new();
        f.mount(EXAMPLE_CONTAINER_ROOT);
        f.qgroup(
            "fs1",
            "1234",
            &[
                ("referenced", "900"),
                ("exclusive", "300"),
                ("max_referenced", "0"),
                ("max_exclusive", "2000"),
                ("limit_flags", "2"),
            ],
        );
        assert_eq!(f.quota("/"), Some((2000, 300)));
    }

    #[test]
    fn btrfs_quota_hex_limit_flags() {
        let mut f = FakeBtrfs::new();
        f.mount(EXAMPLE_CONTAINER_ROOT);
        f.qgroup(
            "fs1",
            "1234",
            &[
                ("referenced", "5"),
                ("max_referenced", "100"),
                ("limit_flags", "0x1"),
            ],
        );
        assert_eq!(f.quota("/"), Some((100, 5)));
    }

    #[test]
    fn btrfs_quota_ambiguous_subvol_id() {
        let mut f = FakeBtrfs::new();
        f.mount(EXAMPLE_CONTAINER_ROOT);
        f.qgroup("fs-a", "1234", LIMITED);
        f.qgroup("fs-b", "1234", LIMITED);
        assert_eq!(
            f.quota("/"),
            None,
            "same subvolid on two filesystems must not guess"
        );
    }

    #[test]
    fn btrfs_quota_not_btrfs_or_missing() {
        let mut f = FakeBtrfs::new();
        f.mount("30 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,subvolid=1234");
        f.qgroup("fs1", "1234", LIMITED);
        assert_eq!(f.quota("/"), None, "ext4 mount must not use btrfs quota");
        assert_eq!(f.quota("/nonexistent"), None);
    }

    #[test]
    fn btrfs_quota_disabled_by_flag() {
        assert_eq!(btrfs_quota_for("/", true), None);
    }

    #[test]
    fn btrfs_quota_mountpoint_with_escaped_space() {
        let mut f = FakeBtrfs::new();
        f.mount(r"40 1 0:70 / /mnt/my\040disk rw,relatime - btrfs /dev/sdb rw,subvolid=300,subvol=/data");
        f.qgroup(
            "fs1",
            "300",
            &[
                ("referenced", "7"),
                ("max_referenced", "70"),
                ("limit_flags", "1"),
            ],
        );
        assert_eq!(f.quota("/mnt/my disk"), Some((70, 7)));
        assert_eq!(f.quota("/mnt/my disk/"), Some((70, 7)));
    }

    #[test]
    fn unescape() {
        for (input, want) in [
            (r"/a\040b", "/a b"),
            ("/plain", "/plain"),
            (r"/x\134y", r"/x\y"),
            (r"/bad\04", r"/bad\04"),
        ] {
            assert_eq!(unescape_mountinfo(input), want);
        }
    }

    #[test]
    fn clean() {
        for (input, want) in [
            ("/", "/"),
            ("", "."),
            ("/a//b/./c/", "/a/b/c"),
            ("/../a/..", "/"),
            ("a/../../b", "../b"),
        ] {
            assert_eq!(clean_path(input), want);
        }
    }

    #[test]
    fn quota_or_statfs_cases() {
        const TB: u64 = 1 << 40;
        let cases = [
            (
                "quota smaller than pool is used",
                149 << 30,
                9 << 30,
                1_024_000_000,
                75_722_752,
                (1_024_000_000, 75_722_752),
            ),
            (
                "quota equal to capacity is ignored",
                TB,
                10,
                TB,
                5,
                (TB, 10),
            ),
            (
                "quota larger than capacity is ignored",
                TB,
                10,
                2 * TB,
                5,
                (TB, 10),
            ),
            ("zero quota is ignored", TB, 10, 0, 5, (TB, 10)),
        ];
        for (name, total, used, limit, qused, want) in cases {
            assert_eq!(quota_or_statfs(total, used, limit, qused), want, "{name}");
        }
    }

    // ------------------------------------------------------------ zfs

    #[test]
    fn parse_zfs_pools() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let cases = [
            ("", s(&[]), false),
            (" , ; \t ", s(&[]), false),
            (" rpool ", s(&["rpool"]), false),
            ("rpool, tank", s(&["rpool", "tank"]), false),
            ("rpool; tank", s(&["rpool", "tank"]), false),
            (
                "rpool, tank;rpool ; nvme-pool , tank",
                s(&["rpool", "tank", "nvme-pool"]),
                false,
            ),
            ("*", s(&[]), true),
            ("rpool, * ", s(&[]), true),
        ];
        for (raw, pools, wildcard) in cases {
            assert_eq!(parse_zfs_pools_flag(raw), (pools, wildcard), "{raw:?}");
            assert_eq!(
                has_zfs_pools_config(raw),
                raw.contains(|c: char| c.is_alphanumeric() || c == '*')
            );
        }
    }

    #[test]
    fn parse_zpool_list() {
        let raw = "\nrpool\t3994319585280\t490592624640\t3503726960640\r\nfaulted\t-\t-\t-\ntank 1000000000000 250000000000\nmalformed line\nrpool\t999\t999\t0\nbadnum\t1000\tnotanumber\t0\n";
        let want = vec![
            ZfsPoolStat {
                name: "rpool".into(),
                size: 3994319585280,
                alloc: 490592624640,
                free: 3503726960640,
            },
            ZfsPoolStat {
                name: "tank".into(),
                size: 1000000000000,
                alloc: 250000000000,
                free: 750000000000,
            },
        ];
        assert_eq!(parse_zpool_list_output(raw), want);
    }

    #[test]
    fn zfs_pool_mode() {
        const RPOOL: (u64, u64) = (3994319585280, 490592624640);
        const TANK: (u64, u64) = (2000000000000, 500000000000);
        let sample = "rpool\t3994319585280\t490592624640\t3503726960640\ntank\t2000000000000\t500000000000\t1500000000000\n";
        let pools = parse_zpool_list_output(sample);
        let usage = |raw: &str| zfs_usage_of(raw, &pools);
        let both = (RPOOL.0 + TANK.0, RPOOL.1 + TANK.1, String::new());
        assert_eq!(
            usage("rpool"),
            (RPOOL.0, RPOOL.1, String::new()),
            "single pool"
        );
        assert_eq!(
            usage("rpool,rpool;rpool"),
            (RPOOL.0, RPOOL.1, String::new()),
            "duplicate counted once"
        );
        assert_eq!(usage("rpool,tank"), both, "multiple pools");
        let broken = parse_zpool_list_output(&format!("{sample}broken\t-\t-\t-\n"));
        assert_eq!(
            zfs_usage_of("*", &broken),
            both,
            "wildcard sums healthy pools"
        );
        let missing = "ZFS pool(s) not found or unavailable: nonexistent".to_string();
        assert_eq!(
            usage("nonexistent"),
            (0, 0, missing.clone()),
            "missing pool"
        );
        assert_eq!(
            usage("rpool,nonexistent"),
            (RPOOL.0, RPOOL.1, missing),
            "partial match"
        );
        assert_eq!(
            zfs_usage_of("*", &[]),
            (0, 0, "no active ZFS pools found".to_string())
        );
    }

    #[test]
    fn zfs_disk_list_mode() {
        let pools = parse_zpool_list_output("rpool\t1000\t200\t800\ntank\t2000\t500\t1500\n");
        assert_eq!(zfs_disk_entries("rpool", &pools), ["rpool (zfs pool)"]);
        assert_eq!(
            zfs_disk_entries("rpool;tank", &pools),
            ["rpool (zfs pool)", "tank (zfs pool)"]
        );
        assert_eq!(
            zfs_disk_entries("*", &pools),
            ["rpool (zfs pool)", "tank (zfs pool)"]
        );
    }

    #[test]
    fn uint_parsing() {
        assert_eq!(parse_dec("+5"), None);
        assert_eq!(parse_dec("42"), Some(42));
        for (input, want) in [
            ("0x1F", Some(31)),
            ("010", Some(8)),
            ("0", Some(0)),
            ("0b11", Some(3)),
            ("08", None),
            ("0x", None),
            ("+1", None),
            ("-1", None),
        ] {
            assert_eq!(parse_uint_base0(input), want, "{input}");
        }
    }

    // ------------------------------------------------------------ --disk-total

    #[test]
    fn parse_disk_sizes() {
        let cases: [(&str, Option<u64>); 16] = [
            ("1G", Some(1 << 30)),
            ("1g", Some(1 << 30)),
            ("1GiB", Some(1 << 30)),
            ("1GB", Some(1 << 30)),
            ("512M", Some(512 << 20)),
            ("1.5G", Some(3 << 29)),
            ("2T", Some(2 << 40)),
            ("100K", Some(100 << 10)),
            ("1073741824", Some(1 << 30)),
            (" 1 G ", Some(1 << 30)),
            ("", None),
            ("abc", None),
            ("0", None),
            ("-1G", None),
            ("1X", None),
            ("99999999P", None),
        ];
        for (input, want) in cases {
            assert_eq!(parse_disk_size(input).ok(), want, "{input:?}");
        }
    }

    fn write_file(path: &Path, size: usize) {
        fs::write(path, vec![0u8; size]).unwrap();
    }

    fn in_a_minute() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    #[test]
    fn scan_used_counts_files_once() {
        let dir = TempDir::new();
        let root = dir.0.to_string_lossy().into_owned();
        write_file(&dir.0.join("a.bin"), 64 << 10);
        fs::create_dir(dir.0.join("sub")).unwrap();
        write_file(&dir.0.join("sub").join("b.bin"), 128 << 10);

        let used = scan_used(std::slice::from_ref(&root), in_a_minute()).expect("nothing scanned");
        assert!(used >= (64 << 10) + (128 << 10), "used = {used}");
        assert!(used <= 4 << 20, "used = {used}, unexpectedly large");

        // Hard links count once.
        fs::hard_link(dir.0.join("a.bin"), dir.0.join("a.link")).unwrap();
        let after = scan_used(std::slice::from_ref(&root), in_a_minute()).unwrap();
        assert!(
            after <= used + (32 << 10),
            "hard link counted twice: {used} -> {after}"
        );

        // Symlinks are not followed.
        std::os::unix::fs::symlink("/", dir.0.join("rootlink")).unwrap();
        let sym = scan_used(std::slice::from_ref(&root), in_a_minute()).unwrap();
        assert!(
            sym <= after + (32 << 10),
            "symlink followed: {after} -> {sym}"
        );
    }

    #[test]
    fn scan_used_deadline_exceeded() {
        let dir = TempDir::new();
        write_file(&dir.0.join("a.bin"), 4 << 10);
        let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(
            scan_used(&[dir.0.to_string_lossy().into_owned()], past),
            None
        );
    }

    #[test]
    fn scan_used_missing_mountpoint() {
        let dir = TempDir::new();
        let missing = dir.0.join("does-not-exist").to_string_lossy().into_owned();
        assert_eq!(scan_used(&[missing], in_a_minute()), None);
    }

    #[test]
    fn apply_disk_total_invalid_keeps_original() {
        let orig = (149 << 30, 100 << 30);
        assert_eq!(
            apply_disk_total(orig.0, orig.1, "not-a-size", || panic!("mounts not needed")),
            orig
        );
    }

    #[test]
    fn apply_disk_total_uses_quota() {
        let dir = TempDir::new();
        write_file(&dir.0.join("x.bin"), 256 << 10);
        let mounts = || vec![dir.0.to_string_lossy().into_owned()];
        {
            let mut cache = lock(&SCAN_CACHE);
            cache.key.clear();
            cache.updated = None;
        }
        let (total, used) = (149 << 30, 120 << 30);

        // First call: the scan runs in the background, statfs used is capped at the quota.
        assert_eq!(
            apply_disk_total(total, used, "1G", mounts),
            (1 << 30, 1 << 30)
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let (_, got) = apply_disk_total(total, used, "1G", mounts);
            if (256 << 10..4 << 20).contains(&got) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("scanned used space never replaced the statfs fallback");
    }
}
