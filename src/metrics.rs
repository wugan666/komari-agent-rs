//! Linux metric collection from /proc and statvfs, following the Go agent's
//! accounting rules so both agents report comparable numbers.

use crate::config::Config;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static PROC_ROOT: OnceLock<String> = OnceLock::new();

pub fn init(cfg: &Config) {
    let root = if !cfg.host_proc.is_empty() && Path::new(&cfg.host_proc).is_dir() {
        cfg.host_proc.trim_end_matches('/').to_string()
    } else {
        "/proc".to_string()
    };
    let _ = PROC_ROOT.set(root);
    // Prime the CPU and network samples so the first report has real deltas.
    let _ = cpu_percent(cfg);
    let _ = cpu_steal();
    let _ = network(cfg);
}

fn proc_path(rel: &str) -> String {
    format!(
        "{}/{}",
        PROC_ROOT.get().map(String::as_str).unwrap_or("/proc"),
        rel
    )
}

fn read_proc(rel: &str) -> Option<String> {
    fs::read_to_string(proc_path(rel)).ok()
}

// ---------------------------------------------------------------- report

pub fn report(cfg: &Config) -> Value {
    let mut message = String::new();
    let cpu = cpu_percent(cfg).max(0.001);
    let steal = cpu_steal();
    let (ram, swap) = memory(cfg);
    let (l1, l5, l15) = load();
    let (disk_total, disk_used) = disk(cfg);
    let (total_up, total_down, up, down) = match network(cfg) {
        Ok(v) => v,
        Err(e) => {
            message.push_str(&format!("failed to get network speed: {e}\n"));
            (0, 0, 0, 0)
        }
    };
    let (tcp, udp) = match connections() {
        Ok(v) => v,
        Err(e) => {
            message.push_str(&format!("failed to get connections: {e}\n"));
            (0, 0)
        }
    };
    let uptime = match uptime() {
        Some(v) => v,
        None => {
            message.push_str("failed to get uptime\n");
            0
        }
    };
    let mut data = json!({
        "cpu": {"usage": cpu},
        "ram": {"total": ram.0, "used": ram.1},
        "swap": {"total": swap.0, "used": swap.1},
        "load": {"load1": l1, "load5": l5, "load15": l15},
        "disk": {"total": disk_total, "used": disk_used},
        "network": {"up": up, "down": down, "totalUp": total_up, "totalDown": total_down},
        "connections": {"tcp": tcp, "udp": udp},
        "uptime": uptime,
        "process": process_count(),
        "message": message,
    });
    if let Some(steal) = steal {
        data["cpu"]["steal"] = json!(steal);
    }
    if cfg.enable_gpu {
        if let Some(gpu) = crate::gpu::report() {
            data["gpu"] = gpu;
        }
    }
    data
}

// ---------------------------------------------------------------- CPU usage

static CPU_LAST: Mutex<Option<(f64, f64)>> = Mutex::new(None);

/// (busy, total, steal) ticks since boot.
fn cpu_times() -> Option<(f64, f64, f64)> {
    let text = read_proc("stat")?;
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<f64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    if v.len() < 4 {
        return None;
    }
    let get = |i: usize| v.get(i).copied().unwrap_or(0.0);
    // user nice system idle iowait irq softirq steal; guest time is already
    // part of user/nice.
    let total: f64 = (0..8).map(get).sum();
    let busy = total - get(3) - get(4);
    Some((busy, total, get(7)))
}

pub fn cpu_usage() -> f64 {
    let Some((busy, total, _)) = cpu_times() else {
        return 0.0;
    };
    let mut last = CPU_LAST.lock().unwrap_or_else(|e| e.into_inner());
    let pct = match *last {
        Some((prev_busy, prev_total)) => {
            if busy <= prev_busy || total <= prev_total {
                0.0
            } else {
                ((busy - prev_busy) / (total - prev_total) * 100.0).clamp(0.0, 100.0)
            }
        }
        None if total > 0.0 => (busy / total * 100.0).clamp(0.0, 100.0),
        None => 0.0,
    };
    *last = Some((busy, total));
    pct
}

static STEAL_LAST: Mutex<Option<(f64, f64)>> = Mutex::new(None);

/// Share of CPU time since the previous call that the hypervisor gave to other
/// guests, in percent. None on the first call.
fn cpu_steal() -> Option<f64> {
    let (_, total, steal) = cpu_times()?;
    let mut last = STEAL_LAST.lock().unwrap_or_else(|e| e.into_inner());
    let (prev_steal, prev_total) = last.replace((steal, total))?;
    if total <= prev_total {
        return None;
    }
    Some(((steal - prev_steal) / (total - prev_total) * 100.0).clamp(0.0, 100.0))
}

// ---------------------------------------------------------------- cgroup CPU

/// CPUs this process may run on (Go's runtime.NumCPU).
fn num_cpu() -> usize {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0 {
            let n = libc::CPU_COUNT(&set);
            if n > 0 {
                return n as usize;
            }
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// Container CPU from the mounted cgroup hierarchy: (usage ns, cores).
fn read_container_cpu(root: &str, cpus: usize) -> Option<(u64, f64)> {
    let read = |p: &str| {
        fs::read_to_string(format!("{root}/{p}"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let mut cores = cpus as f64;
    let usage: u64;
    let (mut quota, mut period) = (String::new(), String::new());
    let cpuset;
    let stat = read("cpu.stat");
    if !stat.is_empty() {
        let line = stat
            .lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .find(|f| f.len() == 2 && f[0] == "usage_usec")?;
        let us: u64 = line[1].parse().ok()?;
        usage = us.checked_mul(1000)?;
        let max = read("cpu.max");
        if !max.is_empty() {
            let f: Vec<&str> = max.split_whitespace().collect();
            if f.len() != 2 {
                return None;
            }
            quota = f[0].to_string();
            period = f[1].to_string();
        }
        cpuset = read("cpuset.cpus.effective");
    } else {
        // cgroup v1 can mount cpu and cpuacct separately or together.
        let counter = ["cpuacct/", "cpu,cpuacct/", "cpuacct,cpu/"]
            .iter()
            .map(|d| read(&format!("{d}cpuacct.usage")))
            .find(|c| !c.is_empty())
            .unwrap_or_default();
        usage = counter.parse().ok()?;
        for dir in ["cpu/", "cpu,cpuacct/", "cpuacct,cpu/"] {
            quota = read(&format!("{dir}cpu.cfs_quota_us"));
            if !quota.is_empty() {
                period = read(&format!("{dir}cpu.cfs_period_us"));
                break;
            }
        }
        cpuset = read("cpuset/cpuset.cpus");
    }
    if !quota.is_empty() && quota != "max" && quota != "-1" {
        let q: u64 = quota.parse().ok()?;
        let p: u64 = period.parse().ok()?;
        if q == 0 || p == 0 {
            return None;
        }
        cores = cores.min(q as f64 / p as f64);
    }
    if !cpuset.is_empty() {
        let mut count = 0i64;
        for span in cpuset.split(',') {
            let (a, b) = span
                .split_once('-')
                .map_or((span, None), |(a, b)| (a, Some(b)));
            let lo: i64 = a.parse().ok().filter(|v| *v >= 0)?;
            let hi = match b {
                Some(b) => b.parse::<i64>().ok().filter(|v| *v >= lo)?,
                None => lo,
            };
            count += hi - lo + 1;
        }
        cores = cores.min(count as f64);
    }
    (cores > 0.0).then_some((usage, cores))
}

static CGROUP_LAST: Mutex<Option<(Instant, u64, f64)>> = Mutex::new(None);

fn cgroup_cpu_usage() -> Option<f64> {
    let mut last = CGROUP_LAST.lock().unwrap_or_else(|e| e.into_inner());
    let Some((usage, cores)) = read_container_cpu("/sys/fs/cgroup", num_cpu()) else {
        *last = None;
        return None;
    };
    let now = Instant::now();
    let prev = last.replace((now, usage, cores));
    let (at, prev_usage, prev_cores) = prev?;
    let elapsed = now.duration_since(at).as_nanos() as f64;
    if elapsed <= 0.0 || usage < prev_usage || cores <= 0.0 || cores != prev_cores {
        return None;
    }
    Some((100.0 * (usage - prev_usage) as f64 / elapsed / cores).min(100.0))
}

/// CPU usage, from the container's cgroup with --cgroup-cpu when available.
pub fn cpu_percent(cfg: &Config) -> f64 {
    if cfg.cgroup_cpu {
        if let Some(pct) = cgroup_cpu_usage() {
            return pct;
        }
    }
    cpu_usage()
}

// ---------------------------------------------------------------- memory

#[derive(Default)]
struct MemInfo {
    total: u64,
    free: u64,
    buffers: u64,
    cached: u64,
    swap_total: u64,
    swap_free: u64,
    swap_cached: u64,
    shmem: u64,
    sreclaimable: u64,
}

fn meminfo() -> Option<MemInfo> {
    let text = read_proc("meminfo")?;
    let mut m = MemInfo::default();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(key), Some(val)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(val) = val.parse::<u64>() else {
            continue;
        };
        let val = val * 1024;
        match key.trim_end_matches(':') {
            "MemTotal" => m.total = val,
            "MemFree" => m.free = val,
            "Buffers" => m.buffers = val,
            "Cached" => m.cached = val,
            "SwapTotal" => m.swap_total = val,
            "SwapFree" => m.swap_free = val,
            "SwapCached" => m.swap_cached = val,
            "Shmem" => m.shmem = val,
            "SReclaimable" => m.sreclaimable = val,
            _ => {}
        }
    }
    (m.total > 0).then_some(m)
}

/// Returns ((ram_total, ram_used), (swap_total, swap_used)).
pub fn memory(cfg: &Config) -> ((u64, u64), (u64, u64)) {
    let Some(m) = meminfo() else {
        return ((0, 0), (0, 0));
    };
    let ram_used = if cfg.memory_include_cache {
        m.total.saturating_sub(m.free)
    } else {
        let deductions = m.free + m.cached + m.sreclaimable + m.buffers;
        let used = if m.total >= deductions {
            m.total - deductions
        } else {
            m.total.saturating_sub(m.free)
        };
        used + m.shmem
    };
    let swap_deductions = m.swap_free + m.swap_cached;
    let swap_used = if m.swap_total >= swap_deductions {
        m.swap_total - swap_deductions
    } else {
        m.swap_total.saturating_sub(m.swap_free)
    };
    ((m.total, ram_used), (m.swap_total, swap_used))
}

// ---------------------------------------------------------------- load, uptime, processes

pub fn load() -> (f64, f64, f64) {
    let text = read_proc("loadavg").unwrap_or_default();
    let mut it = text
        .split_whitespace()
        .map(|v| v.parse::<f64>().unwrap_or(0.0));
    (
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
    )
}

pub fn uptime() -> Option<u64> {
    let text = read_proc("uptime")?;
    let secs: f64 = text.split_whitespace().next()?.parse().ok()?;
    Some(secs as u64)
}

pub fn process_count() -> usize {
    let root = PROC_ROOT.get().map(String::as_str).unwrap_or("/proc");
    fs::read_dir(root)
        .map(|dir| {
            dir.filter_map(Result::ok)
                .filter(|e| {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
                })
                .count()
        })
        .unwrap_or(0)
}

// ---------------------------------------------------------------- connections

fn count_table(rel: &str) -> std::io::Result<usize> {
    let text = fs::read_to_string(proc_path(rel))?;
    Ok(text
        .lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .count())
}

fn count_tables(names: &[&str]) -> Result<usize, String> {
    let mut total = 0;
    let mut read_any = false;
    for name in names {
        match count_table(&format!("net/{name}")) {
            Ok(n) => {
                total += n;
                read_any = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    if read_any {
        Ok(total)
    } else {
        Err("no proc net files found".into())
    }
}

pub fn connections() -> Result<(usize, usize), String> {
    Ok((
        count_tables(&["tcp", "tcp6"])?,
        count_tables(&["udp", "udp6"])?,
    ))
}

// ---------------------------------------------------------------- disk

#[derive(Clone)]
struct Mount {
    device: String,
    mountpoint: String,
    fstype: String,
}

fn unescape_mount(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_mounts() -> Vec<Mount> {
    let text = read_proc("1/mountinfo")
        .or_else(|| fs::read_to_string("/proc/self/mountinfo").ok())
        .unwrap_or_default();
    let mut mounts = Vec::new();
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left: Vec<&str> = left.split(' ').collect();
        let right: Vec<&str> = right.split(' ').collect();
        if left.len() < 5 || right.len() < 2 {
            continue;
        }
        mounts.push(Mount {
            device: unescape_mount(right[1]),
            mountpoint: unescape_mount(left[4]),
            fstype: right[0].to_string(),
        });
    }
    mounts
}

const EXCLUDED_MOUNT_PREFIXES: &[&str] = &[
    "/tmp",
    "/var/tmp",
    "/dev",
    "/run",
    "/var/lib/containers",
    "/var/lib/docker",
    "/proc",
    "/sys",
    "/sys/fs/cgroup",
    "/etc/resolv.conf",
    "/etc/host",
    "/nix/store",
];

const EXCLUDED_FSTYPES: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "udev",
    "nfs",
    "cifs",
    "smb",
    "vboxsf",
    "9p",
    "fuse",
    "overlay",
    "proc",
    "devpts",
    "sysfs",
    "cgroup",
    "mqueue",
    "hugetlbfs",
    "debugfs",
    "binfmt_misc",
    "securityfs",
    "nullfs",
];

fn is_physical(m: &Mount) -> bool {
    if m.mountpoint == "/" {
        return true;
    }
    let mp = m.mountpoint.to_ascii_lowercase();
    if EXCLUDED_MOUNT_PREFIXES.iter().any(|p| mp.starts_with(p)) {
        return false;
    }
    let fstype = m.fstype.to_ascii_lowercase();
    if fstype == "autofs" && !m.device.starts_with("/dev/") {
        return false;
    }
    if fstype == "fuseblk" {
        return true;
    }
    if EXCLUDED_FSTYPES.iter().any(|t| fstype.starts_with(t)) {
        return false;
    }
    !m.device.starts_with("/dev/loop")
}

fn device_key(m: &Mount) -> String {
    if m.fstype.eq_ignore_ascii_case("zfs") {
        if let Some((pool, _)) = m.device.split_once('/') {
            return pool.to_string();
        }
    }
    m.device.clone()
}

fn statvfs(path: &str) -> Option<(u64, u64)> {
    let c = CString::new(path).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let blocks = st.f_blocks as u64;
    Some((
        blocks * frsize,
        blocks.saturating_sub(st.f_bfree as u64) * frsize,
    ))
}

fn include_mountpoints(cfg: &Config) -> Vec<String> {
    cfg.include_mountpoints
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

static MOUNT_CACHE: Mutex<Option<(Instant, Vec<Mount>)>> = Mutex::new(None);

fn physical_mounts() -> Vec<Mount> {
    let mut cache = MOUNT_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, mounts)) = cache.as_ref() {
        if at.elapsed() < Duration::from_secs(30) {
            return mounts.clone();
        }
    }
    let mounts: Vec<Mount> = read_mounts().into_iter().filter(is_physical).collect();
    *cache = Some((Instant::now(), mounts.clone()));
    mounts
}

/// Returns (total, used) bytes across physical filesystems, counting each
/// device once (the mount reporting the largest total wins).
pub fn disk(cfg: &Config) -> (u64, u64) {
    use crate::disk_extra as dx;
    let custom = include_mountpoints(cfg);
    let zfs = dx::has_zfs_pools_config(&cfg.zfs_pools);
    // statvfs figures, replaced by the btrfs qgroup quota when one applies.
    let usage = |mountpoint: &str| {
        let (total, used) = statvfs(mountpoint)?;
        Some(
            match dx::btrfs_quota_for(mountpoint, cfg.disable_btrfs_quota) {
                Some((limit, qused)) => dx::quota_or_statfs(total, used, limit, qused),
                None => (total, used),
            },
        )
    };
    let (total, used) = if !custom.is_empty() || zfs {
        let mut sum = custom
            .iter()
            .filter_map(|m| usage(m))
            .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
        if zfs {
            match dx::zfs_pool_disk_usage(&cfg.zfs_pools) {
                Err(e) => dx::log_zfs_warning(&format!("Failed to query ZFS pools: {e}")),
                Ok((t, u, warning)) => {
                    sum = (sum.0 + t, sum.1 + u);
                    if warning.is_empty() {
                        dx::clear_zfs_warning();
                    } else {
                        dx::log_zfs_warning(&warning);
                    }
                }
            }
        }
        sum
    } else {
        let mut by_device: HashMap<String, (u64, u64)> = HashMap::new();
        for m in physical_mounts() {
            let figures = if m.fstype.eq_ignore_ascii_case("btrfs") {
                usage(&m.mountpoint)
            } else {
                statvfs(&m.mountpoint)
            };
            let Some(figures) = figures else {
                continue;
            };
            let entry = by_device.entry(device_key(&m)).or_insert(figures);
            if figures.0 > entry.0 {
                *entry = figures;
            }
        }
        by_device
            .values()
            .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    };
    if cfg.disk_total.trim().is_empty() {
        return (total, used);
    }
    dx::apply_disk_total(total, used, &cfg.disk_total, || disk_mountpoints(cfg))
}

/// Physical partitions, one per device (the shortest mountpoint), sorted.
fn default_partitions() -> Vec<Mount> {
    let mut by_device: HashMap<String, Mount> = HashMap::new();
    for m in read_mounts().into_iter().filter(is_physical) {
        let key = device_key(&m);
        match by_device.get(&key) {
            Some(existing) if existing.mountpoint.len() <= m.mountpoint.len() => {}
            _ => {
                by_device.insert(key, m);
            }
        }
    }
    let mut list: Vec<Mount> = by_device.into_values().collect();
    list.sort_by(|a, b| {
        format!("{} ({})", a.mountpoint, a.fstype).cmp(&format!("{} ({})", b.mountpoint, b.fstype))
    });
    list
}

/// Mountpoints that --disk-total measures (Go's DiskMountpoints).
pub fn disk_mountpoints(cfg: &Config) -> Vec<String> {
    let custom = include_mountpoints(cfg);
    if !custom.is_empty() {
        return custom;
    }
    if crate::disk_extra::has_zfs_pools_config(&cfg.zfs_pools) {
        return Vec::new();
    }
    default_partitions()
        .into_iter()
        .map(|m| m.mountpoint)
        .collect()
}

/// Every mount as (mountpoint, fstype), for list-disk.
pub fn all_partitions() -> Vec<(String, String)> {
    read_mounts()
        .into_iter()
        .map(|m| (m.mountpoint, m.fstype))
        .collect()
}

pub fn disk_list(cfg: &Config) -> Vec<String> {
    let mut list = include_mountpoints(cfg);
    if crate::disk_extra::has_zfs_pools_config(&cfg.zfs_pools) {
        match crate::disk_extra::zfs_disk_list(&cfg.zfs_pools) {
            Ok(pools) => list.extend(pools),
            Err(e) => log!("Failed to get disk list: {e}"),
        }
        return list;
    }
    if !list.is_empty() {
        return list;
    }
    default_partitions()
        .into_iter()
        .map(|m| format!("{} ({})", m.mountpoint, m.fstype))
        .collect()
}

// ---------------------------------------------------------------- network

const VIRTUAL_NIC_PREFIXES: &[&str] = &[
    "br", "cni", "docker", "podman", "flannel", "lo", "veth", "virbr", "vmbr", "tap", "fwbr",
    "fwpr",
];

/// filepath.Match-style glob supporting *, ? and [...] classes.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    fn class(p: &[char], c: char) -> Option<(bool, usize)> {
        let mut i = 1;
        let negate = matches!(p.get(1), Some('^') | Some('!'));
        if negate {
            i += 1;
        }
        let mut matched = false;
        let start = i;
        while i < p.len() && (p[i] != ']' || i == start) {
            if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
                if p[i] <= c && c <= p[i + 2] {
                    matched = true;
                }
                i += 3;
            } else {
                if p[i] == c {
                    matched = true;
                }
                i += 1;
            }
        }
        (i < p.len()).then_some((matched != negate, i + 1))
    }
    fn rec(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|k| rec(&p[1..], &n[k..])),
            Some('?') => !n.is_empty() && rec(&p[1..], &n[1..]),
            Some('[') => match (n.first(), class(p, *n.first().unwrap_or(&'\0'))) {
                (Some(_), Some((true, used))) => rec(&p[used..], &n[1..]),
                _ => false,
            },
            Some(c) => n.first() == Some(c) && rec(&p[1..], &n[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    rec(&p, &n)
}

fn nic_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn should_include(name: &str, include: &[String], exclude: &[String]) -> bool {
    if VIRTUAL_NIC_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return false;
    }
    if include.iter().any(|p| glob_match(p, name)) {
        return true;
    }
    if exclude.iter().any(|p| glob_match(p, name)) {
        return false;
    }
    include.is_empty()
}

/// All interfaces as (name, rx_bytes, tx_bytes).
pub fn net_counters() -> Result<Vec<(String, u64, u64)>, String> {
    net_dev()
}

fn net_dev() -> Result<Vec<(String, u64, u64)>, String> {
    let text = read_proc("net/dev").ok_or("failed to read net/dev")?;
    let mut out = Vec::new();
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let fields: Vec<u64> = rest
            .split_whitespace()
            .map(|v| v.parse().unwrap_or(0))
            .collect();
        if fields.len() < 9 {
            continue;
        }
        out.push((name.trim().to_string(), fields[0], fields[8]));
    }
    if out.is_empty() {
        return Err("no network interfaces found".into());
    }
    Ok(out)
}

struct NetState {
    at: Instant,
    counters: HashMap<String, (u64, u64)>,
}

static NET_LAST: Mutex<Option<NetState>> = Mutex::new(None);

/// Returns (total_up, total_down, up_speed, down_speed) in bytes and bytes/s.
pub fn network(cfg: &Config) -> Result<(u64, u64, u64, u64), String> {
    let include = nic_list(&cfg.include_nics);
    let exclude = nic_list(&cfg.exclude_nics);
    let now = Instant::now();
    let mut counters = HashMap::new();
    let (mut total_up, mut total_down) = (0u64, 0u64);
    for (name, rx, tx) in net_dev()? {
        if should_include(&name, &include, &exclude) {
            total_up += tx;
            total_down += rx;
            counters.insert(name, (tx, rx));
        }
    }
    let mut last = NET_LAST.lock().unwrap_or_else(|e| e.into_inner());
    let (mut up, mut down) = (0u64, 0u64);
    if let Some(prev) = last.as_ref() {
        let elapsed = now.duration_since(prev.at).as_secs_f64();
        if elapsed > 0.0 {
            let (mut du, mut dd) = (0u64, 0u64);
            for (name, (tx, rx)) in &counters {
                if let Some((ptx, prx)) = prev.counters.get(name) {
                    // A counter that went backwards was reset; skip this sample.
                    du += tx.saturating_sub(*ptx);
                    dd += rx.saturating_sub(*prx);
                }
            }
            up = (du as f64 / elapsed) as u64;
            down = (dd as f64 / elapsed) as u64;
        }
    }
    *last = Some(NetState { at: now, counters });
    drop(last);
    if cfg.month_rotate != 0 {
        // Totals since the last monthly reset; speeds still come from counters.
        crate::netstatic::start_or_continue();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let reset = crate::netstatic::last_reset(cfg.month_rotate, now);
        let (mut month_up, mut month_down) = (0u64, 0u64);
        for (name, (tx, rx)) in crate::netstatic::totals_between(reset.max(0) as u64, now as u64) {
            if should_include(&name, &include, &exclude) {
                month_up += tx;
                month_down += rx;
            }
        }
        return Ok((month_up, month_down, up, down));
    }
    Ok((total_up, total_down, up, down))
}

pub fn interface_list(cfg: &Config) -> Vec<String> {
    let include = nic_list(&cfg.include_nics);
    let exclude = nic_list(&cfg.exclude_nics);
    net_dev()
        .map(|list| {
            list.into_iter()
                .map(|n| n.0)
                .filter(|n| should_include(n, &include, &exclude))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------- static host information

const ARM_PARTS: &[(u64, &str)] = &[
    (0x810, "ARM810"),
    (0x920, "ARM920"),
    (0x922, "ARM922"),
    (0x926, "ARM926"),
    (0x940, "ARM940"),
    (0x946, "ARM946"),
    (0x966, "ARM966"),
    (0xa20, "ARM1020"),
    (0xa22, "ARM1022"),
    (0xa26, "ARM1026"),
    (0xb02, "ARM11 MPCore"),
    (0xb36, "ARM1136"),
    (0xb56, "ARM1156"),
    (0xb76, "ARM1176"),
    (0xc05, "Cortex-A5"),
    (0xc07, "Cortex-A7"),
    (0xc08, "Cortex-A8"),
    (0xc09, "Cortex-A9"),
    (0xc0d, "Cortex-A17"),
    (0xc0f, "Cortex-A15"),
    (0xc0e, "Cortex-A17"),
    (0xc14, "Cortex-R4"),
    (0xc15, "Cortex-R5"),
    (0xc17, "Cortex-R7"),
    (0xc18, "Cortex-R8"),
    (0xc20, "Cortex-M0"),
    (0xc21, "Cortex-M1"),
    (0xc23, "Cortex-M3"),
    (0xc24, "Cortex-M4"),
    (0xc27, "Cortex-M7"),
    (0xc60, "Cortex-M0+"),
    (0xd01, "Cortex-A32"),
    (0xd02, "Cortex-A34"),
    (0xd03, "Cortex-A53"),
    (0xd04, "Cortex-A35"),
    (0xd05, "Cortex-A55"),
    (0xd06, "Cortex-A65"),
    (0xd07, "Cortex-A57"),
    (0xd08, "Cortex-A72"),
    (0xd09, "Cortex-A73"),
    (0xd0a, "Cortex-A75"),
    (0xd0b, "Cortex-A76"),
    (0xd0c, "Neoverse-N1"),
    (0xd0d, "Cortex-A77"),
    (0xd0e, "Cortex-A76AE"),
    (0xd13, "Cortex-R52"),
    (0xd20, "Cortex-M23"),
    (0xd21, "Cortex-M33"),
    (0xd40, "Neoverse-V1"),
    (0xd41, "Cortex-A78"),
    (0xd42, "Cortex-A78AE"),
    (0xd43, "Cortex-A65AE"),
    (0xd44, "Cortex-X1"),
    (0xd46, "Cortex-A510"),
    (0xd47, "Cortex-A710"),
    (0xd48, "Cortex-X2"),
    (0xd49, "Neoverse-N2"),
    (0xd4a, "Neoverse-E1"),
    (0xd4b, "Cortex-A78C"),
    (0xd4c, "Cortex-X1C"),
    (0xd4d, "Cortex-A715"),
    (0xd4e, "Cortex-X3"),
    (0xd4f, "Neoverse-V2"),
    (0xd81, "Cortex-A720"),
    (0xd82, "Cortex-X4"),
    (0xd84, "Neoverse-V3"),
    (0xd85, "Cortex-X925"),
    (0xd87, "Cortex-A725"),
    (0xd8e, "Neoverse-N3"),
];

const ARM_VENDORS: &[(u64, &str)] = &[
    (0x41, "ARM"),
    (0x42, "Broadcom"),
    (0x43, "Cavium"),
    (0x44, "DEC"),
    (0x46, "Fujitsu"),
    (0x48, "HiSilicon"),
    (0x49, "Infineon"),
    (0x4d, "Motorola/Freescale"),
    (0x4e, "NVIDIA"),
    (0x50, "APM"),
    (0x51, "Qualcomm"),
    (0x56, "Marvell"),
    (0x61, "Apple"),
    (0x69, "Intel"),
    (0xc0, "Ampere"),
];

fn parse_num(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

pub struct CpuStatic {
    pub name: String,
    pub cores: usize,
    pub physical_cores: usize,
}

pub fn cpu_static() -> CpuStatic {
    let text = read_proc("cpuinfo").unwrap_or_default();
    let (mut model_name, mut vendor, mut family, mut fallback) =
        (String::new(), String::new(), String::new(), String::new());
    let mut logical = 0usize;
    let mut first_block = true;
    let mut pairs = std::collections::HashSet::new();
    let (mut phys_id, mut core_id) = (String::new(), String::new());
    for line in text.lines() {
        if line.trim().is_empty() {
            if !core_id.is_empty() {
                pairs.insert((phys_id.clone(), core_id.clone()));
            }
            phys_id.clear();
            core_id.clear();
            if logical > 0 {
                first_block = false;
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key.eq_ignore_ascii_case("processor") && value.parse::<u64>().is_ok() {
            logical += 1;
        }
        match key {
            "physical id" => phys_id = value.to_string(),
            "core id" => core_id = value.to_string(),
            _ => {}
        }
        if fallback.is_empty()
            && matches!(key, "Model" | "Hardware" | "Processor")
            && !value.is_empty()
        {
            fallback = value.to_string();
        }
        if !first_block {
            continue;
        }
        match key {
            "vendor_id" | "vendorId" => vendor = value.to_string(),
            "CPU implementer" => {
                if let Some(v) =
                    parse_num(value).and_then(|n| ARM_VENDORS.iter().find(|(id, _)| *id == n))
                {
                    vendor = v.1.to_string();
                }
            }
            "cpu family" | "CPU Family" => family = value.to_string(),
            "CPU part" if vendor == "ARM" => {
                model_name = parse_num(value)
                    .and_then(|n| ARM_PARTS.iter().find(|(id, _)| *id == n))
                    .map(|p| p.1.to_string())
                    .unwrap_or_else(|| "Undefined".into());
            }
            "Model Name" | "model name" | "cpu" | "uarch" => model_name = value.to_string(),
            _ => {}
        }
    }
    if !core_id.is_empty() {
        pairs.insert((phys_id, core_id));
    }
    let mut name = model_name.trim().to_string();
    if name.is_empty() {
        name = format!("{vendor} {family}").trim().to_string();
    }
    if name.is_empty() {
        name = if fallback.is_empty() {
            "Unknown".into()
        } else {
            fallback
        };
    }
    if logical == 0 {
        logical = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
    }
    let physical = physical_cores().unwrap_or(pairs.len());
    CpuStatic {
        name,
        cores: logical,
        physical_cores: physical,
    }
}

fn physical_cores() -> Option<usize> {
    let mut lists = std::collections::HashSet::new();
    for entry in fs::read_dir("/sys/devices/system/cpu")
        .ok()?
        .filter_map(Result::ok)
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("cpu")
            || !name[3..].bytes().all(|b| b.is_ascii_digit())
            || name.len() == 3
        {
            continue;
        }
        if let Ok(list) = fs::read_to_string(entry.path().join("topology/thread_siblings_list")) {
            lists.insert(list.trim().to_string());
        }
    }
    (!lists.is_empty()).then_some(lists.len())
}

/// Go GOARCH name of the running binary, as the panel expects.
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "loongarch64" => "loong64",
        "mips" => "mips",
        "mips64" => "mips64",
        "powerpc64" => "ppc64",
        "s390x" => "s390x",
        other => other,
    }
}

fn os_release_value(key: &str) -> Option<String> {
    let text = fs::read_to_string("/etc/os-release").ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
        .map(|v| v.trim().trim_matches('"').to_string())
}

pub fn os_name() -> String {
    if let Ok(out) = Command::new("pveversion").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let version = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("pve-manager/"))
                .map(|rest| {
                    let v = rest.split('/').next().unwrap_or("");
                    v.split('~').next().unwrap_or("").to_string()
                });
            return match (version, os_release_value("VERSION_CODENAME")) {
                (Some(v), Some(c)) if !v.is_empty() && !c.is_empty() => {
                    format!("Proxmox VE {v} ({c})")
                }
                (Some(v), _) if !v.is_empty() => format!("Proxmox VE {v}"),
                _ => "Proxmox VE".into(),
            };
        }
    }
    for file in ["/etc/synoinfo.conf", "/etc.defaults/synoinfo.conf"] {
        if let Ok(text) = fs::read_to_string(file) {
            let get = |k: &str| {
                text.lines()
                    .find_map(|l| l.trim().strip_prefix(k))
                    .map(|v| v.trim_matches('"').to_string())
            };
            if let Some(unique) = get("unique=").filter(|u| u.contains("synology_")) {
                let parts: Vec<&str> = unique.split('_').collect();
                if parts.len() >= 3 {
                    let model = parts[parts.len() - 1].to_uppercase();
                    return match get("udc_check_state=").filter(|s| !s.is_empty()) {
                        Some(state) => format!("Synology {model} DSM {state}"),
                        None => format!("Synology {model} DSM"),
                    };
                }
            }
        }
    }
    if Path::new("/usr/syno").is_dir() {
        return "Synology DSM".into();
    }
    if let Ok(v) = fs::read_to_string("/usr/trim/BUILD_VERSION") {
        if !v.trim().is_empty() {
            return format!("fnOS {}", v.trim());
        }
    }
    if Path::new("/usr/trim").is_dir() {
        return "fnOS".into();
    }
    os_release_value("PRETTY_NAME")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Linux".into())
}

pub fn kernel_version() -> String {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return "Unknown".into();
    }
    let bytes: Vec<u8> = uts
        .release
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn file_exists(p: &str) -> bool {
    Path::new(p).is_file()
}

pub fn virtualization() -> String {
    if let Ok(out) = Command::new("systemd-detect-virt").output() {
        let virt = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !virt.is_empty() {
            return virt;
        }
    }
    if file_exists("/.dockerenv") {
        return "docker".into();
    }
    let cgroup = fs::read_to_string("/proc/self/cgroup")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if cgroup.contains("/docker/")
        || cgroup.contains("/docker-")
        || cgroup.contains("cri-containerd")
    {
        return "docker".into();
    }
    if cgroup.contains("libpod") || cgroup.contains("/podman") {
        return "podman".into();
    }
    if file_exists("/run/.containerenv") {
        return "container".into();
    }
    if cgroup.contains("kubepods") {
        return "kubernetes".into();
    }
    if cgroup.lines().any(|l| l.contains("/lxc/")) || file_exists("/dev/.lxc-boot-id") {
        return "lxc".into();
    }
    if let Some(v) = cpuid_hypervisor() {
        return v;
    }
    let dmi = ["sys_vendor", "product_name", "board_vendor"]
        .iter()
        .filter_map(|f| fs::read_to_string(format!("/sys/class/dmi/id/{f}")).ok())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    for (needle, name) in [
        ("kvm", "kvm"),
        ("qemu", "qemu"),
        ("vmware", "vmware"),
        ("virtualbox", "oracle"),
        ("xen", "xen"),
        ("microsoft", "microsoft"),
        ("bochs", "bochs"),
        ("parallels", "parallels"),
        ("google", "google"),
        ("amazon ec2", "amazon"),
    ] {
        if dmi.contains(needle) {
            return name.into();
        }
    }
    "none".into()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[allow(unused_unsafe)]
fn cpuid_hypervisor() -> Option<String> {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::__cpuid;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::__cpuid;
    let leaf1 = unsafe { __cpuid(1) };
    if leaf1.ecx & (1 << 31) == 0 {
        return Some("none".into());
    }
    let r = unsafe { __cpuid(0x4000_0000) };
    let mut raw = Vec::with_capacity(12);
    for reg in [r.ebx, r.ecx, r.edx] {
        raw.extend_from_slice(&reg.to_le_bytes());
    }
    let vendor = String::from_utf8_lossy(&raw)
        .trim_matches(char::from(0))
        .trim()
        .to_ascii_lowercase();
    for (keys, name) in [
        (&["kvm"][..], "kvm"),
        (&["microsoft", "hyper-v", "msvm"][..], "microsoft"),
        (&["vmware"][..], "vmware"),
        (&["xen"][..], "xen"),
        (&["bhyve"][..], "bhyve"),
        (&["tcg", "qemu"][..], "qemu"),
        (&["prl", "parallels"][..], "parallels"),
        (&["vbox"][..], "oracle"),
        (&["acrn"][..], "acrn"),
    ] {
        if keys.iter().any(|k| vendor.contains(k)) {
            return Some(name.into());
        }
    }
    Some(if vendor.is_empty() {
        "virtualized".into()
    } else {
        vendor
    })
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn cpuid_hypervisor() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob_match("eth*", "eth0"));
        assert!(glob_match("en?1", "ens1"));
        assert!(glob_match("eth[0-2]", "eth1"));
        assert!(!glob_match("eth[!0-2]", "eth1"));
        assert!(!glob_match("eth*", "wlan0"));
    }

    #[test]
    fn nic_rules() {
        assert!(!should_include("lo", &[], &[]));
        assert!(!should_include("docker0", &[], &[]));
        assert!(should_include("eth0", &[], &[]));
        assert!(!should_include("eth0", &["ens*".into()], &[]));
        assert!(!should_include("eth1", &[], &["eth1".into()]));
    }

    #[test]
    fn mount_escapes() {
        assert_eq!(unescape_mount("/mnt/my\\040disk"), "/mnt/my disk");
    }

    #[test]
    fn collects_locally() {
        let cfg = Config::default();
        init(&cfg);
        let r = report(&cfg);
        assert!(r["ram"]["total"].as_u64().unwrap() > 0);
        assert!(r["process"].as_u64().unwrap() > 0);
        assert!(!cpu_static().name.is_empty());
    }
}
