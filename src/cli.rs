//! Diagnostic subcommands shared with the Go agent: list-disk, check-mem.

use crate::config::Config;

fn human_bytes(n: u64) -> String {
    const UNIT: u64 = 1024;
    if n < UNIT {
        return format!("{n} B");
    }
    let (mut div, mut exp) = (UNIT, 0usize);
    let mut v = n / UNIT;
    while v >= UNIT {
        div *= UNIT;
        exp += 1;
        v /= UNIT;
    }
    format!("{:.2} {}iB", n as f64 / div as f64, &"KMGTPE"[exp..exp + 1])
}

pub fn list_disk(cfg: &Config) {
    log!("All Disk Partitions:");
    println!("{:<40}  Fstype", "Mountpoint");
    for (mountpoint, fstype) in crate::metrics::all_partitions() {
        println!("{mountpoint:<40}  {fstype}");
    }
    match crate::disk_extra::zfs_pool_list() {
        Ok(pools) if !pools.is_empty() => {
            log!("All ZFS Pools:");
            println!(
                "{:<20}  {:>16}  {:>16}  {:>16}",
                "Pool", "Size", "Alloc", "Free"
            );
            for p in pools {
                println!(
                    "{:<20}  {:>16}  {:>16}  {:>16}",
                    p.name, p.size, p.alloc, p.free
                );
            }
        }
        Ok(_) | Err(crate::disk_extra::ZpoolError::NotFound) => {}
        Err(e) => log!("Failed to list ZFS pools: {e}"),
    }
    log!(
        "Monitoring Mountpoints: {:?}",
        crate::metrics::disk_list(cfg)
    );
    for mp in crate::metrics::disk_mountpoints(cfg) {
        if let Some((limit, used)) =
            crate::disk_extra::btrfs_quota_for(&mp, cfg.disable_btrfs_quota)
        {
            log!(
                "btrfs qgroup quota for {mp}: limit={} used={} (limit={limit} used={used} bytes)",
                human_bytes(limit),
                human_bytes(used)
            );
        }
    }
    // The quota scan runs in the background: trigger it, then wait for it so
    // the figure shown is the one that will be reported.
    if !cfg.disk_total.trim().is_empty() {
        let _ = crate::metrics::disk(cfg);
        crate::disk_extra::wait_for_disk_scan(std::time::Duration::from_secs(180));
    }
    let (total, used) = crate::metrics::disk(cfg);
    log!(
        "Reported disk: total={} used={} (total={total} used={used} bytes)",
        human_bytes(total),
        human_bytes(used)
    );
}

pub fn check_mem(cfg: &Config) {
    log!("--- Memory Check ---");
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        log!("--- /proc/meminfo ---");
        for key in [
            "MemTotal",
            "MemFree",
            "MemAvailable",
            "Buffers",
            "Cached",
            "SwapTotal",
            "SwapFree",
            "SwapCached",
            "Shmem",
            "SReclaimable",
            "Zswap",
            "Zswapped",
        ] {
            let kb: u64 = text
                .lines()
                .find(|l| l.split(':').next() == Some(key))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            log!("{:<13} {} MiB", format!("{key}:"), kb / 1024);
        }
        log!("---------------------");
    }
    log!("--- Current Configured ---");
    let ((total, used), _) = crate::metrics::memory(cfg);
    let mode = if cfg.memory_include_cache {
        "include-cache"
    } else {
        "htop-like"
    };
    log!(
        "[{mode}] Total: {total} bytes ({} MiB), Used: {used} bytes ({} MiB)",
        total / (1 << 20),
        used / (1 << 20)
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn human() {
        assert_eq!(super::human_bytes(512), "512 B");
        assert_eq!(super::human_bytes(1536), "1.50 KiB");
        assert_eq!(super::human_bytes(5 << 30), "5.00 GiB");
    }
}
