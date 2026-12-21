//! Linux GPU monitoring, ported from the Go agent (monitoring/unit/gpu*.go).
//!
//! `gpu_name` is the basic-info `gpu_name` (lspci, then /sys/class/drm);
//! `report` is the report's `gpu` field for --gpu (nvidia-smi, else
//! rocm-smi, else amdgpu sysfs).

use serde_json::{Value, json};
use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const NONE: &str = "None";

#[derive(Debug, Clone, Default, PartialEq)]
struct GpuInfo {
    name: String,
    memory_total: u64,
    memory_used: u64,
    utilization: f64,
    temperature: f64,
}

// ---------------------------------------------------------------- gpu_name

/// monitoring.GpuName(): lspci first, then the DRM devices in sysfs. Not
/// cached, like Go.
pub fn gpu_name() -> String {
    let name = match Command::new("lspci").output() {
        Ok(out) if out.status.success() => lspci_gpu_names(&String::from_utf8_lossy(&out.stdout)),
        _ => NONE.to_string(),
    };
    if name != NONE {
        name
    } else {
        sysfs_drm_gpu_names()
    }
}

/// formatGPUNameList: de-duplicates in first-seen order as "name × count".
fn format_gpu_name_list(names: &[String]) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for name in names.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
        match counts.iter_mut().find(|(n, _)| *n == name) {
            Some((_, count)) => *count += 1,
            None => counts.push((name, 1)),
        }
    }
    if counts.is_empty() {
        return NONE.to_string();
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|&(name, count)| {
            if count > 1 {
                format!("{name} × {count}")
            } else {
                name.to_string()
            }
        })
        .collect();
    parts.join(", ")
}

/// getFromLspci: display devices from known GPU vendors, else any display
/// device that is not a virtual adapter.
fn lspci_gpu_names(output: &str) -> String {
    const VENDORS: [&str; 8] = [
        "nvidia",
        "amd",
        "radeon",
        "intel",
        "arc",
        "snap",
        "qualcomm",
        "snapdragon",
    ];
    let display: Vec<(&str, String)> = output
        .split('\n')
        .map(|line| (line, line.to_lowercase()))
        .filter(|(_, lower)| ["vga", "3d", "display"].iter().any(|k| lower.contains(k)))
        .collect();
    let keep = |line: &str| {
        Some(lspci_name(line).to_string()).filter(|n| !n.is_empty() && !is_excluded_lspci_name(n))
    };
    let preferred: Vec<String> = display
        .iter()
        .filter(|(_, lower)| VENDORS.iter().any(|v| lower.contains(v)))
        .filter_map(|(line, _)| keep(line))
        .collect();
    if !preferred.is_empty() {
        return format_gpu_name_list(&preferred);
    }
    let any: Vec<String> = display.iter().filter_map(|(line, _)| keep(line)).collect();
    format_gpu_name_list(&any)
}

/// The text after the last colon, without a trailing "(rev xx)".
fn lspci_name(line: &str) -> &str {
    let Some(idx) = line.rfind(':') else {
        return "";
    };
    let name = line[idx + 1..].trim();
    name.rfind('(').map_or(name, |p| name[..p].trim())
}

/// The Go exclude patterns: ^1111, (?i)^cirrus logic (cl[-\s]?)?gd 5,
/// (?i)virtio, (?i)vmware, (?i)qxl, (?i)hyper-v.
fn is_excluded_lspci_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    let cirrus_gd5 = lower.strip_prefix("cirrus logic ").is_some_and(|rest| {
        let rest = rest.strip_prefix("cl").map_or(rest, |r| {
            r.strip_prefix(['-', ' ', '\t', '\n', '\r', '\x0c'])
                .unwrap_or(r)
        });
        rest.starts_with("gd 5")
    });
    name.starts_with("1111")
        || cirrus_gd5
        || ["virtio", "vmware", "qxl", "hyper-v"]
            .iter()
            .any(|p| lower.contains(p))
}

/// getFromSysfsDRM: names derived from each DRM card's driver and device tree.
fn sysfs_drm_gpu_names() -> String {
    const EXCLUDED_DRIVERS: [&str; 11] = [
        "virtio-pci",
        "virtio_gpu",
        "bochs-drm",
        "qxl",
        "vmwgfx",
        "cirrus",
        "vboxvideo",
        "hyperv_fb",
        "simpledrm",
        "simplefb",
        "cirrus-qemu",
    ];
    let mut names = Vec::new();
    for card in drm_cards() {
        let device = card.join("device");
        let Some(driver) = driver_name(&device) else {
            continue;
        };
        if EXCLUDED_DRIVERS.contains(&driver.as_str()) {
            continue;
        }
        let model = fs::read(device.join("of_node/compatible"))
            .map_or(String::new(), |raw| parse_soc_model(&driver, &raw));
        let name = if !model.is_empty() {
            model
        } else {
            match driver.as_str() {
                "vc4" | "vc4-drm" => "Broadcom VideoCore IV/VI (Raspberry Pi)".to_string(),
                "v3d" | "v3d-drm" => "Broadcom V3D (Raspberry Pi 4/5)".to_string(),
                "msm" | "msm_drm" => "Qualcomm Adreno (Unknown Model)".to_string(),
                "panfrost" => "ARM Mali (Panfrost)".to_string(),
                "lima" => "ARM Mali (Lima)".to_string(),
                "sun4i-drm" | "sunxi-drm" => "Allwinner Display Engine".to_string(),
                "tegra" => "NVIDIA Tegra".to_string(),
                "ast" => "ASPEED Technology, Inc. ASPEED Graphics Family".to_string(),
                "i915" | "i915-drm" => "Intel Integrated Graphics".to_string(),
                "mgag200" => "Matrox G200 Series".to_string(),
                other => format!("Direct Render Manager {other}"),
            }
        };
        let name = name.trim();
        let lower = name.to_lowercase();
        if !name.is_empty()
            && !["virtio", "vmware", "qxl", "hyper-v", "cirrus"]
                .iter()
                .any(|p| lower.contains(p))
        {
            names.push(name.to_string());
        }
    }
    if !names.is_empty() {
        return format_gpu_name_list(&names);
    }
    match fs::read("/sys/firmware/devicetree/base/model") {
        Ok(model) if String::from_utf8_lossy(&model).contains("Raspberry Pi") => {
            "Broadcom VideoCore (Integrated)".to_string()
        }
        _ => NONE.to_string(),
    }
}

/// parseSocModel: a friendly model from a device-tree "compatible" list.
fn parse_soc_model(driver: &str, raw: &[u8]) -> String {
    let lower = String::from_utf8_lossy(raw)
        .replace('\0', " ")
        .to_lowercase();
    let sep = ['-', '_'];
    if driver == "msm" || lower.contains("adreno") {
        // adreno[-_](\d+)
        return capture(&lower, "adreno", |r| {
            ascii_run(r.strip_prefix(sep)?, |b| b.is_ascii_digit())
        })
        .map_or("Qualcomm Adreno".to_string(), |n| {
            format!("Qualcomm Adreno {n}")
        });
    }
    if matches!(driver, "panfrost" | "lima") || lower.contains("mali") {
        // mali[-_]([a-z]\d+)
        return capture(&lower, "mali", |r| {
            let r = r.strip_prefix(sep)?;
            let digits = ascii_run(r.get(1..)?, |b| b.is_ascii_digit())?;
            r.as_bytes()[0]
                .is_ascii_lowercase()
                .then(|| &r[..1 + digits.len()])
        })
        .map_or("ARM Mali".to_string(), |m| {
            format!("ARM Mali {}", m.to_uppercase())
        });
    }
    let first_chip = |chips: &[(&str, &str)]| {
        chips
            .iter()
            .find(|(chip, _)| lower.contains(chip))
            .map(|(_, name)| name.to_string())
    };
    if matches!(driver, "vc4" | "vc4-drm" | "v3d")
        && let Some(name) = first_chip(&[
            ("bcm2712", "Broadcom VideoCore VII (Pi 5)"),
            ("bcm2711", "Broadcom VideoCore VI (Pi 4)"),
            ("bcm2837", "Broadcom VideoCore IV"),
            ("bcm2835", "Broadcom VideoCore IV"),
        ])
    {
        return name;
    }
    if ["allwinner", "sun50i", "sun8i"]
        .iter()
        .any(|k| lower.contains(k))
    {
        // sun\d+i-([a-z0-9]+)
        return capture(&lower, "sun", |r| {
            let digits = ascii_run(r, |b| b.is_ascii_digit())?;
            ascii_run(r[digits.len()..].strip_prefix("i-")?, |b| {
                b.is_ascii_lowercase() || b.is_ascii_digit()
            })
        })
        .map_or("Allwinner Display Engine".to_string(), |m| {
            format!("Allwinner {}", m.to_uppercase())
        });
    }
    if driver == "tegra"
        && let Some(name) = first_chip(&[
            ("tegra194", "NVIDIA Tegra Xavier"),
            ("tegra234", "NVIDIA Orin"),
            ("tegra210", "NVIDIA Tegra X1"),
        ])
    {
        return name;
    }
    String::new()
}

/// The capture of the leftmost match of a pattern that starts with the literal
/// `prefix`; `rest` matches what follows each occurrence.
fn capture<'a>(
    s: &'a str,
    prefix: &str,
    rest: impl Fn(&'a str) -> Option<&'a str>,
) -> Option<&'a str> {
    s.match_indices(prefix)
        .find_map(|(i, _)| rest(&s[i + prefix.len()..]))
}

/// The longest non-empty prefix of `s` made of ASCII bytes accepted by `pred`.
fn ascii_run(s: &str, pred: fn(&u8) -> bool) -> Option<&str> {
    let n = s
        .as_bytes()
        .iter()
        .take_while(|b| b.is_ascii() && pred(b))
        .count();
    (n > 0).then(|| &s[..n])
}

// ---------------------------------------------------------------- report

#[derive(Clone, Copy)]
enum Vendor {
    Amd,
    Nvidia,
}

/// Go's package-level vendorType: NVIDIA when nvidia-smi yields usable data,
/// otherwise AMD. Decided once, on first use.
fn vendor() -> Vendor {
    static VENDOR: OnceLock<Vendor> = OnceLock::new();
    *VENDOR.get_or_init(|| {
        if nvidia_info().is_some() {
            Vendor::Nvidia
        } else {
            Vendor::Amd
        }
    })
}

/// The report's "gpu" field with --gpu: per-device details, else the model
/// list, else nothing (the Go agent's data.GPU).
pub fn report() -> Option<Value> {
    let Some(infos) = detailed_info() else {
        return detailed_host()
            .filter(|m| !m.is_empty())
            .map(|models| json!({ "models": models }));
    };
    if infos.is_empty() {
        return None;
    }
    let average = infos.iter().map(|i| i.utilization).sum::<f64>() / infos.len() as f64;
    let devices: Vec<Value> = infos
        .iter()
        .map(|i| {
            json!({
                "name": i.name,
                "memory_total": i.memory_total,
                "memory_used": i.memory_used,
                "utilization": i.utilization,
                "temperature": i.temperature,
            })
        })
        .collect();
    Some(json!({ "count": infos.len(), "average_usage": average, "detailed_info": devices }))
}

/// GetDetailedGPUInfo.
fn detailed_info() -> Option<Vec<GpuInfo>> {
    match vendor() {
        Vendor::Nvidia => nvidia_info(),
        Vendor::Amd => rocm_info()
            .filter(|i| !i.is_empty())
            .or_else(amd_sysfs_info),
    }
}

/// GetDetailedGPUHost: the model names.
fn detailed_host() -> Option<Vec<String>> {
    let names = |infos: Vec<GpuInfo>| -> Vec<String> {
        infos
            .into_iter()
            .map(|i| i.name)
            .filter(|n| !n.is_empty())
            .collect()
    };
    match vendor() {
        Vendor::Nvidia => nvidia_info().map(names),
        Vendor::Amd => rocm_info()
            .map(names)
            .filter(|n| !n.is_empty())
            .or_else(|| amd_sysfs_info().map(names)),
    }
}

// ---------------------------------------------------------------- nvidia-smi

fn nvidia_info() -> Option<Vec<GpuInfo>> {
    let bin = resolve_bin("/usr/bin/nvidia-smi", "nvidia-smi")?;
    let args = [
        "--query-gpu=name,memory.total,memory.used,utilization.gpu,temperature.gpu",
        "--format=csv,noheader,nounits",
    ];
    parse_nvidia_csv(&combined_output(&bin, &args)?)
}

fn parse_nvidia_csv(data: &[u8]) -> Option<Vec<GpuInfo>> {
    let text = String::from_utf8_lossy(data);
    if text.trim().is_empty() {
        return None;
    }
    let mut infos = Vec::new();
    for line in text.split('\n').map(str::trim).filter(|l| !l.is_empty()) {
        // Split from the right so a comma inside the GPU name survives.
        let parts: Vec<&str> = line.rsplitn(5, ',').map(str::trim).collect();
        let &[temp, util, used, total, name] = parts.as_slice() else {
            return None;
        };
        if name.is_empty() {
            return None;
        }
        infos.push(GpuInfo {
            name: name.to_string(),
            memory_total: available(total).and_then(parse_memory_mib).unwrap_or(0),
            memory_used: available(used).and_then(parse_memory_mib).unwrap_or(0),
            utilization: available(util).and_then(parse_percentage).unwrap_or(0.0),
            temperature: available(temp).and_then(parse_temperature).unwrap_or(0.0),
        });
    }
    (!infos.is_empty()).then_some(infos)
}

/// The field unless nvidia-smi reports it as unavailable.
fn available(field: &str) -> Option<&str> {
    let unavailable = field.is_empty()
        || ["N/A", "[N/A]", "[Not Supported]"]
            .iter()
            .any(|u| field.eq_ignore_ascii_case(u));
    (!unavailable).then_some(field)
}

/// Trims `value` and one trailing `unit`; empty means zero (the shape shared
/// by the Go parse*Value helpers).
fn parse_unit<T: Default>(value: &str, unit: &str, parse: impl Fn(&str) -> Option<T>) -> Option<T> {
    let v = value.trim();
    let v = v.strip_suffix(unit).unwrap_or(v).trim();
    if v.is_empty() {
        Some(T::default())
    } else {
        parse(v)
    }
}

/// strconv.ParseUint(s, 10, 64), which unlike Rust rejects a leading '+'.
fn parse_uint(s: &str) -> Option<u64> {
    if s.starts_with('+') {
        None
    } else {
        s.parse().ok()
    }
}

fn parse_float(s: &str) -> Option<f64> {
    s.parse().ok()
}

fn parse_percentage(value: &str) -> Option<f64> {
    parse_unit(value, "%", parse_float)
}

/// "1024 MiB" or "1024" to bytes.
fn parse_memory_mib(value: &str) -> Option<u64> {
    parse_unit(value, "MiB", |v| {
        let mib = parse_uint(v).or_else(|| {
            parse_float(v)
                .filter(|f| f.is_finite() && *f >= 0.0)
                .map(|f| f as u64)
        })?;
        Some(mib.wrapping_mul(1024 * 1024))
    })
}

fn parse_temperature(value: &str) -> Option<f64> {
    parse_unit(value, "C", |v| {
        parse_float(v).filter(|t| t.is_finite() && *t >= 0.0)
    })
}

// ---------------------------------------------------------------- rocm-smi

fn rocm_info() -> Option<Vec<GpuInfo>> {
    let bin = resolve_bin("/opt/rocm/bin/rocm-smi", "rocm-smi")?;
    parse_rocm_json(&combined_output(&bin, &["--showallinfo", "--json"])?)
}

/// One entry per "card*" object. Go walks a map here, so its order is random;
/// this walks the keys in sorted order.
fn parse_rocm_json(data: &[u8]) -> Option<Vec<GpuInfo>> {
    let root: Value = serde_json::from_slice(data).ok()?;
    let cards = root
        .as_object()?
        .iter()
        .filter(|(k, _)| k.starts_with("card"))
        .filter_map(|(_, v)| v.as_object());
    let infos = cards.map(|card| {
        let field = |key: &str| card.get(key).and_then(Value::as_str);
        GpuInfo {
            name: field("Card series").unwrap_or_default().to_string(),
            utilization: field("GPU use (%)")
                .and_then(parse_percentage)
                .unwrap_or(0.0),
            memory_used: field("VRAM Total Used Memory (B)")
                .and_then(|v| parse_unit(v, "", parse_uint))
                .unwrap_or(0),
            memory_total: field("VRAM Total Memory (B)")
                .and_then(|v| parse_unit(v, "", parse_uint))
                .unwrap_or(0),
            temperature: field("Temperature (Sensor junction) (C)")
                .and_then(|v| parse_unit(v, "C", parse_uint))
                .unwrap_or(0) as f64,
        }
    });
    Some(infos.collect())
}

// ---------------------------------------------------------------- amdgpu sysfs

/// getAMDSysfsDetailedInfo: amdgpu cards that expose gpu_busy_percent.
fn amd_sysfs_info() -> Option<Vec<GpuInfo>> {
    let mut cards: Vec<GpuInfo> = drm_cards()
        .into_iter()
        .filter_map(|card| {
            let dev = card.join("device");
            if driver_name(&dev)? != "amdgpu" {
                return None;
            }
            Some(GpuInfo {
                utilization: read_trimmed(&dev.join("gpu_busy_percent"))
                    .and_then(|s| parse_float(&s))?,
                name: ["product_name", "product_description"]
                    .iter()
                    .filter_map(|f| read_trimmed(&dev.join(f)))
                    .find(|n| !n.is_empty())
                    .unwrap_or_default(),
                temperature: amd_sysfs_temperature(&dev) as f64,
                memory_total: read_uint(&dev.join("mem_info_vram_total")).unwrap_or(0),
                memory_used: read_uint(&dev.join("mem_info_vram_used")).unwrap_or(0),
            })
        })
        .collect();
    if cards.is_empty() {
        return None;
    }
    let mut fallback: Option<String> = None;
    for card in cards
        .iter_mut()
        .filter(|c| c.name.is_empty() || c.name == NONE)
    {
        let name = fallback.get_or_insert_with(gpu_name);
        card.name = if name.is_empty() || name == NONE {
            "AMD GPU".to_string()
        } else {
            name.clone()
        };
    }
    Some(cards)
}

/// readAMDSysfsTemperature: the junction or edge sensor, else the first
/// readable one, in whole degrees Celsius.
fn amd_sysfs_temperature(dev: &Path) -> u64 {
    let mut fallback = 0;
    let hwmon_root = dev.join("hwmon");
    for hwmon in glob(&hwmon_root, "hwmon", "") {
        let hwmon = hwmon_root.join(hwmon);
        for label_file in glob(&hwmon, "temp", "_label") {
            let Some(label) = read_trimmed(&hwmon.join(&label_file)) else {
                continue;
            };
            let stem = &label_file[..label_file.len() - "_label".len()];
            let Some(milli) = read_uint(&hwmon.join(format!("{stem}_input"))) else {
                continue;
            };
            let label = label.to_lowercase();
            if label.contains("junction") || label.contains("edge") {
                return milli / 1000;
            }
            if fallback == 0 {
                fallback = milli / 1000;
            }
        }
        if fallback == 0
            && let Some(milli) = glob(&hwmon, "temp", "_input")
                .iter()
                .find_map(|f| read_uint(&hwmon.join(f)))
        {
            fallback = milli / 1000;
        }
    }
    fallback
}

// ---------------------------------------------------------------- helpers

/// /sys/class/drm/card<N>, sorted like filepath.Glob.
fn drm_cards() -> Vec<PathBuf> {
    let root = Path::new("/sys/class/drm");
    glob(root, "card", "")
        .into_iter()
        .filter(|n| n.len() > 4 && n[4..].bytes().all(|b| b.is_ascii_digit()))
        .map(|n| root.join(n))
        .collect()
}

/// The base name of a sysfs device's driver symlink.
fn driver_name(device: &Path) -> Option<String> {
    let link = fs::read_link(device.join("driver")).ok()?;
    Some(link.file_name()?.to_string_lossy().into_owned())
}

/// The sorted names in `dir` matching `{prefix}*{suffix}`, like filepath.Glob.
fn glob(dir: &Path, prefix: &str, suffix: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            n.len() >= prefix.len() + suffix.len() && n.starts_with(prefix) && n.ends_with(suffix)
        })
        .collect();
    names.sort();
    names
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read(path)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
}

fn read_uint(path: &Path) -> Option<u64> {
    parse_uint(&read_trimmed(path)?)
}

/// Go's Start(): the default path unless it does not exist, then $PATH.
fn resolve_bin(default: &str, name: &str) -> Option<PathBuf> {
    match fs::metadata(default) {
        Err(e) if e.kind() == ErrorKind::NotFound => look_path(name),
        _ => Some(PathBuf::from(default)),
    }
}

/// exec.LookPath: the first executable file on $PATH; like Go, a match in a
/// relative directory is refused rather than skipped.
fn look_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        let candidate = dir.join(name);
        let executable = fs::metadata(&candidate)
            .is_ok_and(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0);
        if executable {
            return candidate.is_absolute().then_some(candidate);
        }
    }
    None
}

/// cmd.CombinedOutput(): stdout and stderr interleaved through one pipe; None
/// when the tool cannot start or exits unsuccessfully. No timeout, like Go.
fn combined_output(bin: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let (mut reader, writer) = std::io::pipe().ok()?;
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(writer.try_clone().ok()?)
        .stderr(writer)
        .spawn()
        .ok()?;
    let mut out = Vec::new();
    let read = reader.read_to_end(&mut out);
    let status = child.wait().ok()?;
    (read.is_ok() && status.success()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_temperature_value() {
        for (input, want) in [
            ("76 C", Some(76.0)),
            ("76.30 C", Some(76.30)),
            ("86.53 C", Some(86.53)),
            (" N/A ", None),
            ("-0.25 C", None),
            ("NaN", None),
            ("+Inf", None),
        ] {
            assert_eq!(parse_temperature(input), want, "{input:?}");
        }
    }

    #[test]
    fn nvidia_smi_csv_parsing() {
        let csv = b"NVIDIA GeForce RTX 4090, 24564, 2048, 35, 52\r\nNVIDIA, Tesla T4, 15360, [Not Supported], [N/A], N/A\r\n";
        let infos = parse_nvidia_csv(csv).expect("valid csv");
        let names: Vec<&str> = infos.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["NVIDIA GeForce RTX 4090", "NVIDIA, Tesla T4"]);
        let usages: Vec<f64> = infos.iter().map(|i| i.utilization).collect();
        assert_eq!(usages, [35.0, 0.0]);
        assert_eq!(
            (
                infos[0].memory_total,
                infos[0].memory_used,
                infos[0].temperature
            ),
            (24564 << 20, 2048 << 20, 52.0)
        );
        assert_eq!(
            infos[1],
            GpuInfo {
                name: "NVIDIA, Tesla T4".into(),
                memory_total: 15360 << 20,
                ..Default::default()
            }
        );
        assert!(parse_nvidia_csv(b"   \n").is_none());
        assert!(parse_nvidia_csv(b"bad, line").is_none());
    }

    #[test]
    fn format_name_list() {
        let names = [
            "NVIDIA GeForce RTX 4090",
            "NVIDIA GeForce RTX 4090",
            "AMD Radeon RX 7900 XTX",
        ]
        .map(String::from);
        assert_eq!(
            format_gpu_name_list(&names),
            "NVIDIA GeForce RTX 4090 × 2, AMD Radeon RX 7900 XTX"
        );
        assert_eq!(format_gpu_name_list(&[" ".to_string()]), "None");
    }

    #[test]
    fn host_gpu_name() {
        let name = gpu_name();
        assert!(!name.is_empty() && name != "Unknown", "{name:?}");
    }

    #[test]
    fn lspci_parsing() {
        let rtx = "01:00.0 VGA compatible controller: NVIDIA Corporation GA102 [GeForce RTX 3090] (rev a1)\n";
        let out = format!("00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n{rtx}{rtx}");
        assert_eq!(
            lspci_gpu_names(&out),
            "NVIDIA Corporation GA102 [GeForce RTX 3090] × 2"
        );
        assert_eq!(
            lspci_gpu_names("00:02.0 VGA compatible controller: Cirrus Logic CL-GD 5446\n"),
            "None"
        );
        assert_eq!(
            lspci_gpu_names("00:01.0 VGA compatible controller: Device 1234:1111 (rev 02)\n"),
            "None"
        );
        let aspeed = "07:00.0 VGA compatible controller: ASPEED Technology, Inc. ASPEED Graphics Family (rev 30)";
        assert_eq!(
            lspci_gpu_names(aspeed),
            "ASPEED Technology, Inc. ASPEED Graphics Family"
        );
    }

    #[test]
    fn soc_models() {
        assert_eq!(
            parse_soc_model("msm", b"qcom,adreno-750.1\0qcom,adreno"),
            "Qualcomm Adreno 750"
        );
        assert_eq!(parse_soc_model("msm", b"qcom,adreno"), "Qualcomm Adreno");
        assert_eq!(
            parse_soc_model("panfrost", b"rockchip,rk3588-mali\0arm,mali-g610"),
            "ARM Mali G610"
        );
        assert_eq!(
            parse_soc_model("sun4i-drm", b"allwinner,sun50i-h6-display-engine"),
            "Allwinner H6"
        );
        assert_eq!(
            parse_soc_model("vc4", b"brcm,bcm2711-vc5"),
            "Broadcom VideoCore VI (Pi 4)"
        );
        assert_eq!(
            parse_soc_model("tegra", b"nvidia,tegra234-host1x"),
            "NVIDIA Orin"
        );
        assert_eq!(parse_soc_model("i915", b""), "");
    }

    #[test]
    fn rocm_json_parsing() {
        let data = br#"{"card0": {"Card series": "Radeon RX 7900 XTX", "GPU use (%)": "12", "VRAM Total Memory (B)": "25753026560", "VRAM Total Used Memory (B)": "1048576", "Temperature (Sensor junction) (C)": "51.0"}, "system": {}}"#;
        let infos = parse_rocm_json(data).expect("valid json");
        assert_eq!(infos.len(), 1);
        // "51.0" is not an unsigned integer, so Go leaves the temperature at 0.
        let want = GpuInfo {
            name: "Radeon RX 7900 XTX".into(),
            memory_total: 25753026560,
            memory_used: 1048576,
            utilization: 12.0,
            temperature: 0.0,
        };
        assert_eq!(infos[0], want);
        assert!(parse_rocm_json(b"WARNING: something\n{}").is_none());
    }

    #[test]
    fn amd_sysfs_detailed_info() {
        // Skipped (passes) on hosts without amdgpu sysfs metrics, like Go.
        for info in amd_sysfs_info().unwrap_or_default() {
            assert!(!info.name.is_empty() && info.memory_total > 0, "{info:?}");
        }
    }

    #[test]
    fn detailed_report() {
        let Some(report) = report() else { return };
        for device in report["detailed_info"].as_array().into_iter().flatten() {
            let usage = device["utilization"].as_f64().unwrap_or(-1.0);
            assert!((0.0..=100.0).contains(&usage), "{device}");
        }
    }
}
