//! Readers for `/proc` and `/sys`. Each value has a pure parser (unit
//! tested with real samples) and a reader that resolves paths under a
//! configurable root, so tests can point it at a fake tree.
//!
//! Anything missing on a given board or kernel reads as `None`.

use std::fs;
use std::path::{Path, PathBuf};

use ruddi_common::proto::{DiskReading, LoadReading, MemoryReading, PressureReading, ZramReading};

/// Resolves absolute system paths under a root (normally `/`).
#[derive(Debug, Clone)]
pub struct SysRoot(PathBuf);

impl SysRoot {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self(root.into())
    }

    /// `p` must be absolute, e.g. `/proc/meminfo`.
    pub fn path(&self, p: &str) -> PathBuf {
        self.0.join(p.trim_start_matches('/'))
    }

    /// Reads a small text file; `None` if missing or unreadable.
    pub fn read(&self, p: &str) -> Option<String> {
        read_small(&self.path(p))
    }
}

fn read_small(path: &Path) -> Option<String> {
    let bytes = ruddi_common::fsutil::read_limited(path, 64 * 1024).ok()?;
    String::from_utf8(bytes).ok()
}

pub fn parse_meminfo(text: &str) -> Option<MemoryReading> {
    let mut total = None;
    let mut avail = None;
    let mut swap_total = None;
    let mut swap_free = None;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(key), Some(val)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(kib) = val.parse::<u64>() else {
            continue;
        };
        let bytes = kib.saturating_mul(1024);
        match key {
            "MemTotal:" => total = Some(bytes),
            "MemAvailable:" => avail = Some(bytes),
            "SwapTotal:" => swap_total = Some(bytes),
            "SwapFree:" => swap_free = Some(bytes),
            _ => {}
        }
    }
    Some(MemoryReading {
        total_bytes: total?,
        available_bytes: avail?,
        swap_total_bytes: swap_total.unwrap_or(0),
        swap_free_bytes: swap_free.unwrap_or(0),
    })
}

/// `/sys/block/zram0/mm_stat`: orig_data_size compr_data_size mem_used_total ...
pub fn parse_mm_stat(text: &str) -> Option<ZramReading> {
    let mut it = text.split_whitespace().map(|v| v.parse::<u64>().ok());
    Some(ZramReading {
        orig_bytes: it.next()??,
        compr_bytes: it.next()??,
        used_bytes: it.next()??,
    })
}

/// `/proc/pressure/memory`.
pub fn parse_psi(text: &str) -> Option<PressureReading> {
    fn field(line: &str, name: &str) -> Option<f32> {
        line.split_whitespace()
            .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('=')?.parse().ok())
    }
    let some = text.lines().find(|l| l.starts_with("some "))?;
    let full = text.lines().find(|l| l.starts_with("full "));
    Some(PressureReading {
        some_avg10: field(some, "avg10")?,
        some_avg60: field(some, "avg60")?,
        some_avg300: field(some, "avg300")?,
        full_avg60: full.and_then(|l| field(l, "avg60")).unwrap_or(0.0),
    })
}

pub fn parse_loadavg(text: &str, cpus: u32) -> Option<LoadReading> {
    let mut it = text.split_whitespace().map(|v| v.parse::<f32>().ok());
    Some(LoadReading {
        avg1: it.next()??,
        avg5: it.next()??,
        avg15: it.next()??,
        cpus,
    })
}

/// `/proc/uptime`: seconds since boot.
pub fn parse_uptime(text: &str) -> Option<u64> {
    let secs: f64 = text.split_whitespace().next()?.parse().ok()?;
    // Truncation is intended; uptime is shown in whole seconds.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Some(secs.max(0.0) as u64)
}

/// `rauc.slot=` from the kernel command line.
pub fn parse_boot_slot(cmdline: &str) -> Option<String> {
    cmdline
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("rauc.slot="))
        .filter(|v| !v.is_empty() && v.len() <= 16 && v.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_owned)
}

/// Device-tree model string (NUL-terminated in the file).
pub fn parse_model(raw: &str) -> Option<String> {
    let m = raw.trim_end_matches('\0').trim();
    (!m.is_empty()).then(|| m.chars().filter(|c| !c.is_control()).take(128).collect())
}

/// Millidegrees Celsius to degrees.
pub fn parse_millicelsius(text: &str) -> Option<f32> {
    let m: i32 = text.trim().parse().ok()?;
    #[allow(clippy::cast_precision_loss)]
    Some(m as f32 / 1000.0)
}

pub fn memory(root: &SysRoot) -> Option<MemoryReading> {
    parse_meminfo(&root.read("/proc/meminfo")?)
}

pub fn zram(root: &SysRoot) -> Option<ZramReading> {
    parse_mm_stat(&root.read("/sys/block/zram0/mm_stat")?)
}

pub fn pressure(root: &SysRoot) -> Option<PressureReading> {
    parse_psi(&root.read("/proc/pressure/memory")?)
}

pub fn load(root: &SysRoot, cpus: u32) -> Option<LoadReading> {
    parse_loadavg(&root.read("/proc/loadavg")?, cpus)
}

pub fn uptime(root: &SysRoot) -> Option<u64> {
    parse_uptime(&root.read("/proc/uptime")?)
}

pub fn boot_slot(root: &SysRoot) -> Option<String> {
    parse_boot_slot(&root.read("/proc/cmdline")?)
}

pub fn model(root: &SysRoot) -> Option<String> {
    root.read("/proc/device-tree/model")
        .or_else(|| root.read("/sys/firmware/devicetree/base/model"))
        .and_then(|m| parse_model(&m))
}

/// SoC temperature: the `cpu-thermal` zone if present, else zone 0.
pub fn temperature(root: &SysRoot) -> Option<f32> {
    let base = root.path("/sys/class/thermal");
    let mut zones: Vec<PathBuf> = fs::read_dir(&base)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("thermal_zone"))
        })
        .collect();
    zones.sort();
    let pick = zones
        .iter()
        .find(|z| read_small(&z.join("type")).is_some_and(|t| t.trim() == "cpu-thermal"))
        .or_else(|| zones.first())?;
    parse_millicelsius(&read_small(&pick.join("temp"))?)
}

/// Current under-voltage alarm from the `rpi_volt` hwmon device
/// (`raspberrypi-hwmon` driver). `None` on non-Pi hardware.
pub fn under_voltage(root: &SysRoot) -> Option<bool> {
    let base = root.path("/sys/class/hwmon");
    fs::read_dir(base)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .find_map(|e| {
            let dir = e.path();
            if read_small(&dir.join("name"))?.trim() != "rpi_volt" {
                return None;
            }
            Some(read_small(&dir.join("in0_lcrit_alarm"))?.trim() == "1")
        })
        .or_else(|| firmware_flags(root).map(|f| f & 1 != 0))
}

/// The firmware's `get_throttled` flags, on any Pi. Bits 0 to 3 are the
/// state now (under-voltage, frequency capped, throttled, soft temperature
/// limit), bits 16 to 19 the same since the start.
fn firmware_flags(root: &SysRoot) -> Option<u32> {
    let devices = root.path("/sys/bus/platform/drivers/raspberrypi-firmware");
    fs::read_dir(devices)
        .ok()?
        .filter_map(Result::ok)
        .find_map(|e| parse_hex(&read_small(&e.path().join("get_throttled"))?))
}

fn parse_hex(text: &str) -> Option<u32> {
    let t = text.trim();
    u32::from_str_radix(t.strip_prefix("0x").unwrap_or(t), 16).ok()
}

/// Whether the firmware slows the processor down now.
pub fn throttled(root: &SysRoot) -> Option<bool> {
    firmware_flags(root).map(|f| f & 0b1110 != 0)
}

/// Size and free space of the filesystem holding `path`.
pub fn disk(path: &Path) -> Option<DiskReading> {
    let s = rustix::fs::statvfs(path).ok()?;
    Some(DiskReading {
        total_bytes: s.f_blocks.saturating_mul(s.f_frsize),
        free_bytes: s.f_bavail.saturating_mul(s.f_frsize),
    })
}

pub fn cpu_count() -> u32 {
    std::thread::available_parallelism().map_or(1, |n| u32::try_from(n.get()).unwrap_or(1))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MEMINFO: &str = "MemTotal:         437752 kB\nMemFree:          201012 kB\nMemAvailable:     351220 kB\nBuffers:           17676 kB\nSwapTotal:        218876 kB\nSwapFree:         218876 kB\n";

    #[test]
    fn throttling_flags() {
        let dir = tempfile::tempdir().unwrap();
        let root = SysRoot::new(dir.path());
        assert_eq!(throttled(&root), None);
        assert_eq!(under_voltage(&root), None);
        let dev = dir
            .path()
            .join("sys/bus/platform/drivers/raspberrypi-firmware/soc:firmware");
        std::fs::create_dir_all(&dev).unwrap();
        for (text, slow, low) in [
            ("0\n", false, false),
            ("50000\n", false, false),
            ("50005\n", true, true),
            ("80008\n", true, false),
            ("0x1\n", false, true),
        ] {
            std::fs::write(dev.join("get_throttled"), text).unwrap();
            assert_eq!(throttled(&root), Some(slow), "{text}");
            assert_eq!(under_voltage(&root), Some(low), "{text}");
        }
    }

    #[test]
    fn meminfo() {
        let m = parse_meminfo(MEMINFO).unwrap();
        assert_eq!(m.total_bytes, 437_752 * 1024);
        assert_eq!(m.available_bytes, 351_220 * 1024);
        assert_eq!(m.swap_total_bytes, m.swap_free_bytes);
        assert!(parse_meminfo("garbage").is_none());
    }

    #[test]
    fn mm_stat() {
        let z = parse_mm_stat(
            "  4096000  1024000  1200000        0  1300000      12        0        0        0\n",
        )
        .unwrap();
        assert_eq!(
            (z.orig_bytes, z.compr_bytes, z.used_bytes),
            (4_096_000, 1_024_000, 1_200_000)
        );
        assert!(parse_mm_stat("1 2").is_none());
    }

    #[test]
    fn psi() {
        let p = parse_psi("some avg10=1.50 avg60=0.75 avg300=0.10 total=12345\nfull avg10=0.00 avg60=0.25 avg300=0.00 total=99\n").unwrap();
        assert_eq!(
            (p.some_avg10, p.some_avg60, p.some_avg300, p.full_avg60),
            (1.5, 0.75, 0.1, 0.25)
        );
        assert!(parse_psi("nothing").is_none());
    }

    #[test]
    fn loadavg_uptime_cmdline_model() {
        let l = parse_loadavg("0.52 0.58 0.59 1/123 4567\n", 4).unwrap();
        assert_eq!((l.avg1, l.avg5, l.avg15, l.cpus), (0.52, 0.58, 0.59, 4));
        assert_eq!(parse_uptime("3600.55 1200.00\n"), Some(3600));
        assert_eq!(
            parse_boot_slot("console=serial0,115200 root=/dev/mmcblk0p5 rauc.slot=A rootwait"),
            Some("A".into())
        );
        assert_eq!(parse_boot_slot("rauc.slot=../../x"), None);
        assert_eq!(parse_boot_slot("root=/dev/sda2"), None);
        assert_eq!(
            parse_model("Raspberry Pi Zero W Rev 1.1\0"),
            Some("Raspberry Pi Zero W Rev 1.1".into())
        );
        assert_eq!(parse_millicelsius("48312\n"), Some(48.312));
    }

    #[test]
    fn fake_sysfs_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = SysRoot::new(dir.path());
        let mk = |p: &str, content: &str| {
            let full = root.path(p);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, content).unwrap();
        };
        mk("/sys/class/thermal/thermal_zone0/type", "gpu-thermal\n");
        mk("/sys/class/thermal/thermal_zone0/temp", "40000\n");
        mk("/sys/class/thermal/thermal_zone1/type", "cpu-thermal\n");
        mk("/sys/class/thermal/thermal_zone1/temp", "61000\n");
        mk("/sys/class/hwmon/hwmon0/name", "cpu_thermal\n");
        mk("/sys/class/hwmon/hwmon1/name", "rpi_volt\n");
        mk("/sys/class/hwmon/hwmon1/in0_lcrit_alarm", "1\n");
        mk("/proc/meminfo", MEMINFO);
        assert_eq!(temperature(&root), Some(61.0));
        assert_eq!(under_voltage(&root), Some(true));
        assert!(memory(&root).is_some());
        assert!(zram(&root).is_none());
        assert!(disk(dir.path()).is_some_and(|d| d.total_bytes > 0));
    }
}
