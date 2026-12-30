//! The memory limit systemd gives this process (`MemoryMax=`), so the
//! compiler can stop with a clear error before the kernel kills it.

use std::path::Path;

/// The `memory.max` of this process's cgroup (cgroup v2), in bytes. `None`
/// when there is no limit or it cannot be read.
pub fn cgroup_memory_max() -> Option<u64> {
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    memory_max_in(Path::new("/sys/fs/cgroup"), &cgroup)
}

/// `memory.max` for the unified-hierarchy entry (`0::/path`) of a
/// `/proc/self/cgroup` text, under `root`.
fn memory_max_in(root: &Path, cgroup: &str) -> Option<u64> {
    let path = cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))?
        .trim()
        .trim_start_matches('/');
    if path.split('/').any(|c| c == "..") {
        return None;
    }
    let text = std::fs::read_to_string(root.join(path).join("memory.max")).ok()?;
    text.trim().parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_limit_of_the_own_cgroup() {
        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("system.slice/ruddi-lists.service");
        std::fs::create_dir_all(&unit).unwrap();
        std::fs::write(unit.join("memory.max"), "134217728\n").unwrap();
        let cg = "0::/system.slice/ruddi-lists.service\n";
        assert_eq!(memory_max_in(dir.path(), cg), Some(128 << 20));
        std::fs::write(unit.join("memory.max"), "max\n").unwrap();
        assert_eq!(memory_max_in(dir.path(), cg), None);
        assert_eq!(memory_max_in(dir.path(), "1:name=systemd:/x\n"), None);
        assert_eq!(memory_max_in(dir.path(), "0::/../../etc\n"), None);
    }

    #[test]
    fn budget_for_the_lists_service() {
        // MemoryMax=128M in ruddi-lists.service: about 2.9 million rules.
        let n = crate::compile::rules_for_memory(128 << 20);
        assert!((2_800_000..3_000_000).contains(&n), "{n}");
        assert_eq!(crate::compile::rules_for_memory(1 << 20), 0);
    }
}
