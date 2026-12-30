//! The `bootsel` partition (partition 1, FAT): the only part of the card
//! that a person can open on any PC. sysd reads and writes a few files there
//! (`docs/provisioning.md`); `autoboot.txt` belongs to the image's tryboot
//! backend and is never touched here.
//!
//! The partition is mounted only for the moment it is needed, read-only
//! unless something must be written, and always under the same lock as the
//! tryboot backend, so the two can never write to it at the same time.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use rustix::fs::FlockOperation;
use rustix::mount::{MountFlags, UnmountFlags};

use crate::collect::SysRoot;

/// Shared with `/usr/lib/rauc/ruddi-tryboot-backend` in the image.
const LOCK_FILE: &str = "tryboot.lock";
const MOUNT_DIR: &str = "bootsel-sysd";

/// How to reach the partition.
#[derive(Debug, Clone)]
pub enum Bootsel {
    /// Find partition 1 of the disk the root file system is on.
    Partition { run_dir: PathBuf },
    /// Use a plain directory (tests).
    Dir(PathBuf),
}

/// The mounted partition. Unmounts (after a sync) when dropped.
#[derive(Debug)]
pub struct Mounted {
    dir: PathBuf,
    writable: bool,
    unmount: bool,
    _lock: Option<File>,
}

impl Bootsel {
    /// Mounts the partition. Waits for the lock.
    pub fn mount(&self, root: &SysRoot, writable: bool) -> io::Result<Mounted> {
        let run_dir = match self {
            Bootsel::Dir(d) => {
                return Ok(Mounted {
                    dir: d.clone(),
                    writable,
                    unmount: false,
                    _lock: None,
                });
            }
            Bootsel::Partition { run_dir } => run_dir,
        };
        std::fs::create_dir_all(run_dir)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(run_dir.join(LOCK_FILE))?;
        rustix::fs::flock(&lock, FlockOperation::LockExclusive)?;
        let device = partition(root, 1)?;
        let dir = run_dir.join(MOUNT_DIR);
        std::fs::create_dir_all(&dir)?;
        let mut flags =
            MountFlags::NOATIME | MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC;
        if !writable {
            flags |= MountFlags::RDONLY;
        }
        rustix::mount::mount(&device, &dir, "vfat", flags, c"umask=0077").map_err(|e| {
            io::Error::new(
                io::Error::from(e).kind(),
                format!("mounting {}: {e}", device.display()),
            )
        })?;
        Ok(Mounted {
            dir,
            writable,
            unmount: true,
            _lock: Some(lock),
        })
    }
}

impl Mounted {
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Writes a small text file and makes sure it is on the card. In place,
    /// without a temporary file: these files are only read by people, and
    /// FAT has no atomic replace worth the extra writes.
    pub fn write(&self, name: &str, text: &str) -> io::Result<()> {
        use io::Write;
        let mut f = File::create(self.path(name))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    }

    /// Removes a file; missing is fine.
    pub fn remove(&self, name: &str) -> io::Result<bool> {
        match std::fs::remove_file(self.path(name)) {
            Ok(()) => {
                ruddi_common::fsutil::sync_dir(&self.dir)?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Overwrites a file with zeros before removing it, so that the
    /// passwords in it are not left behind in the free space of the FAT.
    /// (The card's own wear levelling may still hold an old copy.)
    pub fn erase(&self, name: &str) -> io::Result<()> {
        use io::Write;
        let path = self.path(name);
        let len = std::fs::metadata(&path)?.len();
        let mut f = OpenOptions::new().write(true).open(&path)?;
        let zeros = [0u8; 4096];
        let mut left = len;
        while left > 0 {
            let n = left.min(zeros.len() as u64);
            let part = usize::try_from(n).ok().and_then(|n| zeros.get(..n));
            f.write_all(part.unwrap_or(&zeros))?;
            left -= n;
        }
        f.sync_all()?;
        drop(f);
        self.remove(name).map(|_| ())
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        if !self.unmount {
            return;
        }
        if self.writable {
            rustix::fs::sync();
        }
        if let Err(e) = rustix::mount::unmount(&self.dir, UnmountFlags::empty()) {
            tracing::warn!(error = %e, "could not unmount the boot selection partition");
            // Detach it at least, so that it cannot stay writable.
            let _ = rustix::mount::unmount(&self.dir, UnmountFlags::DETACH);
        }
    }
}

/// The device node of partition `number` on the disk that holds the root
/// file system. Read from sysfs, so it does not depend on udev having
/// created the `/dev/disk/by-partuuid` links yet.
pub fn partition(root: &SysRoot, number: u32) -> io::Result<PathBuf> {
    let not_found = |what: String| io::Error::new(io::ErrorKind::NotFound, what);
    let mountinfo = root
        .read("/proc/self/mountinfo")
        .ok_or_else(|| not_found("no /proc/self/mountinfo".into()))?;
    let dev = root_device(&mountinfo)
        .ok_or_else(|| not_found("the root file system is not on a partition".into()))?;
    // /sys/dev/block/179:5 -> .../block/mmcblk0/mmcblk0p5
    let own = std::fs::canonicalize(root.path(&format!("/sys/dev/block/{dev}")))?;
    if !own.join("partition").exists() {
        return Err(not_found(format!("{dev} is not a partition")));
    }
    let disk = own
        .parent()
        .ok_or_else(|| not_found("partition without a disk".into()))?;
    for entry in std::fs::read_dir(disk)? {
        let dir = entry?.path();
        let n = std::fs::read_to_string(dir.join("partition"))
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok());
        if n == Some(number)
            && let Some(name) = dir.file_name()
        {
            return Ok(root.path("/dev").join(name));
        }
    }
    Err(not_found(format!(
        "no partition {number} on {}",
        disk.display()
    )))
}

/// `major:minor` of what is mounted on `/`. The last matching line wins:
/// later mounts cover earlier ones.
fn root_device(mountinfo: &str) -> Option<&str> {
    mount_fields(mountinfo, "/").map(|(dev, _)| dev)
}

/// Whether something is mounted exactly on `dir`.
pub fn is_mounted(mountinfo: &str, dir: &Path) -> bool {
    dir.to_str()
        .is_some_and(|d| mount_fields(mountinfo, d).is_some())
}

fn mount_fields<'a>(mountinfo: &'a str, dir: &str) -> Option<(&'a str, &'a str)> {
    mountinfo.lines().rev().find_map(|l| {
        let mut f = l.split(' ');
        let dev = f.nth(2)?;
        let point = f.nth(1)?;
        (point == dir).then_some((dev, point))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MOUNTS: &str = "22 1 179:5 / / ro,relatime - squashfs /dev/root ro\n\
        24 22 0:22 / /proc rw - proc proc rw\n\
        30 22 179:7 / /data rw,noatime - ext4 /dev/mmcblk0p7 rw\n";

    #[test]
    fn reads_mountinfo() {
        assert_eq!(root_device(MOUNTS), Some("179:5"));
        assert!(is_mounted(MOUNTS, Path::new("/data")));
        assert!(!is_mounted(MOUNTS, Path::new("/dat")));
        assert!(!is_mounted("", Path::new("/data")));
    }

    #[test]
    fn finds_the_first_partition_through_sysfs() {
        let dir = tempfile::tempdir().unwrap();
        let root = SysRoot::new(dir.path());
        let disk = dir.path().join("sys/devices/mmc/block/mmcblk0");
        for n in [1, 5, 7] {
            let p = disk.join(format!("mmcblk0p{n}"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("partition"), format!("{n}\n")).unwrap();
        }
        std::fs::create_dir_all(dir.path().join("sys/dev/block")).unwrap();
        std::os::unix::fs::symlink(
            "../../devices/mmc/block/mmcblk0/mmcblk0p5",
            dir.path().join("sys/dev/block/179:5"),
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("proc/self")).unwrap();
        std::fs::write(dir.path().join("proc/self/mountinfo"), MOUNTS).unwrap();
        assert_eq!(
            partition(&root, 1).unwrap(),
            dir.path().join("dev/mmcblk0p1")
        );
        assert_eq!(
            partition(&root, 7).unwrap(),
            dir.path().join("dev/mmcblk0p7")
        );
        assert!(partition(&root, 3).is_err());
    }

    #[test]
    fn erase_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let b = Bootsel::Dir(dir.path().into());
        let m = b.mount(&SysRoot::new("/"), true).unwrap();
        m.write("provision.toml", &"secret ".repeat(1000)).unwrap();
        m.erase("provision.toml").unwrap();
        assert!(!m.path("provision.toml").exists());
        assert!(!m.remove("provision.toml").unwrap());
        m.write("setup-code.txt", "x").unwrap();
        assert!(m.remove("setup-code.txt").unwrap());
    }
}
