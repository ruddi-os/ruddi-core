//! A data partition that cannot be mounted (plan section 4.6, rule 5).
//!
//! The image checks and repairs the file system before it mounts `/data`.
//! If that fails, the device would run on default settings and could save
//! nothing. So: repair once more, else copy the settings into memory, make
//! a new file system and put them back.
//!
//! Only settings are saved, never history or lists: those come back by
//! themselves. Nothing here runs when `/data` is mounted.

use std::collections::BTreeMap;
use std::fs::{File, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ruddi_common::{fsutil, paths, unix_now};
use rustix::mount::{MountFlags, UnmountFlags};

use crate::state::Tools;
use crate::{bootsel, collect::SysRoot, exec};

/// Unix time of the last time `/data` was made again (drives a diagnostic).
pub const RECREATED_FILE: &str = "data-recreated";
/// Partition number of `/data` in the image's layout.
const PARTITION: u32 = 7;
/// Same label as the image gives it.
const LABEL: &str = "ruddi-data";
const MOUNT_UNIT: &str = "data.mount";
const FSCK_LIMIT: Duration = Duration::from_secs(1800);
const MKFS_LIMIT: Duration = Duration::from_secs(600);

/// What is worth saving, and how much of it.
const SAVE: [&str; 8] = [
    paths::CONFIG_SUBDIR,
    paths::SECRETS_SUBDIR,
    paths::API_SUBDIR,
    "network",
    "ssh",
    "rauc",
    "state",
    "dhcp",
];
const MAX_FILE: u64 = 2 * 1024 * 1024;
const MAX_TOTAL: u64 = 16 * 1024 * 1024;
const MAX_FILES: usize = 1000;

/// A file or directory held in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Saved {
    /// `None` for a directory.
    data: Option<Vec<u8>>,
    mode: u32,
    uid: u32,
    gid: u32,
}

type Tree = BTreeMap<PathBuf, Saved>;

/// What was done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovered {
    /// Repaired; everything is still there.
    Repaired,
    /// New file system with the settings that could be read (their number).
    Recreated(usize),
}

/// Brings `/data` back. `keep`: put the settings back (false after a
/// factory reset that could not erase everything).
pub fn recover(root: &SysRoot, tools: &Tools, run_dir: &Path, keep: bool) -> io::Result<Recovered> {
    let device = bootsel::partition(root, PARTITION)?;
    let result = recover_device(&device, tools, run_dir, keep)?;
    // The unit failed at boot; start it now that it can work.
    let _ = exec::run(&tools.systemctl, &["reset-failed"], Duration::from_secs(30));
    exec::run(
        &tools.systemctl,
        &["start", MOUNT_UNIT],
        Duration::from_secs(180),
    )?
    .ok("mounting the data partition")?;
    Ok(result)
}

fn recover_device(
    device: &Path,
    tools: &Tools,
    run_dir: &Path,
    keep: bool,
) -> io::Result<Recovered> {
    // A card that cannot even read this is dying: a new file system would
    // only destroy what a rescue tool might still get.
    let mut head = [0u8; 4096];
    File::open(device)?.read_exact(&mut head)?;
    let name = device.to_string_lossy();
    let mount_dir = run_dir.join("data-recovery");
    std::fs::create_dir_all(&mount_dir)?;

    if keep {
        let fsck = exec::run(&tools.e2fsck, &["-f", "-y", &name], FSCK_LIMIT)?;
        tracing::warn!(
            status = fsck.code,
            "checked the data partition: {}",
            fsck.last_line()
        );
        // 0: clean, 1: repaired, 2: repaired (a mounted root would need a restart).
        if fsck.code.is_some_and(|c| (0..=2).contains(&c))
            && Mount::new(device, &mount_dir, MountFlags::RDONLY, c"").is_ok()
        {
            return Ok(Recovered::Repaired);
        }
    }

    let mut saved = Tree::new();
    if keep {
        // `noload`: do not replay a journal that is part of the damage.
        match Mount::new(device, &mount_dir, MountFlags::RDONLY, c"noload") {
            Ok(_m) => {
                saved = save(&mount_dir);
                // Settings without an administrator: the device must ask
                // for a setup code again, or nobody could sign in.
                if !saved
                    .iter()
                    .any(|(p, s)| p.starts_with(paths::API_SUBDIR) && s.data.is_some())
                {
                    saved.remove(Path::new("state/setup-done"));
                }
            }
            Err(e) => tracing::error!(error = %e, "the old settings cannot be read"),
        }
    }
    tracing::warn!(files = saved.len(), "making a new data partition");
    exec::run(
        &tools.mkfs_ext4,
        &["-F", "-q", "-L", LABEL, &name],
        MKFS_LIMIT,
    )?
    .ok("mkfs.ext4")?;
    let _m = Mount::new(device, &mount_dir, MountFlags::NOATIME, c"")?;
    let count = saved.values().filter(|s| s.data.is_some()).count();
    restore(&mount_dir, &saved)?;
    let state = mount_dir.join(paths::STATE_SUBDIR);
    std::fs::create_dir_all(&state)?;
    if keep {
        let now = unix_now().to_string();
        fsutil::write_atomic(&state.join(RECREATED_FILE), now.as_bytes(), 0o644)?;
    }
    rustix::fs::syncfs(File::open(&mount_dir)?)?;
    Ok(Recovered::Recreated(count))
}

/// Unmounts when dropped.
struct Mount<'a>(&'a Path);

impl<'a> Mount<'a> {
    fn new(
        device: &Path,
        dir: &'a Path,
        flags: MountFlags,
        options: &std::ffi::CStr,
    ) -> io::Result<Self> {
        let flags = flags | MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC;
        rustix::mount::mount(device, dir, "ext4", flags, options)?;
        Ok(Self(dir))
    }
}

impl Drop for Mount<'_> {
    fn drop(&mut self) {
        if let Err(e) = rustix::mount::unmount(self.0, UnmountFlags::empty()) {
            tracing::warn!(error = %e, "could not unmount the data partition");
        }
    }
}

/// Reads what can be read. A damaged file is skipped, not fatal.
fn save(dir: &Path) -> Tree {
    let mut out = Tree::new();
    let mut total = 0u64;
    let mut todo: Vec<PathBuf> = SAVE.iter().map(PathBuf::from).collect();
    while let Some(rel) = todo.pop() {
        if out.len() >= MAX_FILES {
            tracing::warn!("too many files; saving no more");
            break;
        }
        let path = dir.join(&rel);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let data = if meta.is_dir() {
            todo.extend(
                std::fs::read_dir(&path)
                    .into_iter()
                    .flatten()
                    .filter_map(Result::ok)
                    .map(|e| rel.join(e.file_name())),
            );
            None
        } else if meta.is_file() && total + meta.len() <= MAX_TOTAL {
            match fsutil::read_limited(&path, MAX_FILE) {
                Ok(b) => {
                    total += b.len() as u64;
                    Some(b)
                }
                Err(e) => {
                    tracing::error!(file = %rel.display(), error = %e, "lost");
                    continue;
                }
            }
        } else {
            continue;
        };
        out.insert(
            rel,
            Saved {
                data,
                mode: meta.mode() & 0o7777,
                uid: meta.uid(),
                gid: meta.gid(),
            },
        );
    }
    out
}

/// A `BTreeMap` lists a directory before what is in it.
fn restore(dir: &Path, tree: &Tree) -> io::Result<()> {
    for (rel, s) in tree {
        let path = dir.join(rel);
        match &s.data {
            None => std::fs::create_dir(&path)?,
            Some(d) => std::fs::write(&path, d)?,
        }
        std::os::unix::fs::chown(&path, Some(s.uid), Some(s.gid))?;
        std::fs::set_permissions(&path, Permissions::from_mode(s.mode))?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn saves_settings_and_puts_them_back() {
        let old = tempfile::tempdir().unwrap();
        for (f, text) in [
            ("config/config.toml", "a"),
            ("config/config.toml.prev", "b"),
            ("secrets/wifi.psk", "c"),
            ("state/update.json", "{}"),
            ("history/history.db", "big"),
            ("lists/lists.rbl", "big"),
        ] {
            let p = old.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        let psk = old.path().join("secrets/wifi.psk");
        std::fs::set_permissions(&psk, Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(old.path().join("secrets"), Permissions::from_mode(0o700))
            .unwrap();
        std::os::unix::fs::symlink("/etc/passwd", old.path().join("config/link")).unwrap();

        let tree = save(old.path());
        assert_eq!(tree.values().filter(|s| s.data.is_some()).count(), 4);
        let new = tempfile::tempdir().unwrap();
        restore(new.path(), &tree).unwrap();
        assert_eq!(
            std::fs::read_to_string(new.path().join("config/config.toml")).unwrap(),
            "a"
        );
        let mode = |p: &str| new.path().join(p).metadata().unwrap().mode() & 0o777;
        assert_eq!(mode("secrets/wifi.psk"), 0o600);
        assert_eq!(mode("secrets"), 0o700);
        assert!(!new.path().join("history").exists());
        assert!(!new.path().join("config/link").exists());
    }

    /// An ext4 file system on a loop device, with settings on it.
    struct Card {
        dir: tempfile::TempDir,
        device: PathBuf,
    }

    fn sh(script: &str) -> String {
        let o = std::process::Command::new("sh")
            .args(["-ec", script])
            .output()
            .unwrap();
        assert!(o.status.success(), "{script}: {o:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_owned()
    }

    impl Card {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path().display();
            let device = sh(&format!(
                "truncate -s 200M {d}/img; mkfs.ext4 -q {d}/img; mkdir {d}/m
                 mount -o loop {d}/img {d}/m
                 mkdir -m 700 {d}/m/config; echo hello >{d}/m/config/config.toml
                 mkdir {d}/m/state; touch {d}/m/state/setup-done
                 umount {d}/m; losetup -f --show {d}/img"
            ));
            Self {
                dir,
                device: device.into(),
            }
        }

        fn recover(&self, tools: &Tools, keep: bool) -> io::Result<Recovered> {
            recover_device(&self.device, tools, &self.dir.path().join("run"), keep)
        }

        /// Files on it now.
        fn files(&self) -> String {
            let d = self.dir.path().display();
            sh(&format!(
                "mount {} {d}/m; cd {d}/m; find . -type f | sort | tr '\\n' ' '; cd /; umount {d}/m",
                self.device.display()
            ))
        }

        fn overwrite(&self, kib: u32, len: u32) {
            sh(&format!(
                "dd if=/dev/urandom of={} bs=1K seek={kib} count={len} conv=fsync status=none",
                self.device.display()
            ));
        }
    }

    impl Drop for Card {
        fn drop(&mut self) {
            sh(&format!("losetup -d {}", self.device.display()));
        }
    }

    #[test]
    #[ignore = "needs root and loop devices"]
    fn damaged_file_systems() {
        let tools = Tools::default();
        // The first superblock is gone: repaired from a copy.
        let card = Card::new();
        card.overwrite(0, 4);
        assert_eq!(card.recover(&tools, true).unwrap(), Recovered::Repaired);
        assert_eq!(card.files(), "./config/config.toml ./state/setup-done");

        // The check cannot repair it, but it can still be read. There is no
        // administrator on it, so the setup is open again.
        let hopeless = Tools {
            e2fsck: card.dir.path().join("e2fsck"),
            ..Tools::default()
        };
        std::fs::write(&hopeless.e2fsck, "#!/bin/sh\nexit 4\n").unwrap();
        std::fs::set_permissions(&hopeless.e2fsck, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            card.recover(&hopeless, true).unwrap(),
            Recovered::Recreated(1)
        );
        assert_eq!(card.files(), "./config/config.toml ./state/data-recreated");

        // Nothing can be read any more.
        card.overwrite(0, 180 * 1024);
        assert_eq!(card.recover(&tools, true).unwrap(), Recovered::Recreated(0));
        assert_eq!(card.files(), "./state/data-recreated");

        // Erased on purpose.
        let card = Card::new();
        assert_eq!(
            card.recover(&tools, false).unwrap(),
            Recovered::Recreated(0)
        );
        assert_eq!(card.files(), "");
    }
}
