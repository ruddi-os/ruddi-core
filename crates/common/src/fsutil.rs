//! Power-cut-safe file writes (plan section 4.6, rule 2).
//!
//! Every persistent write is: write a temp file in the same directory,
//! `fsync` it, `rename` it over the target, `fsync` the directory. A power
//! cut at any point leaves either the old or the new file, never a mix.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn sibling(path: &Path, suffix: &str) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let mut s = std::ffi::OsString::from(".");
    s.push(name);
    s.push(suffix);
    Ok(path.with_file_name(s))
}

fn tmp_path(path: &Path, what: &str) -> io::Result<PathBuf> {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    sibling(path, &format!(".{what}.{}.{n}", std::process::id()))
}

/// The `.prev` generation kept next to `path`.
pub fn prev_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".prev");
    PathBuf::from(s)
}

/// `fsync`s a directory so that renames inside it are durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Atomically replaces `path` with `data`, creating it with `mode` (e.g. `0o640`).
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = tmp_path(path, "tmp")?;
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        sync_dir(parent_dir(path))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Atomically replaces `path` with whatever `fill` writes into a fresh temp
/// file (for large outputs written in pieces). `fill` may seek.
pub fn write_atomic_with(
    path: &Path,
    mode: u32,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let tmp = tmp_path(path, "tmp")?;
    let result = (|| {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        fill(&mut f)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        sync_dir(parent_dir(path))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Like [`write_atomic`], but first preserves the current file as
/// `<path>.prev`. There is never a moment without a complete `path`: the
/// old inode is hard-linked to `.prev` before the new file is renamed in.
pub fn write_atomic_keep_prev(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    if path.exists() {
        let prev = prev_path(path);
        let link_tmp = tmp_path(path, "prev")?;
        let linked = fs::hard_link(path, &link_tmp).or_else(|_| {
            // Filesystems without hard links: fall back to a durable copy.
            fs::copy(path, &link_tmp)?;
            File::open(&link_tmp)?.sync_all()
        });
        if let Err(e) = linked.and_then(|()| fs::rename(&link_tmp, &prev)) {
            let _ = fs::remove_file(&link_tmp);
            return Err(e);
        }
        sync_dir(parent_dir(path))?;
    }
    write_atomic(path, data, mode)
}

/// Reads a file, refusing files larger than `max` bytes.
pub fn read_limited(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is {len} bytes, limit is {max}", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    f.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file grew while reading",
        ));
    }
    Ok(buf)
}

/// Reads a file from a directory that a less privileged user owns. Never
/// follows a link in place of the file and never blocks on a pipe, so that
/// user can neither redirect the read nor hang the reader.
pub fn read_untrusted(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let f = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a file of at most {max} bytes", path.display()),
        ));
    }
    let mut buf = Vec::new();
    f.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file grew while reading",
        ));
    }
    Ok(buf)
}

/// Removes leftover temp files from an interrupted write in `dir`.
/// Safe to call at startup before any writer runs.
pub fn clean_stale_temps(dir: &Path) -> io::Result<usize> {
    let mut removed = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') && (name.contains(".tmp.") || name.contains(".prev.")) {
            fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn atomic_write_creates_and_replaces() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("a.toml");
        write_atomic(&p, b"one", 0o640)?;
        assert_eq!(fs::read(&p)?, b"one");
        assert_eq!(fs::metadata(&p)?.permissions().mode() & 0o777, 0o640);
        write_atomic(&p, b"two", 0o640)?;
        assert_eq!(fs::read(&p)?, b"two");
        // No temp files left behind.
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn keep_prev_rotates_generations() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("config.toml");
        write_atomic_keep_prev(&p, b"g1", 0o600)?;
        assert!(!prev_path(&p).exists());
        write_atomic_keep_prev(&p, b"g2", 0o600)?;
        assert_eq!(fs::read(&p)?, b"g2");
        assert_eq!(fs::read(prev_path(&p))?, b"g1");
        write_atomic_keep_prev(&p, b"g3", 0o600)?;
        assert_eq!(fs::read(&p)?, b"g3");
        assert_eq!(fs::read(prev_path(&p))?, b"g2");
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn write_with_failure_leaves_old_file() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("list.rbl");
        write_atomic_with(&p, 0o644, |f| f.write_all(b"good"))?;
        let failed = write_atomic_with(&p, 0o644, |f| {
            f.write_all(b"half")?;
            Err(io::Error::other("compile failed"))
        });
        assert!(failed.is_err());
        assert_eq!(fs::read(&p)?, b"good");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn read_limited_enforces_limit() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("big");
        fs::write(&p, vec![b'x'; 100])?;
        assert_eq!(read_limited(&p, 100)?.len(), 100);
        assert!(read_limited(&p, 99).is_err());
        Ok(())
    }

    #[test]
    fn untrusted_reads_refuse_links_and_pipes() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let secret = dir.path().join("secret");
        fs::write(&secret, b"s")?;
        assert_eq!(read_untrusted(&secret, 10)?, b"s");
        assert!(read_untrusted(&secret, 0).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&secret, &link)?;
        assert!(read_untrusted(&link, 10).is_err());
        let fifo = dir.path().join("fifo");
        rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, rustix::fs::Mode::RUSR)?;
        assert!(read_untrusted(&fifo, 10).is_err());
        assert!(read_untrusted(dir.path(), 10).is_err());
        Ok(())
    }

    #[test]
    fn stale_temps_are_cleaned() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join(".config.toml.tmp.1.0"), b"x")?;
        fs::write(dir.path().join(".config.toml.prev.1.0"), b"x")?;
        fs::write(dir.path().join("config.toml"), b"keep")?;
        assert_eq!(clean_stale_temps(dir.path())?, 2);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }
}
