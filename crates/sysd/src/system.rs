//! Applies system settings from the config to the running system.
//!
//! The root filesystem is read-only, so files that must follow the config
//! are links from `/etc` into `/data` that the image sets up once
//! (`docs/os-contract.md`), and sysd only replaces the target in `/data`.

use std::io;
use std::path::{Path, PathBuf};

/// Name of the time zone link inside the state directory. The image links
/// `/etc/localtime` to `/data/state/localtime`; when `/data` is missing the
/// link dangles and the C library falls back to UTC.
pub const LOCALTIME_LINK: &str = "localtime";

/// Points `<state_dir>/localtime` at `<zoneinfo>/<tz>`, atomically (a new
/// symlink renamed over the old one). Nothing is written when the link is
/// already correct, so calling this at every start costs no flash writes.
///
/// The target is in the booted slot's read-only root, so after an A/B
/// switch the link follows that slot's time zone data.
pub fn apply_timezone(state_dir: &Path, zoneinfo: &Path, tz: &str) -> io::Result<bool> {
    if !ruddi_common::config::is_timezone_name(tz) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad time zone name",
        ));
    }
    let target: PathBuf = zoneinfo.join(tz);
    let link = state_dir.join(LOCALTIME_LINK);
    if std::fs::read_link(&link).is_ok_and(|t| t == target) {
        return Ok(false);
    }
    let tmp = state_dir.join(format!(".{LOCALTIME_LINK}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(&target, &tmp)?;
    if let Err(e) = std::fs::rename(&tmp, &link) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    ruddi_common::fsutil::sync_dir(state_dir)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timezone_link_is_replaced_only_when_needed() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let zi = Path::new("/usr/share/zoneinfo");
        assert!(apply_timezone(dir.path(), zi, "Europe/Helsinki")?);
        let link = dir.path().join(LOCALTIME_LINK);
        assert_eq!(std::fs::read_link(&link)?, zi.join("Europe/Helsinki"));
        assert!(!apply_timezone(dir.path(), zi, "Europe/Helsinki")?);
        assert!(apply_timezone(dir.path(), zi, "UTC")?);
        assert_eq!(std::fs::read_link(&link)?, zi.join("UTC"));
        assert!(apply_timezone(dir.path(), zi, "../../etc/shadow").is_err());
        assert_eq!(
            std::fs::read_dir(dir.path())?.count(),
            1,
            "no temp files left"
        );
        Ok(())
    }
}
