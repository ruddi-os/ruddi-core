//! The DNS daemon's settings file.
//!
//! `ruddi-dnsd` never reads `/data/config/config.toml` (root only, and it
//! holds settings DNS has no business seeing). sysd copies the `schema`,
//! `[system]` and `[dns]` parts into `/run/ruddi/dnsd.toml` (0640, group
//! `ruddi-dns`) and tells the daemon to reload. When the list
//! subscriptions change it also starts a list update.

use std::io;
use std::path::Path;

use ruddi_common::config::{self, Config};
use ruddi_common::fsutil;
use toml_edit::DocumentMut;

use crate::collect::SysRoot;
use crate::network::Actions;

pub const DNSD_UNIT: &str = "ruddi-dnsd.service";
pub const LISTS_UNIT: &str = "ruddi-lists.service";

/// The sections copied into the DNS daemon's file.
const SECTIONS: [&str; 3] = ["schema", "system", "dns"];

/// Builds the file from the stored document. Copying the TOML items (not
/// re-serialising the typed config) keeps values exactly as stored.
pub fn render(doc: &DocumentMut) -> String {
    let mut out = DocumentMut::new();
    for key in SECTIONS {
        if let Some(item) = doc.get(key) {
            out.insert(key, item.clone());
        }
    }
    format!("# Written by ruddi-sysd from the [system] and [dns] settings. Do not edit.\n{out}")
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsChanges {
    /// The file changed: reload the daemon.
    pub file: bool,
    /// The list subscriptions changed: download and compile.
    pub lists: bool,
}

/// Writes the file if its content differs. `gid` is the `ruddi-dns` group,
/// when the image has it.
pub fn write_file(
    doc: &DocumentMut,
    cfg: &Config,
    path: &Path,
    gid: Option<u32>,
) -> io::Result<DnsChanges> {
    let text = render(doc);
    let old = match fsutil::read_limited(path, config::MAX_CONFIG_BYTES) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => None,
        Err(e) => return Err(e),
    };
    if old.as_deref() == Some(text.as_bytes()) {
        return Ok(DnsChanges::default());
    }
    // Only a change from a known previous state triggers a download; the
    // first file of a boot is covered by the list timer.
    let lists = old
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| config::parse(&t).ok())
        .is_some_and(|p| p.config.dns.lists != cfg.dns.lists);
    if let Some(dir) = path.parent() {
        match std::fs::create_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    fsutil::write_atomic_with(path, 0o640, |f| {
        if let Some(gid) = gid {
            rustix::fs::fchown(&*f, None, Some(rustix::fs::Gid::from_raw(gid)))?;
        }
        io::Write::write_all(f, text.as_bytes())
    })?;
    Ok(DnsChanges { file: true, lists })
}

/// The `ruddi-dns` group from `/etc/group`, if the image has it.
pub fn dns_gid(root: &SysRoot) -> Option<u32> {
    root.read("/etc/group")
        .and_then(|g| ruddi_common::passwd::gid_of(&g, ruddi_common::paths::users::DNS))
}

/// Tells the services. Never fails; problems are logged.
pub fn activate(ch: DnsChanges, actions: &Actions) {
    if ch.file {
        // Reload if running; a stopped daemon reads the file when it starts.
        actions.run(&[
            "/usr/bin/systemctl",
            "--no-block",
            "try-reload-or-restart",
            DNSD_UNIT,
        ]);
    }
    if ch.lists {
        actions.run(&["/usr/bin/systemctl", "--no-block", "start", LISTS_UNIT]);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> config::Parsed {
        config::parse(text).unwrap()
    }

    #[test]
    fn copies_only_system_and_dns() {
        let p = parsed(
            "schema = 1\n[system]\nhostname = \"pi\"\n[network.ethernet]\nmode = \"dhcp\"\n[dns]\n# mine\nupstreams = [\"192.0.2.53\"]\n",
        );
        let text = render(&p.doc);
        assert!(text.contains("hostname = \"pi\""));
        assert!(text.contains("upstreams = [\"192.0.2.53\"]"));
        assert!(text.contains("# mine"));
        assert!(!text.contains("network"));
        let back = config::parse(&text).unwrap().config;
        assert_eq!(back.dns, p.config.dns);
        assert_eq!(back.system.hostname, "pi");
    }

    #[test]
    fn writes_when_changed_and_notices_list_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ruddi").join("dnsd.toml");
        let a = parsed("[dns]\nupstreams = [\"192.0.2.53\"]\n");
        let ch = write_file(&a.doc, &a.config, &path, None).unwrap();
        assert_eq!(
            ch,
            DnsChanges {
                file: true,
                lists: false
            }
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            write_file(&a.doc, &a.config, &path, None).unwrap(),
            DnsChanges::default()
        );

        let b = parsed("[dns]\nupstreams = [\"192.0.2.54\"]\n");
        let ch = write_file(&b.doc, &b.config, &path, None).unwrap();
        assert_eq!(
            ch,
            DnsChanges {
                file: true,
                lists: false
            }
        );

        let c = parsed(
            "[dns]\nupstreams = [\"192.0.2.54\"]\nlists = [{ name = \"ads\", url = \"http://192.0.2.1/ads.txt\" }]\n",
        );
        let ch = write_file(&c.doc, &c.config, &path, None).unwrap();
        assert_eq!(
            ch,
            DnsChanges {
                file: true,
                lists: true
            }
        );

        let (actions, log) = Actions::recorder();
        activate(ch, &actions);
        let log = log.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                "/usr/bin/systemctl --no-block try-reload-or-restart ruddi-dnsd.service",
                "/usr/bin/systemctl --no-block start ruddi-lists.service",
            ]
        );
    }
}
