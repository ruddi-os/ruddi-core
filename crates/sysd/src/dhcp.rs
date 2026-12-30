//! The DHCP server's settings file.
//!
//! Like the DNS daemon (see [`crate::dns`]), `ruddi-dhcpd` gets only what it
//! needs, in `/run/ruddi/dhcpd.toml` (0640, group `ruddi-dhcp`). The file
//! exists only while DHCP is turned on: the unit has a condition on it, so
//! with DHCP off (the default) the daemon never starts.

use std::io;
use std::path::Path;

use ruddi_common::config::{self, Config};
use ruddi_common::fsutil;
use toml_edit::{DocumentMut, Item, Table};

use crate::collect::SysRoot;
use crate::network::Actions;

pub const DHCPD_UNIT: &str = "ruddi-dhcpd.service";

/// Tables copied into the file, and which of their keys (all if empty).
const SECTIONS: [(&str, &[&str]); 4] = [
    ("system", &["hostname"]),
    ("dns", &["local_domain"]),
    ("time", &["serve_lan"]),
    ("dhcp", &[]),
];

/// Builds the file from the stored document, values exactly as stored.
pub fn render(doc: &DocumentMut) -> String {
    let mut out = DocumentMut::new();
    if let Some(item) = doc.get("schema") {
        out.insert("schema", item.clone());
    }
    for (name, keys) in SECTIONS {
        let Some(item) = doc.get(name) else { continue };
        if keys.is_empty() {
            out.insert(name, item.clone());
            continue;
        }
        let mut table = Table::new();
        for key in keys {
            if let Some(v) = item.get(key).and_then(Item::as_value) {
                table.insert(key, Item::Value(v.clone()));
            }
        }
        if !table.is_empty() {
            out.insert(name, Item::Table(table));
        }
    }
    format!("# Written by ruddi-sysd from the [dhcp] settings. Do not edit.\n{out}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpChange {
    None,
    /// New settings: start the daemon or make it reload.
    Settings,
    /// DHCP was turned off: stop the daemon.
    Off,
}

/// Writes or removes the file if needed. `gid` is the `ruddi-dhcp` group,
/// when the image has it.
pub fn write_file(
    doc: &DocumentMut,
    cfg: &Config,
    path: &Path,
    gid: Option<u32>,
) -> io::Result<DhcpChange> {
    if !cfg.dhcp.enabled {
        return match std::fs::remove_file(path) {
            Ok(()) => Ok(DhcpChange::Off),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(DhcpChange::None),
            Err(e) => Err(e),
        };
    }
    let text = render(doc);
    match fsutil::read_limited(path, config::MAX_CONFIG_BYTES) {
        Ok(old) if old == text.as_bytes() => return Ok(DhcpChange::None),
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) => {}
        Err(e) => return Err(e),
    }
    if let Some(dir) = path.parent() {
        match std::fs::create_dir(dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
    }
    fsutil::write_atomic_with(path, 0o640, |f| {
        if let Some(gid) = gid {
            rustix::fs::fchown(&*f, None, Some(rustix::fs::Gid::from_raw(gid)))?;
        }
        io::Write::write_all(f, text.as_bytes())
    })?;
    Ok(DhcpChange::Settings)
}

/// The `ruddi-dhcp` group from `/etc/group`, if the image has it.
pub fn dhcp_gid(root: &SysRoot) -> Option<u32> {
    root.read("/etc/group")
        .and_then(|g| ruddi_common::passwd::gid_of(&g, ruddi_common::paths::users::DHCP))
}

/// Tells the service. Never fails; problems are logged. Not needed at boot,
/// when the unit starts after the file is there.
pub fn activate(ch: DhcpChange, actions: &Actions) {
    let verb = match ch {
        DhcpChange::None => return,
        DhcpChange::Settings => "reload-or-restart",
        DhcpChange::Off => "stop",
    };
    actions.run(&["/usr/bin/systemctl", "--no-block", verb, DHCPD_UNIT]);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> config::Parsed {
        config::parse(text).unwrap()
    }

    const ON: &str = "schema = 1\n[system]\nhostname = \"pi\"\n\
        [network.ethernet]\nmode = \"dhcp\"\n\
        [dns]\nlocal_domain = \"lan\"\nupstreams = [\"192.0.2.53\"]\n\
        [dhcp]\nenabled = true\n\
        # my network\n\
        [[dhcp.scopes]]\nname = \"lan\"\ninterface = \"ethernet\"\nsubnet = \"192.168.1.0/24\"\n\
        range_start = \"192.168.1.100\"\nrange_end = \"192.168.1.200\"\nrouter = \"192.168.1.1\"\n\
        [[dhcp.hosts]]\nmac = \"02:00:00:00:00:01\"\nname = \"nas\"\n";

    #[test]
    fn copies_only_what_dhcp_needs() {
        let p = parsed(ON);
        let text = render(&p.doc);
        assert!(text.contains("# my network"));
        assert!(!text.contains("network.ethernet") && !text.contains("upstreams"));
        let back = parsed(&text).config;
        assert_eq!(back.dhcp, p.config.dhcp);
        assert_eq!(back.system.hostname, "pi");
        assert_eq!(back.dns.local_domain(), "lan");
        assert_eq!(back.time.serve_lan, p.config.time.serve_lan);
    }

    #[test]
    fn file_exists_only_while_dhcp_is_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ruddi").join("dhcpd.toml");
        let off = parsed("schema = 1\n");
        let on = parsed(ON);
        let more = parsed(&ON.replace("192.168.1.200", "192.168.1.150"));
        let (actions, log) = Actions::recorder();
        for (p, want) in [
            (&off, DhcpChange::None),
            (&on, DhcpChange::Settings),
            (&on, DhcpChange::None),
            (&more, DhcpChange::Settings),
            (&off, DhcpChange::Off),
            (&off, DhcpChange::None),
        ] {
            let ch = write_file(&p.doc, &p.config, &path, None).unwrap();
            assert_eq!(ch, want);
            assert_eq!(path.exists(), p.config.dhcp.enabled);
            activate(ch, &actions);
        }
        assert_eq!(
            *log.lock().unwrap(),
            [
                "/usr/bin/systemctl --no-block reload-or-restart ruddi-dhcpd.service",
                "/usr/bin/systemctl --no-block reload-or-restart ruddi-dhcpd.service",
                "/usr/bin/systemctl --no-block stop ruddi-dhcpd.service",
            ]
        );
    }
}
