//! Names of DHCP devices, followed live from `ruddi-dhcpd` (its status
//! socket sends the whole list after every change, `docs/dhcpd.md`).
//!
//! The names come from devices on the network, so they are checked again
//! here: one DNS label each, and only inside the local domain. Records in
//! the config and this device's own name always win (see `Engine`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ruddi_common::dhcpproto::{
    DeviceNames, DhcpCommand, DhcpOutcome, DhcpReply, DhcpRequest, DhcpResponse, MAX_NAMES_FRAME,
    MAX_REQUEST,
};
use ruddi_common::ipc::{FrameError, tokio_io};
use tokio::net::UnixStream;

use crate::engine::Engine;

/// Devices kept at most; more than DHCP can serve.
const MAX_DEVICES: usize = 20_000;
/// Pause between attempts to connect. DHCP is often turned off, so this
/// must cost next to nothing.
const RETRY: Duration = Duration::from_secs(5);
/// Names stay this long without a connection: a restart of `ruddi-dhcpd`
/// changes nothing, turning DHCP off makes them go away.
const KEEP: Duration = Duration::from_secs(600);

/// The current names, in the form lookups need.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhcpNames {
    by_name: HashMap<String, Vec<Ipv4Addr>>,
    by_ip: HashMap<Ipv4Addr, ([u8; 6], Option<String>)>,
    by_mac: HashMap<[u8; 6], String>,
}

/// One DNS label in lowercase.
fn is_label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

impl DhcpNames {
    pub fn new(list: DeviceNames) -> Self {
        let mut out = Self::default();
        for d in list.devices.into_iter().take(MAX_DEVICES) {
            let name = d
                .name
                .map(|n| n.to_ascii_lowercase())
                .filter(|n| is_label(n));
            if let Some(n) = &name {
                out.by_name.entry(n.clone()).or_default().push(d.ip);
                out.by_mac.insert(d.mac.0, n.clone());
            }
            out.by_ip.insert(d.ip, (d.mac.0, name));
        }
        out
    }

    /// Addresses of `<label>.<domain>`; empty if there is no such device.
    pub fn addresses(&self, name: &str, domain: &str) -> &[Ipv4Addr] {
        name.strip_suffix(domain)
            .and_then(|n| n.strip_suffix('.'))
            .and_then(|label| self.by_name.get(label))
            .map_or(&[], Vec::as_slice)
    }

    /// The label of a device.
    pub fn name_of(&self, ip: IpAddr) -> Option<&str> {
        self.device(ip)?.1.as_deref()
    }

    /// The label of a device, whatever address it uses.
    pub fn name_of_mac(&self, mac: [u8; 6]) -> Option<&str> {
        self.by_mac.get(&mac).map(String::as_str)
    }

    /// The hardware address of a device, for settings per device.
    pub fn mac_of(&self, ip: IpAddr) -> Option<[u8; 6]> {
        self.device(ip).map(|d| d.0)
    }

    fn device(&self, ip: IpAddr) -> Option<&([u8; 6], Option<String>)> {
        match ruddi_common::dnsconfig::unmap(ip) {
            IpAddr::V4(v4) => self.by_ip.get(&v4),
            IpAddr::V6(_) => None,
        }
    }

    pub fn len(&self) -> usize {
        self.by_ip.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_ip.is_empty()
    }
}

/// Keeps the engine's names up to date, forever.
pub async fn follow(engine: Arc<Engine>, socket: &Path) {
    let mut lost: Option<Instant> = None;
    loop {
        if let Ok(stream) = UnixStream::connect(socket).await {
            tracing::debug!("connected to ruddi-dhcpd");
            if let Err(e) = read_names(&engine, stream).await {
                tracing::debug!(error = %e, "connection to ruddi-dhcpd ended");
            }
            lost = Some(Instant::now());
        }
        if lost.is_some_and(|t| t.elapsed() > KEEP) {
            lost = None;
            engine.set_dhcp_names(DhcpNames::default());
        }
        tokio::time::sleep(RETRY).await;
    }
}

async fn read_names(engine: &Engine, mut stream: UnixStream) -> Result<(), FrameError> {
    let ask = DhcpRequest {
        id: 1,
        cmd: DhcpCommand::WatchNames {},
    };
    tokio_io::write_frame(&mut stream, &ask, MAX_REQUEST).await?;
    while let Some(r) = tokio_io::read_frame(&mut stream, MAX_NAMES_FRAME).await? {
        let r: DhcpResponse = r;
        match r.outcome {
            DhcpOutcome::Ok(DhcpReply::Names(n)) => {
                let names = DhcpNames::new(n);
                tracing::debug!(devices = names.len(), "names of DHCP devices");
                engine.set_dhcp_names(names);
            }
            DhcpOutcome::Ok(_) => {}
            DhcpOutcome::Error(e) => {
                tracing::warn!(error = e.message, "ruddi-dhcpd refused to send names");
                return Ok(());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ruddi_common::config::Config;
    use ruddi_common::dhcpconfig::Mac;
    use ruddi_common::dhcpproto::DeviceName;
    use tokio::net::UnixListener;

    fn list(devices: &[(u8, Option<&str>)]) -> DeviceNames {
        DeviceNames {
            devices: devices
                .iter()
                .map(|(last, name)| DeviceName {
                    ip: Ipv4Addr::new(192, 168, 1, *last),
                    mac: Mac([2, 0, 0, 0, 0, *last]),
                    name: name.map(String::from),
                })
                .collect(),
        }
    }

    #[test]
    fn only_labels_count() {
        let long = "a".repeat(64);
        let n = DhcpNames::new(list(&[
            (1, Some("TV")),
            (2, Some("a.b")),
            (3, Some("")),
            (4, Some("-x")),
            (5, Some("x y")),
            (6, Some(&long)),
            (7, None),
            (8, Some("tv")),
        ]));
        assert_eq!(n.len(), 8);
        assert_eq!(n.by_name.len(), 1);
        assert_eq!(n.addresses("tv.home.arpa", "home.arpa").len(), 2);
        for other in ["tv", "tv.lan", "x.tv.home.arpa", "home.arpa", "tvhome.arpa"] {
            assert!(n.addresses(other, "home.arpa").is_empty(), "{other}");
        }
        assert_eq!(n.name_of("192.168.1.1".parse().unwrap()), Some("tv"));
        assert_eq!(n.name_of("192.168.1.2".parse().unwrap()), None);
        assert_eq!(
            n.mac_of("::ffff:192.168.1.7".parse().unwrap()),
            Some([2, 0, 0, 0, 0, 7])
        );
        assert_eq!(n.mac_of("fd00::1".parse().unwrap()), None);
    }

    #[tokio::test]
    async fn follows_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dhcpd.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let mut config = Config::default();
        config.dns.upstreams = Vec::new();
        let engine = Arc::new(Engine::new(&config));
        let e = Arc::clone(&engine);
        let task = tokio::spawn(async move { follow(e, &path).await });
        let (mut s, _) = listener.accept().await.unwrap();
        let ask: DhcpRequest = tokio_io::read_frame(&mut s, MAX_REQUEST)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ask.cmd, DhcpCommand::WatchNames {});
        for name in ["tv", "radio"] {
            let r = DhcpResponse {
                id: ask.id,
                outcome: DhcpOutcome::Ok(DhcpReply::Names(list(&[(9, Some(name))]))),
            };
            tokio_io::write_frame(&mut s, &r, MAX_NAMES_FRAME)
                .await
                .unwrap();
            let ip = "192.168.1.9".parse().unwrap();
            for _ in 0..200 {
                if engine.dhcp_names().name_of(ip) == Some(name) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(engine.dhcp_names().name_of(ip), Some(name));
        }
        // The connection ends: the names stay for now.
        drop(s);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(engine.dhcp_names().len(), 1);
        task.abort();
    }
}
