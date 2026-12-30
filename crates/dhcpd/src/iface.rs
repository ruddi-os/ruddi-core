//! Finds the interface a scope means and whether it can be used now.
//! Polled every two seconds: cheap, and needs no netlink code.

use std::collections::HashSet;
use std::io;
use std::path::Path;

use ruddi_common::dhcpconfig::{ETHERNET, Mac, ScopeSpec, WIFI};
use ruddi_sys::packet::{self, Interface};

use crate::guard::{Link, Up};

/// Where the kernel shows network interfaces.
pub const SYS_NET: &str = "/sys/class/net";

/// An interface and what `/sys` says about it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Port {
    pub iface: Interface,
    pub carrier: bool,
    pub carrier_changes: u64,
    pub wireless: bool,
    /// Real hardware, not a bridge, VLAN or tunnel.
    pub physical: bool,
}

/// All Ethernet-style interfaces.
pub fn ports(sys_net: &Path) -> io::Result<Vec<Port>> {
    let mut out: Vec<Port> = packet::interfaces()?
        .into_iter()
        .filter(|i| i.mac.is_some() && i.index != 0)
        .map(|iface| {
            let dir = sys_net.join(&iface.name);
            let read = |f: &str| std::fs::read_to_string(dir.join(f)).ok();
            Port {
                // An error means the interface is turned off.
                carrier: iface.up && read("carrier").is_some_and(|s| s.trim() == "1"),
                carrier_changes: read("carrier_changes")
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
                wireless: dir.join("wireless").exists() || dir.join("phy80211").exists(),
                physical: dir.join("device").exists(),
                iface,
            }
        })
        .collect();
    out.sort_by(|a, b| a.iface.name.cmp(&b.iface.name));
    Ok(out)
}

/// The link of a scope. An interface already in `taken` belongs to another
/// scope; the chosen one is added.
pub fn resolve(spec: &ScopeSpec, ports: &[Port], taken: &mut HashSet<u32>) -> Link {
    let address = |p: &Port| {
        p.iface
            .addresses
            .iter()
            .map(|(ip, _)| *ip)
            .find(|ip| spec.subnet.is_host(*ip))
    };
    let port = ports
        .iter()
        .filter(|p| !taken.contains(&p.iface.index))
        .filter(|p| match spec.interface.as_str() {
            ETHERNET => p.physical && !p.wireless,
            WIFI => p.wireless,
            name => p.iface.name == name,
        })
        // With several ports, the one in this network.
        .max_by_key(|p| (address(p).is_some(), p.carrier));
    let Some(port) = port else {
        return Link::NoInterface;
    };
    taken.insert(port.iface.index);
    if !port.carrier {
        return Link::NoLink;
    }
    match (address(port), port.iface.mac) {
        (Some(server_ip), Some(mac)) => Link::Up(Up {
            device: port.iface.name.clone(),
            index: port.iface.index,
            mac: Mac(mac),
            server_ip,
            carrier_changes: port.carrier_changes,
        }),
        _ => Link::NoAddress,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ruddi_common::dhcpconfig::DhcpScope;
    use std::net::Ipv4Addr;

    fn spec(interface: &str) -> ScopeSpec {
        DhcpScope {
            name: "lan".into(),
            interface: interface.into(),
            subnet: "192.168.1.0/24".into(),
            range_start: "192.168.1.100".parse().ok(),
            range_end: "192.168.1.200".parse().ok(),
            router: "192.168.1.1".parse().ok(),
            ..DhcpScope::default()
        }
        .spec()
        .unwrap()
    }

    fn port(name: &str, index: u32, addr: Option<[u8; 4]>) -> Port {
        Port {
            iface: Interface {
                name: name.into(),
                index,
                mac: Some([2, 0, 0, 0, 0, 1]),
                up: true,
                addresses: addr.map(|a| (Ipv4Addr::from(a), 24)).into_iter().collect(),
            },
            carrier: true,
            carrier_changes: 1,
            wireless: name.starts_with("wl"),
            physical: !name.starts_with("br"),
        }
    }

    fn device(l: Link) -> Option<String> {
        match l {
            Link::Up(u) => Some(u.device),
            _ => None,
        }
    }

    #[test]
    fn picks_the_port_in_the_network() {
        let ports = [
            port("br0", 5, Some([192, 168, 1, 9])),
            port("eth0", 2, Some([10, 0, 0, 2])),
            port("eth1", 3, Some([192, 168, 1, 2])),
            port("wlan0", 4, Some([192, 168, 1, 3])),
        ];
        let find = |s: &str| resolve(&spec(s), &ports, &mut HashSet::new());
        assert_eq!(device(find("ethernet")).as_deref(), Some("eth1"));
        assert_eq!(device(find("wifi")).as_deref(), Some("wlan0"));
        assert_eq!(device(find("br0")).as_deref(), Some("br0"));
        assert_eq!(find("eth0"), Link::NoAddress);
        assert_eq!(find("eth7"), Link::NoInterface);
    }

    #[test]
    fn one_scope_per_interface() {
        let mut taken = HashSet::new();
        let ports = [port("eth0", 2, Some([192, 168, 1, 2]))];
        assert!(device(resolve(&spec("ethernet"), &ports, &mut taken)).is_some());
        assert_eq!(
            resolve(&spec("eth0"), &ports, &mut taken),
            Link::NoInterface
        );
    }

    #[test]
    fn cable_out() {
        let mut p = port("eth0", 2, Some([192, 168, 1, 2]));
        p.carrier = false;
        assert_eq!(
            resolve(&spec("eth0"), &[p], &mut HashSet::new()),
            Link::NoLink
        );
    }
}
