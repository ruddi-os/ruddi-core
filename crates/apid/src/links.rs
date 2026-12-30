//! The network interfaces as they are now: what the kernel tells everybody.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ruddi_sys::packet;

const SYS_NET: &str = "/sys/class/net";
/// `/proc/net` itself is hidden from this daemon.
const PROC_NET: &str = "/proc/self/net";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Link {
    pub name: String,
    pub mac: Option<[u8; 6]>,
    /// The cable is in, or Wi-Fi is connected.
    pub connected: bool,
    pub wireless: bool,
    /// Real hardware, not a bridge, VLAN or tunnel.
    pub physical: bool,
    pub ipv4: Vec<(Ipv4Addr, u8)>,
    pub ipv6: Vec<Ipv6Addr>,
    /// The router it reaches the internet through.
    pub gateway: Option<Ipv4Addr>,
}

impl Link {
    pub fn has(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.ipv4.iter().any(|(a, _)| *a == ip),
            IpAddr::V6(ip) => self.ipv6.contains(&ip),
        }
    }
}

/// All interfaces. Blocking, but only reads what the kernel has in memory.
pub fn links() -> std::io::Result<Vec<Link>> {
    let proc_net = |file: &str| {
        // Without IPv6 in the kernel there is no `if_inet6`.
        std::fs::read_to_string(Path::new(PROC_NET).join(file)).unwrap_or_default()
    };
    let routes = proc_net("route");
    let inet6 = proc_net("if_inet6");
    let links = packet::interfaces()?.into_iter().map(|i| {
        let dir = Path::new(SYS_NET).join(&i.name);
        // Reading `carrier` fails while the interface is turned off.
        let carrier = std::fs::read_to_string(dir.join("carrier")).unwrap_or_default();
        Link {
            connected: i.up && carrier.trim() == "1",
            wireless: dir.join("wireless").exists() || dir.join("phy80211").exists(),
            physical: dir.join("device").exists(),
            gateway: gateway(&routes, &i.name),
            ipv6: ipv6_addresses(&inet6, &i.name),
            ipv4: i.addresses,
            mac: i.mac,
            name: i.name,
        }
    });
    Ok(links.collect())
}

/// The default route of an interface with the lowest metric, from
/// `/proc/net/route`. Addresses are there as numbers in the byte order of
/// the processor.
fn gateway(routes: &str, name: &str) -> Option<Ipv4Addr> {
    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let device = fields.next()?;
            let to = fields.next()?;
            let via = u32::from_str_radix(fields.next()?, 16).ok()?;
            let metric: u32 = fields.nth(3)?.parse().ok()?;
            let mask = fields.next()?;
            let default = to == "00000000" && mask == "00000000" && via != 0;
            (device == name && default).then(|| (metric, Ipv4Addr::from(via.to_ne_bytes())))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, via)| via)
}

/// From `/proc/net/if_inet6`: address, index, prefix, scope, flags, name.
fn ipv6_addresses(table: &str, name: &str) -> Vec<Ipv6Addr> {
    table
        .lines()
        .filter(|line| line.split_whitespace().last() == Some(name))
        .filter_map(|line| u128::from_str_radix(line.split_whitespace().next()?, 16).ok())
        .map(Ipv6Addr::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_routes() {
        let n = |ip: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(ip));
        let (router, other, lan) = (n([192, 168, 1, 1]), n([10, 0, 0, 1]), n([192, 168, 1, 0]));
        let mask = n([255, 255, 255, 0]);
        let routes = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             eth0\t00000000\t{other}\t0003\t0\t0\t1024\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{router}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth0\t{lan}\t00000000\t0001\t0\t0\t0\t{mask}\t0\t0\t0\n\
             wlan0\t{lan}\t00000000\t0001\t0\t0\t0\t{mask}\t0\t0\t0\n\
             junk\n"
        );
        assert_eq!(gateway(&routes, "eth0"), Some([192, 168, 1, 1].into()));
        assert_eq!(gateway(&routes, "wlan0"), None);
        assert_eq!(gateway("", "eth0"), None);
    }

    #[test]
    fn ipv6_table() {
        let table = "fe800000000000000050b6fffe000001 02 40 20 80     eth0\n\
                     fd000000000000000000000000000002 02 40 00 00     eth0\n\
                     00000000000000000000000000000001 01 80 10 80       lo\n";
        assert_eq!(
            ipv6_addresses(table, "eth0"),
            ["fe80::50:b6ff:fe00:1", "fd00::2"].map(|a| a.parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(ipv6_addresses(table, "eth"), [Ipv6Addr::LOCALHOST; 0]);
    }

    #[test]
    fn this_computer_has_a_loopback() {
        let links = links().unwrap();
        let lo = links.iter().find(|l| l.name == "lo").unwrap();
        assert!(lo.has(Ipv4Addr::LOCALHOST.into()) && !lo.physical && !lo.wireless);
        assert!(!lo.has(Ipv4Addr::new(192, 0, 2, 1).into()));
    }
}
