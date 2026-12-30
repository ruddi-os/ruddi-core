//! IPv4, UDP and ARP headers for the packets that cannot go through a
//! normal socket: replies to clients that have no address yet, address
//! probes, and the check for other DHCP servers. The Ethernet header is
//! added by the kernel (`ruddi_sys::packet`).

use std::net::Ipv4Addr;

use ruddi_common::dhcpconfig::Mac;

pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;

const IP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const UDP: u8 = 17;

/// Internet checksum over 16-bit words (RFC 1071), folded.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    for part in parts {
        // Only the last part may have an odd length.
        for w in part.chunks(2) {
            let hi = w.first().copied().unwrap_or(0);
            let lo = w.get(1).copied().unwrap_or(0);
            sum += u32::from(u16::from_be_bytes([hi, lo]));
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0)
}

/// An IPv4 packet with one UDP datagram. `None` if the payload is too big.
pub fn udp(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(UDP_HEADER + payload.len()).ok()?;
    let total = u16::try_from(IP_HEADER).ok()?.checked_add(udp_len)?;
    let mut ip = [0u8; IP_HEADER];
    {
        let [
            vhl,
            tos,
            l0,
            l1,
            _,
            _,
            _,
            _,
            ttl,
            proto,
            _,
            _,
            s0,
            s1,
            s2,
            s3,
            d0,
            d1,
            d2,
            d3,
        ] = &mut ip;
        *vhl = 0x45;
        // CS6 (network control), so replies are not stuck behind bulk data.
        *tos = 0xc0;
        [*l0, *l1] = total.to_be_bytes();
        *ttl = 64;
        *proto = UDP;
        [*s0, *s1, *s2, *s3] = src.0.octets();
        [*d0, *d1, *d2, *d3] = dst.0.octets();
    }
    let sum = checksum(&[&ip]).to_be_bytes();
    if let Some(c) = ip.get_mut(10..12) {
        c.copy_from_slice(&sum);
    }

    let mut out = Vec::with_capacity(usize::from(total));
    out.extend_from_slice(&ip);
    let mut header = [0u8; UDP_HEADER];
    {
        let [a, b, c, d, e, f, _, _] = &mut header;
        [*a, *b] = src.1.to_be_bytes();
        [*c, *d] = dst.1.to_be_bytes();
        [*e, *f] = udp_len.to_be_bytes();
    }
    let len = udp_len.to_be_bytes();
    let sum = match checksum(&[
        &src.0.octets(),
        &dst.0.octets(),
        &[0, UDP],
        &len,
        &header,
        payload,
    ]) {
        // Zero means "no checksum" in UDP; its other form is all ones.
        0 => 0xffff,
        s => s,
    };
    if let Some(c) = header.get_mut(6..8) {
        c.copy_from_slice(&sum.to_be_bytes());
    }
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    Some(out)
}

/// The source address and payload of a UDP datagram to `port` inside an IPv4
/// packet. Fragments are ignored. Checksums are not verified: packets that
/// never left this host carry unfinished ones.
pub fn parse_udp(packet: &[u8], port: u16) -> Option<(Ipv4Addr, &[u8])> {
    let vhl = *packet.first()?;
    if vhl >> 4 != 4 {
        return None;
    }
    let header = usize::from(vhl & 0x0f) * 4;
    if header < IP_HEADER {
        return None;
    }
    let be16 = |at: usize| -> Option<u16> {
        let b: [u8; 2] = packet.get(at..at + 2)?.try_into().ok()?;
        Some(u16::from_be_bytes(b))
    };
    let total = usize::from(be16(2)?);
    if be16(6)? & 0x3fff != 0 || *packet.get(9)? != UDP || be16(header + 2)? != port {
        return None;
    }
    let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let udp_len = usize::from(be16(header + 4)?);
    // The kernel may hand over Ethernet padding after the packet.
    let end = (header + udp_len).min(total);
    let payload = packet.get(header + UDP_HEADER..end)?;
    Some((Ipv4Addr::from(src), payload))
}

/// An ARP packet for IPv4 over Ethernet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arp {
    pub reply: bool,
    pub sender_mac: Mac,
    pub sender_ip: Ipv4Addr,
    pub target_mac: Mac,
    pub target_ip: Ipv4Addr,
}

const ARP_HEADER: [u8; 6] = [0, 1, 8, 0, 6, 4];

impl Arp {
    /// "Does anybody have `ip`?" without claiming an address (RFC 5227).
    pub fn probe(own_mac: Mac, ip: Ipv4Addr) -> Self {
        Self {
            reply: false,
            sender_mac: own_mac,
            sender_ip: Ipv4Addr::UNSPECIFIED,
            target_mac: Mac([0; 6]),
            target_ip: ip,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(28);
        out.extend_from_slice(&ARP_HEADER);
        out.extend_from_slice(&[0, if self.reply { 2 } else { 1 }]);
        out.extend_from_slice(&self.sender_mac.0);
        out.extend_from_slice(&self.sender_ip.octets());
        out.extend_from_slice(&self.target_mac.0);
        out.extend_from_slice(&self.target_ip.octets());
        out
    }

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.get(..6)? != ARP_HEADER {
            return None;
        }
        let reply = match b.get(6..8)? {
            [0, 1] => false,
            [0, 2] => true,
            _ => return None,
        };
        let mac = |at: usize| -> Option<Mac> { b.get(at..at + 6)?.try_into().ok().map(Mac) };
        let ip = |at: usize| -> Option<Ipv4Addr> {
            let o: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
            Some(Ipv4Addr::from(o))
        };
        Some(Self {
            reply,
            sender_mac: mac(8)?,
            sender_ip: ip(14)?,
            target_mac: mac(18)?,
            target_ip: ip(24)?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);
    const B: Ipv4Addr = Ipv4Addr::BROADCAST;

    #[test]
    fn udp_round_trip_with_valid_checksums() {
        for payload in [&b"hello"[..], b"even", b""] {
            let p = udp((A, 67), (B, 68), payload).unwrap();
            assert_eq!(parse_udp(&p, 68), Some((A, payload)));
            assert_eq!(parse_udp(&p, 67), None);
            // A correct header sums to zero.
            assert_eq!(checksum(&[&p[..20]]), 0);
            let len = (u16::try_from(payload.len()).unwrap() + 8).to_be_bytes();
            assert_eq!(
                checksum(&[&A.octets(), &B.octets(), &[0, 17], &len, &p[20..]]),
                0
            );
        }
        assert!(udp((A, 67), (B, 68), &[0; 70_000]).is_none());
    }

    #[test]
    fn padding_and_garbage() {
        let mut p = udp((A, 67), (B, 68), b"hi").unwrap();
        p.extend_from_slice(&[0; 16]);
        assert_eq!(parse_udp(&p, 68), Some((A, &b"hi"[..])));
        for cut in 0..29 {
            assert_eq!(parse_udp(&p[..cut], 68), None, "{cut}");
        }
        p[24] = 0xff; // UDP length beyond the packet: cut to the IP length
        assert_eq!(parse_udp(&p, 68), Some((A, &b"hi"[..])));
        p[25] = 3;
        p[24] = 0;
        assert_eq!(parse_udp(&p, 68), None);
        p[6] = 0x20; // a fragment
        assert_eq!(parse_udp(&p, 68), None);
    }

    #[test]
    fn arp_round_trip() {
        let p = Arp::probe(Mac([2, 0, 0, 0, 0, 9]), A);
        let b = p.encode();
        assert_eq!(b.len(), 28);
        assert_eq!(Arp::parse(&b), Some(p));
        assert_eq!(Arp::parse(&b[..27]), None);
        assert_eq!(Arp::parse(&[0; 28]), None);
    }
}
