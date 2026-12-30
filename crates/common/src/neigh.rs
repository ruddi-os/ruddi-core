//! The kernel's neighbour table: which MAC address is behind an address of
//! the local network, for IPv4 (ARP) and IPv6 (neighbour discovery).
//!
//! One netlink dump (`man 7 rtnetlink`). Only devices that this one has
//! talked to are in it. It blocks for a moment, so call it from a
//! background task.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use rustix::io::retry_on_intr;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, send, socket_with,
};

use crate::querylog::Mac;

const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// `NLM_F_REQUEST | NLM_F_DUMP`.
const DUMP: u16 = 0x301;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_CACHEINFO: u16 = 3;
/// Entries with a MAC address that is or was right: reachable, stale,
/// delay, probe, permanent.
const KNOWN: u16 = 0x02 | 0x04 | 0x08 | 0x10 | 0x80;
/// Ages come in `USER_HZ`, which is 100 everywhere.
const TICKS: u32 = 100;
/// `struct nlmsghdr` and `struct ndmsg`.
const HEADER: usize = 16;
const NDMSG: usize = 12;
/// The kernel sends at most 32 KiB at a time.
const BUFFER: usize = 32 * 1024;
/// Far more than a home network has. The table is cut off there, and also
/// when it is this many bytes long.
const MAX_ENTRIES: usize = 4096;
const MAX_BYTES: usize = 2 * 1024 * 1024;
/// The kernel answers at once; this is for the case that it does not.
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbour {
    pub ip: IpAddr,
    pub mac: Mac,
    /// Seconds since the device was last heard of.
    pub age_secs: u32,
}

/// Reads the table.
pub fn table() -> io::Result<Vec<Neighbour>> {
    let socket = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        // `NETLINK_ROUTE` is 0, the default.
        None,
    )?;
    set_socket_timeout(&socket, Timeout::Recv, Some(TIMEOUT))?;
    let mut request = Vec::with_capacity(HEADER + NDMSG);
    request.extend_from_slice(&28u32.to_ne_bytes());
    request.extend_from_slice(&RTM_GETNEIGH.to_ne_bytes());
    request.extend_from_slice(&DUMP.to_ne_bytes());
    // Sequence number and port; then an `ndmsg` that asks for everything.
    request.resize(HEADER + NDMSG, 0);
    send(&socket, &request, SendFlags::empty())?;
    let mut out = Vec::new();
    let mut buffer = vec![0u8; BUFFER];
    let mut total = 0usize;
    loop {
        // With TRUNC the length is the real one.
        let (_, len) = retry_on_intr(|| recv(&socket, buffer.as_mut_slice(), RecvFlags::TRUNC))?;
        let data = buffer.get(..len).ok_or_else(|| wrong("a long message"))?;
        total = total.saturating_add(len);
        let is_last = len == 0 || read(data, &mut out)?;
        if is_last || total >= MAX_BYTES || out.len() >= MAX_ENTRIES {
            out.truncate(MAX_ENTRIES);
            return Ok(out);
        }
    }
}

fn wrong(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("netlink: {what}"))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..)?.first_chunk().map(|b| u16::from_ne_bytes(*b))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..)?.first_chunk().map(|b| u32::from_ne_bytes(*b))
}

/// Messages and attributes start with their length and are padded to four
/// bytes: the first one without its padding, and the rest.
fn split(b: &[u8], len: usize, least: usize) -> io::Result<(&[u8], &[u8])> {
    if len < least || len > b.len() {
        return Err(wrong("a broken message"));
    }
    let next = len.next_multiple_of(4).min(b.len());
    Ok((
        b.get(..len).unwrap_or_default(),
        b.get(next..).unwrap_or_default(),
    ))
}

/// Reads the messages of one datagram; true after the last one.
fn read(mut data: &[u8], out: &mut Vec<Neighbour>) -> io::Result<bool> {
    while !data.is_empty() {
        let len = u32_at(data, 0).and_then(|n| usize::try_from(n).ok());
        let (message, rest) = split(data, len.unwrap_or(0), HEADER)?;
        data = rest;
        match u16_at(message, 4) {
            Some(NLMSG_DONE) => return Ok(true),
            Some(NLMSG_ERROR) => {
                let code = u32_at(message, HEADER).unwrap_or(0).cast_signed();
                return Err(io::Error::from_raw_os_error(code.saturating_neg()));
            }
            Some(RTM_NEWNEIGH) => {
                if let Some(n) = entry(message.get(HEADER..).unwrap_or_default())? {
                    out.push(n);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

fn entry(message: &[u8]) -> io::Result<Option<Neighbour>> {
    if u16_at(message, 8).is_none_or(|state| state & KNOWN == 0) {
        return Ok(None);
    }
    let mut attributes = message.get(NDMSG..).unwrap_or_default();
    let (mut ip, mut mac, mut age) = (None, None, 0);
    while !attributes.is_empty() {
        let len = u16_at(attributes, 0).map_or(0, usize::from);
        let (attribute, rest) = split(attributes, len, 4)?;
        attributes = rest;
        let value = attribute.get(4..).unwrap_or_default();
        match u16_at(attribute, 2) {
            Some(NDA_DST) => {
                ip = match value.len() {
                    4 => <[u8; 4]>::try_from(value)
                        .ok()
                        .map(|b| IpAddr::V4(Ipv4Addr::from(b))),
                    16 => <[u8; 16]>::try_from(value)
                        .ok()
                        .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
                    _ => None,
                }
            }
            Some(NDA_LLADDR) => mac = <[u8; 6]>::try_from(value).ok(),
            Some(NDA_CACHEINFO) => {
                // Confirmed (we heard an answer), used by us, changed (the
                // device asked for us).
                let confirmed = u32_at(value, 0).unwrap_or(0);
                let updated = u32_at(value, 8).unwrap_or(confirmed);
                age = confirmed.min(updated) / TICKS;
            }
            _ => {}
        }
    }
    Ok(match (ip, mac) {
        (Some(ip), Some(mac)) if mac != [0; 6] && !ip.is_multicast() => Some(Neighbour {
            ip,
            mac: Mac(mac),
            age_secs: age,
        }),
        _ => None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let len = u16::try_from(value.len() + 4).unwrap();
        let mut out = [len.to_ne_bytes(), kind.to_ne_bytes()].concat();
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(HEADER + body.len()).unwrap();
        let mut out = len.to_ne_bytes().to_vec();
        out.extend_from_slice(&kind.to_ne_bytes());
        out.resize(HEADER, 0);
        out.extend_from_slice(body);
        out
    }

    fn neighbour(state: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0; NDMSG];
        body.splice(8..10, state.to_ne_bytes());
        body.extend(attributes.concat());
        message(RTM_NEWNEIGH, &body)
    }

    #[test]
    fn entries_of_both_families() {
        let v4 = attribute(NDA_DST, &[192, 168, 1, 20]);
        let v6: Ipv6Addr = "2001:db8::20".parse().unwrap();
        let mac = attribute(NDA_LLADDR, &[2, 0, 0, 0, 0, 0x20]);
        let ages: Vec<u8> = [9000u32, 100, 4200, 1]
            .iter()
            .flat_map(|n| n.to_ne_bytes())
            .collect();
        let ages = attribute(NDA_CACHEINFO, &ages);
        let mut data = neighbour(0x02, &[v4.clone(), mac.clone(), ages]);
        data.extend(neighbour(
            0x04,
            &[attribute(NDA_DST, &v6.octets()), mac.clone()],
        ));
        // Nobody answers there, and an entry without a MAC address.
        data.extend(neighbour(0x20, &[v4.clone(), mac]));
        data.extend(neighbour(0x02, &[v4]));
        let mut out = Vec::new();
        assert!(!read(&data, &mut out).unwrap());
        let at = |ip: IpAddr, age_secs| Neighbour {
            ip,
            mac: Mac([2, 0, 0, 0, 0, 0x20]),
            age_secs,
        };
        assert_eq!(out, [at([192, 168, 1, 20].into(), 42), at(v6.into(), 0)]);
        data.extend(message(NLMSG_DONE, &[0; 4]));
        assert!(read(&data, &mut Vec::new()).unwrap());
        // Cut off anywhere, it is an error or less, never more.
        for end in 0..data.len() {
            let mut some = Vec::new();
            let _ = read(data.get(..end).unwrap(), &mut some);
            assert!(some.len() <= 2);
        }
    }

    #[test]
    fn errors_are_reported() {
        let mut out = Vec::new();
        let e = read(&message(NLMSG_ERROR, &(-1i32).to_ne_bytes()), &mut out).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(1));
        for data in [vec![1; 3], vec![0; 16], [255u8; 40].to_vec()] {
            assert!(read(&data, &mut out).is_err());
        }
    }

    proptest::proptest! {
        /// Whatever the bytes are, reading them ends, and an entry needs
        /// at least its two headers and two attributes.
        #[test]
        fn odd_messages(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..300),
            changes in proptest::collection::vec((0usize..200, 0u8..64), 0..6),
        ) {
            let mut out = Vec::new();
            let _ = read(&data, &mut out);
            proptest::prop_assert!(out.len() <= data.len() / 40);
            // Good messages with some bytes changed.
            let entry = neighbour(
                0x02,
                &[
                    attribute(NDA_DST, &[192, 168, 1, 20]),
                    attribute(NDA_LLADDR, &[2, 0, 0, 0, 0, 0x20]),
                    attribute(NDA_CACHEINFO, &[7; 16]),
                ],
            );
            let mut data = entry.repeat(3);
            for (at, value) in changes {
                if let Some(b) = data.get_mut(at) {
                    *b = value;
                }
            }
            let mut out = Vec::new();
            let _ = read(&data, &mut out);
            proptest::prop_assert!(out.len() <= data.len() / 40);
            proptest::prop_assert!(out.iter().all(|n| n.mac.0 != [0; 6]));
        }
    }

    #[test]
    fn the_kernel_answers() {
        let table = match table() {
            // qemu-arm and qemu-aarch64 do not pass this request on to the
            // kernel. A kernel says no in its answer, not when it is sent.
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                eprintln!("not tested: this emulator does not know the request");
                return;
            }
            table => table.unwrap(),
        };
        // What is in it depends on where the test runs.
        println!("{table:?}");
        for n in table {
            assert!(!n.ip.is_unspecified() && n.mac.0 != [0; 6], "{n:?}");
        }
    }
}
