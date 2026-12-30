//! Packets below UDP, for DHCP: a client without an address can only be
//! reached by its hardware address, and address probes are ARP. Also the
//! list of network interfaces. The kernel adds and strips the Ethernet
//! header (`SOCK_DGRAM` packet sockets). Needs `CAP_NET_RAW`.

use std::ffi::CStr;
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;

/// A network interface.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    /// Hardware address, if it is an Ethernet-style one.
    pub mac: Option<[u8; 6]>,
    /// Turned on (says nothing about the cable).
    pub up: bool,
    /// IPv4 addresses with their prefix length.
    pub addresses: Vec<(Ipv4Addr, u8)>,
}

/// All network interfaces.
pub fn interfaces() -> io::Result<Vec<Interface>> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: getifaddrs writes a list head into `ifap`, freed below.
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out: Vec<Interface> = Vec::new();
    let mut cur = ifap;
    while !cur.is_null() {
        #[allow(unsafe_code)]
        // SAFETY: `cur` is a node of the list returned by getifaddrs, which
        // stays valid until freeifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        #[allow(unsafe_code)]
        // SAFETY: `ifa_name` is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
        // Addresses may carry a label such as `eth0:1`.
        let name = name.to_string_lossy();
        let name = name.split(':').next().unwrap_or("").to_string();
        let at = match out.iter().position(|i| i.name == name) {
            Some(i) => i,
            None => {
                out.push(Interface {
                    name,
                    ..Interface::default()
                });
                out.len() - 1
            }
        };
        let Some(entry) = out.get_mut(at) else {
            continue;
        };
        #[allow(unsafe_code)]
        // SAFETY: `ifa_addr` points at a sockaddr of at least `sa_family`'s
        // size.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        if family == libc::AF_PACKET {
            #[allow(unsafe_code)]
            // SAFETY: for AF_PACKET the sockaddr is a `sockaddr_ll`.
            let ll: libc::sockaddr_ll = unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast()) };
            entry.index = u32::try_from(ll.sll_ifindex).unwrap_or(0);
            entry.mac = mac_of(&ll).filter(|_| ll.sll_hatype == libc::ARPHRD_ETHER);
            let up = u32::try_from(libc::IFF_UP).unwrap_or(0);
            entry.up = ifa.ifa_flags & up != 0;
        } else if family == libc::AF_INET && !ifa.ifa_netmask.is_null() {
            #[allow(unsafe_code)]
            // SAFETY: for AF_INET the sockaddr is a `sockaddr_in`.
            let sin: libc::sockaddr_in = unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast()) };
            #[allow(unsafe_code)]
            // SAFETY: the netmask has the family of the address.
            let mask: libc::sockaddr_in =
                unsafe { std::ptr::read_unaligned(ifa.ifa_netmask.cast()) };
            let prefix = u32::from_be(mask.sin_addr.s_addr).leading_ones();
            entry.addresses.push((
                Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                u8::try_from(prefix).unwrap_or(32),
            ));
        }
    }
    #[allow(unsafe_code)]
    // SAFETY: `ifap` came from getifaddrs and is freed exactly once.
    unsafe {
        libc::freeifaddrs(ifap);
    }
    Ok(out)
}

fn mac_of(ll: &libc::sockaddr_ll) -> Option<[u8; 6]> {
    let [a, b, c, d, e, f, _, _] = ll.sll_addr;
    (ll.sll_halen == 6).then_some([a, b, c, d, e, f])
}

/// What a receiving packet socket lets through. Checked in the kernel, so
/// other traffic does not wake the process up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// ARP replies.
    ArpReply,
    /// Unfragmented IPv4 UDP datagrams to this port.
    UdpPort(u16),
}

impl Filter {
    fn ethertype(self) -> u16 {
        match self {
            Filter::ArpReply => ETHERTYPE_ARP,
            Filter::UdpPort(_) => ETHERTYPE_IPV4,
        }
    }

    /// Classic BPF; offsets count from the ARP or IP header.
    fn program(self) -> Vec<libc::sock_filter> {
        const LOAD_BYTE: u32 = libc::BPF_LD | libc::BPF_B | libc::BPF_ABS;
        const LOAD_HALF: u32 = libc::BPF_LD | libc::BPF_H | libc::BPF_ABS;
        const LOAD_HALF_X: u32 = libc::BPF_LD | libc::BPF_H | libc::BPF_IND;
        /// X = length of the IP header at this offset.
        const LOAD_IP_LEN: u32 = libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH;
        const JUMP_EQ: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        const JUMP_SET: u32 = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
        const RETURN: u32 = libc::BPF_RET | libc::BPF_K;
        let op = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
            code: u16::try_from(code).unwrap_or(0),
            jt,
            jf,
            k,
        };
        match self {
            Filter::ArpReply => vec![
                op(LOAD_HALF, 0, 0, 6), // operation
                op(JUMP_EQ, 0, 1, 2),
                op(RETURN, 0, 0, 0xffff),
                op(RETURN, 0, 0, 0),
            ],
            Filter::UdpPort(port) => vec![
                op(LOAD_BYTE, 0, 0, 9), // protocol
                op(JUMP_EQ, 0, 6, 17),
                op(LOAD_HALF, 0, 0, 6), // fragment offset
                op(JUMP_SET, 4, 0, 0x1fff),
                op(LOAD_IP_LEN, 0, 0, 0),
                op(LOAD_HALF_X, 0, 0, 2), // destination port
                op(JUMP_EQ, 0, 1, u32::from(port)),
                op(RETURN, 0, 0, 0xffff),
                op(RETURN, 0, 0, 0),
            ],
        }
    }
}

/// A non-blocking packet socket on one interface. Without a filter it can
/// only send.
pub fn socket(ifindex: u32, filter: Option<Filter>) -> io::Result<OwnedFd> {
    #[allow(unsafe_code)]
    // SAFETY: socket(2) takes no pointers. Protocol 0 receives nothing.
    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if let Some(filter) = filter {
        attach(&fd, filter)?;
        // Binding starts the reception, with the filter already in place.
        let addr = address(ifindex, filter.ethertype(), [0; 6])?;
        #[allow(unsafe_code)]
        // SAFETY: `addr` is a live sockaddr_ll of the stated size.
        let rc = unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), ADDRESS_LEN) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(fd)
}

fn attach(fd: &OwnedFd, filter: Filter) -> io::Result<()> {
    let mut program = filter.program();
    let fprog = libc::sock_fprog {
        len: u16::try_from(program.len()).map_err(|_| io::Error::other("filter length"))?,
        filter: program.as_mut_ptr(),
    };
    #[allow(unsafe_code)]
    // SAFETY: `fprog` describes `program`, which outlives the call; the
    // kernel copies and checks it.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const fprog).cast(),
            SOCK_FPROG_LEN,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(clippy::cast_possible_truncation)]
const ADDRESS_LEN: libc::socklen_t = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
#[allow(clippy::cast_possible_truncation)]
const SOCK_FPROG_LEN: libc::socklen_t = size_of::<libc::sock_fprog>() as libc::socklen_t;

fn address(ifindex: u32, ethertype: u16, mac: [u8; 6]) -> io::Result<libc::sockaddr_ll> {
    let [a, b, c, d, e, f] = mac;
    Ok(libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as libc::sa_family_t,
        sll_protocol: ethertype.to_be(),
        sll_ifindex: i32::try_from(ifindex)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: [a, b, c, d, e, f, 0, 0],
    })
}

/// Sends one packet to a hardware address. Does not block.
pub fn send(
    fd: BorrowedFd<'_>,
    ifindex: u32,
    ethertype: u16,
    to: [u8; 6],
    packet: &[u8],
) -> io::Result<()> {
    let addr = address(ifindex, ethertype, to)?;
    #[allow(unsafe_code)]
    // SAFETY: `packet` and `addr` are live and their sizes are exact.
    let n = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            libc::MSG_DONTWAIT,
            (&raw const addr).cast(),
            ADDRESS_LEN,
        )
    };
    match usize::try_from(n) {
        Ok(n) if n == packet.len() => Ok(()),
        Ok(_) => Err(io::Error::from(io::ErrorKind::WriteZero)),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

/// A received packet, without the Ethernet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    pub len: usize,
    /// Hardware address of the sender.
    pub from: Option<[u8; 6]>,
    /// Sent by this host itself.
    pub outgoing: bool,
}

/// Receives one packet, cut to the buffer. `WouldBlock` when none waits
/// (for use with tokio's `async_io`).
pub fn recv(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<Received> {
    let mut addr = MaybeUninit::<libc::sockaddr_ll>::zeroed();
    let mut addr_len = ADDRESS_LEN;
    #[allow(unsafe_code)]
    // SAFETY: `buf` and `addr` are live, exclusively borrowed and of the
    // stated sizes.
    let n = unsafe {
        libc::recvfrom(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
            addr.as_mut_ptr().cast(),
            &mut addr_len,
        )
    };
    let len = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    #[allow(unsafe_code)]
    // SAFETY: zero-initialised (a valid value) and partly overwritten by
    // the kernel.
    let addr = unsafe { addr.assume_init() };
    Ok(Received {
        len: len.min(buf.len()),
        from: mac_of(&addr),
        outgoing: addr.sll_pkttype == libc::PACKET_OUTGOING,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::AsFd;
    use std::time::Duration;

    #[test]
    fn loopback_is_listed() {
        let all = interfaces().unwrap();
        let lo = all.iter().find(|i| i.name == "lo").unwrap();
        assert!(lo.index > 0 && lo.mac.is_none());
        if lo.up {
            assert!(lo.addresses.contains(&(Ipv4Addr::LOCALHOST, 8)));
        }
    }

    /// Needs root; does nothing otherwise.
    #[test]
    fn filter_lets_only_one_port_through() {
        let lo = interfaces().unwrap();
        let lo = lo.iter().find(|i| i.name == "lo").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        let fd = match socket(lo.index, Some(Filter::UdpPort(port))) {
            Ok(fd) => fd,
            // Not root, or emulated without packet sockets.
            Err(_) => return,
        };
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.send_to(b"wrong port", other.local_addr().unwrap())
            .unwrap();
        other
            .send_to(b"right port", udp.local_addr().unwrap())
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let mut buf = [0u8; 1500];
        let mut seen = 0;
        while let Ok(r) = recv(fd.as_fd(), &mut buf) {
            assert_eq!(&buf[28..r.len], b"right port");
            seen += 1;
        }
        // Loopback shows each packet twice: going out and coming in.
        assert!(seen >= 1);
    }

    #[test]
    fn filter_programs_are_accepted() {
        // Attaching checks the program; any socket will do.
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd: OwnedFd = udp.into();
        for f in [Filter::ArpReply, Filter::UdpPort(68)] {
            attach(&fd, f).unwrap();
        }
    }
}
