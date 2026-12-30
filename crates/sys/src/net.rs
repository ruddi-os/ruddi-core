//! UDP with packet info: learn which local address a query was sent to and
//! answer from exactly that address. A server bound to the wildcard address
//! must do this on hosts with several addresses (typical for IPv6: link-local,
//! ULA and global on one interface), or clients drop the reply because it
//! comes from an address they did not ask.

use std::io;
use std::mem::{MaybeUninit, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, BorrowedFd};

/// What kind of socket a descriptor is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    Datagram,
    Stream,
    Other,
}

/// `SO_TYPE` of a socket (for sockets passed in by the service manager).
pub fn socket_kind(fd: BorrowedFd<'_>) -> io::Result<SocketKind> {
    let ty = getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_TYPE)?;
    Ok(match ty {
        libc::SOCK_DGRAM => SocketKind::Datagram,
        libc::SOCK_STREAM => SocketKind::Stream,
        _ => SocketKind::Other,
    })
}

/// Asks the kernel to report the destination address of received
/// datagrams. `v6` is the socket's address family.
pub fn enable_pktinfo(fd: BorrowedFd<'_>, v6: bool) -> io::Result<()> {
    if v6 {
        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
        // Dual-stack sockets report IPv4 packets with IP_PKTINFO.
        let _ = setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
        Ok(())
    } else {
        setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)
    }
}

/// A received datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    pub len: usize,
    pub src: SocketAddr,
    /// Local address the datagram was sent to, when packet info is on.
    pub dst: Option<IpAddr>,
    /// Interface it arrived on (0 when unknown).
    pub ifindex: u32,
    /// The datagram was larger than the buffer and was cut.
    pub truncated: bool,
}

/// Room for one IPv4 and one IPv6 packet-info message.
const CONTROL_WORDS: usize = 16;

/// Non-blocking `recvmsg` with packet info. Returns `WouldBlock` when no
/// datagram is waiting (for use with tokio's `async_io`).
pub fn recv_with_dst(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<Received> {
    let mut addr = MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // u64 words keep the control buffer aligned for `cmsghdr`.
    let mut control = [0u64; CONTROL_WORDS];
    #[allow(unsafe_code)]
    // SAFETY: `msghdr` is a plain C struct; all-zero is a valid value
    // (null pointers, zero lengths) that we then fill in field by field.
    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_name = addr.as_mut_ptr().cast();
    msg.msg_namelen = socklen(size_of::<libc::sockaddr_storage>())?;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    // The field is `size_t` with glibc and `socklen_t` with musl.
    #[allow(clippy::useless_conversion)]
    let controllen = size_of::<[u64; CONTROL_WORDS]>()
        .try_into()
        .map_err(|_| io::Error::other("control length"))?;
    msg.msg_controllen = controllen;

    #[allow(unsafe_code)]
    // SAFETY: every pointer in `msg` refers to a live, exclusively borrowed
    // buffer of the stated length (`addr`, `iov` -> `buf`, `control`), all
    // of which outlive the call.
    let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
    let len = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;

    #[allow(unsafe_code)]
    // SAFETY: the kernel initialised `msg_namelen` bytes of `addr`; the
    // rest is still zero from `zeroed()`, so the whole value is initialised.
    let storage = unsafe { addr.assume_init() };
    let src = from_sockaddr(&storage)?;

    let mut dst = None;
    let mut ifindex = 0;
    #[allow(unsafe_code)]
    // SAFETY: `msg` describes a valid control buffer filled by the kernel.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        #[allow(unsafe_code)]
        // SAFETY: CMSG_FIRSTHDR/CMSG_NXTHDR only return non-null pointers to
        // complete headers inside the control buffer.
        let hdr = unsafe { &*cmsg };
        #[allow(unsafe_code)]
        // SAFETY: as above; the data follows the header inside the buffer.
        let data = unsafe { libc::CMSG_DATA(cmsg) };
        if hdr.cmsg_level == libc::IPPROTO_IP && hdr.cmsg_type == libc::IP_PKTINFO {
            #[allow(unsafe_code)]
            // SAFETY: an IP_PKTINFO message carries one `in_pktinfo`; the
            // read is unaligned-safe.
            let info: libc::in_pktinfo = unsafe { std::ptr::read_unaligned(data.cast()) };
            dst = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                info.ipi_addr.s_addr,
            ))));
            ifindex = u32::try_from(info.ipi_ifindex).unwrap_or(0);
        } else if hdr.cmsg_level == libc::IPPROTO_IPV6 && hdr.cmsg_type == libc::IPV6_PKTINFO {
            #[allow(unsafe_code)]
            // SAFETY: an IPV6_PKTINFO message carries one `in6_pktinfo`.
            let info: libc::in6_pktinfo = unsafe { std::ptr::read_unaligned(data.cast()) };
            let a = Ipv6Addr::from(info.ipi6_addr.s6_addr);
            dst = Some(a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4));
            ifindex = info.ipi6_ifindex;
        }
        #[allow(unsafe_code)]
        // SAFETY: `cmsg` points into the control buffer described by `msg`.
        let next = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        cmsg = next;
    }
    Ok(Received {
        len: len.min(buf.len()),
        src,
        dst,
        ifindex,
        truncated: msg.msg_flags & libc::MSG_TRUNC != 0,
    })
}

/// Non-blocking `sendmsg` to `dst`, from local address `src` when given
/// (and of the same family as `dst`). Returns `WouldBlock` when the socket
/// buffer is full.
pub fn send_from(
    fd: BorrowedFd<'_>,
    buf: &[u8],
    dst: SocketAddr,
    src: Option<IpAddr>,
    ifindex: u32,
) -> io::Result<usize> {
    let v6_socket = matches!(local_family(fd)?, libc::AF_INET6);
    // On an IPv6 socket an IPv4 peer is written as a mapped address.
    let dst = match (v6_socket, dst) {
        (true, SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => dst,
    };
    let (mut storage, addr_len) = to_sockaddr(dst);
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr().cast_mut().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u64; CONTROL_WORDS];
    #[allow(unsafe_code)]
    // SAFETY: all-zero is a valid `msghdr`, filled in below.
    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_name = (&raw mut storage).cast();
    msg.msg_namelen = addr_len;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    // Pick the packet-info form that matches how the kernel sees `dst`.
    let info = match (src, dst) {
        (Some(IpAddr::V4(s)), SocketAddr::V4(_)) => Some(Pktinfo::V4(s)),
        (Some(IpAddr::V6(s)), SocketAddr::V6(d)) if d.ip().to_ipv4_mapped().is_none() => {
            Some(Pktinfo::V6(s))
        }
        _ => None,
    };
    if let Some(info) = info {
        let data_len = match info {
            Pktinfo::V4(_) => size_of::<libc::in_pktinfo>(),
            Pktinfo::V6(_) => size_of::<libc::in6_pktinfo>(),
        };
        let data_len_u32 = u32::try_from(data_len).map_err(|_| io::Error::other("cmsg size"))?;
        #[allow(unsafe_code)]
        // SAFETY: CMSG_SPACE is a pure size computation.
        let space = unsafe { libc::CMSG_SPACE(data_len_u32) };
        msg.msg_control = control.as_mut_ptr().cast();
        #[allow(clippy::useless_conversion)]
        let controllen = space
            .try_into()
            .map_err(|_| io::Error::other("control length"))?;
        msg.msg_controllen = controllen;
        #[allow(unsafe_code)]
        // SAFETY: `msg` now describes `control`, which is large enough for
        // one header plus `data_len` bytes (CMSG_SPACE above).
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() {
            return Err(io::Error::other("no room for packet info"));
        }
        #[allow(unsafe_code)]
        // SAFETY: CMSG_LEN is a pure size computation.
        let cmsg_len = unsafe { libc::CMSG_LEN(data_len_u32) };
        #[allow(unsafe_code)]
        // SAFETY: `cmsg` is non-null and points at the start of `control`,
        // which is aligned and large enough for a header.
        let hdr = unsafe { &mut *cmsg };
        #[allow(clippy::useless_conversion)]
        let cmsg_len = cmsg_len
            .try_into()
            .map_err(|_| io::Error::other("cmsg length"))?;
        hdr.cmsg_len = cmsg_len;
        #[allow(unsafe_code)]
        // SAFETY: the data area lies inside `control` (CMSG_SPACE above).
        let data = unsafe { libc::CMSG_DATA(cmsg) };
        match info {
            Pktinfo::V4(s) => {
                hdr.cmsg_level = libc::IPPROTO_IP;
                hdr.cmsg_type = libc::IP_PKTINFO;
                let pi = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from(s).to_be(),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                #[allow(unsafe_code)]
                // SAFETY: room for one `in_pktinfo` at `data` (see above).
                unsafe {
                    std::ptr::write_unaligned(data.cast(), pi);
                }
            }
            Pktinfo::V6(s) => {
                hdr.cmsg_level = libc::IPPROTO_IPV6;
                hdr.cmsg_type = libc::IPV6_PKTINFO;
                let pi = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: s.octets(),
                    },
                    ipi6_ifindex: ifindex,
                };
                #[allow(unsafe_code)]
                // SAFETY: room for one `in6_pktinfo` at `data` (see above).
                unsafe {
                    std::ptr::write_unaligned(data.cast(), pi);
                }
            }
        }
    }

    #[allow(unsafe_code)]
    // SAFETY: every pointer in `msg` refers to a live buffer of the stated
    // length (`storage`, `iov` -> `buf`, `control`) that outlives the call.
    let n = unsafe {
        libc::sendmsg(
            fd.as_raw_fd(),
            &msg,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

#[derive(Clone, Copy)]
enum Pktinfo {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

/// Addresses configured on the host's interfaces (loopback included).
pub fn local_addresses() -> io::Result<Vec<IpAddr>> {
    Ok(local_networks()?.into_iter().map(|(a, _)| a).collect())
}

/// Addresses configured on the host's interfaces with their prefix length
/// (loopback included). An address without a netmask counts as a host
/// address (/32 or /128).
pub fn local_networks() -> io::Result<Vec<(IpAddr, u8)>> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: getifaddrs writes a list head into `ifap`, freed below.
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut cur = ifap;
    while !cur.is_null() {
        #[allow(unsafe_code)]
        // SAFETY: `cur` is a node of the list returned by getifaddrs, which
        // stays valid until freeifaddrs.
        let ifa = unsafe { &*cur };
        if let Some(addr) = sockaddr_ip(ifa.ifa_addr) {
            let len = sockaddr_ip(ifa.ifa_netmask)
                .filter(|m| m.is_ipv4() == addr.is_ipv4())
                .map_or(if addr.is_ipv4() { 32 } else { 128 }, |m| match m {
                    IpAddr::V4(m) => u8::try_from(u32::from(m).leading_ones()).unwrap_or(32),
                    IpAddr::V6(m) => u8::try_from(u128::from(m).leading_ones()).unwrap_or(128),
                });
            out.push((addr, len));
        }
        cur = ifa.ifa_next;
    }
    #[allow(unsafe_code)]
    // SAFETY: `ifap` came from getifaddrs and is freed exactly once.
    unsafe {
        libc::freeifaddrs(ifap);
    }
    Ok(out)
}

/// The IP address in a sockaddr from getifaddrs, if it is IPv4 or IPv6.
fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    #[allow(unsafe_code)]
    // SAFETY: a non-null sockaddr from getifaddrs is at least `sa_family`
    // long and lives until freeifaddrs, which the caller has not called.
    let family = i32::from(unsafe { (*sa).sa_family });
    if family == libc::AF_INET {
        #[allow(unsafe_code)]
        // SAFETY: for AF_INET the sockaddr is a `sockaddr_in`.
        let sin: libc::sockaddr_in = unsafe { std::ptr::read_unaligned(sa.cast()) };
        Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
            sin.sin_addr.s_addr,
        ))))
    } else if family == libc::AF_INET6 {
        #[allow(unsafe_code)]
        // SAFETY: for AF_INET6 the sockaddr is a `sockaddr_in6`.
        let sin6: libc::sockaddr_in6 = unsafe { std::ptr::read_unaligned(sa.cast()) };
        Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
    } else {
        None
    }
}

fn socklen(n: usize) -> io::Result<libc::socklen_t> {
    libc::socklen_t::try_from(n).map_err(|_| io::Error::other("socklen"))
}

fn local_family(fd: BorrowedFd<'_>) -> io::Result<i32> {
    let mut st = MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut len = socklen(size_of::<libc::sockaddr_storage>())?;
    #[allow(unsafe_code)]
    // SAFETY: `st` is a writable sockaddr_storage of `len` bytes.
    let rc = unsafe { libc::getsockname(fd.as_raw_fd(), st.as_mut_ptr().cast(), &mut len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(unsafe_code)]
    // SAFETY: zero-initialised and partly written by the kernel.
    let st = unsafe { st.assume_init() };
    Ok(i32::from(st.ss_family))
}

fn to_sockaddr(a: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    #[allow(unsafe_code)]
    // SAFETY: all-zero is a valid sockaddr_storage.
    let mut st: libc::sockaddr_storage = unsafe { MaybeUninit::zeroed().assume_init() };
    let len = match a {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            #[allow(unsafe_code)]
            // SAFETY: sockaddr_storage is larger than and aligned for
            // sockaddr_in.
            unsafe {
                std::ptr::write_unaligned((&raw mut st).cast(), sin);
            }
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v6) => {
            #[allow(unsafe_code)]
            // SAFETY: all-zero is a valid sockaddr_in6 (fields set below).
            let mut sin6: libc::sockaddr_in6 = unsafe { MaybeUninit::zeroed().assume_init() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            #[allow(unsafe_code)]
            // SAFETY: sockaddr_storage is larger than and aligned for
            // sockaddr_in6.
            unsafe {
                std::ptr::write_unaligned((&raw mut st).cast(), sin6);
            }
            size_of::<libc::sockaddr_in6>()
        }
    };
    // Both sizes are small constants.
    (st, libc::socklen_t::try_from(len).unwrap_or(0))
}

fn from_sockaddr(st: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
    match i32::from(st.ss_family) {
        libc::AF_INET => {
            #[allow(unsafe_code)]
            // SAFETY: the family says this storage holds a sockaddr_in.
            let sin: libc::sockaddr_in =
                unsafe { std::ptr::read_unaligned((st as *const libc::sockaddr_storage).cast()) };
            Ok(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                u16::from_be(sin.sin_port),
            )))
        }
        libc::AF_INET6 => {
            #[allow(unsafe_code)]
            // SAFETY: the family says this storage holds a sockaddr_in6.
            let sin6: libc::sockaddr_in6 =
                unsafe { std::ptr::read_unaligned((st as *const libc::sockaddr_storage).cast()) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Ok(match ip.to_ipv4_mapped() {
                Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
                None => SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )),
            })
        }
        f => Err(io::Error::other(format!("unexpected address family {f}"))),
    }
}

fn getsockopt_int(fd: BorrowedFd<'_>, level: i32, name: i32) -> io::Result<i32> {
    let mut v: libc::c_int = 0;
    let mut len = socklen(size_of::<libc::c_int>())?;
    #[allow(unsafe_code)]
    // SAFETY: `v` is a writable c_int and `len` its size.
    let rc =
        unsafe { libc::getsockopt(fd.as_raw_fd(), level, name, (&raw mut v).cast(), &mut len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(v)
}

fn setsockopt_int(fd: BorrowedFd<'_>, level: i32, name: i32, value: i32) -> io::Result<()> {
    let v: libc::c_int = value;
    #[allow(unsafe_code)]
    // SAFETY: we pass a pointer to a live c_int and its exact size.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw const v).cast(),
            socklen(size_of::<libc::c_int>())?,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Lets a raw ICMPv6 socket receive only messages of one type, so the
/// process does not wake up for every neighbour discovery packet.
pub fn icmpv6_only(fd: BorrowedFd<'_>, kind: u8) -> io::Result<()> {
    /// `ICMP6_FILTER` from `<linux/icmpv6.h>`.
    const ICMP6_FILTER: libc::c_int = 1;
    // One bit per type; a set bit blocks it.
    let mut filter = [u32::MAX; 8];
    if let Some(word) = filter.get_mut(usize::from(kind / 32)) {
        *word &= !(1 << (kind % 32));
    }
    let len = libc::socklen_t::try_from(size_of_val(&filter)).unwrap_or(0);
    #[allow(unsafe_code)]
    // SAFETY: the pointer and length describe `filter`, which lives until
    // the call returns; the kernel only reads it.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_ICMPV6,
            ICMP6_FILTER,
            filter.as_ptr().cast(),
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::AsFd;
    use std::time::Duration;

    fn recv_blocking(s: &UdpSocket, buf: &mut [u8]) -> Received {
        for _ in 0..200 {
            match recv_with_dst(s.as_fd(), buf) {
                Ok(r) => return r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        }
        panic!("nothing received");
    }

    fn round_trip(server_addr: &str, client_addr: &str) {
        let Ok(server) = UdpSocket::bind(server_addr) else {
            return; // no IPv6 in this environment
        };
        let v6 = server.local_addr().unwrap().is_ipv6();
        enable_pktinfo(server.as_fd(), v6).unwrap();
        assert_eq!(socket_kind(server.as_fd()).unwrap(), SocketKind::Datagram);
        let client = UdpSocket::bind(client_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let port = server.local_addr().unwrap().port();
        let target = SocketAddr::new(client.local_addr().unwrap().ip(), port);
        client.send_to(b"ping", target).unwrap();

        let mut buf = [0u8; 64];
        let r = recv_blocking(&server, &mut buf);
        assert_eq!(&buf[..r.len], b"ping");
        assert_eq!(r.src, client.local_addr().unwrap());
        assert_eq!(r.dst, Some(target.ip()));
        assert!(!r.truncated);

        let sent = send_from(server.as_fd(), b"pong", r.src, r.dst, r.ifindex).unwrap();
        assert_eq!(sent, 4);
        let mut back = [0u8; 16];
        let (n, from) = client.recv_from(&mut back).unwrap();
        assert_eq!(&back[..n], b"pong");
        assert_eq!(from.ip(), target.ip());
    }

    #[test]
    fn ipv4_round_trip_with_packet_info() {
        round_trip("0.0.0.0:0", "127.0.0.1:0");
    }

    #[test]
    fn ipv6_round_trip_with_packet_info() {
        round_trip("[::]:0", "[::1]:0");
    }

    #[test]
    fn truncation_is_reported() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        enable_pktinfo(server.as_fd(), false).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .send_to(&[7u8; 100], server.local_addr().unwrap())
            .unwrap();
        let mut buf = [0u8; 10];
        let r = recv_blocking(&server, &mut buf);
        assert!(r.truncated);
        assert_eq!(r.len, 10);
    }

    #[test]
    fn lists_local_addresses() {
        let addrs = local_addresses().unwrap();
        assert!(addrs.iter().any(|a| a.is_loopback()), "{addrs:?}");
        let nets = local_networks().unwrap();
        assert!(
            nets.contains(&(IpAddr::V4(Ipv4Addr::LOCALHOST), 8)),
            "{nets:?}"
        );
    }
}
