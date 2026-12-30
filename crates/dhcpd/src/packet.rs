//! DHCP messages (RFC 2131, options RFC 2132): a strict parser for bytes
//! from the network and an encoder for our replies. No I/O, never panics,
//! fuzzed (`fuzz/fuzz_targets/dhcp_message.rs`).

use std::net::Ipv4Addr;

use ruddi_common::dhcpconfig::Mac;

/// Fixed part: header, `chaddr`, `sname`, `file`.
const FIXED: usize = 236;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Largest message accepted. Ethernet carries at most 1472 bytes without
/// fragments; nothing a client sends comes near this.
pub const MAX_MESSAGE: usize = 4096;
/// Every client must accept a DHCP message of this size (RFC 2131: a
/// 576-byte IP datagram, less the IP and UDP headers).
pub const SAFE_REPLY: usize = 548;
/// Shorter messages are padded to this: some old clients and relays drop
/// anything below the BOOTP minimum.
const MIN_REPLY: usize = 300;

pub const BOOTREQUEST: u8 = 1;
pub const BOOTREPLY: u8 = 2;
/// `flags`: the client cannot receive unicast before it has an address.
pub const FLAG_BROADCAST: u16 = 0x8000;

/// Option codes used here.
pub mod opt {
    pub const SUBNET_MASK: u8 = 1;
    pub const ROUTER: u8 = 3;
    pub const DNS: u8 = 6;
    pub const HOSTNAME: u8 = 12;
    pub const DOMAIN: u8 = 15;
    pub const BROADCAST: u8 = 28;
    pub const NTP: u8 = 42;
    pub const REQUESTED_IP: u8 = 50;
    pub const LEASE_TIME: u8 = 51;
    pub const OVERLOAD: u8 = 52;
    pub const MESSAGE_TYPE: u8 = 53;
    pub const SERVER_ID: u8 = 54;
    pub const PARAMETERS: u8 = 55;
    pub const MESSAGE: u8 = 56;
    pub const MAX_SIZE: u8 = 57;
    pub const RENEWAL: u8 = 58;
    pub const REBINDING: u8 = 59;
    pub const VENDOR_CLASS: u8 = 60;
    pub const CLIENT_ID: u8 = 61;
    pub const RAPID_COMMIT: u8 = 80;
    pub const FQDN: u8 = 81;
    pub const DOMAIN_SEARCH: u8 = 119;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::Discover => 1,
            Kind::Offer => 2,
            Kind::Request => 3,
            Kind::Decline => 4,
            Kind::Ack => 5,
            Kind::Nak => 6,
            Kind::Release => 7,
            Kind::Inform => 8,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Kind::Discover,
            2 => Kind::Offer,
            3 => Kind::Request,
            4 => Kind::Decline,
            5 => Kind::Ack,
            6 => Kind::Nak,
            7 => Kind::Release,
            8 => Kind::Inform,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    TooShort,
    TooLong,
    /// Neither a request nor a reply.
    BadOp,
    /// Not an Ethernet-style (6-byte) hardware address.
    BadHardware,
    /// Plain BOOTP, or not DHCP at all.
    NotDhcp,
    /// An option runs past the end.
    BadOptions,
    /// Missing or unknown message type (option 53).
    BadType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub op: u8,
    pub kind: Kind,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub mac: Mac,
    /// Every option but the message type, in order; repeated options are
    /// joined (RFC 3396).
    options: Vec<(u8, Vec<u8>)>,
}

/// Reads bytes with bounds checks.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }
    fn ip(&mut self) -> Option<Ipv4Addr> {
        self.array::<4>().map(Ipv4Addr::from)
    }
}

/// Reads one option area. A missing end marker is accepted: some clients
/// fill the packet to the last byte.
fn read_options(area: &[u8], out: &mut Vec<(u8, Vec<u8>)>) -> Result<(), ParseError> {
    let mut r = Reader(area);
    while let Some(code) = r.u8() {
        match code {
            0 => continue,
            255 => break,
            _ => {}
        }
        let len = r.u8().ok_or(ParseError::BadOptions)?;
        let data = r.take(usize::from(len)).ok_or(ParseError::BadOptions)?;
        match out.iter_mut().find(|(c, _)| *c == code) {
            Some((_, d)) => d.extend_from_slice(data),
            None => out.push((code, data.to_vec())),
        }
    }
    Ok(())
}

impl Message {
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.len() > MAX_MESSAGE {
            return Err(ParseError::TooLong);
        }
        let mut r = Reader(bytes);
        let short = ParseError::TooShort;
        let op = r.u8().ok_or(short)?;
        if op != BOOTREQUEST && op != BOOTREPLY {
            return Err(ParseError::BadOp);
        }
        let _htype = r.u8().ok_or(short)?;
        if r.u8().ok_or(short)? != 6 {
            return Err(ParseError::BadHardware);
        }
        let _hops = r.u8().ok_or(short)?;
        let xid = r.u32().ok_or(short)?;
        let secs = r.u16().ok_or(short)?;
        let flags = r.u16().ok_or(short)?;
        let ciaddr = r.ip().ok_or(short)?;
        let yiaddr = r.ip().ok_or(short)?;
        let _siaddr = r.ip().ok_or(short)?;
        let giaddr = r.ip().ok_or(short)?;
        let mac = Mac(r.array().ok_or(short)?);
        let _padding = r.take(10).ok_or(short)?;
        let sname = r.take(64).ok_or(short)?;
        let file = r.take(128).ok_or(short)?;
        if !mac.is_unicast() {
            return Err(ParseError::BadHardware);
        }
        if r.take(4) != Some(&COOKIE) {
            return Err(ParseError::NotDhcp);
        }

        let mut options = Vec::new();
        read_options(r.0, &mut options)?;
        // Option overload: `file` and `sname` may carry more options.
        let overload = options
            .iter()
            .find(|(c, _)| *c == opt::OVERLOAD)
            .and_then(|(_, d)| d.first().copied())
            .unwrap_or(0);
        if overload & 1 != 0 {
            read_options(file, &mut options)?;
        }
        if overload & 2 != 0 {
            read_options(sname, &mut options)?;
        }
        let at = options
            .iter()
            .position(|(c, _)| *c == opt::MESSAGE_TYPE)
            .ok_or(ParseError::NotDhcp)?;
        let (_, ty) = options.remove(at);
        let kind = match ty.as_slice() {
            [c] => Kind::from_code(*c).ok_or(ParseError::BadType)?,
            _ => return Err(ParseError::BadType),
        };
        Ok(Self {
            op,
            kind,
            xid,
            secs,
            flags,
            ciaddr,
            yiaddr,
            giaddr,
            mac,
            options,
        })
    }

    /// A message from a client (for the check for other servers and tests).
    pub fn request(kind: Kind, mac: Mac, xid: u32) -> Self {
        Self {
            op: BOOTREQUEST,
            kind,
            xid,
            secs: 0,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            mac,
            options: Vec::new(),
        }
    }

    /// An empty reply to `req`.
    pub fn reply_to(req: &Message, kind: Kind) -> Self {
        Self {
            op: BOOTREPLY,
            kind,
            xid: req.xid,
            secs: 0,
            flags: req.flags & FLAG_BROADCAST,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: req.giaddr,
            mac: req.mac,
            options: Vec::new(),
        }
    }

    pub fn option(&self, code: u8) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, d)| d.as_slice())
    }

    pub fn has(&self, code: u8) -> bool {
        self.option(code).is_some()
    }

    /// Sets an option, unless the data is empty.
    pub fn set(&mut self, code: u8, data: impl Into<Vec<u8>>) {
        let data = data.into();
        if data.is_empty() {
            return;
        }
        match self.options.iter_mut().find(|(c, _)| *c == code) {
            Some((_, d)) => *d = data,
            None => self.options.push((code, data)),
        }
    }

    /// Like [`Self::set`], for options that may be empty (Rapid Commit).
    pub fn set_flag(&mut self, code: u8) {
        if !self.has(code) {
            self.options.push((code, Vec::new()));
        }
    }

    pub fn set_ip(&mut self, code: u8, ip: Ipv4Addr) {
        self.set(code, ip.octets());
    }

    pub fn set_ips(&mut self, code: u8, ips: &[Ipv4Addr]) {
        self.set(
            code,
            ips.iter().flat_map(|ip| ip.octets()).collect::<Vec<u8>>(),
        );
    }

    pub fn set_u32(&mut self, code: u8, v: u32) {
        self.set(code, v.to_be_bytes());
    }

    /// An option that holds exactly one address.
    pub fn ip(&self, code: u8) -> Option<Ipv4Addr> {
        let a: [u8; 4] = self.option(code)?.try_into().ok()?;
        Some(Ipv4Addr::from(a))
    }

    pub fn u32(&self, code: u8) -> Option<u32> {
        self.option(code)?.try_into().ok().map(u32::from_be_bytes)
    }

    pub fn u16(&self, code: u8) -> Option<u16> {
        self.option(code)?.try_into().ok().map(u16::from_be_bytes)
    }

    /// The host name the client sent: option 12, or the first label of its
    /// full name (option 81). Printable text only, not yet a DNS label.
    pub fn hostname(&self) -> Option<String> {
        self.option(opt::HOSTNAME)
            .and_then(|d| printable(d, 63))
            .or_else(|| self.fqdn_label())
    }

    /// Option 81 (RFC 4702): three bytes of flags, then the name as text or
    /// (with the E flag) as DNS labels.
    fn fqdn_label(&self) -> Option<String> {
        let (head, name) = self.option(opt::FQDN)?.split_at_checked(3)?;
        if head.first()? & 0x04 != 0 {
            let (len, rest) = name.split_first()?;
            printable(rest.get(..usize::from(*len))?, 63)
        } else {
            printable(name, 253)?.split('.').next().map(String::from)
        }
        .filter(|s| !s.is_empty())
    }

    pub fn vendor_class(&self) -> Option<String> {
        self.option(opt::VENDOR_CLASS)
            .and_then(|d| printable(d, 64))
    }

    /// The message as bytes. Options that do not fit into `max` bytes are
    /// left out, last ones first, so callers set the important ones first.
    pub fn encode(&self, max: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(SAFE_REPLY);
        out.extend_from_slice(&[self.op, 1, 6, 0]);
        out.extend_from_slice(&self.xid.to_be_bytes());
        out.extend_from_slice(&self.secs.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        for ip in [self.ciaddr, self.yiaddr, Ipv4Addr::UNSPECIFIED, self.giaddr] {
            out.extend_from_slice(&ip.octets());
        }
        out.extend_from_slice(&self.mac.0);
        out.resize(FIXED, 0);
        out.extend_from_slice(&COOKIE);
        out.extend_from_slice(&[opt::MESSAGE_TYPE, 1, self.kind.code()]);
        for (code, data) in &self.options {
            // Room for this option (split into parts of 255 bytes, RFC 3396)
            // and the end marker.
            let parts = data.len().div_ceil(255).max(1);
            if out.len() + data.len() + 2 * parts + 1 > max {
                continue;
            }
            if data.is_empty() {
                out.extend_from_slice(&[*code, 0]);
            }
            for part in data.chunks(255) {
                out.push(*code);
                out.push(u8::try_from(part.len()).unwrap_or(u8::MAX));
                out.extend_from_slice(part);
            }
        }
        out.push(255);
        if out.len() < MIN_REPLY {
            out.resize(MIN_REPLY, 0);
        }
        out
    }
}

/// Text from a client: trailing zero bytes cut, printable ASCII only.
fn printable(d: &[u8], max: usize) -> Option<String> {
    let end = d.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    let d = d.get(..end)?;
    if d.is_empty() || !d.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return None;
    }
    let text: String = d.iter().take(max).map(|b| char::from(*b)).collect();
    Some(text)
}

/// Domain names as uncompressed DNS labels (option 119, RFC 3397).
pub fn encode_search(domains: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for d in domains {
        for label in d.split('.').filter(|l| !l.is_empty()) {
            let Ok(len) = u8::try_from(label.len()) else {
                continue;
            };
            out.push(len.min(63));
            out.extend(label.bytes().take(63));
        }
        out.push(0);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const M: Mac = Mac([0x02, 0, 0, 0, 0, 1]);

    fn raw(options: &[u8]) -> Vec<u8> {
        let mut b = Message::request(Kind::Discover, M, 7).encode(SAFE_REPLY);
        b.truncate(FIXED + 4);
        b.extend_from_slice(options);
        b
    }

    #[test]
    fn round_trip() {
        let mut m = Message::request(Kind::Request, M, 0xdead_beef);
        m.flags = FLAG_BROADCAST;
        m.set_ip(opt::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 100));
        m.set(opt::HOSTNAME, "laptop");
        m.set_flag(opt::RAPID_COMMIT);
        let bytes = m.encode(SAFE_REPLY);
        assert_eq!(bytes.len(), 300);
        assert_eq!(Message::parse(&bytes).unwrap(), m);
        assert_eq!(m.hostname().as_deref(), Some("laptop"));
    }

    #[test]
    fn rejects_what_is_not_dhcp() {
        assert_eq!(Message::parse(&[]), Err(ParseError::TooShort));
        assert_eq!(Message::parse(&[1; 100]), Err(ParseError::BadHardware));
        assert_eq!(Message::parse(&[3; 300]), Err(ParseError::BadOp));
        assert_eq!(Message::parse(&[1; 5000]), Err(ParseError::TooLong));
        // BOOTP: no options with a message type.
        assert_eq!(Message::parse(&raw(&[255])), Err(ParseError::NotDhcp));
        let mut b = raw(&[53, 1, 1, 255]);
        b[FIXED] = 0;
        assert_eq!(Message::parse(&b), Err(ParseError::NotDhcp));
        // A multicast or empty hardware address.
        let mut b = raw(&[53, 1, 1, 255]);
        b[28] = 0x01;
        assert_eq!(Message::parse(&b), Err(ParseError::BadHardware));
    }

    #[test]
    fn broken_options() {
        assert_eq!(
            Message::parse(&raw(&[53, 1, 1, 12, 200, b'x'])),
            Err(ParseError::BadOptions)
        );
        assert_eq!(
            Message::parse(&raw(&[53, 1, 1, 12])),
            Err(ParseError::BadOptions)
        );
        assert_eq!(Message::parse(&raw(&[53, 1, 9])), Err(ParseError::BadType));
        assert_eq!(
            Message::parse(&raw(&[53, 2, 1, 1])),
            Err(ParseError::BadType)
        );
        // No end marker is fine.
        assert!(Message::parse(&raw(&[0, 0, 53, 1, 1])).is_ok());
    }

    #[test]
    fn repeated_and_overloaded_options_are_joined() {
        let m = Message::parse(&raw(&[53, 1, 1, 12, 2, b'n', b'a', 12, 1, b's', 255])).unwrap();
        assert_eq!(m.hostname().as_deref(), Some("nas"));
        let mut b = raw(&[53, 1, 1, 52, 1, 1, 255]);
        // `file` starts after the header, chaddr and sname.
        b[108..115].copy_from_slice(&[12, 4, b't', b'v', b'-', b'1', 255]);
        assert_eq!(
            Message::parse(&b).unwrap().hostname().as_deref(),
            Some("tv-1")
        );
    }

    #[test]
    fn long_options_are_split() {
        let mut m = Message::request(Kind::Offer, M, 1);
        m.set(opt::DOMAIN_SEARCH, vec![7u8; 301]);
        let b = m.encode(1400);
        assert_eq!(b[FIXED + 7], opt::DOMAIN_SEARCH);
        assert_eq!(b[FIXED + 8], 255);
        assert_eq!(
            Message::parse(&b).unwrap().option(opt::DOMAIN_SEARCH),
            Some(&[7u8; 301][..])
        );
        // Too big for a client that takes 548 bytes: left out.
        assert!(!Message::parse(&m.encode(SAFE_REPLY)).unwrap().has(119));
    }

    #[test]
    fn names_from_option_81() {
        let mut m = Message::request(Kind::Request, M, 1);
        m.set(opt::FQDN, b"\x00\x00\x00PC-7.corp.example".to_vec());
        assert_eq!(m.hostname().as_deref(), Some("PC-7"));
        m.set(opt::FQDN, b"\x04\x00\x00\x03box\x04home\x00".to_vec());
        assert_eq!(m.hostname().as_deref(), Some("box"));
        m.set(opt::FQDN, b"\x04\x00\x00\x3fbox".to_vec());
        assert_eq!(m.hostname(), None);
        // Option 12 wins; unprintable names are ignored.
        m.set(opt::HOSTNAME, b"real\0".to_vec());
        assert_eq!(m.hostname().as_deref(), Some("real"));
        m.set(opt::HOSTNAME, b"a\x07b".to_vec());
        m.set(opt::FQDN, b"\0\0\0".to_vec());
        assert_eq!(m.hostname(), None);
    }

    #[test]
    fn search_domains() {
        assert_eq!(
            encode_search(&["home.arpa".into(), "a.b".into()]),
            b"\x04home\x04arpa\x00\x01a\x01b\x00"
        );
    }

    proptest! {
        #[test]
        fn parse_never_panics(mut b in proptest::collection::vec(any::<u8>(), 0..700), dhcp in any::<bool>()) {
            if dhcp && b.len() > FIXED + 4 {
                b[0] = 1;
                b[2] = 6;
                b[28] = 2;
                b[FIXED..FIXED + 4].copy_from_slice(&COOKIE);
            }
            if let Ok(m) = Message::parse(&b) {
                let _ = (m.hostname(), m.vendor_class());
                let out = m.encode(SAFE_REPLY);
                prop_assert!(out.len() <= SAFE_REPLY);
                prop_assert!(Message::parse(&out).is_ok());
            }
        }
    }
}
