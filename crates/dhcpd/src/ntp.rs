//! Whether this device's own NTP server answers with a good clock. Only
//! then are clients told to use it (option 42).

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::net::UdpSocket;

const TIMEOUT: Duration = Duration::from_secs(2);

/// Asks the NTP server at `ip` for the time (RFC 5905 client mode).
pub async fn answers(ip: Ipv4Addr) -> bool {
    matches!(
        tokio::time::timeout(TIMEOUT, ask(ip, 123)).await,
        Ok(Ok(true))
    )
}

async fn ask(ip: Ipv4Addr, port: u16) -> io::Result<bool> {
    let s = UdpSocket::bind((ip, 0)).await?;
    s.connect((ip, port)).await?;
    let mut query = [0u8; 48];
    // Version 4, mode 3 (client).
    if let Some(b) = query.first_mut() {
        *b = 0b00_100_011;
    }
    s.send(&query).await?;
    let mut buf = [0u8; 128];
    let n = s.recv(&mut buf).await?;
    Ok(is_good(buf.get(..n).unwrap_or_default()))
}

fn is_good(reply: &[u8]) -> bool {
    let (Some([flags, stratum]), 48..) = (reply.first_chunk::<2>(), reply.len()) else {
        return false;
    };
    // Leap 3 means "not synchronised"; mode 4 is a server's answer.
    flags >> 6 != 3 && flags & 7 == 4 && (1..=15).contains(stratum)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn only_synchronised_servers_count() {
        let reply = |flags: u8, stratum: u8| {
            let mut r = [0u8; 48];
            r[0] = flags;
            r[1] = stratum;
            is_good(&r)
        };
        assert!(reply(0x24, 2));
        assert!(!reply(0xe4, 2), "leap alarm");
        assert!(!reply(0x24, 0), "kiss of death");
        assert!(!reply(0x24, 16));
        assert!(!reply(0x23, 2), "not a server");
        assert!(!is_good(&[0x24, 2]));
    }

    #[tokio::test]
    async fn asks_over_the_network() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let answer = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!((n, buf[0]), (48, 0x23));
            let mut r = [0u8; 48];
            r[0] = 0x24;
            r[1] = 3;
            server.send_to(&r, from).await.unwrap();
        });
        assert!(ask(Ipv4Addr::LOCALHOST, port).await.unwrap());
        answer.await.unwrap();
        assert!(ask(Ipv4Addr::LOCALHOST, port).await.is_err());
    }
}
