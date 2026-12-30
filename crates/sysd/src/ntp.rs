//! Time servers (plan section 5.3): the settings file of `ntpd-rs`, and what
//! that daemon knows about the time.
//!
//! The file is `/data/ntp/ntp.toml`. The image starts the daemon with it if
//! it validates, and with its own defaults if not, so a mistake here never
//! leaves the device without time.

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use ruddi_common::config::Config;
use ruddi_common::dnsconfig::{self, Prefix};
use ruddi_common::proto::{NtpSource, NtpState};
use ruddi_common::{fsutil, unix_now};
use serde::Deserialize;
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, value};

use crate::network::Actions;

pub const NTPD_UNIT: &str = "ntpd-rs.service";
/// Directory inside `/data`, and the file in it.
pub const DIR: &str = "ntp";
pub const FILE: &str = "ntp.toml";
/// The daemon tells its state here, to root only.
pub const OBSERVE_SOCKET: &str = "/run/ntpd-rs/observe";

/// Settings file limit; the daemon's answer is smaller than this too.
const MAX_BYTES: u64 = 256 * 1024;
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);
/// A server that left this many questions in a row unanswered is gone.
const MISSED_POLLS: u32 = 3;
/// Seconds between the start of NTP's calendar (1900) and that of Unix.
const NTP_EPOCH: u64 = 2_208_988_800;

/// The device's own networks that may ask for the time
/// (`dns.allow_local_networks`); none when they cannot be read.
pub fn local_networks() -> Vec<Prefix> {
    ruddi_sys::net::local_networks()
        .map(|n| dnsconfig::local_networks(&n))
        .unwrap_or_default()
}

/// Builds the file from the `[time]` settings. `local` are the device's own
/// networks ([`local_networks`]).
pub fn render(cfg: &Config, local: &[Prefix]) -> String {
    let mut doc = DocumentMut::new();

    let mut observe = Table::new();
    observe.insert("log-level", value("info"));
    observe.insert("observation-path", value(OBSERVE_SOCKET));
    observe.insert("observation-permissions", value(0o600));
    doc.insert("observability", Item::Table(observe));

    let servers = &cfg.time.ntp_servers;
    let mut sources = ArrayOfTables::new();
    for s in servers {
        let mut t = Table::new();
        t.insert("mode", value("server"));
        t.insert("address", value(s));
        sources.push(t);
    }
    doc.insert("source", Item::ArrayOfTables(sources));

    // The same devices that may ask for names may ask for the time. Own
    // networks that allow_clients already covers are left out, so the file,
    // and with it the daemon, changes only for networks such as a public
    // IPv6 prefix.
    let mut allowed = cfg.dns.allow_prefixes();
    if cfg.dns.allow_local_networks {
        for net in local {
            if !allowed.iter().any(|p| p.covers(net)) {
                allowed.push(*net);
            }
        }
    }
    let clients: Array = allowed
        .into_iter()
        .flat_map(|p| {
            // One socket serves both families, so an IPv4 client is seen as
            // ::ffff:a.b.c.d.
            let mapped = match p.addr() {
                std::net::IpAddr::V4(a) => {
                    Some(format!("{}/{}", a.to_ipv6_mapped(), p.len_as_v6()))
                }
                std::net::IpAddr::V6(_) => None,
            };
            std::iter::once(p.to_string()).chain(mapped)
        })
        .collect();
    if cfg.time.serve_lan && !clients.is_empty() {
        let mut allow = InlineTable::new();
        allow.insert("filter", clients.into());
        allow.insert("action", "ignore".into());
        let mut t = Table::new();
        t.insert("listen", value("[::]:123"));
        t.insert("allowlist", value(allow));
        t.insert("rate-limiting-cache-size", value(256));
        t.insert("rate-limiting-cutoff-ms", value(100));
        let mut list = ArrayOfTables::new();
        list.push(t);
        doc.insert("server", Item::ArrayOfTables(list));
    }

    let mut sync = Table::new();
    // More than half of the servers that answer must agree in any case. With
    // two, one may be down.
    let agreeing = if servers.len() > 2 { 2 } else { 1 };
    sync.insert("minimum-agreeing-sources", value(agreeing));
    // A large step later on means something is wrong: stop, do not follow.
    sync.insert("single-step-panic-threshold", value(1800));
    // After a start the clock is usually behind: any step forward is fine,
    // back at most a day.
    let mut step = InlineTable::new();
    step.insert("forward", "inf".into());
    step.insert("backward", 86_400.into());
    sync.insert("startup-step-panic-threshold", value(step));
    doc.insert("synchronization", Item::Table(sync));

    format!("# Written by ruddi-sysd from the [time] settings. Do not edit.\n{doc}")
}

/// Writes the file if it differs. True if the daemon must start again.
pub fn write_file(cfg: &Config, local: &[Prefix], data_dir: &Path) -> io::Result<bool> {
    let dir = data_dir.join(DIR);
    let path = dir.join(FILE);
    let text = render(cfg, local);
    if fsutil::read_limited(&path, MAX_BYTES).is_ok_and(|old| old == text.as_bytes()) {
        return Ok(false);
    }
    // No parents: without /data there is nothing to write to.
    match std::fs::create_dir(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    // The daemon runs as its own user, and nothing here is private.
    fsutil::write_atomic(&path, text.as_bytes(), 0o644)?;
    Ok(true)
}

/// Starts the daemon again: it reads its file only at the start.
pub fn restart(actions: &Actions) {
    actions.run(&["/usr/bin/systemctl", "--no-block", "restart", NTPD_UNIT]);
}

/// What of the daemon's answer is used here. Numbers are seconds.
#[derive(Debug, Deserialize)]
struct Observed {
    system: System,
    #[serde(default)]
    sources: Vec<Source>,
    #[serde(default)]
    servers: Vec<serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
struct System {
    stratum: u8,
}

#[derive(Debug, Deserialize)]
struct Source {
    name: String,
    address: String,
    offset: f64,
    delay: f64,
    unanswered_polls: u32,
    last_update: Timestamp,
}

/// 32 bits of seconds since 1900, then 32 bits of fraction.
#[derive(Debug, Deserialize)]
struct Timestamp {
    timestamp: u64,
}

impl Timestamp {
    /// Unix seconds. NTP's counter starts again in 2036, so it is read as
    /// the time closest to `now`.
    fn unix(&self, now: u64) -> Option<u64> {
        if self.timestamp == 0 {
            return None;
        }
        let secs = self.timestamp >> 32;
        let age = (now.wrapping_add(NTP_EPOCH).wrapping_sub(secs)) & 0xffff_ffff;
        // More than half the range means a little in the future.
        Some(if age > u64::from(u32::MAX / 2) {
            now
        } else {
            now.saturating_sub(age)
        })
    }
}

fn millis(seconds: f64) -> f64 {
    (seconds * 1e6).round() / 1e3
}

fn summary(seen: Observed, now: u64) -> NtpState {
    NtpState {
        stratum: seen.system.stratum,
        serving: !seen.servers.is_empty(),
        sources: seen
            .sources
            .into_iter()
            .map(|s| {
                let last_answer = s.last_update.unix(now);
                let measured = |v: f64| last_answer.map(|_| millis(v));
                NtpSource {
                    answering: last_answer.is_some() && s.unanswered_polls < MISSED_POLLS,
                    offset_ms: measured(s.offset),
                    delay_ms: measured(s.delay),
                    last_answer,
                    name: without_port(&s.name).to_owned(),
                    address: without_port(&s.address).to_owned(),
                }
            })
            .collect(),
    }
}

/// `192.0.2.1:123`, `[2001:db8::1]:123`, `time.example:123` or none of these.
fn without_port(s: &str) -> &str {
    if let Some(v6) = s.strip_prefix('[') {
        return v6.split(']').next().unwrap_or(v6);
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => host,
        _ => s,
    }
}

/// Asks the daemon. Blocking, 2 s at most per read.
pub fn state(socket: &Path) -> io::Result<NtpState> {
    let bad = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
    let mut len = [0u8; 8];
    stream.read_exact(&mut len)?;
    let len = u64::from_be_bytes(len);
    if len > MAX_BYTES {
        return Err(bad("the answer is too long".into()));
    }
    let mut body = Vec::new();
    stream.take(len).read_to_end(&mut body)?;
    let seen: Observed = serde_json::from_slice(&body).map_err(|e| bad(e.to_string()))?;
    Ok(summary(seen, unix_now()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ruddi_common::config;

    fn config(time: &str) -> Config {
        config::parse(&format!("schema = 1\n[time]\n{time}\n"))
            .unwrap()
            .config
    }

    #[test]
    fn the_file_has_the_servers_and_only_serves_the_network() {
        let text = render(
            &config("ntp_servers = [\"192.0.2.1\", \"2001:db8::1\", \"time.example\"]"),
            &[],
        );
        let doc: DocumentMut = text.parse().unwrap();
        let sources: Vec<_> = doc["source"]
            .as_array_of_tables()
            .unwrap()
            .iter()
            .map(|t| t["address"].as_str().unwrap())
            .collect();
        assert_eq!(sources, ["192.0.2.1", "2001:db8::1", "time.example"]);
        let sync = &doc["synchronization"];
        assert_eq!(sync["minimum-agreeing-sources"].as_integer(), Some(2));
        let server = doc["server"].as_array_of_tables().unwrap().get(0).unwrap();
        let filter = server["allowlist"]["filter"].as_array().unwrap();
        let filter: Vec<_> = filter.iter().map(|v| v.as_str().unwrap()).collect();
        for net in ["192.168.0.0/16", "::ffff:192.168.0.0/112", "fe80::/10"] {
            assert!(filter.contains(&net), "{net} in {filter:?}");
        }
        assert!(!filter.iter().any(|n| n.ends_with("/0")));
    }

    #[test]
    fn one_server_is_enough_and_serving_can_be_off() {
        let text = render(
            &config("ntp_servers = [\"192.0.2.1\"]\nserve_lan = false"),
            &[],
        );
        assert!(text.contains("minimum-agreeing-sources = 1"), "{text}");
        assert!(!text.contains("[[server]]"), "{text}");
    }

    #[test]
    fn written_only_when_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let one = config("ntp_servers = [\"192.0.2.1\"]");
        assert!(write_file(&one, &[], dir.path()).unwrap());
        assert!(!write_file(&one, &[], dir.path()).unwrap());
        // A network that allow_clients covers changes nothing.
        let home = dnsconfig::local_networks(&[("192.168.1.20".parse().unwrap(), 24)]);
        assert!(!write_file(&one, &home, dir.path()).unwrap());
        assert!(write_file(&Config::default(), &[], dir.path()).unwrap());
        assert!(write_file(&one, &[], &dir.path().join("missing")).is_err());
    }

    #[test]
    fn own_public_networks_may_ask_for_the_time() {
        let local = dnsconfig::local_networks(&[
            ("2001:db8:1:2::5".parse().unwrap(), 64),
            ("198.51.100.7".parse().unwrap(), 24),
            ("192.168.1.20".parse().unwrap(), 24),
            ("fe80::1".parse().unwrap(), 64),
            ("203.0.113.9".parse().unwrap(), 8),
        ]);
        let filter = |cfg: &Config| -> Vec<String> {
            let doc: DocumentMut = render(cfg, &local).parse().unwrap();
            doc["server"][0]["allowlist"]["filter"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect()
        };
        let on = filter(&config("ntp_servers = [\"192.0.2.1\"]"));
        for net in [
            "2001:db8:1:2::/64",
            "198.51.100.0/24",
            "::ffff:198.51.100.0/120",
        ] {
            assert!(on.iter().any(|n| n == net), "{net} in {on:?}");
        }
        // Covered by allow_clients, or too wide to count.
        for net in ["192.168.1.0/24", "fe80::/64", "203.0.0.0/8"] {
            assert!(!on.iter().any(|n| n == net), "{net} in {on:?}");
        }
        let off = filter(
            &config::parse(
                "schema = 1\n[dns]\nallow_local_networks = false\n[time]\nntp_servers = [\"192.0.2.1\"]\n",
            )
            .unwrap()
            .config,
        );
        assert!(!off.iter().any(|n| n.starts_with("2001:db8")), "{off:?}");
    }

    #[test]
    fn ports_are_left_out() {
        for (with, without) in [
            ("192.0.2.1:123", "192.0.2.1"),
            ("[2001:db8::1]:123", "2001:db8::1"),
            ("2001:db8::1:123", "2001:db8::1:123"),
            ("time.example:123", "time.example"),
            ("time.example", "time.example"),
        ] {
            assert_eq!(without_port(with), without);
        }
    }

    // As ntpd-rs 1.9.0 answers: one server that answered, one that has not.
    const ANSWER: &str = r#"{"program":{"version":"1.9.0","build_commit":"-","uptime_seconds":21.0,
        "now":{"timestamp":17211948832454102075}},
        "system":{"stratum":2,"reference_id":2130706433,"leap_indicator":"NoWarning"},
        "sources":[
          {"offset":7.41626136177598e-05,"uncertainty":0.0143,"delay":0.0002061163541409458,
           "last_update":{"timestamp":17211948813337467841},"unanswered_polls":0,"poll_interval":4,
           "nts_cookies":null,"name":"192.0.2.1:123","address":"192.0.2.1:123","id":1},
          {"offset":0.0,"uncertainty":2147483648.5,"delay":2147483648.5,
           "last_update":{"timestamp":0},"unanswered_polls":8,"poll_interval":4,
           "name":"time.example:123","address":"192.0.2.2:123","id":2}],
        "servers":[{"address":"[::]:123","stats":{"received_packets":1}}]}"#;

    #[test]
    fn reads_the_answer_of_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("observe");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let serve = std::thread::spawn(move || {
            use std::io::Write;
            for len in [ANSWER.len() as u64, 1 << 40] {
                let (mut s, _) = listener.accept().unwrap();
                s.write_all(&len.to_be_bytes()).unwrap();
                let _ = s.write_all(ANSWER.as_bytes());
            }
        });
        let now = (17_211_948_832_454_102_075_u64 >> 32) - NTP_EPOCH;
        let seen = state(&path).unwrap();
        assert_eq!((seen.stratum, seen.serving), (2, true));
        assert!(state(&path).is_err(), "an endless answer");
        serve.join().unwrap();
        let seen = summary(serde_json::from_str(ANSWER).unwrap(), now);
        let [good, silent] = seen.sources.as_slice() else {
            panic!()
        };
        assert_eq!(good.name, "192.0.2.1");
        assert!(good.answering && !silent.answering);
        assert_eq!((good.offset_ms, good.delay_ms), (Some(0.074), Some(0.206)));
        assert_eq!(good.last_answer, Some(now - 5));
        assert_eq!((silent.offset_ms, silent.last_answer), (None, None));
        assert_eq!(silent.address, "192.0.2.2");
    }

    #[test]
    fn the_calendar_of_ntp_may_start_again() {
        // 7 February 2036, 06:28:16 UTC, is second 0 of the next era.
        let now = (1_u64 << 32) - NTP_EPOCH + 10;
        let at = |secs: u64| Timestamp {
            timestamp: (secs << 32) | 1,
        };
        assert_eq!(at(4).unix(now), Some(now - 6));
        assert_eq!(at(0xffff_ffff).unix(now), Some(now - 11));
        assert_eq!(at(12).unix(now), Some(now));
    }
}
