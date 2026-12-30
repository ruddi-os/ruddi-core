//! The clock: its time zone, the servers it follows, and what they say.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::State;
use ruddi_common::config::{TimeConfig, is_domain_name};
use ruddi_common::proto::{self, NtpSource, Reply};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::dns_settings::list;
use super::system::ClockState;
use super::{Json, blocking, same_variants};
use crate::auth::{Admin, Reader};
use crate::backend::BackendError;
use crate::clock::Time;
use crate::config::{Edited, section, set, strings};
use crate::problem::{Invalid, Problem, Result, sentence};
use crate::state::App;

const MAX_SERVERS: usize = 8;

/// A time server and how it answers
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TimeSource {
    /// As in the settings
    pub server: String,
    pub answering: bool,
    /// How far this device's clock is behind the server; negative: ahead
    #[schema(required = true)]
    pub offset_ms: Option<f64>,
    /// The way to the server and back
    #[schema(required = true)]
    pub delay_ms: Option<f64>,
    #[schema(required = true)]
    pub last_answer: Option<Time>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TimeSettings {
    pub now: Time,
    pub state: ClockState,
    /// How far the clock is off now; null until it is synced
    #[schema(required = true)]
    pub offset_ms: Option<f64>,
    /// Such as Europe/Helsinki
    pub time_zone: String,
    /// Addresses or names
    pub servers: Vec<String>,
    /// These are the servers of a new device
    pub is_default: bool,
    /// Other devices in the network may ask this one for the time
    pub serve_lan: bool,
    /// One for each server. Null: the time service does not answer, for
    /// example because it is just starting again
    #[schema(required = true)]
    pub sources: Option<Vec<TimeSource>>,
}

/// What is left out stays as it is
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimeChange {
    /// One of `GET /time/zones`
    #[schema(nullable = false, max_length = 64)]
    pub time_zone: Option<String>,
    /// Addresses or names
    #[schema(nullable = false, min_items = 1, max_items = 8)]
    pub servers: Option<Vec<String>>,
    #[schema(nullable = false)]
    pub serve_lan: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TimeZones {
    pub items: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClockSetting {
    pub time: Time,
}

same_variants!(proto::ClockState, ClockState: Synced Restored);

fn address(text: &str) -> std::result::Result<String, String> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return if ip.is_unspecified() || ip.is_loopback() {
            Err("this is the device itself".into())
        } else {
            Ok(ip.to_string())
        };
    }
    let name = text.trim_end_matches('.').to_ascii_lowercase();
    // `1.2.3` is a name to DNS, but a typing mistake here.
    let numbers = name.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if is_domain_name(&name) && !numbers {
        Ok(name)
    } else {
        Err(format!("{text:?} is not an address or a name"))
    }
}

fn is_same(configured: &str, reported: &str) -> bool {
    match (configured.parse::<IpAddr>(), reported.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => configured
            .trim_end_matches('.')
            .eq_ignore_ascii_case(reported.trim_end_matches('.')),
    }
}

/// The settings with what the time daemon says about each server. A new one
/// is not known to the daemon for a moment.
fn sources(servers: &[String], seen: &[NtpSource]) -> Vec<TimeSource> {
    servers
        .iter()
        .map(|server| {
            let s = seen.iter().find(|s| is_same(server, &s.name));
            TimeSource {
                server: server.clone(),
                answering: s.is_some_and(|s| s.answering),
                offset_ms: s.and_then(|s| s.offset_ms),
                delay_ms: s.and_then(|s| s.delay_ms),
                last_answer: s.and_then(|s| s.last_answer).map(Time::from_unix),
            }
        })
        .collect()
}

/// The middle one, so that a single wrong server does not count.
fn offset(sources: &[TimeSource]) -> Option<f64> {
    let mut all: Vec<f64> = sources
        .iter()
        .filter(|s| s.answering)
        .filter_map(|s| s.offset_ms)
        .collect();
    all.sort_by(f64::total_cmp);
    all.get(all.len().saturating_sub(1) / 2).copied()
}

async fn now(app: &App) -> Result<TimeSettings> {
    let config = app.config.get().await?;
    let report = match app.sysd.call(proto::Command::TimeStatus {}).await {
        Ok(Reply::TimeStatus(t)) => *t,
        Ok(other) => return Err(Problem::internal(format!("unexpected reply {other:?}"))),
        Err(e) => return Err(e.problem("system service")),
    };
    let time = config.config.time.clone();
    let state = ClockState::from(report.clock);
    let sources = report.ntp.map(|n| sources(&time.ntp_servers, &n.sources));
    Ok(TimeSettings {
        now: Time::now(),
        offset_ms: sources
            .as_deref()
            .filter(|_| state == ClockState::Synced)
            .and_then(offset),
        state,
        time_zone: config.config.system.timezone.clone(),
        is_default: time.ntp_servers == TimeConfig::default().ntp_servers,
        servers: time.ntp_servers,
        serve_lan: time.serve_lan,
        sources,
    })
}

/// The clock, its time zone and its servers
#[utoipa::path(get, path = "/time", tag = "system", operation_id = "getTime",
    responses((status = 200, body = TimeSettings)))]
pub async fn get_time(State(app): State<Arc<App>>, _: Reader) -> Result<axum::Json<TimeSettings>> {
    Ok(axum::Json(now(&app).await?))
}

/// Change the time zone or the time servers
#[utoipa::path(patch, path = "/time", tag = "system", operation_id = "updateTime",
    request_body = TimeChange,
    responses((status = 200, body = TimeSettings),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_time(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(change): Json<TimeChange>,
) -> Result<axum::Json<TimeSettings>> {
    let mut errors = Invalid::new();
    let servers = change
        .servers
        .map(|s| list(&mut errors, "/servers", &s, MAX_SERVERS, address));
    if errors.is_empty() && servers.as_ref().is_some_and(Vec::is_empty) {
        errors.push("/servers", "Add at least one server.");
    }
    if let Some(zone) = &change.time_zone {
        let shared = Arc::clone(&app);
        let zones = blocking(move || Ok::<_, Problem>(shared.zones().to_vec())).await?;
        if !zones.contains(zone) {
            errors.push("/timeZone", "This time zone is not known.");
        }
    }
    errors.finish()?;
    app.config
        .edit(|doc, _| {
            if let Some(zone) = &change.time_zone {
                set(section(doc, "system")?, "timezone", zone.as_str());
            }
            let time = section(doc, "time")?;
            if let Some(servers) = &servers {
                set(time, "ntp_servers", strings(servers));
            }
            if let Some(serve) = change.serve_lan {
                set(time, "serve_lan", serve);
            }
            Ok(Edited::within((), "time"))
        })
        .await?;
    tracing::info!(by = %me.user.name, "time settings changed");
    Ok(axum::Json(now(&app).await?))
}

/// Time zones to choose from
#[utoipa::path(get, path = "/time/zones", tag = "system", operation_id = "listTimeZones",
    responses((status = 200, body = TimeZones)))]
pub async fn list_time_zones(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<TimeZones>> {
    let items = blocking(move || Ok::<_, Problem>(app.zones().to_vec())).await?;
    Ok(axum::Json(TimeZones { items }))
}

/// Set the clock by hand
///
/// For a device without internet. Not while the clock is synced.
#[utoipa::path(post, path = "/time/set", tag = "system", operation_id = "setTime",
    request_body = ClockSetting,
    responses((status = 200, body = TimeSettings),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn set_time(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<ClockSetting>,
) -> Result<axum::Json<TimeSettings>> {
    let too_early = || Invalid::one("/time", "This time cannot be right.");
    let unix_ms = u64::try_from(body.time.as_ms()).map_err(|_| too_early())?;
    match app
        .sysd
        .call::<Reply>(proto::Command::SetTime { unix_ms })
        .await
    {
        Ok(_) => {}
        Err(BackendError::Refused(r)) if r.code == "conflict" => {
            return Err(Problem::conflict(sentence(&r.message)));
        }
        Err(BackendError::Refused(r)) if r.code == "invalid" => return Err(too_early()),
        Err(e) => return Err(e.problem("system service")),
    }
    tracing::warn!(by = %me.user.name, to = %body.time, "clock set by hand");
    Ok(axum::Json(now(&app).await?))
}

/// Names of the time zones in the image, such as `Europe/Helsinki`, sorted.
pub fn zones_in(dir: &std::path::Path) -> Vec<String> {
    fn visit(dir: &std::path::Path, prefix: &str, depth: u8, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            // Lower case and names with a dot are lists and copies.
            let is_zone = name.starts_with(|c: char| c.is_ascii_uppercase())
                && !name.contains('.')
                && name != "Factory";
            if !is_zone {
                continue;
            }
            let full = format!("{prefix}{name}");
            // Follows links: many zones are links to another one.
            match std::fs::metadata(entry.path()) {
                Ok(m) if m.is_dir() && depth < 3 => {
                    visit(&entry.path(), &format!("{full}/"), depth + 1, out);
                }
                Ok(m) if m.is_file() => out.push(full),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    visit(dir, "", 0, &mut out);
    // The C library knows it without a file.
    if !out.iter().any(|z| z == "UTC") {
        out.push("UTC".into());
    }
    out.sort();
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn source(name: &str, answering: bool, offset: f64) -> NtpSource {
        NtpSource {
            name: name.into(),
            address: "192.0.2.9".into(),
            answering,
            offset_ms: Some(offset),
            delay_ms: Some(1.0),
            last_answer: Some(1_800_000_000),
        }
    }

    #[test]
    fn servers_are_matched_and_the_middle_offset_counts() {
        let servers = ["192.0.2.1", "2001:DB8::1", "Time.Example.", "192.0.2.4"];
        let seen = [
            source("192.0.2.1", true, 0.5),
            source("2001:db8::1", true, -900.0),
            source("time.example", true, 0.2),
            source("192.0.2.4", false, 77.0),
        ];
        let all = sources(&servers.map(String::from), &seen);
        assert!(all.iter().take(3).all(|s| s.answering));
        assert_eq!(offset(&all), Some(0.2));
        let unknown = sources(&["192.0.2.7".into()], &seen);
        assert!(!unknown.iter().any(|s| s.answering));
        assert_eq!(offset(&unknown), None);
    }

    #[test]
    fn server_addresses() {
        assert_eq!(address("Time.Example.").unwrap(), "time.example");
        assert_eq!(address("2001:DB8::1").unwrap(), "2001:db8::1");
        for bad in ["", "1.2.3", "127.0.0.1", "::", "a b", "192.0.2.1:123"] {
            assert!(address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn time_zones_without_the_lists() {
        let dir = tempfile::tempdir().unwrap();
        for f in [
            "Europe/Helsinki",
            "America/Argentina/Ushuaia",
            "posix/Europe/Helsinki",
            "zone1970.tab",
            "Factory",
            "GMT",
        ] {
            let p = dir.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "TZif").unwrap();
        }
        let zones = zones_in(dir.path());
        let all = ["America/Argentina/Ushuaia", "Europe/Helsinki", "GMT", "UTC"];
        assert_eq!(zones, all);
    }
}
