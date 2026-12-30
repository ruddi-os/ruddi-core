//! Names of the home network, and other DNS servers for some zones.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::Config;
use ruddi_common::dnsconfig::{self, DnsConfig, canonical_name};
use ruddi_common::dnspolicy::{ConditionalForwarder, ForwardZone};
use serde::{Deserialize, Serialize};
use toml_edit::Table;
use utoipa::ToSchema;

use super::{Id, Json, MAX_COMMENT, id_of, line};
use crate::auth::{Admin, Reader};
use crate::config::{Edited, add, entries, set, set_or_clear, strings};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

const MAX_NAME: usize = 253;
const MAX_VALUE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum LocalRecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ptr,
    Srv,
    Txt,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LocalRecord {
    /// Changes when the record changes
    pub id: String,
    /// Full name; a name without a dot gets the local domain
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: LocalRecordType,
    /// Address, target name, text, 'preference host' for MX, or 'priority
    /// weight port target' for SRV
    pub value: String,
    #[schema(maximum = 86400)]
    pub ttl: u32,
    pub comment: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LocalRecords {
    #[schema(examples("home.arpa"))]
    pub local_domain: String,
    pub items: Vec<LocalRecord>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalRecordInput {
    #[schema(min_length = 1, max_length = 253)]
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: LocalRecordType,
    #[schema(min_length = 1, max_length = 1024)]
    pub value: String,
    /// Seconds; left out: the usual one for local names
    #[schema(nullable = false, maximum = 86400)]
    pub ttl: Option<u32>,
    #[serde(default)]
    #[schema(max_length = 200)]
    pub comment: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Forwarder {
    pub id: String,
    /// A domain, or a reverse zone as a CIDR prefix such as 192.168.1.0/24
    pub zone: String,
    pub servers: Vec<String>,
    pub comment: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Forwarders {
    pub items: Vec<Forwarder>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwarderInput {
    #[schema(min_length = 1, max_length = 253)]
    pub zone: String,
    /// IP addresses, with a port if it is not 53
    #[schema(min_items = 1, max_items = 4)]
    pub servers: Vec<String>,
    #[serde(default)]
    #[schema(max_length = 200)]
    pub comment: String,
}

impl LocalRecordType {
    fn text(self) -> &'static str {
        match self {
            LocalRecordType::A => "A",
            LocalRecordType::Aaaa => "AAAA",
            LocalRecordType::Cname => "CNAME",
            LocalRecordType::Mx => "MX",
            LocalRecordType::Ptr => "PTR",
            LocalRecordType::Srv => "SRV",
            LocalRecordType::Txt => "TXT",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        use LocalRecordType::{A, Aaaa, Cname, Mx, Ptr, Srv, Txt};
        [A, Aaaa, Cname, Mx, Ptr, Srv, Txt]
            .into_iter()
            .find(|t| t.text().eq_ignore_ascii_case(text.trim()))
    }
}

fn record_id(r: &dnsconfig::LocalRecord, domain: &str) -> String {
    let rtype = r.rtype.trim().to_ascii_uppercase();
    id_of(&[&r.owner(domain), &rtype, r.value.trim()])
}

/// `None` for a record that is not valid; `dnsd` does not serve it either.
fn view(r: &dnsconfig::LocalRecord, dns: &DnsConfig) -> Option<LocalRecord> {
    let domain = dns.local_domain();
    Some(LocalRecord {
        id: record_id(r, &domain),
        name: r.owner(&domain),
        rtype: LocalRecordType::parse(&r.rtype)?,
        value: r.value.clone(),
        ttl: if r.ttl == 0 { dns.local_ttl } else { r.ttl },
        comment: r.comment.clone(),
    })
}

/// The record to store, or what is wrong with it. `at` is the place of the
/// one it replaces.
fn checked(
    body: &LocalRecordInput,
    dns: &DnsConfig,
    at: Option<usize>,
) -> Result<dnsconfig::LocalRecord> {
    let domain = dns.local_domain();
    let mut errors = Invalid::new();
    let name = line(&mut errors, "/name", &body.name, 1, MAX_NAME);
    let value = line(&mut errors, "/value", &body.value, 1, MAX_VALUE);
    let comment = line(&mut errors, "/comment", &body.comment, 0, MAX_COMMENT);
    errors.finish()?;
    let old = at.and_then(|at| dns.records.get(at));
    let mut record = dnsconfig::LocalRecord {
        name: canonical_name(&name),
        rtype: body.rtype.text().to_owned(),
        value,
        ttl: body.ttl.unwrap_or(0),
        comment,
    };
    if let Some(old) = old {
        // Forms send back what they were given: the full name and the real
        // TTL. Keep the short forms, which follow the settings.
        if old.owner(&domain) == record.owner(&domain) {
            record.name.clone_from(&old.name);
        }
        if old.ttl == 0 && record.ttl == dns.local_ttl {
            record.ttl = 0;
        }
    }
    if let Err(e) = record.data(&domain) {
        return Err(Invalid::one("/value", crate::problem::sentence(&e)));
    }
    let owner = record.owner(&domain);
    let is_cname = |r: &dnsconfig::LocalRecord| r.rtype.eq_ignore_ascii_case("CNAME");
    let id = record_id(&record, &domain);
    for (i, other) in dns.records.iter().enumerate() {
        if Some(i) == at || other.owner(&domain) != owner {
            continue;
        }
        if record_id(other, &domain) == id {
            return Err(Problem::conflict("This record is already here"));
        }
        if is_cname(other) || is_cname(&record) {
            return Err(Problem::conflict(
                "A name with a CNAME record can’t have other records",
            ));
        }
    }
    Ok(record)
}

fn write(t: &mut Table, r: &dnsconfig::LocalRecord) {
    set(t, "name", r.name.as_str());
    set(t, "type", r.rtype.as_str());
    set(t, "value", r.value.as_str());
    set_or_clear(t, "ttl", i64::from(r.ttl), r.ttl == 0);
    set_or_clear(t, "comment", r.comment.as_str(), r.comment.is_empty());
}

fn no_such_record() -> Problem {
    Problem::not_found("No such record")
}

fn record_at(config: &Config, id: &str) -> Result<usize> {
    let domain = config.dns.local_domain();
    let records = &config.dns.records;
    records
        .iter()
        .position(|r| record_id(r, &domain) == id)
        .ok_or_else(no_such_record)
}

/// Names of the home network
#[utoipa::path(get, path = "/local-dns/records", tag = "local-dns",
    operation_id = "listLocalRecords", responses((status = 200, body = LocalRecords)))]
pub async fn list_local_records(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<LocalRecords>> {
    let config = app.config.get().await?;
    let dns = &config.config.dns;
    Ok(axum::Json(LocalRecords {
        local_domain: dns.local_domain(),
        items: dns.records.iter().filter_map(|r| view(r, dns)).collect(),
    }))
}

/// Add a local record
#[utoipa::path(post, path = "/local-dns/records", tag = "local-dns",
    operation_id = "createLocalRecord", request_body = LocalRecordInput,
    responses((status = 201, body = LocalRecord),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn create_local_record(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<LocalRecordInput>,
) -> Result<(StatusCode, axum::Json<LocalRecord>)> {
    let record = app
        .config
        .edit(|doc, config| {
            let record = checked(&body, &config.dns, None)?;
            let mut table = Table::new();
            write(&mut table, &record);
            let at = add(doc, "dns", "records", table)?;
            let view = view(&record, &config.dns).ok_or_else(no_such_record)?;
            Ok(Edited::at(view, "dns.records", at))
        })
        .await?;
    tracing::info!(name = %record.name, by = %me.user.name, "local record added");
    Ok((StatusCode::CREATED, axum::Json(record)))
}

/// Change a local record
#[utoipa::path(patch, path = "/local-dns/records/{id}", tag = "local-dns",
    operation_id = "updateLocalRecord", params(("id" = String, Path)),
    request_body = LocalRecordInput,
    responses((status = 200, body = LocalRecord),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_local_record(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
    Json(body): Json<LocalRecordInput>,
) -> Result<axum::Json<LocalRecord>> {
    let record = app
        .config
        .edit(|doc, config| {
            let at = record_at(config, &id)?;
            let record = checked(&body, &config.dns, Some(at))?;
            let table = entries(doc, "dns", "records")?
                .get_mut(at)
                .ok_or_else(no_such_record)?;
            write(table, &record);
            let view = view(&record, &config.dns).ok_or_else(no_such_record)?;
            Ok(Edited::at(view, "dns.records", at))
        })
        .await?;
    tracing::info!(name = %record.name, by = %me.user.name, "local record changed");
    Ok(axum::Json(record))
}

/// Remove a local record
#[utoipa::path(delete, path = "/local-dns/records/{id}", tag = "local-dns",
    operation_id = "deleteLocalRecord", params(("id" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_local_record(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
) -> Result<StatusCode> {
    app.config
        .edit(|doc, config| {
            entries(doc, "dns", "records")?.remove(record_at(config, &id)?);
            Ok(Edited::new(()))
        })
        .await?;
    tracing::info!(record = %id, by = %me.user.name, "local record removed");
    Ok(StatusCode::NO_CONTENT)
}

/// A forwarder's zone, written one way.
fn zone_key(zone: &str) -> String {
    match zone.parse() {
        Ok(ForwardZone::Reverse(p)) => p.network().to_string(),
        Ok(ForwardZone::Domain(d)) => d,
        Err(_) => zone.trim().to_owned(),
    }
}

fn forwarder(f: &ConditionalForwarder) -> Forwarder {
    Forwarder {
        id: id_of(&[&zone_key(&f.zone)]),
        zone: f.zone.clone(),
        servers: f.servers.clone(),
        comment: f.comment.clone(),
    }
}

/// Zones that other DNS servers answer
#[utoipa::path(get, path = "/local-dns/forwarders", tag = "local-dns",
    operation_id = "listForwarders", responses((status = 200, body = Forwarders)))]
pub async fn list_forwarders(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<Forwarders>> {
    let config = app.config.get().await?;
    Ok(axum::Json(Forwarders {
        items: config.config.dns.forwarders.iter().map(forwarder).collect(),
    }))
}

/// Send a zone to its own DNS servers
#[utoipa::path(post, path = "/local-dns/forwarders", tag = "local-dns",
    operation_id = "createForwarder", request_body = ForwarderInput,
    responses((status = 201, body = Forwarder),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn create_forwarder(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<ForwarderInput>,
) -> Result<(StatusCode, axum::Json<Forwarder>)> {
    let mut errors = Invalid::new();
    let zone = line(&mut errors, "/zone", &body.zone, 1, MAX_NAME);
    let comment = line(&mut errors, "/comment", &body.comment, 0, MAX_COMMENT);
    if !zone.is_empty() && zone.parse::<ForwardZone>().is_err() {
        errors.push(
            "/zone",
            "Use a domain, or a network such as 192.168.1.0/24.",
        );
    }
    let servers: Vec<String> = body.servers.iter().map(|s| s.trim().to_owned()).collect();
    errors.finish()?;
    let new = ConditionalForwarder {
        zone: zone_key(&zone),
        servers,
        comment,
    };
    let made = app
        .config
        .edit(|doc, config| {
            let known = &config.dns.forwarders;
            if known.iter().any(|f| zone_key(&f.zone) == new.zone) {
                return Err(Problem::conflict("This zone already has its servers"));
            }
            let mut table = Table::new();
            set(&mut table, "zone", new.zone.as_str());
            set(&mut table, "servers", strings(&new.servers));
            set_or_clear(
                &mut table,
                "comment",
                new.comment.as_str(),
                new.comment.is_empty(),
            );
            let at = add(doc, "dns", "forwarders", table)?;
            Ok(Edited::at(forwarder(&new), "dns.forwarders", at))
        })
        .await?;
    tracing::info!(zone = %made.zone, by = %me.user.name, "forwarder added");
    Ok((StatusCode::CREATED, axum::Json(made)))
}

/// Remove a forwarder
#[utoipa::path(delete, path = "/local-dns/forwarders/{id}", tag = "local-dns",
    operation_id = "deleteForwarder", params(("id" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_forwarder(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
) -> Result<StatusCode> {
    app.config
        .edit(|doc, config| {
            let at = config
                .dns
                .forwarders
                .iter()
                .position(|f| forwarder(f).id == id)
                .ok_or_else(|| Problem::not_found("No such forwarder"))?;
            entries(doc, "dns", "forwarders")?.remove(at);
            Ok(Edited::new(()))
        })
        .await?;
    tracing::info!(forwarder = %id, by = %me.user.name, "forwarder removed");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str, rtype: &str, value: &str) -> dnsconfig::LocalRecord {
        dnsconfig::LocalRecord {
            name: name.into(),
            rtype: rtype.into(),
            value: value.into(),
            ..dnsconfig::LocalRecord::default()
        }
    }

    fn input(name: &str, rtype: LocalRecordType, value: &str) -> LocalRecordInput {
        LocalRecordInput {
            name: name.into(),
            rtype,
            value: value.into(),
            ttl: None,
            comment: String::new(),
        }
    }

    #[test]
    fn records_are_checked_against_the_others() {
        use LocalRecordType::{A, Aaaa, Cname};
        let dns = DnsConfig {
            records: vec![
                record("nas", "A", "10.0.0.2"),
                record("www", "cname", "nas"),
            ],
            ..DnsConfig::default()
        };
        let status = |i: &LocalRecordInput, at| checked(i, &dns, at).err().map(|p| p.status);
        assert_eq!(
            status(&input("NAS.home.arpa.", A, "10.0.0.2"), None),
            Some(409)
        );
        assert_eq!(status(&input("nas", A, "10.0.0.2"), Some(0)), None);
        assert_eq!(status(&input("nas", Aaaa, "fd00::2"), None), None);
        assert_eq!(status(&input("nas", Cname, "tv"), None), Some(409));
        assert_eq!(status(&input("www", A, "10.0.0.2"), None), Some(409));
        assert_eq!(status(&input("nas", A, "fd00::2"), None), Some(400));
        assert_eq!(status(&input("nas", A, ""), None), Some(400));
    }

    #[test]
    fn a_form_sent_back_changes_nothing() {
        let dns = DnsConfig {
            records: vec![record("nas", "A", "10.0.0.2")],
            ..DnsConfig::default()
        };
        let shown = view(&dns.records[0], &dns).unwrap();
        assert_eq!((shown.name.as_str(), shown.ttl), ("nas.home.arpa", 60));
        let sent = LocalRecordInput {
            name: shown.name,
            rtype: shown.rtype,
            value: shown.value,
            ttl: Some(shown.ttl),
            comment: shown.comment,
        };
        assert_eq!(checked(&sent, &dns, Some(0)).unwrap(), dns.records[0]);
        assert_eq!(shown.id.len(), 16);
    }

    #[test]
    fn zones_are_the_same_however_written() {
        assert_eq!(zone_key("192.168.1.7/24"), zone_key("192.168.1.0/24"));
        assert_eq!(zone_key("LAN."), "lan");
    }
}
