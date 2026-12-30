//! The DHCP server: its networks, known devices and leases. The settings go
//! through `sysd`; `ruddi-dhcpd` says what it does now, while it runs.

use std::net::Ipv4Addr;
use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::{Config, Problem as ConfigProblem};
use ruddi_common::dhcpconfig::{self, DhcpConfig, Mac, Subnet};
use ruddi_common::dhcpproto::{self, DhcpCommand, DhcpReply};
use serde::{Deserialize, Deserializer, Serialize};
use toml_edit::{Array, InlineTable, Table};
use utoipa::ToSchema;

use super::network::{is_fixed_in, no_change_is_waiting};
use super::{Id, Json, id_of, line, same_variants, yes};
use crate::auth::{Admin, Reader};
use crate::clock::Time;
use crate::config::{Edited, add, entries, refused, section, set, set_or_clear, strings};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

const SERVER: &str = "DHCP server";
const MAX_OPTION: usize = 1024;

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Dhcp {
    pub enabled: bool,
    /// The DHCP server answers. It takes a few seconds to start.
    pub running: bool,
    /// Serve although another DHCP server answers on the same network
    pub ignore_other_servers: bool,
    pub scopes: Vec<DhcpScope>,
    /// Devices that got no address because of knownClientsOnly, newest first
    pub unknown_devices: Vec<UnknownDevice>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DhcpUpdate {
    #[schema(nullable = false)]
    pub enabled: Option<bool>,
    /// Only for one range split between two servers on purpose
    #[schema(nullable = false)]
    pub ignore_other_servers: Option<bool>,
}

/// The network on one interface
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpScope {
    pub name: String,
    pub interface: String,
    pub subnet: String,
    pub range_start: String,
    pub range_end: String,
    pub exclude: Vec<String>,
    /// Null: devices get no router
    #[schema(required = true)]
    pub router: Option<String>,
    /// None: this device
    pub dns_servers: Vec<String>,
    /// Null: the local domain
    #[schema(required = true)]
    pub domain: Option<String>,
    pub search: Vec<String>,
    /// None: this device, while its clock is right
    pub ntp_servers: Vec<String>,
    pub lease_seconds: u32,
    pub known_clients_only: bool,
    pub rapid_commit: bool,
    pub options: Vec<DhcpOption>,
    /// Whether this device has a fixed address of its own in the network. If
    /// not, it can lose its address once the router stops serving DHCP. Null:
    /// not known for this interface
    #[schema(required = true)]
    pub device_address_fixed: Option<bool>,
    /// Null while the DHCP server is not running
    #[schema(required = true)]
    pub status: Option<DhcpScopeStatus>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DhcpScopeInput {
    /// Lowercase letters, digits, - and _
    #[schema(min_length = 1, max_length = 32)]
    pub name: String,
    /// ethernet, wifi, or the name of an interface such as eth0.20
    #[schema(min_length = 1, max_length = 15)]
    pub interface: String,
    /// The network with its prefix, such as 192.168.1.0/24
    pub subnet: String,
    /// First address to give out
    pub range_start: String,
    /// Last address to give out
    pub range_end: String,
    /// Addresses of the range to leave out: 192.168.1.150 or
    /// 192.168.1.150-192.168.1.160
    #[serde(default)]
    #[schema(max_items = 64)]
    pub exclude: Vec<String>,
    /// Address of the router; null for a network without one
    #[serde(deserialize_with = "or_null")]
    #[schema(required = true)]
    pub router: Option<String>,
    /// None: this device
    #[serde(default)]
    #[schema(max_items = 4)]
    pub dns_servers: Vec<String>,
    /// Null or empty: the local domain
    pub domain: Option<String>,
    /// More domains to try for short names
    #[serde(default)]
    #[schema(max_items = 6)]
    pub search: Vec<String>,
    /// None: this device, while its clock is right
    #[serde(default)]
    #[schema(max_items = 4)]
    pub ntp_servers: Vec<String>,
    /// How long a device may keep an address without asking again; left out:
    /// a day
    #[schema(nullable = false, minimum = 120, maximum = 31_536_000)]
    pub lease_seconds: Option<u32>,
    /// Give addresses only to devices in /dhcp/hosts
    #[serde(default)]
    pub known_clients_only: bool,
    /// Two messages instead of four, for devices that ask for it
    #[serde(default = "yes")]
    #[schema(default = true)]
    pub rapid_commit: bool,
    /// More DHCP options for every device
    #[serde(default)]
    #[schema(max_items = 16)]
    pub options: Vec<DhcpOption>,
}

/// A DHCP option without a setting of its own
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpOption {
    #[schema(minimum = 1, maximum = 254)]
    pub code: u8,
    #[serde(rename = "type")]
    pub kind: DhcpOptionType,
    /// Addresses are separated by commas, hex digits may have colons
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DhcpOptionType {
    Text,
    Ip,
    Hex,
    Bool,
    U8,
    U16,
    U32,
}

/// checking: looks for another DHCP server before it serves. other_server:
/// one answers, so this one stays silent and looks again every minute.
/// no_address: this device has no address in the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DhcpScopeState {
    Active,
    Checking,
    OtherServer,
    NoInterface,
    NoLink,
    NoAddress,
    Failed,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpScopeStatus {
    pub state: DhcpScopeState,
    /// When the state last changed
    pub since: Time,
    /// The interface in use, such as eth0
    #[schema(required = true)]
    pub device: Option<String>,
    /// This device's address in the network
    #[schema(required = true)]
    pub server_ip: Option<String>,
    /// Addresses to give out
    pub pool_size: u32,
    /// How many of them are in use
    pub pool_used: u32,
    /// Fixed addresses in use
    pub fixed_used: u32,
    /// A device got no address because all are in use
    pub pool_full: bool,
    /// Other DHCP servers found by the last check
    pub other_servers: Vec<String>,
    #[schema(required = true)]
    pub last_check: Option<Time>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnknownDevice {
    pub mac: String,
    /// The name it sent
    #[schema(required = true)]
    pub hostname: Option<String>,
    /// What it says it is, such as android-dhcp-14
    #[schema(required = true)]
    pub vendor_class: Option<String>,
    pub scope: String,
    pub first_seen: Time,
    pub last_seen: Time,
}

/// A known device: a fixed address, a name, or both
#[derive(Debug, Serialize, ToSchema)]
pub struct DhcpHost {
    /// Changes when the MAC address or the address changes
    pub id: String,
    pub mac: String,
    /// Name in the local domain; null: the name that the device sends
    #[schema(required = true)]
    pub name: Option<String>,
    /// Null: an address from the range
    #[schema(required = true)]
    pub ip: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DhcpHosts {
    pub items: Vec<DhcpHost>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpHostInput {
    pub mac: String,
    /// Letters a to z, digits and hyphens
    #[schema(max_length = 63)]
    pub name: Option<String>,
    /// Inside or outside the range, but in one of the networks
    pub ip: Option<String>,
}

/// expired: ended, but the address stays with the device while others are
/// free. conflict: something else uses the address, so it is left alone for
/// a while.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DhcpLeaseState {
    Active,
    Expired,
    Conflict,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpLease {
    pub ip: String,
    pub mac: String,
    /// The name that the device sent
    #[schema(required = true)]
    pub hostname: Option<String>,
    /// Its name in the local domain
    #[schema(required = true)]
    pub name: Option<String>,
    /// What it says it is, such as android-dhcp-14
    #[schema(required = true)]
    pub vendor_class: Option<String>,
    #[schema(required = true)]
    pub scope: Option<String>,
    /// The address comes from /dhcp/hosts
    pub fixed: bool,
    pub state: DhcpLeaseState,
    pub expires: Time,
    pub first_seen: Time,
    pub last_seen: Time,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DhcpLeases {
    pub items: Vec<DhcpLease>,
}

/// `null` is an answer, a missing field is not.
fn or_null<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

same_variants!(dhcpproto::ScopeState, DhcpScopeState:
    Active Checking OtherServer NoInterface NoLink NoAddress Failed);
same_variants!(dhcpproto::LeaseState, DhcpLeaseState: Active Expired Conflict);
same_variants!(dhcpconfig::OptionKind, DhcpOptionType: Text Ip Hex Bool U8 U16 U32);
same_variants!(DhcpOptionType, dhcpconfig::OptionKind: Text Ip Hex Bool U8 U16 U32);

fn texts(all: &[Ipv4Addr]) -> Vec<String> {
    all.iter().map(ToString::to_string).collect()
}

/// While DHCP is on, a changed network must not leave the device without a
/// fixed address in it.
fn check_own_address(
    config: &Config,
    scope: &dhcpconfig::DhcpScope,
    old: Option<&dhcpconfig::DhcpScope>,
) -> Result<()> {
    let is_loose = |s| is_fixed_in(s, &config.network) == Some(false);
    if config.dhcp.enabled && is_loose(scope) && !old.is_some_and(is_loose) {
        return Err(Invalid::one(
            "/subnet",
            "This device has no fixed address in this network.",
        ));
    }
    Ok(())
}

fn scope_view(
    s: &dhcpconfig::DhcpScope,
    config: &Config,
    status: Option<&dhcpproto::DhcpStatus>,
) -> DhcpScope {
    let status = status.and_then(|d| d.scopes.iter().find(|now| now.name == s.name));
    DhcpScope {
        name: s.name.clone(),
        interface: s.interface.clone(),
        subnet: s.subnet.clone(),
        range_start: s.range_start.map(|a| a.to_string()).unwrap_or_default(),
        range_end: s.range_end.map(|a| a.to_string()).unwrap_or_default(),
        exclude: s.exclude.clone(),
        router: s
            .router
            .filter(|a| !a.is_unspecified())
            .map(|a| a.to_string()),
        dns_servers: texts(&s.dns_servers),
        domain: Some(s.domain.clone()).filter(|d| !d.is_empty()),
        search: s.search.clone(),
        ntp_servers: texts(&s.ntp_servers),
        lease_seconds: s.lease_secs,
        known_clients_only: s.known_clients_only,
        rapid_commit: s.rapid_commit,
        options: s
            .options
            .iter()
            .map(|o| DhcpOption {
                code: o.code,
                kind: o.kind.into(),
                value: o.value.clone(),
            })
            .collect(),
        device_address_fixed: is_fixed_in(s, &config.network),
        status: status.map(|now| DhcpScopeStatus {
            state: now.state.into(),
            since: Time::from_unix(now.since),
            device: now.device.clone(),
            server_ip: now.server_ip.map(|a| a.to_string()),
            pool_size: now.pool_size,
            pool_used: now.pool_used,
            fixed_used: now.fixed_used,
            pool_full: now.pool_full,
            other_servers: texts(&now.other_servers),
            last_check: now.last_check.map(Time::from_unix),
        }),
    }
}

/// What the server does now; `None` while it is off or does not answer.
async fn status(app: &App, dhcp: &DhcpConfig) -> Option<dhcpproto::DhcpStatus> {
    if !dhcp.enabled {
        return None;
    }
    match app.dhcpd.call(DhcpCommand::Status {}).await {
        Ok(DhcpReply::Status(s)) => Some(s),
        Ok(other) => {
            tracing::warn!("{SERVER}: unexpected reply {other:?}");
            None
        }
        // The page says that it is not running; `sysd` reports why.
        Err(e) => {
            tracing::debug!("{SERVER}: {e}");
            None
        }
    }
}

async fn view(app: &App) -> Result<Dhcp> {
    let config = app.config.get().await?;
    let dhcp = &config.config.dhcp;
    let status = status(app, dhcp).await;
    Ok(Dhcp {
        enabled: dhcp.enabled,
        running: status.is_some(),
        ignore_other_servers: dhcp.ignore_other_servers,
        scopes: dhcp
            .scopes
            .iter()
            .map(|s| scope_view(s, &config.config, status.as_ref()))
            .collect(),
        unknown_devices: status
            .into_iter()
            .flat_map(|s| s.unknown_devices)
            .map(|d| UnknownDevice {
                mac: d.mac.to_string(),
                hostname: d.hostname,
                vendor_class: d.vendor_class,
                scope: d.scope,
                first_seen: Time::from_unix(d.first_seen),
                last_seen: Time::from_unix(d.last_seen),
            })
            .collect(),
    })
}

/// The DHCP server and its networks
#[utoipa::path(get, path = "/dhcp", tag = "dhcp", operation_id = "getDhcp",
    responses((status = 200, body = Dhcp)))]
pub async fn get_dhcp(State(app): State<Arc<App>>, _: Reader) -> Result<axum::Json<Dhcp>> {
    Ok(axum::Json(view(&app).await?))
}

/// Turn the DHCP server on or off
///
/// This device needs a fixed address in every network it serves. Turn DHCP
/// off in the router first: while another server answers, this one stays
/// silent.
#[utoipa::path(patch, path = "/dhcp", tag = "dhcp", operation_id = "updateDhcp",
    request_body = DhcpUpdate,
    responses((status = 200, body = Dhcp),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_dhcp(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(change): Json<DhcpUpdate>,
) -> Result<axum::Json<Dhcp>> {
    if change.enabled == Some(true) {
        no_change_is_waiting(&app).await?;
    }
    app.config
        .edit(|doc, config| {
            if change.enabled == Some(true) && !config.dhcp.enabled {
                check_ready(config)?;
            }
            let table = section(doc, "dhcp")?;
            if let Some(on) = change.enabled {
                set(table, "enabled", on);
            }
            if let Some(on) = change.ignore_other_servers {
                set_or_clear(table, "ignore_other_servers", on, !on);
            }
            Ok(Edited::new(()))
        })
        .await?;
    if let Some(on) = change.enabled {
        tracing::info!(on, by = %me.user.name, "DHCP switched");
    }
    Ok(axum::Json(view(&app).await?))
}

/// Whether DHCP can be turned on.
fn check_ready(config: &Config) -> Result<()> {
    if config.dhcp.scopes.is_empty() {
        return Err(Problem::conflict(
            "Add a network with its address range first",
        ));
    }
    let loose = |s: &&dhcpconfig::DhcpScope| is_fixed_in(s, &config.network) == Some(false);
    match config.dhcp.scopes.iter().find(loose) {
        None => Ok(()),
        // It would ask itself for an address, once the router stops.
        Some(s) => Err(Problem::conflict(format!(
            "This device needs a fixed address in {} first",
            s.subnet
        ))
        .detail("Set it in the network settings.")),
    }
}

fn address(errors: &mut Invalid, pointer: &str, text: &str) -> Option<Ipv4Addr> {
    let ip = text.trim().parse().ok();
    if ip.is_none() {
        errors.push(pointer, "Enter an IPv4 address such as 192.168.1.100.");
    }
    ip
}

fn addresses(errors: &mut Invalid, pointer: &str, list: &[String]) -> Vec<Ipv4Addr> {
    list.iter()
        .filter_map(|text| address(errors, pointer, text))
        .collect()
}

/// Checks the settings with the changed entry as the last of its list: of
/// two that do not go together, the later one is to blame.
fn check_last(dhcp: &DhcpConfig, entry: &str) -> Result<()> {
    let mut problems = Vec::new();
    dhcpconfig::validate(dhcp, &mut |path: &str, message| {
        problems.push(ConfigProblem {
            path: path.to_owned(),
            message,
        });
    });
    if problems.is_empty() {
        Ok(())
    } else {
        Err(refused(&problems, Some(entry)))
    }
}

/// The scope to store. `at` is the place of the one it replaces.
fn checked_scope(
    body: &DhcpScopeInput,
    dhcp: &DhcpConfig,
    at: Option<usize>,
) -> Result<dhcpconfig::DhcpScope> {
    let mut errors = Invalid::new();
    let e = &mut errors;
    let trimmed = |list: &[String]| list.iter().map(|t| t.trim().to_owned()).collect();
    let domain = body.domain.as_deref().unwrap_or("");
    let scope = dhcpconfig::DhcpScope {
        name: line(e, "/name", &body.name, 1, 32),
        interface: line(e, "/interface", &body.interface, 1, 15),
        subnet: line(e, "/subnet", &body.subnet, 1, 18),
        range_start: address(e, "/rangeStart", &body.range_start),
        range_end: address(e, "/rangeEnd", &body.range_end),
        exclude: trimmed(&body.exclude),
        router: match &body.router {
            None => Some(Ipv4Addr::UNSPECIFIED),
            Some(text) => address(e, "/router", text),
        },
        dns_servers: addresses(e, "/dnsServers", &body.dns_servers),
        domain: line(e, "/domain", domain, 0, 253),
        search: trimmed(&body.search),
        ntp_servers: addresses(e, "/ntpServers", &body.ntp_servers),
        lease_secs: body.lease_seconds.unwrap_or(86_400),
        known_clients_only: body.known_clients_only,
        rapid_commit: body.rapid_commit,
        options: body
            .options
            .iter()
            .map(|o| dhcpconfig::DhcpOption {
                code: o.code,
                kind: o.kind.into(),
                value: line(e, "/options", &o.value, 1, MAX_OPTION),
            })
            .collect(),
    };
    errors.finish()?;
    let mut scopes = dhcp.scopes.clone();
    if let Some(at) = at.filter(|at| *at < scopes.len()) {
        scopes.remove(at);
    }
    let last = format!("dhcp.scopes[{}]", scopes.len());
    scopes.push(scope.clone());
    let networks = DhcpConfig {
        scopes,
        ..DhcpConfig::default()
    };
    check_last(&networks, &last)?;
    check_hosts(dhcp, &networks.scopes)?;
    Ok(scope)
}

fn subnets(scopes: &[dhcpconfig::DhcpScope]) -> Vec<Subnet> {
    scopes
        .iter()
        .filter_map(|s| s.subnet.parse().ok())
        .collect()
}

/// Fixed addresses must stay in one of the networks.
fn check_hosts(before: &DhcpConfig, after: &[dhcpconfig::DhcpScope]) -> Result<()> {
    let nets = subnets(after);
    let left: Vec<String> = before
        .hosts
        .iter()
        .filter(|h| h.ip.is_some_and(|ip| !nets.iter().any(|n| n.contains(ip))))
        .map(|h| h.name.clone().unwrap_or_else(|| h.mac.clone()))
        .collect();
    if left.is_empty() {
        return Ok(());
    }
    let more = left.len().saturating_sub(5);
    let mut names = left.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    if more > 0 {
        names.push_str(&format!(" and {more} more"));
    }
    Err(
        Problem::conflict("Devices have a fixed address in this network").detail(format!(
            "Change or remove their fixed addresses first: {names}."
        )),
    )
}

/// Writes what differs from `old`, so comments inside a list stay.
fn write_scope(t: &mut Table, s: &dhcpconfig::DhcpScope, old: &dhcpconfig::DhcpScope) {
    let text = |ip: Option<Ipv4Addr>| ip.map(|ip| ip.to_string()).unwrap_or_default();
    set(t, "name", s.name.as_str());
    set(t, "interface", s.interface.as_str());
    set(t, "subnet", s.subnet.as_str());
    set(t, "range_start", text(s.range_start));
    set(t, "range_end", text(s.range_end));
    set(t, "router", text(s.router));
    let lists = [
        ("exclude", s.exclude.clone(), old.exclude.clone()),
        (
            "dns_servers",
            texts(&s.dns_servers),
            texts(&old.dns_servers),
        ),
        ("search", s.search.clone(), old.search.clone()),
        (
            "ntp_servers",
            texts(&s.ntp_servers),
            texts(&old.ntp_servers),
        ),
    ];
    for (key, new, old) in lists {
        if new != old {
            set_or_clear(t, key, strings(&new), new.is_empty());
        }
    }
    let usual = dhcpconfig::DhcpScope::default();
    set_or_clear(t, "domain", s.domain.as_str(), s.domain.is_empty());
    set_or_clear(
        t,
        "lease_secs",
        i64::from(s.lease_secs),
        s.lease_secs == usual.lease_secs,
    );
    set_or_clear(
        t,
        "known_clients_only",
        s.known_clients_only,
        !s.known_clients_only,
    );
    set_or_clear(t, "rapid_commit", s.rapid_commit, s.rapid_commit);
    if s.options != old.options {
        let options: Array = s.options.iter().map(option_table).collect();
        set_or_clear(t, "options", options, s.options.is_empty());
    }
}

fn option_table(o: &dhcpconfig::DhcpOption) -> InlineTable {
    let kind = match o.kind {
        dhcpconfig::OptionKind::Text => "text",
        dhcpconfig::OptionKind::Ip => "ip",
        dhcpconfig::OptionKind::Hex => "hex",
        dhcpconfig::OptionKind::Bool => "bool",
        dhcpconfig::OptionKind::U8 => "u8",
        dhcpconfig::OptionKind::U16 => "u16",
        dhcpconfig::OptionKind::U32 => "u32",
    };
    let mut t = InlineTable::new();
    t.insert("code", i64::from(o.code).into());
    t.insert("type", kind.into());
    t.insert("value", o.value.as_str().into());
    t
}

fn no_such_scope() -> Problem {
    Problem::not_found("No such network")
}

fn scope_at(config: &Config, name: &str) -> Result<usize> {
    config
        .dhcp
        .scopes
        .iter()
        .position(|s| s.name == name)
        .ok_or_else(no_such_scope)
}

/// Add a network
#[utoipa::path(post, path = "/dhcp/scopes", tag = "dhcp", operation_id = "createDhcpScope",
    request_body = DhcpScopeInput,
    responses((status = 201, body = DhcpScope),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn create_dhcp_scope(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<DhcpScopeInput>,
) -> Result<(StatusCode, axum::Json<DhcpScope>)> {
    let view = app
        .config
        .edit(|doc, config| {
            let scope = checked_scope(&body, &config.dhcp, None)?;
            check_own_address(config, &scope, None)?;
            let mut table = Table::new();
            write_scope(&mut table, &scope, &dhcpconfig::DhcpScope::default());
            let at = add(doc, "dhcp", "scopes", table)?;
            Ok(Edited::at(
                scope_view(&scope, config, None),
                "dhcp.scopes",
                at,
            ))
        })
        .await?;
    tracing::info!(scope = %view.name, by = %me.user.name, "DHCP network added");
    Ok((StatusCode::CREATED, axum::Json(view)))
}

/// Change a network
#[utoipa::path(patch, path = "/dhcp/scopes/{name}", tag = "dhcp",
    operation_id = "updateDhcpScope", params(("name" = String, Path)),
    request_body = DhcpScopeInput,
    responses((status = 200, body = DhcpScope),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_dhcp_scope(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(name): Id,
    Json(body): Json<DhcpScopeInput>,
) -> Result<axum::Json<DhcpScope>> {
    let view = app
        .config
        .edit(|doc, config| {
            let at = scope_at(config, &name)?;
            let scope = checked_scope(&body, &config.dhcp, Some(at))?;
            let old = config.dhcp.scopes.get(at).ok_or_else(no_such_scope)?;
            check_own_address(config, &scope, Some(old))?;
            let table = entries(doc, "dhcp", "scopes")?
                .get_mut(at)
                .ok_or_else(no_such_scope)?;
            write_scope(table, &scope, old);
            Ok(Edited::at(
                scope_view(&scope, config, None),
                "dhcp.scopes",
                at,
            ))
        })
        .await?;
    tracing::info!(scope = %name, by = %me.user.name, "DHCP network changed");
    Ok(axum::Json(view))
}

/// Remove a network
#[utoipa::path(delete, path = "/dhcp/scopes/{name}", tag = "dhcp",
    operation_id = "deleteDhcpScope", params(("name" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_dhcp_scope(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(name): Id,
) -> Result<StatusCode> {
    app.config
        .edit(|doc, config| {
            let at = scope_at(config, &name)?;
            let mut after = config.dhcp.scopes.clone();
            after.remove(at);
            if config.dhcp.enabled && after.is_empty() {
                return Err(Problem::conflict(
                    "Turn DHCP off before you remove its last network",
                ));
            }
            check_hosts(&config.dhcp, &after)?;
            entries(doc, "dhcp", "scopes")?.remove(at);
            Ok(Edited::new(()))
        })
        .await?;
    tracing::info!(scope = %name, by = %me.user.name, "DHCP network removed");
    Ok(StatusCode::NO_CONTENT)
}

/// `aa:bb:cc:dd:ee:ff` for every way to write it.
fn mac_key(mac: &str) -> String {
    mac.parse::<Mac>()
        .map_or_else(|_| mac.trim().to_owned(), |m| m.to_string())
}

fn host_view(h: &dhcpconfig::DhcpHost) -> DhcpHost {
    let mac = mac_key(&h.mac);
    let ip = h.ip.map(|ip| ip.to_string());
    DhcpHost {
        id: id_of(&[&mac, ip.as_deref().unwrap_or("")]),
        mac,
        name: h.name.clone(),
        ip,
    }
}

fn no_such_host() -> Problem {
    Problem::not_found("No such device")
}

fn host_at(config: &Config, id: &str) -> Result<usize> {
    config
        .dhcp
        .hosts
        .iter()
        .position(|h| host_view(h).id == id)
        .ok_or_else(no_such_host)
}

/// The entry to store, or what is wrong with it. `at` is the place of the
/// one it replaces.
fn checked_host(
    body: &DhcpHostInput,
    dhcp: &DhcpConfig,
    at: Option<usize>,
) -> Result<dhcpconfig::DhcpHost> {
    let mut errors = Invalid::new();
    let ip = body
        .ip
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .and_then(|t| address(&mut errors, "/ip", t));
    let name = body.name.as_deref().unwrap_or("").trim().to_lowercase();
    let host = dhcpconfig::DhcpHost {
        mac: mac_key(&body.mac),
        name: Some(name).filter(|n| !n.is_empty()),
        ip,
    };
    let mut hosts = dhcp.hosts.clone();
    if let Some(at) = at.filter(|at| *at < hosts.len()) {
        hosts.remove(at);
    }
    if let Some(other) = hosts.iter().find(|o| ip.is_some() && o.ip == ip) {
        let who = other.name.as_ref().unwrap_or(&other.mac);
        errors.push("/ip", format!("This is already the address of {who}."));
    }
    errors.finish()?;
    let last = format!("dhcp.hosts[{}]", hosts.len());
    hosts.push(host.clone());
    check_last(
        &DhcpConfig {
            scopes: dhcp.scopes.clone(),
            hosts,
            ..DhcpConfig::default()
        },
        &last,
    )?;
    Ok(host)
}

fn write_host(t: &mut Table, h: &dhcpconfig::DhcpHost) {
    let ip = h.ip.map(|ip| ip.to_string());
    set(t, "mac", h.mac.as_str());
    for (key, value) in [("name", &h.name), ("ip", &ip)] {
        let text = value.as_deref().unwrap_or("");
        set_or_clear(t, key, text, value.is_none());
    }
}

/// Devices with a fixed address or a name
#[utoipa::path(get, path = "/dhcp/hosts", tag = "dhcp", operation_id = "listDhcpHosts",
    responses((status = 200, body = DhcpHosts)))]
pub async fn list_dhcp_hosts(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<DhcpHosts>> {
    let config = app.config.get().await?;
    Ok(axum::Json(DhcpHosts {
        items: config.config.dhcp.hosts.iter().map(host_view).collect(),
    }))
}

/// Give a device a fixed address or a name
#[utoipa::path(post, path = "/dhcp/hosts", tag = "dhcp", operation_id = "createDhcpHost",
    request_body = DhcpHostInput,
    responses((status = 201, body = DhcpHost),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn create_dhcp_host(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<DhcpHostInput>,
) -> Result<(StatusCode, axum::Json<DhcpHost>)> {
    let host = app
        .config
        .edit(|doc, config| {
            let host = checked_host(&body, &config.dhcp, None)?;
            let mut table = Table::new();
            write_host(&mut table, &host);
            let at = add(doc, "dhcp", "hosts", table)?;
            Ok(Edited::at(host_view(&host), "dhcp.hosts", at))
        })
        .await?;
    tracing::info!(mac = %host.mac, by = %me.user.name, "DHCP device added");
    Ok((StatusCode::CREATED, axum::Json(host)))
}

/// Change a device's fixed address or name
#[utoipa::path(patch, path = "/dhcp/hosts/{id}", tag = "dhcp",
    operation_id = "updateDhcpHost", params(("id" = String, Path)),
    request_body = DhcpHostInput,
    responses((status = 200, body = DhcpHost),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn update_dhcp_host(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
    Json(body): Json<DhcpHostInput>,
) -> Result<axum::Json<DhcpHost>> {
    let host = app
        .config
        .edit(|doc, config| {
            let at = host_at(config, &id)?;
            let host = checked_host(&body, &config.dhcp, Some(at))?;
            let table = entries(doc, "dhcp", "hosts")?
                .get_mut(at)
                .ok_or_else(no_such_host)?;
            write_host(table, &host);
            Ok(Edited::at(host_view(&host), "dhcp.hosts", at))
        })
        .await?;
    tracing::info!(mac = %host.mac, by = %me.user.name, "DHCP device changed");
    Ok(axum::Json(host))
}

/// Remove a device's fixed address and name
#[utoipa::path(delete, path = "/dhcp/hosts/{id}", tag = "dhcp",
    operation_id = "deleteDhcpHost", params(("id" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_dhcp_host(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
) -> Result<StatusCode> {
    app.config
        .edit(|doc, config| {
            entries(doc, "dhcp", "hosts")?.remove(host_at(config, &id)?);
            Ok(Edited::new(()))
        })
        .await?;
    tracing::info!(device = %id, by = %me.user.name, "DHCP device removed");
    Ok(StatusCode::NO_CONTENT)
}

async fn is_on(app: &App) -> Result<bool> {
    Ok(app.config.get().await?.config.dhcp.enabled)
}

/// Addresses in use, and the ones that devices had
///
/// Empty while DHCP is off.
#[utoipa::path(get, path = "/dhcp/leases", tag = "dhcp", operation_id = "listDhcpLeases",
    responses((status = 200, body = DhcpLeases)))]
pub async fn list_dhcp_leases(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<DhcpLeases>> {
    if !is_on(&app).await? {
        return Ok(axum::Json(DhcpLeases { items: Vec::new() }));
    }
    let leases = match app.dhcpd.call(DhcpCommand::Leases {}).await {
        Ok(DhcpReply::Leases { leases }) => leases,
        Ok(other) => return Err(Problem::unavailable(SERVER, format!("replied {other:?}"))),
        Err(e) => return Err(e.problem(SERVER)),
    };
    let items = leases
        .into_iter()
        .map(|l| DhcpLease {
            ip: l.ip.to_string(),
            mac: l.mac.to_string(),
            hostname: l.hostname,
            name: l.name,
            vendor_class: l.vendor_class,
            scope: l.scope,
            fixed: l.fixed,
            state: l.state.into(),
            expires: Time::from_unix(l.expires),
            first_seen: Time::from_unix(l.first_seen),
            last_seen: Time::from_unix(l.last_seen),
        })
        .collect();
    Ok(axum::Json(DhcpLeases { items }))
}

/// Forget a lease
///
/// The device keeps the address until it asks again, then it gets a new one.
#[utoipa::path(delete, path = "/dhcp/leases/{ip}", tag = "dhcp",
    operation_id = "deleteDhcpLease", params(("ip" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_dhcp_lease(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(ip): Id,
) -> Result<StatusCode> {
    let none = || Problem::not_found("No such lease");
    let ip = ip.parse().map_err(|_| none())?;
    if !is_on(&app).await? {
        return Err(none());
    }
    match app.dhcpd.call(DhcpCommand::ForgetLease { ip }).await {
        Ok(DhcpReply::LeaseForgotten { found: true }) => {}
        Ok(DhcpReply::LeaseForgotten { found: false }) => return Err(none()),
        Ok(other) => return Err(Problem::unavailable(SERVER, format!("replied {other:?}"))),
        Err(e) => return Err(e.problem(SERVER)),
    }
    tracing::info!(%ip, by = %me.user.name, "DHCP lease forgotten");
    Ok(StatusCode::NO_CONTENT)
}

/// Look for other DHCP servers now
///
/// It takes a few seconds; the result is in the status of each network.
#[utoipa::path(post, path = "/dhcp/check", tag = "dhcp", operation_id = "checkDhcpServers",
    responses((status = 202, description = "Started"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn check_dhcp_servers(State(app): State<Arc<App>>, _: Admin) -> Result<StatusCode> {
    if !is_on(&app).await? {
        return Err(Problem::conflict("DHCP is off"));
    }
    match app.dhcpd.call(DhcpCommand::CheckServers {}).await {
        Ok(DhcpReply::CheckStarted) => Ok(StatusCode::ACCEPTED),
        Ok(other) => Err(Problem::unavailable(SERVER, format!("replied {other:?}"))),
        Err(e) => Err(e.problem(SERVER)),
    }
}
