//! Devices that ask this resolver, with their names and groups.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::State;
use ruddi_common::config::Config;
use ruddi_common::dhcpproto::{DhcpCommand, DhcpReply, LeaseInfo, LeaseState};
use ruddi_common::dnsconfig::{canonical_name, qualify, unmap};
use ruddi_common::dnspolicy::{ClientEntry, ClientMatch, DEFAULT_GROUP};
use ruddi_common::oui::is_locally_administered;
use ruddi_common::querylog::Mac;
use ruddi_history::{ClientSeen, Count};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;

use super::{Id, Json, line};
use crate::auth::{Admin, Reader};
use crate::clock::{self, Time};
use crate::config::{Edited, Snapshot, add, entries, set, set_or_clear, strings};
use crate::history::{Clients as Seen, a_day_ago, hour_of};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

/// Devices quiet for longer are not listed.
const DAYS: i64 = 30;
pub const MAX_NAME: usize = 64;

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Client {
    /// MAC address, or the IP address when the MAC is not known
    pub id: String,
    /// The address used most recently, IPv4 before IPv6
    pub ip: String,
    /// Every address seen lately, newest first
    pub addresses: Vec<String>,
    #[schema(required = true)]
    pub mac: Option<String>,
    /// Set by an admin
    #[schema(required = true)]
    pub name: Option<String>,
    /// From local DNS or DHCP
    #[schema(required = true)]
    pub hostname: Option<String>,
    /// Who made its network hardware, from the MAC address
    #[schema(required = true)]
    pub vendor: Option<String>,
    /// The device made up its MAC address, as phones do. It has no vendor
    /// then, and may come back as another client
    pub random_mac: bool,
    /// Its address comes from this device's DHCP server
    #[schema(required = true)]
    pub dhcp: Option<ClientDhcp>,
    /// Group ids; none: nothing is filtered for this client
    pub groups: Vec<String>,
    pub first_seen: Time,
    pub last_seen: Time,
    #[serde(rename = "queries24h")]
    pub queries_24h: u64,
    #[serde(rename = "blocked24h")]
    pub blocked_24h: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientDhcp {
    Lease,
    /// Always the same address, chosen by an admin
    Fixed,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Clients {
    pub items: Vec<Client>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientUpdate {
    /// Null or empty: use the host name
    #[serde(default, deserialize_with = "sent")]
    #[schema(value_type = Option<String>, max_length = 64)]
    pub name: Option<Option<String>>,
    #[schema(nullable = false, min_items = 1)]
    pub groups: Option<Vec<String>>,
}

/// Tells `null` from a field that is not there.
#[allow(clippy::option_option)]
fn sent<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

/// One device: all addresses with the same MAC address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub mac: Option<Mac>,
    /// Newest first.
    pub addresses: Vec<IpAddr>,
    /// With the local domain.
    pub hostname: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

impl Device {
    fn ip(&self) -> Option<IpAddr> {
        let link_local = |a: &IpAddr| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
        self.addresses
            .iter()
            .copied()
            .min_by_key(|a| (a.is_ipv6(), link_local(a)))
    }

    fn id(&self) -> String {
        match (self.mac, self.ip()) {
            (Some(mac), _) => mac.to_string(),
            (None, Some(ip)) => ip.to_string(),
            (None, None) => String::new(),
        }
    }
}

/// Who is behind an address: the owner's names and groups, and what the
/// history knows.
pub struct Directory {
    config: Arc<Snapshot>,
    seen: Seen,
    dhcp: HashMap<Mac, ClientDhcp>,
    vendors: HashMap<Mac, String>,
}

/// The entry of `[[dns.clients]]` that `dnsd` uses for a client: MAC, then
/// address, then host name, then the narrowest network.
fn entry_for<'a>(
    clients: &'a [ClientEntry],
    ip: Option<IpAddr>,
    mac: Option<Mac>,
    hostname: Option<&str>,
) -> Option<(&'a ClientEntry, u16)> {
    let host = hostname.map(canonical_name);
    let label = host.as_deref().and_then(|h| h.split('.').next());
    clients
        .iter()
        .filter_map(|c| Some((c, c.match_.parse::<ClientMatch>().ok()?)))
        .filter(|(_, m)| match m {
            ClientMatch::Mac(m) => mac == Some(Mac(*m)),
            ClientMatch::Prefix(p) => ip.is_some_and(|ip| p.contains(ip)),
            ClientMatch::Host(h) => host.as_deref() == Some(h) || label == Some(h),
        })
        .map(|(c, m)| (c, m.rank()))
        .min_by_key(|(_, rank)| *rank)
}

/// Entries of a rank above this name a network, not a device.
const HOST_RANK: u16 = 2;

impl Directory {
    /// Clients in the query history. Enough to name them.
    pub async fn load(app: &App) -> Result<Self> {
        let month = hour_of(clock::now_ms()) - DAYS * 24;
        Ok(Self {
            config: app.config.get().await?,
            seen: app.history.clients(month).await?,
            dhcp: HashMap::new(),
            vendors: HashMap::new(),
        })
    }

    /// Also devices that never asked for a name: the ones with an address
    /// from DHCP, and the ones the kernel knows. The list is still good
    /// when one of these does not answer.
    pub async fn load_all(app: &Arc<App>) -> Result<Self> {
        let mut out = Self::load(app).await?;
        if out.config.config.dhcp.enabled {
            match app.dhcpd.call(DhcpCommand::Leases {}).await {
                Ok(DhcpReply::Leases { leases }) => {
                    leases.into_iter().for_each(|l| out.add_lease(l));
                }
                Ok(other) => tracing::warn!("devices: the DHCP server replied {other:?}"),
                Err(e) => tracing::warn!("devices: the DHCP server does not answer: {e}"),
            }
        }
        let neighbours = app.neighbours;
        match tokio::task::spawn_blocking(neighbours).await? {
            Ok(table) => {
                let now = clock::now_ms() / 1000;
                for n in table {
                    let last = now - i64::from(n.age_secs);
                    out.add(unmap(n.ip), n.mac, None, last, last);
                }
            }
            Err(e) => tracing::warn!("devices: the neighbour table cannot be read: {e}"),
        }
        Ok(out)
    }

    /// Fills in who made the devices.
    async fn with_vendors(mut self, app: &Arc<App>) -> Result<Self> {
        let app = Arc::clone(app);
        let macs: HashSet<Mac> = self.seen.values().filter_map(|c| c.mac).collect();
        let macs = macs.into_iter().collect();
        self.vendors = tokio::task::spawn_blocking(move || app.vendors(macs)).await?;
        Ok(self)
    }

    fn add_lease(&mut self, l: LeaseInfo) {
        let secs = |t: u64| i64::try_from(t).unwrap_or(0);
        let mac = Mac(l.mac.0);
        let last = secs(l.last_seen);
        if l.state == LeaseState::Conflict || last < clock::now_ms() / 1000 - DAYS * 86_400 {
            return;
        }
        if l.state == LeaseState::Active {
            let kind = if l.fixed {
                ClientDhcp::Fixed
            } else {
                ClientDhcp::Lease
            };
            self.dhcp.insert(mac, kind);
        }
        self.add(l.ip.into(), mac, l.name, secs(l.first_seen), last);
    }

    /// Somebody else than the history knows who has an address.
    fn add(&mut self, addr: IpAddr, mac: Mac, hostname: Option<String>, first: i64, last: i64) {
        let new = || ClientSeen {
            addr,
            mac: Some(mac),
            hostname: None,
            first_seen: first,
            last_seen: last,
            count: Count::default(),
        };
        let c = self.seen.entry(addr).or_insert_with(new);
        if c.mac.is_some_and(|m| m != mac) {
            // The address went from one device to another.
            if c.last_seen > last {
                return;
            }
            let count = c.count;
            *c = ClientSeen { count, ..new() };
        }
        c.mac = Some(mac);
        c.hostname = hostname.or_else(|| c.hostname.take());
        c.first_seen = c.first_seen.min(first);
        c.last_seen = c.last_seen.max(last);
    }

    /// The name of a client in the local domain, as `dnsd` finds it: from a
    /// local record, else from DHCP unless the name is taken.
    fn hostname(&self, c: &ClientSeen) -> Option<String> {
        let names = self.config.local_names();
        names.by_ip.get(&c.addr).cloned().or_else(|| {
            let name = qualify(c.hostname.as_deref()?, &names.domain);
            (!names.all.contains(&name)).then_some(name)
        })
    }

    /// A host name without the local domain.
    fn short(&self, hostname: &str) -> String {
        let domain = &self.config.local_names().domain;
        hostname
            .strip_suffix(domain.as_str())
            .and_then(|h| h.strip_suffix('.'))
            .unwrap_or(hostname)
            .to_owned()
    }

    fn entry(
        &self,
        ip: Option<IpAddr>,
        mac: Option<Mac>,
        hostname: Option<&str>,
    ) -> Option<(&ClientEntry, u16)> {
        entry_for(&self.config.config.dns.clients, ip, mac, hostname)
    }

    /// The name to show for an address.
    pub fn name(&self, ip: IpAddr, mac: Option<Mac>) -> Option<String> {
        let ip = unmap(ip);
        let seen = self.seen.get(&ip);
        let mac = mac.or_else(|| seen.and_then(|c| c.mac));
        let hostname = seen.and_then(|c| self.hostname(c));
        let entry = self
            .entry(Some(ip), mac, hostname.as_deref())
            .filter(|(c, _)| !c.name.is_empty());
        match (entry, &hostname) {
            (Some((c, rank)), None) => Some((c, rank)),
            (Some((c, rank)), Some(_)) if rank <= HOST_RANK => Some((c, rank)),
            _ => None,
        }
        .map(|(c, _)| c.name.clone())
        .or_else(|| hostname.map(|h| self.short(&h)))
    }

    /// Addresses of the clients whose name, address or MAC address
    /// contains `text` (lowercase).
    pub fn find(&self, text: &str) -> Vec<IpAddr> {
        let has = |s: String| s.to_lowercase().contains(text);
        self.seen
            .values()
            .filter(|c| {
                has(c.addr.to_string())
                    || c.mac.is_some_and(|m| has(m.to_string()))
                    || self.hostname(c).is_some_and(has)
                    || self.name(c.addr, c.mac).is_some_and(has)
            })
            .map(|c| c.addr)
            .collect()
    }

    /// Devices, the most recently seen first.
    pub fn devices(&self) -> Vec<Device> {
        // Hidden clients are all 0.0.0.0 in the history. A device from
        // tomorrow was seen while the clock was wrong, nobody knows when.
        let tomorrow = clock::now_ms() / 1000 + 86_400;
        let mut all: Vec<_> = self
            .seen
            .values()
            .filter(|c| !c.addr.is_unspecified() && c.last_seen < tomorrow)
            .collect();
        all.sort_by_key(|c| (Reverse(c.last_seen), c.addr));
        let mut by_mac: HashMap<Mac, usize> = HashMap::new();
        let mut out: Vec<Device> = Vec::new();
        for c in all {
            let known = c.mac.and_then(|m| by_mac.get(&m).copied());
            if let Some(d) = known.and_then(|i| out.get_mut(i)) {
                d.addresses.push(c.addr);
                d.first_seen = d.first_seen.min(c.first_seen);
                d.hostname = d.hostname.take().or_else(|| self.hostname(c));
                continue;
            }
            if let Some(mac) = c.mac {
                by_mac.insert(mac, out.len());
            }
            out.push(Device {
                mac: c.mac,
                addresses: vec![c.addr],
                hostname: self.hostname(c),
                first_seen: c.first_seen,
                last_seen: c.last_seen,
            });
        }
        out
    }

    pub fn groups(&self, d: &Device) -> Vec<String> {
        self.entry(d.ip(), d.mac, d.hostname.as_deref())
            .map_or_else(|| vec![DEFAULT_GROUP.to_owned()], |(c, _)| c.groups.clone())
    }

    fn view(&self, d: &Device, today: &Seen) -> Client {
        let entry = self.entry(d.ip(), d.mac, d.hostname.as_deref());
        let mut count = Count::default();
        for c in d.addresses.iter().filter_map(|a| today.get(a)) {
            count.total += c.count.total;
            count.blocked += c.count.blocked;
        }
        Client {
            id: d.id(),
            ip: d.ip().map(|ip| ip.to_string()).unwrap_or_default(),
            addresses: d.addresses.iter().map(ToString::to_string).collect(),
            mac: d.mac.map(|m| m.to_string()),
            name: entry
                .filter(|(c, rank)| *rank <= HOST_RANK && !c.name.is_empty())
                .map(|(c, _)| c.name.clone()),
            hostname: d.hostname.as_deref().map(|h| self.short(h)),
            vendor: d.mac.and_then(|m| self.vendors.get(&m).cloned()),
            random_mac: d.mac.is_some_and(|m| is_locally_administered(&m)),
            dhcp: d.mac.and_then(|m| self.dhcp.get(&m).copied()),
            groups: self.groups(d),
            first_seen: Time::from_secs(d.first_seen),
            last_seen: Time::from_secs(d.last_seen),
            queries_24h: count.total,
            blocked_24h: count.blocked,
        }
    }
}

/// Errors for groups that do not exist, or none at all.
pub fn check_groups(errors: &mut Invalid, config: &Config, groups: &[String]) {
    if groups.is_empty() {
        errors.push("/groups", "Choose at least one group.");
    }
    let known = |id: &String| id == DEFAULT_GROUP || config.dns.groups.iter().any(|g| g.id == *id);
    if !groups.iter().all(known) {
        errors.push("/groups", "There is no such group.");
    }
}

/// Devices of the last 30 days
///
/// All that asked for a name, have an address from the DHCP server or were
/// seen on the network.
#[utoipa::path(get, path = "/clients", tag = "clients", operation_id = "listClients",
    responses((status = 200, body = Clients)))]
pub async fn list_clients(State(app): State<Arc<App>>, _: Reader) -> Result<axum::Json<Clients>> {
    let directory = Directory::load_all(&app).await?.with_vendors(&app).await?;
    let today = app.history.clients(a_day_ago()).await?;
    let devices = directory.devices();
    Ok(axum::Json(Clients {
        items: devices.iter().map(|d| directory.view(d, &today)).collect(),
    }))
}

/// Name a client or choose its groups
#[utoipa::path(patch, path = "/clients/{id}", tag = "clients", operation_id = "updateClient",
    params(("id" = String, Path)), request_body = ClientUpdate,
    responses((status = 200, body = Client),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 404, body = Problem, content_type = "application/problem+json")))]
pub async fn update_client(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Id(id): Id,
    Json(change): Json<ClientUpdate>,
) -> Result<axum::Json<Client>> {
    let directory = Directory::load_all(&app).await?.with_vendors(&app).await?;
    let device = directory
        .devices()
        .into_iter()
        .find(|d| d.id() == id)
        .ok_or_else(|| Problem::not_found("No such client"))?;
    let mut errors = Invalid::new();
    let name = change.name.map(|n| {
        line(
            &mut errors,
            "/name",
            n.as_deref().unwrap_or(""),
            0,
            MAX_NAME,
        )
    });
    errors.finish()?;
    app.config
        .edit(|doc, config| {
            let mut errors = Invalid::new();
            if let Some(groups) = &change.groups {
                check_groups(&mut errors, config, groups);
            }
            errors.finish()?;
            let clients = &config.dns.clients;
            let (list, at) =
                edit_entry(clients, &device, name.as_deref(), change.groups.as_deref());
            match (list, at) {
                (Some(entry), at) => {
                    let at = if at < clients.len() {
                        at
                    } else {
                        add(doc, "dns", "clients", toml_edit::Table::new())?
                    };
                    let table = entries(doc, "dns", "clients")?
                        .get_mut(at)
                        .ok_or_else(|| Problem::internal("the client entry is gone"))?;
                    set(table, "match", entry.match_);
                    set_or_clear(table, "name", entry.name.as_str(), entry.name.is_empty());
                    set(table, "groups", strings(&entry.groups));
                    Ok(Edited::at((), "dns.clients", at))
                }
                (None, at) => {
                    if at < clients.len() {
                        entries(doc, "dns", "clients")?.remove(at);
                    }
                    Ok(Edited::new(()))
                }
            }
        })
        .await?;
    tracing::info!(client = %id, by = %me.user.name, "client changed");
    let directory = Directory {
        config: app.config.get().await?,
        ..directory
    };
    let today = app.history.clients(a_day_ago()).await?;
    Ok(axum::Json(directory.view(&device, &today)))
}

/// The new entry for a device and its place in the list (the end of it for
/// one more). `None`: no entry is needed, remove the one at that place.
fn edit_entry(
    clients: &[ClientEntry],
    device: &Device,
    name: Option<&str>,
    groups: Option<&[String]>,
) -> (Option<ClientEntry>, usize) {
    // The most specific kind of entry, so that it decides from now on.
    let id = device.id();
    let own: Option<ClientMatch> = id.parse().ok();
    let at = clients
        .iter()
        .position(|c| c.match_.parse::<ClientMatch>().ok() == own)
        .unwrap_or(clients.len());
    let decided = |clients: &[ClientEntry]| {
        entry_for(clients, device.ip(), device.mac, device.hostname.as_deref())
            .map(|(c, rank)| (c.clone(), rank))
    };
    let now = decided(clients);
    let mut entry = ClientEntry {
        match_: clients.get(at).map_or(id, |c| c.match_.clone()),
        name: now
            .as_ref()
            .filter(|(_, rank)| *rank <= HOST_RANK)
            .map(|(c, _)| c.name.clone())
            .unwrap_or_default(),
        groups: now.map_or_else(|| ClientEntry::default().groups, |(c, _)| c.groups),
    };
    if let Some(name) = name {
        name.clone_into(&mut entry.name);
    }
    if let Some(groups) = groups {
        entry.groups = groups.to_vec();
    }
    let mut others = clients.to_vec();
    if at < others.len() {
        others.remove(at);
    }
    let without = decided(&others);
    let same_groups = without
        .as_ref()
        .map_or(entry.groups == ClientEntry::default().groups, |(c, _)| {
            c.groups == entry.groups
        });
    let same_name = without
        .filter(|(_, rank)| *rank <= HOST_RANK)
        .map_or(entry.name.is_empty(), |(c, _)| c.name == entry.name);
    ((!same_groups || !same_name).then_some(entry), at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(match_: &str, name: &str, groups: &[&str]) -> ClientEntry {
        ClientEntry {
            match_: match_.into(),
            name: name.into(),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        }
    }

    fn seen(addr: &str, mac: Option<&str>, hostname: Option<&str>, last: i64) -> ClientSeen {
        ClientSeen {
            addr: addr.parse().unwrap(),
            mac: mac.map(|m| m.parse().unwrap()),
            hostname: hostname.map(Into::into),
            first_seen: last - 10,
            last_seen: last,
            count: Count::default(),
        }
    }

    fn directory(clients: Vec<ClientEntry>, all: Vec<ClientSeen>) -> Directory {
        let mut config = Config::default();
        config.dns.clients = clients;
        Directory {
            config: Arc::new(Snapshot::new(String::new(), 1, config)),
            seen: all.into_iter().map(|c| (c.addr, c)).collect(),
            dhcp: HashMap::new(),
            vendors: HashMap::new(),
        }
    }

    const MAC: &str = "aa:bb:cc:dd:ee:01";

    #[test]
    fn a_device_is_all_its_addresses() {
        let d = directory(
            vec![
                entry("10.0.0.0/24", "Guests", &["guests"]),
                entry("tablet", "Kids tablet", &["kids"]),
                entry(MAC, "", &["default", "kids"]),
            ],
            vec![
                seen("10.0.0.2", Some(MAC), Some("tablet"), 100),
                seen("fd00::2", Some(MAC), None, 200),
                seen("10.0.0.3", None, Some("tv.home.arpa"), 150),
                seen("10.0.0.4", None, None, 50),
            ],
        );
        let devices = d.devices();
        let ids: Vec<_> = devices.iter().map(Device::id).collect();
        assert_eq!(ids, [MAC, "10.0.0.3", "10.0.0.4"]);
        let today = Seen::new();
        let tablet = d.view(&devices[0], &today);
        assert_eq!(tablet.ip, "10.0.0.2");
        assert_eq!(tablet.addresses, ["fd00::2", "10.0.0.2"]);
        assert_eq!(tablet.groups, ["default", "kids"], "the MAC comes first");
        assert_eq!(
            (tablet.name, tablet.hostname.as_deref()),
            (None, Some("tablet"))
        );
        let tv = d.view(&devices[1], &today);
        assert_eq!((tv.name, tv.groups), (None, vec!["guests".to_owned()]));
        assert_eq!(tv.hostname.as_deref(), Some("tv"));
        // In the log, the name of the network is better than none.
        let name = |ip: &str| d.name(ip.parse().unwrap(), None);
        assert_eq!(name("10.0.0.3").as_deref(), Some("tv"));
        assert_eq!(name("10.0.0.4").as_deref(), Some("Guests"));
        assert_eq!(name("::ffff:10.0.0.4").as_deref(), Some("Guests"));
        assert_eq!(name("10.9.9.9"), None);
        assert_eq!(d.find("tv"), ["10.0.0.3".parse::<IpAddr>().unwrap()]);
        assert_eq!(d.find("ee:01").len(), 2);
        assert!(d.find("nobody").is_empty());
    }

    #[test]
    fn entries_come_and_go_with_what_they_say() {
        let device = directory(vec![], vec![seen("10.0.0.2", Some(MAC), None, 100)])
            .devices()
            .remove(0);
        let mut clients = vec![entry("10.0.0.0/24", "Guests", &["guests"])];
        // A name only: the groups stay what they were.
        let (e, at) = edit_entry(&clients, &device, Some("Tablet"), None);
        assert_eq!((e, at), (Some(entry(MAC, "Tablet", &["guests"])), 1));
        clients.push(entry("AA-BB-CC-DD-EE-01", "Tablet", &["guests"]));
        let kids = ["kids".to_owned()];
        let (e, at) = edit_entry(&clients, &device, None, Some(&kids));
        assert_eq!(
            (e, at),
            (Some(entry("AA-BB-CC-DD-EE-01", "Tablet", &["kids"])), 1)
        );
        // Nothing left to say.
        assert_eq!(edit_entry(&clients, &device, Some(""), None), (None, 1));
        // An older entry for the address keeps its name until it is changed.
        let clients = [entry("10.0.0.2", "Old", &["default"])];
        let (e, at) = edit_entry(&clients, &device, None, Some(&kids));
        assert_eq!((e, at), (Some(entry(MAC, "Old", &["kids"])), 1));
        let (e, _) = edit_entry(&clients, &device, Some(""), None);
        assert_eq!(e, Some(entry(MAC, "", &["default"])));
    }

    #[test]
    fn null_differs_from_nothing() {
        let u = |s: &str| serde_json::from_str::<ClientUpdate>(s).unwrap().name;
        assert_eq!(u("{}"), None);
        assert_eq!(u(r#"{"name":null}"#), Some(None));
        assert_eq!(u(r#"{"name":"x"}"#), Some(Some("x".into())));
    }
}
