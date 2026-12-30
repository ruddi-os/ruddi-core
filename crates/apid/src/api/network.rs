//! The device's own addresses and its Wi-Fi. `sysd` stores the settings and
//! undoes them unless somebody confirms that the device can still be
//! reached.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::{self, AddressMode, Addressing, Config, NetworkConfig, WifiConfig};
use ruddi_common::dhcpconfig::{self, Subnet};
use ruddi_common::proto::{self, Secret};
use serde::{Deserialize, Serialize};
use toml_edit::Table;
use utoipa::ToSchema;

use super::{Json, blocking, line, same_variants, yes};
use crate::auth::{Admin, Local, Reader};
use crate::backend::BackendError;
use crate::config::{Edited, section, set, set_or_clear};
use crate::links::{self, Link};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

/// By then the addresses from before a change are gone.
const SETTLE_SECS: u64 = 5;

#[derive(Debug, Serialize, ToSchema)]
pub struct Network {
    pub ethernet: Ethernet,
    pub wifi: Wifi,
    /// A change that is undone unless it is confirmed in time
    #[schema(required = true)]
    pub pending: Option<PendingChange>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PendingChange {
    /// After this many seconds the settings from before come back
    pub remaining_seconds: u64,
}

/// dhcp: the router gives the device its address. static: a fixed address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AddressingMode {
    Dhcp,
    Static,
}

/// The wired port
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Ethernet {
    pub mode: AddressingMode,
    /// The fixed address with its prefix, such as 192.168.1.2/24
    #[schema(required = true)]
    pub address: Option<String>,
    /// The router, for a fixed address
    #[schema(required = true)]
    pub gateway: Option<String>,
    /// Take IPv6 addresses from the router's announcements
    pub ipv6_slaac: bool,
    /// Null: this board has no wired port
    #[schema(required = true)]
    pub status: Option<LinkStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum WifiSecurity {
    #[serde(rename = "open")]
    Open,
    #[serde(rename = "wpa2")]
    Wpa2,
    #[serde(rename = "wpa2-wpa3")]
    Wpa2Wpa3,
    #[serde(rename = "wpa3")]
    Wpa3,
}

/// The passphrase is never shown
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Wifi {
    pub enabled: bool,
    /// Two capital letters, such as FI
    #[schema(required = true)]
    pub country: Option<String>,
    #[schema(required = true)]
    pub ssid: Option<String>,
    pub hidden: bool,
    pub security: WifiSecurity,
    pub mode: AddressingMode,
    /// The fixed address with its prefix, such as 192.168.1.2/24
    #[schema(required = true)]
    pub address: Option<String>,
    /// The router, for a fixed address
    #[schema(required = true)]
    pub gateway: Option<String>,
    /// Take IPv6 addresses from the router's announcements
    pub ipv6_slaac: bool,
    /// Null: this board has no Wi-Fi
    #[schema(required = true)]
    pub status: Option<LinkStatus>,
}

/// An interface as it is now
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkStatus {
    /// Such as eth0
    pub device: String,
    #[schema(required = true)]
    pub mac: Option<String>,
    /// The cable is in, or Wi-Fi is connected
    pub connected: bool,
    /// IPv4 addresses with their prefix, in the form that a fixed address
    /// takes
    pub addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    /// The router in use
    #[schema(required = true)]
    pub gateway: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EthernetInput {
    pub mode: AddressingMode,
    /// Needed for static, such as 192.168.1.2/24; ignored for dhcp
    pub address: Option<String>,
    /// Needed for static: the router
    pub gateway: Option<String>,
    #[serde(default = "yes")]
    #[schema(default = true)]
    pub ipv6_slaac: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WifiInput {
    pub enabled: bool,
    /// Where the device is: two letters, such as FI. It decides which
    /// channels are allowed
    pub country: Option<String>,
    /// The name of the network
    #[schema(max_length = 32)]
    pub ssid: Option<String>,
    /// The network does not show its name
    #[serde(default)]
    pub hidden: bool,
    pub security: WifiSecurity,
    /// 8 to 63 characters. Left out: the one stored before, if the network
    /// is still the same
    #[schema(value_type = Option<String>, write_only)]
    pub passphrase: Option<Secret>,
    pub mode: AddressingMode,
    /// Needed for static, such as 192.168.1.2/24; ignored for dhcp
    pub address: Option<String>,
    /// Needed for static: the router
    pub gateway: Option<String>,
    #[serde(default = "yes")]
    #[schema(default = true)]
    pub ipv6_slaac: bool,
}

same_variants!(AddressMode, AddressingMode: Dhcp Static);
same_variants!(AddressingMode, AddressMode: Dhcp Static);
same_variants!(config::WifiSecurity, WifiSecurity: Open Wpa2 Wpa2Wpa3 Wpa3);
same_variants!(WifiSecurity, config::WifiSecurity: Open Wpa2 Wpa2Wpa3 Wpa3);

/// The interface to show, if there are several: one that is in use.
fn status(links: &[Link], wireless: bool) -> Option<LinkStatus> {
    let link = links
        .iter()
        .filter(|l| l.physical && l.wireless == wireless && l.mac.is_some())
        .max_by_key(|l| (l.gateway.is_some(), !l.ipv4.is_empty(), l.connected))?;
    Some(LinkStatus {
        device: link.name.clone(),
        mac: link.mac.map(|m| dhcpconfig::Mac(m).to_string()),
        connected: link.connected,
        addresses: link.ipv4.iter().map(|(a, p)| format!("{a}/{p}")).collect(),
        ipv6_addresses: link
            .ipv6
            .iter()
            .filter(|a| !a.is_unicast_link_local())
            .map(ToString::to_string)
            .collect(),
        gateway: link.gateway.map(|g| g.to_string()),
    })
}

pub async fn pending(app: &App) -> Result<Option<PendingChange>> {
    let status = app
        .sysd
        .status()
        .await
        .map_err(|e| e.problem("system service"))?;
    Ok(status.network_pending.map(|p| PendingChange {
        remaining_seconds: p.remaining_secs,
    }))
}

/// Something that relies on the address of the device waits until the
/// owner keeps it.
pub async fn no_change_is_waiting(app: &App) -> Result<()> {
    match pending(app).await? {
        None => Ok(()),
        Some(_) => Err(
            Problem::conflict("The new network settings are not confirmed yet")
                .detail("Confirm them first, so that they stay."),
        ),
    }
}

async fn view(app: &App) -> Result<Network> {
    let config = app.config.get().await?;
    let NetworkConfig { ethernet, wifi, .. } = &config.config.network;
    let links = blocking(|| links::links().map_err(Problem::internal)).await?;
    Ok(Network {
        ethernet: Ethernet {
            mode: ethernet.mode.into(),
            address: ethernet.address.clone(),
            gateway: ethernet.gateway.map(|g| g.to_string()),
            ipv6_slaac: ethernet.ipv6_slaac,
            status: status(&links, false),
        },
        wifi: Wifi {
            enabled: wifi.enabled,
            country: wifi.country.clone(),
            ssid: wifi.ssid.clone(),
            hidden: wifi.hidden,
            security: wifi.security.into(),
            mode: wifi.ip.mode.into(),
            address: wifi.ip.address.clone(),
            gateway: wifi.ip.gateway.map(|g| g.to_string()),
            ipv6_slaac: wifi.ip.ipv6_slaac,
            status: status(&links, true),
        },
        pending: pending(app).await?,
    })
}

/// The device's addresses, now and as set
#[utoipa::path(get, path = "/network", tag = "network", operation_id = "getNetwork",
    responses((status = 200, body = Network)))]
pub async fn get_network(State(app): State<Arc<App>>, _: Reader) -> Result<axum::Json<Network>> {
    Ok(axum::Json(view(&app).await?))
}

fn filled(text: Option<&String>) -> Option<&str> {
    text.map(|t| t.trim()).filter(|t| !t.is_empty())
}

fn addressing(
    mode: AddressingMode,
    address: Option<&String>,
    gateway: Option<&String>,
    ipv6_slaac: bool,
) -> Result<Addressing> {
    let automatic = Addressing {
        mode: mode.into(),
        address: None,
        gateway: None,
        ipv6_slaac,
    };
    if mode == AddressingMode::Dhcp {
        return Ok(automatic);
    }
    let mut errors = Invalid::new();
    let address = address.map(String::as_str).unwrap_or_default();
    let address = line(&mut errors, "/address", address, 1, 18);
    let gateway = gateway.map(String::as_str).unwrap_or_default();
    let gateway = line(&mut errors, "/gateway", gateway, 1, 15)
        .parse::<Ipv4Addr>()
        .ok();
    if errors.is_empty() && gateway.is_none() {
        errors.push("/gateway", "Enter an IPv4 address such as 192.168.1.1.");
    }
    errors.finish()?;
    Ok(Addressing {
        address: Some(address),
        gateway: gateway.map(IpAddr::V4),
        ..automatic
    })
}

fn write_addressing(t: &mut Table, a: &Addressing) {
    let mode = match a.mode {
        AddressMode::Dhcp => "dhcp",
        AddressMode::Static => "static",
    };
    set(t, "mode", mode);
    let gateway = a.gateway.map(|g| g.to_string());
    for (key, value) in [("address", &a.address), ("gateway", &gateway)] {
        let text = value.as_deref().unwrap_or("");
        set_or_clear(t, key, text, value.is_none());
    }
    set(t, "ipv6_slaac", a.ipv6_slaac);
}

/// Whether this device has a fixed address of its own in the network of a
/// DHCP scope. `None`: the scope is for another interface.
pub fn is_fixed_in(scope: &dhcpconfig::DhcpScope, network: &NetworkConfig) -> Option<bool> {
    let (own, is_on) = match scope.interface.as_str() {
        dhcpconfig::ETHERNET => (&network.ethernet, true),
        dhcpconfig::WIFI => (&network.wifi.ip, network.wifi.enabled),
        _ => return None,
    };
    let subnet: Subnet = scope.subnet.parse().ok()?;
    let inside = own.static_v4().is_some_and(|(ip, _)| subnet.contains(ip));
    Some(is_on && inside)
}

/// A DHCP server that moves away from its network, or asks itself for an
/// address, takes the whole network down.
fn check_dhcp(config: &Config, after: &NetworkConfig) -> Result<()> {
    let left = config.dhcp.scopes.iter().find(|s| {
        config.dhcp.enabled
            && is_fixed_in(s, &config.network) == Some(true)
            && is_fixed_in(s, after) == Some(false)
    });
    match left {
        None => Ok(()),
        Some(s) => Err(Problem::conflict(format!(
            "This device is the DHCP server of {} and needs a fixed address there",
            s.subnet
        ))
        .detail("Turn DHCP off first.")),
    }
}

/// Change the address of the wired port
///
/// The answer comes before the new settings are used. If the address
/// changes, open the device at its new one, sign in there and confirm.
#[utoipa::path(patch, path = "/network/ethernet", tag = "network",
    operation_id = "updateEthernet", request_body = EthernetInput,
    responses((status = 200, body = Network),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_ethernet(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<EthernetInput>,
) -> Result<axum::Json<Network>> {
    let ethernet = addressing(
        body.mode,
        body.address.as_ref(),
        body.gateway.as_ref(),
        body.ipv6_slaac,
    )?;
    app.config
        .edit(|doc, config| {
            let after = NetworkConfig {
                ethernet: ethernet.clone(),
                ..config.network.clone()
            };
            check_dhcp(config, &after)?;
            write_addressing(section(doc, "network.ethernet")?, &ethernet);
            Ok(Edited::within((), "network.ethernet"))
        })
        .await?;
    tracing::info!(mode = ?ethernet.mode, address = ethernet.address, by = %me.user.name,
        "Ethernet settings changed");
    Ok(axum::Json(view(&app).await?))
}

/// Change the Wi-Fi settings
///
/// The answer comes before the new settings are used, as for the wired
/// port.
#[utoipa::path(patch, path = "/network/wifi", tag = "network",
    operation_id = "updateWifi", request_body = WifiInput,
    responses((status = 200, body = Network),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_wifi(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(body): Json<WifiInput>,
) -> Result<axum::Json<Network>> {
    let ip = addressing(
        body.mode,
        body.address.as_ref(),
        body.gateway.as_ref(),
        body.ipv6_slaac,
    )?;
    let wifi = WifiConfig {
        enabled: body.enabled,
        country: filled(body.country.as_ref()).map(str::to_ascii_uppercase),
        // Not trimmed: a space can be part of the name.
        ssid: body.ssid.clone().filter(|s| !s.is_empty()),
        hidden: body.hidden,
        security: body.security.into(),
        ip,
    };
    let passphrase = body
        .passphrase
        .filter(|p| !p.expose().is_empty() && wifi.security.needs_passphrase());
    app.config
        .edit_with(passphrase.as_ref(), |doc, config| {
            let after = NetworkConfig {
                wifi: wifi.clone(),
                ..config.network.clone()
            };
            check_dhcp(config, &after)?;
            let is_new = wifi.ssid != config.network.wifi.ssid;
            if wifi.enabled && wifi.security.needs_passphrase() && is_new && passphrase.is_none() {
                return Err(Invalid::one(
                    "/passphrase",
                    "Enter the passphrase of this network.",
                ));
            }
            let t = section(doc, "network.wifi")?;
            set(t, "enabled", wifi.enabled);
            for (key, value) in [("country", &wifi.country), ("ssid", &wifi.ssid)] {
                let text = value.as_deref().unwrap_or("");
                set_or_clear(t, key, text, value.is_none());
            }
            set(t, "hidden", wifi.hidden);
            let security = match wifi.security {
                config::WifiSecurity::Open => "open",
                config::WifiSecurity::Wpa2 => "wpa2",
                config::WifiSecurity::Wpa2Wpa3 => "wpa2-wpa3",
                config::WifiSecurity::Wpa3 => "wpa3",
            };
            set(t, "security", security);
            write_addressing(t, &wifi.ip);
            Ok(Edited::within((), "network.wifi"))
        })
        .await?;
    tracing::info!(enabled = wifi.enabled, by = %me.user.name, "Wi-Fi settings changed");
    Ok(axum::Json(view(&app).await?))
}

/// What a connection to one of the device's addresses says about new
/// network settings.
#[derive(Debug, PartialEq, Eq)]
enum Proof {
    /// It goes through them.
    New,
    /// It goes to an address that they do not have.
    Old,
    /// Not known yet.
    TooEarly,
}

fn proof(local: IpAddr, network: &NetworkConfig, links: &[Link], secs: u64) -> Proof {
    if local.is_loopback() {
        // From the device itself, which cannot lose contact.
        return Proof::New;
    }
    let Some(link) = links.iter().find(|l| l.has(local)) else {
        return Proof::Old;
    };
    let own = if link.wireless {
        &network.wifi.ip
    } else {
        &network.ethernet
    };
    match (local, own.static_v4()) {
        (IpAddr::V4(ip), Some((fixed, _))) if link.physical => {
            if ip == fixed {
                Proof::New
            } else {
                Proof::Old
            }
        }
        // It can be an address from before that is about to go.
        _ if secs < SETTLE_SECS => Proof::TooEarly,
        _ => Proof::New,
    }
}

/// Keep the new network settings
///
/// Call it over the new settings: it shows that the device can still be
/// reached. Over an address that is about to go it is refused.
#[utoipa::path(post, path = "/network/confirm", tag = "network",
    operation_id = "confirmNetwork",
    responses((status = 204, description = "Done"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn confirm_network(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Local(local): Local,
) -> Result<StatusCode> {
    let nothing = || {
        Problem::conflict("No network change is waiting")
            .detail("If the time ran out, the settings from before are back.")
    };
    let too_early = || {
        Problem::conflict("The new network settings are not in use yet")
            .detail("Try again in a few seconds.")
            .retry_after(2)
    };
    let left = pending(&app).await?.ok_or_else(nothing)?.remaining_seconds;
    let config = app.config.get().await?;
    let network = &config.config.network;
    let secs = u64::from(network.confirm_secs).saturating_sub(left);
    let links = blocking(|| links::links().map_err(Problem::internal)).await?;
    match proof(local, network, &links, secs) {
        Proof::New => {}
        Proof::TooEarly => return Err(too_early()),
        Proof::Old => {
            return Err(
                Problem::conflict("This connection goes to the device's old address")
                    .detail("Open the device at its new address and confirm there."),
            );
        }
    }
    match app.sysd.call(proto::Command::ConfirmNetwork {}).await {
        Ok(proto::Reply::NetworkConfirmed { was_pending: true }) => {}
        Ok(proto::Reply::NetworkConfirmed { was_pending: false }) => return Err(nothing()),
        Ok(other) => return Err(Problem::internal(format!("unexpected reply {other:?}"))),
        Err(BackendError::Refused(r)) if r.code == "conflict" => return Err(too_early()),
        Err(e) => return Err(e.problem("system service")),
    }
    tracing::info!(by = %me.user.name, "network settings confirmed");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(name: &str, ipv4: &[[u8; 4]]) -> Link {
        Link {
            name: name.into(),
            mac: Some([2, 0, 0, 0, 0, 1]),
            connected: true,
            wireless: name.starts_with("wl"),
            physical: !name.contains('.'),
            ipv4: ipv4.iter().map(|a| ((*a).into(), 24)).collect(),
            ipv6: vec!["fe80::1".parse().unwrap(), "fd00::2".parse().unwrap()],
            gateway: None,
        }
    }

    fn fixed(address: &str) -> Addressing {
        Addressing {
            mode: AddressMode::Static,
            address: Some(address.into()),
            gateway: Some([10, 0, 0, 1].into()),
            ipv6_slaac: true,
        }
    }

    #[test]
    fn only_the_new_address_proves_something() {
        let old = [10, 0, 0, 50];
        let new = [10, 0, 0, 2];
        let to_static = NetworkConfig {
            ethernet: fixed("10.0.0.2/24"),
            ..NetworkConfig::default()
        };
        let both = [link("eth0", &[old, new]), link("wlan0", &[[10, 0, 1, 9]])];
        let ask = |local: IpAddr, secs| proof(local, &to_static, &both, secs);
        assert_eq!(ask(new.into(), 0), Proof::New);
        assert_eq!(ask(old.into(), 100), Proof::Old);
        assert_eq!(ask([10, 0, 0, 77].into(), 100), Proof::Old, "gone");
        assert_eq!(ask([127, 0, 0, 1].into(), 0), Proof::New);
        // Another way in: fine, once the old addresses are gone.
        for other in ["10.0.1.9", "fd00::2"] {
            assert_eq!(ask(other.parse().unwrap(), 4), Proof::TooEarly);
            assert_eq!(ask(other.parse().unwrap(), 5), Proof::New);
        }
        let to_dhcp = NetworkConfig::default();
        let now = [link("eth0", &[old])];
        assert_eq!(proof(old.into(), &to_dhcp, &now, 1), Proof::TooEarly);
        assert_eq!(proof(old.into(), &to_dhcp, &now, 9), Proof::New);
        let vlan = [link("eth0.20", &[old])];
        assert_eq!(proof(old.into(), &to_static, &vlan, 9), Proof::New);
    }

    #[test]
    fn the_interface_in_use_is_shown() {
        let mut links = [
            link("eth1", &[]),
            link("eth0", &[[10, 0, 0, 2]]),
            link("eth0.20", &[[10, 20, 0, 2]]),
        ];
        links[1].gateway = Some([10, 0, 0, 1].into());
        let s = status(&links, false).unwrap();
        assert_eq!(
            (s.device.as_str(), &s.addresses[..]),
            ("eth0", &["10.0.0.2/24".to_owned()][..])
        );
        assert_eq!(s.ipv6_addresses, ["fd00::2"]);
        assert_eq!(s.gateway.as_deref(), Some("10.0.0.1"));
        assert!(status(&links, true).is_none());
    }

    #[test]
    fn a_dhcp_server_stays_in_its_network() {
        let mut config = Config::default();
        config.network.ethernet = fixed("10.0.0.2/24");
        config.dhcp.enabled = true;
        config.dhcp.scopes = vec![dhcpconfig::DhcpScope {
            subnet: "10.0.0.0/24".into(),
            ..dhcpconfig::DhcpScope::default()
        }];
        let with = |ethernet| NetworkConfig {
            ethernet,
            ..NetworkConfig::default()
        };
        assert!(check_dhcp(&config, &with(fixed("10.0.0.3/24"))).is_ok());
        for bad in [fixed("10.0.1.2/24"), Addressing::default()] {
            let p = check_dhcp(&config, &with(bad)).unwrap_err();
            assert_eq!(p.status, 409);
        }
        config.dhcp.enabled = false;
        assert!(check_dhcp(&config, &with(Addressing::default())).is_ok());
        // Wi-Fi must also be on.
        config.dhcp.enabled = true;
        config.dhcp.scopes[0].interface = dhcpconfig::WIFI.into();
        config.network.wifi.ip = fixed("10.0.0.9/24");
        assert_eq!(
            is_fixed_in(&config.dhcp.scopes[0], &config.network),
            Some(false)
        );
        config.network.wifi.enabled = true;
        assert_eq!(
            is_fixed_in(&config.dhcp.scopes[0], &config.network),
            Some(true)
        );
    }
}
