//! Messages on the `ruddi-dhcpd` socket (`/run/ruddi-dhcpd/dhcpd.sock`):
//! live status and leases for the API and `ruddictl`, device names for
//! `ruddi-dnsd`. Same framing as the `sysd` socket ([`crate::ipc`]). The
//! wire format is documented in `docs/dhcpd.md`.

use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::ClientError;
use crate::dhcpconfig::Mac;
use crate::ipc::{self, FrameError};
use crate::proto::ErrorReply;

/// Bumped when a request or reply changes incompatibly.
pub const PROTOCOL_VERSION: u32 = 1;

/// Largest request.
pub const MAX_REQUEST: usize = 4096;
/// Largest reply: a lease list of every address the config allows
/// (`DhcpConfig::MAX_ADDRESSES`), with room to spare.
pub const MAX_REPLY: usize = 16 * 1024 * 1024;
/// Largest `names` frame, for clients that only watch names.
pub const MAX_NAMES_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpRequest {
    /// Echoed in the reply.
    pub id: u64,
    pub cmd: DhcpCommand,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
// Struct variants, so that `deny_unknown_fields` is enforced (see `proto`).
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DhcpCommand {
    Status {},
    /// Every lease, expired ones included, by address.
    Leases {},
    /// Answers with a `names` reply now and after every change, on the same
    /// connection, until the client closes it.
    WatchNames {},
    /// Drops a lease. The device keeps its address until it renews, then it
    /// gets a new one. Admin only.
    ForgetLease {
        ip: Ipv4Addr,
    },
    /// Looks for other DHCP servers now. The result shows up in `status`.
    /// Admin only.
    CheckServers {},
}

impl DhcpCommand {
    pub fn is_mutating(&self) -> bool {
        matches!(
            self,
            DhcpCommand::ForgetLease { .. } | DhcpCommand::CheckServers {}
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpResponse {
    pub id: u64,
    #[serde(flatten)]
    pub outcome: DhcpOutcome,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DhcpOutcome {
    Ok(DhcpReply),
    Error(ErrorReply),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DhcpReply {
    Status(DhcpStatus),
    Leases { leases: Vec<LeaseInfo> },
    Names(DeviceNames),
    LeaseForgotten { found: bool },
    CheckStarted,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DhcpStatus {
    pub version: String,
    pub protocol: u32,
    /// Unix seconds when the daemon started.
    pub started: u64,
    pub scopes: Vec<ScopeStatus>,
    /// Devices ignored because of `known_clients_only`, newest first.
    pub unknown_devices: Vec<UnknownDevice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeState {
    /// Serving clients.
    Active,
    /// Looking for another DHCP server before serving.
    Checking,
    /// Another DHCP server answers, so this one stays silent and checks
    /// again every minute.
    OtherServer,
    /// The network interface does not exist (or another scope uses it).
    NoInterface,
    /// No cable, or Wi-Fi is not connected.
    NoLink,
    /// The device has no address in the scope's subnet.
    NoAddress,
    /// The network sockets could not be opened; tried again.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeStatus {
    pub name: String,
    /// `dhcp.scopes.interface` as configured.
    pub interface: String,
    /// The interface in use, for example `eth0`.
    pub device: Option<String>,
    pub subnet: String,
    pub state: ScopeState,
    /// Unix seconds when `state` last changed.
    pub since: u64,
    /// This device's address in the subnet.
    pub server_ip: Option<Ipv4Addr>,
    /// Addresses that can be given out automatically.
    pub pool_size: u32,
    /// How many of them are leased now.
    pub pool_used: u32,
    /// Leases on fixed addresses.
    pub fixed_used: u32,
    /// A device got no address because the pool was full.
    pub pool_full: bool,
    /// Other DHCP servers found by the last check. Also while `Active`,
    /// when one shows up later.
    pub other_servers: Vec<Ipv4Addr>,
    /// Unix seconds when the last check for other servers ended.
    pub last_check: Option<u64>,
    /// Clients are told to use this device as their NTP server.
    pub ntp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownDevice {
    pub mac: Mac,
    /// The host name it sent.
    pub hostname: Option<String>,
    pub vendor_class: Option<String>,
    pub scope: String,
    pub first_seen: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Active,
    /// Ended. The address stays with the device while others are free.
    Expired,
    /// A client reported that another device uses the address; it is not
    /// given out for a while.
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseInfo {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    /// Client identifier (option 61) as hex, when the device sends one.
    pub client_id: Option<String>,
    /// The host name the device sent.
    pub hostname: Option<String>,
    /// Its name in the local domain, if it has one.
    pub name: Option<String>,
    pub scope: Option<String>,
    /// The address comes from `dhcp.hosts`.
    pub fixed: bool,
    pub state: LeaseState,
    /// Unix seconds.
    pub expires: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub vendor_class: Option<String>,
}

/// All devices with an active lease, and fixed addresses with a name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeviceNames {
    pub devices: Vec<DeviceName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceName {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    /// One DNS label, lowercase. `None`: the device has no usable name.
    pub name: Option<String>,
}

/// Sends one command and waits for the reply (blocking).
pub fn call(path: &Path, cmd: DhcpCommand, timeout: Duration) -> Result<DhcpReply, ClientError> {
    let mut stream = UnixStream::connect(path).map_err(|source| ClientError::Connect {
        path: path.display().to_string(),
        source,
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(FrameError::from)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(FrameError::from)?;
    ipc::write_frame(&mut stream, &DhcpRequest { id: 1, cmd }, MAX_REQUEST)?;
    let resp: DhcpResponse = ipc::read_frame(&mut stream, MAX_REPLY)?.ok_or(ClientError::Closed)?;
    match resp.outcome {
        DhcpOutcome::Error(e) => Err(ClientError::Refused(e)),
        DhcpOutcome::Ok(_) if resp.id != 1 => Err(ClientError::Mismatch {
            want: 1,
            got: resp.id,
        }),
        DhcpOutcome::Ok(r) => Ok(r),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn wire_format() {
        let r: DhcpRequest =
            serde_json::from_str(r#"{"id":3,"cmd":{"type":"forget_lease","ip":"192.168.1.5"}}"#)
                .unwrap();
        assert!(r.cmd.is_mutating());
        assert!(
            serde_json::from_str::<DhcpRequest>(r#"{"id":3,"cmd":{"type":"leases","x":1}}"#)
                .is_err()
        );
        let resp = DhcpResponse {
            id: 1,
            outcome: DhcpOutcome::Ok(DhcpReply::Names(DeviceNames {
                devices: vec![DeviceName {
                    ip: Ipv4Addr::new(192, 168, 1, 100),
                    mac: Mac([2, 0, 0, 0, 0, 1]),
                    name: Some("laptop".into()),
                }],
            })),
        };
        let j = serde_json::to_string(&resp).unwrap();
        assert_eq!(
            j,
            r#"{"id":1,"ok":{"type":"names","devices":[{"ip":"192.168.1.100","mac":"02:00:00:00:00:01","name":"laptop"}]}}"#
        );
        assert_eq!(serde_json::from_str::<DhcpResponse>(&j).unwrap(), resp);
    }
}
