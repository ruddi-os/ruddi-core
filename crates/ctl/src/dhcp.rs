//! `ruddictl dhcp ...`: talks to `ruddi-dhcpd` directly.

use std::io::Write;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use clap::{Args, Subcommand};
use ruddi_common::client::ClientError;
use ruddi_common::dhcpproto::{
    self, DhcpCommand, DhcpReply, DhcpStatus, LeaseInfo, LeaseState, ScopeState, ScopeStatus,
};
use ruddi_common::paths;

#[derive(Debug, Args)]
pub(crate) struct DhcpArgs {
    /// ruddi-dhcpd socket.
    #[arg(long, default_value = paths::DHCPD_SOCKET, hide = true)]
    dhcpd_socket: PathBuf,
    #[command(subcommand)]
    command: DhcpCmd,
}

#[derive(Debug, Subcommand)]
enum DhcpCmd {
    /// What each network is doing, and devices that were turned away.
    Status,
    /// Devices and their addresses.
    Leases {
        /// Also leases that have ended.
        #[arg(long)]
        all: bool,
    },
    /// Drop a lease. The device gets a new address when it renews.
    Forget { ip: Ipv4Addr },
    /// Look for other DHCP servers now, for example after turning off the
    /// one in the router.
    Check,
}

pub(crate) fn run(args: &DhcpArgs, json: bool) -> Result<ExitCode> {
    let command = match &args.command {
        DhcpCmd::Status => DhcpCommand::Status {},
        DhcpCmd::Leases { .. } => DhcpCommand::Leases {},
        DhcpCmd::Forget { ip } => DhcpCommand::ForgetLease { ip: *ip },
        DhcpCmd::Check => DhcpCommand::CheckServers {},
    };
    let reply = match dhcpproto::call(&args.dhcpd_socket, command, Duration::from_secs(15)) {
        Ok(r) => r,
        Err(ClientError::Connect { .. }) if !args.dhcpd_socket.exists() => {
            eprintln!("ruddictl: the DHCP server is not running (dhcp.enabled is off by default)");
            return Ok(ExitCode::FAILURE);
        }
        Err(ClientError::Refused(e)) => {
            eprintln!("ruddictl: {}", e.message);
            return Ok(ExitCode::FAILURE);
        }
        Err(e) => return Err(e.into()),
    };
    let mut out = std::io::stdout().lock();
    if json {
        writeln!(out, "{}", serde_json::to_string_pretty(&reply)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match reply {
        DhcpReply::Status(s) => print_status(&mut out, &s, now)?,
        DhcpReply::Leases { leases } => {
            let all = matches!(args.command, DhcpCmd::Leases { all: true });
            print_leases(&mut out, &leases, all, now)?;
        }
        DhcpReply::LeaseForgotten { found: true } => writeln!(out, "Lease dropped.")?,
        DhcpReply::LeaseForgotten { found: false } => {
            writeln!(out, "There is no lease for that address.")?;
            return Ok(ExitCode::FAILURE);
        }
        DhcpReply::CheckStarted => writeln!(
            out,
            "Looking for other DHCP servers. See `ruddictl dhcp status` in ten seconds."
        )?,
        DhcpReply::Names(_) => {}
    }
    Ok(ExitCode::SUCCESS)
}

fn state_text(s: &ScopeStatus) -> String {
    match s.state {
        ScopeState::Active => "serving".into(),
        ScopeState::Checking => "looking for other DHCP servers first".into(),
        ScopeState::OtherServer => "silent, another DHCP server answers".into(),
        ScopeState::NoInterface => format!("no network interface {:?}", s.interface),
        ScopeState::NoLink => "no cable or no Wi-Fi connection".into(),
        ScopeState::NoAddress => format!("this device has no address in {}", s.subnet),
        ScopeState::Failed => "the network port could not be opened, trying again".into(),
    }
}

/// `3d 4h`, `5h 6m` or `7m`.
fn span(secs: u64) -> String {
    match (secs / 86400, secs / 3600 % 24, secs / 60 % 60) {
        (0, 0, m) => format!("{m}m"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

fn print_status(out: &mut impl Write, s: &DhcpStatus, now: u64) -> std::io::Result<()> {
    for scope in &s.scopes {
        writeln!(out, "{} ({})", scope.name, scope.subnet)?;
        writeln!(
            out,
            "  State:         {} (for {})",
            state_text(scope),
            span(now.saturating_sub(scope.since))
        )?;
        if let (Some(dev), Some(ip)) = (&scope.device, scope.server_ip) {
            writeln!(out, "  Interface:     {dev}, {ip}")?;
        }
        let full = if scope.pool_full { ", FULL" } else { "" };
        writeln!(
            out,
            "  Addresses:     {} of {} in use{full}, {} fixed",
            scope.pool_used, scope.pool_size, scope.fixed_used
        )?;
        let others: Vec<String> = scope
            .other_servers
            .iter()
            .map(Ipv4Addr::to_string)
            .collect();
        writeln!(
            out,
            "  Other servers: {}",
            match (others.is_empty(), scope.last_check) {
                (false, _) => others.join(", "),
                (true, Some(_)) => "none".into(),
                (true, None) => "not checked yet".into(),
            }
        )?;
    }
    if !s.unknown_devices.is_empty() {
        writeln!(out, "Devices turned away (only known devices are served):")?;
        for d in &s.unknown_devices {
            writeln!(
                out,
                "  {}  {}  {}, {} ago",
                d.mac,
                d.hostname.as_deref().unwrap_or("-"),
                d.scope,
                span(now.saturating_sub(d.last_seen))
            )?;
        }
    }
    Ok(())
}

fn print_leases(
    out: &mut impl Write,
    leases: &[LeaseInfo],
    all: bool,
    now: u64,
) -> std::io::Result<()> {
    let shown: Vec<&LeaseInfo> = leases
        .iter()
        .filter(|l| all || l.state != LeaseState::Expired)
        .collect();
    if shown.is_empty() {
        return writeln!(out, "No leases.");
    }
    for l in shown {
        let name = l.name.as_deref().or(l.hostname.as_deref()).unwrap_or("-");
        let state = match l.state {
            LeaseState::Active => format!("{} left", span(l.expires.saturating_sub(now))),
            LeaseState::Expired => "ended".into(),
            LeaseState::Conflict => "used by a device that did not ask for it".into(),
        };
        let fixed = if l.fixed { ", fixed" } else { "" };
        writeln!(out, "{:<15}  {}  {name:<20}  {state}{fixed}", l.ip, l.mac)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn spans() {
        for (secs, text) in [(59, "0m"), (61, "1m"), (3700, "1h 1m"), (90_000, "1d 1h")] {
            assert_eq!(span(secs), text);
        }
    }

    #[test]
    fn lease_lines() {
        let lease = |last: u8, state| LeaseInfo {
            ip: Ipv4Addr::new(192, 168, 1, last),
            mac: "02:00:00:00:00:01".parse().unwrap(),
            client_id: None,
            hostname: Some("TV".into()),
            name: Some("tv".into()),
            scope: Some("lan".into()),
            fixed: last == 5,
            state,
            expires: 7300,
            first_seen: 0,
            last_seen: 0,
            vendor_class: None,
        };
        let leases = [lease(5, LeaseState::Active), lease(6, LeaseState::Expired)];
        let text = |all| {
            let mut out = Vec::new();
            print_leases(&mut out, &leases, all, 100).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(
            text(false),
            "192.168.1.5      02:00:00:00:00:01  tv                    2h 0m left, fixed\n"
        );
        assert_eq!(text(true).lines().count(), 2);
    }
}
