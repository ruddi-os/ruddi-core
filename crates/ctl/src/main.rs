//! `ruddictl`: local command line for `ruddi-sysd` and `ruddi-dnsd`. This is
//! the recovery path when the web interface is unavailable (plan section
//! 5.6).

mod account;
mod dhcp;
mod dns;
mod sysd;
mod text;
mod update;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use ruddi_common::paths;
use ruddi_common::proto::Command;

#[derive(Debug, Parser)]
#[command(
    name = "ruddictl",
    version,
    about = "Control and recover a RuDDI OS device"
)]
struct Cli {
    /// ruddi-sysd socket.
    #[arg(long, default_value = paths::SYSD_SOCKET, global = true)]
    socket: PathBuf,
    /// ruddi-dnsd control socket.
    #[arg(long, default_value = paths::DNSD_SOCKET, global = true)]
    dns_socket: PathBuf,
    /// Print raw JSON replies (for scripts).
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Check that ruddi-sysd answers.
    Ping,
    /// Device summary: version, slot, clock, memory, storage.
    Status,
    /// Active diagnostics (problems to fix).
    Diag {
        #[command(subcommand)]
        what: Option<DiagCmd>,
    },
    /// Show, check or apply the configuration.
    #[command(subcommand)]
    Config(sysd::ConfigCmd),
    /// Confirm network changes.
    #[command(subcommand)]
    Network(sysd::NetworkCmd),
    /// DNS: pause blocking, find out why a name is blocked, look names up.
    #[command(subcommand)]
    Dns(dns::DnsCmd),
    /// The DHCP server: status, leases, other servers.
    Dhcp(dhcp::DhcpArgs),
    /// System releases: both slots, new releases, install, go back.
    #[command(subcommand)]
    Update(update::UpdateCmd),
    /// Whether the first setup is done, and the setup code if not.
    Setup,
    /// Set the password of a web interface account.
    SetPassword {
        #[arg(default_value = "admin")]
        name: String,
    },
    /// Turn off two-factor sign-in for an account (lost phone).
    #[command(name = "disable-2fa")]
    DisableTwoFactor { name: String },
    /// List the web interface accounts.
    Accounts,
    /// Save the current time to /data now.
    SaveTime,
    /// Reboot cleanly.
    Reboot {
        /// Required: confirms the reboot.
        #[arg(long)]
        yes: bool,
    },
    /// Shut down. The device stays off until its power is cut and back.
    PowerOff {
        /// Required: confirms the shutdown.
        #[arg(long)]
        yes: bool,
    },
    /// Erase all settings, accounts and history, and restart as new.
    FactoryReset {
        /// Required: confirms that everything is erased.
        #[arg(long)]
        yes: bool,
        /// Keep the network settings, so that the device can still be reached.
        #[arg(long)]
        keep_network: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DiagCmd {
    /// Write logs and state to a text file for a support request. Passwords
    /// and keys are left out; client addresses and names can be in it.
    Bundle {
        /// Default: standard output.
        file: Option<PathBuf>,
    },
}

/// What every command needs from the command line.
struct Context {
    socket: PathBuf,
    dns_socket: PathBuf,
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ruddictl: {}", text::clean(&format!("{e:#}")));
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let ctx = Context {
        socket: cli.socket,
        dns_socket: cli.dns_socket,
        json: cli.json,
    };
    match cli.command {
        Cmd::Ping => sysd::simple(&ctx, Command::Ping {}),
        Cmd::Status => sysd::simple(&ctx, Command::Status {}),
        Cmd::Diag { what: None } => sysd::simple(&ctx, Command::Diagnostics {}),
        Cmd::Diag {
            what: Some(DiagCmd::Bundle { file }),
        } => sysd::bundle(&ctx, file.as_deref()),
        Cmd::Config(c) => sysd::config(&ctx, c),
        Cmd::Network(sysd::NetworkCmd::Confirm) => sysd::simple(&ctx, Command::ConfirmNetwork {}),
        Cmd::Dns(c) => dns::run(&ctx, c),
        Cmd::Dhcp(args) => dhcp::run(&args, cli.json),
        Cmd::Update(c) => update::run(&ctx, c),
        Cmd::Setup => sysd::setup(&ctx),
        Cmd::SetPassword { name } => account::run(&["set-password", &name]),
        Cmd::DisableTwoFactor { name } => account::run(&["disable-2fa", &name]),
        Cmd::Accounts => account::run(&["list"]),
        Cmd::SaveTime => sysd::simple(&ctx, Command::SaveTime {}),
        Cmd::Reboot { yes } => {
            if !yes {
                bail!("add --yes to confirm the reboot");
            }
            sysd::accepted(&ctx, Command::Reboot {}, "Rebooting.")
        }
        Cmd::PowerOff { yes } => {
            if !yes {
                bail!("this shuts the device down; add --yes to confirm");
            }
            sysd::accepted(&ctx, Command::PowerOff {}, "Shutting down.")
        }
        Cmd::FactoryReset { yes, keep_network } => {
            if !yes {
                bail!(
                    "this erases every setting, account, list and the query history, and \
                     restarts the device; add --yes to confirm"
                );
            }
            sysd::accepted(
                &ctx,
                Command::FactoryReset { keep_network },
                "The device restarts now and erases all settings.",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
