//! `ruddi-dhcpd` entry point.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use ruddi_common::paths;
use ruddi_dhcpd::daemon::{self, Options};
use ruddi_dhcpd::{iface, net};
use ruddi_sandbox::Sandbox;

#[derive(Debug, Parser)]
#[command(name = "ruddi-dhcpd", version, about = "RuDDI OS DHCP server")]
struct Cli {
    /// Config file with the [dhcp] section.
    #[arg(long, default_value = paths::DHCPD_CONFIG)]
    config: PathBuf,
    /// Directory of the lease file.
    #[arg(long, default_value_os_t = Path::new(paths::DATA_DIR)
        .join(paths::STATE_SUBDIR).join(paths::DHCP_STATE_SUBDIR))]
    state_dir: PathBuf,
    /// Directory of the status socket.
    #[arg(long, default_value = paths::DHCPD_RUN_DIR)]
    run_dir: PathBuf,
    /// Check the config file and exit.
    #[arg(long)]
    check: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Look for DHCP servers on a network. Changes nothing.
    Scan {
        /// Network interface, for example eth0.
        #[arg(long)]
        interface: String,
        /// How long to wait for answers.
        #[arg(long, default_value_t = 6)]
        secs: u64,
    },
}

fn main() -> std::process::ExitCode {
    use std::io::IsTerminal;
    tracing_subscriber::fmt()
        .without_time() // journald adds timestamps
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_max_level(log_level())
        .init();
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Log level from `RUDDI_LOG` (error, warn, info, debug or trace).
fn log_level() -> tracing::Level {
    std::env::var("RUDDI_LOG")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(tracing::Level::INFO)
}

/// What the daemon does from here on is all it can do (`docs/sandbox.md`).
/// It keeps its two capabilities: a changed config opens other sockets.
fn limit(cli: &Cli) {
    Sandbox::new()
        .read_replaced(&cli.config)
        // Links and addresses, and who asks on the status socket.
        .read("/proc")
        .read(iface::SYS_NET)
        .read("/sys/devices")
        .read("/etc/passwd")
        .write(&cli.state_dir)
        .write(&cli.run_dir)
        .enter();
}

fn run(cli: Cli) -> Result<()> {
    if cli.check {
        daemon::load_config(&cli.config)?;
        println!("{}: ok", cli.config.display());
        return Ok(());
    }
    if cli.command.is_none() {
        limit(&cli);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let sys_net = PathBuf::from(iface::SYS_NET);
    match cli.command {
        Some(Command::Scan { interface, secs }) => {
            let up = daemon::link_of(&sys_net, &interface)?;
            let found = rt.block_on(net::scan(&up, Duration::from_secs(secs.min(60))))?;
            for ip in &found {
                println!("{ip}");
            }
            if found.is_empty() {
                eprintln!("no DHCP server answered on {interface}");
            }
            Ok(())
        }
        None => rt.block_on(daemon::run(Options {
            config: cli.config,
            state_dir: cli.state_dir,
            run_dir: cli.run_dir,
            sys_net,
        })),
    }
}
