//! `ruddi-apid` entry point.

use std::net::{SocketAddr, TcpListener};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use clap::Parser;
use ruddi_apid::diag::DiagFile;
use ruddi_apid::server::{self, Limits};
use ruddi_apid::state::{App, Paths};
use ruddi_apid::{cli, provision, tls};
use ruddi_common::paths;
use ruddi_sandbox::Sandbox;
use tokio::signal::unix::{SignalKind, signal};

const DIAG_POLL: Duration = Duration::from_secs(30);
/// How often the last use of API tokens goes to the card.
const TOKENS_POLL: Duration = Duration::from_secs(3600);
/// One browser needs one connection with HTTP/2, a few without.
const LIMITS: Limits = Limits {
    total: 128,
    per_client: 24,
};
const HTTP_PORT: u16 = 80;

#[derive(Debug, Parser)]
#[command(
    name = "ruddi-apid",
    version,
    about = "RuDDI OS API and web UI",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Accounts, API tokens and the device certificate.
    #[arg(long, global = true, default_value_os_t = data(paths::API_SUBDIR))]
    dir: PathBuf,
    /// The web UI files.
    #[arg(long, default_value = paths::UI_DIR)]
    ui: PathBuf,
    /// Query history database.
    #[arg(long, default_value_os_t = data(paths::HISTORY_SUBDIR).join(paths::HISTORY_FILE))]
    history: PathBuf,
    /// Control socket of ruddi-sysd.
    #[arg(long, default_value = paths::SYSD_SOCKET)]
    sysd: PathBuf,
    /// Control socket of ruddi-dnsd.
    #[arg(long, default_value = paths::DNSD_SOCKET)]
    dnsd: PathBuf,
    /// Control socket of ruddi-dhcpd.
    #[arg(long, default_value = paths::DHCPD_SOCKET)]
    dhcpd: PathBuf,
    /// The image this runs on.
    #[arg(long, default_value = "/etc/os-release")]
    os_release: PathBuf,
    /// Diagnostics file read by ruddi-sysd.
    #[arg(long, default_value = ruddi_apid::diag::DEFAULT_PATH)]
    diag: PathBuf,
    /// Addresses for HTTPS when the service manager passes no sockets.
    #[arg(long, default_value = "[::]:443")]
    https: Vec<SocketAddr>,
    /// The same for the redirect to HTTPS and the health check.
    #[arg(long, default_value = "[::]:80")]
    http: Vec<SocketAddr>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Clone, clap::Subcommand)]
enum Command {
    /// Accounts, from the device's console.
    #[command(subcommand)]
    Account(cli::Account),
}

fn data(name: &str) -> PathBuf {
    Path::new(paths::DATA_DIR).join(name)
}

fn main() -> std::process::ExitCode {
    use std::io::IsTerminal;
    // Sockets from the service manager must be claimed before anything
    // else opens a descriptor.
    let fds = ruddi_sys::listen_fds();
    tracing_subscriber::fmt()
        .without_time() // journald adds timestamps
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_max_level(log_level())
        .init();
    let mut cli = Cli::parse();
    let done = match cli.command.take() {
        Some(Command::Account(command)) => cli::run(&cli.dir, command),
        None => run(&cli, fds),
    };
    match done {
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

/// Listening sockets, for HTTPS and for plain HTTP.
fn sockets(cli: &Cli, fds: Vec<OwnedFd>) -> Result<(Vec<TcpListener>, Vec<TcpListener>)> {
    if fds.is_empty() {
        let bind = |all: &[SocketAddr]| {
            all.iter()
                .map(|a| TcpListener::bind(a).with_context(|| format!("binding {a}")))
                .collect::<Result<Vec<_>>>()
        };
        return Ok((bind(&cli.https)?, bind(&cli.http)?));
    }
    let (mut https, mut http) = (Vec::new(), Vec::new());
    for listener in fds.into_iter().map(TcpListener::from) {
        let port = listener.local_addr().context("a passed socket")?.port();
        if port == HTTP_PORT {
            http.push(listener);
        } else {
            https.push(listener);
        }
    }
    Ok((https, http))
}

fn listen(all: Vec<TcpListener>) -> std::io::Result<Vec<tokio::net::TcpListener>> {
    all.into_iter()
        .map(|l| {
            l.set_nonblocking(true)?;
            tokio::net::TcpListener::from_std(l)
        })
        .collect()
}

/// SQLite's page cache per reader: enough for the dashboards, small on the
/// boards with 512 MB or less.
fn history_cache_kib() -> u32 {
    let info = rustix::system::sysinfo();
    #[allow(clippy::useless_conversion)] // 32 bits wide on 32-bit boards
    let bytes = u64::from(info.totalram) * u64::from(info.mem_unit.max(1));
    if bytes > 700 * 1024 * 1024 {
        4096
    } else {
        1024
    }
}

/// The listeners are open; what the daemon does from here on is all it can
/// do (`docs/sandbox.md`). It opens no connection to anywhere: the other
/// daemons answer on sockets in the file system.
fn limit(cli: &Cli) {
    if let Err(e) = ruddi_sandbox::drop_capabilities() {
        tracing::warn!(error = %e, "capabilities not dropped");
    }
    Sandbox::new()
        .read(&cli.ui)
        // Time zones and vendor names.
        .read("/usr/share")
        .read(&cli.os_release)
        .read_replaced(&cli.history)
        // Network links and addresses, the ARP table, the load.
        .read("/proc")
        .read("/sys/class/net")
        .read("/sys/devices")
        .read("/etc/passwd")
        // SQLite's random numbers.
        .read("/dev/urandom")
        .write(&cli.dir)
        .write_beside(&cli.diag)
        .enter();
}

fn run(cli: &Cli, fds: std::io::Result<Vec<OwnedFd>>) -> Result<()> {
    let fds = fds.context("sockets from the service manager")?;
    let (https, http) = sockets(cli, fds)?;
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    limit(cli);
    let rt = if cpus <= 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
    };
    let done = rt.block_on(serve(cli, https, http));
    // Do not wait for somebody's long search in the history.
    rt.shutdown_timeout(Duration::from_millis(500));
    done
}

/// Names and addresses for the device certificate.
async fn identity(app: &App) -> (Vec<String>, Vec<std::net::IpAddr>) {
    let host = ruddi_apid::api::setup::hostname();
    let domain = match app.config.get().await {
        Ok(c) => c.config.dns.local_domain(),
        Err(_) => "home.arpa".into(),
    };
    let names = vec![host.clone(), format!("{host}.{domain}")];
    let addrs = ruddi_sys::net::local_addresses().unwrap_or_default();
    (names, addrs)
}

async fn serve(cli: &Cli, https: Vec<TcpListener>, http: Vec<TcpListener>) -> Result<()> {
    let app = App::open(
        &Paths {
            api_dir: cli.dir.clone(),
            history_file: cli.history.clone(),
            ui_dir: cli.ui.clone(),
            sysd_socket: cli.sysd.clone(),
            dnsd_socket: cli.dnsd.clone(),
            dhcpd_socket: cli.dhcpd.clone(),
            os_release: cli.os_release.clone(),
            zoneinfo: "/usr/share/zoneinfo".into(),
            vendors: ruddi_common::oui::OUI_FILE.into(),
            neighbours: ruddi_common::neigh::table,
        },
        history_cache_kib(),
    )
    .context("starting")?;
    let app = Arc::new(app);
    let (names, addrs) = identity(&app).await;
    let dir = cli.dir.clone();
    let tls = tokio::task::spawn_blocking(move || tls::load_or_create(&dir, &names, &addrs))
        .await?
        .context("the device certificate")?;
    tokio::spawn(provision::at_start(Arc::clone(&app), cli.dir.clone()));

    let (stop, stopped) = tokio::sync::watch::channel(false);
    let (https, http) = (listen(https)?, listen(http)?);
    let mut running = tokio::spawn(server::serve(
        Arc::clone(&app),
        tls,
        https,
        http,
        LIMITS,
        stopped,
    ));
    let _ = ruddi_sys::notify::notify("READY=1");
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "serving");

    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let watchdog = ruddi_sys::notify::watchdog_timeout().map(|t| t / 2);
    let every = |d: Duration| tokio::time::interval_at(tokio::time::Instant::now() + d, d);
    let mut watchdog_tick = every(watchdog.unwrap_or(TOKENS_POLL));
    let mut tokens_tick = every(TOKENS_POLL);
    let mut diag_tick = tokio::time::interval(DIAG_POLL);
    let mut diag = DiagFile::new(cli.diag.clone());
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = &mut running => anyhow::bail!("the server stopped by itself"),
            _ = watchdog_tick.tick() => {
                if watchdog.is_some() {
                    let _ = ruddi_sys::notify::notify("WATCHDOG=1");
                }
            }
            _ = tokens_tick.tick() => {
                let app = Arc::clone(&app);
                tokio::task::spawn_blocking(move || app.accounts.store_last_used()).await?;
            }
            _ = diag_tick.tick() => diag.update(&app),
        }
    }
    let _ = ruddi_sys::notify::notify("STOPPING=1");
    let _ = stop.send(true);
    let _ = running.await;
    tokio::task::spawn_blocking(move || app.accounts.store_last_used()).await?;
    tracing::info!("stopped");
    Ok(())
}
