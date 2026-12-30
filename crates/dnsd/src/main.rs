//! `ruddi-dnsd` entry point.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context as _, Result};
use clap::Parser;
use ruddi_common::config::{self, Config};
use ruddi_common::{fsutil, paths};
use ruddi_dnsd::control::{self, Access, HealthSource};
use ruddi_dnsd::diagfile::{self, DiagFile};
use ruddi_dnsd::engine::{self, Engine};
use ruddi_dnsd::server::{self, Server, Sockets};
use ruddi_dnsd::tls::{self, TlsLoader};
use ruddi_dnsd::{clientid, dhcpnames, snapshot};
use ruddi_history::Recorder;
use ruddi_listc::Blocklist;
use ruddi_sandbox::Sandbox;
use tokio::signal::unix::{SignalKind, signal};

/// How often the list file is checked for a new version.
const LISTS_POLL: Duration = Duration::from_secs(5);
/// How often the interface addresses are read again (own name answers).
const ADDRESSES_POLL: Duration = Duration::from_secs(30);
/// How often diagnostics are checked.
const DIAG_POLL: Duration = Duration::from_secs(30);
/// How often counters are logged.
const STATS_INTERVAL: Duration = Duration::from_secs(3600);

#[derive(Debug, Parser)]
#[command(name = "ruddi-dnsd", version, about = "RuDDI OS DNS daemon")]
struct Cli {
    /// Config file with the [system] and [dns] sections.
    #[arg(long, default_value = paths::DNSD_CONFIG)]
    config: PathBuf,
    /// Compiled list file (from `ruddi-listc`). A missing file means no lists.
    #[arg(long, default_value_t = default_lists())]
    lists: String,
    /// CA certificates (PEM) trusted for DNS over TLS upstreams. Read only
    /// when an encrypted upstream is configured.
    #[arg(long, default_value = tls::DEFAULT_CA_FILE)]
    ca_file: PathBuf,
    /// Status socket of `ruddi-dhcpd`, for the names of DHCP devices.
    #[arg(long, default_value = paths::DHCPD_SOCKET)]
    dhcpd_socket: PathBuf,
    /// Worker threads (0: one per CPU, at most 4).
    #[arg(long, default_value_t = 0)]
    threads: usize,
    /// Control socket, bound here when the service manager passes none.
    #[arg(long, default_value = paths::DNSD_SOCKET)]
    control: PathBuf,
    /// Query history database.
    #[arg(long, default_value_t = default_history())]
    history: String,
    /// Cache snapshot, written on a clean stop.
    #[arg(long, default_value_t = default_snapshot())]
    snapshot: String,
    /// Diagnostics file read by ruddi-sysd.
    #[arg(long, default_value = diagfile::DEFAULT_PATH)]
    diag: PathBuf,
    /// Check the config file and exit.
    #[arg(long)]
    check: bool,
}

fn default_history() -> String {
    Path::new(paths::DATA_DIR)
        .join(paths::HISTORY_SUBDIR)
        .join(paths::HISTORY_FILE)
        .display()
        .to_string()
}

fn default_snapshot() -> String {
    Path::new(paths::DATA_DIR)
        .join(paths::STATE_SUBDIR)
        .join(paths::DNSD_STATE_SUBDIR)
        .join(paths::CACHE_SNAPSHOT_FILE)
        .display()
        .to_string()
}

fn default_lists() -> String {
    Path::new(paths::DATA_DIR)
        .join(paths::LISTS_SUBDIR)
        .join(paths::LISTS_FILE)
        .display()
        .to_string()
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
    let cli = Cli::parse();
    match run(cli, fds) {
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

fn load_config(path: &Path) -> Result<Config> {
    let bytes = fsutil::read_limited(path, config::MAX_CONFIG_BYTES)
        .with_context(|| format!("reading {}", path.display()))?;
    let text = String::from_utf8(bytes).context("config is not UTF-8")?;
    let parsed = config::parse(&text).with_context(|| format!("in {}", path.display()))?;
    Ok(parsed.config)
}

/// Identity of the list file, to notice when a new one is renamed in.
type FileId = Option<(u64, u64, i64, i64)>;

fn file_id(path: &Path) -> FileId {
    let m = std::fs::metadata(path).ok()?;
    Some((m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}

/// Opens the list file. A missing file is normal (no lists yet); a broken
/// one keeps whatever was loaded before.
fn load_lists(engine: &Engine, path: &Path) {
    match Blocklist::open(path, true) {
        Ok(b) => {
            let n = b.lists().len();
            engine.set_blocklist(Some(b));
            tracing::info!(file = %path.display(), lists = n, "lists loaded");
        }
        Err(_) if !path.exists() => {
            engine.set_blocklist(None);
            tracing::info!(file = %path.display(), "no list file; filtering by list is off");
        }
        Err(e) => tracing::warn!(file = %path.display(), error = %e, "list file not loaded"),
    }
}

fn run(cli: Cli, fds: std::io::Result<Vec<std::os::fd::OwnedFd>>) -> Result<()> {
    let config = load_config(&cli.config)?;
    if cli.check {
        println!("{}: ok", cli.config.display());
        return Ok(());
    }
    let fds = fds.context("sockets from the service manager")?;
    // The control socket (AF_UNIX) comes from its own socket unit; the
    // rest are DNS sockets.
    let (control_fds, fds): (Vec<_>, Vec<_>) = fds.into_iter().partition(|fd| {
        socket2::SockRef::from(fd)
            .domain()
            .is_ok_and(|d| d == socket2::Domain::UNIX)
    });
    let activated = !fds.is_empty();
    let sockets = if fds.is_empty() {
        Sockets::bind(&config.dns.listen).context("binding the DNS port")?
    } else {
        tracing::info!(count = fds.len(), "using sockets from the service manager");
        Sockets::from_fds(fds)?
    };
    let control = control_listener(control_fds.into_iter().next(), &cli.control);
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    limit(&cli);

    let threads = if cli.threads == 0 {
        cpus.min(4)
    } else {
        cli.threads
    };
    let rt = if threads <= 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .enable_all()
            .build()?
    };
    rt.block_on(serve(cli, config, sockets, activated, control))
}

/// Everything is open that needs a right of its own; what the daemon does
/// from here on is all it can do (`docs/sandbox.md`).
fn limit(cli: &Cli) {
    // Port 53 is bound. New listen addresses mean a restart, see below.
    if let Err(e) = ruddi_sandbox::drop_capabilities() {
        tracing::warn!(error = %e, "capabilities not dropped");
    }
    Sandbox::new()
        .read_replaced(&cli.config)
        .read_replaced(Path::new(&cli.lists))
        .read(&cli.ca_file)
        // Own addresses, the ARP table, and who asks on the control socket.
        .read("/proc")
        .read("/etc/passwd")
        // SQLite's random numbers.
        .read("/dev/urandom")
        .write_beside(Path::new(&cli.history))
        .write_beside(Path::new(&cli.snapshot))
        .write_beside(&cli.diag)
        // Upstreams over TCP and TLS.
        .connect_tcp()
        .enter();
}

/// The device's own addresses (for its name) and networks (for the ACL).
fn set_own(engine: &Engine, nets: &[(std::net::IpAddr, u8)]) {
    engine.set_own_addresses(nets.iter().map(|(a, _)| *a).collect());
    engine.set_own_networks(nets);
}

/// The control listener: from the service manager, or bound here.
fn control_listener(
    fd: Option<std::os::fd::OwnedFd>,
    path: &Path,
) -> Option<std::os::unix::net::UnixListener> {
    let listener = match fd {
        Some(fd) => std::os::unix::net::UnixListener::from(fd),
        None => {
            // Only a stale socket file of our own is replaced.
            if std::fs::symlink_metadata(path)
                .is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()))
            {
                let _ = std::fs::remove_file(path);
            }
            match std::os::unix::net::UnixListener::bind(path) {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(socket = %path.display(), error = %e, "no control socket");
                    return None;
                }
            }
        }
    };
    listener.set_nonblocking(true).ok()?;
    Some(listener)
}

fn load_snapshot(engine: &Engine, path: &Path) {
    let bytes =
        match fsutil::read_limited(path, u64::try_from(snapshot::MAX_BYTES).unwrap_or(u64::MAX)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(file = %path.display(), error = %e, "cache snapshot not read");
                return;
            }
        };
    match snapshot::decode(&bytes) {
        Ok(l) => {
            let n = engine.cache_restore(l);
            tracing::info!(entries = n, "cache restored from the snapshot");
        }
        Err(e) => tracing::warn!(file = %path.display(), error = e, "cache snapshot ignored"),
    }
}

fn save_snapshot(engine: &Engine, path: &Path) {
    let entries = engine.cache_saved();
    let bytes = snapshot::encode(&entries, ruddi_common::unix_now());
    match fsutil::write_atomic(path, &bytes, 0o600) {
        Ok(()) => tracing::info!(entries = entries.len(), "cache snapshot saved"),
        Err(e) => tracing::warn!(file = %path.display(), error = %e, "cache snapshot not saved"),
    }
}

async fn serve(
    cli: Cli,
    config: Config,
    sockets: Sockets,
    activated: bool,
    control: Option<std::os::unix::net::UnixListener>,
) -> Result<()> {
    let tls = TlsLoader::new(&cli.ca_file, tls::system_clock_synced());
    let engine = Arc::new(Engine::with_tls(&config, tls));
    set_own(&engine, &server::own_networks());
    let lists_path = PathBuf::from(&cli.lists);
    let mut lists_id = file_id(&lists_path);
    {
        let (e, p) = (Arc::clone(&engine), lists_path.clone());
        tokio::task::spawn_blocking(move || load_lists(&e, &p)).await?;
    }
    if engine.settings().forwarder.upstreams.is_empty() {
        tracing::warn!(
            "dns.upstreams is empty; only local names are answered, others get SERVFAIL"
        );
    }

    let snapshot_path = PathBuf::from(&cli.snapshot);
    if engine.settings().snapshot {
        let (e, p) = (Arc::clone(&engine), snapshot_path.clone());
        tokio::task::spawn_blocking(move || load_snapshot(&e, &p)).await?;
    }
    let recorder = Arc::new(Recorder::start(
        Path::new(&cli.history),
        &config.dns.history,
        engine::profile(&config),
    ));
    engine.set_recorder(Some(Arc::clone(&recorder)));
    tokio::spawn(clientid::follow(Arc::clone(&engine)));
    let (prefetch_tx, prefetch_rx) = tokio::sync::mpsc::channel(engine::PREFETCH_QUEUE);
    engine.set_prefetch(Some(prefetch_tx));
    tokio::spawn(Arc::clone(&engine).run_prefetch(prefetch_rx));

    let lists_dir = lists_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let health: HealthSource = {
        let dir = lists_dir.clone();
        Arc::new(move || ruddi_listc::update::read_health(&dir))
    };
    match control.and_then(|l| tokio::net::UnixListener::from_std(l).ok()) {
        Some(l) => {
            tokio::spawn(control::serve(
                l,
                Arc::clone(&engine),
                Access::system(),
                Arc::clone(&health),
            ));
        }
        None => tracing::warn!("control socket unavailable; pause and status are off"),
    }
    let mut diag = DiagFile::new(cli.diag.clone());

    let server = Server::new(Arc::clone(&engine));
    server.spawn(sockets)?;
    let e = Arc::clone(&engine);
    tokio::spawn(async move { dhcpnames::follow(e, &cli.dhcpd_socket).await });
    let _ = ruddi_sys::notify::notify("READY=1");
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "serving");

    let mut hup = signal(SignalKind::hangup())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let watchdog = ruddi_sys::notify::watchdog_timeout().map(|t| t / 2);
    // First ticks one period from now, not straight away.
    let every = |d: Duration| tokio::time::interval_at(tokio::time::Instant::now() + d, d);
    let mut watchdog_tick = every(watchdog.unwrap_or(Duration::from_secs(3600)));
    let mut lists_tick = every(LISTS_POLL);
    let mut addr_tick = every(ADDRESSES_POLL);
    let mut stats_tick = every(STATS_INTERVAL);
    // The first diagnostics soon after start, then every 30 s.
    let mut diag_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(5),
        DIAG_POLL,
    );
    for t in [
        &mut watchdog_tick,
        &mut lists_tick,
        &mut addr_tick,
        &mut stats_tick,
        &mut diag_tick,
    ] {
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    }

    loop {
        tokio::select! {
            _ = hup.recv() => {
                let _ = ruddi_sys::notify::notify("RELOADING=1");
                match load_config(&cli.config) {
                    Ok(c) if !activated && c.dns.listen != engine.settings().dns.listen => {
                        // Sockets are bound once, with the capability to
                        // use port 53; the service manager restarts us.
                        tracing::warn!("listen addresses changed; restarting");
                        let _ = ruddi_sys::notify::notify("STOPPING=1");
                        anyhow::bail!("restart to listen on new addresses");
                    }
                    Ok(c) => {
                        engine.reload_config(&c);
                        recorder.configure(&c.dns.history, engine::profile(&c));
                        tracing::info!("config reloaded");
                    }
                    Err(e) => tracing::error!("config not reloaded, keeping the old one: {e:#}"),
                }
                lists_id = file_id(&lists_path);
                let (e, p) = (Arc::clone(&engine), lists_path.clone());
                tokio::task::spawn_blocking(move || load_lists(&e, &p)).await?;
                let _ = ruddi_sys::notify::notify("READY=1");
            }
            _ = lists_tick.tick() => {
                if engine.drop_damaged_lists() {
                    tracing::error!(
                        file = %lists_path.display(),
                        "list file is damaged; filtering by list is off until it is rebuilt"
                    );
                }
                let id = file_id(&lists_path);
                if id != lists_id {
                    lists_id = id;
                    let (e, p) = (Arc::clone(&engine), lists_path.clone());
                    tokio::task::spawn_blocking(move || load_lists(&e, &p)).await?;
                }
            }
            _ = addr_tick.tick() => {
                let nets = tokio::task::spawn_blocking(server::own_networks).await?;
                set_own(&engine, &nets);
            }
            _ = stats_tick.tick() => {
                tracing::info!(
                    "{} cache_entries={} udp_dropped={} tcp_refused={}",
                    engine.stats.summary(),
                    engine.cache_len(),
                    server.stats.udp_dropped.load(Ordering::Relaxed),
                    server.stats.tcp_refused.load(Ordering::Relaxed),
                );
            }
            _ = diag_tick.tick() => {
                let h = Arc::clone(&health);
                let lh = tokio::task::spawn_blocking(move || h()).await?;
                diag.update(&engine.diagnostics(&lh), ruddi_common::unix_now());
            }
            _ = watchdog_tick.tick(), if watchdog.is_some() => {
                engine.self_check();
                let _ = ruddi_sys::notify::notify("WATCHDOG=1");
            }
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }
    let _ = ruddi_sys::notify::notify("STOPPING=1");
    tracing::info!("{}", engine.stats.summary());
    engine.set_prefetch(None);
    engine.set_recorder(None);
    let save = engine.settings().snapshot;
    let e = Arc::clone(&engine);
    tokio::task::spawn_blocking(move || {
        if save {
            save_snapshot(&e, &snapshot_path);
        }
        recorder.shutdown();
    })
    .await?;
    Ok(())
}
