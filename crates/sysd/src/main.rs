//! `ruddi-sysd` entry point.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use ruddi_common::{config, passwd, paths};
use ruddi_sysd::bootsel::Bootsel;
use ruddi_sysd::clock::{self, Restored};
use ruddi_sysd::collect::SysRoot;
use ruddi_sysd::network::{self, Actions};
use ruddi_sysd::state::{NETWORKD_DIR, Paths, Settings, State, Tools};
use ruddi_sysd::update::{self, Policy};
use ruddi_sysd::{indicator, kmsg, provision, server};
use tokio::net::UnixListener;

/// How often readings are sampled and diagnostics evaluated.
const SAMPLE_INTERVAL: Duration = Duration::from_secs(30);
/// How often the clock is saved to /data (plan 4.4: hourly).
const SAVE_TIME_INTERVAL: Duration = Duration::from_secs(3600);
/// How often the other services are looked at.
const SERVICES_INTERVAL: Duration = Duration::from_secs(60);
/// How often the undo timer for network changes is checked.
const NETWORK_TICK: Duration = Duration::from_secs(1);
/// How often the address on the console is compared with the real one.
const CONSOLE_INTERVAL: Duration = Duration::from_secs(5);
const TIME_CLIENTS_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Parser)]
#[command(name = "ruddi-sysd", version, about = "RuDDI OS system daemon")]
struct Cli {
    /// Persistent data partition.
    #[arg(long, default_value = paths::DATA_DIR, global = true)]
    data_dir: PathBuf,
    /// Command socket, used when not socket-activated.
    #[arg(long, default_value = paths::SYSD_SOCKET, global = true)]
    socket: PathBuf,
    /// Image build time marker (its modification time is the clock floor).
    #[arg(long, default_value = paths::CLOCK_EPOCH_FILE, global = true)]
    clock_epoch_file: PathBuf,
    /// Root for /proc, /sys and /etc lookups (for tests).
    #[arg(long, default_value = "/", global = true, hide = true)]
    sysroot: PathBuf,
    /// Runtime systemd-networkd directory.
    #[arg(long, default_value = NETWORKD_DIR, global = true, hide = true)]
    networkd_dir: PathBuf,
    /// Settings file written for ruddi-dnsd.
    #[arg(long, default_value = paths::DNSD_CONFIG, global = true, hide = true)]
    dnsd_config: PathBuf,
    /// Settings file written for ruddi-dhcpd while DHCP is on.
    #[arg(long, default_value = paths::DHCPD_CONFIG, global = true, hide = true)]
    dhcpd_config: PathBuf,
    /// Log commands and host name changes instead of doing them (development).
    #[arg(long, global = true, hide = true)]
    no_system_changes: bool,
    /// Directory with stand-ins for rauc, systemctl and the other helpers
    /// (for tests).
    #[arg(long, global = true, hide = true)]
    tools_dir: Option<PathBuf>,
    /// A plain directory instead of the boot selection partition (for tests).
    #[arg(long, global = true, hide = true)]
    bootsel_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run the daemon (default).
    Serve {
        /// Reboot command; pass an empty string to disable rebooting.
        #[arg(long, default_value = "/usr/bin/systemctl reboot")]
        reboot_command: String,
        /// Shorter times and other addresses for the health check of a new
        /// release: `poll_ms,stable_ms,deadline_secs,dns,http` (for tests).
        #[arg(long, hide = true)]
        test_policy: Option<String>,
    },
    /// Early boot, after /data is mounted: repair a damaged /data, do a
    /// factory reset that was asked for, take over provision.toml, show the
    /// setup code.
    Provision,
    /// Listen for routers that announce other DNS servers over IPv6.
    WatchRa {
        /// Diagnostics file for ruddi-sysd.
        #[arg(long, default_value = "/run/ruddi-ra-watch/diag.json")]
        file: PathBuf,
    },
    /// Early boot: move the clock forward to the saved or build time.
    RestoreTime,
    /// Early boot, before systemd-networkd: undo an unconfirmed network
    /// change, set the host name and write the network, Wi-Fi, SSH and DNS
    /// files.
    PrepareNetwork,
    /// Save the current time to /data now.
    SaveTime,
    /// Validate a config file and print any problems.
    CheckConfig { file: PathBuf },
}

fn main() -> std::process::ExitCode {
    use std::io::IsTerminal;
    tracing_subscriber::fmt()
        .without_time() // journald adds timestamps
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let paths = Paths {
        data_dir: cli.data_dir,
        socket: cli.socket,
        clock_epoch_file: cli.clock_epoch_file,
        networkd_dir: cli.networkd_dir,
        dnsd_config: cli.dnsd_config,
        dhcpd_config: cli.dhcpd_config,
        ..Paths::default()
    };
    let actions = if cli.no_system_changes {
        Actions::LogOnly
    } else {
        Actions::System
    };
    let tools = cli
        .tools_dir
        .as_deref()
        .map_or_else(Tools::default, Tools::in_dir);
    let run_dir = PathBuf::from(paths::RUN_DIR);
    let bootsel = cli.bootsel_dir.map_or(
        Bootsel::Partition {
            run_dir: run_dir.clone(),
        },
        Bootsel::Dir,
    );
    let floor = clock::clock_floor(&paths.clock_epoch_file);
    match cli.command.unwrap_or(Cmd::Serve {
        reboot_command: "/usr/bin/systemctl reboot".into(),
        test_policy: None,
    }) {
        Cmd::Provision => {
            provision::run(&provision::Env {
                data_is_partition: paths.data_dir == Path::new(paths::DATA_DIR),
                paths,
                root: SysRoot::new(&cli.sysroot),
                tools,
                bootsel,
                run_dir,
            });
            Ok(())
        }
        Cmd::WatchRa { file } => {
            // It reads packets from the network and needs next to nothing.
            ruddi_sandbox::Sandbox::new()
                .read("/proc")
                .write_beside(&file)
                .enter();
            ruddi_sysd::ra::run(&file).context("listening for router advertisements")
        }
        Cmd::RestoreTime => {
            // Boot must go on whatever happens here, so only log failures.
            match clock::restore(&paths.last_time(), floor) {
                Ok(Restored::Unchanged { now }) => tracing::info!(now, "clock already sane"),
                Ok(Restored::SetTo { from, to, saved }) => {
                    tracing::info!(from, to, saved, "clock moved forward");
                }
                Err(e) => tracing::warn!(error = %e, "could not restore the clock"),
            }
            Ok(())
        }
        Cmd::PrepareNetwork => {
            // Boot must go on whatever happens here, so only log failures.
            prepare_network(&paths, &SysRoot::new(&cli.sysroot), &actions);
            Ok(())
        }
        Cmd::SaveTime => {
            match clock::save(&paths.last_time(), floor).context("saving time")? {
                Some(t) => tracing::info!(unix = t, "time saved"),
                None => tracing::warn!("clock is before the build time; not saved"),
            }
            Ok(())
        }
        Cmd::CheckConfig { file } => {
            let bytes = ruddi_common::fsutil::read_limited(&file, config::MAX_CONFIG_BYTES)
                .with_context(|| format!("reading {}", file.display()))?;
            let text = String::from_utf8(bytes).context("config is not UTF-8")?;
            config::parse(&text).map_err(anyhow::Error::from)?;
            println!("{}: ok", file.display());
            Ok(())
        }
        Cmd::Serve {
            reboot_command,
            test_policy,
        } => {
            let sysroot = SysRoot::new(&cli.sysroot);
            let update_policy = match test_policy.as_deref() {
                None => Policy::default(),
                Some(t) => parse_policy(t).context("bad --test-policy")?,
            };
            let settings = Settings {
                tools,
                update_policy,
                bootsel,
                admin_uids: admin_uids(&sysroot),
                reboot_command: reboot_command
                    .split_whitespace()
                    .map(String::from)
                    .collect(),
                sysroot,
                paths,
                actions,
            };
            serve(settings, floor)
        }
    }
}

fn parse_policy(text: &str) -> Option<Policy> {
    let mut f = text.split(',');
    let mut millis = || Some(Duration::from_millis(f.next()?.parse().ok()?));
    let (poll, stable) = (millis()?, millis()?);
    Some(Policy {
        tick: Policy::default().tick,
        poll,
        stable,
        deadline_secs: f.next()?.parse().ok()?,
        dns: f.next()?.parse().ok()?,
        http: f.next()?.parse().ok()?,
        need_synced_clock: false,
    })
}

/// Runs once per boot before the network starts. A change that was still
/// waiting for confirmation is undone: the device restarted, so nobody
/// confirmed it.
fn prepare_network(paths: &Paths, root: &SysRoot, actions: &Actions) {
    let store = config::Store::new(&paths.config_dir());
    let mut loaded = store.load();
    for problem in &loaded.problems {
        tracing::warn!(source = ?loaded.source, "{problem}");
    }
    let net = paths.net();
    match network::read_rollback(&net) {
        Ok(None) => {}
        Ok(Some(point)) => {
            let boot_id = root
                .read("/proc/sys/kernel/random/boot_id")
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            if point.boot_id == boot_id && point.deadline_unix > ruddi_common::unix_now() {
                tracing::info!("network change still waiting for confirmation in this boot");
            } else {
                match network::revert_config(
                    &store,
                    &mut loaded,
                    &net,
                    &point,
                    ruddi_common::unix_now(),
                ) {
                    Ok(generation) => tracing::warn!(
                        generation,
                        "unconfirmed network change undone after a restart"
                    ),
                    Err(e) => tracing::error!(error = %e, "could not undo the network change"),
                }
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "unreadable network rollback file; keeping the current settings");
            let _ = network::confirm(&net);
        }
    }
    let cfg = &loaded.parsed.config;
    actions.set_hostname(&cfg.system.hostname);
    let changes = network::write_files(cfg, &net);
    tracing::info!(?changes, "network settings prepared");
    // ruddi-dnsd starts after this unit and reads its file at start.
    if let Err(e) = ruddi_sysd::dns::write_file(
        &loaded.parsed.doc,
        cfg,
        &paths.dnsd_config,
        ruddi_sysd::dns::dns_gid(root),
    ) {
        tracing::error!(error = %e, "could not write the DNS settings");
    }
    // The same for ruddi-dhcpd, which starts only if the file is there.
    if let Err(e) = ruddi_sysd::dhcp::write_file(
        &loaded.parsed.doc,
        cfg,
        &paths.dhcpd_config,
        ruddi_sysd::dhcp::dhcp_gid(root),
    ) {
        tracing::error!(error = %e, "could not write the DHCP settings");
    }
    // The time daemon also starts later, but takes the image's defaults
    // when there is no file.
    if let Err(e) =
        ruddi_sysd::ntp::write_file(cfg, &ruddi_sysd::ntp::local_networks(), &paths.data_dir)
    {
        tracing::error!(error = %e, "could not write the time settings");
    }
}

/// Keeps the address above the login prompt right.
async fn console(state: Arc<State>) {
    let mut tick = tokio::time::interval(CONSOLE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shown = None;
    loop {
        tick.tick().await;
        let Ok(addresses) = ruddi_sys::net::local_addresses() else {
            continue;
        };
        let address = ruddi_sysd::setup::shown_address(&addresses);
        if shown == Some(address) {
            continue;
        }
        shown = Some(address);
        let st = state.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || st.show_on_console(address)).await {
            tracing::warn!(error = %e, "could not update the console");
        }
    }
}

/// Lets the device's own networks ask for the time as they come and go
/// (`dns.allow_local_networks`); the time daemon reads its list only at its
/// start.
async fn time_clients(state: Arc<State>) {
    let mut tick = tokio::time::interval(TIME_CLIENTS_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut known = None;
    loop {
        tick.tick().await;
        let Ok(local) = tokio::task::spawn_blocking(ruddi_sysd::ntp::local_networks).await else {
            continue;
        };
        if known.as_ref() == Some(&local) {
            continue;
        }
        let st = state.clone();
        let nets = local.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || st.refresh_time_settings(&nets)).await {
            tracing::warn!(error = %e, "could not update the time settings");
            continue;
        }
        known = Some(local);
    }
}

/// Puts new network settings to use, and undoes a change that was not
/// confirmed in time.
async fn network_guard(state: Arc<State>) {
    let mut tick = tokio::time::interval(NETWORK_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if !state.network_due() {
            continue;
        }
        let st = state.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || st.network_tick()).await {
            tracing::warn!(error = %e, "network check failed");
        }
    }
}

/// Looks at the other services once a minute.
async fn services_watch(state: Arc<State>) {
    let mut tick = tokio::time::interval(SERVICES_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let st = state.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || st.look_at_services()).await {
            tracing::warn!(error = %e, "service check failed");
        }
    }
}

/// Root, plus the API daemon user if it exists on this image.
fn admin_uids(root: &SysRoot) -> Vec<u32> {
    let mut uids = vec![0];
    if let Some(uid) = root
        .read("/etc/passwd")
        .and_then(|p| passwd::uid_of(&p, paths::users::API))
    {
        uids.push(uid);
    }
    uids
}

fn serve(settings: Settings, floor: u64) -> Result<()> {
    // Take inherited sockets before anything else opens a file descriptor.
    let inherited = ruddi_sys::listen_fds().context("reading LISTEN_FDS")?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting runtime")?;
    rt.block_on(async move {
        let listener = match inherited.into_iter().next() {
            Some(fd) => {
                let std_listener = std::os::unix::net::UnixListener::from(fd);
                std_listener.set_nonblocking(true)?;
                tracing::info!("using socket from the service manager");
                UnixListener::from_std(std_listener)?
            }
            None => bind_socket(&settings.paths.socket, &settings.sysroot)?,
        };
        let kmsg_path = settings.paths.kmsg.clone();
        let state = State::open(settings, floor).context("opening state")?;
        state.resume_network_guard();
        state.apply_system_settings();
        kmsg::spawn(&kmsg_path, state.storage_counter());
        state.sample();

        tokio::spawn(sampler(state.clone()));
        tokio::spawn(time_saver(state.clone()));
        tokio::spawn(network_guard(state.clone()));
        tokio::spawn(console(state.clone()));
        tokio::spawn(time_clients(state.clone()));
        tokio::spawn(services_watch(state.clone()));
        if let Some(timeout) = ruddi_sys::notify::watchdog_timeout() {
            tokio::spawn(watchdog(state.clone(), timeout));
        }
        let _ = ruddi_sys::notify::notify("READY=1\nSTATUS=serving");
        tracing::info!(version = ruddi_common::VERSION, "ruddi-sysd ready");
        update::spawn(state.clone());
        indicator::spawn(state.clone());

        tokio::select! {
            () = server::serve(listener, state.clone()) => {}
            () = shutdown_signal() => {}
        }
        let _ = ruddi_sys::notify::notify("STOPPING=1");
        match tokio::task::spawn_blocking(move || state.save_time()).await {
            Ok(Ok(Some(t))) => tracing::info!(unix = t, "time saved at shutdown"),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "could not save time at shutdown"),
            Err(e) => tracing::warn!(error = %e, "save task failed"),
        }
        Ok(())
    })
}

/// Binds the socket ourselves (development, or without socket activation):
/// mode 0660, group `ruddi-sysd` when that group exists.
fn bind_socket(path: &Path, root: &SysRoot) -> Result<UnixListener> {
    use std::os::unix::fs::FileTypeExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            std::fs::remove_file(path)?;
        } else {
            anyhow::bail!("{} exists and is not a socket", path.display());
        }
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    let group = root.read("/etc/group");
    if let Some(gid) = group.and_then(|g| passwd::gid_of(&g, paths::users::SYSD_CLIENTS_GROUP))
        && let Err(e) = std::os::unix::fs::chown(path, None, Some(gid))
    {
        tracing::warn!(error = %e, "could not set socket group");
    }
    tracing::info!(path = %path.display(), "listening");
    Ok(listener)
}

async fn sampler(state: Arc<State>) {
    let mut tick = tokio::time::interval(SAMPLE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await; // the first tick is immediate; a sample was just taken
    loop {
        tick.tick().await;
        // Readings are small /proc and /sys files; this stays on the runtime
        // thread on purpose: if storage hangs, the watchdog stops being fed.
        state.sample();
    }
}

async fn time_saver(state: Arc<State>) {
    let mut tick = tokio::time::interval(SAVE_TIME_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let st = state.clone();
        match tokio::task::spawn_blocking(move || st.save_time()).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "could not save time"),
            Err(e) => tracing::warn!(error = %e, "save task failed"),
        }
    }
}

/// Feeds the service manager's watchdog while the sampler keeps running.
/// systemd in turn feeds the hardware watchdog, so a hung `sysd` leads to a
/// restart and, if restarts keep failing, a reboot.
async fn watchdog(state: Arc<State>, timeout: Duration) {
    let mut tick = tokio::time::interval(timeout / 2);
    let stale_after = SAMPLE_INTERVAL.as_secs() * 3;
    loop {
        tick.tick().await;
        if state.sample_age() <= stale_after {
            let _ = ruddi_sys::notify::notify("WATCHDOG=1");
        } else {
            tracing::error!(
                age = state.sample_age(),
                "sampler is stuck; not feeding the watchdog"
            );
        }
    }
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let term = signal(SignalKind::terminate());
    let int = signal(SignalKind::interrupt());
    match (term, int) {
        (Ok(mut t), Ok(mut i)) => {
            tokio::select! {
                _ = t.recv() => {}
                _ = i.recv() => {}
            }
        }
        _ => std::future::pending().await,
    }
    tracing::info!("shutting down");
}
