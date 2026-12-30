//! End-to-end: a real `sysd` server on a temp socket and data directory.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ruddi_common::client::{Client, ClientError};
use ruddi_common::proto::{Command, ErrorCode, Reply, Secret};
use ruddi_sysd::bootsel::Bootsel;
use ruddi_sysd::collect::SysRoot;
use ruddi_sysd::network::{self, Actions};
use ruddi_sysd::state::{Paths, Settings, State, Tools};
use ruddi_sysd::update::Policy;

struct Harness {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    data: PathBuf,
    networkd: PathBuf,
    state: Arc<State>,
    actions: Arc<Mutex<Vec<String>>>,
    _rt: tokio::runtime::Runtime,
}

fn test_paths(dir: &std::path::Path, data: PathBuf) -> Paths {
    Paths {
        data_dir: data,
        socket: dir.join("sysd.sock"),
        clock_epoch_file: dir.join("clock-epoch"),
        kmsg: dir.join("no-kmsg"),
        networkd_dir: dir.join("run-networkd"),
        dnsd_config: dir.join("run-ruddi").join("dnsd.toml"),
        dhcpd_config: dir.join("run-ruddi").join("dhcpd.toml"),
    }
}

/// This machine's /proc, /sys and time zones, but a private /run and /usr.
fn test_root(dir: &std::path::Path) -> SysRoot {
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("usr/share")).unwrap();
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    for link in ["proc", "sys", "etc", "usr/share/zoneinfo"] {
        std::os::unix::fs::symlink(format!("/{link}"), root.join(link)).unwrap();
    }
    SysRoot::new(root)
}

fn start(admin: bool) -> Harness {
    start_with(admin, vec![], |_| {})
}

/// `prepare` gets the directory that holds `data`, `root` and `bootsel`
/// before the server starts.
fn start_with(
    admin: bool,
    reboot_command: Vec<String>,
    prepare: impl FnOnce(&std::path::Path),
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let paths = test_paths(dir.path(), data.clone());
    let socket = paths.socket.clone();
    let networkd = paths.networkd_dir.clone();
    let uid = rustix::process::getuid().as_raw();
    let (actions, log) = Actions::recorder();
    let bootsel = dir.path().join("bootsel");
    std::fs::create_dir(&bootsel).unwrap();
    let sysroot = test_root(dir.path());
    prepare(dir.path());
    let settings = Settings {
        paths,
        sysroot,
        tools: Tools::in_dir(dir.path()),
        update_policy: Policy::default(),
        bootsel: Bootsel::Dir(bootsel),
        admin_uids: if admin { vec![uid] } else { vec![] },
        reboot_command,
        actions,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let state: Arc<State> = State::open(settings, 0).unwrap();
    state.resume_network_guard();
    state.apply_system_settings();
    state.sample();
    let listener = rt
        .block_on(async { tokio::net::UnixListener::bind(&socket) })
        .unwrap();
    rt.spawn(ruddi_sysd::server::serve(listener, state.clone()));
    Harness {
        _dir: dir,
        socket,
        data,
        networkd,
        state,
        actions: log,
        _rt: rt,
    }
}

fn apply(c: &mut Client, text: &str, passphrase: Option<&str>) -> Result<Reply, ClientError> {
    c.call(Command::ApplyConfig {
        text: text.into(),
        base_generation: None,
        wifi_passphrase: passphrase.map(|p| Secret(p.into())),
    })
}

fn current_text(c: &mut Client) -> String {
    let Reply::Config(cfg) = c.call(Command::GetConfig {}).unwrap() else {
        panic!()
    };
    cfg.text
}

/// Lets the delay pass after which new network settings are used.
fn use_network(h: &Harness) {
    assert!(!h.state.network_due(), "the reply must get through first");
    std::thread::sleep(ruddi_sysd::state::NETWORK_DELAY);
    assert!(h.state.network_due());
    h.state.network_tick();
}

fn ran(h: &Harness) -> Vec<String> {
    let mut log = h.actions.lock().unwrap();
    std::mem::take(&mut *log)
        .into_iter()
        .filter(|a| !a.starts_with("hostname"))
        .collect()
}

const STATIC_ETH: &str =
    "mode = \"static\"\naddress = \"192.168.7.2/24\"\ngateway = \"192.168.7.1\"\n";

fn client(h: &Harness) -> Client {
    Client::connect(&h.socket, Duration::from_secs(5)).unwrap()
}

#[test]
fn ping_status_and_diagnostics() {
    let h = start(true);
    let mut c = client(&h);
    assert!(matches!(
        c.call(Command::Ping {}).unwrap(),
        Reply::Pong { protocol: 1, .. }
    ));
    let Reply::Status(s) = c.call(Command::Status {}).unwrap() else {
        panic!("expected status")
    };
    assert_eq!(s.config_generation, 0);
    assert!(s.memory.is_some());
    assert!(matches!(
        c.call(Command::Diagnostics {}).unwrap(),
        Reply::Diagnostics(_)
    ));
}

#[test]
fn first_boot_writes_default_config_and_apply_bumps_generation() {
    let h = start(true);
    assert!(h.data.join("config/config.toml").is_file());
    let mut c = client(&h);
    let Reply::Config(cfg) = c.call(Command::GetConfig {}).unwrap() else {
        panic!()
    };
    assert_eq!(cfg.generation, 0);
    let text = cfg
        .text
        .replace("hostname = \"ruddi\"", "hostname = \"dns1\"");
    let reply = c
        .call(Command::ApplyConfig {
            text: text.clone(),
            base_generation: Some(0),
            wifi_passphrase: None,
        })
        .unwrap();
    assert_eq!(
        reply,
        Reply::ConfigApplied {
            generation: 1,
            confirm_within_secs: None
        },
        "a host name change needs no confirmation"
    );
    assert!(
        h.actions
            .lock()
            .unwrap()
            .contains(&"hostname dns1".to_string())
    );
    // A second writer still holding generation 0 is refused.
    match c.call(Command::ApplyConfig {
        text,
        base_generation: Some(0),
        wifi_passphrase: None,
    }) {
        Err(ClientError::Refused(e)) => assert_eq!(e.code, ErrorCode::Conflict),
        other => panic!("expected conflict, got {other:?}"),
    }
    let on_disk = std::fs::read_to_string(h.data.join("config/config.toml")).unwrap();
    assert!(on_disk.contains("hostname = \"dns1\""));
    assert!(
        on_disk.contains("# RuDDI OS configuration."),
        "comments are kept"
    );
    assert!(h.data.join("config/config.toml.prev").is_file());
}

#[test]
fn invalid_config_reports_problems() {
    let h = start(true);
    let mut c = client(&h);
    let Reply::ConfigCheck { ok, problems } = c
        .call(Command::CheckConfig {
            text: "[system]\nhostname = \"Not Valid\"\n".into(),
        })
        .unwrap()
    else {
        panic!()
    };
    assert!(!ok);
    assert_eq!(problems[0].path, "system.hostname");
    match apply(&mut c, "[system\n", None) {
        Err(ClientError::Refused(e)) => assert_eq!(e.code, ErrorCode::Invalid),
        other => panic!("expected invalid, got {other:?}"),
    }
}

#[test]
fn read_only_peers_cannot_mutate() {
    let h = start(false);
    let mut c = client(&h);
    assert!(matches!(c.call(Command::Status {}), Ok(Reply::Status(_))));
    for cmd in [
        Command::SaveTime {},
        Command::Reboot {},
        Command::ApplyConfig {
            text: String::new(),
            base_generation: None,
            wifi_passphrase: None,
        },
        Command::ConfirmNetwork {},
        Command::RefreshLists {},
        Command::CheckSetupCode {
            code: Secret("AAAA-AAAA".into()),
        },
        Command::SetupDone {},
        Command::UpdateCheck {},
        Command::UpdateInstall {
            bundle: None,
            allow_downgrade: false,
        },
        Command::UpdateGoBack {},
        Command::UpdateDismiss {},
        Command::FactoryReset {
            keep_network: false,
        },
        Command::DiagnosticsBundle {},
        Command::PowerOff {},
        Command::SetTime {
            unix_ms: 1_900_000_000_000,
        },
    ] {
        match c.call(cmd) {
            Err(ClientError::Refused(e)) => assert_eq!(e.code, ErrorCode::Forbidden),
            other => panic!("expected forbidden, got {other:?}"),
        }
    }
}

#[test]
fn save_time_writes_state_file() {
    let h = start(true);
    let mut c = client(&h);
    let Reply::TimeSaved { unix } = c.call(Command::SaveTime {}).unwrap() else {
        panic!()
    };
    let saved = std::fs::read_to_string(h.data.join("state/last-time")).unwrap();
    assert_eq!(saved.trim().parse::<u64>().unwrap(), unix);
}

#[test]
fn malformed_and_unknown_requests_are_refused() {
    use std::io::{Read, Write};
    let h = start(true);
    for body in [
        &b"not json"[..],
        br#"{"id":5,"cmd":{"type":"run","argv":["sh"]}}"#,
    ] {
        let mut s = std::os::unix::net::UnixStream::connect(&h.socket).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
        s.write_all(body).unwrap();
        let mut len = [0u8; 4];
        s.read_exact(&mut len).unwrap();
        let mut reply = vec![0u8; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut reply).unwrap();
        let reply = String::from_utf8(reply).unwrap();
        assert!(reply.contains("\"bad_request\""), "{reply}");
        // The server closes the connection after a malformed request.
        assert_eq!(s.read(&mut len).unwrap(), 0);
    }
}

#[test]
fn oversized_frame_is_refused() {
    use std::io::{Read, Write};
    let h = start(true);
    let mut s = std::os::unix::net::UnixStream::connect(&h.socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&u32::MAX.to_be_bytes()).unwrap();
    let mut len = [0u8; 4];
    s.read_exact(&mut len).unwrap();
    let mut reply = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut reply).unwrap();
    assert!(String::from_utf8_lossy(&reply).contains("exceeds"));
}

#[test]
fn runs_without_a_data_partition() {
    // /data missing (a file is in the way): sysd must still start and serve,
    // on default settings, and report the problem.
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("data");
    std::fs::write(&blocker, "not a directory").unwrap();
    let settings = Settings {
        paths: test_paths(dir.path(), blocker),
        sysroot: test_root(dir.path()),
        tools: Tools::in_dir(dir.path()),
        update_policy: Policy::default(),
        bootsel: Bootsel::Dir(dir.path().to_path_buf()),
        admin_uids: vec![rustix::process::getuid().as_raw()],
        reboot_command: vec![],
        actions: Actions::recorder().0,
    };
    let state = State::open(settings, 0).unwrap();
    state.sample();
    let report = state.diagnostics();
    let ids: Vec<_> = report.active.iter().map(|d| d.id).collect();
    assert!(
        ids.contains(&ruddi_common::diag::DiagId::DataUnavailable),
        "{ids:?}"
    );
    assert!(
        ids.contains(&ruddi_common::diag::DiagId::ConfigFallback),
        "{ids:?}"
    );
    assert!(state.apply_config("", None, None).is_err());
    // The network files still get written where possible (/run is fine).
    state.apply_system_settings();
}

#[test]
fn network_change_waits_for_confirmation() {
    let h = start(true);
    let mut c = client(&h);
    let wired = h.networkd.join(network::WIRED_FILE);
    assert!(
        std::fs::read_to_string(&wired)
            .unwrap()
            .contains("DHCP=ipv4")
    );
    ran(&h);

    let text = with_static_ethernet(&current_text(&mut c));
    let reply = apply(&mut c, &text, None).unwrap();
    assert_eq!(
        reply,
        Reply::ConfigApplied {
            generation: 1,
            confirm_within_secs: Some(120)
        }
    );
    // Nothing happens before the client has its answer, and nobody can
    // confirm what is not in use.
    assert_eq!(ran(&h), [""; 0]);
    match c.call(Command::ConfirmNetwork {}) {
        Err(ClientError::Refused(e)) => assert_eq!(e.code, ErrorCode::Conflict),
        other => panic!("expected a conflict, got {other:?}"),
    }
    use_network(&h);
    assert!(
        std::fs::read_to_string(&wired)
            .unwrap()
            .contains("Address=192.168.7.2/24")
    );
    assert_eq!(ran(&h), ["/usr/bin/networkctl reload"]);
    let Reply::Status(s) = c.call(Command::Status {}).unwrap() else {
        panic!()
    };
    assert!(s.network_pending.is_some_and(|p| p.remaining_secs <= 120));
    assert!(h.data.join("state/network-rollback.toml").is_file());

    assert_eq!(
        c.call(Command::ConfirmNetwork {}).unwrap(),
        Reply::NetworkConfirmed { was_pending: true }
    );
    assert!(!h.data.join("state/network-rollback.toml").exists());
    let Reply::Status(s) = c.call(Command::Status {}).unwrap() else {
        panic!()
    };
    assert_eq!(s.network_pending, None);
    assert_eq!(
        c.call(Command::ConfirmNetwork {}).unwrap(),
        Reply::NetworkConfirmed { was_pending: false }
    );
}

fn with_static_ethernet(text: &str) -> String {
    text.replace(
        "mode = \"dhcp\"\nipv6_slaac = true\n\n[network.wifi]",
        &format!("{STATIC_ETH}ipv6_slaac = true\n\n[network.wifi]"),
    )
}

#[test]
fn changes_in_a_row_are_used_together() {
    let h = start_with(true, vec![], |dir| {
        std::fs::remove_file(dir.join("root/sys")).unwrap();
        std::fs::create_dir_all(dir.join("root/sys/class/net/wlan0")).unwrap();
    });
    let mut c = client(&h);
    ran(&h);
    let wifi = current_text(&mut c).replace(
        "enabled = false\n# \"wpa2\"",
        "enabled = true\ncountry = \"FI\"\nssid = \"Koti\"\n# \"wpa2\"",
    );
    apply(&mut c, &wifi, Some("correct horse")).unwrap();
    // Another setting does not hurry the network, and another network
    // setting does not lose the first one.
    let other = wifi.replace("local_ttl = 60", "local_ttl = 61");
    assert_ne!(other, wifi);
    let reply = apply(&mut c, &other, None).unwrap();
    assert!(matches!(
        reply,
        Reply::ConfigApplied {
            confirm_within_secs: None,
            ..
        }
    ));
    apply(&mut c, &with_static_ethernet(&other), None).unwrap();
    let conf = h.data.join("network/wpa_supplicant-wlan0.conf");
    assert!(!conf.exists());
    ran(&h);
    use_network(&h);
    assert!(conf.exists());
    assert_eq!(
        ran(&h),
        [
            "/usr/bin/networkctl reload",
            "/usr/bin/systemctl --no-block restart ruddi-wifi.service"
        ]
    );
    assert!(!h.state.network_due());
}

#[test]
fn sysd_may_stop_before_the_network_changes() {
    let h = start(true);
    let mut c = client(&h);
    let text = with_static_ethernet(&current_text(&mut c));
    apply(&mut c, &text, None).unwrap();
    ran(&h);
    // Another sysd on the same files, as after a crash.
    let state = State::open(h.state.settings.clone(), 0).unwrap();
    state.resume_network_guard();
    state.apply_system_settings();
    assert!(ran(&h).contains(&"/usr/bin/networkctl reload".to_owned()));
    let wired = std::fs::read_to_string(h.networkd.join(network::WIRED_FILE)).unwrap();
    assert!(wired.contains("Address=192.168.7.2/24"), "{wired}");
    assert!(state.status().network_pending.is_some());
}

#[test]
fn unconfirmed_change_is_undone_after_a_restart() {
    let h = start(true);
    let mut c = client(&h);
    let text = with_static_ethernet(&current_text(&mut c));
    apply(&mut c, &text, None).unwrap();
    // Pretend the device rebooted: another boot id.
    let rollback = h.data.join("state/network-rollback.toml");
    let saved = std::fs::read_to_string(&rollback).unwrap();
    let boot_line = saved
        .lines()
        .find(|l| l.starts_with("boot_id"))
        .unwrap()
        .to_owned();
    std::fs::write(
        &rollback,
        saved.replace(&boot_line, "boot_id = \"an-earlier-boot\""),
    )
    .unwrap();
    h.state.resume_network_guard();
    // The undo also ends the wait of the change it undoes.
    std::thread::sleep(ruddi_sysd::state::NETWORK_DELAY);
    assert!(!h.state.network_due());

    let Reply::Config(cfg) = c.call(Command::GetConfig {}).unwrap() else {
        panic!()
    };
    assert_eq!(cfg.generation, 2, "the undo is a new generation");
    assert!(!cfg.text.contains("192.168.7.2"));
    let wired = std::fs::read_to_string(h.networkd.join(network::WIRED_FILE)).unwrap();
    assert!(wired.contains("DHCP=ipv4"), "{wired}");
    h.state.sample();
    let ids: Vec<_> = h.state.diagnostics().active.iter().map(|d| d.id).collect();
    assert!(
        ids.contains(&ruddi_common::diag::DiagId::NetworkReverted),
        "{ids:?}"
    );
    // Applying again and confirming clears the notice.
    apply(&mut c, &text, None).unwrap();
    use_network(&h);
    c.call(Command::ConfirmNetwork {}).unwrap();
    h.state.sample();
    let ids: Vec<_> = h.state.diagnostics().active.iter().map(|d| d.id).collect();
    assert!(
        !ids.contains(&ruddi_common::diag::DiagId::NetworkReverted),
        "{ids:?}"
    );
}

#[test]
fn wifi_needs_a_passphrase_that_stays_out_of_the_config() {
    let h = start(true);
    let mut c = client(&h);
    let text = current_text(&mut c).replace(
        "enabled = false\n# \"wpa2\"",
        "enabled = true\ncountry = \"FI\"\nssid = \"Koti\"\n# \"wpa2\"",
    );
    assert!(text.contains("ssid = \"Koti\""), "{text}");
    match apply(&mut c, &text, None) {
        Err(ClientError::Refused(e)) => {
            assert_eq!(e.code, ErrorCode::Invalid);
            assert_eq!(e.problems[0].path, "wifi_passphrase");
        }
        other => panic!("expected invalid, got {other:?}"),
    }
    match apply(&mut c, &text, Some("short")) {
        Err(ClientError::Refused(e)) => assert_eq!(e.problems[0].path, "wifi_passphrase"),
        other => panic!("expected invalid, got {other:?}"),
    }
    let reply = apply(
        &mut c,
        &text,
        Some("pitkä salasana".replace('ä', "a").as_str()),
    )
    .unwrap();
    assert!(matches!(
        reply,
        Reply::ConfigApplied {
            confirm_within_secs: Some(_),
            ..
        }
    ));
    use_network(&h);
    let conf = std::fs::read_to_string(h.data.join("network/wpa_supplicant-wlan0.conf")).unwrap();
    assert!(conf.contains("psk=\"pitka salasana\""));
    assert!(
        !current_text(&mut c).contains("salasana"),
        "passphrase must not be in the config"
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(h.data.join("secrets/wifi.psk"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // The same config again, with the stored passphrase: no change, no window.
    c.call(Command::ConfirmNetwork {}).unwrap();
    let reply = apply(&mut c, &text, None).unwrap();
    assert!(matches!(
        reply,
        Reply::ConfigApplied {
            confirm_within_secs: None,
            ..
        }
    ));
}

const WIFI: &str = "[network.wifi]\nenabled = true\ncountry = \"FI\"\nssid = \"MyHomeNet\"\n";

/// As `ruddi-sysd provision` leaves a device that waits for its setup.
fn waiting_for_setup(dir: &std::path::Path) {
    std::fs::create_dir_all(dir.join("data/secrets")).unwrap();
    std::fs::write(dir.join("data/secrets/setup-code"), "ABCD-2345\n").unwrap();
    std::fs::write(dir.join("root/usr/bin/ruddi-apid"), "").unwrap();
    std::fs::write(dir.join("bootsel/setup-code.txt"), "ABCD-2345").unwrap();
}

#[test]
fn first_setup_with_the_code() {
    let h = start_with(true, vec![], waiting_for_setup);
    let mut c = client(&h);
    let status = |c: &mut Client| c.call(Command::SetupStatus {}).unwrap();
    let check = |c: &mut Client, code: &str| {
        c.call(Command::CheckSetupCode {
            code: Secret(code.into()),
        })
    };
    let required = |code_required| Reply::SetupStatus { code_required };
    assert_eq!(status(&mut c), required(true));
    assert_eq!(
        check(&mut c, "ABCD-2346").unwrap(),
        Reply::SetupCode { valid: false }
    );
    for _ in 0..2 {
        assert_eq!(
            check(&mut c, "abcd2345").unwrap(),
            Reply::SetupCode { valid: true },
            "stays right until the account exists"
        );
    }
    assert_eq!(
        c.call(Command::SetupDone {}).unwrap(),
        Reply::SetupDone { was_pending: true }
    );
    assert_eq!(status(&mut c), required(false));
    assert!(!h.data.join("secrets/setup-code").exists());
    assert!(
        !h.data
            .parent()
            .unwrap()
            .join("bootsel/setup-code.txt")
            .exists()
    );
    assert_eq!(
        c.call(Command::SetupDone {}).unwrap(),
        Reply::SetupDone { was_pending: false }
    );
    assert_ne!(
        check(&mut c, "ABCD-2345").unwrap(),
        Reply::SetupCode { valid: true },
        "the code is no longer any good"
    );
}

#[test]
fn the_login_screen_follows_the_address_and_the_setup() {
    let h = start_with(true, vec![], waiting_for_setup);
    let file = h
        .data
        .parent()
        .unwrap()
        .join("root/run/issue.d/50-ruddi.issue");
    let text = || std::fs::read_to_string(&file).unwrap();
    let reloads = || {
        let log = h.actions.lock().unwrap();
        log.iter().filter(|a| a.contains("agetty --reload")).count()
    };
    h.state.show_on_console(None);
    assert!(text().contains("ABCD-2345") && text().contains("No network address yet."));
    let lan = "192.168.1.5".parse().ok();
    h.state.show_on_console(lan);
    assert!(text().contains("ABCD-2345") && text().contains("http://192.168.1.5 "));
    assert_eq!(reloads(), 2);
    h.state.show_on_console(lan);
    assert_eq!(reloads(), 2, "nothing new to show");

    client(&h).call(Command::SetupDone {}).unwrap();
    assert!(!text().contains("ABCD-2345"));
    assert_eq!(reloads(), 3);
}

#[test]
fn guessing_the_setup_code_is_slow() {
    let h = start_with(true, vec![], waiting_for_setup);
    let mut c = client(&h);
    let mut guess = |code: &str| {
        c.call(Command::CheckSetupCode {
            code: Secret(code.into()),
        })
    };
    for _ in 0..5 {
        assert!(guess("WRNG-2222").is_ok());
    }
    match guess("ABCD-2345") {
        Err(ClientError::Refused(e)) => {
            assert_eq!(e.code, ErrorCode::RateLimited, "also for the right code");
            assert!(matches!(e.retry_after_secs, Some(1..=60)));
        }
        other => panic!("expected a pause, got {other:?}"),
    }
}

#[test]
fn factory_reset_leaves_its_mark_and_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("restarted");
    let h = start_with(
        true,
        vec!["/bin/touch".into(), mark.display().to_string()],
        |_| {},
    );
    let mut c = client(&h);
    let reset = Command::FactoryReset {
        keep_network: false,
    };
    assert_eq!(c.call(reset).unwrap(), Reply::Accepted);
    assert!(h.data.join("state/factory-reset").exists());
    for _ in 0..500 {
        if mark.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no restart");
}

#[test]
fn diagnostics_bundle_has_no_secrets() {
    let h = start_with(true, vec![], waiting_for_setup);
    let mut c = client(&h);
    apply(&mut c, WIFI, Some("correct horse battery")).unwrap();
    let Reply::DiagnosticsBundle { text } = c.call(Command::DiagnosticsBundle {}).unwrap() else {
        panic!()
    };
    assert!(text.contains("country = \"FI\""), "{text}");
    assert!(text.contains("ssid = \"(removed)\""), "{text}");
    for secret in ["ABCD-2345", "correct horse", "MyHomeNet"] {
        assert!(!text.contains(secret), "{secret}");
    }
}

#[test]
fn updates_are_off_without_slots() {
    let h = start(true);
    let mut c = client(&h);
    let Reply::UpdateStatus(s) = c.call(Command::UpdateStatus {}).unwrap() else {
        panic!()
    };
    assert!(!s.configured && s.current.slot.is_empty());
    match c.call(Command::UpdateGoBack {}) {
        Err(ClientError::Refused(e)) => assert_eq!(e.code, ErrorCode::Conflict),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn keeps_the_network_over_a_factory_reset() {
    let h = start_with(true, vec!["/bin/true".into()], |_| {});
    let mut c = client(&h);
    apply(&mut c, WIFI, Some("correct horse battery")).unwrap();
    // Not confirmed yet, so the settings from before come back.
    let reset = Command::FactoryReset { keep_network: true };
    assert_eq!(c.call(reset).unwrap(), Reply::Accepted);
    let marker = std::fs::read_to_string(h.data.join("state/factory-reset")).unwrap();
    assert!(marker.contains("network = "), "{marker}");
    assert!(!marker.contains("MyHomeNet") && !marker.contains("horse"));
}

#[test]
fn time_servers_reach_the_time_daemon() {
    let h = start(true);
    let file = h.data.join("ntp/ntp.toml");
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("[[server]]")
    );
    let restarts = || {
        let log = h.actions.lock().unwrap();
        log.iter().filter(|l| l.contains("ntpd-rs")).count()
    };
    assert_eq!(restarts(), 1);
    let mut c = client(&h);
    let time = "schema = 1\n[time]\nntp_servers = [\"192.0.2.1\"]\nserve_lan = false\n";
    apply(&mut c, time, None).unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("192.0.2.1") && !text.contains("[[server]]"));
    assert_eq!(restarts(), 2);
    apply(
        &mut c,
        &format!("{time}[system]\nhostname = \"pi\"\n"),
        None,
    )
    .unwrap();
    assert_eq!(restarts(), 2, "nothing about time changed");

    // The daemon does not run here.
    let Reply::TimeStatus(t) = c.call(Command::TimeStatus {}).unwrap() else {
        panic!()
    };
    assert_eq!(t.ntp, None);
}

#[test]
fn a_time_long_ago_is_refused() {
    let h = start(true);
    let mut c = client(&h);
    // The oldest time the harness takes is 1970, so this one is too late.
    // On a machine whose clock is synchronised the answer is "conflict".
    let set = Command::SetTime {
        unix_ms: 1_900_000_000_000,
    };
    match c.call(set) {
        Err(ClientError::Refused(e)) => {
            assert!(matches!(e.code, ErrorCode::Invalid | ErrorCode::Conflict));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn shuts_down_through_the_service_manager() {
    let h = start(true);
    let mut c = client(&h);
    assert_eq!(c.call(Command::PowerOff {}).unwrap(), Reply::Accepted);
    for _ in 0..500 {
        let log = h.actions.lock().unwrap().clone();
        if log
            .iter()
            .any(|l| l == "/usr/bin/systemctl --no-block poweroff")
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no shutdown");
}
