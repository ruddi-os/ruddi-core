//! A running `ruddi-apid` with stand-ins for the other daemons, and a small
//! HTTPS client. Every JSON answer is checked against the OpenAPI document.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::StatusCode;
use ruddi_apid::server::{self, Limits};
use ruddi_apid::state::{App, Paths};
use ruddi_apid::tls;
use ruddi_common::dhcpproto::{self, DhcpCommand, DhcpReply, ScopeState};
use ruddi_common::ipc::tokio_io;
use ruddi_common::neigh::Neighbour;
use ruddi_common::oui::{self, Assignment};
use ruddi_common::querylog::{
    Dnssec, HistoryHealth, HistoryTail, LoggedQuery, QueryRecord, QueryStatus, Reason, ReasonKind,
};
use ruddi_common::{config, dnsctl, ipc, proto};
use rustls_pki_types::pem::PemObject as _;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener};

pub const SETUP_CODE: &str = "7KQ4-M2XP-9HDA";
pub const PASSWORD: &str = "correct horse battery";

/// What the stand-ins know and were told.
#[derive(Default)]
pub struct World {
    pub config: String,
    pub generation: u64,
    /// Somebody else changes the config right before the next change.
    pub race: bool,
    pub setup_done: usize,
    pub refreshed: usize,
    pub cache_flushed: usize,
    pub updates: Vec<proto::Command>,
    /// Restarts, shutdowns and the like.
    pub device: Vec<proto::Command>,
    /// The clock follows the time servers.
    pub synced: bool,
    pub ntp: Option<proto::NtpState>,
    pub update_running: bool,
    pub paused: dnsctl::PauseState,
    pub live: Vec<LoggedQuery>,
    pub flushed_id: u64,
    pub cleared: bool,
    pub lists: Vec<dnsctl::ListStatus>,
    pub lists_error: Option<String>,
    pub ede: Option<String>,
    pub leases: Vec<dhcpproto::LeaseInfo>,
    pub unknown_devices: Vec<dhcpproto::UnknownDevice>,
    pub dhcp_checks: usize,
    /// When the network settings changed, and the config from before.
    pub network_change: Option<(Instant, String)>,
    pub wifi_passphrase: Option<String>,
}

impl World {
    /// The last change of the network settings is that much older.
    pub fn network_wait(&mut self, secs: u64) {
        let (at, _) = self.network_change.as_mut().unwrap();
        *at = at.checked_sub(Duration::from_secs(secs)).unwrap();
    }
}

pub struct Device {
    pub dir: tempfile::TempDir,
    pub world: Arc<Mutex<World>>,
    pub https: SocketAddr,
    pub http: SocketAddr,
    connector: tokio_rustls::TlsConnector,
    doc: Value,
    _stop: tokio::sync::watch::Sender<bool>,
}

/// Somebody who talks to the device.
#[derive(Clone, Default)]
pub struct Who {
    pub cookie: Option<String>,
    pub csrf: Option<String>,
    pub token: Option<String>,
}

#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }

    /// Pointers of the field errors.
    pub fn fields(&self) -> Vec<String> {
        assert_eq!(self.status, 400, "{self:?}");
        assert_eq!(self.headers["content-type"], "application/problem+json");
        let v = self.json();
        let errors = v["errors"].as_array().cloned().unwrap_or_default();
        errors
            .iter()
            .map(|e| e["pointer"].as_str().unwrap().to_owned())
            .collect()
    }
}

async fn stand_in<C, F>(path: PathBuf, max: usize, answer: F)
where
    C: serde::de::DeserializeOwned + Send,
    F: Fn(C) -> Value + Send + Sync + 'static,
{
    let listener = UnixListener::bind(path).unwrap();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let answer = Arc::clone(&answer);
            tokio::spawn(async move {
                while let Ok(Some(mut r)) = tokio_io::read_frame::<_, Value>(&mut s, max).await {
                    let cmd = serde_json::from_value(r["cmd"].take()).unwrap();
                    let mut reply = answer(cmd);
                    if let Some(ms) = reply["takes_ms"].take().as_u64() {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    reply["id"] = r["id"].clone();
                    tokio_io::write_frame(&mut s, &reply, max).await.unwrap();
                }
            });
        }
    });
}

/// What the kernel knows of the network: a router, and the IPv6 address of
/// one of the devices that ask.
fn neighbours() -> std::io::Result<Vec<Neighbour>> {
    let n = |ip: &str, mac: &str, age_secs| Neighbour {
        ip: ip.parse().unwrap(),
        mac: mac.parse().unwrap(),
        age_secs,
    };
    Ok(vec![
        n("192.168.1.1", "00:00:5e:00:53:01", 86_400),
        n("fd00::2", "aa:bb:cc:dd:ee:02", 0),
    ])
}

fn ok(reply: impl serde::Serialize) -> Value {
    json!({ "ok": reply })
}

fn sysd(world: &Mutex<World>, cmd: proto::Command) -> Value {
    let mut w = world.lock().unwrap();
    let no = |code: &str, problems: Value| json!({ "error": { "code": code, "message": code, "problems": problems } });
    match cmd {
        proto::Command::GetConfig {} => json!({ "ok": {
            "type": "config", "text": w.config, "generation": w.generation,
            "source": "current", "problems": [],
        }}),
        proto::Command::ApplyConfig {
            text,
            base_generation,
            wifi_passphrase,
        } => {
            if std::mem::take(&mut w.race) {
                w.generation += 1;
                w.config = format!("# somebody else\n{}", w.config);
            }
            if base_generation != Some(w.generation) {
                return no("conflict", json!([]));
            }
            match config::parse(&text) {
                Err(config::ConfigError::Invalid(problems)) => no("invalid", json!(problems)),
                Err(e) => panic!("{e}\n{text}"),
                Ok(parsed) => {
                    let network = parsed.config.network;
                    let wrong = match (&wifi_passphrase, &w.wifi_passphrase) {
                        (Some(p), _) => {
                            config::check_wifi_passphrase(p.expose(), network.wifi.security).err()
                        }
                        (None, None)
                            if network.wifi.enabled && network.wifi.security.needs_passphrase() =>
                        {
                            Some("none is stored".into())
                        }
                        _ => None,
                    };
                    if let Some(message) = wrong {
                        let problem = json!({ "path": "wifi_passphrase", "message": message });
                        return no("invalid", json!([problem]));
                    }
                    let before = config::parse(&w.config).unwrap().config.network;
                    let changed = wifi_passphrase.is_some() || network != before;
                    if let Some(p) = wifi_passphrase {
                        w.wifi_passphrase = Some(p.0);
                    }
                    let before = std::mem::replace(&mut w.config, text);
                    w.generation += 1;
                    if changed {
                        w.network_change = Some((Instant::now(), before));
                    }
                    ok(proto::Reply::ConfigApplied {
                        generation: w.generation,
                        confirm_within_secs: changed.then_some(network.confirm_secs),
                    })
                }
            }
        }
        proto::Command::ConfirmNetwork {} => match w.network_change.take() {
            Some((at, before)) if at.elapsed() < Duration::from_secs(1) => {
                w.network_change = Some((at, before));
                no("conflict", json!([]))
            }
            change => ok(proto::Reply::NetworkConfirmed {
                was_pending: change.is_some(),
            }),
        },
        proto::Command::CheckSetupCode { code } => ok(proto::Reply::SetupCode {
            // Like `sysd`: spaces, hyphens and case do not count.
            valid: code.0.replace([' ', '-'], "").to_uppercase() == SETUP_CODE.replace('-', ""),
        }),
        proto::Command::SetupDone {} => {
            w.setup_done += 1;
            ok(proto::Reply::SetupDone { was_pending: true })
        }
        proto::Command::TimeStatus {} => {
            ok(proto::Reply::TimeStatus(Box::new(proto::TimeReport {
                clock: if w.synced {
                    proto::ClockState::Synced
                } else {
                    proto::ClockState::Restored
                },
                ntp: w.ntp.clone(),
            })))
        }
        proto::Command::SetTime { .. } if w.synced => no("conflict", json!([])),
        proto::Command::SetTime { unix_ms } if unix_ms < 1_700_000_000_000 => {
            no("invalid", json!([]))
        }
        c @ (proto::Command::SetTime { .. }
        | proto::Command::Reboot {}
        | proto::Command::PowerOff {}
        | proto::Command::FactoryReset { .. }) => {
            w.device.push(c);
            json!({ "ok": { "type": "accepted" } })
        }
        proto::Command::RefreshLists {} => {
            w.refreshed += 1;
            json!({ "ok": { "type": "accepted" } })
        }
        c @ (proto::Command::UpdateCheck {}
        | proto::Command::UpdateInstall { .. }
        | proto::Command::UpdateGoBack {}
        | proto::Command::UpdateDismiss {}) => {
            if w.update_running {
                return no("conflict", json!([]));
            }
            w.updates.push(c);
            json!({ "ok": { "type": "accepted" } })
        }
        proto::Command::UpdateStatus {} => json!({ "ok": {
            "type": "update_status", "phase": "installing", "percent": 43,
            "message": "Installing release 0.6.0.",
            "mode": config::parse(&w.config).unwrap().config.update.mode, "channel": "stable",
            "configured": true,
            "current": { "slot": "B", "version": "0.5.0", "build": null, "bootable": true },
            "other": { "slot": "A", "version": "0.4.0", "build": null, "bootable": true },
            "available": { "version": "0.6.0", "build": null, "security": true,
                "summary": "Fixes.", "notes_url": "https://updates.example.org/0.6.0",
                "size_bytes": 5400, "failed_before": false },
            "last_check": { "at": 1_800_000_000_u64, "ok": false, "message": "no network" },
            "next_check_at": 1_800_070_000_u64,
            "history": [{ "at": 1_799_000_000_u64, "version": "0.5.0", "from_version": "0.4.0",
                "outcome": "rolled_back", "reason": "DNS did not answer" }],
        }}),
        proto::Command::Status {} => {
            let left = |at: Instant| 120_u64.checked_sub(at.elapsed().as_secs());
            if let Some((_, before)) = w.network_change.take_if(|(at, _)| left(*at).is_none()) {
                w.config = before;
                w.generation += 1;
            }
            let pending = w.network_change.as_ref().and_then(|(at, _)| left(*at));
            json!({ "ok": {
                "type": "status", "version": "0.5.0", "protocol": 1, "build_epoch": 1,
                "model": "Raspberry Pi 4 Model B Rev 1.4", "profile": "standard",
                "boot_slot": "A", "uptime_secs": 77, "unix_time": 1_800_000_000_u64,
                "clock": "synced", "config_generation": w.generation, "config_source": "current",
                "memory": null, "data": { "total_bytes": 1000, "free_bytes": 400 },
                "active_diagnostics": 1,
                "network_pending": pending.map(|s| json!({ "remaining_secs": s })),
            }})
        }
        proto::Command::DiagnosticsBundle {} => json!({ "takes_ms": 400, "ok": {
            "type": "diagnostics_bundle", "text": "RuDDI OS, for support\n",
        }}),
        proto::Command::Diagnostics {} => json!({ "ok": {
            "type": "diagnostics",
            "active": [{ "id": "under_voltage", "severity": "warning", "since": 1_800_000_000_u64,
                "message": "The power supply is weak." }],
            "readings": { "at": 1, "memory": { "total_bytes": 4096, "available_bytes": 1024,
                "swap_total_bytes": 0, "swap_free_bytes": 0 }, "temperature_c": 51.5,
                "storage_errors": serde_json::to_value(proto::StorageErrors::default()).unwrap() },
        }}),
        other => panic!("unexpected command {other:?}"),
    }
}

fn dnsd(world: &Mutex<World>, history: &Path, cmd: dnsctl::Command) -> Value {
    let mut w = world.lock().unwrap();
    match cmd {
        dnsctl::Command::Status {} => ok(dnsctl::Reply::Status(Box::new(dnsctl::Status {
            pause: w.paused.clone(),
            lists: w.lists.clone(),
            lists_error: w.lists_error.clone(),
            upstreams: vec![dnsctl::UpstreamStatus {
                upstream: "tls://9.9.9.9#dns.quad9.net".into(),
                zone: None,
                healthy: true,
                latency_ms: Some(12),
                answered: 1,
                failed: 0,
                last_error: None,
            }],
            ..dnsctl::Status::default()
        }))),
        dnsctl::Command::Pause { group, secs } => {
            let pause = dnsctl::Pause {
                until: secs.map(|s| 1_800_000_000 + u64::from(s)),
                remaining_secs: secs,
            };
            match group {
                Some(group) => w.paused.groups.push(dnsctl::GroupPause { group, pause }),
                None => w.paused.global = Some(pause),
            }
            ok(dnsctl::Reply::Paused(w.paused.clone()))
        }
        dnsctl::Command::Resume { group } => {
            match group {
                Some(g) => w.paused.groups.retain(|p| p.group != g),
                None => w.paused.global = None,
            }
            ok(dnsctl::Reply::Paused(w.paused.clone()))
        }
        dnsctl::Command::HistoryTail { after, limit } => {
            let limit = usize::try_from(limit).unwrap();
            let left: Vec<_> = w.live.iter().filter(|q| q.id > after).cloned().collect();
            ok(dnsctl::Reply::HistoryTail(HistoryTail {
                last_id: w.live.last().map_or(w.flushed_id, |q| q.id),
                flushed_id: w.flushed_id,
                more: left.len() > limit,
                queries: left.into_iter().take(limit).collect(),
                health: HistoryHealth::default(),
            }))
        }
        dnsctl::Command::HistoryClear {} => {
            w.cleared = true;
            w.live.clear();
            let _ = std::fs::remove_file(history);
            ok(dnsctl::Reply::HistoryCleared {})
        }
        dnsctl::Command::FlushCache {} => {
            w.cache_flushed += 1;
            ok(dnsctl::Reply::Flushed { entries: 7 })
        }
        // A server that does not answer.
        dnsctl::Command::Lookup { via: Some(v), .. } if v.starts_with("192.0.2.") => {
            ok(dnsctl::Reply::Looked(dnsctl::LookupResult {
                rcode: "SERVFAIL".into(),
                answers: vec![],
                via: v,
                latency_ms: 1800,
                ede: Some("no upstream answered".into()),
            }))
        }
        dnsctl::Command::Lookup { name, qtype, via } => {
            ok(dnsctl::Reply::Looked(dnsctl::LookupResult {
                rcode: "No Error".into(),
                answers: vec![format!("{name}. 60 IN {qtype} 0.0.0.0")],
                via: via.unwrap_or_else(|| "pipeline".into()),
                latency_ms: 3,
                ede: w.ede.clone(),
            }))
        }
        dnsctl::Command::Explain { name, group, .. } => {
            let one = |applies| dnsctl::ExplainMatch {
                source: "list".into(),
                list: Some("ads".into()),
                rule_id: None,
                pattern: "example.org".into(),
                action: "deny".into(),
                subtree: true,
                groups: group.iter().cloned().collect(),
                applies,
            };
            ok(dnsctl::Reply::Explained(dnsctl::Explanation {
                name,
                groups: vec![],
                verdict: "blocked".into(),
                decided_by: Some("list ads".into()),
                matches: vec![one(true), one(false)],
            }))
        }
        other => panic!("unexpected command {other:?}"),
    }
}

fn dhcpd(world: &Mutex<World>, cmd: DhcpCommand) -> Value {
    let mut w = world.lock().unwrap();
    let settings = config::parse(&w.config).unwrap().config.dhcp;
    assert!(settings.enabled, "it does not run while DHCP is off");
    match cmd {
        DhcpCommand::Status {} => ok(DhcpReply::Status(dhcpproto::DhcpStatus {
            version: "0.5.0".into(),
            protocol: dhcpproto::PROTOCOL_VERSION,
            started: 1_800_000_000,
            scopes: settings
                .scopes
                .iter()
                .map(|s| dhcpproto::ScopeStatus {
                    name: s.name.clone(),
                    interface: s.interface.clone(),
                    device: Some("eth0".into()),
                    subnet: s.subnet.clone(),
                    state: ScopeState::Active,
                    since: 1_800_000_007,
                    server_ip: s.router,
                    pool_size: 100,
                    pool_used: 1,
                    fixed_used: 0,
                    pool_full: false,
                    other_servers: vec![],
                    last_check: None,
                    ntp: false,
                })
                .collect(),
            unknown_devices: w.unknown_devices.clone(),
        })),
        DhcpCommand::Leases {} => ok(DhcpReply::Leases {
            leases: w.leases.clone(),
        }),
        DhcpCommand::ForgetLease { ip } => {
            let before = w.leases.len();
            w.leases.retain(|l| l.ip != ip);
            ok(DhcpReply::LeaseForgotten {
                found: w.leases.len() < before,
            })
        }
        DhcpCommand::CheckServers {} => {
            w.dhcp_checks += 1;
            ok(DhcpReply::CheckStarted)
        }
        other @ DhcpCommand::WatchNames {} => panic!("unexpected command {other:?}"),
    }
}

impl Device {
    pub async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    /// `prepare` may put files into the data folder first.
    pub async fn start_with(prepare: impl FnOnce(&Path)) -> Self {
        Self::start_at(["127.0.0.1:0"; 2], prepare).await
    }

    /// With the addresses for HTTPS and HTTP.
    pub async fn start_at(at: [&str; 2], prepare: impl FnOnce(&Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let p = |name: &str| dir.path().join(name);
        std::fs::create_dir_all(p("ui/assets")).unwrap();
        std::fs::create_dir_all(p("api")).unwrap();
        std::fs::write(p("ui/index.html"), "<!doctype html><title>RuDDI</title>").unwrap();
        std::fs::write(p("ui/assets/app-1.js"), "export {}").unwrap();
        std::fs::create_dir_all(p("zoneinfo/Europe")).unwrap();
        std::fs::write(p("zoneinfo/Europe/Helsinki"), "TZif").unwrap();
        let maker = Assignment {
            prefix: 0x00_00_5e_00_00,
            bits: 24,
            name: "ICANN, IANA Department".into(),
        };
        std::fs::write(p("oui.bin"), oui::build(&[maker], 20_270_101).unwrap()).unwrap();
        std::fs::write(p("os-release"), "VERSION_ID=2027.01\nVARIANT_ID=rpi3-5\n").unwrap();
        prepare(dir.path());

        let world = Arc::new(Mutex::new(World {
            config: ruddi_common::config::DEFAULT_CONFIG_TOML.into(),
            generation: 1,
            ..World::default()
        }));
        let w = Arc::clone(&world);
        stand_in(p("sysd.sock"), ipc::MAX_FRAME, move |c| sysd(&w, c)).await;
        let (w, history) = (Arc::clone(&world), p("history.db"));
        stand_in(p("dnsd.sock"), dnsctl::MAX_FRAME, move |c| {
            dnsd(&w, &history, c)
        })
        .await;
        let w = Arc::clone(&world);
        stand_in(p("dhcpd.sock"), dhcpproto::MAX_REPLY, move |c| dhcpd(&w, c)).await;

        let paths = Paths {
            api_dir: p("api"),
            history_file: p("history.db"),
            ui_dir: p("ui"),
            sysd_socket: p("sysd.sock"),
            dnsd_socket: p("dnsd.sock"),
            dhcpd_socket: p("dhcpd.sock"),
            os_release: p("os-release"),
            zoneinfo: p("zoneinfo"),
            vendors: p("oui.bin"),
            neighbours,
        };
        let app = Arc::new(App::open(&paths, 512).unwrap());
        let names = ["ruddi".to_owned()];
        let tls = tls::load_or_create(&paths.api_dir, &names, &[]).unwrap();
        let (https, http) = (
            TcpListener::bind(at[0]).await.unwrap(),
            TcpListener::bind(at[1]).await.unwrap(),
        );
        let addresses = (https.local_addr().unwrap(), http.local_addr().unwrap());
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let limits = Limits {
            total: 32,
            per_client: 16,
        };
        tokio::spawn(server::serve(
            app,
            tls,
            vec![https],
            vec![http],
            limits,
            stopped,
        ));
        let connector = connector(&p("api/tls-cert.pem"), &[]);
        let doc = ruddi_apid::openapi::document().unwrap();
        Self {
            dir,
            world,
            https: addresses.0,
            http: addresses.1,
            connector,
            doc: serde_json::from_str(&doc).unwrap(),
            _stop: stop,
        }
    }

    pub fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    /// The owner gave the wired port this address earlier.
    pub fn fix_address(&self, address: &str, router: &str) {
        let mut w = self.world();
        let fixed = format!("mode = \"static\"\naddress = \"{address}\"\ngateway = \"{router}\"\n");
        // The first one is the wired port.
        w.config = w
            .config
            .replacen("\nmode = \"dhcp\"\n", &format!("\n{fixed}"), 1);
        w.generation += 1;
    }

    /// Paths and methods of the API.
    pub fn operations(&self) -> Vec<(String, String, bool)> {
        let mut out = Vec::new();
        for (path, item) in self.doc["paths"].as_object().unwrap() {
            for (method, op) in item.as_object().unwrap() {
                let open = op.get("security").is_some();
                out.push((method.to_uppercase(), path.clone(), open));
            }
        }
        out
    }

    pub async fn connect(&self, alpn: &[&[u8]]) -> tokio_rustls::client::TlsStream<TcpStream> {
        let stream = TcpStream::connect(self.https).await.unwrap();
        let connector = if alpn.is_empty() {
            self.connector.clone()
        } else {
            connector(&self.dir.path().join("api/tls-cert.pem"), alpn)
        };
        let name = rustls_pki_types::ServerName::try_from("ruddi").unwrap();
        connector.connect(name, stream).await.unwrap()
    }

    /// One request on a connection of its own.
    pub async fn send(&self, head: &str, body: &str) -> Answer {
        let mut s = self.connect(&[]).await;
        exchange(&mut s, head, body).await
    }

    /// One API call; `path` is below `/api/v1`.
    pub async fn call(&self, who: &Who, method: &str, path: &str, body: Option<Value>) -> Answer {
        let mut head = format!("{method} /api/v1{path} HTTP/1.1\r\nhost: ruddi\r\n");
        if let Some(c) = &who.cookie {
            head += &format!("cookie: other=1; {c}\r\n");
        }
        if let Some(c) = &who.csrf {
            head += &format!("x-csrf-token: {c}\r\n");
        }
        if let Some(t) = &who.token {
            head += &format!("authorization: Bearer {t}\r\n");
        }
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        if !body.is_empty() {
            head += "content-type: application/json\r\n";
        }
        let answer = self.send(&head, &body).await;
        self.check(method, path, &answer);
        answer
    }

    pub async fn get(&self, who: &Who, path: &str) -> Value {
        let a = self.call(who, "GET", path, None).await;
        assert_eq!(a.status, 200, "{path}: {a:?}");
        a.json()
    }

    /// A call that has to work.
    pub async fn ok(&self, who: &Who, method: &str, path: &str, body: Value) -> Value {
        let body = (!body.is_null()).then_some(body);
        let a = self.call(who, method, path, body).await;
        assert!(a.status.is_success(), "{method} {path}: {a:?}");
        if a.body.is_empty() {
            Value::Null
        } else {
            a.json()
        }
    }

    /// Signs the first admin in.
    pub async fn claim(&self) -> Who {
        let body = json!({ "setupCode": SETUP_CODE, "username": "jo", "password": PASSWORD });
        let a = self
            .call(&Who::default(), "POST", "/setup/claim", Some(body))
            .await;
        assert_eq!(a.status, 201, "{a:?}");
        who(&a)
    }

    pub async fn login(&self, name: &str, password: &str) -> Answer {
        let body = json!({ "username": name, "password": password });
        self.call(&Who::default(), "POST", "/auth/login", Some(body))
            .await
    }

    /// Compares an answer with the contract.
    fn check(&self, method: &str, path: &str, answer: &Answer) {
        let path = path.split('?').next().unwrap();
        let asked: Vec<_> = format!("/api/v1{path}")
            .split('/')
            .map(str::to_owned)
            .collect();
        let paths = self.doc["paths"].as_object().unwrap();
        let fits = |p: &str| {
            let parts: Vec<_> = p.split('/').collect();
            parts.len() == asked.len()
                && parts
                    .iter()
                    .zip(&asked)
                    .all(|(p, a)| p == a || p.starts_with('{'))
        };
        let Some((_, item)) = paths
            .iter()
            .filter(|(p, _)| fits(p))
            .min_by_key(|(p, _)| p.contains('{'))
        else {
            return;
        };
        let Some(op) = item.get(method.to_lowercase()) else {
            return;
        };
        if answer.status == 429 || answer.status.is_server_error() {
            return;
        }
        let response = &op["responses"][answer.status.as_str()];
        assert!(
            !response.is_null(),
            "{method} {path}: undocumented {answer:?}"
        );
        let response = self.target(response);
        match response.get("content").and_then(Value::as_object) {
            None => assert!(answer.body.is_empty(), "{method} {path}: {answer:?}"),
            Some(content) => {
                let (kind, media) = content.iter().next().unwrap();
                assert_eq!(&answer.headers["content-type"], kind, "{method} {path}");
                if !kind.ends_with("json") {
                    return;
                }
                let mut errors = Vec::new();
                self.fits(&media["schema"], &answer.json(), "", &mut errors);
                assert!(errors.is_empty(), "{method} {path}: {errors:?}\n{answer:?}");
            }
        }
    }

    fn target<'a>(&'a self, schema: &'a Value) -> &'a Value {
        match schema.get("$ref").and_then(Value::as_str) {
            Some(r) => self.target(self.doc.pointer(r.strip_prefix('#').unwrap()).unwrap()),
            None => schema,
        }
    }

    /// The parts of JSON Schema that the document uses.
    fn fits(&self, schema: &Value, v: &Value, at: &str, errors: &mut Vec<String>) {
        let schema = self.target(schema);
        for key in ["oneOf", "anyOf"] {
            if let Some(all) = schema.get(key).and_then(Value::as_array) {
                let ok = all.iter().any(|s| {
                    let mut e = Vec::new();
                    self.fits(s, v, at, &mut e);
                    e.is_empty()
                });
                if !ok {
                    errors.push(format!("{at}: no {key} fits {v}"));
                }
                return;
            }
        }
        if let Some(allowed) = schema.get("enum").and_then(Value::as_array)
            && !allowed.contains(v)
        {
            errors.push(format!("{at}: {v} is not in {allowed:?}"));
        }
        let types: Vec<&str> = match &schema["type"] {
            Value::String(t) => vec![t],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => return,
        };
        let is = match v {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(n) if n.is_f64() => "number",
            Value::Number(_) if types.contains(&"number") => "number",
            Value::Number(_) => "integer",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        if !types.contains(&is) {
            errors.push(format!("{at}: {v} is not {types:?}"));
            return;
        }
        match v {
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.fits(&schema["items"], item, &format!("{at}/{i}"), errors);
                }
            }
            Value::Object(o) => {
                let known = schema["properties"].as_object().unwrap();
                for (k, v) in o {
                    match known.get(k) {
                        Some(s) => self.fits(s, v, &format!("{at}/{k}"), errors),
                        None => errors.push(format!("{at}/{k} is not documented")),
                    }
                }
                for k in schema["required"].as_array().into_iter().flatten() {
                    if !o.contains_key(k.as_str().unwrap()) {
                        errors.push(format!("{at}/{k} is missing"));
                    }
                }
            }
            _ => {}
        }
    }
}

/// The session that an answer started.
pub fn who(a: &Answer) -> Who {
    let cookie = a.headers.get("set-cookie").unwrap();
    assert!(cookie.starts_with("__Host-ruddi_session="), "{cookie}");
    assert!(
        cookie.ends_with("; Path=/; Secure; HttpOnly; SameSite=Strict"),
        "{cookie}"
    );
    Who {
        cookie: cookie.split(';').next().map(str::to_owned),
        csrf: Some(a.json()["csrfToken"].as_str().unwrap().to_owned()),
        token: None,
    }
}

fn connector(cert: &Path, alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    // The device's own certificate is the only one trusted, so the tests
    // also show that a client can pin it.
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read(cert).unwrap();
    for c in rustls_pki_types::CertificateDer::pem_slice_iter(&pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// One HTTP/1.1 request; the connection ends with it.
pub async fn exchange<S>(s: &mut S, head: &str, body: &str) -> Answer
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let request = format!(
        "{head}connection: close\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    // Without a close_notify the data is still all there.
    let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut raw))
        .await
        .unwrap();
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no answer: {raw:?}"));
    let text = String::from_utf8(raw[..end].to_vec()).unwrap();
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap();
    Answer {
        status: status.parse().unwrap(),
        headers: lines
            .filter_map(|l| l.split_once(": "))
            .map(|(k, v)| (k.to_lowercase(), v.to_owned()))
            .collect(),
        body: raw[end + 4..].to_vec(),
    }
}

/// Waits for something that happens a moment later.
pub async fn until(what: &str, mut is: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// One entry of the query log.
pub fn query(id: u64, time_ms: i64, client: &str, qname: &str, status: QueryStatus) -> LoggedQuery {
    LoggedQuery {
        id,
        record: QueryRecord {
            time_ms,
            client: client.parse().unwrap(),
            mac: client
                .ends_with(".2")
                .then(|| "aa:bb:cc:dd:ee:02".parse().unwrap()),
            group: None,
            qname: qname.into(),
            qtype: 1,
            status,
            reason: (status == QueryStatus::Blocked)
                .then(|| Reason::from_source(ReasonKind::Rule, "7")),
            upstream: None,
            latency_us: Some(1500),
            rcode: 0,
            dnssec: Dnssec::Unknown,
        },
    }
}
