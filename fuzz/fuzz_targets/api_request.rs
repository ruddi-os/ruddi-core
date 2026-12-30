//! Any request to the web API, signed in as an administrator, with a
//! stand-in for `ruddi-sysd`. No request may end in a panic or in "internal
//! error", and every change of the settings must at least be TOML.
//!
//! Input: method, whether to sign in, then `path\nbody`.
#![no_main]

use std::cell::RefCell;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use http::{Method, Request, StatusCode};
use libfuzzer_sys::fuzz_target;
use ruddi_apid::accounts::{Role, TokenScope};
use ruddi_apid::auth::{Local, Peer};
use ruddi_apid::server;
use ruddi_apid::state::{App, Paths};
use ruddi_common::ipc::tokio_io;
use ruddi_common::{config, ipc, proto};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tower_service::Service as _;

const CONFIG: &str = r#"
[dns]
upstreams = ["9.9.9.9"]
records = [{ name = "nas", type = "A", value = "192.168.1.10" }]
groups = [{ id = "kids", name = "Kids" }]
clients = [{ match = "10.0.0.0/8", groups = ["kids"] }]
lists = [{ name = "ads", url = "https://example.org/ads.txt" }]
rules = [{ id = 1, action = "deny", match = "subtree", value = "example.org", groups = ["default"] }]
[dhcp]
[[dhcp.scopes]]
name = "lan"
interface = "ethernet"
subnet = "192.168.1.0/24"
range_start = "192.168.1.100"
range_end = "192.168.1.199"
router = "192.168.1.1"
[[dhcp.hosts]]
mac = "02:00:00:00:00:01"
name = "nas"
ip = "192.168.1.10"
"#;

const METHODS: [Method; 6] = [
    Method::GET,
    Method::POST,
    Method::PATCH,
    Method::PUT,
    Method::DELETE,
    Method::HEAD,
];

fn answer(cmd: proto::Command) -> Value {
    match cmd {
        proto::Command::GetConfig {} => json!({ "ok": {
            "type": "config", "text": CONFIG, "generation": 7, "source": "current", "problems": [],
        }}),
        proto::Command::ApplyConfig { text, .. } => match config::parse(&text) {
            Ok(_) => json!({ "ok": { "type": "config_applied", "generation": 8 } }),
            Err(config::ConfigError::Invalid(problems)) => json!({ "error": {
                "code": "invalid", "message": "invalid", "problems": problems,
            }}),
            Err(e) => panic!("the API made a config that is not one: {e}\n{text}"),
        },
        _ => json!({ "error": { "code": "conflict", "message": "busy", "problems": [] } }),
    }
}

async fn sysd(listener: UnixListener) {
    while let Ok((mut s, _)) = listener.accept().await {
        tokio::spawn(async move {
            while let Ok(Some(mut r)) =
                tokio_io::read_frame::<_, Value>(&mut s, ipc::MAX_FRAME).await
            {
                let mut reply = answer(serde_json::from_value(r["cmd"].take()).expect("command"));
                reply["id"] = r["id"].clone();
                if tokio_io::write_frame(&mut s, &reply, ipc::MAX_FRAME).await.is_err() {
                    return;
                }
            }
        });
    }
}

struct Setup {
    rt: tokio::runtime::Runtime,
    router: axum::Router,
    token: String,
}

fn setup() -> Setup {
    let dir: PathBuf = std::env::temp_dir().join(format!("ruddi-fuzz-api-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let at = |p: &str| dir.join(p);
    std::fs::create_dir_all(at("api")).expect("directory");
    std::fs::create_dir_all(at("ui/assets")).expect("directory");
    std::fs::write(at("ui/index.html"), "<!doctype html>").expect("write");
    std::fs::write(at("ui/assets/app.js"), "1").expect("write");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _in = rt.enter();
    tokio::spawn(sysd(UnixListener::bind(at("sysd.sock")).expect("bind")));
    let app = App::open(
        &Paths {
            api_dir: at("api"),
            history_file: at("history.db"),
            ui_dir: at("ui"),
            sysd_socket: at("sysd.sock"),
            dnsd_socket: at("dnsd.sock"),
            dhcpd_socket: at("dhcpd.sock"),
            os_release: Path::new("/etc/os-release").into(),
            zoneinfo: at("zoneinfo"),
            vendors: at("oui.bin"),
            neighbours: || Ok(Vec::new()),
        },
        256,
    )
    .expect("app");
    let token = app
        .accounts
        .update(|f| {
            // No password fits this, so nothing spends time on hashing.
            f.add_user("admin", Role::Admin, "$argon2id$".into())?;
            f.add_token("fuzz", TokenScope::Admin, "admin", None)
        })
        .expect("account");
    let router = server::router(Arc::new(app));
    drop(_in);
    Setup { rt, router, token: token.1 }
}

thread_local! {
    static SETUP: RefCell<Setup> = RefCell::new(setup());
}

fuzz_target!(|data: &[u8]| {
    let [method, signed_in, rest @ ..] = data else { return };
    let cut = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
    let (path, body) = rest.split_at(cut);
    let body = body.get(1..).unwrap_or_default().to_vec();
    let Ok(path) = std::str::from_utf8(path) else { return };
    let method = METHODS[usize::from(*method) % METHODS.len()].clone();
    SETUP.with_borrow_mut(|s| {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if signed_in % 4 != 0 {
            request = request.header("authorization", format!("Bearer {}", s.token));
        }
        let Ok(mut request) = request.body(Body::from(body)) else { return };
        request.extensions_mut().insert(Peer(IpAddr::from([192, 168, 1, 50])));
        request.extensions_mut().insert(Local(IpAddr::from([192, 168, 1, 2])));
        let response = s.rt.block_on(s.router.call(request)).expect("infallible");
        assert_ne!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    });
});
