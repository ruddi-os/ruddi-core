//! `ruddi-sysd provision`: runs once in every start, after `/data` is
//! mounted and before the network and every other service
//! (plan section 4.5; the user's view is in `docs/provisioning.md`).
//!
//! In this order:
//!
//! 1. bring back a damaged `/data`,
//! 2. do a factory reset that was asked for,
//! 3. until an administrator exists: take over `provision.toml` from the
//!    boot selection partition, or show a setup code.
//!
//! The device must start whatever happens here, so every problem is logged
//! and the next step goes on.

use std::io;
use std::path::Path;

use ruddi_common::config::{self, ConfigError, Problem, Store};
use ruddi_common::{fsutil, passwd, password, paths};
use toml_edit::{DocumentMut, Item, Table};

use crate::bootsel::{Bootsel, Mounted, is_mounted};
use crate::collect::SysRoot;
use crate::datapart::{self, Recovered};
use crate::setup::{self, Files};
use crate::state::{Paths, Tools};
use crate::{network, reset, state};

/// Names accepted for the file: Windows hides extensions, so `.txt` is
/// easily added by mistake.
const PROVISION_FILES: [&str; 2] = ["provision.toml", "provision.toml.txt"];
const ERROR_FILE: &str = "provision-error.txt";
const DEFAULT_ADMIN: &str = "admin";

/// Everything `provision` needs to know.
#[derive(Debug, Clone)]
pub struct Env {
    pub paths: Paths,
    pub root: SysRoot,
    pub tools: Tools,
    pub bootsel: Bootsel,
    pub run_dir: std::path::PathBuf,
    /// `/data` is a mounted partition (false: a plain directory, in tests).
    pub data_is_partition: bool,
}

/// Runs every step. Never fails.
pub fn run(env: &Env) {
    let mut data_ok = true;
    if env.data_is_partition && !data_mounted(env) {
        data_ok = match datapart::recover(&env.root, &env.tools, &env.run_dir, true) {
            Ok(Recovered::Repaired) => {
                tracing::warn!("the data partition was repaired");
                true
            }
            Ok(Recovered::Recreated(n)) => {
                tracing::error!(files = n, "the data partition was made again");
                true
            }
            Err(e) => {
                tracing::error!(error = %e, "the data partition cannot be used");
                false
            }
        };
    }
    // Look at the FAT once; nearly every start ends here.
    let mut found = match look(env) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %e, "cannot read the boot selection partition");
            Found::default()
        }
    };
    if data_ok {
        factory_reset(env, &mut found);
    }
    let code = if data_ok { set_up(env, &found) } else { None };
    if let Err(e) = setup::write_issue(&env.root, code.as_deref(), None) {
        tracing::warn!(error = %e, "could not write the console text");
    }
}

fn data_mounted(env: &Env) -> bool {
    env.root
        .read("/proc/self/mountinfo")
        .is_some_and(|m| is_mounted(&m, &env.paths.data_dir))
}

/// What is on the boot selection partition.
#[derive(Debug, Default)]
struct Found {
    reset_flags: Vec<&'static str>,
    provision: Option<(&'static str, Result<String, String>)>,
    setup_code: Option<String>,
    error_text: Option<String>,
}

fn look(env: &Env) -> io::Result<Found> {
    let m = env.bootsel.mount(&env.root, false)?;
    let read = |name: &str| {
        fsutil::read_untrusted(&m.path(name), config::MAX_CONFIG_BYTES)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .ok()
    };
    let provision = PROVISION_FILES.into_iter().find_map(|name| {
        let bytes = fsutil::read_untrusted(&m.path(name), config::MAX_CONFIG_BYTES);
        match bytes {
            Ok(b) => Some((
                name,
                String::from_utf8(b).map_err(|_| "the file is not UTF-8 text".to_owned()),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => Some((name, Err(e.to_string()))),
        }
    });
    Ok(Found {
        reset_flags: reset::BOOTSEL_FLAGS
            .into_iter()
            .filter(|f| m.path(f).exists())
            .collect(),
        provision,
        setup_code: read(setup::BOOTSEL_FILE),
        error_text: read(ERROR_FILE),
    })
}

fn writable(env: &Env) -> io::Result<Mounted> {
    env.bootsel.mount(&env.root, true)
}

// --- Factory reset -------------------------------------------------------

fn factory_reset(env: &Env, found: &mut Found) {
    let data = &env.paths.data_dir;
    if !found.reset_flags.is_empty() {
        // The marker first, then the flag goes: a power cut in between
        // repeats the reset instead of losing it. If the flag cannot be
        // removed, the device would be erased at every start: do nothing.
        let taken = reset::request(data, None).and_then(|()| {
            let m = writable(env)?;
            found
                .reset_flags
                .iter()
                .try_for_each(|f| m.remove(f).map(|_| ()))
        });
        if let Err(e) = taken {
            tracing::error!(error = %e, "cannot take over the factory reset file; no reset");
            let _ = reset::cancel(data);
        }
    }
    if !reset::requested(data) {
        return;
    }
    tracing::warn!("factory reset: erasing all settings and data");
    let kept = reset::Kept::read(data);
    if let Err(e) = reset::erase(data) {
        tracing::error!(error = %e, "factory reset: not everything could be erased");
        let again = env.data_is_partition
            && rustix::mount::unmount(data, rustix::mount::UnmountFlags::empty()).is_ok();
        let made = again.then(|| datapart::recover(&env.root, &env.tools, &env.run_dir, false));
        match made {
            Some(Ok(_)) => {
                tracing::warn!("factory reset: made a new data partition");
                if let Some(Err(e)) = kept.map(|k| k.restore(data)) {
                    tracing::error!(error = %e, "could not keep the network settings");
                }
            }
            other => {
                tracing::error!(result = ?other, "factory reset incomplete");
                // Do not erase again and again at every start.
                let _ = reset::cancel(data);
            }
        }
    }
    tracing::warn!("factory reset finished");
}

// --- First setup ---------------------------------------------------------

/// Returns the setup code to show, if one is needed.
fn set_up(env: &Env, found: &Found) -> Option<String> {
    let files = Files::new(&env.paths.data_dir);
    if files.is_done() {
        if let Some((name, _)) = &found.provision {
            tracing::warn!("{name} ignored: this device is set up already");
            report(
                env,
                found,
                Some(
                    "This device is set up already, so the file was not used. A factory reset makes it start again.",
                ),
            );
        }
        remove_code_file(env, found);
        return None;
    }
    if let Some((name, text)) = &found.provision {
        let result = text
            .as_ref()
            .map_err(|e| vec![e.clone()])
            .and_then(|t| apply(env, t));
        match result {
            Ok(()) => {
                tracing::info!("{name} applied");
                // If this fails, the same settings are applied again at the
                // next start, until the administrator exists.
                if let Err(e) = writable(env).and_then(|m| m.erase(name)) {
                    tracing::error!(error = %e, "could not remove {name}");
                }
                report(env, found, None);
            }
            Err(problems) => {
                for p in &problems {
                    tracing::error!("{name}: {p}");
                }
                report(env, found, Some(&problems.join("\r\n")));
            }
        }
    } else {
        report(env, found, None);
    }
    if files.admin.exists() || !setup::has_web_setup(&env.root) {
        remove_code_file(env, found);
        return None;
    }
    match show_code(env, found, &files) {
        Ok(code) => Some(code),
        Err(e) => {
            tracing::error!(error = %e, "no setup code");
            None
        }
    }
}

/// Makes the code at the first start and keeps it until the setup is done.
fn show_code(env: &Env, found: &Found, files: &Files) -> io::Result<String> {
    let code = match files.read_code() {
        Some(c) => c,
        None => {
            let c = setup::new_code()?;
            if let Some(dir) = files.code.parent() {
                state::create_dir(dir, 0o700)?;
            }
            fsutil::write_atomic(&files.code, c.as_bytes(), 0o600)?;
            c
        }
    };
    let host = Store::new(&env.paths.config_dir())
        .load()
        .parsed
        .config
        .system
        .hostname;
    let text = setup::bootsel_text(&code, &host);
    if found.setup_code.as_deref() != Some(text.as_str())
        && let Err(e) = writable(env).and_then(|m| m.write(setup::BOOTSEL_FILE, &text))
    {
        // The console still shows it.
        tracing::warn!(error = %e, "could not write {}", setup::BOOTSEL_FILE);
    }
    Ok(code)
}

fn remove_code_file(env: &Env, found: &Found) {
    if found.setup_code.is_some()
        && let Err(e) = writable(env).and_then(|m| m.remove(setup::BOOTSEL_FILE))
    {
        tracing::warn!(error = %e, "could not remove {}", setup::BOOTSEL_FILE);
    }
}

/// Writes, replaces or removes `provision-error.txt`; the FAT is only
/// written when something changes.
fn report(env: &Env, found: &Found, problems: Option<&str>) {
    let text = problems.map(|p| format!("provision.toml was not used:\r\n\r\n{p}\r\n"));
    if text == found.error_text {
        return;
    }
    let done = writable(env).and_then(|m| match &text {
        Some(t) => m.write(ERROR_FILE, t),
        None => m.remove(ERROR_FILE).map(|_| ()),
    });
    if let Err(e) = done {
        tracing::warn!(error = %e, "could not write {ERROR_FILE}");
    }
}

// --- provision.toml ------------------------------------------------------

/// What `provision.toml` holds besides settings.
#[derive(Debug, Default, PartialEq)]
struct Extras {
    admin: Option<Admin>,
    wifi_passphrase: Option<String>,
}

#[derive(Debug, PartialEq)]
struct Admin {
    username: String,
    password: AdminPassword,
}

#[derive(Debug, PartialEq)]
enum AdminPassword {
    Plain(String),
    Hash(String),
}

/// Checks everything first, then stores: a file with one mistake changes
/// nothing.
fn apply(env: &Env, text: &str) -> Result<(), Vec<String>> {
    let one = |e: String| vec![e];
    let (overlay, extras) = read(text).map_err(one)?;
    let admin = extras.admin.map(hash_admin).transpose().map_err(one)?;

    let store = Store::new(&env.paths.config_dir());
    state::create_dir(&env.paths.config_dir(), 0o750).map_err(|e| one(e.to_string()))?;
    let current = store.load().parsed;
    let merged = lay_over(&current.doc, &overlay);
    let net = env.paths.net();
    let stored = network::read_passphrase(&net).ok().flatten();
    let passphrase = extras.wifi_passphrase.as_deref();
    state::check_text(&env.root, stored.as_deref(), &merged, passphrase).map_err(problems)?;

    if let Some(p) = passphrase {
        network::write_passphrase(&net, p).map_err(|e| one(e.to_string()))?;
    }
    store.apply(&current, &merged, None).map_err(problems)?;
    if let Some((username, hash)) = admin {
        write_admin(env, &username, &hash).map_err(|e| one(e.to_string()))?;
    }
    Ok(())
}

/// The file as settings to lay over the present ones, and what does not
/// belong into `config.toml`.
fn read(text: &str) -> Result<(DocumentMut, Extras), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut overlay: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| e.to_string())?;
    let extras = take_extras(&mut overlay)?;
    Ok((overlay, extras))
}

fn lay_over(current: &DocumentMut, overlay: &DocumentMut) -> String {
    let mut doc = current.clone();
    merge(doc.as_table_mut(), overlay.as_table());
    doc.to_string()
}

/// The settings that `text`, a `provision.toml`, makes of `current`. Reads
/// and writes no file (fuzz target `provision_file`).
pub fn settings(current: &DocumentMut, text: &str) -> Result<String, String> {
    Ok(lay_over(current, &read(text)?.0))
}

fn problems(e: ConfigError) -> Vec<String> {
    match e {
        ConfigError::Invalid(list) => list
            .into_iter()
            .map(|Problem { path, message }| {
                // The name used in this file.
                let path = if path == "wifi_passphrase" {
                    "network.wifi.passphrase".into()
                } else {
                    path
                };
                format!("{path}: {message}")
            })
            .collect(),
        other => vec![other.to_string()],
    }
}

fn take_extras(doc: &mut DocumentMut) -> Result<Extras, String> {
    let mut out = Extras::default();
    if let Some(item) = doc.remove("admin") {
        out.admin = Some(read_admin(&item)?);
    }
    for key in ["generation", "schema"] {
        doc.remove(key);
    }
    let wifi = doc
        .get_mut("network")
        .and_then(Item::as_table_like_mut)
        .and_then(|n| n.get_mut("wifi"))
        .and_then(Item::as_table_like_mut);
    if let Some(w) = wifi {
        if let Some(p) = w.remove("passphrase") {
            let p = p.as_str().ok_or("network.wifi.passphrase: must be text")?;
            out.wifi_passphrase = Some(p.to_owned());
        }
        // Whoever names a network wants to use it.
        if w.contains_key("ssid") && !w.contains_key("enabled") {
            w.insert("enabled", toml_edit::value(true));
        }
    }
    Ok(out)
}

fn read_admin(item: &Item) -> Result<Admin, String> {
    let table = item.as_table_like().ok_or("admin: must be a section")?;
    let mut username = DEFAULT_ADMIN.to_owned();
    let (mut plain, mut hashed) = (None, None);
    for (key, value) in table.iter() {
        let text = value
            .as_str()
            .ok_or_else(|| format!("admin.{key}: must be text"))?
            .to_owned();
        match key {
            "username" => username = text,
            "password" => plain = Some(text),
            "password_hash" => hashed = Some(text),
            _ => return Err(format!("admin.{key}: unknown setting")),
        }
    }
    let name_ok = (1..=32).contains(&username.len())
        && username
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && username.starts_with(|c: char| c.is_ascii_lowercase());
    if !name_ok {
        return Err(
            "admin.username: use 1 to 32 of a-z, 0-9, '.', '_' and '-', starting with a letter"
                .into(),
        );
    }
    let password = match (plain, hashed) {
        (Some(p), None) => AdminPassword::Plain(p),
        (None, Some(h)) => AdminPassword::Hash(h),
        (None, None) => return Err("admin.password: missing".into()),
        (Some(_), Some(_)) => {
            return Err("admin: give either password or password_hash, not both".into());
        }
    };
    Ok(Admin { username, password })
}

fn hash_admin(a: Admin) -> Result<(String, String), String> {
    let hash = match a.password {
        AdminPassword::Plain(p) => {
            password::check_new(&p).map_err(|e| format!("admin.password: {e}"))?;
            password::hash(&p).map_err(|e| format!("admin.password: {e}"))?
        }
        AdminPassword::Hash(h) if password::is_hash(&h) => h,
        AdminPassword::Hash(_) => {
            return Err(
                "admin.password_hash: must be an Argon2id hash ($argon2id$v=19$...)".into(),
            );
        }
    };
    Ok((a.username, hash))
}

/// Tables are joined, everything else is replaced.
fn merge(base: &mut Table, over: &Table) {
    for (key, item) in over {
        match (base.get_mut(key).and_then(Item::as_table_mut), item) {
            (Some(b), Item::Table(o)) => merge(b, o),
            (Some(b), Item::Value(v)) if v.is_inline_table() => {
                let t = item.clone().into_table().unwrap_or_default();
                merge(b, &t);
            }
            _ => {
                base.insert(key, item.clone());
            }
        }
    }
}

/// Hands the administrator over to `ruddi-apid`, which creates the account
/// at its start and removes the file.
fn write_admin(env: &Env, username: &str, hash: &str) -> io::Result<()> {
    let files = Files::new(&env.paths.data_dir);
    let ids = env.root.read("/etc/passwd").and_then(|p| {
        let uid = passwd::uid_of(&p, paths::users::API)?;
        let gid = env
            .root
            .read("/etc/group")
            .and_then(|g| passwd::gid_of(&g, paths::users::API))
            .unwrap_or(uid);
        Some((uid, gid))
    });
    let dir = files.admin.parent().unwrap_or(Path::new("/"));
    state::create_dir(dir, 0o700)?;
    if let Some((uid, gid)) = ids {
        std::os::unix::fs::chown(dir, Some(uid), Some(gid))?;
    }
    let json = serde_json::json!({
        "format": 1,
        "username": username,
        "password_hash": hash,
    });
    fsutil::write_atomic_with(&files.admin, 0o600, |f| {
        if let Some((uid, gid)) = ids {
            rustix::fs::fchown(
                &*f,
                Some(rustix::fs::Uid::from_raw(uid)),
                Some(rustix::fs::Gid::from_raw(gid)),
            )?;
        }
        io::Write::write_all(f, json.to_string().as_bytes())
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Device {
        dir: tempfile::TempDir,
        env: Env,
    }

    impl Device {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let at = |p: &str| dir.path().join(p);
            for d in ["data/state", "bootsel", "root/usr/bin", "run"] {
                std::fs::create_dir_all(at(d)).unwrap();
            }
            std::fs::write(at("root/usr/bin/ruddi-apid"), "").unwrap();
            let env = Env {
                paths: Paths {
                    data_dir: at("data"),
                    networkd_dir: at("run/networkd"),
                    ..Paths::default()
                },
                root: SysRoot::new(at("root")),
                tools: Tools::default(),
                bootsel: Bootsel::Dir(at("bootsel")),
                run_dir: at("run"),
                data_is_partition: false,
            };
            Self { dir, env }
        }
        fn path(&self, p: &str) -> PathBuf {
            self.dir.path().join(p)
        }
        fn put(&self, p: &str, text: &str) {
            std::fs::write(self.path(p), text).unwrap();
        }
        fn read(&self, p: &str) -> Option<String> {
            std::fs::read_to_string(self.path(p)).ok()
        }
        fn start(&self) {
            run(&self.env);
        }
        fn config(&self) -> config::Config {
            Store::new(&self.env.paths.config_dir())
                .load()
                .parsed
                .config
        }
        fn issue(&self) -> String {
            self.read("root/run/issue.d/50-ruddi.issue").unwrap()
        }
        /// What `ruddi-apid` leads to when it has an administrator.
        fn claim(&self) {
            setup::Setup::new(&self.path("data")).finish().unwrap();
        }
    }

    #[test]
    fn a_new_device_shows_one_code_everywhere_until_it_is_claimed() {
        let d = Device::new();
        d.start();
        let code = d.read("data/secrets/setup-code").unwrap();
        assert!(d.issue().contains(&code));
        assert!(d.read("bootsel/setup-code.txt").unwrap().contains(&code));
        d.start();
        assert_eq!(d.read("data/secrets/setup-code").unwrap(), code);
        d.claim();
        d.start();
        assert!(!d.path("bootsel/setup-code.txt").exists());
        assert!(!d.path("data/secrets/setup-code").exists());
        assert!(!d.issue().contains("setup code"));
    }

    #[test]
    fn no_code_without_the_web_interface() {
        let d = Device::new();
        std::fs::remove_file(d.path("root/usr/bin/ruddi-apid")).unwrap();
        d.start();
        assert!(!d.path("data/secrets/setup-code").exists());
        assert!(!d.path("bootsel/setup-code.txt").exists());
    }

    const FULL: &str = r#"
[admin]
password = "correct horse battery"

[system]
hostname = "pihuone"

[network.wifi]
country = "FI"
ssid = "Koti"
passphrase = "salainen-sana"
"#;

    #[test]
    fn provision_file_sets_everything_and_disappears() {
        let d = Device::new();
        // As Windows Notepad saves it.
        let text = format!("\u{feff}{}", FULL.replace('\n', "\r\n"));
        d.put("bootsel/provision.toml.txt", &text);
        d.start();
        assert!(!d.path("bootsel/provision.toml.txt").exists());
        assert!(!d.path("bootsel/provision-error.txt").exists());
        let c = d.config();
        assert_eq!(c.system.hostname, "pihuone");
        assert!(c.network.wifi.enabled);
        assert_eq!(c.network.wifi.ssid.as_deref(), Some("Koti"));
        assert_eq!(d.read("data/secrets/wifi.psk").unwrap(), "salainen-sana");
        let stored = d.read("data/config/config.toml").unwrap();
        assert!(!stored.contains("salainen") && !stored.contains("horse"));
        assert!(
            stored.contains("# "),
            "the comments of the default file stay"
        );
        let admin: serde_json::Value =
            serde_json::from_str(&d.read("data/api/provision.json").unwrap()).unwrap();
        assert_eq!(admin["format"], 1);
        assert_eq!(admin["username"], "admin");
        let hash = admin["password_hash"].as_str().unwrap();
        assert!(password::verify("correct horse battery", hash));
        // The administrator exists, so no code is shown.
        assert!(!d.path("bootsel/setup-code.txt").exists());
        assert!(!d.issue().contains("setup code"));
        // Not applied twice.
        d.claim();
        d.start();
        assert_eq!(d.config().system.hostname, "pihuone");
    }

    #[test]
    fn settings_without_an_admin_still_need_the_code() {
        let d = Device::new();
        d.put(
            "bootsel/provision.toml",
            "system = { timezone = \"UTC\", hostname = \"x1\" }\n",
        );
        d.start();
        assert_eq!(d.config().system.hostname, "x1");
        assert!(d.path("bootsel/setup-code.txt").exists());
        assert!(!d.path("bootsel/provision.toml").exists());
        let text = d.read("bootsel/setup-code.txt").unwrap();
        assert!(text.contains("http://x1.local"));
    }

    #[test]
    fn a_mistake_changes_nothing_and_is_explained() {
        for (text, reason) in [
            ("[admin]\npassword = \"short\"\n", "at least 12"),
            ("[admin]\nusername = \"me\"\n", "admin.password: missing"),
            (
                "[admin]\npassword = \"long enough 123\"\nx = \"y\"\n",
                "admin.x",
            ),
            ("[admin]\npassword_hash = \"$6$abc\"\n", "Argon2id"),
            ("[system]\nhostname = \"not valid\"\n", "system.hostname"),
            ("[system\n", "expected"),
            (
                "[network.wifi]\nssid = \"a\"\ncountry = \"FI\"\n",
                "network.wifi.passphrase",
            ),
        ] {
            let d = Device::new();
            d.put("bootsel/provision.toml", text);
            d.start();
            let error = d.read("bootsel/provision-error.txt").unwrap();
            assert!(error.contains(reason), "{text}: {error}");
            assert_eq!(d.read("bootsel/provision.toml").as_deref(), Some(text));
            assert_eq!(d.config().system.hostname, "ruddi");
            assert!(!d.path("data/api/provision.json").exists());
            assert!(d.path("bootsel/setup-code.txt").exists(), "a way in stays");
            // Corrected: the message goes away.
            d.put("bootsel/provision.toml", "[system]\nhostname = \"ok\"\n");
            d.start();
            assert!(!d.path("bootsel/provision-error.txt").exists());
            assert_eq!(d.config().system.hostname, "ok");
        }
    }

    #[test]
    fn ignored_after_the_setup() {
        let d = Device::new();
        d.start();
        d.claim();
        d.put("bootsel/provision.toml", FULL);
        d.start();
        assert_eq!(d.config().system.hostname, "ruddi");
        assert!(d.path("bootsel/provision.toml").exists());
        assert!(
            d.read("bootsel/provision-error.txt")
                .unwrap()
                .contains("set up already")
        );
    }

    #[test]
    fn factory_reset_file_erases_once_and_a_new_setup_begins() {
        let d = Device::new();
        d.put("bootsel/provision.toml", FULL);
        d.start();
        d.claim();
        d.put("data/state/last-time", "1800000000");
        d.put("bootsel/factory-reset.txt", "");
        d.start();
        assert!(!d.path("bootsel/factory-reset.txt").exists());
        assert!(!reset::requested(&d.path("data")));
        assert_eq!(d.config().system.hostname, "ruddi");
        assert!(!d.path("data/api").exists());
        assert!(d.path("data/state/last-time").exists());
        let code = d.read("data/secrets/setup-code").unwrap();
        assert!(d.issue().contains(&code));
        // A later start does not erase again.
        d.start();
        assert_eq!(d.read("data/secrets/setup-code").unwrap(), code);
    }

    #[test]
    fn reset_and_provision_in_one_start() {
        let d = Device::new();
        d.start();
        d.claim();
        d.put("bootsel/factory-reset", "");
        d.put("bootsel/provision.toml", FULL);
        d.start();
        assert_eq!(d.config().system.hostname, "pihuone");
        assert!(d.path("data/api/provision.json").exists());
    }

    #[test]
    fn an_unreadable_partition_does_not_stop_the_start() {
        let mut d = Device::new();
        d.env.bootsel = Bootsel::Partition {
            run_dir: d.path("run"),
        };
        d.start();
        assert!(d.path("data/secrets/setup-code").exists());
        assert!(d.issue().contains("setup code"));
    }
}
