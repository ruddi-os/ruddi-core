//! A release from the build to the server, with throwaway keys and small
//! bundles. Needs `rauc`, `minisign` and `openssl`; without them the test
//! says so and passes, unless `RUDDI_NEED_RELEASE_TOOLS` is set.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;

struct World {
    dir: tempfile::TempDir,
}

impl World {
    fn new() -> Option<Self> {
        for tool in ["rauc", "minisign", "openssl", "mksquashfs"] {
            let found = Command::new("sh")
                .args(["-c", &format!("command -v {tool}")])
                .output()
                .unwrap();
            if !found.status.success() {
                assert!(
                    std::env::var_os("RUDDI_NEED_RELEASE_TOOLS").is_none(),
                    "{tool} is missing"
                );
                eprintln!("skipped: {tool} is not installed");
                return None;
            }
        }
        let w = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        w.build_keys();
        Some(w)
    }

    fn at(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    /// The throwaway certificate every build signs its bundle with.
    fn build_keys(&self) {
        let ok = Command::new("openssl")
            .args(["req", "-new", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=build"])
            .args(["-addext", "extendedKeyUsage=codeSigning", "-keyout"])
            .arg(self.at("build.key"))
            .arg("-out")
            .arg(self.at("build.pem"))
            .output()
            .unwrap();
        assert!(ok.status.success(), "{ok:?}");
    }

    fn bundle(&self, board: &str, version: &str) -> PathBuf {
        let content = self.at("content");
        let _ = fs::remove_dir_all(&content);
        fs::create_dir(&content).unwrap();
        // RAUC wants more than one block, and the bundle compresses.
        let mut noise = vec![0; 16_384];
        let mut random = fs::File::open("/dev/urandom").unwrap();
        random.read_exact(&mut noise).unwrap();
        fs::write(content.join("rootfs.squashfs"), noise).unwrap();
        fs::write(
            content.join("manifest.raucm"),
            format!(
                "[update]\ncompatible=ruddi-{board}\nversion={version}\nbuild=20270101000000\n\n\
                 [bundle]\nformat=verity\n\n[image.rootfs]\nfilename=rootfs.squashfs\n"
            ),
        )
        .unwrap();
        let out = self.at(&name(version, board, "raucb"));
        let _ = fs::remove_file(&out);
        let ok = Command::new("rauc")
            .arg("bundle")
            .arg(format!("--cert={}", self.at("build.pem").display()))
            .arg(format!("--key={}", self.at("build.key").display()))
            .arg(&content)
            .arg(&out)
            .output()
            .unwrap();
        assert!(ok.status.success(), "{ok:?}");
        out
    }

    fn run(&self, passphrase: &str, args: &[&str], paths: &[&Path]) -> Result<String, String> {
        let out = Command::new(env!("CARGO_BIN_EXE_ruddi-release"))
            .current_dir(self.dir.path())
            .env("RUDDI_RELEASE_PASSPHRASE", passphrase)
            .args(args)
            .args(paths)
            .output()
            .unwrap();
        if out.status.success() {
            Ok(String::from_utf8(out.stdout).unwrap())
        } else {
            Err(String::from_utf8(out.stderr).unwrap())
        }
    }

    fn ok(&self, args: &[&str]) -> String {
        self.run(PASS, args, &[])
            .unwrap_or_else(|e| panic!("{args:?}: {e}"))
    }

    fn fails(&self, args: &[&str], because: &str) {
        let e = self.run(PASS, args, &[]).unwrap_err();
        assert!(e.contains(because), "{args:?}: {e}");
    }

    fn add(&self, version: &str, more: &[&str]) -> Result<String, String> {
        let a = self.bundle("rpi1", version);
        let b = self.bundle("rpi2", version);
        let image = self.at(&name(version, "rpi1", "img.xz"));
        fs::write(&image, version).unwrap();
        let mut args = vec!["add", "--url", "https://u.example.org/", "server"];
        args.extend(more);
        self.run(PASS, &args, &[&a, &b, &image])
    }

    fn sign(&self) -> Vec<String> {
        ["sign", "--keys", "keys", "--today", &today(), "server"]
            .map(str::to_owned)
            .to_vec()
    }

    fn offered(&self, channel: &str) -> serde_json::Value {
        let text = fs::read(self.at(&format!("server/{channel}/ruddi-rpi1.json"))).unwrap();
        let m: serde_json::Value = serde_json::from_slice(&text).unwrap();
        m["release"]["version"].clone()
    }
}

const PASS: &str = "correct horse battery";

/// As ruddi-os names its files: a suffix goes last.
fn name(version: &str, board: &str, ending: &str) -> String {
    let (number, suffix) = version.split_once('-').unwrap_or((version, ""));
    let dash = if suffix.is_empty() { "" } else { "-" };
    format!("ruddi-os-v{number}-{board}{dash}{suffix}.{ending}")
}

fn today() -> String {
    time::OffsetDateTime::now_utc().date().to_string()
}

#[test]
fn from_the_build_to_the_server() {
    let Some(w) = World::new() else { return };
    let e = w.run("short", &["new-keys", "keys"], &[]).unwrap_err();
    assert!(e.contains("at least"), "{e}");
    w.ok(&["new-keys", "keys"]);
    w.fails(&["new-keys", "keys"], "never replaced");
    let private = fs::read_to_string(w.at("keys/secret/rauc-ca.key.pem")).unwrap();
    assert!(private.contains("ENCRYPTED"), "{private}");

    w.add("0.1.0", &["--summary", "The first one."]).unwrap();
    assert_eq!(w.offered("stable"), "0.1.0");
    assert_eq!(w.offered("beta"), "0.1.0");
    assert_eq!(w.offered("security"), serde_json::Value::Null);
    w.fails(
        &["check", "--public", "keys/public", "server"],
        "no valid signature",
    );

    let sign = w.sign();
    let sign: Vec<&str> = sign.iter().map(String::as_str).collect();
    let e = w.run("not the passphrase", &sign, &[]).unwrap_err();
    assert!(e.contains("rauc failed"), "{e}");
    w.fails(
        &["sign", "--keys", "keys", "--today", "2026-01-31", "server"],
        "set the clock",
    );
    let said = w.ok(&sign);
    assert!(said.contains("Everything is in order"), "{said}");
    let check = ["check", "--public", "keys/public", "server"];
    let said = w.ok(&check);
    assert_eq!(said.matches("offers 0.1.0").count(), 4, "{said}");
    assert_eq!(said.matches("offers nothing yet").count(), 2, "{said}");

    // A published release stays as it is.
    let e = w.add("0.1.0", &[]).unwrap_err();
    assert!(e.contains("signed already"), "{e}");

    // New dates, on a copy without the big files.
    let away = w.at("away");
    fs::rename(w.at("server/releases"), &away).unwrap();
    w.ok(&sign);
    assert!(w.ok(&check).contains("not here, not checked"));
    fs::rename(&away, w.at("server/releases")).unwrap();
    w.ok(&check);

    // A test release and then a security fix for the finished one.
    w.add("0.2.0-rc.1", &[]).unwrap();
    assert_eq!(
        (w.offered("stable"), w.offered("beta")),
        ("0.1.0".into(), "0.2.0-rc.1".into())
    );
    w.add("0.1.1", &["--security", "--min-version", "0.1.0"])
        .unwrap();
    assert_eq!(w.offered("security"), "0.1.1");
    assert_eq!(
        (w.offered("stable"), w.offered("beta")),
        ("0.1.1".into(), "0.2.0-rc.1".into())
    );
    w.ok(&sign);

    // Nothing may change after signing.
    let image = w.at("server/releases/0.1.1/ruddi-os-v0.1.1-rpi1.img.xz");
    fs::write(&image, "other").unwrap();
    w.fails(&check, "has changed");
    fs::write(&image, "0.1.1").unwrap();
    w.ok(&check);
    let manifest = w.at("server/stable/ruddi-rpi1.json");
    let text = fs::read_to_string(&manifest).unwrap();
    fs::write(
        &manifest,
        text.replace("\"security\": true", "\"security\": false"),
    )
    .unwrap();
    w.fails(&check, "not signed by a trusted key");
}

#[test]
fn refuses_what_does_not_fit() {
    let Some(w) = World::new() else { return };
    let (a, b) = (w.bundle("rpi1", "0.1.0"), w.bundle("rpi2", "0.1.1"));
    let add = ["add", "--url", "https://u.example.org", "server"];
    let e = w.run(PASS, &add, &[&a, &b]).unwrap_err();
    assert!(e.contains("not 0.1.0"), "{e}");
    let e = w.run(PASS, &add, &[&a, &a]).unwrap_err();
    assert!(e.contains("two bundles"), "{e}");
    let named = w.at("update.raucb");
    fs::copy(&a, &named).unwrap();
    let e = w.run(PASS, &add, &[&named]).unwrap_err();
    assert!(e.contains("name does not say so"), "{e}");
    let e = w.run(PASS, &add, &[&w.at("build.pem")]).unwrap_err();
    assert!(e.contains("no bundle"), "{e}");
    w.fails(
        &["add", "--url", "http://u", "server", "x.raucb"],
        "not an https",
    );
    assert!(!w.at("server").exists());

    // A manifest that names another bundle than the one that is here.
    w.ok(&["new-keys", "keys"]);
    w.run(PASS, &add, &[&a]).unwrap();
    let manifest = w.at("server/stable/ruddi-rpi1.json");
    let text = fs::read_to_string(&manifest).unwrap();
    let at = text.find("manifest_hash\": \"").unwrap() + 17;
    let mut bytes = text.into_bytes();
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    fs::write(&manifest, bytes).unwrap();
    let sign = w.sign();
    let sign: Vec<&str> = sign.iter().map(String::as_str).collect();
    w.fails(&sign, "the manifest says otherwise");
}
