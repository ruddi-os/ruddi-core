//! The release keys. There are two, so that one alone cannot get a system
//! onto a device: a minisign key for the manifests and an X.509 certificate
//! for the bundles.
//!
//! ```text
//! <dir>/public/update-keys/<year>.pub   into the image, RUDDI_UPDATE_KEYS
//! <dir>/public/rauc-keyring.pem         into the image, RUDDI_RAUC_KEYRING
//! <dir>/secret/                         stays offline
//! ```

use std::fs;
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use minisign_verify::PublicKey;
use ruddi_common::updatemanifest::parse_key;
use time::OffsetDateTime;

use crate::tools::run;

/// Set for tests and scripts; otherwise the tool asks.
const PASSPHRASE: &str = "RUDDI_RELEASE_PASSPHRASE";
const MIN_PASSPHRASE: usize = 12;

const OPENSSL_CONFIG: &str = "\
[req]
distinguished_name = dn
prompt = no
[dn]
O = RuDDI OS
CN = RuDDI OS release
[ca]
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[signing]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
";

/// What goes into the image.
pub(crate) struct Public {
    pub(crate) keys: Vec<PublicKey>,
    pub(crate) keyring: PathBuf,
}

impl Public {
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        let mut keys = Vec::new();
        let at = dir.join("update-keys");
        for entry in fs::read_dir(&at).with_context(|| at.display().to_string())? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "pub") {
                let key = parse_key(&fs::read_to_string(&path)?)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
                keys.push(key);
            }
        }
        if keys.is_empty() {
            bail!("no *.pub files in {}", at.display());
        }
        Ok(Self {
            keys,
            keyring: dir.join("rauc-keyring.pem"),
        })
    }
}

pub(crate) struct Keys {
    public: Public,
    secret: PathBuf,
    passphrase: String,
}

impl Keys {
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        Ok(Self {
            public: Public::open(&dir.join("public"))?,
            secret: dir.join("secret"),
            passphrase: ask("Passphrase of the release keys: ")?,
        })
    }

    pub(crate) fn public(&self) -> &Public {
        &self.public
    }

    pub(crate) fn passphrase(&self) -> &str {
        &self.passphrase
    }

    pub(crate) fn update_key(&self) -> PathBuf {
        self.secret.join("update.key")
    }

    pub(crate) fn bundle_key(&self) -> PathBuf {
        self.secret.join("rauc-signing.key.pem")
    }

    pub(crate) fn bundle_cert(&self) -> PathBuf {
        self.secret.join("rauc-signing.cert.pem")
    }
}

pub(crate) fn create(dir: &Path) -> Result<()> {
    if dir.exists() {
        bail!("{} exists already; keys are never replaced", dir.display());
    }
    let passphrase = ask("New passphrase for the release keys: ")?;
    if passphrase.chars().count() < MIN_PASSPHRASE {
        bail!("use at least {MIN_PASSPHRASE} characters, for example four random words");
    }
    if std::env::var_os(PASSPHRASE).is_none() && ask("The same again: ")? != passphrase {
        bail!("the two are not the same");
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| dir.display().to_string())?;
    let (public, secret) = (dir.join("public"), dir.join("secret"));
    fs::create_dir_all(public.join("update-keys"))?;
    fs::DirBuilder::new().mode(0o700).create(&secret)?;

    let year = OffsetDateTime::now_utc().year();
    let mut cmd = Command::new("minisign");
    cmd.args(["-G", "-c"])
        .arg(format!("RuDDI OS releases {year}, secret"))
        .arg("-p")
        .arg(public.join(format!("update-keys/{year}.pub")))
        .arg("-s")
        .arg(secret.join("update.key"));
    run(&mut cmd, &format!("{passphrase}\n{passphrase}\n"))?;

    fs::write(secret.join("openssl.cnf"), OPENSSL_CONFIG)?;
    let openssl = |args: &[&str]| {
        run(
            Command::new("openssl")
                .current_dir(&secret)
                .env("P", &passphrase)
                .args(args),
            "",
        )
        .map(drop)
    };
    for key in ["rauc-ca.key.pem", "rauc-signing.key.pem"] {
        openssl(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-aes-256-cbc",
            "-pass",
            "env:P",
            "-out",
            key,
        ])?;
    }
    // Long: a device that was off for years must still accept the update
    // that brings the next keys.
    openssl(&[
        "req",
        "-new",
        "-x509",
        "-config",
        "openssl.cnf",
        "-extensions",
        "ca",
        "-days",
        "10950",
        "-subj",
        "/O=RuDDI OS/CN=RuDDI OS release CA",
        "-key",
        "rauc-ca.key.pem",
        "-passin",
        "env:P",
        "-out",
        "../public/rauc-keyring.pem",
    ])?;
    openssl(&[
        "req",
        "-new",
        "-config",
        "openssl.cnf",
        "-subj",
        "/O=RuDDI OS/CN=RuDDI OS bundle signing",
        "-key",
        "rauc-signing.key.pem",
        "-passin",
        "env:P",
        "-out",
        "signing.csr",
    ])?;
    openssl(&[
        "x509",
        "-req",
        "-extfile",
        "openssl.cnf",
        "-extensions",
        "signing",
        "-days",
        "7300",
        "-in",
        "signing.csr",
        "-CA",
        "../public/rauc-keyring.pem",
        "-CAkey",
        "rauc-ca.key.pem",
        "-passin",
        "env:P",
        "-set_serial",
        "1",
        "-out",
        "rauc-signing.cert.pem",
    ])?;
    for scrap in ["openssl.cnf", "signing.csr"] {
        fs::remove_file(secret.join(scrap))?;
    }
    for entry in fs::read_dir(&secret)? {
        fs::set_permissions(entry?.path(), fs::Permissions::from_mode(0o600))?;
    }
    Public::open(&public)?;
    println!("Made the release keys in {}.", dir.display());
    println!("  public/  goes into the image. Copy it to the build computer.");
    println!("  secret/  stays here. Keep a second copy of it and of the passphrase");
    println!("           in another place: without them no device can be updated.");
    Ok(())
}

/// Reads a line without showing it.
fn ask(prompt: &str) -> Result<String> {
    if let Ok(p) = std::env::var(PASSPHRASE) {
        return Ok(p);
    }
    let stdin = std::io::stdin();
    let hide = stdin.is_terminal();
    let stty = |arg: &str| Command::new("stty").arg(arg).status();
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    if hide && !stty("-echo")?.success() {
        bail!("cannot hide the passphrase on this terminal");
    }
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    if hide {
        stty("echo")?;
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}
