//! The programs this tool runs.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, bail};
use serde::Deserialize;

/// Runs a program and returns its output. What it said comes along in the
/// error.
pub(crate) fn run(cmd: &mut Command, input: &str) -> Result<String> {
    let name = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {name}; is it installed?"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A program that does not read its input is fine.
        let _ = stdin.write_all(input.as_bytes());
    }
    let out = child.wait_with_output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        bail!("{name} failed: {}", format!("{text}\n{said}").trim());
    }
    Ok(text)
}

/// What a bundle says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct BundleInfo {
    pub(crate) compatible: String,
    pub(crate) version: String,
    pub(crate) build: Option<String>,
    /// Hash of the bundle's manifest; signing does not change it.
    pub(crate) hash: String,
}

/// `rauc` with a configuration like the devices': the certificate must be
/// meant for code signing.
pub(crate) struct Rauc {
    config: tempfile::NamedTempFile,
    verify: bool,
}

impl Rauc {
    /// `keyring`: the CA a bundle's signature must come from. `None` accepts
    /// every bundle.
    pub(crate) fn new(keyring: Option<&Path>) -> Result<Self> {
        let mut config = tempfile::NamedTempFile::new()?;
        writeln!(config, "[system]\ncompatible=release\nbootloader=noop")?;
        if let Some(path) = keyring {
            let path = path
                .canonicalize()
                .with_context(|| path.display().to_string())?;
            writeln!(
                config,
                "[keyring]\npath={}\ncheck-purpose=codesign",
                path.display()
            )?;
        }
        config.flush()?;
        Ok(Self {
            config,
            verify: keyring.is_some(),
        })
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new("rauc");
        cmd.arg("-c").arg(self.config.path());
        cmd
    }

    pub(crate) fn info(&self, bundle: &Path) -> Result<BundleInfo> {
        let mut cmd = self.command();
        cmd.args(["info", "--output-format=json"]);
        if !self.verify {
            cmd.arg("--no-verify");
        }
        let text = run(cmd.arg(bundle), "").with_context(|| bundle.display().to_string())?;
        serde_json::from_str(&text).with_context(|| format!("unexpected answer from rauc: {text}"))
    }

    /// Replaces the signature. The content stays, and so does the hash.
    pub(crate) fn resign(
        &self,
        bundle: &Path,
        out: &Path,
        cert: &Path,
        key: &Path,
        passphrase: &str,
    ) -> Result<()> {
        let mut cmd = self.command();
        cmd.args(["resign", "--no-verify"])
            .arg(option("--cert=", cert))
            .arg(option("--key=", key))
            .arg(bundle)
            .arg(out)
            .env("RAUC_KEY_PASSPHRASE", passphrase);
        run(&mut cmd, "").map(drop)
    }
}

fn option(name: &str, value: &Path) -> std::ffi::OsString {
    let mut s = std::ffi::OsString::from(name);
    s.push(value);
    s
}

/// Signs files, each into `<file>.minisig`.
pub(crate) fn minisign(files: &[PathBuf], key: &Path, passphrase: &str) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    // `-H`: the pre-hashed format, the only one devices accept.
    let mut cmd = Command::new("minisign");
    cmd.args(["-S", "-H", "-s"]).arg(key).arg("-m").args(files);
    run(&mut cmd, &format!("{passphrase}\n")).map(drop)
}

/// `sha256sum` of files in one directory, in the format `sha256sum -c` reads.
pub(crate) fn sha256sums(dir: &Path, names: &[String]) -> Result<String> {
    run(
        Command::new("sha256sum")
            .current_dir(dir)
            .arg("--")
            .args(names),
        "",
    )
}
