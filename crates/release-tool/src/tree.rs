//! The files on the update server:
//!
//! ```text
//! <channel>/<compatible>.json{,.minisig}   what a device asks for
//! releases/<version>/*                     bundles, images, SBOMs
//! releases/<version>/SHA256SUMS{,.minisig}
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use minisign_verify::Signature;
use ruddi_common::fsutil::write_atomic;
use ruddi_common::updateconfig::Channel;
use ruddi_common::updatemanifest::{self as manifest, Expect, Manifest, Release};
use semver::Version;
use time::OffsetDateTime;

use crate::keys::{Keys, Public};
use crate::tools::{self, BundleInfo, Rauc};

const CHANNELS: [Channel; 3] = [Channel::Stable, Channel::Security, Channel::Beta];
const RELEASES: &str = "releases";
const SUMS: &str = "SHA256SUMS";
const DAY: u64 = 86_400;
/// `check` says so when the manifests end sooner.
const SOON_DAYS: u64 = 30;

/// What `add` knows besides the files.
pub(crate) struct About {
    pub(crate) url: String,
    pub(crate) security: bool,
    pub(crate) summary: String,
    pub(crate) notes: Option<String>,
    pub(crate) min_version: Option<String>,
}

/// Whether a channel gets a release. A version such as `0.2.0-rc.1` is a
/// test release; a finished one goes to the testers as well.
fn wanted(channel: Channel, version: &Version, security: bool) -> bool {
    match channel {
        Channel::Beta => true,
        Channel::Stable => version.pre.is_empty(),
        Channel::Security => version.pre.is_empty() && security,
    }
}

fn signature_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".minisig");
    name.into()
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic(path, bytes, 0o644).with_context(|| path.display().to_string())
}

fn write_manifest(path: &Path, m: &Manifest) -> Result<()> {
    let mut text = serde_json::to_vec_pretty(m)?;
    text.push(b'\n');
    // Read again, so that nothing is signed that a device would refuse.
    manifest::parse(&text).map_err(|e| anyhow!("{}: {e}", path.display()))?;
    write(path, &text)
}

fn read_manifest(path: &Path) -> Result<Manifest> {
    let bytes = fs::read(path).with_context(|| path.display().to_string())?;
    manifest::parse(&bytes).map_err(|e| anyhow!("{}: {e}", path.display()))
}

pub(crate) fn add(tree: &Path, files: &[PathBuf], about: &About, now: u64) -> Result<()> {
    let rauc = Rauc::new(None)?;
    let is_bundle = |p: &&PathBuf| p.extension().is_some_and(|e| e == "raucb");
    let mut bundles = Vec::new();
    for file in files.iter().filter(is_bundle) {
        bundles.push((file_name(file)?, rauc.info(file)?));
    }
    let Some((_, first)) = bundles.first() else {
        bail!("no bundle (*.raucb) among the files");
    };
    let version = first.version.clone();
    let semver = Version::parse(&version).with_context(|| format!("version {version:?}"))?;
    for (i, (name, b)) in bundles.iter().enumerate() {
        if b.version != version {
            bail!("{name} is version {}, not {version}", b.version);
        }
        // `ruddi-os-v0.2.0-rpi1-rc.1.raucb` is version 0.2.0-rc.1.
        let number = format!("v{}.{}.{}-", semver.major, semver.minor, semver.patch);
        if !name.contains(&number) || !name.contains(semver.pre.as_str()) {
            bail!("{name} is version {version}, but its name does not say so");
        }
        if bundles
            .iter()
            .skip(i + 1)
            .any(|(_, o)| o.compatible == b.compatible)
        {
            bail!("two bundles for {}", b.compatible);
        }
    }

    let dir = tree.join(RELEASES).join(&version);
    if signature_of(&dir.join(SUMS)).exists() {
        bail!("release {version} is signed already; a change needs a new version");
    }
    fs::create_dir_all(&dir)?;
    for file in files {
        let to = dir.join(file_name(file)?);
        fs::copy(file, &to).with_context(|| file.display().to_string())?;
    }

    println!("Release {version} in {}", dir.display());
    for (name, bundle) in &bundles {
        let release = Release {
            version: version.clone(),
            build: bundle.build.clone(),
            bundle: format!("{}/{RELEASES}/{version}/{name}", about.url),
            manifest_hash: bundle.hash.clone(),
            size: Some(fs::metadata(dir.join(name))?.len()),
            security: about.security,
            summary: about.summary.clone(),
            notes: about.notes.clone(),
            min_version: about.min_version.clone(),
        };
        for channel in CHANNELS {
            let path = tree
                .join(channel.as_str())
                .join(format!("{}.json", bundle.compatible));
            let old = path.exists().then(|| read_manifest(&path)).transpose()?;
            let takes = wanted(channel, &semver, about.security);
            let Some(m) = offer(
                old.as_ref(),
                &bundle.compatible,
                channel,
                takes.then_some(&release),
                now,
            ) else {
                println!("  {}: unchanged", path.display());
                continue;
            };
            let offers = m.release.as_ref().map_or("nothing yet", |r| &r.version);
            println!("  {}: offers {offers}", path.display());
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            // First the signature goes: it is not for what comes now.
            remove(&signature_of(&path))?;
            write_manifest(&path, &m)?;
        }
    }
    println!("Next: ruddi-release sign, on the offline computer.");
    Ok(())
}

/// The channel's manifest with this release, or `None` if it stays as it is:
/// a channel never goes back to an older release.
fn offer(
    old: Option<&Manifest>,
    compatible: &str,
    channel: Channel,
    release: Option<&Release>,
    now: u64,
) -> Option<Manifest> {
    let current = old.and_then(|m| m.release.as_ref());
    let newer = match (release, current) {
        (Some(new), Some(cur)) => {
            let new_id = (new.version.as_str(), new.build.as_deref());
            let cur_id = (cur.version.as_str(), cur.build.as_deref());
            new_id == cur_id || manifest::is_newer(new_id, cur_id) == Some(true)
        }
        (Some(_), None) => true,
        (None, _) => false,
    };
    if !newer && old.is_some() {
        return None;
    }
    Some(Manifest {
        format: manifest::FORMAT,
        compatible: compatible.to_owned(),
        channel,
        created: now,
        // `sign` sets both dates.
        expires: now + DAY,
        release: release.filter(|_| newer).cloned(),
    })
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| path.display().to_string())
        }
        _ => Ok(()),
    }
}

fn file_name(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .filter(|n| {
            n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
        })
        .map(str::to_owned)
        .with_context(|| format!("{}: unusable file name", path.display()))
}

fn manifests(tree: &Path) -> Result<Vec<(Channel, PathBuf, Manifest)>> {
    let mut out = Vec::new();
    for channel in CHANNELS {
        for path in files_in(&tree.join(channel.as_str()))? {
            if path.extension().is_some_and(|e| e == "json") {
                let m = read_manifest(&path)?;
                let named = format!("{}.json", m.compatible);
                if m.channel != channel || path.file_name() != Some(named.as_ref()) {
                    bail!(
                        "{} is for {} on {}",
                        path.display(),
                        m.compatible,
                        m.channel.as_str()
                    );
                }
                out.push((channel, path, m));
            }
        }
    }
    if out.is_empty() {
        bail!("no manifests in {}", tree.display());
    }
    Ok(out)
}

/// Sorted; a missing directory is empty.
fn files_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    match fs::read_dir(dir) {
        Ok(entries) => {
            for e in entries {
                out.push(e?.path());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| dir.display().to_string()),
    }
    out.sort();
    Ok(out)
}

fn is_signed(path: &Path, public: &Public) -> bool {
    let (Ok(bytes), Ok(text)) = (fs::read(path), fs::read_to_string(signature_of(path))) else {
        return false;
    };
    Signature::decode(&text).is_ok_and(|s| {
        public
            .keys
            .iter()
            .any(|k| k.verify(&bytes, &s, false).is_ok())
    })
}

pub(crate) fn sign(tree: &Path, keys: &Keys, now: u64, days: u16) -> Result<()> {
    let public = keys.public();
    let found = manifests(tree)?;
    if let Some((_, path, m)) = found.iter().find(|(_, _, m)| m.created > now) {
        bail!(
            "{} is from {}, later than this computer's clock",
            path.display(),
            date(m.created)
        );
    }

    let mut to_sign = Vec::new();
    for dir in files_in(&tree.join(RELEASES))? {
        let sums = dir.join(SUMS);
        if is_signed(&sums, public) {
            continue;
        }
        let mut names = Vec::new();
        for file in files_in(&dir)? {
            let name = file_name(&file)?;
            if name.starts_with(SUMS) || name.ends_with(".unsigned") {
                continue;
            }
            if name.ends_with(".raucb") {
                sign_bundle(&file, keys)?;
            }
            names.push(name);
        }
        if names.is_empty() {
            continue;
        }
        write(&sums, tools::sha256sums(&dir, &names)?.as_bytes())?;
        to_sign.push(sums);
    }

    let rauc = Rauc::new(Some(&public.keyring))?;
    for (_, path, mut m) in found {
        // Signed before: only its dates change, and its bundle may be
        // missing here.
        let known = is_signed(&path, public);
        if let Some(r) = &mut m.release {
            match local_bundle(tree, r) {
                Some(file) => {
                    r.size = Some(fs::metadata(&file)?.len());
                    matches(r, &m.compatible, &rauc.info(&file)?)
                        .with_context(|| path.display().to_string())?;
                }
                None if known => {}
                None => bail!("{}: {} is not here", path.display(), r.bundle),
            }
        }
        m.created = now;
        m.expires = now + u64::from(days) * DAY;
        remove(&signature_of(&path))?;
        write_manifest(&path, &m)?;
        to_sign.push(path);
    }
    println!("Signing {} files...", to_sign.len());
    tools::minisign(&to_sign, &keys.update_key(), keys.passphrase())
}

/// Gives a bundle the release signature in place of the build's.
fn sign_bundle(file: &Path, keys: &Keys) -> Result<()> {
    let release = Rauc::new(Some(&keys.public().keyring))?;
    if release.info(file).is_ok() {
        return Ok(());
    }
    println!("Signing {}...", file.display());
    let before = Rauc::new(None)?.info(file)?;
    let new = file.with_extension("raucb.unsigned");
    remove(&new)?;
    release.resign(
        file,
        &new,
        &keys.bundle_cert(),
        &keys.bundle_key(),
        keys.passphrase(),
    )?;
    let after = release.info(&new)?;
    if after != before {
        bail!("{} changed while it was signed", file.display());
    }
    fs::File::open(&new)?.sync_all()?;
    fs::rename(&new, file)?;
    Ok(())
}

/// The bundle of a release in this copy of the server's files.
fn local_bundle(tree: &Path, r: &Release) -> Option<PathBuf> {
    let name = r.bundle.rsplit('/').next()?;
    let file = tree.join(RELEASES).join(&r.version).join(name);
    file.is_file().then_some(file)
}

fn matches(r: &Release, compatible: &str, b: &BundleInfo) -> Result<()> {
    if (compatible, &r.version, &r.build, &r.manifest_hash)
        != (&b.compatible, &b.version, &b.build, &b.hash)
    {
        bail!(
            "the bundle is {} for {} ({}), the manifest says otherwise",
            b.version,
            b.compatible,
            b.hash
        );
    }
    Ok(())
}

pub(crate) fn check(tree: &Path, public: &Public, now: u64) -> Result<()> {
    let rauc = Rauc::new(Some(&public.keyring))?;
    for dir in files_in(&tree.join(RELEASES))? {
        let sums = dir.join(SUMS);
        if !is_signed(&sums, public) {
            bail!("{} has no valid signature", sums.display());
        }
        let text = fs::read_to_string(&sums)?;
        let names: Vec<String> = text
            .lines()
            .filter_map(|l| l.split_once("  "))
            .map(|(_, name)| name.to_owned())
            .collect();
        if tools::sha256sums(&dir, &names)? != text {
            bail!("{}: a file has changed", dir.display());
        }
        println!("{}: {} files, signed", dir.display(), names.len());
    }
    for (channel, path, _) in manifests(tree)? {
        let compatible = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let signature = fs::read_to_string(signature_of(&path))
            .with_context(|| signature_of(&path).display().to_string())?;
        // Exactly what a device does with it.
        let m = manifest::verify(
            &public.keys,
            &fs::read(&path)?,
            &signature,
            Expect {
                compatible,
                channel,
                now,
                newest_seen: 0,
            },
        )
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
        let mut line = format!("{}: until {}", path.display(), date(m.expires));
        if m.expires < now + SOON_DAYS * DAY {
            line += " (sign again soon!)";
        }
        match &m.release {
            None => line += ", offers nothing yet",
            Some(r) => {
                line += &format!(", offers {}", r.version);
                match local_bundle(tree, r) {
                    Some(file) => {
                        matches(r, compatible, &rauc.info(&file)?)
                            .with_context(|| path.display().to_string())?;
                        if r.size != Some(fs::metadata(&file)?.len()) {
                            bail!("{}: wrong size", path.display());
                        }
                    }
                    None => line += " (bundle not here, not checked)",
                }
            }
        }
        println!("{line}");
    }
    println!("Everything is in order.");
    Ok(())
}

fn date(unix: u64) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .map_or_else(|| "?".into(), |t| t.date().to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn release(version: &str) -> Release {
        Release {
            version: version.into(),
            build: Some("20270101000000".into()),
            bundle: format!("https://u.example.org/releases/{version}/a.raucb"),
            manifest_hash: "ab".repeat(32),
            size: Some(1),
            security: false,
            summary: String::new(),
            notes: None,
            min_version: None,
        }
    }

    #[test]
    fn channels() {
        let on =
            |v: &str, security| CHANNELS.map(|c| wanted(c, &Version::parse(v).unwrap(), security));
        // Stable, security, beta.
        assert_eq!(on("0.2.0", false), [true, false, true]);
        assert_eq!(on("0.2.1", true), [true, true, true]);
        assert_eq!(on("0.3.0-rc.1", true), [false, false, true]);
    }

    #[test]
    fn a_channel_never_goes_back() {
        fn offer(old: Option<&Manifest>, r: Option<&Release>) -> Option<Manifest> {
            super::offer(old, "ruddi-rpi1", Channel::Beta, r, 100)
        }
        // A channel without a release still gets a file.
        let empty = offer(None, None).unwrap();
        assert_eq!(empty.release, None);
        assert_eq!(offer(Some(&empty), None), None);
        let beta = offer(Some(&empty), Some(&release("0.3.0-rc.1"))).unwrap();
        assert_eq!(beta.release.as_ref().unwrap().version, "0.3.0-rc.1");
        assert_eq!(offer(Some(&beta), Some(&release("0.2.1"))), None);
        assert!(offer(Some(&beta), Some(&release("0.3.0"))).is_some());
        // The same build once more, before it is signed.
        assert!(offer(Some(&beta), Some(&release("0.3.0-rc.1"))).is_some());
    }

    #[test]
    fn file_names() {
        assert_eq!(
            file_name(Path::new("/x/a-1.0.raucb")).unwrap(),
            "a-1.0.raucb"
        );
        for bad in ["/", "/x/a b", "/x/ä", "/x/a\n"] {
            assert!(file_name(Path::new(bad)).is_err(), "{bad:?}");
        }
    }
}
