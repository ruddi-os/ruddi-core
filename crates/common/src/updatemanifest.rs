//! The signed update manifest: which release a channel offers now. Written
//! by `ruddi-release` (`crates/release-tool`), read by `ruddi-sysd`.
//!
//! The update server is an ordinary web server and is not trusted. For each
//! channel and build it holds a small JSON file and a detached minisign
//! signature (`docs/updates.md`):
//!
//! ```text
//! <url>/<channel>/<compatible>.json
//! <url>/<channel>/<compatible>.json.minisig
//! ```
//!
//! The signature is checked before a single byte is parsed, with the public
//! keys built into the image. The signing key stays offline. What a hostile
//! server can still do is send an old manifest; the `created` and `expires`
//! times limit that.

use minisign_verify::{PublicKey, Signature};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::updateconfig::{Channel, is_update_url};

/// Format this version reads.
pub const FORMAT: u32 = 1;
/// Largest manifest and signature accepted.
pub const MAX_MANIFEST: u64 = 64 * 1024;
pub const MAX_SIGNATURE: u64 = 4 * 1024;
/// How far a device's clock and the signing machine's may differ.
const CLOCK_SLACK: u64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    /// The build it is for (`ruddi-rpi1`), so that a server cannot hand one
    /// build's manifest to another.
    pub compatible: String,
    pub channel: Channel,
    /// Unix time it was signed.
    pub created: u64,
    /// Unix time after which it is not used any more.
    pub expires: u64,
    /// `None` when the channel has no release yet.
    #[serde(default)]
    pub release: Option<Release>,
}

/// One release. Unknown fields are ignored, so the format can grow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// RAUC bundle, `https://`.
    pub bundle: String,
    /// The bundle's manifest hash (64 hex digits), passed to
    /// `rauc install --require-manifest-hash`.
    pub manifest_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default)]
    pub security: bool,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Oldest release that can go straight to this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
}

/// A minisign `.pub` file: a comment line, then the key.
pub fn parse_key(file: &str) -> Result<PublicKey, String> {
    let key = file
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .ok_or("no key in it")?;
    PublicKey::from_base64(key).map_err(|e| e.to_string())
}

/// What this device expects of a manifest.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    pub compatible: &'a str,
    pub channel: Channel,
    pub now: u64,
    /// `created` of the newest manifest seen on this channel.
    pub newest_seen: u64,
}

/// Checks the signature, then every field.
pub fn verify(
    keys: &[PublicKey],
    manifest: &[u8],
    signature: &str,
    expect: Expect<'_>,
) -> Result<Manifest, String> {
    let signature = Signature::decode(signature)
        .map_err(|e| format!("the update server's signature is unreadable: {e}"))?;
    if !keys
        .iter()
        // `false`: refuse the legacy, not pre-hashed signature format.
        .any(|k| k.verify(manifest, &signature, false).is_ok())
    {
        return Err("the update manifest is not signed by a trusted key".into());
    }
    let m = parse(manifest)?;
    if m.compatible != expect.compatible || m.channel != expect.channel {
        return Err(format!(
            "the update manifest is for {} on {}, not for this device",
            m.compatible,
            m.channel.as_str()
        ));
    }
    if m.expires <= expect.now {
        return Err("the update manifest has expired".into());
    }
    // Accepted, its date would shut out every later one.
    if m.created > expect.now.saturating_add(CLOCK_SLACK) {
        return Err("the update manifest is from the future".into());
    }
    if m.created < expect.newest_seen {
        return Err("the update server sent an older manifest than last time".into());
    }
    Ok(m)
}

/// Reads a manifest and checks its fields, but neither who signed it nor
/// for whom it is.
pub fn parse(manifest: &[u8]) -> Result<Manifest, String> {
    let m: Manifest =
        serde_json::from_slice(manifest).map_err(|e| format!("bad update manifest: {e}"))?;
    if m.format != FORMAT {
        return Err(format!(
            "the update manifest has format {}, this release reads {FORMAT}",
            m.format
        ));
    }
    if let Some(r) = &m.release {
        check_release(r)?;
    }
    Ok(m)
}

fn check_release(r: &Release) -> Result<(), String> {
    let bad = |what: &str| Err(format!("the update manifest has a bad {what}"));
    if Version::parse(&r.version).is_err() {
        return bad("version");
    }
    if !is_update_url(&r.bundle) {
        return bad("bundle address");
    }
    if r.manifest_hash.len() != 64 || !r.manifest_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return bad("bundle hash");
    }
    if r.notes.as_deref().is_some_and(|n| !is_update_url(n)) {
        return bad("notes address");
    }
    if r.min_version
        .as_deref()
        .is_some_and(|v| Version::parse(v).is_err())
    {
        return bad("minimum version");
    }
    Ok(())
}

/// Whether `offered` is newer than `running`. The build number only decides
/// between two builds of the same version. `None` if a version is not a
/// semantic version (a development build): then nothing is newer or older.
pub fn is_newer(offered: (&str, Option<&str>), running: (&str, Option<&str>)) -> Option<bool> {
    let (a, b) = (
        Version::parse(offered.0).ok()?,
        Version::parse(running.0).ok()?,
    );
    Some(match a.cmp_precedence(&b) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (build_number(offered.1), build_number(running.1)) {
            (Some(x), Some(y)) => x > y,
            _ => false,
        },
    })
}

fn build_number(b: Option<&str>) -> Option<u64> {
    b?.parse().ok()
}

/// Whether the running release may go straight to this one.
pub fn step_allowed(r: &Release, running: &str) -> bool {
    let Some(min) = r.min_version.as_deref() else {
        return true;
    };
    match (Version::parse(min), Version::parse(running)) {
        (Ok(min), Ok(run)) => run.cmp_precedence(&min) != std::cmp::Ordering::Less,
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    // Made with `minisign -G -W` and `minisign -S`; the secret key was thrown away.
    const KEY: &str = include_str!("../tests/update/test.pub");
    const OTHER_KEY: &str = include_str!("../tests/update/other.pub");
    const MANIFEST: &[u8] = include_bytes!("../tests/update/ruddi-test.json");
    const SIGNATURE: &str = include_str!("../tests/update/ruddi-test.json.minisig");

    fn expect() -> Expect<'static> {
        Expect {
            compatible: "ruddi-test",
            channel: Channel::Stable,
            now: 1_800_000_000,
            newest_seen: 0,
        }
    }

    fn keys(text: &str) -> Vec<PublicKey> {
        vec![parse_key(text).unwrap()]
    }

    #[test]
    fn accepts_a_signed_manifest() {
        let m = verify(&keys(KEY), MANIFEST, SIGNATURE, expect()).unwrap();
        let r = m.release.unwrap();
        assert_eq!(r.version, "0.6.0");
        assert!(r.security);
        // One good key among several is enough (key rotation).
        let both = [keys(OTHER_KEY), keys(KEY)].concat();
        assert!(verify(&both, MANIFEST, SIGNATURE, expect()).is_ok());
    }

    #[test]
    fn refuses_a_changed_or_wrongly_signed_manifest() {
        let e = verify(&keys(OTHER_KEY), MANIFEST, SIGNATURE, expect()).unwrap_err();
        assert!(e.contains("not signed"), "{e}");
        assert!(verify(&[], MANIFEST, SIGNATURE, expect()).is_err());
        let mut changed = MANIFEST.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert!(verify(&keys(KEY), &changed, SIGNATURE, expect()).is_err());
        assert!(verify(&keys(KEY), MANIFEST, "garbage", expect()).is_err());
    }

    #[test]
    fn refuses_the_wrong_build_channel_or_age() {
        let v = |e: Expect<'_>| verify(&keys(KEY), MANIFEST, SIGNATURE, e).unwrap_err();
        assert!(
            v(Expect {
                compatible: "ruddi-rpi1",
                ..expect()
            })
            .contains("not for this device")
        );
        assert!(
            v(Expect {
                channel: Channel::Beta,
                ..expect()
            })
            .contains("not for this device")
        );
        assert!(
            v(Expect {
                now: 5_000_000_000,
                ..expect()
            })
            .contains("expired")
        );
        assert!(
            v(Expect {
                newest_seen: 1_799_999_999,
                ..expect()
            })
            .contains("older")
        );
        // Signed on a machine whose clock is two days ahead.
        assert!(
            v(Expect {
                now: 1_790_000_000 - 2 * 86_400,
                ..expect()
            })
            .contains("future")
        );
    }

    #[test]
    fn keys_and_written_manifests() {
        for bad in [
            "",
            "untrusted comment: x\n",
            "RWQ",
            "untrusted comment: x\nabc\n",
        ] {
            assert!(parse_key(bad).is_err(), "{bad:?}");
        }
        let m = parse(MANIFEST).unwrap();
        assert_eq!(parse(&serde_json::to_vec(&m).unwrap()).unwrap(), m);
        let none = Manifest { release: None, ..m };
        assert_eq!(parse(&serde_json::to_vec(&none).unwrap()).unwrap(), none);
        assert!(parse(br#"{"format":2}"#).is_err());
    }

    #[test]
    fn checks_the_release_fields() {
        let good = Release {
            version: "1.2.3".into(),
            build: None,
            bundle: "https://u.example.org/a.raucb".into(),
            manifest_hash: "ab".repeat(32),
            size: None,
            security: false,
            summary: String::new(),
            notes: None,
            min_version: None,
        };
        assert!(check_release(&good).is_ok());
        for f in [
            |r: &mut Release| r.version = "latest".into(),
            |r: &mut Release| r.bundle = "http://u.example.org/a.raucb".into(),
            |r: &mut Release| r.bundle = "/tmp/x".into(),
            |r: &mut Release| r.manifest_hash = "zz".repeat(32),
            |r: &mut Release| r.manifest_hash.clear(),
            |r: &mut Release| r.notes = Some("javascript:alert(1)".into()),
            |r: &mut Release| r.min_version = Some("x".into()),
        ] {
            let mut r = good.clone();
            f(&mut r);
            assert!(check_release(&r).is_err(), "{r:?}");
        }
    }

    #[test]
    fn newer() {
        let n = |a, b| is_newer((a, None), (b, None));
        assert_eq!(n("0.6.0", "0.5.9"), Some(true));
        assert_eq!(n("0.5.0", "0.5.0"), Some(false));
        assert_eq!(n("0.4.9", "0.5.0"), Some(false));
        assert_eq!(n("0.10.0", "0.9.0"), Some(true));
        assert_eq!(n("1.0.0", "1.0.0-rc.1"), Some(true));
        assert_eq!(n("1.0.0-rc.1", "1.0.0"), Some(false));
        assert_eq!(n("1.0.0+other", "1.0.0"), Some(false));
        assert_eq!(n("1.0.0", "dev"), None);
        let b = |a, b| is_newer(("1.0.0", Some(a)), ("1.0.0", Some(b)));
        assert_eq!(b("20270102000000", "20270101000000"), Some(true));
        assert_eq!(b("20270101000000", "20270101000000"), Some(false));
        assert_eq!(b("x", "20270101000000"), Some(false));
    }

    #[test]
    fn minimum_version() {
        let mut r = Release {
            version: "2.0.0".into(),
            build: None,
            bundle: String::new(),
            manifest_hash: String::new(),
            size: None,
            security: false,
            summary: String::new(),
            notes: None,
            min_version: None,
        };
        assert!(step_allowed(&r, "0.1.0"));
        r.min_version = Some("1.0.0".into());
        assert!(!step_allowed(&r, "0.9.0"));
        assert!(step_allowed(&r, "1.0.0"));
        assert!(step_allowed(&r, "1.5.0"));
        assert!(!step_allowed(&r, "dev"));
    }
}
