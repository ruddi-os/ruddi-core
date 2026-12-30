//! The few primitives the daemon needs, from the same library as TLS.

use aws_lc_rs::rand::SecureRandom as _;
use aws_lc_rs::{constant_time, digest, hmac, rand};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER, HEXLOWER_PERMISSIVE};

/// The system could not give random bytes.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("no random bytes")]
pub struct NoRandom;

pub fn random<const N: usize>() -> Result<[u8; N], NoRandom> {
    let mut out = [0u8; N];
    rand::SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| NoRandom)?;
    Ok(out)
}

/// 256 random bits as text that fits URLs, cookies and headers.
pub fn random_text() -> Result<String, NoRandom> {
    Ok(BASE64URL_NOPAD.encode(&random::<32>()?))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

pub fn hex(data: &[u8]) -> String {
    HEXLOWER.encode(data)
}

/// SHA-256 as hex, for secrets that are random themselves (API tokens,
/// recovery codes), so a fast hash is enough.
pub fn fingerprint(secret: &str) -> String {
    hex(&sha256(secret.as_bytes()))
}

/// The bytes of a fingerprint, if it is one.
pub fn unhex(text: &str) -> Option<[u8; 32]> {
    HEXLOWER_PERMISSIVE
        .decode(text.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

/// Comparison that takes the same time wherever the texts differ.
pub fn same(a: &str, b: &str) -> bool {
    constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

/// HMAC-SHA-1, only for TOTP: RFC 6238 apps speak nothing else reliably.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mut out = [0u8; 20];
    out.copy_from_slice(hmac::sign(&key, data).as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(
            fingerprint("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(unhex(&fingerprint("abc")), Some(sha256(b"abc")));
        assert_eq!(unhex("ba78"), None);
        assert!(same("a", "a") && !same("a", "b") && !same("a", "aa"));
        let (a, b) = (random_text().unwrap(), random_text().unwrap());
        assert!(a != b && a.len() == 43, "{a}");
    }
}
