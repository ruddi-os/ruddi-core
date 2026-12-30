//! Codes from an authenticator app (RFC 6238) and recovery codes.

use data_encoding::BASE32_NOPAD;

use crate::crypto::{self, NoRandom};

const STEP_SECS: i64 = 30;
/// Steps before and after the current one that still count: phones and the
/// device are rarely more than half a minute apart.
const DRIFT: i64 = 1;
const SECRET_BYTES: usize = 20;
pub const RECOVERY_CODES: usize = 10;

/// A new secret, base32 as apps expect it.
pub fn new_secret() -> Result<String, NoRandom> {
    Ok(BASE32_NOPAD.encode(&crypto::random::<SECRET_BYTES>()?))
}

fn code_at(key: &[u8], step: i64) -> u32 {
    let mac = crypto::hmac_sha1(key, &step.to_be_bytes());
    let offset = usize::from(mac.last().copied().unwrap_or(0) & 0x0f);
    let bytes = mac
        .get(offset..offset + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .unwrap_or_default();
    (u32::from_be_bytes(bytes) & 0x7fff_ffff) % 1_000_000
}

/// The code an app shows at a time. For tests and tools.
pub fn code(secret: &str, at: i64) -> String {
    let key = BASE32_NOPAD.decode(secret.as_bytes()).unwrap_or_default();
    text(&key, at.div_euclid(STEP_SECS))
}

fn text(key: &[u8], step: i64) -> String {
    format!("{:06}", code_at(key, step))
}

/// Checks a six-digit code. Returns the time step it belongs to, which the
/// caller stores: a step is good once, so a code read over somebody's
/// shoulder is worth nothing after its owner used it.
pub fn check(secret: &str, code: &str, now: i64, last_step: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let key = BASE32_NOPAD.decode(secret.as_bytes()).ok()?;
    let current = now.div_euclid(STEP_SECS);
    let mut found = None;
    for step in current - DRIFT..=current + DRIFT {
        let right = crypto::same(&text(&key, step), code);
        if right && step > last_step && found.is_none() {
            found = Some(step);
        }
    }
    found
}

/// What the QR code holds.
pub fn uri(secret: &str, hostname: &str, user: &str) -> String {
    let label = format!("RuDDI OS ({hostname}):{user}");
    format!(
        "otpauth://totp/{}?secret={secret}&issuer=RuDDI%20OS&algorithm=SHA1&digits=6&period={STEP_SECS}",
        percent_encode(&label)
    )
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Ten single-use codes such as `K7QM-2XRA-9TDP-4WNE`: 80 random bits each,
/// so a plain hash of them is safe to keep.
pub fn recovery_codes() -> Result<Vec<String>, NoRandom> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let text = BASE32_NOPAD.encode(&crypto::random::<10>()?);
            let mut code = String::with_capacity(19);
            for (i, c) in text.chars().enumerate() {
                if i > 0 && i % 4 == 0 {
                    code.push('-');
                }
                code.push(c);
            }
            Ok(code)
        })
        .collect()
}

/// A recovery code as it is hashed: spaces, hyphens and case do not count.
pub fn normal_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            // Not in base32, but easy to misread.
            '0' => 'O',
            '1' => 'I',
            '8' => 'B',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "12345678901234567890", the key of the RFC 6238 test vectors.
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc_6238_vectors() {
        for (time, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(check(RFC_SECRET, code, time, 0), Some(time / 30), "{time}");
        }
    }

    #[test]
    fn a_step_is_good_once_and_one_step_of_drift_is_fine() {
        let t = 1_234_567_890;
        let step = check(RFC_SECRET, "005924", t, 0).unwrap();
        assert_eq!(check(RFC_SECRET, "005924", t, step), None);
        assert_eq!(check(RFC_SECRET, "005924", t + 30, 0), Some(step));
        assert_eq!(check(RFC_SECRET, "005924", t - 30, 0), Some(step));
        assert_eq!(check(RFC_SECRET, "005924", t + 60, 0), None);
        for bad in ["", "5924", "0059244", "00592a", "٠٠٥٩٢٤"] {
            assert_eq!(check(RFC_SECRET, bad, t, 0), None, "{bad}");
        }
    }

    #[test]
    fn secrets_and_links() {
        let s = new_secret().unwrap();
        assert_eq!(s.len(), 32);
        assert_eq!(
            uri("ABC", "ruddi", "anna"),
            "otpauth://totp/RuDDI%20OS%20%28ruddi%29%3Aanna?secret=ABC\
             &issuer=RuDDI%20OS&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn recovery_codes_are_distinct_and_forgiving_to_type() {
        let codes = recovery_codes().unwrap();
        let set: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!((codes.len(), set.len()), (10, 10));
        assert!(codes.iter().all(|c| c.len() == 19), "{codes:?}");
        assert_eq!(normal_recovery_code(" ab0d-e1gh ij8l "), "ABODEIGHIJBL");
    }
}
