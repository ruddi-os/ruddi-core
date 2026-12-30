//! Account passwords (feature `password`): the rules for new ones and their
//! Argon2id hash. Used by `ruddi-apid` for sign-in and by `ruddi-sysd` for
//! the administrator password in `provision.toml`, so both agree.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};

/// Shortest new password, in characters. The web UI checks the same number.
pub const MIN_CHARS: usize = 12;
/// Longest password, in bytes: more would only waste the device's time.
pub const MAX_BYTES: usize = 256;

/// Memory in KiB, passes and lanes (OWASP's first choice for Argon2id). One
/// lane: the boards that need the time most have one core.
const COST: (u32, u32, u32) = (19 * 1024, 2, 1);
/// Highest cost accepted in a hash made elsewhere, so that a sign-in cannot
/// use up the memory of a small board.
const MAX_COST: (u32, u32, u32) = (64 * 1024, 10, 4);

/// A hash of the usual cost, made from random bytes that nobody kept. Checked
/// for a name that does not exist, so that the time does not tell.
pub const NOBODY: &str = "$argon2id$v=19$m=19456,t=2,p=1$Gofh91Ov4ZO+dh4R+B6E/w$mDXDiR3wlkdT9YmNcRmiNSLZaLAVsvjurW2XiYYb4Uc";

/// Why a new password is not accepted.
pub fn check_new(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_CHARS {
        return Err(format!("must have at least {MIN_CHARS} characters"));
    }
    if password.len() > MAX_BYTES {
        return Err(format!("must have at most {MAX_BYTES} bytes"));
    }
    if password.chars().any(char::is_control) {
        return Err("must not contain control characters".into());
    }
    Ok(())
}

/// Hashes a password with a new random salt: `$argon2id$v=19$...`.
pub fn hash(password: &str) -> Result<String, String> {
    let (m, t, p) = COST;
    let params = Params::new(m, t, p, None).map_err(|e| e.to_string())?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// A hash this device can check: Argon2id with a cost it can bear.
pub fn is_hash(text: &str) -> bool {
    parse(text).is_some()
}

fn parse(text: &str) -> Option<PasswordHash> {
    let h = PasswordHash::new(text).ok()?;
    let cost = Params::try_from(&h).ok()?;
    let (m, t, p) = MAX_COST;
    (text.starts_with("$argon2id$v=19$")
        && h.hash.is_some()
        && h.salt.is_some()
        && cost.m_cost() <= m
        && cost.t_cost() <= t
        && cost.p_cost() <= p)
        .then_some(h)
}

/// Compares in constant time. False for a hash that [`is_hash`] refuses.
pub fn verify(password: &str, hash: &str) -> bool {
    password.len() <= MAX_BYTES
        && parse(hash).is_some_and(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{h}");
        assert!(is_hash(&h));
        assert!(verify("correct horse battery", &h));
        assert!(!verify("correct horse batterY", &h));
        assert!(!verify("", &h));
        assert_ne!(h, hash("correct horse battery").unwrap(), "random salt");
    }

    #[test]
    fn nobody_costs_as_much_as_anybody() {
        assert!(is_hash(NOBODY));
        let cost = |h: &str| h.split('$').nth(3).map(str::to_owned);
        assert_eq!(cost(NOBODY), cost(&hash("correct horse battery").unwrap()));
    }

    #[test]
    fn rules() {
        assert!(check_new("twelve chars").is_ok());
        assert!(check_new("ääkkösiä on 12").is_ok());
        assert!(check_new("eleven char").is_err());
        assert!(check_new("line\nbreak in it").is_err());
        assert!(check_new(&"x".repeat(257)).is_err());
    }

    #[test]
    fn refuses_other_and_expensive_hashes() {
        let good = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$b2WJTcrHLhqgPFpHQFCGsyMFrOKxTMO8iFKkXXeQC1s";
        assert!(is_hash(good));
        for bad in [
            "",
            "x",
            "$6$rounds=5000$abc$def",
            "$argon2i$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$b2WJTcrHLhqgPFpHQFCGsyMFrOKxTMO8iFKkXXeQC1s",
            "$argon2id$v=19$m=4194304,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$b2WJTcrHLhqgPFpHQFCGsyMFrOKxTMO8iFKkXXeQC1s",
            "$argon2id$v=19$m=19456,t=2000,p=1$c29tZXNhbHRzb21lc2FsdA$b2WJTcrHLhqgPFpHQFCGsyMFrOKxTMO8iFKkXXeQC1s",
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA",
        ] {
            assert!(!is_hash(bad), "{bad}");
            assert!(!verify("x", bad));
        }
    }
}
