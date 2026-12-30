//! Checks SSH public keys in `authorized_keys` format before they are
//! handed to the SSH server.
//!
//! Only plain key lines are accepted: `<type> <base64 key> [comment]`.
//! Options such as `command=` or `from=` are refused, and so are key types
//! and sizes that are no longer safe (DSA, RSA below 2048 bits). The key
//! blob is decoded and its structure checked, so a pasted private key, a
//! truncated key or a key with the wrong type name is caught here and not
//! at the first failed login.

/// Longest accepted key line.
pub const MAX_LINE: usize = 8192;
/// Longest accepted comment.
pub const MAX_COMMENT: usize = 256;
/// Smallest accepted RSA modulus.
pub const MIN_RSA_BITS: usize = 2048;

/// Key types the SSH server in RuDDI OS accepts.
pub const TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// A checked public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub kind: &'static str,
    pub blob: Vec<u8>,
    pub comment: String,
}

impl PublicKey {
    /// The line as written to `authorized_keys`: single spaces, original
    /// base64, comment kept.
    pub fn to_line(&self) -> String {
        let mut line = format!("{} {}", self.kind, encode(&self.blob));
        if !self.comment.is_empty() {
            line.push(' ');
            line.push_str(&self.comment);
        }
        line
    }
}

/// Checks one key line.
pub fn check(line: &str) -> Result<(), String> {
    parse(line).map(|_| ())
}

/// Parses and checks one key line.
pub fn parse(line: &str) -> Result<PublicKey, String> {
    if line.len() > MAX_LINE {
        return Err(format!("longer than {MAX_LINE} characters"));
    }
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return Err("must be a single line without control characters".into());
    }
    let mut parts = line.split_whitespace();
    let Some(kind) = parts.next() else {
        return Err("is empty".into());
    };
    if line.contains("PRIVATE KEY") {
        return Err("this is a private key; paste the public key (the .pub file)".into());
    }
    let Some(kind) = TYPES.iter().copied().find(|t| *t == kind) else {
        return Err(if kind.contains('=') || kind.contains(',') {
            "key options such as command= or from= are not supported".into()
        } else {
            format!(
                "unsupported key type {kind:?}; use ssh-ed25519 (recommended), \
                 ecdsa-sha2-nistp256/384/521 or ssh-rsa with at least {MIN_RSA_BITS} bits"
            )
        });
    };
    let Some(b64) = parts.next() else {
        return Err("the key data is missing after the type".into());
    };
    let blob = decode(b64).ok_or("the key data is not valid base64")?;
    let comment = parts.collect::<Vec<_>>().join(" ");
    if comment.len() > MAX_COMMENT {
        return Err(format!("comment is longer than {MAX_COMMENT} characters"));
    }
    check_blob(kind, &blob)?;
    Ok(PublicKey {
        kind,
        blob,
        comment,
    })
}

/// Reader for the SSH wire format (RFC 4251 section 5).
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn string(&mut self) -> Result<&'a [u8], String> {
        let truncated = || "the key data is truncated".to_string();
        let (len, rest) = self.0.split_first_chunk::<4>().ok_or_else(truncated)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| truncated())?;
        if len > rest.len() {
            return Err(truncated());
        }
        let (s, rest) = rest.split_at(len);
        self.0 = rest;
        Ok(s)
    }

    fn end(&self) -> Result<(), String> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("the key data has extra bytes at the end".into())
        }
    }
}

fn check_blob(kind: &str, blob: &[u8]) -> Result<(), String> {
    let mut w = Wire(blob);
    if w.string()? != kind.as_bytes() {
        return Err(format!("the key data does not match the type {kind:?}"));
    }
    let wrong = || format!("the key data is not a valid {kind} key");
    match kind {
        "ssh-ed25519" => {
            if w.string()?.len() != 32 {
                return Err(wrong());
            }
        }
        "sk-ssh-ed25519@openssh.com" => {
            if w.string()?.len() != 32 {
                return Err(wrong());
            }
            w.string()?; // application, e.g. "ssh:"
        }
        "ssh-rsa" => {
            let e = mpint(w.string()?);
            let n = mpint(w.string()?);
            if e.is_empty() || e.last().is_none_or(|b| b & 1 == 0) {
                return Err(wrong());
            }
            let bits = n.first().map_or(0, |top| {
                (n.len() - 1) * 8 + (8 - top.leading_zeros() as usize)
            });
            if bits < MIN_RSA_BITS {
                return Err(format!(
                    "RSA keys need at least {MIN_RSA_BITS} bits, this one has {bits}; \
                     ssh-ed25519 is shorter and stronger"
                ));
            }
        }
        _ => {
            // ecdsa-sha2-<curve> and sk-ecdsa-sha2-nistp256@openssh.com
            let curve = kind
                .trim_start_matches("sk-")
                .trim_start_matches("ecdsa-sha2-")
                .trim_end_matches("@openssh.com");
            let point_len = match curve {
                "nistp256" => 65,
                "nistp384" => 97,
                "nistp521" => 133,
                _ => return Err(wrong()),
            };
            if w.string()? != curve.as_bytes() {
                return Err(wrong());
            }
            let point = w.string()?;
            if point.len() != point_len || point.first() != Some(&4) {
                return Err(wrong());
            }
            if kind.starts_with("sk-") {
                w.string()?; // application
            }
        }
    }
    w.end()
}

/// The magnitude of an SSH mpint, without leading zero bytes.
fn mpint(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b.get(start..).unwrap_or_default()
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Strict standard base64 with padding.
fn decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut n = 0;
    let body = bytes.get(..bytes.len() - pad)?;
    for &b in body {
        let v = ALPHABET.iter().position(|&a| a == b)?;
        acc = (acc << 6) | u32::try_from(v).ok()?;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push(u8::try_from((acc >> n) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// Standard base64 with padding.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let idx = usize::try_from((n >> (18 - 6 * i)) & 63).unwrap_or(0);
                out.push(char::from(ALPHABET.get(idx).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMicGC8sTPRMVnun5QFZFwypxx+EkZ6X84hVGndU1Fqc admin@laptop";
    const RSA_1024: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDzxk2+NFllK2x1vxXzBgogWMCLYiCL0zOB6SnE9evv5E5dmCFFLlmysLLLbjbSzOY51B+SBhCIQI+WLmTnxynozM4NCIv8VZGVTx0p8Hlb0t6GAJpRjM+tLxsm3nG0cwGf2/TkG0gFjMuwt5IJGnmV63IMRRaAeBP4A9dDiIty9Q== small";
    const RSA_2048: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDEXVGEICFFGoCH9GE/ncknZRyvQoMNkOjAwrFhzQdgLWIfeAaHTNLIwefPeRJPXmZDrkUHeiM1WxEPGk+AKtKNiY2RUCkj/vjsYEIDJba783VduhOqrUZSCkc08elAK5oUnpZvcT1wEojwbkliO+5C0J1ObAMQxrZK6IvITLueyITu5PNmJDuQRTjgut7o+T8scRu5Tcx5TTV/ovNy/xYj5cAXd4TW2fG/0mORZyqsCnViHVJEk+BlFGYUC1PPkC6nxg1Xdpj5Ou05I6RUlqir6ee+bEtFfV7hS7DCPi/mehCDhQ8k23icXYohIpCSXJNmJT5jqkRGL1q0PYibDVZF big";
    const EC: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKKseQKAHoQ3u2jD30YQuGq8/GheFYpgmKmr8EMfu35eJ8ar/nftUdcgLWZPvteIijREuiD9sr11gighZjU6IyQ= ec";

    #[test]
    fn good_keys_pass_and_round_trip() {
        for line in [ED, RSA_2048, EC] {
            let k = parse(line).unwrap();
            assert_eq!(k.to_line(), line);
        }
        // Extra whitespace is normalised; a missing comment is fine.
        let k = parse(
            "  ssh-ed25519\tAAAAC3NzaC1lZDI1NTE5AAAAIMicGC8sTPRMVnun5QFZFwypxx+EkZ6X84hVGndU1Fqc  ",
        )
        .unwrap();
        assert_eq!(k.comment, "");
        assert!(!k.to_line().ends_with(' '));
    }

    #[test]
    fn bad_keys_are_refused_with_a_reason() {
        let cases = [
            ("", "empty"),
            ("ssh-dss AAAAB3NzaC1kc3M=", "unsupported key type"),
            (
                "command=\"/bin/sh\" ssh-ed25519 AAAA",
                "options such as command=",
            ),
            ("ssh-ed25519", "missing"),
            ("ssh-ed25519 not*base64", "base64"),
            (
                "ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAAAgQDz",
                "does not match",
            ),
            (RSA_1024, "at least 2048 bits"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", "private key"),
            (
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMicGC8sTPRMVnun5QFZFwypxx+EkZ6X84hVGndU1Fq=",
                "truncated",
            ),
        ];
        for (line, want) in cases {
            let e = parse(line).unwrap_err();
            assert!(e.contains(want), "{line:?}: {e:?} lacks {want:?}");
        }
        let two_lines = format!("{ED}\n{EC}");
        assert!(parse(&two_lines).unwrap_err().contains("single line"));
        // A blob with a valid ed25519 key and trailing bytes.
        let mut blob = parse(ED).unwrap().blob;
        blob.push(0);
        let e = parse(&format!("ssh-ed25519 {}", encode(&blob))).unwrap_err();
        assert!(e.contains("extra bytes"), "{e}");
    }

    #[test]
    fn base64_round_trip() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|i: u8| i.wrapping_mul(37)).collect();
            let text = encode(&data);
            if len > 0 {
                assert_eq!(decode(&text).unwrap(), data);
            }
        }
        assert!(decode("abc").is_none());
        assert!(decode("a===").is_none());
        assert!(decode("ab=c").is_none());
    }
}
