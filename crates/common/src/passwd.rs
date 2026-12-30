//! Minimal `/etc/passwd` and `/etc/group` lookups.
//!
//! The image has no NSS modules, so the flat files are authoritative and a
//! tiny parser avoids linking libc's NSS machinery into static binaries.

/// Returns the uid of `name` from passwd-format text.
pub fn uid_of(passwd: &str, name: &str) -> Option<u32> {
    field_of(passwd, name, 2)
}

/// Returns the gid of group `name` from group-format text.
pub fn gid_of(group: &str, name: &str) -> Option<u32> {
    field_of(group, name, 2)
}

fn field_of(text: &str, name: &str, idx: usize) -> Option<u32> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find_map(|l| {
            let mut parts = l.split(':');
            (parts.next()? == name).then(|| parts.nth(idx - 1)?.parse().ok())?
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str =
        "root:x:0:0:root:/root:/bin/sh\n# comment\nruddi-api:x:991:991::/:/sbin/nologin\n";
    const GROUP: &str = "root:x:0:\nruddi-sysd:x:990:ruddi-api\n";

    #[test]
    fn lookups() {
        assert_eq!(uid_of(PASSWD, "root"), Some(0));
        assert_eq!(uid_of(PASSWD, "ruddi-api"), Some(991));
        assert_eq!(uid_of(PASSWD, "ruddi"), None);
        assert_eq!(gid_of(GROUP, "ruddi-sysd"), Some(990));
        assert_eq!(uid_of("bad:x:notanumber:0::/:/bin/sh", "bad"), None);
    }
}
