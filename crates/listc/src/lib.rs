//! Blocklists for `ruddi-dnsd`: parse, compile, match.
//!
//! A compiled list file (`.rbl`) holds every rule of every subscribed list
//! in one [finite state transducer](https://docs.rs/fst) keyed by the
//! *reversed* domain name (`ads.example.com` is stored as
//! `com.example.ads`). Rules that cover a whole subtree get a trailing dot
//! (`com.example.`). One walk along the reversed query name then finds the
//! exact rule and every subtree rule above it, in time proportional to the
//! length of the name, whatever the number of rules.
//!
//! Each key maps to a set of lists, stored once per distinct set in a
//! bitmask table, so a group's policy ("which lists apply to this client")
//! is a bitwise AND. The file is memory-mapped: it costs page cache, not
//! anonymous memory, so under pressure the kernel drops and re-reads it
//! instead of swapping (plan section 4.8). Files are immutable and replaced
//! by rename.

pub mod compile;
pub mod fetch;
pub mod format;
pub mod matcher;
pub mod memlimit;
pub mod parse;
pub mod update;

pub use compile::{Compiler, ListKind};
pub use matcher::{Blocklist, ListSet, Match, Verdict};
pub use parse::ListStats;

/// Writes `name` reversed by label into `buf` (`a.b.c` becomes `c.b.a`).
/// Returns `None` if the name is longer than a DNS name can be.
pub fn reverse_labels<'a>(name: &[u8], buf: &'a mut [u8; 256]) -> Option<&'a [u8]> {
    if name.len() > 253 {
        return None;
    }
    let mut pos = 0;
    for (i, label) in name.rsplit(|&b| b == b'.').enumerate() {
        if i > 0 {
            *buf.get_mut(pos)? = b'.';
            pos += 1;
        }
        buf.get_mut(pos..pos + label.len())?.copy_from_slice(label);
        pos += label.len();
    }
    buf.get(..pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverses_labels() {
        let mut buf = [0u8; 256];
        assert_eq!(
            reverse_labels(b"ads.example.com", &mut buf),
            Some(&b"com.example.ads"[..])
        );
        assert_eq!(reverse_labels(b"com", &mut buf), Some(&b"com"[..]));
        assert_eq!(reverse_labels(b"", &mut buf), Some(&b""[..]));
        assert_eq!(reverse_labels(&[b'a'; 254], &mut buf), None);
    }
}
