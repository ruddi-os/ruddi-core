//! On-disk layout of a compiled list (`.rbl`), all integers little-endian:
//!
//! ```text
//! 0    magic "RUDDIBL\0"
//! 8    u32 format version
//! 12   u32 flags (0)
//! 16   u32 number of lists
//! 20   u32 mask stride in u64 words
//! 24   u32 number of masks
//! 28   u32 crc32 of every byte after the header
//! 32   u64 number of keys
//! 40   u64 created (Unix seconds)
//! 48   u64 fst offset      56  u64 fst length
//! 64   u64 masks offset    72  u64 masks length
//! 80   u64 meta offset     88  u64 meta length
//! 96   (end of header)
//! ```
//!
//! The FST maps a reversed name to a mask index. Masks are `stride` u64
//! words each, one bit per list. Meta is JSON: name, kind and parse
//! statistics for each list.

use serde::{Deserialize, Serialize};

use crate::compile::ListKind;
use crate::parse::ListStats;

pub const MAGIC: &[u8; 8] = b"RUDDIBL\0";
pub const VERSION: u32 = 1;
pub const HEADER_LEN: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    pub version: u32,
    pub lists: u32,
    pub stride: u32,
    pub masks: u32,
    pub crc32: u32,
    pub keys: u64,
    pub created: u64,
    pub fst: (u64, u64),
    pub mask_table: (u64, u64),
    pub meta: (u64, u64),
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        let mut w = Writer {
            buf: &mut b,
            pos: 0,
        };
        w.bytes(MAGIC);
        w.u32(self.version);
        w.u32(0);
        w.u32(self.lists);
        w.u32(self.stride);
        w.u32(self.masks);
        w.u32(self.crc32);
        w.u64(self.keys);
        w.u64(self.created);
        for (off, len) in [self.fst, self.mask_table, self.meta] {
            w.u64(off);
            w.u64(len);
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.get(..8)? != MAGIC {
            return None;
        }
        let u32_at = |o: usize| Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?));
        let u64_at = |o: usize| Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?));
        Some(Self {
            version: u32_at(8)?,
            lists: u32_at(16)?,
            stride: u32_at(20)?,
            masks: u32_at(24)?,
            crc32: u32_at(28)?,
            keys: u64_at(32)?,
            created: u64_at(40)?,
            fst: (u64_at(48)?, u64_at(56)?),
            mask_table: (u64_at(64)?, u64_at(72)?),
            meta: (u64_at(80)?, u64_at(88)?),
        })
    }
}

struct Writer<'a> {
    buf: &'a mut [u8; HEADER_LEN],
    pos: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, v: &[u8]) {
        if let Some(dst) = self.buf.get_mut(self.pos..self.pos + v.len()) {
            dst.copy_from_slice(v);
        }
        self.pos += v.len();
    }
    fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
}

/// Metadata for one list inside a compiled file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMeta {
    /// Subscription name (from config). A subscription whose file holds
    /// both block rules and `@@` exceptions appears twice, once per kind.
    pub name: String,
    pub kind: ListKind,
    pub stats: ListStats,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = Header {
            version: VERSION,
            lists: 3,
            stride: 1,
            masks: 7,
            crc32: 0xdead_beef,
            keys: 400_000,
            created: 1_800_000_000,
            fst: (96, 1000),
            mask_table: (1096, 56),
            meta: (1152, 300),
        };
        assert_eq!(Header::decode(&h.encode()), Some(h));
        let mut bad = h.encode();
        bad[0] = b'X';
        assert_eq!(Header::decode(&bad), None);
        assert_eq!(Header::decode(&bad[..10]), None);
    }
}
