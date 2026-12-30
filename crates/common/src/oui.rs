//! Vendor names of MAC addresses, for the device inventory (plan 6 and
//! 9.2), from the IEEE registry (MA-L, MA-M and MA-S assignments).
//!
//! `data/oui.tsv` is the text form kept in the repository (one line per
//! assignment: 6, 7 or 9 hex digits, a tab, the name), made from the IEEE
//! CSV files by `cargo run -p ruddi-common --example oui -- from-ieee`.
//! The packaging step turns it into the compact file [`OUI_FILE`], which is
//! searched on disk with positioned reads, so a lookup costs no memory.
//!
//! File layout (all integers big-endian):
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 8 | magic `RUDDIOUI` |
//! | 8 | 2 | version (1) |
//! | 10 | 2 | reserved (0) |
//! | 12 | 4 | number of records |
//! | 16 | 4 | length of the name section |
//! | 20 | 4 | date of the registry data, `YYYYMMDD` |
//! | 24 | 10 each | records, sorted by prefix then length: 5 bytes prefix (the first 40 bits of the address, bits past the length zero), 1 byte length in bits (24, 28 or 36), 4 bytes offset of the name |
//! | ... | | names: 1 byte length, then UTF-8 |

use std::fs::File;
use std::io;
use std::path::Path;

use crate::querylog::Mac;

/// Where the image installs the table.
pub const OUI_FILE: &str = "/usr/share/ruddi/oui.bin";

const MAGIC: &[u8; 8] = b"RUDDIOUI";
const VERSION: u16 = 1;
const HEADER_LEN: u64 = 24;
const RECORD_LEN: u64 = 10;
/// Larger files are refused (the real table is about 1.5 MB).
pub const MAX_FILE_BYTES: u64 = 16 << 20;
/// Assignment sizes, longest first, as lookups try them.
const LENGTHS: [u8; 3] = [36, 28, 24];

/// One assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// The first 40 bits of the addresses it covers; bits past `bits`
    /// are zero.
    pub prefix: u64,
    /// 24 (MA-L), 28 (MA-M) or 36 (MA-S).
    pub bits: u8,
    pub name: String,
}

/// A locally administered address: chosen by the device, often a random
/// "private" address that phones and laptops use per network. It has no
/// vendor.
pub fn is_locally_administered(mac: &Mac) -> bool {
    mac.0[0] & 0x02 != 0
}

fn mask(bits: u8) -> u64 {
    let ones = (1u64 << 40) - 1;
    ones & !((1u64 << (40 - u32::from(bits).min(40))) - 1)
}

fn prefix40(mac: &Mac) -> u64 {
    mac.0
        .iter()
        .take(5)
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

/// Parses `oui.tsv`. Lines starting with `#` and empty lines are skipped.
pub fn parse_tsv(text: &str) -> Result<Vec<Assignment>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |why: &str| format!("line {}: {why}", i + 1);
        let (hex, name) = line.split_once('\t').ok_or_else(|| bad("no tab"))?;
        let bits: u8 = match hex.len() {
            6 => 24,
            7 => 28,
            9 => 36,
            _ => return Err(bad("prefix must have 6, 7 or 9 hex digits")),
        };
        let v = u64::from_str_radix(hex, 16).map_err(|_| bad("not hex"))?;
        let prefix = v << (40 - u32::from(bits));
        let name = name.trim();
        if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
            return Err(bad("name must be 1-255 bytes without control characters"));
        }
        out.push(Assignment {
            prefix,
            bits,
            name: name.to_owned(),
        });
    }
    Ok(out)
}

/// The text form, sorted.
pub fn to_tsv(list: &[Assignment], header: &str) -> String {
    let mut sorted: Vec<&Assignment> = list.iter().collect();
    sorted.sort_by_key(|a| (a.prefix, a.bits));
    let mut out = String::new();
    for line in header.lines() {
        out.push_str("# ");
        out.push_str(line);
        out.push('\n');
    }
    for a in sorted {
        let digits = usize::from(a.bits / 4);
        let v = a.prefix >> (40 - u32::from(a.bits));
        out.push_str(&format!("{v:0digits$X}\t{}\n", a.name));
    }
    out
}

/// Builds the compact file. Duplicate assignments keep the first name.
pub fn build(list: &[Assignment], date: u32) -> Result<Vec<u8>, String> {
    let mut sorted: Vec<&Assignment> = list.iter().collect();
    sorted.sort_by_key(|a| (a.prefix, a.bits));
    sorted.dedup_by_key(|a| (a.prefix, a.bits));
    let mut names: Vec<u8> = Vec::new();
    let mut offsets: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    let mut records: Vec<u8> = Vec::with_capacity(sorted.len() * 10);
    for a in &sorted {
        if !LENGTHS.contains(&a.bits) || a.prefix & !mask(a.bits) != 0 {
            return Err(format!("bad assignment {:010x}/{}", a.prefix, a.bits));
        }
        let off = match offsets.get(a.name.as_str()) {
            Some(o) => *o,
            None => {
                let o = u32::try_from(names.len()).map_err(|_| "names too long")?;
                let len = u8::try_from(a.name.len()).map_err(|_| "name too long")?;
                names.push(len);
                names.extend_from_slice(a.name.as_bytes());
                offsets.insert(&a.name, o);
                o
            }
        };
        records.extend_from_slice(&a.prefix.to_be_bytes()[3..]);
        records.push(a.bits);
        records.extend_from_slice(&off.to_be_bytes());
    }
    let count = u32::try_from(sorted.len()).map_err(|_| "too many records")?;
    let names_len = u32::try_from(names.len()).map_err(|_| "names too long")?;
    let mut out = Vec::with_capacity(24 + records.len() + names.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&names_len.to_be_bytes());
    out.extend_from_slice(&date.to_be_bytes());
    out.extend_from_slice(&records);
    out.extend_from_slice(&names);
    Ok(out)
}

/// Something to read the table from at an offset.
pub trait ReadAt {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl ReadAt for File {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, buf, off)
    }
}

impl ReadAt for Vec<u8> {
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let start = usize::try_from(off).map_err(|_| io::ErrorKind::UnexpectedEof)?;
        let src = self
            .get(start..start.saturating_add(buf.len()))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

/// An opened table.
#[derive(Debug)]
pub struct Table<S> {
    src: S,
    count: u64,
    names_off: u64,
    names_len: u64,
    /// Date of the registry data, `YYYYMMDD`.
    pub date: u32,
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("vendor table: {why}"))
}

impl Table<File> {
    pub fn open(path: &Path) -> io::Result<Self> {
        let f = File::open(path)?;
        let len = f.metadata()?.len();
        Self::new(f, len)
    }
}

impl<S: ReadAt> Table<S> {
    /// Checks the header against the source's length.
    pub fn new(src: S, len: u64) -> io::Result<Self> {
        if len > MAX_FILE_BYTES {
            return Err(invalid("too large"));
        }
        let mut h = [0u8; 24];
        src.read_at(0, &mut h)?;
        let be32 = |i: usize| -> u64 {
            let mut b = [0u8; 4];
            b.copy_from_slice(h.get(i..i + 4).unwrap_or(&[0; 4]));
            u64::from(u32::from_be_bytes(b))
        };
        if h.get(..8) != Some(MAGIC.as_slice()) {
            return Err(invalid("not a vendor table"));
        }
        if h.get(8..10) != Some(VERSION.to_be_bytes().as_slice()) {
            return Err(invalid("unknown version"));
        }
        let count = be32(12);
        let names_len = be32(16);
        let names_off = HEADER_LEN + count * RECORD_LEN;
        if names_off + names_len != len {
            return Err(invalid("length does not match the header"));
        }
        let date = u32::try_from(be32(20)).unwrap_or(0);
        Ok(Self {
            src,
            count,
            names_off,
            names_len,
            date,
        })
    }

    pub fn len(&self) -> u64 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn record(&self, i: u64) -> io::Result<(u64, u8, u64)> {
        let mut r = [0u8; 10];
        self.src.read_at(HEADER_LEN + i * RECORD_LEN, &mut r)?;
        let [p0, p1, p2, p3, p4, bits, o0, o1, o2, o3] = r;
        let prefix = u64::from_be_bytes([0, 0, 0, p0, p1, p2, p3, p4]);
        let off = u64::from(u32::from_be_bytes([o0, o1, o2, o3]));
        Ok((prefix, bits, off))
    }

    fn name(&self, off: u64) -> io::Result<String> {
        if off >= self.names_len {
            return Err(invalid("name outside the table"));
        }
        let mut len = [0u8; 1];
        self.src.read_at(self.names_off + off, &mut len)?;
        if off + 1 + u64::from(len[0]) > self.names_len {
            return Err(invalid("name outside the table"));
        }
        let mut buf = vec![0u8; usize::from(len[0])];
        self.src.read_at(self.names_off + off + 1, &mut buf)?;
        String::from_utf8(buf).map_err(|_| invalid("name is not UTF-8"))
    }

    fn find(&self, prefix: u64, bits: u8) -> io::Result<Option<u64>> {
        let (mut lo, mut hi) = (0u64, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (p, b, off) = self.record(mid)?;
            match (p, b).cmp(&(prefix, bits)) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Ok(Some(off)),
            }
        }
        Ok(None)
    }

    /// The vendor of an address: the longest assignment that covers it.
    /// `None` for locally administered and group addresses, and for
    /// addresses nobody registered.
    pub fn vendor(&self, mac: &Mac) -> io::Result<Option<String>> {
        if is_locally_administered(mac) || mac.0[0] & 0x01 != 0 {
            return Ok(None);
        }
        let p = prefix40(mac);
        for bits in LENGTHS {
            if let Some(off) = self.find(p & mask(bits), bits)? {
                return self.name(off).map(Some);
            }
        }
        Ok(None)
    }
}

/// Shortens an organisation name from the registry for display: legal
/// forms at the end ("Inc.", "Co., Ltd.", "GmbH", ...) and extra spaces go.
pub fn short_name(org: &str) -> String {
    const FORMS: &[&str] = &[
        "gmbh & co. kg",
        "gmbh & co kg",
        "gmbh & co",
        "& co. kg",
        "& co kg",
        "co., ltd.",
        "co.,ltd.",
        "co., ltd",
        "co.,ltd",
        "co. ltd.",
        "co. ltd",
        "co ltd",
        "& co.",
        "& co",
        "l.l.c.",
        "s.p.a.",
        "s.r.l.",
        "s.a.s.",
        "corporation",
        "limited",
        "co. kg",
        "inc.",
        "ltd.",
        "corp.",
        "gmbh",
        "s.a.",
        "b.v.",
        "inc",
        "ltd",
        "llc",
        "corp",
        "co.",
        "a/s",
        "pty",
        "pvt",
        "plc",
        "srl",
        "sas",
        "co",
        "bv",
        "ag",
        "ab",
        "oy",
        "kg",
    ];
    let mut s: String = org.split_whitespace().collect::<Vec<_>>().join(" ");
    loop {
        let trimmed = s.trim_end_matches([' ', ',', '.', '&']).len();
        let lower = s.to_ascii_lowercase();
        let cut = FORMS.iter().find_map(|f| {
            let base = lower.strip_suffix(f)?;
            // Only a whole word, and never the whole name.
            (base.ends_with([' ', ',']) && base.trim_end_matches([' ', ',']).len() >= 2)
                .then(|| base.trim_end_matches([' ', ',']).len())
        });
        match cut {
            Some(n) => s.truncate(n),
            None if trimmed < s.len() && trimmed >= 2 => s.truncate(trimmed),
            None => break,
        }
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const TSV: &str = "# test\n\
        B827EB\tRaspberry Pi Foundation\n\
        DCA632\tRaspberry Pi Trading\n\
        70B3D5\tIEEE Registration Authority\n\
        70B3D5F2F\tSmall Maker\n\
        F0ACD7A\tMedium Maker\n\
        F0ACD7\tBig Maker\n";

    fn table() -> Table<Vec<u8>> {
        let list = parse_tsv(TSV).unwrap();
        let bin = build(&list, 20_261_228).unwrap();
        let len = bin.len() as u64;
        Table::new(bin, len).unwrap()
    }

    fn mac(s: &str) -> Mac {
        s.parse().unwrap()
    }

    #[test]
    fn longest_assignment_wins() {
        let t = table();
        assert_eq!(t.len(), 6);
        assert_eq!(t.date, 20_261_228);
        let v = |m: &str| t.vendor(&mac(m)).unwrap();
        assert_eq!(
            v("b8:27:eb:12:34:56").as_deref(),
            Some("Raspberry Pi Foundation")
        );
        assert_eq!(
            v("dc:a6:32:00:00:01").as_deref(),
            Some("Raspberry Pi Trading")
        );
        assert_eq!(v("70:b3:d5:f2:f1:23").as_deref(), Some("Small Maker"));
        assert_eq!(
            v("70:b3:d5:f3:00:00").as_deref(),
            Some("IEEE Registration Authority")
        );
        assert_eq!(v("f0:ac:d7:a1:00:00").as_deref(), Some("Medium Maker"));
        assert_eq!(v("f0:ac:d7:b1:00:00").as_deref(), Some("Big Maker"));
        assert_eq!(v("00:00:01:00:00:00"), None);
        // Random (locally administered) and group addresses have no vendor.
        assert_eq!(v("da:a6:32:00:00:01"), None);
        assert_eq!(v("01:00:5e:00:00:01"), None);
    }

    #[test]
    fn text_form_round_trips() {
        let list = parse_tsv(TSV).unwrap();
        let text = to_tsv(&list, "test");
        let again = parse_tsv(&text).unwrap();
        assert_eq!(again.len(), list.len());
        assert!(text.starts_with("# test\n70B3D5\t"));
        assert!(text.contains("70B3D5F2F\tSmall Maker\n"));
    }

    #[test]
    fn damaged_files_are_refused() {
        let list = parse_tsv(TSV).unwrap();
        let bin = build(&list, 0).unwrap();
        let len = bin.len() as u64;
        let mut short = bin.clone();
        short.pop();
        assert!(Table::new(short, len - 1).is_err());
        let mut magic = bin.clone();
        magic[0] = b'X';
        assert!(Table::new(magic, len).is_err());
        // A name offset past the end gives an error, not a panic.
        let mut bad = bin.clone();
        bad[24 + 6..24 + 10].copy_from_slice(&u32::MAX.to_be_bytes());
        let t = Table::new(bad, len).unwrap();
        let first = mac("70:b3:d5:00:00:00");
        assert!(t.vendor(&first).is_err());
        assert!(parse_tsv("12345\tX\n").is_err());
        assert!(parse_tsv("ZZZZZZ\tX\n").is_err());
        assert!(parse_tsv("123456\t\n").is_err());
    }

    #[test]
    fn real_table_from_the_repository() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/oui.tsv");
        let list = parse_tsv(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(list.len() > 50_000, "{}", list.len());
        let bin = build(&list, 0).unwrap();
        assert!(bin.len() < 2 << 20, "{}", bin.len());
        let len = u64::try_from(bin.len()).unwrap();
        let t = Table::new(bin, len).unwrap();
        let v = |m: &str| t.vendor(&mac(m)).unwrap();
        assert_eq!(
            v("b8:27:eb:01:02:03").as_deref(),
            Some("Raspberry Pi Foundation")
        );
        assert_eq!(
            v("dc:a6:32:01:02:03").as_deref(),
            Some("Raspberry Pi Trading")
        );
        assert_eq!(v("de:a6:32:01:02:03"), None);
    }

    #[test]
    fn names_are_shortened_for_display() {
        assert_eq!(short_name("Apple, Inc."), "Apple");
        assert_eq!(
            short_name("Samsung Electronics Co.,Ltd"),
            "Samsung Electronics"
        );
        assert_eq!(
            short_name("Raspberry Pi (Trading) Ltd"),
            "Raspberry Pi (Trading)"
        );
        assert_eq!(
            short_name("AVM Audiovisuelles Marketing und Computersysteme GmbH"),
            "AVM Audiovisuelles Marketing und Computersysteme"
        );
        assert_eq!(
            short_name("Huawei Technologies Co., Ltd."),
            "Huawei Technologies"
        );
        assert_eq!(short_name("  Intel   Corporate "), "Intel Corporate");
        assert_eq!(short_name("AG"), "AG");
        assert_eq!(short_name("Ubiquiti Inc"), "Ubiquiti");
        assert_eq!(short_name("Nokia Oy Ab"), "Nokia");
        assert_eq!(short_name("ARBURG GmbH & Co"), "ARBURG");
        assert_eq!(short_name("2C - Trifonov & Co"), "2C - Trifonov");
        assert_eq!(short_name("A-JIN TECHLINE CO"), "A-JIN TECHLINE");
        assert_eq!(
            short_name("DB Communication & Systems Co., ltd."),
            "DB Communication & Systems"
        );
        assert_eq!(short_name("Cisco Systems, Inc"), "Cisco Systems");
        assert_eq!(short_name("MIKAMI & CO., LTD."), "MIKAMI");
        assert_eq!(short_name("C W F Hamilton & Co Ltd"), "C W F Hamilton");
    }
}
