//! Looks names up in a compiled list file. This is on the DNS hot path:
//! a lookup does no heap allocation and walks the FST once.

use std::fs::File;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fst::raw::{Fst, Output};

use crate::compile::ListKind;
use crate::format::{HEADER_LEN, Header, ListMeta, VERSION};

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("not a RuDDI list file")]
    BadMagic,
    #[error("list format version {0} is not supported (this build reads {VERSION})")]
    Version(u32),
    #[error("list file is corrupt: {0}")]
    Corrupt(&'static str),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug)]
enum Backing {
    Mapped(ruddi_sys::Mmap),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for Backing {
    fn as_ref(&self) -> &[u8] {
        match self {
            Backing::Mapped(m) => m,
            Backing::Owned(v) => v,
        }
    }
}

/// A sub-range of the file, so the FST can borrow from the mapping.
#[derive(Debug, Clone)]
struct Slice {
    data: Arc<Backing>,
    start: usize,
    end: usize,
}

impl AsRef<[u8]> for Slice {
    fn as_ref(&self) -> &[u8] {
        self.data
            .as_ref()
            .as_ref()
            .get(self.start..self.end)
            .unwrap_or(&[])
    }
}

/// A set of lists, one bit per list in the file (for group policies).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListSet {
    words: Vec<u64>,
}

impl ListSet {
    pub fn with_capacity(lists: usize) -> Self {
        Self {
            words: vec![0; lists.div_ceil(64).max(1)],
        }
    }
    pub fn insert(&mut self, list: u16) {
        let i = usize::from(list);
        if self.words.len() <= i / 64 {
            self.words.resize(i / 64 + 1, 0);
        }
        if let Some(w) = self.words.get_mut(i / 64) {
            *w |= 1 << (i % 64);
        }
    }
    pub fn contains(&self, list: u16) -> bool {
        let i = usize::from(list);
        self.words
            .get(i / 64)
            .is_some_and(|w| w & (1 << (i % 64)) != 0)
    }
    /// Lowest list present in both this set and `mask`.
    fn first_common(&self, mask: &[u8]) -> Option<u16> {
        for (wi, chunk) in mask.as_chunks::<8>().0.iter().enumerate() {
            let m = u64::from_le_bytes(*chunk);
            let both = m & self.words.get(wi).copied().unwrap_or(0);
            if both != 0 {
                return u16::try_from(wi * 64 + both.trailing_zeros() as usize).ok();
            }
        }
        None
    }
    fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.words.iter().enumerate().flat_map(|(wi, &w)| {
            (0..64)
                .filter(move |b| w & (1 << b) != 0)
                .filter_map(move |b| u16::try_from(wi * 64 + b).ok())
        })
    }
}

/// Which lists of a file apply to a client group.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    block: ListSet,
    allow: ListSet,
}

/// Result of a policy check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// No rule of the group's lists covers the name.
    NotListed,
    /// Blocked by this list.
    Blocked { list: u16 },
    /// An allow rule wins (also when a block rule matched).
    Allowed { list: u16 },
}

/// One matching rule, for "which list blocks this domain?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub list: u16,
    /// The rule's name, e.g. `example.com`.
    pub rule: String,
    /// `true` for `||name^` rules that cover subdomains.
    pub subtree: bool,
}

/// An open compiled list file.
pub struct Blocklist {
    fst: Fst<Slice>,
    masks: Slice,
    stride_bytes: usize,
    lists: Vec<ListMeta>,
    header: Header,
    /// A lookup ran into FST data it could not decode (see
    /// [`Blocklist::is_damaged`]).
    damaged: AtomicBool,
}

impl std::fmt::Debug for Blocklist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blocklist")
            .field("header", &self.header)
            .field("lists", &self.lists.len())
            .finish()
    }
}

/// Most matches one name can produce: one per label (127) plus exact.
const MAX_HITS: usize = 130;

impl Blocklist {
    /// Opens and verifies a file. The CRC check reads the whole file once;
    /// pass `verify = false` only for files this process just wrote.
    pub fn open(path: &Path, verify: bool) -> Result<Self, OpenError> {
        let file = File::open(path)?;
        let map = ruddi_sys::map_readonly(&file)?;
        Self::from_backing(Backing::Mapped(map), verify)
    }

    /// Loads from bytes in memory (tests, tools).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, OpenError> {
        Self::from_backing(Backing::Owned(bytes), true)
    }

    fn from_backing(backing: Backing, verify: bool) -> Result<Self, OpenError> {
        let data = Arc::new(backing);
        let bytes: &[u8] = data.as_ref().as_ref();
        let header = Header::decode(bytes).ok_or(OpenError::BadMagic)?;
        if header.version != VERSION {
            return Err(OpenError::Version(header.version));
        }
        let range = |(off, len): (u64, u64)| -> Result<(usize, usize), OpenError> {
            let start = usize::try_from(off).map_err(|_| OpenError::Corrupt("offset"))?;
            let len = usize::try_from(len).map_err(|_| OpenError::Corrupt("length"))?;
            let end = start.checked_add(len).ok_or(OpenError::Corrupt("range"))?;
            if start < HEADER_LEN || end > bytes.len() {
                return Err(OpenError::Corrupt("section out of bounds"));
            }
            Ok((start, end))
        };
        let fst_r = range(header.fst)?;
        let masks_r = range(header.mask_table)?;
        let meta_r = range(header.meta)?;
        if verify {
            let body = bytes.get(HEADER_LEN..).unwrap_or(&[]);
            if crc32fast::hash(body) != header.crc32 {
                return Err(OpenError::Corrupt("checksum mismatch"));
            }
        }
        // Checked: 32 bits times 8 does not fit a 32-bit board's `usize`.
        let stride_bytes = usize::try_from(header.stride)
            .ok()
            .and_then(|s| s.checked_mul(8))
            .ok_or(OpenError::Corrupt("stride"))?;
        let table = usize::try_from(header.masks)
            .ok()
            .and_then(|n| n.checked_mul(stride_bytes));
        if stride_bytes == 0 || Some(masks_r.1 - masks_r.0) != table {
            return Err(OpenError::Corrupt("mask table size"));
        }
        let lists: Vec<ListMeta> =
            serde_json::from_slice(bytes.get(meta_r.0..meta_r.1).unwrap_or(&[]))
                .map_err(|_| OpenError::Corrupt("metadata"))?;
        if lists.len() != header.lists as usize || lists.len().div_ceil(8) > stride_bytes {
            return Err(OpenError::Corrupt("list count"));
        }
        // On 32-bit boards the `fst` crate panics, instead of failing, when
        // the root address or the key count in the trailer is beyond 4 GiB.
        let slice = Slice {
            data: data.clone(),
            start: fst_r.0,
            end: fst_r.1,
        };
        let fst = catch_unwind(AssertUnwindSafe(|| Fst::new(slice)))
            .ok()
            .and_then(Result::ok)
            .ok_or(OpenError::Corrupt("fst"))?;
        let masks = Slice {
            data,
            start: masks_r.0,
            end: masks_r.1,
        };
        Ok(Self {
            fst,
            masks,
            stride_bytes,
            lists,
            header,
            damaged: AtomicBool::new(false),
        })
    }

    /// True once a lookup met FST data that does not decode. The checksum
    /// matched, so only a writer that was taken over can make such a file;
    /// the `fst` crate panics on it, and the lookup catches that, finds
    /// nothing and sets this flag. The user of the file should drop it.
    pub fn is_damaged(&self) -> bool {
        self.damaged.load(Ordering::Relaxed)
    }

    /// Decodes every node and checks every mask id: true when no lookup can
    /// fail. Reads the whole FST, so for batch jobs (the list updater), not
    /// for the DNS path.
    pub fn check_structure(&self) -> bool {
        let n_masks = u64::from(self.header.masks);
        let ok = catch_unwind(AssertUnwindSafe(|| {
            let mut stream = self.fst.stream();
            while let Some((_, out)) = fst::Streamer::next(&mut stream) {
                if out.value() >= n_masks {
                    return false;
                }
            }
            true
        }));
        ok.unwrap_or(false)
    }

    pub fn lists(&self) -> &[ListMeta] {
        &self.lists
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Index of a list by name and kind.
    pub fn list_id(&self, name: &str, kind: ListKind) -> Option<u16> {
        let i = self
            .lists
            .iter()
            .position(|l| l.name == name && l.kind == kind)?;
        u16::try_from(i).ok()
    }

    /// A policy covering the named subscriptions (both their block and
    /// their allow parts). Unknown names are ignored.
    pub fn policy<'a>(&self, subscriptions: impl IntoIterator<Item = &'a str>) -> Policy {
        let mut p = Policy {
            block: ListSet::with_capacity(self.lists.len()),
            allow: ListSet::with_capacity(self.lists.len()),
        };
        for name in subscriptions {
            for (i, l) in self.lists.iter().enumerate() {
                if l.name == name {
                    let Ok(i) = u16::try_from(i) else { continue };
                    match l.kind {
                        ListKind::Block => p.block.insert(i),
                        ListKind::Allow => p.allow.insert(i),
                    }
                }
            }
        }
        p
    }

    /// A policy with every list in the file.
    pub fn policy_all(&self) -> Policy {
        self.policy(self.lists.iter().map(|l| l.name.as_str()))
    }

    fn mask(&self, id: u64) -> &[u8] {
        let Ok(id) = usize::try_from(id) else {
            return &[];
        };
        let start = id.saturating_mul(self.stride_bytes);
        self.masks
            .as_ref()
            .get(start..start.saturating_add(self.stride_bytes))
            .unwrap_or(&[])
    }

    /// Walks the FST along the reversed name and reports each hit as
    /// (mask id, length of the matched key in the reversed name, subtree).
    /// FST data that does not decode ends the walk and marks the file
    /// damaged instead of taking the caller down.
    fn walk(&self, qname: &str, mut hit: impl FnMut(u64, usize, bool)) {
        if self.is_damaged() {
            return;
        }
        let walked = catch_unwind(AssertUnwindSafe(|| self.walk_inner(qname, &mut hit)));
        if walked.is_err() {
            self.damaged.store(true, Ordering::Relaxed);
        }
    }

    fn walk_inner(&self, qname: &str, hit: &mut impl FnMut(u64, usize, bool)) {
        let mut lower = [0u8; 256];
        let name = qname.strip_suffix('.').unwrap_or(qname).as_bytes();
        let Some(dst) = lower.get_mut(..name.len()) else {
            return;
        };
        dst.copy_from_slice(name);
        dst.make_ascii_lowercase();
        let mut rev = [0u8; 256];
        let Some(key) = crate::reverse_labels(dst, &mut rev) else {
            return;
        };

        let fst = &self.fst;
        let mut node = fst.root();
        let mut out = Output::zero();
        for (i, &b) in key.iter().enumerate() {
            let Some(ti) = node.find_input(b) else { return };
            let t = node.transition(ti);
            out = out.cat(t.out);
            node = fst.node(t.addr);
            if b == b'.' && node.is_final() {
                // Subtree rule for the name key[..i].
                hit(out.cat(node.final_output()).value(), i, true);
            }
        }
        if node.is_final() {
            hit(out.cat(node.final_output()).value(), key.len(), false);
        }
        if let Some(ti) = node.find_input(b'.') {
            let t = node.transition(ti);
            let n = fst.node(t.addr);
            if n.is_final() {
                hit(
                    out.cat(t.out).cat(n.final_output()).value(),
                    key.len(),
                    true,
                );
            }
        }
    }

    /// The DNS hot path: decides a name for one group's policy.
    pub fn verdict(&self, qname: &str, policy: &Policy) -> Verdict {
        let mut hits = [0u64; MAX_HITS];
        let mut n = 0;
        self.walk(qname, |id, _, _| {
            if let Some(slot) = hits.get_mut(n) {
                *slot = id;
                n += 1;
            }
        });
        let mut blocked = None;
        for &id in hits.get(..n).unwrap_or(&[]) {
            let mask = self.mask(id);
            if let Some(list) = policy.allow.first_common(mask) {
                return Verdict::Allowed { list };
            }
            if blocked.is_none() {
                blocked = policy.block.first_common(mask);
            }
        }
        blocked.map_or(Verdict::NotListed, |list| Verdict::Blocked { list })
    }

    /// Every rule in every list that matches `qname` (for tools and the UI).
    pub fn explain(&self, qname: &str) -> Vec<Match> {
        let name = qname
            .strip_suffix('.')
            .unwrap_or(qname)
            .to_ascii_lowercase();
        let mut rev = [0u8; 256];
        let rev_name: Vec<u8> = crate::reverse_labels(name.as_bytes(), &mut rev)
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let mut found = Vec::new();
        self.walk(qname, |id, key_len, subtree| {
            let mut buf = [0u8; 256];
            let rule = rev_name
                .get(..key_len)
                .and_then(|k| crate::reverse_labels(k, &mut buf))
                .map(|r| String::from_utf8_lossy(r).into_owned())
                .unwrap_or_default();
            let mut set = ListSet::with_capacity(self.lists.len());
            for (wi, chunk) in self.mask(id).as_chunks::<8>().0.iter().enumerate() {
                if let Some(w) = set.words.get_mut(wi) {
                    *w = u64::from_le_bytes(*chunk);
                }
            }
            for list in set.iter() {
                found.push(Match {
                    list,
                    rule: rule.clone(),
                    subtree,
                });
            }
        });
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::Compiler;

    fn build(lists: &[(&str, ListKind, &str)]) -> Blocklist {
        let mut c = Compiler::new();
        for (name, kind, text) in lists {
            c.add_list(name, *kind, text.as_bytes()).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.rbl");
        c.write(&path, 0).unwrap();
        Blocklist::open(&path, true).unwrap()
    }

    /// The file with one byte of the FST changed and the checksum fixed,
    /// as only a writer that was taken over could make it.
    fn with_fst_byte(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
        let mut b = bytes.to_vec();
        let mut h = Header::decode(&b).unwrap();
        let start = usize::try_from(h.fst.0).unwrap();
        b[start + at] = value;
        h.crc32 = crc32fast::hash(&b[HEADER_LEN..]);
        b[..HEADER_LEN].copy_from_slice(&h.encode());
        b
    }

    #[test]
    fn damaged_fst_never_takes_a_lookup_down() {
        let mut c = Compiler::new();
        let text: String = (0..200)
            .map(|i| format!("||host{i}.tracker{}.example^\nads{i}.example.net\n", i % 7))
            .collect();
        c.add_list("big", ListKind::Block, text.as_bytes()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.rbl");
        c.write(&path, 0).unwrap();
        let good = std::fs::read(&path).unwrap();
        assert!(
            Blocklist::from_bytes(good.clone())
                .unwrap()
                .check_structure()
        );
        let fst_len = usize::try_from(Header::decode(&good).unwrap().fst.1).unwrap();
        let names = [
            "a.host3.tracker3.example",
            "ads17.example.net",
            "x.y.z",
            "example",
        ];
        let (mut damaged, mut refused) = (0, 0);
        for at in 0..fst_len {
            for value in [0x00, 0xff, 0x7f] {
                let Ok(bl) = Blocklist::from_bytes(with_fst_byte(&good, at, value)) else {
                    continue;
                };
                let p = bl.policy_all();
                for n in names {
                    // Must return, whatever the bytes are.
                    let _ = bl.verdict(n, &p);
                    let _ = bl.explain(n);
                }
                if bl.is_damaged() {
                    damaged += 1;
                    assert!(!bl.check_structure(), "byte {at} = {value:#x}");
                }
                if !bl.check_structure() {
                    refused += 1;
                }
            }
        }
        // Some changes must have hit undecodable data, or this test proves
        // nothing.
        assert!(damaged > 0, "no damaging change found");
        assert!(refused >= damaged);
    }

    #[test]
    fn exact_and_subtree_semantics() {
        let bl = build(&[
            ("hosts", ListKind::Block, "0.0.0.0 ads.example.com\n"),
            ("abp", ListKind::Block, "||tracker.net^\n"),
        ]);
        let all = bl.policy_all();
        let hosts = bl.list_id("hosts", ListKind::Block).unwrap();
        let abp = bl.list_id("abp", ListKind::Block).unwrap();
        assert_eq!(
            bl.verdict("ads.example.com", &all),
            Verdict::Blocked { list: hosts }
        );
        assert_eq!(
            bl.verdict("ADS.Example.com.", &all),
            Verdict::Blocked { list: hosts }
        );
        // hosts and plain-domain rules match only the exact name
        assert_eq!(bl.verdict("x.ads.example.com", &all), Verdict::NotListed);
        assert_eq!(bl.verdict("example.com", &all), Verdict::NotListed);
        // ABP rules cover the name and everything below it
        assert_eq!(
            bl.verdict("tracker.net", &all),
            Verdict::Blocked { list: abp }
        );
        assert_eq!(
            bl.verdict("a.b.tracker.net", &all),
            Verdict::Blocked { list: abp }
        );
        assert_eq!(bl.verdict("nottracker.net", &all), Verdict::NotListed);
        assert_eq!(bl.verdict("tracker.net.evil", &all), Verdict::NotListed);
        assert_eq!(bl.verdict("", &all), Verdict::NotListed);
        assert_eq!(bl.verdict(&"a.".repeat(200), &all), Verdict::NotListed);
    }

    #[test]
    fn exceptions_and_allowlists_win() {
        let bl = build(&[
            (
                "ads",
                ListKind::Block,
                "||doubleclick.net^\n@@||safe.doubleclick.net^\n",
            ),
            ("mine", ListKind::Allow, "ok.tracker.org\n"),
            ("trackers", ListKind::Block, "ok.tracker.org\n"),
        ]);
        let all = bl.policy_all();
        assert!(matches!(
            bl.verdict("x.doubleclick.net", &all),
            Verdict::Blocked { .. }
        ));
        assert!(matches!(
            bl.verdict("a.safe.doubleclick.net", &all),
            Verdict::Allowed { .. }
        ));
        assert!(matches!(
            bl.verdict("ok.tracker.org", &all),
            Verdict::Allowed { .. }
        ));
        // A group without the allowlist is blocked.
        let strict = bl.policy(["trackers"]);
        assert!(matches!(
            bl.verdict("ok.tracker.org", &strict),
            Verdict::Blocked { .. }
        ));
        // A group without any list sees nothing.
        assert_eq!(
            bl.verdict("x.doubleclick.net", &bl.policy([])),
            Verdict::NotListed
        );
        assert_eq!(bl.lists().len(), 4, "ads has a block and an allow part");
    }

    #[test]
    fn explain_lists_every_rule() {
        let bl = build(&[
            ("a", ListKind::Block, "||example.com^\n"),
            (
                "b",
                ListKind::Block,
                "0.0.0.0 ads.example.com\n||ads.example.com^\n",
            ),
        ]);
        let mut m = bl.explain("ads.example.com");
        m.sort_by(|x, y| (x.list, &x.rule, x.subtree).cmp(&(y.list, &y.rule, y.subtree)));
        assert_eq!(
            m,
            vec![
                Match {
                    list: 0,
                    rule: "example.com".into(),
                    subtree: true
                },
                Match {
                    list: 1,
                    rule: "ads.example.com".into(),
                    subtree: false
                },
                Match {
                    list: 1,
                    rule: "ads.example.com".into(),
                    subtree: true
                },
            ]
        );
    }

    #[test]
    fn many_lists_use_wide_masks() {
        let mut c = Compiler::new();
        for i in 0..150 {
            c.add_list(
                &format!("l{i}"),
                ListKind::Block,
                format!("d{i}.example\nshared.example\n").as_bytes(),
            )
            .unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("w.rbl");
        let s = c.write(&p, 0).unwrap();
        assert_eq!(s.lists, 150);
        let bl = Blocklist::open(&p, true).unwrap();
        assert_eq!(bl.header().stride, 3);
        assert_eq!(bl.explain("shared.example").len(), 150);
        assert_eq!(
            bl.verdict("d149.example", &bl.policy(["l149"])),
            Verdict::Blocked { list: 149 }
        );
        assert_eq!(
            bl.verdict("d149.example", &bl.policy(["l1"])),
            Verdict::NotListed
        );
    }

    #[test]
    fn corruption_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.rbl");
        let mut c = Compiler::new();
        c.add_list("x", ListKind::Block, &b"a.example\nb.example\n"[..])
            .unwrap();
        c.write(&p, 0).unwrap();
        let good = std::fs::read(&p).unwrap();
        let mut flipped = good.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x40;
        assert!(matches!(
            Blocklist::from_bytes(flipped),
            Err(OpenError::Corrupt(_))
        ));
        assert!(matches!(
            Blocklist::from_bytes(good[..50].to_vec()),
            Err(OpenError::BadMagic)
        ));
        let mut truncated = good.clone();
        truncated.truncate(good.len() - 10);
        assert!(Blocklist::from_bytes(truncated).is_err());
        assert!(Blocklist::from_bytes(good).is_ok());
    }

    #[test]
    fn empty_compile_is_valid() {
        let bl = build(&[]);
        assert_eq!(
            bl.verdict("example.com", &bl.policy_all()),
            Verdict::NotListed
        );
    }
}
