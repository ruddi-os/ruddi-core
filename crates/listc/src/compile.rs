//! Builds a compiled list file from any number of source lists.
//!
//! Memory: keys are stored back to back in one byte arena with an 8-byte
//! index entry each, about 31 bytes per rule in all (3.7 million rules from
//! 16 real lists peaked at 117 MB, 2026-12-28). The FST is streamed straight
//! into the output file. [`Compiler::with_max_rules`] sets a budget, so a set
//! of lists too large for the device fails with a clear error instead of
//! being killed for running out of memory.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::format::{HEADER_LEN, Header, ListMeta, VERSION};
use crate::parse::{self, ListStats};

/// Whether a list's rules block or allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    Block,
    Allow,
}

/// Upper bound on lists in one file (each subscription uses one or two).
pub const MAX_LISTS: usize = 4096;
/// Upper bound on rules, to keep a runaway download from exhausting RAM.
pub const MAX_ENTRIES: usize = 20_000_000;
/// Memory one rule needs while compiling, with a margin over the 31 bytes
/// measured.
pub const BYTES_PER_RULE: u64 = 40;
/// Memory the compiler needs besides the rules (buffers, FST builder).
pub const BASE_BYTES: u64 = 16 << 20;

/// The most rules that fit in `memory` bytes while compiling.
pub fn rules_for_memory(memory: u64) -> usize {
    let n = memory.saturating_sub(BASE_BYTES) / BYTES_PER_RULE;
    usize::try_from(n).unwrap_or(usize::MAX).min(MAX_ENTRIES)
}

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("too many lists (limit {MAX_LISTS})")]
    TooManyLists,
    #[error("too many rules: more than {0}, the most this device can compile")]
    TooManyEntries(usize),
    #[error("FST build failed: {0}")]
    Fst(#[from] fst::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Copy)]
struct RawEntry {
    off: u32,
    len: u8,
    list: u16,
}

/// Accumulates rules from source lists, then writes one compiled file.
#[derive(Debug, Default)]
pub struct Compiler {
    lists: Vec<ListMeta>,
    arena: Vec<u8>,
    entries: Vec<RawEntry>,
    /// 0 means [`MAX_ENTRIES`].
    max_rules: usize,
}

/// Summary of a finished compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub lists: usize,
    pub rules: usize,
    pub keys: u64,
    pub masks: u32,
    pub bytes: u64,
}

impl Compiler {
    pub fn new() -> Self {
        Self::default()
    }

    /// A compiler that stops with [`CompileError::TooManyEntries`] after
    /// `max` rules (at most [`MAX_ENTRIES`]).
    pub fn with_max_rules(max: usize) -> Self {
        Self {
            max_rules: max.clamp(1, MAX_ENTRIES),
            ..Self::default()
        }
    }

    fn max_rules(&self) -> usize {
        if self.max_rules == 0 {
            MAX_ENTRIES
        } else {
            self.max_rules
        }
    }

    fn list_index(&mut self, name: &str, kind: ListKind) -> Result<u16, CompileError> {
        if let Some(i) = self
            .lists
            .iter()
            .position(|l| l.name == name && l.kind == kind)
        {
            return u16::try_from(i).map_err(|_| CompileError::TooManyLists);
        }
        if self.lists.len() >= MAX_LISTS {
            return Err(CompileError::TooManyLists);
        }
        self.lists.push(ListMeta {
            name: name.to_owned(),
            kind,
            stats: ListStats::default(),
        });
        u16::try_from(self.lists.len() - 1).map_err(|_| CompileError::TooManyLists)
    }

    fn push_key(&mut self, domain: &str, subtree: bool, list: u16) -> Result<(), CompileError> {
        let max = self.max_rules();
        if self.entries.len() >= max {
            return Err(CompileError::TooManyEntries(max));
        }
        let mut buf = [0u8; 256];
        let Some(rev) = crate::reverse_labels(domain.as_bytes(), &mut buf) else {
            return Ok(()); // normalize() already rejects names this long
        };
        let off = u32::try_from(self.arena.len()).map_err(|_| CompileError::TooManyEntries(max))?;
        self.arena.extend_from_slice(rev);
        if subtree {
            self.arena.push(b'.');
        }
        let len = rev.len() + usize::from(subtree);
        let len = u8::try_from(len).map_err(|_| CompileError::TooManyEntries(max))?;
        self.entries.push(RawEntry { off, len, list });
        Ok(())
    }

    /// Adds a source list. `kind` is the subscription's kind; `@@`
    /// exceptions inside a block list go to a companion allow list with
    /// the same name. Returns the parse statistics.
    pub fn add_list(
        &mut self,
        name: &str,
        kind: ListKind,
        reader: impl BufRead,
    ) -> Result<ListStats, CompileError> {
        let primary = self.list_index(name, kind)?;
        let mut companion: Option<u16> = None;
        let mut stats = ListStats::default();
        let mut pending: Vec<parse::Entry> = Vec::with_capacity(64);
        // Reading line by line through a reused buffer keeps memory flat
        // for very large source files; invalid UTF-8 lines are counted.
        let mut reader = reader;
        let mut line = Vec::with_capacity(256);
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            let Ok(text) = std::str::from_utf8(&line) else {
                stats.lines += 1;
                stats.invalid += 1;
                continue;
            };
            parse::parse_line(text, &mut stats, &mut |e| pending.push(e));
            for e in pending.drain(..) {
                let list = match (kind, e.allow) {
                    (ListKind::Block, true) => match companion {
                        Some(c) => c,
                        None => {
                            let c = self.list_index(name, ListKind::Allow)?;
                            companion = Some(c);
                            c
                        }
                    },
                    _ => primary,
                };
                self.push_key(&e.domain, e.subtree, list)?;
            }
        }
        if let Some(meta) = self.lists.get_mut(usize::from(primary)) {
            meta.stats = stats;
        }
        if let Some(meta) = companion.and_then(|c| self.lists.get_mut(usize::from(c))) {
            // The `@@` part: its rules, so `info` and the UI show them.
            meta.stats = ListStats {
                entries: stats.allow_entries,
                allow_entries: stats.allow_entries,
                ..ListStats::default()
            };
        }
        Ok(stats)
    }

    /// Writes the compiled file atomically (temp file, fsync, rename).
    pub fn write(self, path: &Path, created: u64) -> Result<Summary, CompileError> {
        let mut summary = None;
        let mut err = None;
        ruddi_common::fsutil::write_atomic_with(path, 0o644, |file| {
            match self.write_to(file, created) {
                Ok(s) => {
                    summary = Some(s);
                    Ok(())
                }
                Err(CompileError::Io(e)) => Err(e),
                Err(e) => {
                    err = Some(e);
                    Err(io::Error::other("compile failed"))
                }
            }
        })
        .map_err(|e| err.take().unwrap_or(CompileError::Io(e)))?;
        summary.ok_or_else(|| CompileError::Io(io::Error::other("no summary")))
    }

    fn write_to(mut self, file: &mut File, created: u64) -> Result<Summary, CompileError> {
        let arena = std::mem::take(&mut self.arena);
        let key = |e: &RawEntry| {
            let start = e.off as usize;
            arena.get(start..start + usize::from(e.len)).unwrap_or(&[])
        };
        self.entries
            .sort_unstable_by(|a, b| key(a).cmp(key(b)).then(a.list.cmp(&b.list)));

        let n_lists = self.lists.len();
        let stride = n_lists.div_ceil(64).max(1);
        let mut masks: Vec<u64> = Vec::new();
        let mut mask_ids: HashMap<Vec<u64>, u64> = HashMap::new();

        file.write_all(&[0u8; HEADER_LEN])?;
        let fst_off = HEADER_LEN as u64;
        let mut out = BufWriter::with_capacity(1 << 16, &mut *file);
        let mut builder = fst::MapBuilder::new(&mut out)?;
        let mut keys = 0u64;
        let mut i = 0;
        let mut set = vec![0u64; stride];
        while let Some(first) = self.entries.get(i) {
            let k = key(first);
            set.iter_mut().for_each(|w| *w = 0);
            let mut j = i;
            while let Some(e) = self.entries.get(j).filter(|e| key(e) == k) {
                let bit = usize::from(e.list);
                if let Some(w) = set.get_mut(bit / 64) {
                    *w |= 1u64 << (bit % 64);
                }
                j += 1;
            }
            let id = match mask_ids.get(&set) {
                Some(&id) => id,
                None => {
                    let id = mask_ids.len() as u64;
                    masks.extend_from_slice(&set);
                    mask_ids.insert(set.clone(), id);
                    id
                }
            };
            builder.insert(k, id)?;
            keys += 1;
            i = j;
        }
        builder.finish()?;
        out.flush()?;
        drop(out);
        let rules = self.entries.len();
        drop(self.entries);
        drop(arena);

        let fst_end = file.stream_position()?;
        let mask_bytes: Vec<u8> = masks.iter().flat_map(|w| w.to_le_bytes()).collect();
        file.write_all(&mask_bytes)?;
        let meta = serde_json::to_vec(&self.lists).map_err(io::Error::other)?;
        let meta_off = fst_end + mask_bytes.len() as u64;
        file.write_all(&meta)?;
        let total = file.stream_position()?;

        // CRC over everything after the header, read back from the file so
        // the checksum covers what is actually on disk.
        file.seek(SeekFrom::Start(HEADER_LEN as u64))?;
        let mut hasher = crc32fast::Hasher::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = io::Read::read(file, &mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(buf.get(..n).unwrap_or(&[]));
        }

        let n_masks =
            u32::try_from(mask_ids.len()).map_err(|_| CompileError::TooManyEntries(MAX_ENTRIES))?;
        let header = Header {
            version: VERSION,
            lists: u32::try_from(n_lists).map_err(|_| CompileError::TooManyLists)?,
            stride: u32::try_from(stride).map_err(|_| CompileError::TooManyLists)?,
            masks: n_masks,
            crc32: hasher.finalize(),
            keys,
            created,
            fst: (fst_off, fst_end - fst_off),
            mask_table: (fst_end, mask_bytes.len() as u64),
            meta: (meta_off, meta.len() as u64),
        };
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&header.encode())?;
        Ok(Summary {
            lists: n_lists,
            rules,
            keys,
            masks: n_masks,
            bytes: total,
        })
    }
}
