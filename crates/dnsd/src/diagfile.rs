//! `/run/ruddi-dnsd/diag.json`: dnsd's diagnostics for `ruddi-sysd`, which
//! merges them into the device's list (format agreed with sysd):
//! `[{"id":"upstream_unreachable","severity":"warning","since":<unix>,"message":"..."}]`.
//! Rewritten atomically, only when something changed; an empty array
//! clears.

use std::collections::HashMap;
use std::path::PathBuf;

use serde::Serialize;

use crate::engine::DiagItem;

/// Default location (the unit's `RuntimeDirectory=ruddi-dnsd`).
pub const DEFAULT_PATH: &str = "/run/ruddi-dnsd/diag.json";
/// sysd reads at most this much.
const MAX_BYTES: usize = 16 * 1024;

#[derive(Serialize)]
struct Entry<'a> {
    id: &'a str,
    severity: &'a str,
    since: u64,
    message: &'a str,
}

pub struct DiagFile {
    path: PathBuf,
    since: HashMap<&'static str, u64>,
    written: Option<Vec<u8>>,
}

impl DiagFile {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            since: HashMap::new(),
            written: None,
        }
    }

    /// The file content for these conditions at `now`.
    pub fn render(&mut self, items: &[DiagItem], now: u64) -> Vec<u8> {
        self.since.retain(|id, _| items.iter().any(|i| i.id == *id));
        let mut entries: Vec<Entry<'_>> = Vec::new();
        for i in items {
            let since = *self.since.entry(i.id).or_insert(now);
            entries.push(Entry {
                id: i.id,
                severity: i.severity,
                since,
                message: &i.message,
            });
        }
        let mut out = serde_json::to_vec(&entries).unwrap_or_else(|_| b"[]".to_vec());
        while out.len() > MAX_BYTES && entries.pop().is_some() {
            out = serde_json::to_vec(&entries).unwrap_or_else(|_| b"[]".to_vec());
        }
        out
    }

    /// Writes the file when it changed. A missing directory (not run by
    /// the service manager) is not an error.
    pub fn update(&mut self, items: &[DiagItem], now: u64) {
        let out = self.render(items, now);
        if self.written.as_deref() == Some(out.as_slice()) {
            return;
        }
        if self.path.parent().is_some_and(|d| !d.is_dir()) {
            return;
        }
        match ruddi_common::fsutil::write_atomic(&self.path, &out, 0o644) {
            Ok(()) => self.written = Some(out),
            Err(e) => {
                tracing::warn!(file = %self.path.display(), error = %e, "diagnostics not written")
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn item(id: &'static str) -> DiagItem {
        DiagItem {
            id,
            severity: "warning",
            message: "m".into(),
        }
    }

    #[test]
    fn since_is_kept_while_the_condition_lasts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("diag.json");
        let mut d = DiagFile::new(path.clone());
        d.update(&[item("upstream_unreachable")], 100);
        d.update(
            &[item("upstream_unreachable"), item("clients_rate_limited")],
            200,
        );
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(v[0]["since"], 100);
        assert_eq!(v[1]["since"], 200);
        assert_eq!(v[0]["id"], "upstream_unreachable");
        d.update(&[], 300);
        assert_eq!(std::fs::read(&path).unwrap(), b"[]");
        d.update(&[item("upstream_unreachable")], 400);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(v[0]["since"], 400, "a new episode starts again");
    }

    #[test]
    fn missing_directory_is_ignored() {
        let mut d = DiagFile::new("/nonexistent-ruddi/diag.json".into());
        d.update(&[item("x")], 1);
    }
}
