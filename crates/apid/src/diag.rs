//! `/run/ruddi-apid/diag.json`: what this daemon finds wrong, for
//! `ruddi-sysd`, which shows it with the rest (the same format as
//! `ruddi-dnsd`'s): `[{"id":"...","severity":"error","since":<unix>,
//! "message":"..."}]`.

use std::path::PathBuf;

use ruddi_common::diag::DiagId;
use ruddi_common::fsutil;
use serde_json::json;

use crate::clock;
use crate::state::App;

/// Default location (the unit's `RuntimeDirectory=ruddi-apid`).
pub const DEFAULT_PATH: &str = "/run/ruddi-apid/diag.json";

pub struct DiagFile {
    path: PathBuf,
    /// Conditions as last written, with the time they began.
    written: Option<Vec<(DiagId, i64)>>,
}

fn message(id: DiagId) -> &'static str {
    if id == DiagId::AccountsDamaged {
        "The accounts file is damaged, so nobody can sign in. On the device's console, run: \
         ruddictl set-password NAME"
    } else {
        "The web UI files are missing from the system image."
    }
}

impl DiagFile {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            written: None,
        }
    }

    /// Writes the file when something changed. A missing folder (not run
    /// by the service manager) is not an error.
    pub fn update(&mut self, app: &App) {
        let mut found = Vec::new();
        if app.accounts.read(|_| ()).is_err() {
            found.push(DiagId::AccountsDamaged);
        }
        if !app.ui.is_ready() {
            found.push(DiagId::WebUiMissing);
        }
        self.write(&found, clock::now());
    }

    fn write(&mut self, found: &[DiagId], now: i64) {
        let old = self.written.as_deref().unwrap_or_default();
        let new: Vec<_> = found
            .iter()
            .map(|id| {
                let since = old.iter().find(|(o, _)| o == id).map_or(now, |(_, t)| *t);
                (*id, since)
            })
            .collect();
        if self.written.as_ref() == Some(&new) || !self.path.parent().is_some_and(|d| d.is_dir()) {
            return;
        }
        let items: Vec<_> = new
            .iter()
            .map(|(id, since)| {
                json!({ "id": id, "severity": "error", "since": since, "message": message(*id) })
            })
            .collect();
        let text = serde_json::Value::Array(items).to_string();
        match fsutil::write_atomic(&self.path, text.as_bytes(), 0o644) {
            Ok(()) => self.written = Some(new),
            Err(e) => tracing::warn!(file = %self.path.display(), "diagnostics not written: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_keeps_its_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("diag.json");
        let mut d = DiagFile::new(path.clone());
        let read = || std::fs::read_to_string(&path).unwrap();
        d.write(&[], 5);
        assert_eq!(read(), "[]");
        d.write(&[DiagId::WebUiMissing], 10);
        d.write(&[DiagId::AccountsDamaged, DiagId::WebUiMissing], 20);
        let v: serde_json::Value = serde_json::from_str(&read()).unwrap();
        assert_eq!(v[0]["since"], 20);
        assert_eq!(v[1]["since"], 10);
        d.write(&[], 30);
        assert_eq!(read(), "[]");
    }
}
