//! File format: tables, format version and the numbers stored for enums.
//!
//! Rules (plan 6.2): changes are additive only, `user_version` counts them,
//! and a file with a higher number than [`VERSION`] is set aside, never
//! touched. Enum codes below are part of the format: never renumber them.

use ruddi_common::querylog::{Dnssec, QueryStatus, ReasonKind};
use rusqlite::Connection;

use crate::{HistoryError, Result};

/// `PRAGMA user_version` written by this release.
pub(crate) const VERSION: i64 = 1;
/// `PRAGMA application_id`: "RuDH".
pub(crate) const APPLICATION_ID: i64 = 0x5275_4448;

/// Stored instead of a name when names are hidden. Never a valid DNS name
/// in the log, which uses `""` for the root.
pub(crate) const HIDDEN_NAME: &str = "*";
/// Stored instead of an address when clients are hidden.
pub(crate) const HIDDEN_CLIENT: &str = "0.0.0.0";

/// Kinds of rows in `labels`.
pub(crate) mod label {
    pub(crate) const UPSTREAM: i64 = 1;
    pub(crate) const GROUP: i64 = 2;
    pub(crate) const CNAME: i64 = 3;
    /// `REASON + code` of the [`super::ReasonKind`].
    pub(crate) const REASON: i64 = 100;
}

// Names, clients and other repeated texts are stored once and referred to
// by number, so a query takes about 30 bytes. There is no index on
// `queries` besides its id: an index by client or name would rewrite a
// random page of the card for almost every query. The hourly tables, which
// are written in order, tell which hours to look into instead (see
// `Core::query_page`).
const CREATE: &str = "
CREATE TABLE meta(
  key TEXT NOT NULL PRIMARY KEY,
  value INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE names(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE clients(
  id INTEGER PRIMARY KEY,
  addr TEXT NOT NULL UNIQUE,
  mac TEXT,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
) STRICT;
CREATE TABLE devices(
  mac TEXT NOT NULL PRIMARY KEY,
  hostname TEXT,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE labels(
  id INTEGER PRIMARY KEY,
  kind INTEGER NOT NULL,
  text TEXT NOT NULL,
  last_day INTEGER NOT NULL,
  UNIQUE(kind, text)
) STRICT;
CREATE TABLE queries(
  id INTEGER PRIMARY KEY,
  time INTEGER NOT NULL,
  client INTEGER NOT NULL,
  name INTEGER NOT NULL,
  qtype INTEGER NOT NULL,
  status INTEGER NOT NULL,
  rcode INTEGER NOT NULL,
  dnssec INTEGER NOT NULL,
  latency INTEGER,
  upstream INTEGER,
  grp INTEGER,
  reason INTEGER,
  cname INTEGER
) STRICT;
CREATE TABLE segments(
  first_id INTEGER PRIMARY KEY,
  last_id INTEGER NOT NULL,
  hour INTEGER NOT NULL
) STRICT;
CREATE TABLE hours(
  hour INTEGER PRIMARY KEY,
  forwarded INTEGER NOT NULL,
  cached INTEGER NOT NULL,
  local INTEGER NOT NULL,
  blocked INTEGER NOT NULL,
  rate_limited INTEGER NOT NULL
) STRICT;
CREATE TABLE name_hours(
  hour INTEGER NOT NULL, item INTEGER NOT NULL,
  total INTEGER NOT NULL, blocked INTEGER NOT NULL,
  PRIMARY KEY(hour, item)
) STRICT, WITHOUT ROWID;
CREATE TABLE client_hours(
  hour INTEGER NOT NULL, item INTEGER NOT NULL,
  total INTEGER NOT NULL, blocked INTEGER NOT NULL,
  PRIMARY KEY(hour, item)
) STRICT, WITHOUT ROWID;
CREATE TABLE reason_hours(
  hour INTEGER NOT NULL, item INTEGER NOT NULL,
  total INTEGER NOT NULL, blocked INTEGER NOT NULL,
  PRIMARY KEY(hour, item)
) STRICT, WITHOUT ROWID;
CREATE TABLE days(day INTEGER PRIMARY KEY) STRICT;
CREATE TABLE name_days(
  day INTEGER NOT NULL, item INTEGER NOT NULL,
  total INTEGER NOT NULL, blocked INTEGER NOT NULL,
  PRIMARY KEY(day, item)
) STRICT, WITHOUT ROWID;
CREATE TABLE client_days(
  day INTEGER NOT NULL, item INTEGER NOT NULL,
  total INTEGER NOT NULL, blocked INTEGER NOT NULL,
  PRIMARY KEY(day, item)
) STRICT, WITHOUT ROWID;
CREATE TABLE reason_days(
  day INTEGER NOT NULL, item INTEGER NOT NULL,
  total INTEGER NOT NULL, blocked INTEGER NOT NULL,
  PRIMARY KEY(day, item)
) STRICT, WITHOUT ROWID;
";

/// Creates the tables in an empty file, or brings an older file up to date.
pub(crate) fn prepare(conn: &mut Connection) -> Result<()> {
    match version(conn)? {
        0 => {
            let tx = conn.transaction()?;
            tx.execute_batch(CREATE)?;
            tx.pragma_update(None, "user_version", VERSION)?;
            tx.commit()?;
        }
        VERSION => {}
        // Later formats: `n => migrate(conn, n)` with additive steps only.
        found if found < VERSION => {
            return Err(HistoryError::Damaged(format!("unknown format {found}")));
        }
        found => {
            return Err(HistoryError::Newer {
                found,
                known: VERSION,
            });
        }
    }
    Ok(())
}

/// Format number of the file, 0 for an empty one. Refuses files that are
/// not a history file.
pub(crate) fn version(conn: &Connection) -> Result<i64> {
    let app: i64 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let tables: i64 = conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
    if version < 0 || (app != APPLICATION_ID && tables > 0) || (version == 0 && tables > 0) {
        return Err(HistoryError::Damaged("not a history file".into()));
    }
    Ok(version)
}

pub(crate) fn status_code(s: QueryStatus) -> i64 {
    match s {
        QueryStatus::Forwarded => 1,
        QueryStatus::Cached => 2,
        QueryStatus::Local => 3,
        QueryStatus::Blocked => 4,
        QueryStatus::RateLimited => 5,
    }
}

pub(crate) fn status(code: i64) -> QueryStatus {
    match code {
        2 => QueryStatus::Cached,
        3 => QueryStatus::Local,
        4 => QueryStatus::Blocked,
        5 => QueryStatus::RateLimited,
        _ => QueryStatus::Forwarded,
    }
}

pub(crate) fn dnssec_code(d: Dnssec) -> i64 {
    match d {
        Dnssec::Unknown => 0,
        Dnssec::Secure => 1,
        Dnssec::Insecure => 2,
        Dnssec::Bogus => 3,
    }
}

pub(crate) fn dnssec(code: i64) -> Dnssec {
    match code {
        1 => Dnssec::Secure,
        2 => Dnssec::Insecure,
        3 => Dnssec::Bogus,
        _ => Dnssec::Unknown,
    }
}

const REASONS: [(ReasonKind, i64); 8] = [
    (ReasonKind::List, 1),
    (ReasonKind::Rule, 2),
    (ReasonKind::Regex, 3),
    (ReasonKind::Special, 4),
    (ReasonKind::RateLimit, 5),
    (ReasonKind::Rebinding, 6),
    (ReasonKind::AllowList, 7),
    (ReasonKind::AllowRule, 8),
];

pub(crate) fn reason_code(k: ReasonKind) -> i64 {
    REASONS.iter().find(|(r, _)| *r == k).map_or(0, |(_, c)| *c)
}

pub(crate) fn reason(code: i64) -> Option<ReasonKind> {
    REASONS.iter().find(|(_, c)| *c == code).map(|(r, _)| *r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for s in QueryStatus::ALL {
            assert_eq!(status(status_code(s)), s);
        }
        for d in [
            Dnssec::Unknown,
            Dnssec::Secure,
            Dnssec::Insecure,
            Dnssec::Bogus,
        ] {
            assert_eq!(dnssec(dnssec_code(d)), d);
        }
        for (k, _) in REASONS {
            assert_eq!(reason(reason_code(k)), Some(k));
        }
        assert_eq!(reason(99), None);
    }
}
