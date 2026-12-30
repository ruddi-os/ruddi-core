//! Messages on the `ruddi-dnsd` control socket (`/run/ruddi/dnsd.sock`).
//!
//! Same framing ([`crate::ipc`]) and envelope shape as the sysd protocol:
//! `{"id":1,"cmd":{"type":"pause","group":null,"secs":300}}`. Only root
//! (`ruddictl`, `ruddi-sysd`) and `ruddi-api` can connect; the socket unit
//! sets the permissions and dnsd checks the peer's uid as well.

use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::ipc::{self, FrameError};

/// Bumped when a request or reply changes incompatibly.
pub const PROTOCOL_VERSION: u32 = 1;

/// Frame limit both ways: a status with every list and upstream, or a page
/// of the live log, fits easily.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Longest pause that can be asked for (one week); no timer = until resumed.
pub const MAX_PAUSE_SECS: u32 = 7 * 86_400;

/// Most records one `history_tail` returns.
pub const MAX_TAIL: u32 = 1000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: u64,
    pub cmd: Command,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Ping {},
    /// Counters, pause state, lists, cache and upstream health.
    Status {},
    /// Stops blocking for everyone (`group` null) or for one group, for
    /// `secs` seconds (null: until resumed). A new pause replaces the
    /// running one for the same scope.
    Pause {
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        secs: Option<u32>,
    },
    /// Ends a pause. `group` null ends the global pause only.
    Resume {
        #[serde(default)]
        group: Option<String>,
    },
    /// Which lists and rules match `name`, and the verdict for a group
    /// (null: `default`) or for the groups of a client address.
    Explain {
        name: String,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        client: Option<IpAddr>,
    },
    /// Resolves `name` now. `via` null: through dnsd's own pipeline as
    /// client 127.0.0.1 (policy, local zone, cache). Otherwise an upstream
    /// written as in the config, asked directly (no cache, no policy). It
    /// need not be in the config, so that one can be tried first.
    Lookup {
        name: String,
        /// `A`, `AAAA`, `MX`, ... or `TYPE65`.
        qtype: String,
        #[serde(default)]
        via: Option<String>,
    },
    /// Live log: queries after id `after` (0: the oldest still in RAM),
    /// at most `limit` ([`MAX_TAIL`]).
    HistoryTail {
        after: u64,
        limit: u32,
    },
    /// Deletes the whole query history, in RAM and on disk.
    HistoryClear {},
    /// Empties the answer cache.
    FlushCache {},
}

impl Command {
    /// Commands that change behaviour (logged by dnsd with the caller).
    pub fn is_mutating(&self) -> bool {
        matches!(
            self,
            Command::Pause { .. }
                | Command::Resume { .. }
                | Command::HistoryClear {}
                | Command::FlushCache {}
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok(Reply),
    Error(ErrorReply),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Reply {
    Pong {
        protocol: u32,
        version: String,
    },
    Status(Box<Status>),
    Paused(PauseState),
    Explained(Explanation),
    Looked(LookupResult),
    HistoryTail(crate::querylog::HistoryTail),
    /// The history is being deleted.
    HistoryCleared {},
    Flushed {
        entries: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    Forbidden,
    /// No such group or upstream, or an invalid name.
    Invalid,
    Busy,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorReply {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Status {
    pub version: String,
    /// Unix seconds when dnsd started.
    pub started: u64,
    pub counters: Counters,
    pub pause: PauseState,
    pub cache: CacheStatus,
    pub upstreams: Vec<UpstreamStatus>,
    pub lists: Vec<ListStatus>,
    /// The lists do not fit in the memory of the device: the ones from
    /// before are in use.
    #[serde(default)]
    pub lists_error: Option<String>,
    /// Clients refused by the rate limit in the last 10 minutes.
    pub rate_limited_clients: Vec<IpAddr>,
}

/// Since start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Counters {
    pub queries: u64,
    pub forwarded: u64,
    pub cached: u64,
    /// Answered from an expired entry because no upstream answered.
    pub stale: u64,
    pub local: u64,
    pub blocked: u64,
    /// ACL refusals.
    pub refused: u64,
    pub rate_limited: u64,
    pub servfail: u64,
    pub prefetched: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PauseState {
    /// Blocking is off for everyone.
    pub global: Option<Pause>,
    /// Groups whose lists and deny rules are off.
    pub groups: Vec<GroupPause>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pause {
    /// Unix seconds when blocking comes back; null: until resumed.
    pub until: Option<u64>,
    pub remaining_secs: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPause {
    pub group: String,
    #[serde(flatten)]
    pub pause: Pause,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CacheStatus {
    pub entries: u64,
    pub capacity: u64,
    /// Entries loaded from the snapshot at start.
    pub restored: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamStatus {
    /// As written in the config.
    pub upstream: String,
    /// The conditional-forwarding zone, null for the main upstreams.
    pub zone: Option<String>,
    pub healthy: bool,
    /// Smoothed answer time.
    pub latency_ms: Option<u32>,
    pub answered: u64,
    pub failed: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListStatus {
    pub name: String,
    /// `block` or `allow`.
    pub kind: String,
    pub enabled: bool,
    pub groups: Vec<String>,
    /// Entries in the compiled file (0 when not compiled yet).
    pub entries: u64,
    /// Unix seconds of the last successful download, if known.
    pub last_success: Option<u64>,
    pub last_error: Option<String>,
    pub invalid_lines: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Explanation {
    pub name: String,
    /// The groups the verdict was computed for.
    pub groups: Vec<String>,
    /// `blocked`, `allowed`, `not_listed`, `local` or `paused`.
    pub verdict: String,
    /// What decided it (list name or rule), when something did.
    pub decided_by: Option<String>,
    /// Every list entry and rule that matches, in any group.
    pub matches: Vec<ExplainMatch>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainMatch {
    /// `list` or `rule`.
    pub source: String,
    pub list: Option<String>,
    pub rule_id: Option<u32>,
    /// The entry or pattern that matched, e.g. `example.com`.
    pub pattern: String,
    /// `deny` or `allow`.
    pub action: String,
    /// Covers subdomains (`||name^` entries, subtree rules).
    pub subtree: bool,
    pub groups: Vec<String>,
    /// Applies to the groups above.
    pub applies: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LookupResult {
    pub rcode: String,
    /// Records in presentation format, one per line.
    pub answers: Vec<String>,
    /// `pipeline` or the upstream asked.
    pub via: String,
    pub latency_ms: u32,
    /// Extended DNS Error text, if any.
    pub ede: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error("cannot connect to {path}: {source}")]
    Connect {
        path: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("dnsd closed the connection")]
    Closed,
    #[error("reply id {got} does not match request id {want}")]
    Mismatch { want: u64, got: u64 },
    #[error("{}", .0.message)]
    Refused(ErrorReply),
}

/// Sends one command on a new connection and waits for the reply
/// (blocking; for `ruddictl` and `ruddi-sysd`).
pub fn call(path: &Path, cmd: Command, timeout: Duration) -> Result<Reply, CallError> {
    let mut stream = UnixStream::connect(path).map_err(|source| CallError::Connect {
        path: path.display().to_string(),
        source,
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(FrameError::from)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(FrameError::from)?;
    let id = 1;
    ipc::write_frame(&mut stream, &Request { id, cmd }, MAX_FRAME)?;
    let resp: Response = ipc::read_frame(&mut stream, MAX_FRAME)?.ok_or(CallError::Closed)?;
    match resp.outcome {
        Outcome::Error(e) if resp.id == 0 || resp.id == id => Err(CallError::Refused(e)),
        _ if resp.id != id => Err(CallError::Mismatch {
            want: id,
            got: resp.id,
        }),
        Outcome::Ok(r) => Ok(r),
        Outcome::Error(e) => Err(CallError::Refused(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_shape() {
        let r: Request =
            serde_json::from_str(r#"{"id":1,"cmd":{"type":"pause","group":null,"secs":300}}"#)
                .unwrap();
        assert_eq!(
            r.cmd,
            Command::Pause {
                group: None,
                secs: Some(300)
            }
        );
        let r: Request = serde_json::from_str(r#"{"id":2,"cmd":{"type":"resume"}}"#).unwrap();
        assert_eq!(r.cmd, Command::Resume { group: None });
        assert!(
            serde_json::from_str::<Request>(r#"{"id":3,"cmd":{"type":"ping","x":1}}"#).is_err()
        );
        assert!(serde_json::from_str::<Request>(r#"{"id":3,"cmd":{"type":"shell"}}"#).is_err());
        let resp = Response {
            id: 4,
            outcome: Outcome::Ok(Reply::Flushed { entries: 3 }),
        };
        assert_eq!(
            serde_json::to_string(&resp).unwrap(),
            r#"{"id":4,"ok":{"type":"flushed","entries":3}}"#
        );
        assert!(Command::FlushCache {}.is_mutating());
        assert!(!Command::Status {}.is_mutating());
    }

    #[test]
    fn call_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dnsd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let req: Request = ipc::read_frame(&mut s, MAX_FRAME).unwrap().unwrap();
            assert_eq!(req.cmd, Command::Ping {});
            let resp = Response {
                id: req.id,
                outcome: Outcome::Ok(Reply::Pong {
                    protocol: PROTOCOL_VERSION,
                    version: "test".into(),
                }),
            };
            ipc::write_frame(&mut s, &resp, MAX_FRAME).unwrap();
        });
        let r = call(&path, Command::Ping {}, Duration::from_secs(5)).unwrap();
        assert_eq!(
            r,
            Reply::Pong {
                protocol: 1,
                version: "test".into()
            }
        );
        server.join().unwrap();
    }
}
