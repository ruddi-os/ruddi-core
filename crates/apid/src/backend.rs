//! Connections to the other daemons: `sysd` (config, device, updates),
//! `dnsd` (live DNS state) and `dhcpd` (leases). One short connection per command, all with the
//! same framing and envelope.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ruddi_common::config::Problem as ConfigProblem;
use ruddi_common::dhcpproto::{self, DhcpCommand, DhcpReply};
use ruddi_common::ipc::tokio_io;
use ruddi_common::{dnsctl, ipc, proto};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;

use crate::problem::Problem;

const TIMEOUT: Duration = Duration::from_secs(5);
/// Lookups wait for upstreams; a config change writes to the card.
const LONG_TIMEOUT: Duration = Duration::from_secs(15);
/// A Pi 1 reads its whole journal for the file for support.
pub const BUNDLE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// Not running, not answering, or answering nonsense.
    #[error("{0}")]
    Down(String),
    /// It answered and refused.
    #[error("{}", .0.message)]
    Refused(Refusal),
}

/// An error reply, as both daemons send it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Refusal {
    /// `bad_request`, `forbidden`, `invalid`, `conflict`, `busy`,
    /// `rate_limited`, `internal`.
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub problems: Vec<ConfigProblem>,
    #[serde(default)]
    pub retry_after_secs: Option<u32>,
}

#[derive(Serialize)]
struct Request<C> {
    id: u64,
    cmd: C,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome<R> {
    Ok(R),
    Error(Refusal),
}

#[derive(Deserialize)]
struct Response<R> {
    #[serde(flatten)]
    outcome: Outcome<R>,
}

async fn call<C: Serialize, R: DeserializeOwned>(
    path: &Path,
    cmd: C,
    timeout: Duration,
    max_frame: usize,
) -> Result<R, BackendError> {
    let down = |e: &dyn std::fmt::Display| BackendError::Down(format!("{}: {e}", path.display()));
    let exchange = async {
        let mut s = UnixStream::connect(path).await.map_err(|e| down(&e))?;
        tokio_io::write_frame(&mut s, &Request { id: 1, cmd }, max_frame)
            .await
            .map_err(|e| down(&e))?;
        // A new connection has one request, so one reply is the reply.
        let r: Response<R> = tokio_io::read_frame(&mut s, max_frame)
            .await
            .map_err(|e| down(&e))?
            .ok_or_else(|| down(&"closed the connection"))?;
        match r.outcome {
            Outcome::Ok(r) => Ok(r),
            Outcome::Error(e) => Err(BackendError::Refused(e)),
        }
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .unwrap_or_else(|_| Err(down(&"no answer in time")))
}

impl BackendError {
    /// The answer for a client when nothing more specific fits.
    pub fn problem(self, what: &str) -> Problem {
        match self {
            BackendError::Refused(r) if r.code == "rate_limited" || r.code == "busy" => {
                Problem::too_many(r.message, r.retry_after_secs.unwrap_or(5))
            }
            BackendError::Refused(r) if r.code == "invalid" => {
                Problem::bad_request("The request was refused").detail(r.message)
            }
            other => Problem::unavailable(what, other),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Sysd(PathBuf);

impl Sysd {
    pub fn new(path: &Path) -> Self {
        Self(path.to_owned())
    }

    /// Any command, typed by the caller.
    pub async fn call<R: DeserializeOwned>(&self, cmd: impl Serialize) -> Result<R, BackendError> {
        call(&self.0, cmd, LONG_TIMEOUT, ipc::MAX_FRAME).await
    }

    pub async fn status(&self) -> Result<proto::StatusReport, BackendError> {
        match self.call(proto::Command::Status {}).await? {
            proto::Reply::Status(s) => Ok(*s),
            other => Err(unexpected(&other)),
        }
    }

    pub async fn diagnostics(&self) -> Result<proto::DiagnosticsReport, BackendError> {
        match self.call(proto::Command::Diagnostics {}).await? {
            proto::Reply::Diagnostics(d) => Ok(*d),
            other => Err(unexpected(&other)),
        }
    }

    pub async fn bundle(&self) -> Result<String, BackendError> {
        let cmd = proto::Command::DiagnosticsBundle {};
        match call(&self.0, cmd, BUNDLE_TIMEOUT, ipc::MAX_FRAME).await? {
            proto::Reply::DiagnosticsBundle { text } => Ok(text),
            other => Err(unexpected(&other)),
        }
    }

    pub async fn config(&self) -> Result<proto::ConfigReply, BackendError> {
        match self.call(proto::Command::GetConfig {}).await? {
            proto::Reply::Config(c) => Ok(c),
            other => Err(unexpected(&other)),
        }
    }

    pub async fn apply_config(
        &self,
        text: String,
        base: u64,
        wifi_passphrase: Option<proto::Secret>,
    ) -> Result<u64, BackendError> {
        let cmd = proto::Command::ApplyConfig {
            text,
            base_generation: Some(base),
            wifi_passphrase,
        };
        match self.call(cmd).await? {
            proto::Reply::ConfigApplied { generation, .. } => Ok(generation),
            other => Err(unexpected(&other)),
        }
    }
}

fn unexpected(reply: &dyn std::fmt::Debug) -> BackendError {
    BackendError::Down(format!("unexpected reply {reply:?}"))
}

#[derive(Debug, Clone)]
pub struct Dnsd(PathBuf);

impl Dnsd {
    pub fn new(path: &Path) -> Self {
        Self(path.to_owned())
    }

    pub async fn call(&self, cmd: dnsctl::Command) -> Result<dnsctl::Reply, BackendError> {
        let timeout = match cmd {
            dnsctl::Command::Lookup { .. } => LONG_TIMEOUT,
            _ => TIMEOUT,
        };
        call(&self.0, cmd, timeout, dnsctl::MAX_FRAME).await
    }

    pub async fn status(&self) -> Result<dnsctl::Status, BackendError> {
        match self.call(dnsctl::Command::Status {}).await? {
            dnsctl::Reply::Status(s) => Ok(*s),
            other => Err(unexpected(&other)),
        }
    }
}

/// Not there while DHCP is off.
#[derive(Debug, Clone)]
pub struct Dhcpd(PathBuf);

impl Dhcpd {
    pub fn new(path: &Path) -> Self {
        Self(path.to_owned())
    }

    pub async fn call(&self, cmd: DhcpCommand) -> Result<DhcpReply, BackendError> {
        call(&self.0, cmd, TIMEOUT, dhcpproto::MAX_REPLY).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_outcomes_parse() {
        let ok: Response<proto::Reply> =
            serde_json::from_str(r#"{"id":1,"ok":{"type":"accepted"}}"#).unwrap();
        assert!(matches!(ok.outcome, Outcome::Ok(proto::Reply::Accepted)));
        let text = r#"{"id":1,"error":{"code":"rate_limited","message":"wait",
                       "retry_after_secs":60}}"#;
        let refused: Response<proto::Reply> = serde_json::from_str(text).unwrap();
        let Outcome::Error(r) = refused.outcome else {
            panic!("expected an error");
        };
        let p = BackendError::Refused(r).problem("system service");
        assert_eq!((p.status, p.retry_after), (429, Some(60)));
    }

    #[tokio::test]
    async fn a_missing_daemon_is_unavailable() {
        let e = Sysd::new(Path::new("/nonexistent/s.sock"))
            .status()
            .await
            .unwrap_err();
        assert_eq!(e.problem("system service").status, 503);
    }
}
