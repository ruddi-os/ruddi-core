//! Blocking client for the `ruddi-sysd` socket, used by `ruddictl` and tests.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::ipc::{self, FrameError, MAX_FRAME};
use crate::proto::{Command, ErrorReply, Outcome, Reply, Request, Response};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot connect to {path}: {source}")]
    Connect {
        path: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("sysd closed the connection")]
    Closed,
    #[error("reply id {got} does not match request id {want}")]
    Mismatch { want: u64, got: u64 },
    #[error("{}: {}", serde_json::to_value(.0.code).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default(), .0.message)]
    Refused(ErrorReply),
}

#[derive(Debug)]
pub struct Client {
    stream: UnixStream,
    next_id: u64,
}

impl Client {
    pub fn connect(path: &Path, timeout: Duration) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(path).map_err(|source| ClientError::Connect {
            path: path.display().to_string(),
            source,
        })?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(FrameError::from)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(FrameError::from)?;
        Ok(Self { stream, next_id: 1 })
    }

    /// Sends one command and waits for its reply.
    pub fn call(&mut self, cmd: Command) -> Result<Reply, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        ipc::write_frame(&mut self.stream, &Request { id, cmd }, MAX_FRAME)?;
        let resp: Response =
            ipc::read_frame(&mut self.stream, MAX_FRAME)?.ok_or(ClientError::Closed)?;
        match resp.outcome {
            // Busy and malformed-request errors carry id 0.
            Outcome::Error(e) if resp.id == 0 || resp.id == id => Err(ClientError::Refused(e)),
            _ if resp.id != id => Err(ClientError::Mismatch {
                want: id,
                got: resp.id,
            }),
            Outcome::Ok(reply) => Ok(reply),
            Outcome::Error(e) => Err(ClientError::Refused(e)),
        }
    }
}
