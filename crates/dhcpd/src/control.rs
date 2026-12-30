//! The status socket (`docs/dhcpd.md`). Anyone may connect, but only known
//! users get answers. The daemon's main loop owns all state, so commands go
//! there and the reply comes back; device names are followed through a
//! `watch` channel.

use std::collections::HashSet;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use ruddi_common::dhcpproto::{
    DeviceNames, DhcpCommand, DhcpOutcome, DhcpReply, DhcpRequest, DhcpResponse, MAX_REPLY,
    MAX_REQUEST,
};
use ruddi_common::ipc::{FrameError, tokio_io};
use ruddi_common::proto::{ErrorCode, ErrorReply};
use ruddi_common::{passwd, paths};
use tokio::io::AsyncReadExt as _;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

const MAX_CLIENTS: usize = 16;
/// Users that may not even read only get told so. They have their own few
/// places and cannot block the others.
const MAX_STRANGERS: usize = 2;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// A client that does not read is dropped after this.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause between two `names` replies, so that many devices coming up at
/// once make a few updates and not hundreds.
const NAMES_PAUSE: Duration = Duration::from_millis(500);

/// A command for the main loop.
#[derive(Debug)]
pub struct Ask {
    pub cmd: DhcpCommand,
    pub reply: oneshot::Sender<DhcpReply>,
}

/// Who may do what, by user id.
#[derive(Debug, Clone, Default)]
pub struct Access {
    admins: HashSet<u32>,
    readers: HashSet<u32>,
}

impl Access {
    /// root and the API may change things, `ruddi-dnsd` and this daemon's
    /// own user may read.
    pub fn from_passwd(passwd: &str) -> Self {
        let uid = |name| passwd::uid_of(passwd, name);
        let own = std::fs::metadata("/proc/self").ok().map(|m| m.uid());
        Self {
            admins: [Some(0), uid(paths::users::API)]
                .into_iter()
                .flatten()
                .collect(),
            readers: [uid(paths::users::DNS), own]
                .into_iter()
                .flatten()
                .collect(),
        }
    }

    fn may(&self, uid: u32, cmd: &DhcpCommand) -> bool {
        self.admins.contains(&uid) || (self.readers.contains(&uid) && !cmd.is_mutating())
    }

    fn knows(&self, uid: u32) -> bool {
        self.admins.contains(&uid) || self.readers.contains(&uid)
    }
}

/// Creates the socket, in place of one left by a crash.
pub fn bind(path: &Path) -> Result<UnixListener> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("removing {}", path.display()));
        }
        _ => {}
    }
    let l = UnixListener::bind(path).with_context(|| format!("creating {}", path.display()))?;
    // The kernel tells us who connects, so the mode does not matter.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
        .with_context(|| format!("mode of {}", path.display()))?;
    Ok(l)
}

/// Accepts clients forever.
pub async fn serve(
    listener: UnixListener,
    access: Access,
    asks: mpsc::Sender<Ask>,
    names: watch::Receiver<Arc<DeviceNames>>,
) {
    let access = Arc::new(access);
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let strangers = Arc::new(Semaphore::new(MAX_STRANGERS));
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(uid) = stream.peer_cred().map(|c| c.uid()) else {
            continue;
        };
        let places = if access.knows(uid) {
            &slots
        } else {
            &strangers
        };
        // Over the limit: closing is the answer.
        let Ok(permit) = Arc::clone(places).try_acquire_owned() else {
            continue;
        };
        let (access, asks, names) = (Arc::clone(&access), asks.clone(), names.clone());
        tokio::spawn(async move {
            let _ = handle(stream, uid, &access, &asks, names).await;
            drop(permit);
        });
    }
}

async fn write(stream: &mut UnixStream, id: u64, outcome: DhcpOutcome) -> Result<(), FrameError> {
    let response = DhcpResponse { id, outcome };
    match tokio::time::timeout(
        WRITE_TIMEOUT,
        tokio_io::write_frame(stream, &response, MAX_REPLY),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()),
    }
}

fn refused(code: ErrorCode, message: impl Into<String>) -> DhcpOutcome {
    DhcpOutcome::Error(ErrorReply::new(code, message))
}

async fn handle(
    mut stream: UnixStream,
    uid: u32,
    access: &Access,
    asks: &mpsc::Sender<Ask>,
    names: watch::Receiver<Arc<DeviceNames>>,
) -> Result<(), FrameError> {
    loop {
        let read = tokio_io::read_frame_bytes(&mut stream, MAX_REQUEST);
        let Ok(bytes) = tokio::time::timeout(IDLE_TIMEOUT, read).await else {
            return Ok(());
        };
        let Some(bytes) = bytes? else { return Ok(()) };
        let request: DhcpRequest = match serde_json::from_slice(&bytes) {
            Ok(r) => r,
            Err(e) => {
                let why = format!("malformed request: {e}");
                return write(&mut stream, 0, refused(ErrorCode::BadRequest, why)).await;
            }
        };
        let id = request.id;
        if !access.may(uid, &request.cmd) {
            tracing::warn!(uid, "command refused");
            let why = "this user may not use this command";
            write(&mut stream, id, refused(ErrorCode::Forbidden, why)).await?;
            continue;
        }
        if matches!(request.cmd, DhcpCommand::WatchNames {}) {
            return follow_names(stream, id, names).await;
        }
        let (tx, rx) = oneshot::channel();
        let sent = asks
            .send(Ask {
                cmd: request.cmd,
                reply: tx,
            })
            .await;
        let outcome = match (sent, rx.await) {
            (Ok(()), Ok(r)) => DhcpOutcome::Ok(r),
            _ => refused(ErrorCode::Internal, "the daemon is stopping"),
        };
        write(&mut stream, id, outcome).await?;
    }
}

/// Sends the names now and after every change until the client leaves.
async fn follow_names(
    mut stream: UnixStream,
    id: u64,
    mut names: watch::Receiver<Arc<DeviceNames>>,
) -> Result<(), FrameError> {
    loop {
        let now = Arc::clone(&names.borrow_and_update());
        let reply = DhcpReply::Names(DeviceNames::clone(&now));
        write(&mut stream, id, DhcpOutcome::Ok(reply)).await?;
        tokio::time::sleep(NAMES_PAUSE).await;
        let mut byte = [0u8; 1];
        tokio::select! {
            changed = names.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
            }
            // Nothing more is expected: this is the end of the connection.
            _ = stream.read(&mut byte) => return Ok(()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use ruddi_common::dhcpconfig::Mac;
    use ruddi_common::dhcpproto::{self, DeviceName};
    use std::net::Ipv4Addr;

    #[test]
    fn roles() {
        let a = Access::from_passwd(
            "root:x:0:0::/:/bin/sh\nruddi-api:x:901:901::/:/bin/false\nruddi-dns:x:902:902::/:/bin/false\n",
        );
        let forget = DhcpCommand::ForgetLease {
            ip: Ipv4Addr::LOCALHOST,
        };
        for (uid, read, change) in [
            (0, true, true),
            (901, true, true),
            (902, true, false),
            (65534, false, false),
        ] {
            assert_eq!(a.may(uid, &DhcpCommand::Leases {}), read, "{uid}");
            assert_eq!(a.may(uid, &forget), change, "{uid}");
            assert_eq!(a.knows(uid), read, "{uid}");
        }
    }

    #[tokio::test]
    async fn strangers_cannot_block_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let listener = bind(&path).unwrap();
        let (tx, _rx) = mpsc::channel::<Ask>(4);
        let (_names_tx, names) = watch::channel(device(1));
        // Nobody is known here, so this test is a stranger.
        tokio::spawn(serve(listener, Access::default(), tx, names));
        let mut idle = Vec::new();
        for _ in 0..MAX_STRANGERS {
            idle.push(UnixStream::connect(&path).await.unwrap());
        }
        let mut one_more = UnixStream::connect(&path).await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(one_more.read(&mut byte).await.unwrap(), 0, "closed at once");
        let first = idle.first_mut().unwrap();
        let ask = DhcpRequest {
            id: 1,
            cmd: DhcpCommand::Status {},
        };
        tokio_io::write_frame(first, &ask, MAX_REQUEST)
            .await
            .unwrap();
        let r: DhcpResponse = tokio_io::read_frame(first, MAX_REPLY)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(r.outcome, DhcpOutcome::Error(e) if e.code == ErrorCode::Forbidden));
    }

    fn device(last: u8) -> Arc<DeviceNames> {
        Arc::new(DeviceNames {
            devices: vec![DeviceName {
                ip: Ipv4Addr::new(10, 0, 0, last),
                mac: Mac([2, 0, 0, 0, 0, last]),
                name: Some("tv".into()),
            }],
        })
    }

    #[tokio::test]
    async fn commands_and_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        std::fs::write(&path, "stale").unwrap();
        let listener = bind(&path).unwrap();
        let (tx, mut rx) = mpsc::channel::<Ask>(4);
        let (names_tx, names) = watch::channel(device(1));
        let mut access = Access::from_passwd("");
        access.admins.clear();
        tokio::spawn(serve(listener, access, tx, names));
        tokio::spawn(async move {
            while let Some(a) = rx.recv().await {
                assert_eq!(a.cmd, DhcpCommand::Leases {});
                let _ = a.reply.send(DhcpReply::Leases { leases: Vec::new() });
            }
        });

        let p = path.clone();
        tokio::task::spawn_blocking(move || {
            let t = Duration::from_secs(5);
            let r = dhcpproto::call(&p, DhcpCommand::Leases {}, t).unwrap();
            assert_eq!(r, DhcpReply::Leases { leases: Vec::new() });
            // This user may read but not change.
            assert!(dhcpproto::call(&p, DhcpCommand::CheckServers {}, t).is_err());
        })
        .await
        .unwrap();

        let mut s = UnixStream::connect(&path).await.unwrap();
        let ask = DhcpRequest {
            id: 7,
            cmd: DhcpCommand::WatchNames {},
        };
        tokio_io::write_frame(&mut s, &ask, MAX_REQUEST)
            .await
            .unwrap();
        for want in [1, 2] {
            let r: DhcpResponse = tokio_io::read_frame(&mut s, MAX_REPLY)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(r.id, 7);
            let DhcpOutcome::Ok(DhcpReply::Names(n)) = r.outcome else {
                panic!("{r:?}");
            };
            assert_eq!(n, *device(want));
            names_tx.send_replace(device(2));
        }
    }
}
