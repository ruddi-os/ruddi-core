//! The control socket (`/run/ruddi/dnsd.sock`): status, pause and resume,
//! explain, lookup, the live query log and cache flush, for `ruddictl`,
//! `ruddi-sysd` and `ruddi-apid`. Messages are in
//! [`ruddi_common::dnsctl`].
//!
//! The socket unit lets only `ruddi-dns`, group `ruddi-api` and root in;
//! each connection's peer uid is checked again here (root, this process's
//! own user, or `ruddi-api`).

use std::sync::Arc;
use std::time::Duration;

use ruddi_common::dnsctl::{
    Command, ErrorCode, ErrorReply, MAX_FRAME, MAX_PAUSE_SECS, MAX_TAIL, Outcome, PROTOCOL_VERSION,
    Reply, Request, Response,
};
use ruddi_common::ipc::tokio_io;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use crate::engine::{Engine, ListHealth};

/// Connections served at once; more get `busy`.
const MAX_CONNECTIONS: usize = 8;
/// A connection that sends nothing for this long is closed.
const IDLE: Duration = Duration::from_secs(30);

/// Who may talk to the socket.
#[derive(Debug, Clone)]
pub struct Access {
    pub uids: Vec<u32>,
}

impl Access {
    /// root, this process's user, and `ruddi-api` when the image has it.
    pub fn system() -> Self {
        let mut uids = vec![0, rustix::process::geteuid().as_raw()];
        if let Ok(p) = std::fs::read_to_string("/etc/passwd")
            && let Some(u) = ruddi_common::passwd::uid_of(&p, "ruddi-api")
        {
            uids.push(u);
        }
        Self { uids }
    }
}

/// Reads the list health file for `status` and diagnostics.
pub type HealthSource = Arc<dyn Fn() -> ListHealth + Send + Sync>;

pub async fn serve(
    listener: UnixListener,
    engine: Arc<Engine>,
    access: Access,
    health: HealthSource,
) {
    let gate = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(permit) = Arc::clone(&gate).try_acquire_owned() else {
            let mut stream = stream;
            let _ = reply(
                &mut stream,
                0,
                Err((ErrorCode::Busy, "too many connections".into())),
            )
            .await;
            continue;
        };
        let (engine, access, health) = (Arc::clone(&engine), access.clone(), Arc::clone(&health));
        tokio::spawn(async move {
            connection(stream, &engine, &access, &health).await;
            drop(permit);
        });
    }
}

async fn reply(
    stream: &mut UnixStream,
    id: u64,
    r: Result<Reply, (ErrorCode, String)>,
) -> std::io::Result<()> {
    let outcome = match r {
        Ok(r) => Outcome::Ok(r),
        Err((code, message)) => Outcome::Error(ErrorReply { code, message }),
    };
    tokio_io::write_frame(stream, &Response { id, outcome }, MAX_FRAME)
        .await
        .map_err(std::io::Error::other)
}

async fn connection(
    mut stream: UnixStream,
    engine: &Engine,
    access: &Access,
    health: &HealthSource,
) {
    let uid = stream.peer_cred().map(|c| c.uid()).ok();
    if !uid.is_some_and(|u| access.uids.contains(&u)) {
        tracing::warn!(?uid, "control socket: refused a client");
        // Take the client's request first: closing while it still writes
        // would show it "broken pipe" instead of the reason.
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            tokio_io::read_frame_bytes(&mut stream, MAX_FRAME),
        )
        .await;
        let _ = reply(
            &mut stream,
            0,
            Err((ErrorCode::Forbidden, "not allowed".into())),
        )
        .await;
        return;
    }
    loop {
        let req =
            match tokio::time::timeout(IDLE, tokio_io::read_frame_bytes(&mut stream, MAX_FRAME))
                .await
            {
                Err(_) | Ok(Ok(None)) => return,
                Ok(Err(e)) => {
                    let _ =
                        reply(&mut stream, 0, Err((ErrorCode::BadRequest, e.to_string()))).await;
                    return;
                }
                Ok(Ok(Some(bytes))) => match serde_json::from_slice::<Request>(&bytes) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = reply(&mut stream, 0, Err((ErrorCode::BadRequest, e.to_string())))
                            .await;
                        return;
                    }
                },
            };
        if req.cmd.is_mutating() {
            tracing::info!(uid = ?uid, cmd = ?req.cmd, "control");
        }
        let r = handle(req.cmd, engine, health).await;
        if reply(&mut stream, req.id, r).await.is_err() {
            return;
        }
    }
}

async fn handle(
    cmd: Command,
    engine: &Engine,
    health: &HealthSource,
) -> Result<Reply, (ErrorCode, String)> {
    let invalid = |m: String| (ErrorCode::Invalid, m);
    match cmd {
        Command::Ping {} => Ok(Reply::Pong {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").into(),
        }),
        Command::Status {} => Ok(Reply::Status(Box::new(engine.status(&health())))),
        Command::Pause { group, secs } => {
            if secs.is_some_and(|s| s == 0 || s > MAX_PAUSE_SECS) {
                return Err(invalid(format!("secs must be 1 to {MAX_PAUSE_SECS}")));
            }
            engine.pause(group.as_deref(), secs).map_err(invalid)?;
            Ok(Reply::Paused(engine.pause_state()))
        }
        Command::Resume { group } => {
            engine.resume(group.as_deref());
            Ok(Reply::Paused(engine.pause_state()))
        }
        Command::Explain {
            name,
            group,
            client,
        } => engine
            .explain(&name, group.as_deref(), client)
            .map(Reply::Explained)
            .map_err(invalid),
        Command::Lookup { name, qtype, via } => engine
            .lookup(&name, &qtype, via.as_deref())
            .await
            .map(Reply::Looked)
            .map_err(invalid),
        Command::HistoryTail { after, limit } => {
            let limit = usize::try_from(limit.min(MAX_TAIL)).unwrap_or(0);
            match engine.recorder() {
                Some(r) => Ok(Reply::HistoryTail(r.tail(after, limit))),
                None => Ok(Reply::HistoryTail(Default::default())),
            }
        }
        Command::HistoryClear {} => {
            if let Some(r) = engine.recorder() {
                r.clear();
            }
            Ok(Reply::HistoryCleared {})
        }
        Command::FlushCache {} => Ok(Reply::Flushed {
            entries: u64::try_from(engine.flush_cache()).unwrap_or(0),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use ruddi_common::dnsctl::{self, CallError};

    async fn start(uids: Vec<u32>) -> (tempfile::TempDir, std::path::PathBuf, Arc<Engine>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dnsd.sock");
        let mut c = ruddi_common::config::Config::default();
        c.dns.upstreams = Vec::new();
        c.dns.groups = vec![ruddi_common::dnspolicy::Group {
            id: "kids".into(),
            ..Default::default()
        }];
        let engine = Arc::new(Engine::new(&c));
        let l = UnixListener::bind(&path).unwrap();
        let health: HealthSource = Arc::new(ListHealth::default);
        tokio::spawn(serve(l, Arc::clone(&engine), Access { uids }, health));
        (dir, path, engine)
    }

    async fn call(path: &std::path::Path, cmd: Command) -> Result<Reply, CallError> {
        let p = path.to_owned();
        tokio::task::spawn_blocking(move || dnsctl::call(&p, cmd, Duration::from_secs(5)))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn commands_work_for_allowed_users() {
        let me = rustix::process::geteuid().as_raw();
        let (_d, path, engine) = start(vec![me]).await;
        assert!(matches!(
            call(&path, Command::Ping {}).await.unwrap(),
            Reply::Pong { protocol: 1, .. }
        ));
        let r = call(
            &path,
            Command::Pause {
                group: Some("kids".into()),
                secs: Some(60),
            },
        )
        .await
        .unwrap();
        let Reply::Paused(p) = r else { panic!() };
        assert_eq!(p.groups[0].group, "kids");
        assert!(engine.pause_state().global.is_none());
        let e = call(
            &path,
            Command::Pause {
                group: Some("nope".into()),
                secs: None,
            },
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("no group"), "{e}");
        let e = call(
            &path,
            Command::Pause {
                group: None,
                secs: Some(0),
            },
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("secs"), "{e}");
        let Reply::Paused(p) = call(
            &path,
            Command::Resume {
                group: Some("kids".into()),
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert!(p.groups.is_empty());
        let Reply::Status(s) = call(&path, Command::Status {}).await.unwrap() else {
            panic!()
        };
        assert_eq!(s.version, env!("CARGO_PKG_VERSION"));
        let Reply::Explained(x) = call(
            &path,
            Command::Explain {
                name: "example.com".into(),
                group: None,
                client: None,
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(x.verdict, "not_listed");
        assert_eq!(x.groups, vec!["default"]);
        let Reply::Looked(l) = call(
            &path,
            Command::Lookup {
                name: "localhost".into(),
                qtype: "A".into(),
                via: None,
            },
        )
        .await
        .unwrap() else {
            panic!()
        };
        assert_eq!(l.rcode, "No Error");
        assert_eq!(l.answers.len(), 1);
        assert!(matches!(
            call(&path, Command::FlushCache {}).await.unwrap(),
            Reply::Flushed { .. }
        ));
    }

    #[tokio::test]
    async fn other_users_are_refused() {
        let (_d, path, _e) = start(vec![]).await;
        let e = call(&path, Command::Ping {}).await.unwrap_err();
        assert!(e.to_string().contains("not allowed"), "{e}");
    }
}
