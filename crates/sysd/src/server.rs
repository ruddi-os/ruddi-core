//! The command socket. Each connection may send several requests; each
//! gets one reply. Limits: a bounded number of concurrent clients, a frame
//! size cap and an idle timeout.

use std::sync::Arc;
use std::time::Duration;

use ruddi_common::VERSION;
use ruddi_common::config::{ConfigError, Problem};
use ruddi_common::ipc::{FrameError, MAX_FRAME, tokio_io};
use ruddi_common::proto::{
    Command, ErrorCode, ErrorReply, Outcome, PROTOCOL_VERSION, Reply, Request, Response,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use crate::clock::NotSet;
use crate::setup::Checked;
use crate::state::{Confirmed, State};
use crate::update::Job;

pub const MAX_CLIENTS: usize = 8;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// May read status, diagnostics and config.
    ReadOnly,
    /// May also change state.
    Admin,
    /// Root itself, not the API daemon: may also install a bundle from a
    /// file and go to an older release.
    Root,
}

impl Role {
    fn is_admin(self) -> bool {
        self != Role::ReadOnly
    }
}

/// Accepts clients forever.
pub async fn serve(listener: UnixListener, state: Arc<State>) {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            tokio::spawn(async move {
                let mut stream = stream;
                let busy = error(
                    0,
                    ErrorReply::new(ErrorCode::Busy, "too many clients, retry later"),
                );
                let _ = tokio_io::write_frame(&mut stream, &busy, MAX_FRAME).await;
            });
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            handle(stream, &state).await;
            drop(permit);
        });
    }
}

fn error(id: u64, e: ErrorReply) -> Response {
    Response {
        id,
        outcome: Outcome::Error(e),
    }
}

async fn handle(mut stream: UnixStream, state: &Arc<State>) {
    let (uid, pid) = match stream.peer_cred() {
        Ok(c) => (c.uid(), c.pid()),
        Err(e) => {
            tracing::warn!(error = %e, "no peer credentials; closing");
            return;
        }
    };
    let role = if !state.settings.admin_uids.contains(&uid) {
        Role::ReadOnly
    } else if uid == 0 {
        Role::Root
    } else {
        Role::Admin
    };
    loop {
        let bytes = match tokio::time::timeout(
            IDLE_TIMEOUT,
            tokio_io::read_frame_bytes(&mut stream, MAX_FRAME),
        )
        .await
        {
            Err(_) | Ok(Ok(None)) => return,
            Ok(Ok(Some(b))) => b,
            Ok(Err(FrameError::TooLarge(n, max))) => {
                let msg = format!("request of {n} bytes exceeds {max}");
                let _ = tokio_io::write_frame(
                    &mut stream,
                    &error(0, ErrorReply::new(ErrorCode::BadRequest, msg)),
                    MAX_FRAME,
                )
                .await;
                return;
            }
            Ok(Err(_)) => return,
        };
        let request: Request = match serde_json::from_slice(&bytes) {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(uid, error = %e, "malformed request");
                let reply = error(
                    0,
                    ErrorReply::new(ErrorCode::BadRequest, format!("malformed request: {e}")),
                );
                let _ = tokio_io::write_frame(&mut stream, &reply, MAX_FRAME).await;
                return;
            }
        };
        let after = match request.cmd {
            Command::Reboot {} | Command::FactoryReset { .. } => Some(State::reboot as fn(&State)),
            Command::PowerOff {} => Some(State::power_off as fn(&State)),
            _ => None,
        };
        if request.cmd.is_mutating() {
            tracing::info!(uid, pid, role = ?role, cmd = command_name(&request.cmd), "command");
        }
        let outcome = dispatch(state, role, request.cmd).await;
        let ok = matches!(outcome, Outcome::Ok(_));
        let response = Response {
            id: request.id,
            outcome,
        };
        if let Err(e) = tokio_io::write_frame(&mut stream, &response, MAX_FRAME).await {
            tracing::debug!(error = %e, "client went away");
            return;
        }
        if let Some(after) = after.filter(|_| ok) {
            let state = state.clone();
            // Give the client a moment to read the reply.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = tokio::task::spawn_blocking(move || after(&state)).await;
            return;
        }
    }
}

fn command_name(c: &Command) -> &'static str {
    match c {
        Command::Ping {} => "ping",
        Command::Status {} => "status",
        Command::Diagnostics {} => "diagnostics",
        Command::GetConfig {} => "get_config",
        Command::CheckConfig { .. } => "check_config",
        Command::ApplyConfig { .. } => "apply_config",
        Command::ConfirmNetwork {} => "confirm_network",
        Command::SaveTime {} => "save_time",
        Command::TimeStatus {} => "time_status",
        Command::SetTime { .. } => "set_time",
        Command::Reboot {} => "reboot",
        Command::PowerOff {} => "power_off",
        Command::RefreshLists {} => "refresh_lists",
        Command::SetupStatus {} => "setup_status",
        Command::CheckSetupCode { .. } => "check_setup_code",
        Command::SetupDone {} => "setup_done",
        Command::UpdateStatus {} => "update_status",
        Command::UpdateCheck {} => "update_check",
        Command::UpdateInstall { .. } => "update_install",
        Command::UpdateGoBack {} => "update_go_back",
        Command::UpdateDismiss {} => "update_dismiss",
        Command::FactoryReset { .. } => "factory_reset",
        Command::DiagnosticsBundle {} => "diagnostics_bundle",
    }
}

fn config_error(e: ConfigError) -> ErrorReply {
    match e {
        ConfigError::Invalid(problems) => ErrorReply {
            code: ErrorCode::Invalid,
            message: "the config has errors".into(),
            problems,
            retry_after_secs: None,
        },
        ConfigError::Syntax(_) | ConfigError::TooLarge(_) | ConfigError::NewerSchema { .. } => {
            ErrorReply::new(ErrorCode::Invalid, e.to_string())
        }
        ConfigError::Conflict { .. } => ErrorReply::new(ErrorCode::Conflict, e.to_string()),
        ConfigError::Io(io) => {
            tracing::error!(error = %io, "config write failed");
            ErrorReply::new(ErrorCode::Internal, "could not write the config")
        }
    }
}

fn problems_of(e: ConfigError) -> Vec<Problem> {
    match e {
        ConfigError::Invalid(p) => p,
        other => vec![Problem {
            path: "(document)".into(),
            message: other.to_string(),
        }],
    }
}

fn refuse(code: ErrorCode, message: impl Into<String>) -> Outcome {
    Outcome::Error(ErrorReply::new(code, message))
}

/// Runs work that waits for the disk or for a helper off the runtime
/// thread. `what` completes "could not ...".
async fn blocking<T: Send + 'static>(
    state: &Arc<State>,
    what: &str,
    work: impl FnOnce(&State) -> std::io::Result<T> + Send + 'static,
    reply: impl FnOnce(T) -> Reply,
) -> Outcome {
    let st = state.clone();
    match tokio::task::spawn_blocking(move || work(&st)).await {
        Ok(Ok(v)) => Outcome::Ok(reply(v)),
        Ok(Err(e)) => {
            tracing::error!(error = %e, "could not {what}");
            refuse(ErrorCode::Internal, format!("could not {what}"))
        }
        Err(e) => {
            tracing::error!(error = %e, "task failed");
            refuse(ErrorCode::Internal, format!("could not {what}"))
        }
    }
}

fn update_job(state: &State, job: Job) -> Outcome {
    match state.updates.request(job) {
        Ok(()) => Outcome::Ok(Reply::Accepted),
        Err(r) => refuse(ErrorCode::Conflict, r.message()),
    }
}

/// Who may install what: a local file or a downgrade is for root on the
/// device itself, not for the web interface.
fn may_install(role: Role, bundle: Option<&str>, allow_downgrade: bool) -> Result<(), ErrorReply> {
    if (bundle.is_some() || allow_downgrade) && role != Role::Root {
        return Err(ErrorReply::new(
            ErrorCode::Forbidden,
            "only root on the device itself may install a file or an older release",
        ));
    }
    if allow_downgrade && bundle.is_none() {
        return Err(ErrorReply::new(
            ErrorCode::BadRequest,
            "an older release can only be installed from a file",
        ));
    }
    let Some(b) = bundle else { return Ok(()) };
    let path = std::path::Path::new(b);
    if !path.is_absolute() || b.chars().any(char::is_control) {
        return Err(ErrorReply::new(
            ErrorCode::BadRequest,
            "the bundle must be an absolute path",
        ));
    }
    if !path.is_file() {
        return Err(ErrorReply::new(
            ErrorCode::Invalid,
            "no such file (the service cannot see files in /tmp and home directories)",
        ));
    }
    Ok(())
}

fn check_setup_code(state: &State, code: &str) -> Outcome {
    match state.setup.check(code) {
        Checked::Valid => Outcome::Ok(Reply::SetupCode { valid: true }),
        Checked::Wrong => Outcome::Ok(Reply::SetupCode { valid: false }),
        Checked::Wait(secs) => {
            tracing::warn!("too many wrong setup codes");
            Outcome::Error(ErrorReply {
                retry_after_secs: Some(secs),
                ..ErrorReply::new(ErrorCode::RateLimited, "too many wrong setup codes")
            })
        }
    }
}

async fn dispatch(state: &Arc<State>, role: Role, cmd: Command) -> Outcome {
    if cmd.is_mutating() && !role.is_admin() {
        return Outcome::Error(ErrorReply::new(
            ErrorCode::Forbidden,
            "this command needs the admin role",
        ));
    }
    match cmd {
        Command::Ping {} => Outcome::Ok(Reply::Pong {
            protocol: PROTOCOL_VERSION,
            version: VERSION.into(),
        }),
        Command::Status {} => Outcome::Ok(Reply::Status(Box::new(state.status()))),
        Command::Diagnostics {} => Outcome::Ok(Reply::Diagnostics(Box::new(state.diagnostics()))),
        Command::GetConfig {} => Outcome::Ok(Reply::Config(state.config_reply())),
        Command::CheckConfig { text } => match state.check_config(&text) {
            Ok(_) => Outcome::Ok(Reply::ConfigCheck {
                ok: true,
                problems: Vec::new(),
            }),
            Err(e) => Outcome::Ok(Reply::ConfigCheck {
                ok: false,
                problems: problems_of(e),
            }),
        },
        Command::ApplyConfig {
            text,
            base_generation,
            wifi_passphrase,
        } => {
            let st = state.clone();
            let apply = move || st.apply_config(&text, base_generation, wifi_passphrase.as_ref());
            match tokio::task::spawn_blocking(apply).await {
                Ok(Ok(a)) => Outcome::Ok(Reply::ConfigApplied {
                    generation: a.generation,
                    confirm_within_secs: a.confirm_within_secs,
                }),
                Ok(Err(e)) => Outcome::Error(config_error(e)),
                Err(_) => Outcome::Error(ErrorReply::new(ErrorCode::Internal, "apply task failed")),
            }
        }
        Command::ConfirmNetwork {} => {
            let st = state.clone();
            match tokio::task::spawn_blocking(move || st.confirm_network()).await {
                Ok(Ok(Confirmed::TooEarly)) => Outcome::Error(ErrorReply::new(
                    ErrorCode::Conflict,
                    "the new network settings are not in use yet; try again in a few seconds",
                )),
                Ok(Ok(done)) => Outcome::Ok(Reply::NetworkConfirmed {
                    was_pending: done == Confirmed::Yes,
                }),
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "confirming the network change failed");
                    Outcome::Error(ErrorReply::new(
                        ErrorCode::Internal,
                        "could not confirm the network change",
                    ))
                }
                Err(_) => {
                    Outcome::Error(ErrorReply::new(ErrorCode::Internal, "confirm task failed"))
                }
            }
        }
        Command::SaveTime {} => {
            let st = state.clone();
            match tokio::task::spawn_blocking(move || st.save_time()).await {
                Ok(Ok(Some(unix))) => Outcome::Ok(Reply::TimeSaved { unix }),
                Ok(Ok(None)) => Outcome::Error(ErrorReply::new(
                    ErrorCode::Conflict,
                    "the clock is earlier than the build time and was not saved",
                )),
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "saving time failed");
                    Outcome::Error(ErrorReply::new(
                        ErrorCode::Internal,
                        "could not save the time",
                    ))
                }
                Err(_) => Outcome::Error(ErrorReply::new(ErrorCode::Internal, "save task failed")),
            }
        }
        Command::RefreshLists {} => {
            blocking(
                state,
                "start the list download",
                |st| {
                    st.refresh_lists();
                    Ok(())
                },
                |()| Reply::Accepted,
            )
            .await
        }
        Command::SetupStatus {} => Outcome::Ok(Reply::SetupStatus {
            code_required: state.setup.code_required(),
        }),
        Command::CheckSetupCode { code } => check_setup_code(state, code.expose()),
        Command::SetupDone {} => {
            blocking(
                state,
                "finish the setup",
                State::finish_setup,
                |was_pending| Reply::SetupDone { was_pending },
            )
            .await
        }
        Command::UpdateStatus {} => {
            Outcome::Ok(Reply::UpdateStatus(Box::new(state.update_status())))
        }
        Command::UpdateCheck {} => update_job(state, Job::Check),
        Command::UpdateInstall {
            bundle,
            allow_downgrade,
        } => match may_install(role, bundle.as_deref(), allow_downgrade) {
            Err(e) => Outcome::Error(e),
            Ok(()) => update_job(
                state,
                Job::Install {
                    bundle,
                    allow_downgrade,
                },
            ),
        },
        Command::UpdateGoBack {} => update_job(state, Job::GoBack),
        Command::UpdateDismiss {} => {
            blocking(
                state,
                "store the update record",
                State::dismiss_update_notice,
                |()| Reply::Accepted,
            )
            .await
        }
        Command::FactoryReset { keep_network } => {
            if state.settings.reboot_command.is_empty() {
                return refuse(ErrorCode::Internal, "rebooting is disabled");
            }
            blocking(
                state,
                "prepare the factory reset",
                move |st| st.factory_reset(keep_network),
                |()| Reply::Accepted,
            )
            .await
        }
        Command::DiagnosticsBundle {} => {
            blocking(
                state,
                "collect the diagnostics",
                |st| Ok(crate::bundle::collect(st)),
                |text| Reply::DiagnosticsBundle { text },
            )
            .await
        }
        Command::TimeStatus {} => {
            blocking(
                state,
                "ask for the time",
                |st| Ok(st.time_report()),
                |r| Reply::TimeStatus(Box::new(r)),
            )
            .await
        }
        Command::SetTime { unix_ms } => {
            let st = state.clone();
            match tokio::task::spawn_blocking(move || st.set_time(unix_ms)).await {
                Ok(Ok(())) => Outcome::Ok(Reply::Accepted),
                Ok(Err(NotSet::Synced)) => refuse(
                    ErrorCode::Conflict,
                    "the clock follows the time servers and cannot be set by hand",
                ),
                Ok(Err(NotSet::Implausible)) => refuse(
                    ErrorCode::Invalid,
                    "this time is before the software was made, or far in the future",
                ),
                other => {
                    tracing::error!(result = ?other, "setting the clock failed");
                    refuse(ErrorCode::Internal, "could not set the clock")
                }
            }
        }
        Command::PowerOff {} => Outcome::Ok(Reply::Accepted),
        Command::Reboot {} => {
            if state.settings.reboot_command.is_empty() {
                Outcome::Error(ErrorReply::new(
                    ErrorCode::Internal,
                    "rebooting is disabled",
                ))
            } else {
                Outcome::Ok(Reply::Accepted)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_root_installs_files_and_older_releases() {
        let file = "/proc/self/status";
        assert!(may_install(Role::Admin, None, false).is_ok());
        assert!(may_install(Role::Root, Some(file), true).is_ok());
        let code = |role, bundle, down| may_install(role, bundle, down).unwrap_err().code;
        assert_eq!(code(Role::Admin, Some(file), false), ErrorCode::Forbidden);
        assert_eq!(code(Role::Admin, None, true), ErrorCode::Forbidden);
        assert_eq!(code(Role::Root, None, true), ErrorCode::BadRequest);
        assert_eq!(
            code(Role::Root, Some("x.raucb"), false),
            ErrorCode::BadRequest
        );
        assert_eq!(
            code(Role::Root, Some("/a\nb"), false),
            ErrorCode::BadRequest
        );
        assert_eq!(code(Role::Root, Some("/none"), false), ErrorCode::Invalid);
    }
}
