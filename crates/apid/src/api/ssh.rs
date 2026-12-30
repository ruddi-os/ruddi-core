//! Access with SSH, for repairs. Whoever gets in, with a key or as an
//! administrator with a password, can do everything on the device. So adding
//! a key, turning SSH on and letting passwords in ask for the password again.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::SshConfig;
use ruddi_common::sshkey::{self, PublicKey};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::account::verify;
use super::{Id, Json};
use crate::auth::{Owner, Peer, Reader};
use crate::config::{Edited, Snapshot, section, set, strings};
use crate::crypto;
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

#[derive(Debug, Serialize, ToSchema)]
pub struct SshKey {
    pub id: String,
    /// Such as ssh-ed25519
    #[serde(rename = "type")]
    pub kind: String,
    /// The end of the line, often who and where: anna@laptop
    pub comment: String,
    /// As ssh-keygen -l shows it
    #[schema(examples("SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"))]
    pub fingerprint: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Ssh {
    /// The SSH server runs. Whoever has one of the keys signs in as root
    pub enabled: bool,
    /// Administrators can sign in too, with their user name, password and
    /// two-factor code. Never true while `enabled` is false
    pub password_login: bool,
    pub keys: Vec<SshKey>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshChange {
    pub enabled: bool,
    /// Left out: as before. Off together with SSH.
    #[schema(nullable = false)]
    pub password_login: Option<bool>,
    /// Yours, to turn SSH or `passwordLogin` on
    #[schema(nullable = false, min_length = 1, max_length = 256)]
    pub password: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewSshKey {
    /// The line in the .pub file
    #[schema(min_length = 1, max_length = 8192)]
    pub key: String,
    /// Yours, asked again
    #[schema(min_length = 1, max_length = 256)]
    pub password: String,
}

/// As `ssh-keygen -l` prints it.
pub fn fingerprint(key: &PublicKey) -> String {
    let hash = sshkey::encode(&crypto::sha256(&key.blob));
    format!("SHA256:{}", hash.trim_end_matches('='))
}

fn id(key: &PublicKey) -> String {
    let hash = crypto::sha256(&key.blob);
    crypto::hex(hash.first_chunk::<8>().map_or(&hash[..], |h| h.as_slice()))
}

fn key_view(key: &PublicKey) -> SshKey {
    SshKey {
        id: id(key),
        kind: key.kind.to_owned(),
        fingerprint: fingerprint(key),
        comment: key.comment.clone(),
    }
}

fn view(config: &Snapshot) -> Ssh {
    let ssh = &config.config.ssh;
    Ssh {
        enabled: ssh.is_on(),
        password_login: ssh.password_login,
        keys: ssh
            .authorized_keys
            .iter()
            .filter_map(|k| sshkey::parse(k).ok())
            .map(|k| key_view(&k))
            .collect(),
    }
}

/// Whether SSH is on, and the keys that open it
#[utoipa::path(get, path = "/ssh", tag = "system", operation_id = "getSsh",
    responses((status = 200, body = Ssh)))]
pub async fn get_ssh(State(app): State<Arc<App>>, _: Reader) -> Result<axum::Json<Ssh>> {
    Ok(axum::Json(view(&*app.config.get().await?)))
}

/// Turn SSH on or off
///
/// On needs your password, and a key or `passwordLogin`.
#[utoipa::path(patch, path = "/ssh", tag = "system", operation_id = "updateSsh",
    request_body = SshChange,
    responses((status = 200, body = Ssh),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_ssh(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    peer: Peer,
    Json(change): Json<SshChange>,
) -> Result<axum::Json<Ssh>> {
    // What the change makes of the settings.
    let next = |ssh: &SshConfig| {
        let passwords = change.enabled && change.password_login.unwrap_or(ssh.password_login);
        let keys = change.enabled && !ssh.authorized_keys.is_empty();
        (keys, passwords)
    };
    let opens = |ssh: &SshConfig| {
        let (keys, passwords) = next(ssh);
        ((keys || passwords) && !ssh.is_on()) || (passwords && !ssh.password_login)
    };
    let verified = opens(&app.config.get().await?.config.ssh);
    if verified {
        let password = change
            .password
            .clone()
            .ok_or_else(|| Invalid::one("/password", "Your password is needed."))?;
        verify(&app, peer, &me.user, password, "/password").await?;
    }
    let (keys, passwords) = app
        .config
        .edit(|doc, config| {
            let (keys, passwords) = next(&config.ssh);
            if change.enabled && !keys && !passwords {
                return Err(Problem::conflict("Add a key first, or allow passwords"));
            }
            if opens(&config.ssh) && !verified {
                // Somebody turned it off in this moment.
                return Err(Problem::conflict("SSH was changed meanwhile. Try again"));
            }
            let ssh = section(doc, "ssh")?;
            set(ssh, "enabled", keys);
            set(ssh, "password_login", passwords);
            Ok(Edited::within((keys, passwords), "ssh"))
        })
        .await?;
    tracing::warn!(by = %me.user.name, keys, passwords, "SSH turned on or off");
    Ok(axum::Json(view(&*app.config.get().await?)))
}

/// Add a public key
///
/// Whoever has the other half of it can do everything on the device while
/// SSH is on.
#[utoipa::path(post, path = "/ssh/keys", tag = "system", operation_id = "createSshKey",
    request_body = NewSshKey,
    responses((status = 201, body = SshKey),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn create_ssh_key(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    peer: Peer,
    Json(new): Json<NewSshKey>,
) -> Result<(StatusCode, axum::Json<SshKey>)> {
    let mut errors = Invalid::new();
    let key = sshkey::parse(new.key.trim());
    errors.check("/key", key.as_ref().map(|_| ()).map_err(Clone::clone));
    let Ok(key) = key else {
        return Err(errors.problem());
    };
    verify(&app, peer, &me.user, new.password, "/password").await?;
    app.config
        .edit(|doc, config| {
            let mut keys = config.ssh.authorized_keys.clone();
            if keys
                .iter()
                .any(|k| sshkey::parse(k).is_ok_and(|k| k.blob == key.blob))
            {
                return Err(Problem::conflict("This key is there already"));
            }
            if keys.len() >= SshConfig::MAX_KEYS {
                return Err(Problem::conflict(format!(
                    "There are {} keys already; delete one first",
                    keys.len()
                )));
            }
            keys.push(key.to_line());
            let ssh = section(doc, "ssh")?;
            set(ssh, "authorized_keys", strings(&keys));
            if config.ssh.is_on() {
                set(ssh, "enabled", true);
            }
            Ok(Edited::within((), "ssh"))
        })
        .await?;
    tracing::warn!(by = %me.user.name, key = %fingerprint(&key), "SSH key added");
    Ok((StatusCode::CREATED, axum::Json(key_view(&key))))
}

/// Delete a public key
///
/// Without any key, SSH is turned off, unless passwords are allowed.
#[utoipa::path(delete, path = "/ssh/keys/{id}", tag = "system", operation_id = "deleteSshKey",
    params(("id" = String, Path)),
    responses((status = 204, description = "Done"),
        (status = 404, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn delete_ssh_key(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    Id(wanted): Id,
) -> Result<StatusCode> {
    app.config
        .edit(|doc, config| {
            let before = &config.ssh.authorized_keys;
            let keys: Vec<String> = before
                .iter()
                .filter(|k| !sshkey::parse(k).is_ok_and(|k| id(&k) == wanted))
                .cloned()
                .collect();
            if keys.len() == before.len() {
                return Err(Problem::not_found("No such key"));
            }
            let ssh = section(doc, "ssh")?;
            set(ssh, "authorized_keys", strings(&keys));
            if keys.is_empty() {
                set(ssh, "enabled", false);
            }
            Ok(Edited::within((), "ssh"))
        })
        .await?;
    tracing::warn!(by = %me.user.name, id = wanted, "SSH key deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_those_of_ssh_keygen() {
        let key = sshkey::parse("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb3a7mhRzoBm7SV9nZCx4/Rr4jqWuP2MRSCpyLzcPb3 admin@laptop").unwrap();
        assert_eq!(
            fingerprint(&key),
            "SHA256:/uW75tFjju125x85KbB8l9VF9Q5UnHrPrn7+JZ7IVUg"
        );
        assert_eq!(id(&key).len(), 16);
    }
}
