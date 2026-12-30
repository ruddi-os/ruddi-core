//! Save the settings to a file, and bring them back.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;
use ruddi_common::config::Config;
use ruddi_common::proto::Secret;
use ruddi_common::sshkey;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::account::verify;
use super::network::{PendingChange, is_fixed_in, no_change_is_waiting, pending};
use super::{Json, blocking, download};
use crate::auth::{Admin, Owner, Peer};
use crate::backup::{self, BackupChange, File, Part};
use crate::clock::{self, Time};
use crate::config::{Edited, Snapshot, section, set};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

/// A backup file is a config, 512 KiB at most, and gets longer as JSON.
pub const MAX_BODY: usize = 1280 * 1024;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupFile {
    /// The text of the file
    pub file: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BackupPart {
    pub part: Part,
    /// Empty: the device has these settings already
    pub changes: Vec<BackupChange>,
}

/// Where a file is from, and what it would change here
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BackupCheck {
    #[schema(required = true)]
    pub saved_at: Option<Time>,
    #[schema(required = true)]
    pub hostname: Option<String>,
    /// The release that it was saved with
    #[schema(required = true)]
    pub version: Option<String>,
    /// The parts that the file has
    pub parts: Vec<BackupPart>,
    /// Restoring the network needs the Wi-Fi password, which is never in a
    /// backup
    pub needs_wifi_passphrase: bool,
    /// Parts of the file that this release does not know
    pub left_out: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Restore {
    /// The text of the file
    pub file: String,
    #[schema(min_items = 1)]
    pub parts: Vec<Part>,
    /// Yours, asked again
    #[schema(min_length = 1, max_length = 256)]
    pub password: String,
    #[schema(value_type = String, nullable = false, required = false)]
    pub wifi_passphrase: Option<Secret>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Restored {
    /// The network changed: confirm it, or it is undone
    #[schema(required = true)]
    pub network_pending: Option<PendingChange>,
    /// The DHCP server was on in the backup and is off here: it can be
    /// turned on when the new network settings are confirmed
    pub dhcp_left_off: bool,
}

/// Save the settings
///
/// A TOML file. Accounts, API tokens, the Wi-Fi password and the history
/// are not in it.
#[utoipa::path(get, path = "/backup", tag = "system", operation_id = "getBackup",
    responses((status = 200, body = String, content_type = "application/toml")))]
pub async fn get_backup(State(app): State<Arc<App>>, Admin(me): Admin) -> Result<Response> {
    let config = app.config.get().await?;
    let hostname = config.config.system.hostname.clone();
    let now = Time::from_secs(clock::now());
    let text = backup::write(config.text(), &hostname, &app.os.version, now)?;
    tracing::info!(by = %me.user.name, "settings saved to a file");
    let day: String = now.to_string().chars().take(10).collect();
    // A host name has only letters, digits and hyphens.
    let name = format!("ruddi-settings-{hostname}-{day}.toml");
    download("application/toml", &name, text)
}

/// Another Wi-Fi network than now, and one with a password.
fn needs_passphrase(before: &Config, after: &Config) -> bool {
    let (before, after) = (&before.network.wifi, &after.network.wifi);
    after.enabled && after.security.needs_passphrase() && before.ssid != after.ssid
}

fn check(file: &File, config: &Snapshot) -> Result<BackupCheck> {
    let before = &config.config;
    let parts: Vec<Part> = file.parts().collect();
    let after = file.result(config.text(), &parts)?.config;
    Ok(BackupCheck {
        saved_at: file.saved_at,
        hostname: file.hostname.clone(),
        version: file.version.clone(),
        needs_wifi_passphrase: needs_passphrase(before, &after),
        left_out: file.unknown(),
        parts: parts
            .into_iter()
            .map(|part| {
                Ok(BackupPart {
                    part,
                    changes: backup::changes(part, before, &after)?,
                })
            })
            .collect::<Result<_>>()?,
    })
}

/// What a backup file would change
///
/// Changes nothing.
#[utoipa::path(post, path = "/backup/check", tag = "system", operation_id = "checkBackup",
    request_body = BackupFile,
    responses((status = 200, body = BackupCheck),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "Longer than a config can be", body = Problem,
            content_type = "application/problem+json")))]
pub async fn check_backup(
    State(app): State<Arc<App>>,
    _: Admin,
    Json(body): Json<BackupFile>,
) -> Result<axum::Json<BackupCheck>> {
    let config = app.config.get().await?;
    let checked = blocking(move || check(&File::read(&body.file)?, &config)).await?;
    Ok(axum::Json(checked))
}

/// The rules of the DHCP and network pages, for the settings together.
fn check_dhcp(after: &Config) -> Result<()> {
    let loose = after
        .dhcp
        .scopes
        .iter()
        .find(|s| after.dhcp.enabled && is_fixed_in(s, &after.network) == Some(false));
    match loose {
        None => Ok(()),
        Some(s) => Err(Problem::conflict(format!(
            "The DHCP server needs a fixed address of this device in {}",
            s.subnet
        ))
        .detail("Restore the network settings too, or set the address first.")),
    }
}

/// Bring settings back from a backup file
///
/// Whole parts: what the device has now in them is replaced.
#[utoipa::path(post, path = "/backup/restore", tag = "system", operation_id = "restoreBackup",
    request_body = Restore,
    responses((status = 200, body = Restored),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "Longer than a config can be", body = Problem,
            content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn restore_backup(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    peer: Peer,
    Json(body): Json<Restore>,
) -> Result<axum::Json<Restored>> {
    let text = body.file;
    let file = blocking(move || File::read(&text)).await?;
    let parts = body.parts;
    if parts.is_empty() {
        return Err(Invalid::one("/parts", "Choose what to restore."));
    }
    if let Some(at) = parts.iter().position(|p| !file.has(*p)) {
        return Err(Invalid::one(
            &format!("/parts/{at}"),
            "The file does not have this part.",
        ));
    }
    verify(&app, peer, &me.user, body.password, "/password").await?;

    let has = |part| parts.contains(&part);
    let now = app.config.get().await?;
    let after = file.result(now.text(), &parts)?.config;
    let passphrase = body.wifi_passphrase.filter(|p| {
        let wifi = &after.network.wifi;
        has(Part::Network)
            && wifi.enabled
            && wifi.security.needs_passphrase()
            && !p.expose().is_empty()
    });
    // These settings are undone if nobody confirms them.
    let on_trial =
        |before: &Config, after: &Config| passphrase.is_some() || before.network != after.network;
    let starts_dhcp = |before: &Config, after: &Config| after.dhcp.enabled && !before.dhcp.enabled;
    if starts_dhcp(&now.config, &after) && !on_trial(&now.config, &after) {
        no_change_is_waiting(&app).await?;
    }
    let dhcp_left_off = app
        .config
        .edit_with(passphrase.as_ref(), |doc, config| {
            file.restore(doc, &parts);
            let after = ruddi_common::config::parse(&doc.to_string())
                .map_err(Problem::internal)?
                .config;
            let left_off = starts_dhcp(config, &after) && on_trial(config, &after);
            if left_off {
                set(section(doc, "dhcp")?, "enabled", false);
            }
            if has(Part::Network) && needs_passphrase(config, &after) && passphrase.is_none() {
                return Err(Invalid::one(
                    "/wifiPassphrase",
                    "Enter the password of this Wi-Fi network.",
                ));
            }
            if !left_off && (has(Part::Network) || has(Part::Dhcp)) {
                check_dhcp(&after)?;
            }
            Ok(Edited::new(left_off))
        })
        .await
        .map_err(|mut p| {
            for e in &mut p.errors {
                if e.pointer == "/passphrase" {
                    e.pointer = "/wifiPassphrase".into();
                }
            }
            p
        })?;
    tracing::warn!(by = %me.user.name, ?parts, "settings restored from a file");
    log_ssh(&me.user.name, &now.config, &after);
    Ok(axum::Json(Restored {
        network_pending: pending(&app).await?,
        dhcp_left_off,
    }))
}

/// New ways into the device are in the journal, whichever way they came.
fn log_ssh(by: &str, before: &Config, after: &Config) {
    if after.ssh.is_on() && !before.ssh.is_on() {
        tracing::warn!(by, "SSH turned on by a restored file");
    }
    if after.ssh.password_login && !before.ssh.password_login {
        tracing::warn!(by, "SSH with passwords allowed by a restored file");
    }
    let old: HashSet<&String> = before.ssh.authorized_keys.iter().collect();
    for key in after
        .ssh
        .authorized_keys
        .iter()
        .filter(|k| !old.contains(k))
    {
        if let Ok(key) = sshkey::parse(key) {
            let key = super::ssh::fingerprint(&key);
            tracing::warn!(by, %key, "SSH key added by a restored file");
        }
    }
}
