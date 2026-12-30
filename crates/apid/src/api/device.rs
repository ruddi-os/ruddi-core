//! The device as a whole: its name, its light and button, and turning it
//! off, on, or back to new.

use std::sync::Arc;

use axum::extract::State;
use http::StatusCode;
use ruddi_common::config::{self, StatusLed, SystemConfig, is_hostname_label};
use ruddi_common::proto::Command;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::account::verify;
use super::updates::start;
use super::{Json, same_variants};
use crate::auth::{Admin, Owner, Peer, Reader};
use crate::config::{Edited, Snapshot, section, set, set_or_clear};
use crate::problem::{Invalid, Problem, Result};
use crate::state::App;

/// auto: by the memory of the board
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProfileSetting {
    Auto,
    Lite,
    Standard,
}

same_variants!(config::ProfileSetting, ProfileSetting: Auto Lite Standard);

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemSettings {
    /// The device's name in the network
    pub hostname: String,
    /// The light on the board shows problems, updates and the first setup.
    /// False: it stays dark
    pub status_led: bool,
    /// Pin of a button for the factory reset, as its BCM number. Null: no
    /// button
    #[schema(required = true)]
    pub reset_button_gpio: Option<u8>,
    pub profile: ProfileSetting,
}

/// What is left out stays as it is
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemSettingsChange {
    /// Letters a to z, digits and hyphens
    #[schema(nullable = false, min_length = 1, max_length = 63)]
    pub hostname: Option<String>,
    #[schema(nullable = false)]
    pub status_led: Option<bool>,
    /// Null: no button
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<u8>, minimum = 2, maximum = 27)]
    pub reset_button_gpio: Option<Option<u8>>,
    #[schema(nullable = false)]
    pub profile: Option<ProfileSetting>,
}

/// Tells `null` from a field that is not there.
fn present<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Option<u8>>, D::Error> {
    Option::deserialize(d).map(Some)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FactoryReset {
    /// Yours, asked again
    #[schema(min_length = 1, max_length = 256)]
    pub password: String,
    /// Keep the address and the Wi-Fi settings, so that the device can be
    /// found at the same place
    #[serde(default)]
    #[schema(required = false)]
    pub keep_network: bool,
}

fn view(config: &Snapshot) -> SystemSettings {
    let s = &config.config.system;
    SystemSettings {
        hostname: s.hostname.clone(),
        status_led: s.status_led == StatusLed::Status,
        reset_button_gpio: Some(s.reset_button_gpio).filter(|g| *g != 0),
        profile: s.profile.into(),
    }
}

/// Name, light, button and profile
#[utoipa::path(get, path = "/system/settings", tag = "system",
    operation_id = "getSystemSettings", responses((status = 200, body = SystemSettings)))]
pub async fn get_system_settings(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<SystemSettings>> {
    Ok(axum::Json(view(&*app.config.get().await?)))
}

/// Change the name, light, button or profile
#[utoipa::path(patch, path = "/system/settings", tag = "system",
    operation_id = "updateSystemSettings", request_body = SystemSettingsChange,
    responses((status = 200, body = SystemSettings),
        (status = 400, body = Problem, content_type = "application/problem+json"),
        (status = 409, body = Problem, content_type = "application/problem+json")))]
pub async fn update_system_settings(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
    Json(change): Json<SystemSettingsChange>,
) -> Result<axum::Json<SystemSettings>> {
    let mut errors = Invalid::new();
    let hostname = change.hostname.map(|n| n.trim().to_ascii_lowercase());
    if hostname.as_deref().is_some_and(|n| !is_hostname_label(n)) {
        errors.push(
            "/hostname",
            "Use letters from a to z, digits and hyphens, 63 at most.",
        );
    }
    let button = change.reset_button_gpio.map(|b| b.unwrap_or(0));
    if button.is_some_and(|b| b != 0 && !SystemConfig::BUTTON_GPIOS.contains(&b)) {
        errors.push("/resetButtonGpio", "Use a pin number from 2 to 27.");
    }
    errors.finish()?;
    app.config
        .edit(|doc, _| {
            let system = section(doc, "system")?;
            if let Some(name) = &hostname {
                set(system, "hostname", name.as_str());
            }
            if let Some(on) = change.status_led {
                set_or_clear(system, "status_led", "off", on);
            }
            if let Some(b) = button {
                set_or_clear(system, "reset_button_gpio", i64::from(b), b == 0);
            }
            if let Some(p) = change.profile {
                let value = match p {
                    ProfileSetting::Auto => "auto",
                    ProfileSetting::Lite => "lite",
                    ProfileSetting::Standard => "standard",
                };
                set(system, "profile", value);
            }
            Ok(Edited::within((), "system"))
        })
        .await?;
    tracing::info!(by = %me.user.name, "system settings changed");
    Ok(axum::Json(view(&*app.config.get().await?)))
}

/// Restart the device
///
/// Everybody is signed out.
#[utoipa::path(post, path = "/system/restart", tag = "system", operation_id = "restartDevice",
    responses((status = 202, description = "It restarts now")))]
pub async fn restart(State(app): State<Arc<App>>, Admin(me): Admin) -> Result<StatusCode> {
    tracing::warn!(by = %me.user.name, "restart");
    start(&app, Command::Reboot {}).await
}

/// Shut the device down
///
/// It starts again only after its power was off.
#[utoipa::path(post, path = "/system/shutdown", tag = "system", operation_id = "shutDownDevice",
    responses((status = 202, description = "It shuts down now")))]
pub async fn shut_down(State(app): State<Arc<App>>, Admin(me): Admin) -> Result<StatusCode> {
    tracing::warn!(by = %me.user.name, "shutdown");
    start(&app, Command::PowerOff {}).await
}

/// Erase everything and start as new
///
/// Settings, accounts, lists and the history are gone after the restart. The
/// device then asks for a new setup code, which its screen shows.
#[utoipa::path(post, path = "/system/factory-reset", tag = "system",
    operation_id = "factoryReset", request_body = FactoryReset,
    responses((status = 202, description = "It restarts now and erases everything"),
        (status = 400, body = Problem, content_type = "application/problem+json")))]
pub async fn factory_reset(
    State(app): State<Arc<App>>,
    Owner(me): Owner,
    peer: Peer,
    Json(body): Json<FactoryReset>,
) -> Result<StatusCode> {
    verify(&app, peer, &me.user, body.password, "/password").await?;
    let keep_network = body.keep_network;
    tracing::warn!(by = %me.user.name, keep_network, "factory reset");
    start(&app, Command::FactoryReset { keep_network }).await
}
