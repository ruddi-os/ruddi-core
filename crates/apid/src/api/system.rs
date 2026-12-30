//! The device itself and what is wrong with it.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;
use ruddi_common::config::Profile as DeviceProfile;
use ruddi_common::{diag, proto};
use serde::Serialize;
use utoipa::ToSchema;

use super::download;
use super::setup::hostname;
use crate::auth::{Admin, Reader};
use crate::clock::Time;
use crate::problem::{Problem, Result};
use crate::state::App;

/// Image build (plan section 4.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub enum Build {
    #[serde(rename = "rpi1")]
    Rpi1,
    #[serde(rename = "rpi2")]
    Rpi2,
    #[serde(rename = "rpi3-5")]
    Rpi3To5,
    #[serde(rename = "qemu")]
    Qemu,
    #[serde(rename = "unknown")]
    Unknown,
}

impl Build {
    /// From `VARIANT_ID` in os-release, the image build's name. The
    /// emulator builds are named after their CPU (`qemu-aarch64`).
    fn from_variant(variant: &str) -> Self {
        match variant {
            "rpi1" => Build::Rpi1,
            "rpi2" => Build::Rpi2,
            "rpi3-5" => Build::Rpi3To5,
            v if v == "qemu" || v.starts_with("qemu-") => Build::Qemu,
            _ => Build::Unknown,
        }
    }
}

/// Resource profile: sets defaults such as UI polling
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Lite,
    Standard,
}

/// restored = from saved time or RTC, not yet confirmed by NTP
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ClockState {
    Synced,
    Restored,
    Unsynced,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Memory {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub zram_used_bytes: u64,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DataPartition {
    pub total_bytes: u64,
    pub used_bytes: u64,
}

/// Addresses to give the router as its DNS server; IPv6 lists the stable
/// address first
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct Addresses {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub hostname: String,
    /// Image version (CalVer)
    pub version: String,
    /// ruddi-core version (SemVer)
    pub core_version: String,
    pub build: Build,
    /// Board model string from the device tree
    pub model: String,
    pub profile: Profile,
    pub uptime_seconds: u64,
    pub clock: ClockState,
    #[schema(inline)]
    pub memory: Memory,
    #[schema(inline)]
    pub data_partition: DataPartition,
    #[schema(required = true)]
    pub temperature_celsius: Option<f32>,
    #[schema(inline)]
    pub addresses: Addresses,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Diagnostic {
    pub id: String,
    pub severity: Severity,
    /// Stable machine code; the UI translates known codes
    pub code: String,
    /// English fallback text
    pub message: String,
    pub since: Time,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Diagnostics {
    pub items: Vec<Diagnostic>,
}

/// Addresses other devices can use, IPv6 with the stable ones first:
/// unique local addresses do not change when the provider does.
fn addresses(all: Vec<IpAddr>) -> Addresses {
    let mut out = Addresses::default();
    let mut v6 = Vec::new();
    for a in all {
        match a {
            IpAddr::V4(a) if !a.is_loopback() && !a.is_link_local() => {
                out.ipv4.push(a.to_string());
            }
            IpAddr::V6(a) if !a.is_loopback() && !a.is_unicast_link_local() => v6.push(a),
            _ => {}
        }
    }
    v6.sort_by_key(|a| !a.is_unique_local());
    out.ipv6 = v6.iter().map(ToString::to_string).collect();
    out
}

/// What this device is and how it is doing
#[utoipa::path(get, path = "/system/info", tag = "system", operation_id = "getSystemInfo",
    responses((status = 200, body = SystemInfo)))]
pub async fn get_system_info(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<SystemInfo>> {
    let (status, readings) = tokio::join!(app.sysd.status(), app.sysd.diagnostics());
    let status = status.map_err(|e| e.problem("system service"))?;
    let readings = readings.map(|d| d.readings).unwrap_or_default();
    let memory = readings.memory.or(status.memory);
    let data = readings.data.or(status.data);
    Ok(axum::Json(SystemInfo {
        hostname: hostname(),
        version: app.os.version.clone(),
        core_version: ruddi_common::VERSION.to_owned(),
        build: Build::from_variant(&app.os.build),
        model: status.model.unwrap_or_else(|| "Unknown board".into()),
        profile: match status.profile {
            DeviceProfile::Lite => Profile::Lite,
            DeviceProfile::Standard => Profile::Standard,
        },
        uptime_seconds: status.uptime_secs,
        clock: match status.clock {
            proto::ClockState::Synced => ClockState::Synced,
            proto::ClockState::Restored => ClockState::Restored,
        },
        memory: Memory {
            total_bytes: memory.map_or(0, |m| m.total_bytes),
            available_bytes: memory.map_or(0, |m| m.available_bytes),
            zram_used_bytes: readings.zram.map_or(0, |z| z.used_bytes),
        },
        data_partition: DataPartition {
            total_bytes: data.map_or(0, |d| d.total_bytes),
            used_bytes: data.map_or(0, |d| d.total_bytes.saturating_sub(d.free_bytes)),
        },
        temperature_celsius: readings.temperature_c,
        addresses: addresses(ruddi_sys::net::local_addresses().unwrap_or_default()),
    }))
}

/// Problems the device found
#[utoipa::path(get, path = "/diagnostics", tag = "diagnostics", operation_id = "listDiagnostics",
    responses((status = 200, body = Diagnostics)))]
pub async fn list_diagnostics(
    State(app): State<Arc<App>>,
    _: Reader,
) -> Result<axum::Json<Diagnostics>> {
    let report = app
        .sysd
        .diagnostics()
        .await
        .map_err(|e| e.problem("system service"))?;
    let items = report
        .active
        .into_iter()
        .map(|d| {
            // As text, whatever daemon it came from.
            let code = serde_json::to_value(d.id)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .ok_or_else(|| Problem::internal("a diagnostic without an id"))?;
            Ok(Diagnostic {
                id: code.clone(),
                code,
                severity: match d.severity {
                    diag::Severity::Info => Severity::Info,
                    diag::Severity::Warning => Severity::Warning,
                    diag::Severity::Error => Severity::Error,
                },
                message: d.message,
                since: Time::from_unix(d.since),
            })
        })
        .collect::<Result<_>>()?;
    Ok(axum::Json(Diagnostics { items }))
}

/// A file for support
///
/// Logs, readings and the settings, as text. Passwords, keys, list
/// addresses and rules are removed; addresses and names of devices can be
/// in the logs. Can take two minutes.
#[utoipa::path(get, path = "/diagnostics/bundle", tag = "system",
    operation_id = "getDiagnosticsBundle",
    responses((status = 200, body = String, content_type = "text/plain; charset=utf-8"),
        (status = 409, description = "It is being made already", body = Problem,
            content_type = "application/problem+json")))]
pub async fn get_diagnostics_bundle(
    State(app): State<Arc<App>>,
    Admin(me): Admin,
) -> Result<Response> {
    let Ok(_one) = app.bundling.try_lock() else {
        return Err(Problem::conflict("This file is being made already")
            .detail("Try again in a minute or two."));
    };
    tracing::info!(by = %me.user.name, "file for support requested");
    let text = app.sysd.bundle().await;
    let text = text.map_err(|e| e.problem("system service"))?;
    let day: String = Time::now().to_string().chars().take(10).collect();
    let name = format!("ruddi-support-{}-{day}.txt", hostname());
    download("text/plain; charset=utf-8", &name, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_from_os_release() {
        for (variant, build) in [
            ("rpi1", Build::Rpi1),
            ("rpi2", Build::Rpi2),
            ("rpi3-5", Build::Rpi3To5),
            ("qemu", Build::Qemu),
            ("qemu-aarch64", Build::Qemu),
            ("qemu-x86_64", Build::Qemu),
            ("qemux", Build::Unknown),
            ("rpi4", Build::Unknown),
            ("", Build::Unknown),
        ] {
            assert_eq!(Build::from_variant(variant), build, "{variant}");
        }
    }

    #[test]
    fn stable_addresses_come_first() {
        let all = [
            "127.0.0.1",
            "2001:db8::5",
            "fe80::1",
            "192.168.1.2",
            "fd00::2",
            "::1",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        let a = addresses(all);
        assert_eq!(a.ipv4, ["192.168.1.2"]);
        assert_eq!(a.ipv6, ["fd00::2", "2001:db8::5"]);
    }
}
