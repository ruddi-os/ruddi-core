//! The other RuDDI services as sysd sees them: whether they run, and the
//! diagnostics they report themselves.

use std::path::Path;
use std::time::Duration;

use ruddi_common::diag::{self, DiagId, Diagnostic, Severity};
use ruddi_common::fsutil;

use crate::collect::SysRoot;
use crate::exec;

/// A service that should run, how users know it, and the file whose
/// presence says that it should (`None`: always).
struct Service {
    unit: &'static str,
    name: &'static str,
    only_if: Option<&'static str>,
}

const SERVICES: [Service; 4] = [
    Service {
        unit: "ruddi-dnsd.service",
        name: "DNS server",
        only_if: None,
    },
    Service {
        unit: "ruddi-dhcpd.service",
        name: "DHCP server",
        only_if: Some("/run/ruddi/dhcpd.toml"),
    },
    Service {
        unit: "ruddi-apid.service",
        name: "web interface",
        only_if: Some("/usr/lib/systemd/system/ruddi-apid.service"),
    },
    Service {
        unit: "systemd-networkd.service",
        name: "network service",
        only_if: None,
    },
];

/// Parses `systemctl show --property=Id,ActiveState`: one block per unit.
fn parse_states(text: &str) -> Vec<(&str, &str)> {
    text.split("\n\n")
        .filter_map(|block| {
            let get = |key| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            };
            Some((get("Id")?, get("ActiveState")?))
        })
        .collect()
}

/// Names of the services that should run but do not. One helper process for
/// all of them. `None` if the service manager gave no answer.
pub fn down(root: &SysRoot, systemctl: &Path) -> Option<Vec<&'static str>> {
    let wanted: Vec<&Service> = SERVICES
        .iter()
        .filter(|s| s.only_if.is_none_or(|f| root.path(f).exists()))
        .collect();
    let mut args = vec!["show", "--property=Id,ActiveState"];
    args.extend(wanted.iter().map(|s| s.unit));
    let out = exec::run(systemctl, &args, Duration::from_secs(20))
        .ok()
        .filter(|o| o.success)?;
    let states = parse_states(&out.stdout);
    let runs = |s: &Service| {
        states
            .iter()
            .any(|(id, state)| *id == s.unit && ["active", "reloading"].contains(state))
    };
    Some(
        wanted
            .into_iter()
            .filter(|s| !runs(s))
            .map(|s| s.name)
            .collect(),
    )
}

/// The `service_down` diagnostic for these names.
pub fn finding(down: &[&str]) -> Vec<(DiagId, Severity, String)> {
    if down.is_empty() {
        return Vec::new();
    }
    let verb = if down.len() == 1 { "is" } else { "are" };
    vec![(
        DiagId::ServiceDown,
        Severity::Error,
        format!(
            "The {} {verb} not running. Restart the device; if that does not help, look at the logs.",
            down.join(" and the ")
        ),
    )]
}

/// Which diagnostics each daemon may report. A daemon that was taken over
/// cannot put other words on the dashboard.
const REPORTERS: [(&str, &[DiagId]); 4] = [
    (
        "dnsd",
        &[
            DiagId::UpstreamUnreachable,
            DiagId::ClientsRateLimited,
            DiagId::ListUpdateFailed,
            DiagId::HistoryNotStored,
            DiagId::HistoryWasDamaged,
            DiagId::ListsTooLarge,
            DiagId::ListsDamaged,
        ],
    ),
    (
        "dhcpd",
        &[
            DiagId::DhcpOtherServer,
            DiagId::DhcpNotServing,
            DiagId::DhcpPoolFull,
        ],
    ),
    ("apid", &[DiagId::AccountsDamaged, DiagId::WebUiMissing]),
    ("ra-watch", &[DiagId::RdnssBypass]),
];
/// Longest message taken from a daemon, in characters.
const MAX_MESSAGE: usize = 500;

/// Reads every daemon's `diag.json`. The files are written by unprivileged
/// daemons, so nothing in them is trusted.
pub fn reported(root: &SysRoot) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for (daemon, allowed) in REPORTERS {
        if allowed.is_empty() {
            continue;
        }
        let path = root.path(&diag::daemon_file(daemon).to_string_lossy());
        let Ok(bytes) = fsutil::read_untrusted(&path, diag::DAEMON_FILE_MAX) else {
            continue;
        };
        // Element by element: one unknown id from a newer daemon does not
        // hide the others.
        let list: Vec<serde_json::Value> = match serde_json::from_slice(&bytes) {
            Ok(l) => l,
            Err(e) => {
                tracing::debug!(daemon, error = %e, "unreadable diagnostics");
                continue;
            }
        };
        let mut seen: Vec<DiagId> = Vec::new();
        for value in list {
            let Ok(mut d) = serde_json::from_value::<Diagnostic>(value) else {
                continue;
            };
            if !allowed.contains(&d.id) || seen.contains(&d.id) {
                continue;
            }
            seen.push(d.id);
            d.message = d
                .message
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_MESSAGE)
                .collect();
            out.push(d);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn services_that_do_not_run() {
        let dir = tempfile::tempdir().unwrap();
        let root = SysRoot::new(dir.path());
        let tool = dir.path().join("systemctl");
        let script = "#!/bin/sh\nshift 2\nfor u; do case $u in\n\
            ruddi-dnsd.service) s=active;; ruddi-apid.service) s=failed;; *) s=activating;;\n\
            esac; [ -z \"$sep\" ] || echo; sep=1; echo Id=$u; echo ActiveState=$s; done\n";
        std::fs::write(&tool, script).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(down(&root, &tool).unwrap(), ["network service"]);
        let unit = dir.path().join("usr/lib/systemd/system");
        std::fs::create_dir_all(&unit).unwrap();
        std::fs::write(unit.join("ruddi-apid.service"), "").unwrap();
        let d = down(&root, &tool).unwrap();
        assert_eq!(d, ["web interface", "network service"]);
        let f = finding(&d);
        assert!(
            f.first()
                .unwrap()
                .2
                .starts_with("The web interface and the network service are not running.")
        );
        assert!(finding(&[]).is_empty());
        assert_eq!(down(&root, Path::new("/nonexistent")), None);
    }

    #[test]
    fn daemon_reports_are_filtered() {
        let dir = tempfile::tempdir().unwrap();
        let root = SysRoot::new(dir.path());
        assert!(reported(&root).is_empty());
        let put = |daemon: &str, text: &str| {
            let d = dir.path().join(format!("run/ruddi-{daemon}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("diag.json"), text).unwrap();
        };
        put(
            "dnsd",
            r#"[{"id":"upstream_unreachable","severity":"error","since":5,"message":"No\u001b[31m upstream"},
                {"id":"upstream_unreachable","severity":"error","since":6,"message":"again"},
                {"id":"from_the_future","severity":"error","since":5,"message":"x"},
                {"id":"update_rolled_back","severity":"error","since":5,"message":"not yours"}]"#,
        );
        put("dhcpd", "garbage");
        let r = reported(&root);
        assert_eq!(r.len(), 1);
        let d = r.first().unwrap();
        assert_eq!(d.id, DiagId::UpstreamUnreachable);
        assert_eq!(d.message, "No[31m upstream");
        put("dnsd", "[]");
        assert!(reported(&root).is_empty());
    }

    /// Every id dnsd writes is one sysd passes on.
    #[test]
    fn list_problems_from_dnsd_are_shown() {
        let dir = tempfile::tempdir().unwrap();
        let root = SysRoot::new(dir.path());
        let d = dir.path().join("run/ruddi-dnsd");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("diag.json"),
            r#"[{"id":"lists_too_large","severity":"warning","since":5,"message":"a"},
                {"id":"lists_damaged","severity":"error","since":5,"message":"b"}]"#,
        )
        .unwrap();
        let ids: Vec<_> = reported(&root).iter().map(|d| d.id).collect();
        assert_eq!(ids, [DiagId::ListsTooLarge, DiagId::ListsDamaged]);
    }
}
