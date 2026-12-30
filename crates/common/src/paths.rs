//! Filesystem layout shared with the `ruddi-os` image (see `docs/os-contract.md`).
//!
//! Root is read-only. `/data` is the only persistent writable partition and
//! everything under `/run` is tmpfs.

/// Persistent, writable data partition (ext4).
pub const DATA_DIR: &str = "/data";

/// `config.toml` and `config.toml.prev`, owned by `ruddi-sysd`.
pub const CONFIG_SUBDIR: &str = "config";
/// Small persistent state: `last-time`, DHCP leases, cache snapshot.
pub const STATE_SUBDIR: &str = "state";
/// Secrets (TLS key, password hash, Wi-Fi PSK), mode 0700.
pub const SECRETS_SUBDIR: &str = "secrets";
/// Compiled blocklists (`*.rbl`), immutable files replaced by rename.
pub const LISTS_SUBDIR: &str = "lists";
/// Query history database (disposable).
pub const HISTORY_SUBDIR: &str = "history";

/// Query history file inside [`HISTORY_SUBDIR`]. Written by `ruddi-dnsd`
/// only; `ruddi-apid` opens it read-only.
pub const HISTORY_FILE: &str = "history.db";
/// Accounts, API tokens and the TLS key of `ruddi-apid`, mode 0700.
pub const API_SUBDIR: &str = "api";

/// What the SSH server reads, written by `ruddi-sysd`, mode 0700.
pub const SSH_SUBDIR: &str = "ssh";
/// Inside [`SSH_SUBDIR`]: SSH is on.
pub const SSH_ENABLED_FILE: &str = "enabled";
/// Inside [`SSH_SUBDIR`]: administrators may sign in with their password.
pub const SSH_PASSWORD_FILE: &str = "password";

/// Config file name inside [`CONFIG_SUBDIR`].
pub const CONFIG_FILE: &str = "config.toml";
/// Saved wall-clock time inside [`STATE_SUBDIR`].
pub const LAST_TIME_FILE: &str = "last-time";

/// Runtime directory (tmpfs).
pub const RUN_DIR: &str = "/run/ruddi";
/// `ruddi-sysd` command socket.
pub const SYSD_SOCKET: &str = "/run/ruddi/sysd.sock";
/// The `[system]` and `[dns]` parts of the config, rendered by `ruddi-sysd`
/// for `ruddi-dnsd` (mode 0640, group `ruddi-dns`).
pub const DNSD_CONFIG: &str = "/run/ruddi/dnsd.toml";
/// `ruddi-dnsd` control socket (owner `ruddi-dns`, group `ruddi-api`, 0660),
/// from `ruddi-dnsd-control.socket`.
pub const DNSD_SOCKET: &str = "/run/ruddi/dnsd.sock";
/// `ruddi-dnsd`'s own state inside [`STATE_SUBDIR`] (owner `ruddi-dns`,
/// 0700, from tmpfiles).
pub const DNSD_STATE_SUBDIR: &str = "dnsd";
/// DNS cache snapshot inside [`DNSD_STATE_SUBDIR`], written by `ruddi-dnsd`
/// on a clean stop.
pub const CACHE_SNAPSHOT_FILE: &str = "cache.bin";
/// The `[dhcp]` part of the config and what goes with it, rendered by
/// `ruddi-sysd` for `ruddi-dhcpd` (mode 0640, group `ruddi-dhcp`). Exists
/// only while DHCP is turned on.
pub const DHCPD_CONFIG: &str = "/run/ruddi/dhcpd.toml";
/// Runtime directory of `ruddi-dhcpd` (exists only while it runs).
pub const DHCPD_RUN_DIR: &str = "/run/ruddi-dhcpd";
/// `ruddi-dhcpd` status socket: leases, scopes, device names.
pub const DHCPD_SOCKET: &str = "/run/ruddi-dhcpd/dhcpd.sock";
/// The socket's name inside [`DHCPD_RUN_DIR`].
pub const DHCPD_SOCKET_FILE: &str = "dhcpd.sock";
/// `ruddi-dhcpd`'s own directory inside [`STATE_SUBDIR`].
pub const DHCP_STATE_SUBDIR: &str = "dhcp";
/// Lease file inside [`DHCP_STATE_SUBDIR`].
pub const LEASES_FILE: &str = "leases.json";
/// Compiled list file inside [`LISTS_SUBDIR`], read by `ruddi-dnsd`.
pub const LISTS_FILE: &str = "lists.rbl";
/// Downloaded list sources inside [`LISTS_SUBDIR`] (last good copies).
pub const LIST_SOURCES_SUBDIR: &str = "src";

/// systemd's clock-epoch file: its modification time is the image build
/// time. `systemd` and `ruddi-sysd restore-time` never let the clock start
/// earlier than this. The image build touches it (`docs/os-contract.md`).
pub const CLOCK_EPOCH_FILE: &str = "/usr/lib/clock-epoch";

/// Build facts written by the image build (`KEY=value` lines):
/// `RUDDI_BUILD`, `RUDDI_VERSION`, `RUDDI_UPDATE_URL`.
pub const BUILD_CONF: &str = "/usr/lib/ruddi/build.conf";
/// Public keys (`*.pub`, minisign format) that may sign update manifests.
pub const UPDATE_KEYS_DIR: &str = "/usr/lib/ruddi/update-keys";

/// Static web UI files (pre-compressed), served by `ruddi-apid`.
pub const UI_DIR: &str = "/usr/share/ruddi/ui";

/// Service users. Each daemon runs as its own user (plan section 2).
pub mod users {
    /// Runs `ruddi-dnsd`.
    pub const DNS: &str = "ruddi-dns";
    /// Runs `ruddi-dhcpd`.
    pub const DHCP: &str = "ruddi-dhcp";
    /// Runs `ruddi-apid`; allowed to send mutating commands to `ruddi-sysd`.
    pub const API: &str = "ruddi-api";
    /// Runs the unprivileged helpers of `ruddi-sysd`: the update manifest
    /// download and the router advertisement watcher.
    pub const NET: &str = "ruddi-net";
    /// Group that may connect to the `ruddi-sysd` socket.
    pub const SYSD_CLIENTS_GROUP: &str = "ruddi-sysd";
}
