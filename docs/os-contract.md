# Contract between ruddi-core and ruddi-os

What the image (`ruddi-os`) must provide for the binaries in this repository,
and what they promise in return. Change both sides together.

## Delivery

- One tarball per image build: `ruddi-core-<version>-<build>.tar.gz` with a
  `.sha256`, built by `sh tools/package.sh` (CI job `cross`). Contents:
  `LICENSE` (for `legal-info`), `ruddi-core.cdx.json` (what the binaries
  consist of, CycloneDX, for the image's own list),
  `usr/bin/{ruddi-sysd,ruddictl,ruddi-listc,ruddi-dnsd,ruddi-dhcpd,ruddi-apid,ruddi-login}`,
  reference units in
  `usr/lib/systemd/system/`, `usr/lib/tmpfiles.d/ruddi-core.conf` and
  `usr/share/ruddi/oui.bin` (MAC vendor names, the same file in every build).
  Builds: `rpi1`, `rpi2`, `rpi3-5`.
- Binaries are static musl; they need no libraries from the image.
- The Buildroot package checks the tarball by hash (`.hash` file), never a git
  dependency.

## Users and groups

| Name | Kind | Used by |
|---|---|---|
| `ruddi-sysd` | group | members may connect to the sysd socket (add `ruddi-api`) |
| `ruddi-api` | user and group | `ruddi-apid`, a member of `ruddi-sysd`; sysd grants it the admin role |
| `ruddi-dns` | user and group | `ruddi-dnsd` and `ruddi-listc update`; reads `/run/ruddi/dnsd.toml` through the group |
| `ruddi-dhcp` | user and group | `ruddi-dhcpd`; reads `/run/ruddi/dhcpd.toml` through the group |
| `ruddi-net` | user and group | `ruddi-update-fetch.service` and `ruddi-ra-watch.service`: talks to the network, owns nothing |

`ruddi-sysd` runs as root. It reads `/etc/passwd` and `/etc/group` directly
(no NSS), so these must be in the flat files.

## Filesystem

| Path | Owner | Notes |
|---|---|---|
| `/data` | root | ext4, mounted before `ruddi-restore-time.service` and `ruddi-sysd.service` |
| `/data/config/` | root, 0750 | `config.toml`, `config.toml.prev`; created by sysd |
| `/data/state/` | root, 0755 | `last-time` |
| `/data/state/dhcp/` | `ruddi-dhcp`, 0750 | `leases.json`, written by dhcpd; from `tmpfiles.d/ruddi-core.conf` |
| `/data/state/dnsd/` | `ruddi-dns`, 0700 | `cache.bin`, the DNS cache saved on a clean stop and loaded at start; from `tmpfiles.d/ruddi-core.conf` |
| `/data/secrets/` | root, 0700 | `wifi.psk` (0600, the Wi-Fi passphrase; never in `config.toml`), `wifi.psk.rollback` during an undo window; later TLS key, password hash |
| `/data/secrets/setup-code` | root, 0600 | exists until the first administrator does |
| `/data/state/update.json` | root, 0600 | pending and past updates; survives a factory reset |
| `/data/state/{setup-done,factory-reset,data-recreated}` | root | markers of sysd |
| `/data/network/` | root, 0700 | `wpa_supplicant-wlan0.conf` (0600) written by sysd, read by `ruddi-wifi.service`; removed when Wi-Fi is off |
| `/data/ssh/` | root, 0700 | `authorized_keys` (0600) and the empty flags `enabled` (SSH is on) and `password` (it takes passwords), written by sysd from `[ssh]`; Dropbear reads the keys here (`-D`) |
| `/run/userdb/` | root, 0755 | while SSH takes passwords: a record `<name>.user` for each administrator, written by `ruddi-login users`, read by `nss-systemd` |
| `/run/ruddi-login/` | root, 0700 | wrong sign-ins and a lock, made by `ruddi-login` |
| `/data/ntp/ntp.toml` | root, 0644 in a 0755 directory | settings of `ntpd-rs`, written by sysd (and by `prepare-network` at boot) from `[time]`, `dns.allow_clients` and, with `dns.allow_local_networks`, the device's own networks that `allow_clients` does not cover (checked every 30 s); the image's start script falls back to its defaults when the file does not validate. sysd restarts `ntpd-rs.service` after a change and reads the daemon's state from `/run/ntpd-rs/observe` (as root) |
| `/data/state/network-rollback.toml` | root, 0600 | exists only while a network change waits for confirmation |
| `/data/state/network-reverted` | root | unix time of the last automatic undo (drives the `network_reverted` diagnostic) |
| `/run/systemd/network/10-ruddi-{wired,wireless}.network` | root, 0644 | written by sysd; sort before the image's `20-wired.network` / `30-wireless.network`, which stay as the DHCP fallback |
| `/data/lists/` | `ruddi-dns`, 0755 | `lists.rbl` (compiled lists) and `src/<name>.list` (last good downloads); from `tmpfiles.d/ruddi-core.conf` |
| `/data/history/` | `ruddi-dns:ruddi-api`, 2750 | query history (`history.db`), written by dnsd, read by apid; from `tmpfiles.d/ruddi-core.conf`, see [history.md](history.md) |
| `/data/api/` | `ruddi-api`, 0700 | `accounts.json` (users, second factors, API tokens; all secrets hashed but the TOTP keys), `tls-cert.pem` and `tls-key.pem` (the device certificate, made at the first start), `provision.json` (from sysd at the first boot); from `tmpfiles.d/ruddi-core.conf`, see [apid.md](apid.md) |
| `/usr/share/ruddi/oui.bin` | root, 0644 | MAC vendor names from the IEEE registry, read by apid for the device list (`ruddi_common::oui`); without it devices have no vendor |
| `/usr/share/ruddi/ui/` | root | the web UI: the contents of `dist/` of a `ruddi-webui` release, with its `.br` and `.gz` files. Without it the API still works and `web_ui_missing` is raised |
| `/run/ruddi-apid/diag.json` | ruddi-api 0600 | apid's health items for sysd, from `RuntimeDirectory=` |
| `/run/ruddi/dnsd.toml` | root:ruddi-dns 0640 | `[system]` and `[dns]` from `config.toml`, written by sysd (and by `prepare-network` at boot) for `ruddi-dnsd` |
| `/run/ruddi/dhcpd.toml` | root:ruddi-dhcp 0640 | `[dhcp]` and the few other settings `ruddi-dhcpd` needs; written by sysd (and by `prepare-network` at boot) only while DHCP is on |
| `/run/ruddi/sysd.sock` | root:ruddi-sysd 0660 | from `ruddi-sysd.socket` |
| `/run/ruddi/dnsd.sock` | ruddi-dns:ruddi-api 0660 | dnsd control socket (status, pause, explain, lookup, live log), from `ruddi-dnsd-control.socket`; dnsd also checks the peer uid (root, `ruddi-dns`, `ruddi-api`) |
| `/run/ruddi-dnsd/diag.json` | ruddi-dns 0644 | dnsd's health items for sysd, from `RuntimeDirectory=` |
| `/run/ruddi-dhcpd/` | `ruddi-dhcp`, 0755 | from `RuntimeDirectory=`: `dhcpd.sock` (0666; the daemon checks the peer: root and `ruddi-api` may change things, `ruddi-dns` may read) and `diag.json` (health items for sysd) |
| `/run/ruddi-<daemon>/diag.json` | the daemon | problems that a daemon reports to sysd |
| `/run/ruddi/update-fetch.conf`, `/run/ruddi-update/` | root; `ruddi-net` | question and answer of `ruddi-update-fetch.service` |
| `/run/issue.d/50-ruddi.issue` | root | text above the login prompt (address, setup code); sysd keeps it up to date and runs `agetty --reload`; agetty must read `/run/issue.d` |
| `/usr/lib/ruddi/build.conf` | | `RUDDI_VERSION=` of the image and `RUDDI_UPDATE_URL=` (`https://...` or empty) |
| `/usr/lib/ruddi/update-keys/*.pub` | | minisign keys that may sign update manifests; none: no online updates |
| `/data/state/localtime` | root | symlink sysd points at `/usr/share/zoneinfo/<system.timezone>` |
| `/etc/localtime` | | image links it to `/data/state/localtime` (dangling, so UTC, when `/data` is missing) |
| `/run/ruddi/tryboot-pending` | | written by the ruddi-os tryboot backend while a slot is armed for a trial start; sysd reads it |
| `/usr/lib/clock-epoch` | | touch it at image build: its mtime is the clock floor (systemd uses the same file) |
| `/usr/share/zoneinfo/` | | tz database; sysd rejects unknown `system.timezone` values when present |

## Units

Reference units are in `dist/systemd/`:

- `ruddi-network-setup.service`: oneshot in `sysinit.target`, after `/data`
  and `ruddi-restore-time.service`, before `systemd-networkd.service`,
  `ruddi-wifi.service`, `ruddi-ssh.service` and `ruddi-sysd.service`. Runs
  `ruddi-sysd prepare-network`: undoes a network change that was never
  confirmed, sets the host name and writes the network, Wi-Fi and SSH files.
  It always exits 0, so a bad `/data` leaves the image defaults in place.
  Enable it in the image preset.
- `ruddi-restore-time.service`: early boot, after `/data` is mounted, before
  `time-set.target`. Moves the clock forward to the saved time or the image
  build time; never backwards. Needs `CAP_SYS_TIME`.
- `ruddi-sysd.socket` and `ruddi-sysd.service`: `Type=notify`, `WatchdogSec=90s`,
  reboot after 5 failures in 10 minutes. Set `RuntimeWatchdogSec=` in
  `system.conf` so systemd feeds the hardware watchdog: the chain is
  hardware watchdog, systemd, sysd. Needs `/run` and `/data` writable, `/dev`
  (GPIO for the reset button) and `/sys` (status LED) visible; it cannot reach
  the network beyond the device itself.
- `ruddi-provision.service`: oneshot in `sysinit.target`, after `/data` and
  `ruddi-data-prepare.service`, before `ruddi-network-setup.service`,
  `systemd-tmpfiles-setup.service` and `getty-pre.target`. Repairs a damaged
  `/data`, does a factory reset, takes over `provision.toml`, shows the setup
  code ([provisioning.md](provisioning.md)). It mounts partition 1 of the disk
  that holds the root file system for a moment, under the same lock as the
  tryboot backend (`/run/ruddi/tryboot.lock`). Enable it in the preset.
- `ruddi-update-fetch.service`: static, started by sysd. Downloads the update
  manifest with `curl` as `ruddi-net`.
- `ruddi-ra-watch.service`: user `ruddi-net` with `CAP_NET_RAW`. Enable it in
  the preset.
- At stop, sysd saves the time to `/data/state/last-time` (it also does so
  hourly).
- `ruddi-dnsd.service`: `Type=notify`, `WatchdogSec=30s`, user `ruddi-dns`
  with only `CAP_NET_BIND_SERVICE`, after `ruddi-network-setup.service`,
  before `nss-lookup.target`, `OOMScoreAdjust=-900`. Binds port 53 itself
  (no socket unit, so a kernel without IPv6 still gets IPv4 DNS). Its control
  socket does come from `ruddi-dnsd-control.socket` (enable it in the
  preset; the service `Requires=` it). The service writes only
  `/data/history` and `/data/state/dnsd`, with `UMask=0027`. sysd runs
  `systemctl --no-block try-reload-or-restart ruddi-dnsd.service` when
  `dnsd.toml` changes. Enable it in the preset and drop the dnsmasq stand-in.
- `ruddi-lists.service` (oneshot, user `ruddi-dns`) and `ruddi-lists.timer`
  (3 min after boot, then daily): `ruddi-listc update`. sysd runs
  `systemctl --no-block start ruddi-lists.service` when the subscriptions
  change. Enable the timer in the preset.
- `ruddi-login-users.path` and `ruddi-login-users.service`: static, run only
  next to `ruddi-ssh.service` while SSH takes passwords. They tell the SSH
  server about a new administrator ([login.md](login.md)).
- `ruddi-dhcpd.service`: `Type=notify`, `WatchdogSec=30s`, user `ruddi-dhcp`
  with only `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW`, after
  `ruddi-network-setup.service`. Enable it in the preset: DHCP is still off,
  because `ConditionPathExists=/run/ruddi/dhcpd.toml` skips the unit until
  the user turns DHCP on. sysd runs `systemctl --no-block reload-or-restart
  ruddi-dhcpd.service` when the file changes and `stop` when DHCP is turned
  off. It needs `CONFIG_PACKET=y`; the 8021q module only for scopes on a
  VLAN interface.
- `ruddi-apid.socket` (ports 443 and 80, enable it in the preset) and
  `ruddi-apid.service` (enable it too, so that the first page does not wait
  for the start): `Type=notify`, `WatchdogSec=60s`, user `ruddi-api` with no
  capability at all, may write only `/data/api`. Nothing else in the image
  may listen on these ports. `GET http://127.0.0.1/healthz` answers 200 when
  the web UI and the accounts can be used; the update health check asks it.
- `tmpfiles.d/ruddi-core.conf` creates `/run/ruddi`, `/data/lists`,
  `/data/history`, `/data/state/dnsd`, `/data/state/dhcp` and `/data/api`
  (needs `/data` mounted before `systemd-tmpfiles-setup.service`).
- `ruddi-network-setup.service` now also writes `/run/ruddi/dnsd.toml` (and
  `dhcpd.toml` while DHCP is on), so it
  needs `CAP_CHOWN` in its bounding set (the reference unit has it).

## Kernel and system

- `/dev/kmsg` (sysd reads storage errors from it; needs `CAP_SYSLOG`, root has it).
- PSI (`CONFIG_PSI=y`, `/proc/pressure/memory`), zram (`/sys/block/zram0/mm_stat`),
  `raspberrypi-hwmon` (`rpi_volt` hwmon for under-voltage), thermal zones.
  Missing pieces only disable the matching diagnostic.
- The firewall: table `inet ruddi` with the sets `onlink4` and `onlink6`
  (interval sets of `ipv4_addr` and `ipv6_addr`), loaded before
  systemd-networkd starts. The network files of sysd name them in `NFTSet=`,
  so that systemd-networkd puts the networks that the device is part of into
  them. Without the table that is only a message in the journal.
- What leaves the device: `ruddi-dnsd` sends one empty UDP datagram to port 9
  of a new client in the local network when groups depend on MAC addresses
  (docs/dnsd.md, "MAC addresses"). A firewall that blocks it only costs that
  client's first query its MAC address.
- Landlock (`CONFIG_SECURITY_LANDLOCK=y`, `landlock` in `CONFIG_LSM`) and a
  systemd with libseccomp (`systemctl --version` shows `+SECCOMP`). Without
  them the daemons run, but less protected ([sandbox.md](sandbox.md)).
- The D-Bus policy must let only root call RAUC, and nothing else in the
  image may be able to write a slot.
- ZRAM setup itself belongs to the image (for example `zram-generator` with
  `zram-size = min(ram / 2, 512)`, `compression-algorithm = lz4` on rpi1/rpi2
  and `zstd` on rpi3-5, `swap-priority = 100`); sysd only monitors it.
- `rauc.slot=A` or `B` on the kernel command line (shown by `ruddictl status`).
- RAUC 1.15 or newer at `/usr/bin/rauc` with its D-Bus service, and a
  bootloader backend for tryboot. sysd uses `rauc status --detailed
  --output-format=json`, `rauc info`, `rauc install --progress
  [--require-manifest-hash=...]` and `rauc status mark-{good,bad,active}`. The
  image must not mark a slot good itself (`rauc-mark-good.service` off).
  `tools/update-test.sh` checks both sides together.
- `systemctl reboot "--reboot-argument=0 tryboot"` starts the armed slot once.
- `e2fsck` and `mkfs.ext4` in `/sbin`, `journalctl`, `agetty` in `/sbin`.
- Partitions: 1 boot selection (FAT), 7 `/data` (label `ruddi-data`).
- LED `/sys/class/leds/ACT`; the `pattern` trigger built in (else plain
  blinking). GPIO character device (uAPI v2) for the reset button.
- `systemctl` at `/usr/bin/systemctl` (clean reboots; `--no-block restart|stop
  ruddi-wifi.service`, `start|stop|restart
  ruddi-ssh.service`).
- `networkctl` at `/usr/bin/networkctl` (`networkctl reload` after the
  `.network` files change).
- `curl` at `/usr/bin/curl` with TLS and a CA bundle
  (`BR2_PACKAGE_LIBCURL_CURL`, a TLS backend, `BR2_PACKAGE_CA_CERTIFICATES`)
  for `https://` list URLs; without it only `http://` lists download. This
  goes away when a TLS stack is built into `ruddi-listc` (needs the cross C
  compiler, spike S3).
- A PEM CA bundle at `/etc/ssl/certs/ca-certificates.crt`
  (`BR2_PACKAGE_CA_CERTIFICATES`), world-readable: `ruddi-dnsd` trusts it
  for DNS over TLS and DNS over HTTPS upstreams, which are the default.
  Without it only plain-DNS upstreams work (the error is logged at start).
  Another path can be given with `ruddi-dnsd --ca-file`.
- The kernel's NTP state through `adjtimex(2)` (read-only), also inside
  `ruddi-dnsd.service`, which therefore does not set `ProtectClock=`; it
  decides whether a certificate that starts in the future may be accepted
  while the clock is behind (see docs/dnsd.md). An NTP client that
  disciplines the kernel clock (systemd-timesyncd, ntpd-rs) sets that state.
- `/etc/resolv.conf` pointing at `127.0.0.1` (and `::1`): list downloads
  and the rest of the system resolve through `ruddi-dnsd`. The `hosts`
  line of `/etc/nsswitch.conf` is `files myhostname dns`, so they ask
  `ruddi-dnsd` directly. If `systemd-resolved` runs (for mDNS), it is not
  on that line and its own unicast DNS has `DNSSEC=no` and
  `DNSOverTLS=no`: `ruddi-dnsd` does not validate, it only passes
  signatures on, and a second resolver in between adds nothing but a place
  to fail.

## Network

sysd owns the network settings in `[network]` and `[ssh]` of `config.toml`;
the image owns the services that use them.

- systemd-networkd manages `eth0`/`end0` (`Type=ether`) and `wlan0`
  (`Type=wlan`). Image files in `/etc/systemd/network/` use DHCP and stay as
  the fallback. sysd's files in `/run/systemd/network/` win because `10-`
  sorts first. Neither takes DNS servers from DHCP or RAs (`UseDNS=no`):
  `/etc/resolv.conf` stays `nameserver 127.0.0.1` and `::1`.
- `ruddi-wifi.service` runs `wpa_supplicant` on `wlan0` with
  `/data/network/wpa_supplicant-wlan0.conf`. sysd restarts it when the file
  changes and stops it when Wi-Fi is turned off. WPA3 needs
  `BR2_PACKAGE_WPA_SUPPLICANT_WPA3`; the default `security` is `wpa2`
  because SAE on the Pi's brcmfmac firmware is not reliable on every board.
- `ruddi-ssh.service` (Dropbear) has `ConditionPathExists=/data/ssh/enabled`.
  sysd starts or stops it when `[ssh]` changes, and restarts it when passwords
  are turned on or off. Without `/data/ssh/password` it must start Dropbear
  with `-s` (no passwords).
- Signing in with a password ([login.md](login.md)) needs from the image:
  - Dropbear built with PAM, and an `/etc/pam.d/sshd` whose only `auth` line is
    `required pam_exec.so quiet expose_authtok stdout /usr/bin/ruddi-login pam`;
    no other service in `/etc/pam.d` may let anybody in;
  - `passwd: files systemd` in `/etc/nsswitch.conf` (nss-systemd), and
    `/usr/bin/ruddi-login` in `/etc/shells`;
  - `ruddi-ssh.service` with `Wants=` and `After=ruddi-login-users.path`,
    `ExecStartPre=-/usr/bin/ruddi-login users` and the same in
    `ExecStopPost=`;
  - `agetty --login-program /usr/bin/ruddi-login --login-options "console --
    \\u"` in `getty@.service` and `serial-getty@.service`, with
    `StartLimitIntervalSec=0`.
- Host name: sysd calls `sethostname` from `system.hostname` (needs
  `CAP_SYS_ADMIN`); `/etc/hostname` in the read-only image is only the
  first value. systemd-hostnamed is not needed.
- Undo window: a change of `[network]` or the Wi-Fi passphrase must be
  confirmed (`ruddictl network confirm`, or the web UI after it reconnects)
  within `network.confirm_secs` (default 120 s). Otherwise sysd restores the
  previous settings; a reboot before confirming also restores them, in
  `ruddi-network-setup.service`.
