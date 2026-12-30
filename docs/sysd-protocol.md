# ruddi-sysd socket protocol (version 1)

Socket: `/run/ruddi/sysd.sock` (stream). Each message is a 4-byte big-endian
length followed by that many bytes of UTF-8 JSON. Requests larger than 1 MiB
are refused. A connection may carry several requests; it is closed after 30 s
of inactivity or after a malformed request. At most 8 clients at a time; extra
clients get a `busy` error.

The Rust types in `crates/common/src/proto.rs` are the source of truth; this
page shows the wire format.

## Request

```json
{"id": 7, "cmd": {"type": "apply_config", "text": "...", "base_generation": 3}}
```

Unknown command types and unknown fields are refused (`bad_request`).

| `type` | Fields | Role | Reply `type` |
|---|---|---|---|
| `ping` | | any | `pong` (`protocol`, `version`) |
| `status` | | any | `status` (version, model, profile, boot slot, uptime, clock, config generation, memory, `/data` space, number of active diagnostics, `network_pending`) |
| `diagnostics` | | any | `diagnostics` (`active` list, latest `readings`) |
| `get_config` | | any | `config` (`text`, `generation`, `source`, `problems`) |
| `check_config` | `text` | any | `config_check` (`ok`, `problems`) |
| `apply_config` | `text`, optional `base_generation`, optional `wifi_passphrase` | admin | `config_applied` (`generation`, `confirm_within_secs` when the network changed) |
| `confirm_network` | | admin | `network_confirmed` (`was_pending`) |
| `save_time` | | admin | `time_saved` (`unix`) |
| `time_status` | | any | `time_status` (`clock`; `ntp` with `stratum`, `serving` and `sources`, or null when the time daemon does not answer) |
| `set_time` | `unix_ms` | admin | `accepted`; `conflict` while the clock follows the time servers, `invalid` before the build time or far in the future |
| `reboot` | | admin | `accepted`, then a clean reboot |
| `power_off` | | admin | `accepted`, then a clean shutdown |
| `refresh_lists` | | admin | `accepted`; the block lists are downloaded now |
| `setup_status` | | any | `setup_status` (`code_required`) |
| `check_setup_code` | `code` | admin | `setup_code` (`valid`), or the error `rate_limited` |
| `setup_done` | | admin | `setup_done` (`was_pending`) |
| `update_status` | | any | `update_status`, see below |
| `update_check` | | admin | `accepted`; the result shows in `update_status` |
| `update_install` | optional `bundle`, optional `allow_downgrade` (both root only) | admin | `accepted`; restarts the device when the install worked |
| `update_go_back` | | admin | `accepted`; restarts into the other slot on trial |
| `update_dismiss` | | admin | `accepted`; the notice about the last failed update is hidden |
| `factory_reset` | optional `keep_network` | admin | `accepted`, then a reboot that erases every setting, or all but the network settings that were confirmed last |
| `diagnostics_bundle` | | admin | `diagnostics_bundle` (`text`, up to 600 KiB; allow two minutes) |

Roles come from the peer's uid (`SO_PEERCRED`): root and the `ruddi-api` user
are admin; any other peer that can open the socket is read-only. A few things
are for root alone: installing a bundle file or an older release.

## Reply

```json
{"id": 7, "ok": {"type": "config_applied", "generation": 4}}
{"id": 7, "error": {"code": "invalid", "message": "the config has errors",
                    "problems": [{"path": "system.hostname", "message": "..."}]}}
```

Error codes: `bad_request`, `forbidden`, `invalid`, `conflict` (the config
changed since `base_generation`: reload and retry; an update is running
already; or new network settings are not in use yet), `busy`, `rate_limited` (with `retry_after_secs`), `internal`.
Replies to malformed requests and `busy` carry `id` 0.

## Config generations

`apply_config` validates the whole text, sets `generation` to the stored
generation plus one, keeps the previous file as `config.toml.prev` and
replaces `config.toml` atomically. Comments and unknown keys are kept. At
boot sysd loads `config.toml`, then `config.toml.prev`, then built-in
defaults, and raises the `config_fallback` diagnostic when it had to fall back.

## Network changes

The Wi-Fi passphrase never goes into `config.toml` (which `get_config`
returns to any client). It is sent once, in `wifi_passphrase` of
`apply_config`, and stored in `/data/secrets/wifi.psk`. Omit the field to
keep the stored passphrase. sysd checks it against
`network.wifi.security`: 8 to 63 printable ASCII characters, or 64 hex
digits for `wpa2` only. Problems use the paths `wifi_passphrase` or
`network.wifi.security`. Debug logs never show it.

When `apply_config` changes the `[network]` table or the passphrase, the
reply carries `confirm_within_secs`. The client must then send
`confirm_network` within that time, normally from a new connection over
the new network settings. Otherwise sysd puts the previous `[network]`
table and passphrase back as a new generation, and raises
`network_reverted` for 24 hours. A reboot before confirming has the same
effect. Further changes inside the window keep the first saved state, so
the undo always returns to the last confirmed settings. `status` shows the
remaining time in `network_pending.remaining_secs`.

The new settings are used one to two seconds after the reply, so that it
still gets through a connection that they cut. Until then
`confirm_network` answers `conflict`.

```json
{"id": 8, "cmd": {"type": "apply_config", "text": "...", "base_generation": 4,
                  "wifi_passphrase": "correct horse battery"}}
{"id": 8, "ok": {"type": "config_applied", "generation": 5, "confirm_within_secs": 120}}
{"id": 9, "cmd": {"type": "confirm_network"}}
{"id": 9, "ok": {"type": "network_confirmed", "was_pending": true}}
```

Changes to `[ssh]` take effect at once and need no confirmation: the
local console and the web UI stay available if a key is wrong.

## First setup

A new device has no administrator. `setup_status.code_required` is true until
one exists; then whoever creates the first account must send the setup code
that the device shows on its console and in `setup-code.txt` on the card
([provisioning.md](provisioning.md)).

1. `check_setup_code` compares a code. Upper and lower case, spaces and
   hyphens do not matter. A right code stays right until `setup_done`, so a
   failed account creation can be tried again. After 5 wrong codes every code
   is refused with `rate_limited` for 60 seconds; the pause doubles up to 900
   seconds.
2. The client creates the account.
3. `setup_done` removes the code everywhere. It can be sent again at any time
   (`was_pending` is false then), so `ruddi-apid` sends it at every start when
   an administrator exists.

`provision.toml` can bring the administrator. sysd then writes
`/data/api/provision.json` (0600, owner `ruddi-api`), and `code_required` is
false while that file exists:

```json
{"format": 1, "username": "admin", "password_hash": "$argon2id$v=19$m=19456,t=2,p=1$..."}
```

The name matches `^[a-z][a-z0-9._-]{0,31}$`. `ruddi-apid` creates the account,
sends `setup_done`, and removes the file. The hash comes from
`ruddi_common::password` (feature `password`), which `ruddi-apid` uses too.

## Updates

How updates work is in [updates.md](updates.md). `update_check`,
`update_install` and `update_go_back` only start the work. Poll
`update_status` to follow it; the types are in
`crates/common/src/sysreq.rs`:

```json
{"id": 7, "ok": {"type": "update_status",
  "phase": "installing",
  "percent": 43,
  "message": "Installing release 0.6.0.",
  "mode": "install",
  "channel": "stable",
  "configured": true,
  "current": {"slot": "A", "version": "0.5.0", "build": "20270101120000", "bootable": true},
  "other": {"slot": "B", "version": "0.4.0", "build": null, "bootable": true},
  "available": {"version": "0.6.0", "build": "20270115120000", "security": true,
                "summary": "Fixes a security problem in the DNS engine.",
                "notes_url": "https://updates.example.org/notes/0.6.0",
                "size_bytes": 54000000, "failed_before": false},
  "last_check": {"at": 1800000000, "ok": true, "message": "ok"},
  "next_check_at": 1800070000,
  "history": [
    {"at": 1799000000, "version": "0.5.0", "from_version": "0.4.0", "outcome": "committed"},
    {"at": 1798000000, "version": "0.4.5", "from_version": "0.4.0",
     "outcome": "rolled_back", "reason": "the DNS server does not answer"}]}}
```

- `phase`: `idle`, `checking`, `installing`, `ready` (installed, waits for its
  start), `rebooting`, `verifying` (running on trial). A job can be started in
  `idle` and `ready`; otherwise the answer is `conflict`.
- `message`: one sentence about the phase, or why the last job did nothing.
- `configured`: false without an update server or key. Files still work.
- `other`: null on a system without slots. Its `version` is null when the
  slot still holds what was on the card image. `bootable` false: it cannot be
  started, for example after an interrupted install.
- `available`: null when nothing newer is known. `failed_before`: it was tried
  and did not work, or a person went back from it; the nightly run skips it.
- `outcome`: `committed`, `rolled_back`, or `failed` (never started). Newest
  first, at most 20.

The settings are the `[update]` table of the config; change them with
`apply_config`.

## Diagnostics

Each diagnostic has a stable `id`, a `severity` (`info`, `warning`, `error`),
`since` (Unix time) and one sentence for people in `message`. New ids can
appear; show the message of the ones you do not know.

| `id` | |
|---|---|
| `config_fallback` | the config could not be loaded; an older one or the defaults are used |
| `data_unavailable` | `/data` is missing or read-only: nothing can be saved |
| `data_recreated` | `/data` was damaged and made again |
| `clock_not_synced` | no time from NTP since the start |
| `under_voltage`, `throttled`, `high_temperature` | power supply and heat |
| `data_space_low`, `storage_errors` | the card |
| `swap_high`, `memory_pressure`, `high_load` | the board is too busy |
| `network_reverted` | an unconfirmed network change was undone |
| `update_available`, `update_failed`, `update_rolled_back` | see [updates.md](updates.md) |
| `service_down` | a RuDDI service does not run |
| `rdnss_bypass` | a router announces other DNS servers over IPv6 |
| `upstream_unreachable`, `clients_rate_limited`, `list_update_failed`, `lists_too_large`, `lists_damaged`, `history_not_stored`, `history_was_damaged` | reported by `ruddi-dnsd` |
| `dhcp_other_server`, `dhcp_not_serving`, `dhcp_pool_full` | reported by `ruddi-dhcpd` |

Conditions must hold for `diagnostics.hold_secs` (default 300 s) before they
are raised or cleared, except: config fallback, clock, under-voltage and
throttling (kept for an hour after the last time), storage errors (kept until
reboot), network reverted (at once, for 24 hours), a service that is down (90
seconds), updates (at once), and what other daemons report (at once).

A daemon reports its own problems by writing the same objects as a JSON array
to `/run/ruddi-<daemon>/diag.json` (at most 16 KiB, replaced atomically, only
on change; an empty array clears them). sysd takes only the ids that belong to
that daemon.
