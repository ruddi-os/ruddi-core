# System updates

How a device finds a release, installs it, and goes back when it does not
work. `ruddi-sysd` decides; RAUC writes the slots; the image's tryboot backend
and the Raspberry Pi firmware switch between them (`docs/boot-and-update.md`
in ruddi-os).

## What happens

1. **Check.** Every night at `update.time` plus a delay of up to 30 minutes
   that each device draws once, sysd starts `ruddi-update-fetch.service`. It
   downloads a small signed file, the manifest, as an unprivileged user. sysd
   checks the signature before it reads anything in it.
2. **Install.** If the manifest names a newer release and `update.mode` is
   `install`, RAUC streams the bundle into the slot that is not running. The
   hash of the bundle's own manifest must be the one in the signed file, and
   the bundle's signature must be valid as well.
3. **Trial.** sysd saves what it is about to do, then restarts with
   `systemctl reboot "--reboot-argument=0 tryboot"`. The firmware starts the
   new slot for one boot. Nothing that is permanent has changed: after a
   crash, a hang (hardware watchdog) or a power cut, the old release starts.
4. **Health check.** On the new release sysd checks every 5 seconds:
   - `/data` can be written,
   - the settings load (unless they already failed to load before),
   - the clock is not behind the saved time,
   - `ruddi-dnsd` answers a question,
   - `ruddi-dhcpd` runs, if DHCP is on,
   - `GET http://127.0.0.1/healthz` answers 200, if the image has
     `ruddi-apid`,
   - there is a network connection, if there was one before.

   After 60 seconds without a problem the release is **committed**
   (`rauc status mark-good`), and sysd reads back that it is the default now.
5. **Going back.** If the checks do not pass within 12 minutes of the start,
   sysd marks the slot bad and restarts into the old release. It writes down
   why, raises `update_rolled_back`, and does not install that release again
   by itself. The image has a second guard for the case that sysd itself does
   not run: `ruddi-trial-guard.timer` restarts after 20 minutes.

A release that never got as far as the check (it hung or the power went) gets
one more try the next night. After the second time it counts as failed.

An update restarts the device, so it only happens at night: the run may start
until 3 hours after `update.time`. A device that is off at night looks for
releases 15 minutes after its start when the last check is a day old. It only
shows them. `ruddictl update install --yes` or the web interface installs at
any time, also a release that failed before.

## Settings

```toml
[update]
mode = "install"     # install | check | off
channel = "stable"   # stable | security | beta
time = "04:30"       # local time
url = ""             # https://...; empty: the server built into the image
```

| `mode` | In words | At night |
|---|---|---|
| `install` | automatic (default) | installs a new release and restarts into it |
| `check` | manual | looks for a new release and shows it (`update_available`); the owner installs it |
| `off` | off | nothing; installing by hand still works |

Change it on the Updates page of the web interface, with
`PATCH /api/v1/updates`, or with `ruddictl update mode automatic|manual|off`.
It counts at once: a nightly run that is downloading a release when updates
become manual does not restart the device.

There are no online updates (`configured` is false in the status) while the
image has no server address and none is set here, or no key in
`/usr/lib/ruddi/update-keys/`. Bundle files work without either.

## Commands

```
ruddictl update status                 # both slots, newest release, history
ruddictl update check
ruddictl update install --yes          # newest release
ruddictl update install FILE --yes     # a bundle on the device, in /data or /run
ruddictl update install FILE --allow-downgrade --yes
ruddictl update go-back --yes          # the release in the other slot
ruddictl update mode manual            # automatic | manual | off
ruddictl update dismiss                # hide the notice about a failed update
```

Only root on the device can install a file or an older release; the web
interface cannot. Going back is a trial like any other. The release that was
left is then skipped at night (`failed_before` in the status), until a person
installs it again. Going back is refused while an installed release waits for
its start, because that release has replaced the previous one.

## Update server

Any web server with static files over HTTPS. It is not trusted: it can
withhold updates, not forge them.

```
<url>/<channel>/<compatible>.json
<url>/<channel>/<compatible>.json.minisig
```

`<compatible>` is RAUC's name for the build, for example `ruddi-rpi1`.

```json
{
  "format": 1,
  "compatible": "ruddi-rpi1",
  "channel": "stable",
  "created": 1800000000,
  "expires": 1807776000,
  "release": {
    "version": "0.6.0",
    "build": "20270115120000",
    "bundle": "https://updates.example.org/bundles/ruddi-os-rpi1-0.6.0.raucb",
    "manifest_hash": "34741d3963f6ac5ae2ecac1ad1eccf39fac0a0d66ddde8452c7ba4160e4eb2a3",
    "size": 54000000,
    "security": true,
    "summary": "Fixes a security problem in the DNS engine.",
    "notes": "https://updates.example.org/notes/0.6.0",
    "min_version": "0.5.0"
  }
}
```

| Field | Meaning |
|---|---|
| `format` | 1. Other formats are refused. Unknown fields are ignored. |
| `compatible`, `channel` | must be the device's own, so one file cannot be passed off as another |
| `created` | when it was signed. A device never accepts an older file than the last one it saw on the channel, and none that is more than a day ahead of its own clock. |
| `expires` | not used after this time, so that an old file cannot hide newer releases for ever. Sign again before then. |
| `release` | `null` while the channel has none |
| `version`, `build` | semantic version, and the bundle's `build`. Newer version first, then newer build. |
| `bundle` | `https://` address. RAUC reads it with range requests, so the server must support them. |
| `manifest_hash` | `rauc info --output-format=json FILE` shows it as `hash` |
| `size`, `security`, `summary`, `notes` | shown to people, optional |
| `min_version` | optional: a device on an older release does not install this one and says which release it needs first (install that one from a file) |

The file is at most 64 KiB, signed with
[minisign](https://jedisct1.github.io/minisign/). `ruddi-release` writes and
signs these files and checks them as a device does: `docs/releasing.md`.

The `.pub` files go into the image (`/usr/lib/ruddi/update-keys/`). Any of
them is accepted, so a new key ships in a release before the old one stops
being used. The bundle has its own signature (RAUC, X.509). Somebody who
holds only one of the two keys cannot get a system onto a device.

## Files

| Path | |
|---|---|
| `/data/state/update.json` | what is pending, blocked releases, the last manifest, the last 20 updates. Damaged or missing: a new one is started; the slots tell the rest. |
| `/run/ruddi/update-fetch.conf` | addresses for the download unit |
| `/run/ruddi-update/` | its result (`manifest.json`, `manifest.minisig`, `error`); read as untrusted files |
| `/run/ruddi/tryboot-pending` | written by the image's backend: a slot is armed for a trial |

## Limits

- Problems are shown in the diagnostics, by the status LED and in the web
  interface. There is no message to a phone, mail address or webhook yet.
- Settings written by a newer release must still load after going back. The
  config keeps unknown keys, and `config.toml.prev` stays as a fallback.

## Tests

`crates/sysd/tests/update.rs` runs every path against stand-ins, on every
`cargo test`. `tools/update-test.sh path/to/ruddi-os` does the same with the
real RAUC, the real backend and bundle hook, and a disk image (needs root and
loop devices).
