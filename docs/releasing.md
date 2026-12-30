# Releasing

How a finished build gets onto the update server, and how to make and keep
the keys. The tool is `ruddi-release` (`crates/release-tool`), a program for
the computers that build and sign. It is not part of the image. What devices
do with the result: `docs/updates.md`.

## Two computers

| | Build computer | Offline computer |
|---|---|---|
| has | the source, the network | the release keys, no network |
| does | `ruddi-release add`, `check`, uploads | `ruddi-release new-keys`, `sign` |

A folder on a USB stick goes back and forth. Nobody who gets into the build
computer or the server can make an update that a device installs.

The offline computer needs Linux with the packages `rauc` (1.11 or newer),
`minisign` and `openssl`. An old laptop that is never online again, or a live
system on a USB stick, is enough. `ruddi-release` is one file without
dependencies:

```
cargo build --release -p ruddi-release-tool --target x86_64-unknown-linux-musl
```

## The keys, once

On the offline computer, with a USB stick at `/media/keys`:

```
ruddi-release new-keys /media/keys/ruddi-keys
```

It asks for a passphrase (four random words are good) and makes:

| | |
|---|---|
| `public/update-keys/<year>.pub` | checks manifests; into the image |
| `public/rauc-keyring.pem` | checks bundles; into the image |
| `secret/update.key` | signs manifests and checksums (minisign) |
| `secret/rauc-signing.key.pem`, `.cert.pem` | sign bundles, valid 20 years |
| `secret/rauc-ca.key.pem` | only to make another signing certificate, valid 30 years |

The secret files are encrypted with the passphrase.

1. Copy what is in `public/` into `release-keys/` of the ruddi-os repository,
   and commit it there. From then on every release image has these keys.
2. Copy the whole folder to a second stick, and keep it in another place.
3. Write the passphrase on paper, and keep it apart from both sticks.

If both sticks or the passphrase are lost, devices cannot be updated any more
except by writing a new card.

The build still signs its bundle, with a key it makes up for itself. No device
accepts that signature; `ruddi-release sign` replaces it.

## A release

1. On the build computer, put the build into the folder with the server's
   files:

   ```
   ruddi-release add server --url https://updates.example.org \
       --summary "Faster start on the Pi 1." \
       ruddi-os-v0.1.0-*.raucb ruddi-os-v0.1.0-*.img.xz ruddi-os-v0.1.0-*.cdx.json
   ```

   `--security` marks a release that fixes a security problem and offers it on
   the `security` channel too. `--min-version 0.1.0` keeps devices off that
   are too old to go straight to it.

2. On the offline computer:

   ```
   ruddi-release sign --keys /media/keys/ruddi-keys --today 2027-01-31 server
   ```

   It asks for the date because a wrong clock would do lasting harm: a device
   never accepts a manifest that is older than the last one it saw.

3. Back on the build computer:

   ```
   ruddi-release check --public ruddi-os/release-keys server
   ```

   This runs the check of the devices. Then upload the folder: `releases/`
   first, the channels after it.

A version with a suffix (`0.2.0-rc.1`) is a test release and goes to the
`beta` channel only; a finished one goes to `stable` and `beta`. A channel
never goes back to an older version. A signed release never changes: a fix
gets a new version.

```
server/
  stable/ruddi-rpi1.json   .json.minisig      one per board and channel
  security/...
  beta/...
  releases/0.1.0/ruddi-os-v0.1.0-rpi1.raucb   what the manifests point to
  releases/0.1.0/ruddi-os-v0.1.0-rpi1.img.xz
  releases/0.1.0/SHA256SUMS   SHA256SUMS.minisig
```

## Every two months

Manifests are valid for 90 days (`--days`), so that a server under foreign
control cannot hide new releases for long. `sign` gives all of them new
dates. The big files need not be there: copy the folder without `releases/`,
sign, check, upload. When a manifest has run out, devices keep working and
report that they cannot look for updates.

## New keys

- **On schedule.** Make a second set with `new-keys`. Build one release that
  carries both (in `release-keys/`: both `.pub` files, and both
  `rauc-keyring.pem` in one file), signed with the old set. Use the new set once nearly all devices
  have that release. Devices that missed it need it first: keep it on the
  server and set `--min-version` in the releases after it.
- **A key is stolen.** One of the two alone is of no use. Do the same at once
  with a new set, and leave the old key out of the release after that.
- **Both are stolen.** The thief can make updates. Take the server down, and
  tell people to write a new card.

## Checking a download

```
minisign -V -p 2027.pub -m SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

`*.cdx.json` lists every component of an image with its version (CycloneDX).
`tools/repro-test.sh` shows that a build of the same source gives the same
programs.
