# API daemon (`ruddi-apid`)

The web address of the device: REST API v1, sign-in, and the files of the web
UI, all over HTTPS. Plan section 5.5. The code is in `crates/apid`.

The API itself is described in [`openapi/openapi.json`](../openapi/openapi.json)
(OpenAPI 3.1). It is generated from the Rust types; a test fails when the
file is not current. After a change of the API:

```sh
cargo run -p ruddi-apid --example openapi     # writes openapi/openapi.json
```

## Who does what

- **apid has no privilege.** It runs as `ruddi-api`, gets its sockets from
  systemd and may write only `/data/api` and `/run/ruddi-apid`.
- **`ruddi-sysd` changes the device.** Every settings change is one
  `apply_config` with the generation it was based on. apid edits the TOML text
  in place, so comments and keys it does not know stay. If somebody else was
  faster, it reads again and repeats the change (4 times at most).
- **`ruddi-dnsd` answers about DNS**: status, pause, explain, lookup, and the
  queries that are not on the card yet.
- **`ruddi-dhcpd` answers about DHCP** while it is on: the state of each
  network, leases, devices it turned away. It is off by default; then its
  socket does not exist, `GET /dhcp` says `running: false`, and the settings
  can be changed all the same.
- **The query history is only read** ([history.md](history.md)).
- With one of the others down, the pages that need it answer 503 with a
  sentence that says which one; the rest works.

## Listening

| Port | What |
|---|---|
| 443 | HTTPS (TLS 1.3 and 1.2, HTTP/2 and HTTP/1.1): `/api/v1/…`, everything else is the web UI |
| 80 | redirects to HTTPS; `GET /healthz` from the device itself answers 200 `ok` for the update health check |

The device makes its own certificate at the first start, for its host name
and addresses. It stays the same from then on, because browsers remember the
one their owner accepted. There is no `Strict-Transport-Security`: browsers
would then not open a page with a certificate of its own at all.

Limits: 128 connections in all and 24 per address, 64 KiB per request body,
10 s for a handshake, 30 s for a request. Ports other than these are never
opened, and apid makes no connection to the outside.

The web UI comes from `/usr/share/ruddi/ui`. Unknown addresses without a file
ending get `index.html`, so a deep link works after a reload. Files in
`assets/` have a hash in their name and may be cached for good; the rest is
checked with an `ETag`. `.br` and `.gz` files next to a file are used when the
browser takes them.

## Accounts and sign-in

`/data/api/accounts.json` (0600) has the users, their second factors and the
API tokens. It is written with a rename and `fsync`, and the one before stays
as `accounts.json.prev`: a damaged file falls back to it and raises
`accounts_damaged`.

- **Passwords**: Argon2id, 19 MiB, 2 passes. One hash at a time on a
  low-priority thread, 4 waiting; more get 503. A name that does not exist
  takes as long as a wrong password.
- **Two-factor** (TOTP, RFC 6238): 6 digits, 30 s, one step of drift. A code
  works once. 10 recovery codes with 80 bits each, stored as hashes.
- **Sign-in in two steps**: `POST /auth/login` answers 200 with a session, or
  202 with a `challenge` for `POST /auth/login/totp`. A challenge lasts
  5 minutes and 5 wrong codes. While the clock is not set, a wrong code
  answers 401 with type `/problems/clock-unsynced`.
- **Guessing**: 5 tries per address, then 30 s, doubling up to 15 min, with
  429 and `Retry-After`. After 50 failures in an hour on one name, only
  addresses that signed in with it before are let in, so a bad device on the
  network cannot lock the owner out.
- **Sessions** are only in RAM: a restart signs everybody out. They end after
  2 hours without a request and after 12 hours at the latest. A change of a
  password, a role or the second factor ends the others at once.
- **Cookie**: `__Host-ruddi_session`, `HttpOnly`, `Secure`,
  `SameSite=Strict`. Every change also needs the `X-CSRF-Token` header with
  the value from the sign-in answer or from `GET /auth/session`.
- **API tokens** (`Authorization: Bearer ruddi_…`) have a scope: `read`,
  `blocking` (read, pause and resume; for home automation) or `admin`, and an
  end date or none. Only a hash is stored. They cannot touch accounts or
  tokens: that takes a browser session. A token never may more than its
  owner.

### Roles

| Role | May |
|---|---|
| `admin` | everything |
| `read_only` | see everything but users and tokens, change only their own password and second factor |

### The first admin

1. The owner types the setup code from the screen or the card in the UI
   (`POST /setup/claim`); sysd checks it. Or
2. sysd leaves `/data/api/provision.json` from the owner's `provision.toml`:
   `{"format":1,"username":"…","password_hash":"$argon2id$…"}`. apid makes the
   account at its next start and deletes the file.

Either way it then tells sysd `setup_done`, again at every start until sysd
has heard it. Until there is an admin, everything but `/setup` answers 401.

### Locked out

As root on the device:

```sh
ruddictl accounts
ruddictl set-password anna     # prints a new random password
ruddictl disable-2fa anna
```

These run `ruddi-apid account list`, `set-password` (which can also read a
password, with `--stdin`) and `disable-2fa`.

A running apid notices the change at the next request.

## Answers

- JSON with camelCase keys, times in RFC 3339 (UTC).
- Errors are RFC 9457 `application/problem+json`. Validation errors have
  `errors: [{pointer, detail}]`, where `pointer` is the field in the request.
- Long lists are pages: `nextCursor` is the `cursor` of the next request, or
  null at the end. A search in the query log stops after 1.5 s and says where
  to go on, so a page may be short, or even empty, with a `nextCursor`.

## DHCP

`/dhcp` has the switch, the networks (`scopes`) and what the server does with
each of them now; `/dhcp/hosts` the devices with a fixed address or a name;
`/dhcp/leases` the addresses in use. What the settings mean is in
[dhcpd.md](dhcpd.md).

- Turning DHCP on needs a network first, and a fixed address of this device
  in every network it serves (409 otherwise): an address from the router is
  gone once the router's DHCP is off. `deviceAddressFixed` says which network
  lacks it. Neither may it be taken away while DHCP is on.
- It takes about 10 s until the state is `active`: the server looks for
  another one before it serves. `other_server` means that the router still
  answers.
- A network cannot be moved or removed while a device has a fixed address in
  it (409 with the names), nor can the last one while DHCP is on.
- The id of a device in `/dhcp/hosts` changes with its MAC address or its
  address, like the ids of local records.

## Upstreams, answers and history

- `/upstreams` has the DNS servers this device asks with their health, and
  ready sets of public ones. `POST /upstreams/test` asks one server once,
  saved or not, through dnsd. Only admins may name a server that is not in
  the settings, here and in `/tools/lookup`, and only one such question runs
  at a time.
- `/dns/settings` has the rest of `[dns]`: what a blocked name gets, the
  protections, the cache, and who may ask. `specialDomains` shows what is in
  force, whatever way the config says it.
- `/privacy` is `[dns.history]`. `inUse` has the numbers behind the automatic
  values, which depend on the board.

## Time, device and SSH

- `/time` has the zone, the servers and, for each of them, whether it answers
  and how far off the clock is. sysd asks `ntpd-rs` for that. After a change
  the time daemon starts again, and `sources` is null for a moment. The zones
  to choose from are the files in `/usr/share/zoneinfo`.
- `/time/set` is for a device without internet: 409 while the clock follows
  the servers.
- `/system/settings` has the name, the light, the button and the profile.
  Restart and shutdown answer 202 and happen a moment later.
- `/system/factory-reset`, a new SSH key, and turning on SSH or its passwords
  need a browser session of an admin **and** the password again. A wrong one counts like a
  failed sign-in. An API token can do none of these. The journal has who did
  it, and the fingerprint of the key.
- `/ssh`: `enabled` is whether SSH is on, `passwordLogin` whether
  administrators may sign in with their name and password
  ([login.md](login.md)). Without either a key or `passwordLogin` SSH cannot
  be on (409). Deleting the last key turns it off unless passwords are on, and
  turning it off turns the passwords off too, so that the next `enabled` does
  not bring them back unseen.

## Backup and restore

- `GET /backup` is `config.toml` with a `[backup]` table: when, which device,
  which release. An API token of an admin can fetch it, so a script can save
  it every night. Not in it: accounts, tokens, the Wi-Fi password, the
  certificate, the history.
- `/backup/check` reads such a file, or any `config.toml`, and says for each
  part what it would change. It changes nothing.
- `/backup/restore` replaces whole parts of the settings: `dns` (with lists,
  rules, groups, devices, local names and privacy), `dhcp`, `network`,
  `system` (name, light, button, time), `updates` and `ssh`. A table that the
  file does not have stays as it is on the device. It needs a browser session
  and the password again, since it can turn SSH on; keys that it adds are in
  the journal with their fingerprint.
- Restored network settings are on trial like any change of them. A DHCP
  server that this restore would start stays off until they are confirmed
  (`dhcpLeftOff`).
- Settings that a file does not mention get their default. A file with a newer
  `schema` than this release knows is refused.

## File for support, and known lists

- `/diagnostics/bundle` is what `sysd` collects, as a text file for an admin.
  It is the only request with a limit of two and a half minutes instead of 30
  seconds, and only one runs at a time (409). The settings in it leave out
  names, keys, passwords, rules and addresses of devices. Upstreams stay,
  but the path of a DoH address is replaced unless it is `/dns-query`,
  because some providers put an id of the account there.
- `/lists/catalog` has the lists of `data/lists.toml`; `recommended` depends on
  the profile of the board. They are added with `POST /lists` like any other.
- `tooLarge` in `/lists` says that the lists together do not fit in the memory
  of the device, and that the ones from before are still in use.

## Query log

- `/queries` pages by id, newest first. `from` and `to` are times, `list` is
  the id of a list that blocked the query or let it through. Hours without a
  match are skipped with the hourly tables.
- `/queries/live` sends new queries as server-sent events, looked up once a
  second in what dnsd has in RAM. What was written to the card in between is
  read from there, so nothing is left out and nothing comes twice. A stream
  ends after ten minutes or with the session, and the browser goes on by
  itself after the last id. Eight can be open at a time (429). It does not keep
  a session alive.

## Devices

`GET /clients` is one list of the devices of the last 30 days, put together
from three places. If one of them does not answer, the others still count.

- the query history: who asked, and what `dnsd` noted about the network
  ([history.md](history.md));
- the leases of the DHCP server, while it is on;
- the kernel's neighbour table, read over netlink at each request, so a new
  device is there at once.

Addresses with the same MAC address are one device. The host name comes from
a local record, else from DHCP, as `dnsd` does it for groups. The maker comes
from `/usr/share/ruddi/oui.bin`. A MAC address that the device made up
(phones do) has none: `randomMac` tells that.

## Network settings

`GET /network` has the settings of the wired port and of Wi-Fi, and in
`status` what each interface has now: its addresses, the router, whether the
cable is in. `status.addresses` has the form that a fixed address takes, so
"keep the current address" is one click.

A wrong address would lock the owner out. So every change is tried first:

1. `PATCH /network/ethernet` or `/network/wifi` answers with
   `pending.remainingSeconds`. The device uses the new settings one to two
   seconds later.
2. The owner opens the device at its new address and signs in there: for a
   browser it is another site, with a sign-in and a certificate warning of
   its own. If the address stays the same, the page just goes on.
3. `POST /network/confirm` keeps the settings. It answers 409 while they are
   not in use yet, with `Retry-After`, and over a connection to an address
   that they do not have: only a request through the new settings proves that
   they work.
4. Without it, the settings from before come back after
   `network.confirm_secs` (120 s), or at the next start.

- The Wi-Fi passphrase goes to sysd and is never shown. Left out, the stored
  one stays, but only for the network it was given for.
- Pick a fixed address outside the range that the router's DHCP gives away,
  or reserve it there. Otherwise another device can get the same one.
- `confirm_secs` can only be changed in the config file.

## Health

`/run/ruddi-apid/diag.json`, read by sysd: `accounts_damaged` and
`web_ui_missing`. `Type=notify` with a 60 s watchdog.

## Memory and speed

Idle, about 3 MB plus the program's own pages (8.5 MB file on a Pi 1). A
sign-in takes 19 MB more for the length of one password hash, about a
second on a Pi 1 (estimate, not measured on a board). `MemoryMax=96M`.
A request that comes during a restart or after a crash waits for the new
process, because systemd keeps the sockets.

## Work on the web UI

```sh
cargo run -p ruddi-apid --example dev_device -- ../ruddi-webui/dist
```

starts the real API on <https://127.0.0.1:8443> with a week of made-up
history and stand-ins for the other daemons. Setup code: `7KQ4-M2XP-9HDA`.

## Tests

`cargo test -p ruddi-apid`: unit tests, and whole-daemon tests over real TLS
with stand-in daemons. Every JSON answer in them is checked against
`openapi/openapi.json`. The fuzz target `api_filter` covers the query log's
filter.
