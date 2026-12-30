# ruddi-dhcpd

The DHCP server for IPv4. It is off by default, and when it is on it looks
for another DHCP server before it hands out anything: two servers on one
home network give devices wrong gateways and duplicate addresses.

It runs as the unprivileged user `ruddi-dhcp` with `CAP_NET_BIND_SERVICE`
(port 67) and `CAP_NET_RAW` (devices without an address can only be reached
with raw packets). IPv6 devices configure themselves from the router's
announcements; DHCPv6 is not part of this version.

## Turning it on

1. Give the device a fixed address (`[network.ethernet]`).
2. Turn DHCP off in the router.
3. Describe the network and enable DHCP:

```toml
[dhcp]
enabled = true

[[dhcp.scopes]]
name = "lan"
interface = "ethernet"          # "wifi", or an interface name such as "eth0.20"
subnet = "192.168.1.0/24"
range_start = "192.168.1.100"
range_end = "192.168.1.199"
router = "192.168.1.1"

[[dhcp.hosts]]
mac = "aa:bb:cc:dd:ee:ff"
name = "nas"                    # nas.home.arpa
ip = "192.168.1.10"
```

`ruddictl dhcp status` shows whether it serves, and why not. If the router
still answered, turn it off there and run `ruddictl dhcp check`.

sysd checks the settings before they are stored (addresses inside the
subnet, no address used twice, networks that do not overlap, sizes) and
writes `/run/ruddi/dhcpd.toml` only while
DHCP is on. Without that file the service does not start.

## Settings

`[dhcp]`:

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | |
| `ignore_other_servers` | `false` | Serve next to another server. Only for a range split between two servers on purpose |
| `scopes` | `[]` | One per network interface, at most 16 |
| `hosts` | `[]` | Known devices, at most 2048 |

`[[dhcp.scopes]]`:

| Key | Default | Meaning |
|---|---|---|
| `name` | `lan` | Unique, for the UI and the logs |
| `interface` | `ethernet` | `ethernet`, `wifi` or an interface name |
| `subnet` | | `192.168.1.0/24` |
| `range_start`, `range_end` | | Automatic addresses, at most 4096 |
| `exclude` | `[]` | `"192.168.1.150"` or `"192.168.1.150-192.168.1.160"` |
| `router` | | Default gateway; `0.0.0.0` sends none |
| `dns_servers` | this device | |
| `domain` | `dns.local_domain` | |
| `search` | `[]` | Further search domains |
| `ntp_servers` | this device | Left out while the device does not answer NTP with a synchronised clock (`time.serve_lan`) |
| `lease_secs` | `86400` | 120 s to a year |
| `known_clients_only` | `false` | Only devices in `dhcp.hosts` get an address |
| `rapid_commit` | `true` | Two messages instead of four, for devices that ask for it (RFC 4039) |
| `options` | `[]` | `{ code = 66, type = "text", value = "..." }`; types `text`, `ip`, `hex`, `bool`, `u8`, `u16`, `u32`. Options with their own setting are refused |

`[[dhcp.hosts]]`: `mac`, and `name`, `ip` or both. A fixed address may be
inside or outside the range; nobody else gets it.

## When it serves

Each scope goes through these states (`ruddictl dhcp status`, `state` on the
socket):

| State | Meaning |
|---|---|
| `no_interface`, `no_link`, `no_address` | The interface is missing, has no cable (or Wi-Fi), or has no address in the subnet |
| `checking` | Asks for a DHCP server three times and listens for 6 s |
| `other_server` | One answered: silent, checked again every minute |
| `active` | Serving |
| `failed` | The sockets could not be opened; tried again every 10 s |

- A new cable or a new address starts the check again, before anything is
  served.
- **The first ten minutes** the check runs again after 30 s, 2, 5 and
  10 minutes (some switches pass nothing at first, a router may still be
  starting). A server found then was there first, so this one goes silent.
- **After that** it checks every 30 minutes, and at once when a client asks
  another server for an address. A server that shows up later is reported
  (`dhcp_other_server`), but serving goes on: devices depend on it, and
  nobody can stop DHCP by plugging in a second server.
- **Out of the silence** it comes by itself after three checks in a row, one
  minute apart, without an answer (a restarting router is away for a minute
  or two), or after one when asked with `ruddictl dhcp check`.
- A device that asks for an address this server knows nothing about is told
  "no" (`DHCPNAK`) only when no other server can be involved.

## Which address a device gets

1. Its fixed address from `dhcp.hosts`.
2. The address it has or had. Ended leases are kept, so devices keep their
   address while others are free.
3. The address it asks for, if it is free and in the range.
4. A never used address, then the one unused for longest.

Devices are recognised by client identifier, or by MAC address when they
send none. Before a new address is offered, two ARP probes check in half a
second that nobody uses it; an address in use is left alone for ten
minutes, also when a device declines it. A flood of requests from invented
devices cannot fill the memory: offers are held for a minute, at most 64
probes run at a time, and only addresses of the range are stored.

Leases live in memory and in `/data/state/dhcp/leases.json`, which is
written 10 s after a new or ended lease, 15 minutes after a renewal and at
shutdown, to spare the SD card. After a power cut a device that is not in
the file keeps its address when it renews, because the server takes over
leases it could have given. A missing or broken file is only logged.

## Names in the local DNS

`ruddi-dnsd` follows the names over the status socket and answers
`<name>.<dns.local_domain>` and the reverse name. A device's name is the
one from `dhcp.hosts`, else the host name it sends (lower case, letters,
digits and `-` only). The first device to use a name keeps it; a name from
`dhcp.hosts`, this device's own host name and names in `dns.records` cannot
be taken by a device, and neither can `wpad` and `isatap`: computers look
those two up by themselves and trust the answer.

A device chooses the name it sends, so rules that restrict a device should
use its MAC address or fixed address, not its name.

## Status socket

`/run/ruddi-dhcpd/dhcpd.sock`, with the framing of the sysd socket
([sysd-protocol.md](sysd-protocol.md)): a 4-byte big-endian length, then
JSON. The daemon checks who connects: root and `ruddi-api` may do
everything, `ruddi-dns` may read, others are refused. The types are in
`ruddi_common::dhcpproto`.

```json
{"id": 1, "cmd": {"type": "status"}}
{"id": 1, "ok": {"type": "status", "version": "0.5.0", "protocol": 1, "started": 1798000000,
  "scopes": [{"name": "lan", "interface": "ethernet", "device": "eth0",
    "subnet": "192.168.1.0/24", "state": "active", "since": 1798000007,
    "server_ip": "192.168.1.2", "pool_size": 100, "pool_used": 12, "fixed_used": 3,
    "pool_full": false, "other_servers": [], "last_check": 1798000607, "ntp": true}],
  "unknown_devices": []}}
{"id": 2, "cmd": {"type": "leases"}}
{"id": 2, "ok": {"type": "leases", "leases": [{"ip": "192.168.1.100",
  "mac": "02:00:00:00:00:07", "client_id": "01020000000007", "hostname": "TV",
  "name": "tv", "scope": "lan", "fixed": false, "state": "active",
  "expires": 1798086400, "first_seen": 1797000000, "last_seen": 1798000000}]}}
{"id": 3, "cmd": {"type": "forget_lease", "ip": "192.168.1.100"}}
{"id": 3, "ok": {"type": "lease_forgotten", "found": true}}
{"id": 4, "cmd": {"type": "check_servers"}}
{"id": 4, "ok": {"type": "check_started"}}
{"id": 5, "cmd": {"type": "watch_names"}}
{"id": 5, "ok": {"type": "names", "devices": [{"ip": "192.168.1.100",
  "mac": "02:00:00:00:00:07", "name": "tv"}]}}
```

`watch_names` answers at once and again after every change, on the same
connection. `unknown_devices` lists the last 64 devices turned away by
`known_clients_only`, so that they can be added with their MAC address.
Settings are changed through sysd only.

## Diagnostics

`/run/ruddi-dhcpd/diag.json`, read by sysd:

| Id | When |
|---|---|
| `dhcp_other_server` | Silent because of another server (warning), or one showed up while serving (error) |
| `dhcp_not_serving` | A scope has had no interface, link, address or sockets for 30 s (error) |
| `dhcp_pool_full` | A device got no address because all are in use (warning) |

## Limits

- One subnet per interface, without DHCP relays: messages that came through
  a relay are ignored.
- No DHCPv6, no PXE menus (option 66 and 67 can be set as extra options).
- Every scope needs its own interface; a VLAN interface has to exist.

## Tests

`cargo test -p ruddi-dhcpd` covers the messages, leases and timing without
a network. `sudo bash tools/dhcpd-test.sh` runs the real daemon in network
namespaces of its own, cut off from the computer's network, against udhcpc,
dhclient, dhcpcd and a second DHCP server (dnsmasq), and with 60 devices at
once. `BIN_DIR=` picks other binaries, for example ARM ones under QEMU.
`ruddi-dhcpd scan --interface eth0` only looks for DHCP servers on a
network and changes nothing.
