# What each daemon may do

A daemon that reads packets from the network can have a bug, and then
somebody else decides what it does. This page is about how little that
gives them. There are four walls, and each holds without the others:

1. **Its own user** and file permissions.
2. **The unit file** (`dist/systemd/`): a read-only system, no other
   daemon's data, no capabilities it does not need, a list of allowed system
   calls (seccomp, needs `libseccomp` in systemd).
3. **Landlock**, set by the daemon itself (`crates/sandbox`). It also holds
   when a unit file has a mistake or a tool starts the daemon by hand.
4. **The firewall** of the image (`ruddi-os`, `firewall.nft`), which knows
   the users of the daemons.

## Landlock

Each daemon opens its listening sockets, reads its config and then gives up
everything else, before its first thread starts. Relative to the paths on
its command line; the table shows the defaults.

| Program | Reads | Writes | TCP | Runs programs |
|---|---|---|---|---|
| `ruddi-dnsd` | `/run/ruddi`, `/data/lists`, the CA file, `/proc`, `/etc/passwd` | `/data/history`, `/data/state/dnsd`, `/run/ruddi-dnsd` | connects, to any port | no |
| `ruddi-apid` | `/usr/share`, `/etc/os-release`, `/data/history`, `/proc`, `/sys/class/net`, `/sys/devices`, `/etc/passwd` | `/data/api`, `/run/ruddi-apid` | none | no |
| `ruddi-dhcpd` | `/run/ruddi`, `/proc`, `/sys/class/net`, `/sys/devices`, `/etc/passwd` | `/data/state/dhcp`, `/run/ruddi-dhcpd` | none | no |
| `ruddi-listc update` | `/run/ruddi`, `/etc`, `/usr`, `/proc` | `/data/lists` | connects, to any port | from `/usr` (`curl`) |
| `ruddi-sysd watch-ra` | `/proc` | `/run/ruddi-ra-watch` | none | no |

None of them can open a new TCP listener, connect to an abstract socket or
send a signal to a process outside its sandbox. `ruddi-dnsd` also gives up
`CAP_NET_BIND_SERVICE` once port 53 is open.

`/dev/urandom` is there for SQLite. Unix sockets with a path are not covered
by this kernel's Landlock: file permissions decide who reaches the control
sockets, and the daemons check the user on the other side.

The image has kernel 6.12, which knows all of these rules. An older kernel
enforces what it knows, one without Landlock nothing; the daemon says so in
its log (`not sandboxed`) and runs.

None of them can reach the system bus (`/run/dbus` is hidden by the unit
files), so none can ask RAUC or systemd for anything. What needs root goes
through `ruddi-sysd`, which checks it.

`ruddi-sysd serve` has no Landlock rules. It runs as root to do the
privileged part for the others: it starts file system tools, writes to the
boot partition and gives the console to the login program, and Landlock rules
are inherited by everything it starts. What protects it is that it does
not talk to the network at all and accepts only typed commands
([sysd-protocol.md](sysd-protocol.md)).

## Changing a daemon

A new file, directory or connection needs a line in the `limit` function of
that daemon's `main.rs`, and usually one in its unit file.

- Rules belong to the file that a path names at the start. For a file that
  is replaced by a rename (all of ours are), allow the directory:
  `read_replaced`, `write_beside`.
- A path that does not exist at the start is left out, also if it appears
  later.
- `bash tools/sandbox-test.sh` runs all of them under `strace` and fails if
  the sandbox refused anything. `VERBOSE=1` shows what they open.
