# ruddi-core

The on-device Rust code of **RuDDI OS**, a read-only, A/B-updated DNS and DHCP
appliance image for every Raspberry Pi from Pi 1 to Pi 5. This repository
builds static binaries; the image itself is built by `ruddi-os`.

License: AGPL-3.0-or-later (see `LICENSE`).

## What is here

| Crate | Binary | Status |
|---|---|---|
| `crates/common` | | Config schema and store, `sysd` protocol, IPC framing, power-cut-safe writes, clock helpers, SSH key checks, password hashing |
| `crates/sys` | | The only crate allowed `unsafe`: socket activation, read-only mmap, `adjtimex`, replying from the address a UDP query arrived on, packet sockets, GPIO button, ICMPv6 filter; plus `sd_notify` |
| `crates/sysd` | `ruddi-sysd` | M2: command socket with roles, config apply, clock restore/save, diagnostics, watchdog, host name, Ethernet/Wi-Fi/SSH settings with a confirm-or-undo window; system updates with trial start, health check and going back ([docs/updates.md](docs/updates.md)); first setup, factory reset, repair of the data partition, status LED ([docs/provisioning.md](docs/provisioning.md)) |
| `crates/ctl` | `ruddictl` | Local recovery CLI: `status`, `diag`, `config`, `network confirm`, `dns` (pause, explain, lookup), `dhcp` (status, leases), `update`, `setup`, `set-password`, `factory-reset`, `reboot` |
| `crates/listc` | `ruddi-listc` | Blocklist parser, compiler and matcher (spike S4 tool); `update` downloads the subscribed lists and keeps the last good copy |
| `crates/dnsd` | `ruddi-dnsd` | M3: filtering, caching DNS forwarder with a local zone, groups and per-client rules, pause, conditional forwarders, special-use names, CNAME inspection, rebinding protection, serve-stale, cache snapshot, EDE; UDP and TCP; upstreams over DNS over TLS, DNS over HTTPS (HTTP/2) or plain DNS, fastest first; control socket ([docs/dnsd.md](docs/dnsd.md)) |
| `crates/dhcpd` | `ruddi-dhcpd` | M4: DHCPv4 server, off by default: silent while another DHCP server answers, fixed addresses, known devices only, Rapid Commit, ARP probe, leases in RAM with rare writes, device names for dnsd ([docs/dhcpd.md](docs/dhcpd.md)) |
| `crates/history` | | Query history: RAM ring, SQLite store and read-only reader, for dnsd and `ruddi-apid` ([docs/history.md](docs/history.md)) |
| `crates/apid` | `ruddi-apid` | M5: REST API v1 and the web UI over HTTPS, sign-in with two-factor codes, roles, API tokens, first-boot setup; the API description in [`openapi/`](openapi/openapi.json) is made from the code ([docs/apid.md](docs/apid.md)) |
| `data/` | | Default list catalog `lists.toml` (metadata only, see [docs/blocklists.md](docs/blocklists.md)) |
| `crates/login` | `ruddi-login` | Administrators sign in on the device's own screen and over SSH with the accounts of the web interface ([docs/login.md](docs/login.md)) |
| `crates/sandbox` | | Landlock rules and dropping capabilities, used by every daemon that talks to the network ([docs/sandbox.md](docs/sandbox.md)) |
| `crates/release-tool` | `ruddi-release` | Not on the device: makes the release keys, signs bundles and update manifests, checks them as a device does, lists components ([docs/releasing.md](docs/releasing.md)) |
| `fuzz/` | | `cargo-fuzz` targets for everything that comes from outside or back from the card ([docs/building.md](docs/building.md)) |

HTTPS list downloads without
`curl` can now use the same TLS stack as `ruddi-dnsd` (rustls with
aws-lc-rs).

## Build and test

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.100.1); `rustup`
installs it and the three Pi targets on first use.

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check                       # needs: cargo install cargo-deny
cargo run -p ruddi-common --features schema --example config_schema
                                       # writes schemas/config.schema.json
sh tools/cross-test.sh                  # tests under QEMU on Pi 1, Pi 2, Pi 3 CPUs
sh tools/system-test.sh                 # all daemons together in a container (Docker)
sudo bash tools/dhcpd-test.sh           # DHCP with real clients, in network namespaces
sh tools/package.sh rpi3-5             # dist/out/ruddi-core-<ver>-rpi3-5.tar.gz + .sha256
```

| Image build | Rust target | Boards |
|---|---|---|
| `rpi1` | `arm-unknown-linux-musleabihf` | Pi 1, Zero, Zero W, CM1 |
| `rpi2` | `armv7-unknown-linux-musleabihf` | Pi 2 B |
| `rpi3-5` | `aarch64-unknown-linux-musl` | Pi 3, Zero 2 W, Pi 4/400, Pi 5/500, CM3-5 |

Binaries are fully static (musl, linked with `rust-lld`, no cross C
compiler needed) and about 1-2 MB each. Release tarballs are reproducible:
`tools/package.sh` uses `SOURCE_DATE_EPOCH` (default: last commit time), and
`tools/repro-test.sh` builds twice and compares.

## Try it on a PC

```sh
cargo build
d=$(mktemp -d)
# --no-system-changes: log host name, networkctl and systemctl calls instead
# of running them; --networkd-dir keeps the .network files out of /run.
target/debug/ruddi-sysd --data-dir "$d/data" --socket "$d/sysd.sock" \
    --networkd-dir "$d/network" --no-system-changes serve --reboot-command "" &
target/debug/ruddictl --socket "$d/sysd.sock" status
target/debug/ruddictl --socket "$d/sysd.sock" config show > "$d/c.toml"
target/debug/ruddictl --socket "$d/sysd.sock" config apply "$d/c.toml" --base-generation 0
```

DNS on a spare port, with a local record and an upstream:

```sh
cat > "$d/dnsd.toml" <<'END'
[dns]
listen = ["127.0.0.1:5353"]
upstreams = ["tls://9.9.9.9#dns.quad9.net"]   # or "192.0.2.53" for plain DNS
records = [{ name = "nas", type = "A", value = "192.168.1.10" }]
END
RUDDI_LOG=debug target/debug/ruddi-dnsd --config "$d/dnsd.toml" --lists "$d/lists.rbl" &
dig @127.0.0.1 -p 5353 nas.home.arpa
```

## Design rules (from the plan)

- `#![forbid(unsafe_code)]` everywhere except `crates/sys`, where each unsafe
  block is one operation with a `SAFETY:` comment.
- Every persistent write is temp file, fsync, rename, fsync directory
  (`ruddi_common::fsutil`). Config keeps a `.prev` generation.
- Persisted formats are versioned and forward-tolerant: unknown config keys
  are preserved, so A/B rollback never meets data it cannot read.
- `ruddi-sysd` is the only root daemon and accepts only typed commands; it
  never parses untrusted network input.

## Docs

- `docs/building.md`: toolchain, static linking, checks, packages
- `docs/os-contract.md`: paths, users, units, network services and kernel options `ruddi-os` must provide
- `docs/sysd-protocol.md`: the `sysd` socket protocol
- `docs/updates.md`: system updates: trial start, health check, going back, update server format
- `docs/sandbox.md`: what each daemon may read, write and connect to, and how to change it
- `docs/provisioning.md`: first setup, `provision.toml`, factory reset, damaged data partition, status LED
- `docs/blocklists.md`: list formats, matching rules, file format, spike S4
- `docs/dnsd.md`: what the DNS daemon does with a query, lists, cache, sockets, conformance
- `docs/dhcpd.md`: DHCP settings, when it serves, status socket, tests
