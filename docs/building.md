# Building ruddi-core

## Toolchain

`rust-toolchain.toml` pins Rust 1.100.1 (edition 2024) with `rustfmt`,
`clippy` and four targets. `rustup` installs them on first use.

| Image build | Rust target | CPU used for QEMU tests |
|---|---|---|
| `rpi1` | `arm-unknown-linux-musleabihf` (ARMv6, hard float) | `arm1176` |
| `rpi2` | `armv7-unknown-linux-musleabihf` | `cortex-a7` |
| `rpi3-5` | `aarch64-unknown-linux-musl` | `cortex-a53` |
| (tests, QEMU images) | `x86_64-unknown-linux-musl` | native |

Build on Linux (or WSL2 on Windows). Shell scripts are run with `sh
tools/...` because network shares and some checkouts drop the exec bit.

## Static linking

`.cargo/config.toml` links the Pi targets with the bundled `rust-lld` and
`-C target-feature=+crt-static`, using the musl C library that ships with
Rust's self-contained target files. Every binary is one static file with
no runtime dependency on the image's glibc.

Keep `.cargo/config.toml` in the repository: without it, cargo would look
for `arm-linux-gnueabihf-gcc` style linkers and the build fails.

## C cross compilers

`aws-lc-sys` (the crypto behind `rustls`, for DNS over TLS and HTTPS
upstreams) compiles C and assembly, so each target needs a C compiler.
`tools/toolchains.sh` fetches the Bootlin musl toolchains (release
`stable-2026.08-1`, GCC 15.3, the same vendor as the ruddi-os glibc
toolchain), checks each archive against its pinned SHA-256, unpacks it
into `~/.cache/ruddi-toolchains` (or `$RUDDI_TOOLCHAINS`) and exports
`CC_<target>` / `AR_<target>` for the `cc` crate. The `tools/` scripts
and `dist/conformance/build.sh` source it, so they work as before; for a
plain cargo command, do the same first:

```sh
. tools/toolchains.sh && ruddi_toolchain arm-unknown-linux-musleabihf
cargo build --release --target arm-unknown-linux-musleabihf
```

The compilers are not set in `.cargo/config.toml`, so host builds and
tests use the system C compiler. `rust-lld` stays the linker. No `cmake`
is needed (`aws-lc-sys` builds with the `cc` crate on these targets).

aws-lc is built without its own entropy source (`AWS_LC_SYS_NO_JITTER_ENTROPY`
in `.cargo/config.toml`). By default it measures the jitter of the CPU's timing
before the first TLS connection. In an emulated Pi Zero that took 2.9 s of CPU
time, `ruddi-dnsd` answered nothing meanwhile, and the first question after a
start failed. Without it the same question takes 0.1 s. The seed then comes
from the kernel's generator (`getrandom`), which on a Pi is also fed by the
hardware generator. The second source is a rule for FIPS certificates.

Why aws-lc-rs and not `ring`: `rustls` deprecated its `ring` provider in
0.23.48 because `ring` has no post-quantum key exchange; aws-lc-rs offers
X25519MLKEM768 first, and its handshakes were tested under QEMU on the
ARM1176, Cortex-A7 and Cortex-A53 CPUs. The cost is size: with TLS,
HTTP/2 and aws-lc-rs, `ruddi-dnsd` grew from about 2.1 MB to 4.2 MB
(armv6, armv7) and 5.0 MB (aarch64); in a test program `ring` came out
0.7 to 1.4 MB smaller than aws-lc-rs.

Later C code: `mimalloc` (only if spike S3 shows a real gain over the
musl allocator on a Pi 1/Zero) and SQLite (`rusqlite` bundled, M5 history)
use the same compilers.

## Checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo deny check                        # cargo install --locked cargo-deny
sh tools/cross-test.sh                  # needs qemu-user-static, curl, xz
sh tools/system-test.sh                 # needs Docker
bash tools/dnssec-test.sh               # needs bind9, bind9-dnsutils, unbound
cargo +nightly fuzz run ssh_key -- -max_total_time=60   # cargo install cargo-fuzz
```

Fuzz targets are in `fuzz/fuzz_targets`, each with a line on what it feeds:
questions from clients (`dns_message`, `dhcp_message`, `router_advert`,
`api_request`, `api_filter`, `sysd_request`), answers from the internet
(`upstream_answer`, `list_line`, `update_manifest`) and files from the card
(`config_parse`, `provision_file`, `ssh_key`, `cache_snapshot`, `lease_file`,
`list_file`).

`tools/system-test.sh` runs the real static binaries, unit files and
tmpfiles.d together in a throwaway Alpine container, with stand-ins for
`systemctl` and `networkctl` (`dist/system-test/`). It goes through the boot
steps (tmpfiles, `restore-time`, `prepare-network`), starts `ruddi-sysd` and
`ruddi-dnsd` (as `ruddi-dns`), changes settings with `ruddictl`, downloads
and compiles a block list from a local HTTP server, and checks the answers:
local records, own name, blocking, a refused bad config, a failed download
that keeps the last good list, and a clean shutdown. The steps that forward
turn the upstreams off, so nothing leaves the container.

`tools/dnssec-test.sh` puts validating clients in front of `ruddi-dnsd`:
`delv`, which walks down from the root itself, and `unbound` as a
validating forwarder, the way systemd-resolved with
`DNSSEC=allow-downgrade` or a router that validates would use it. BIND's
`named` on loopback serves a signed test root, a signed top-level domain
and an unsigned domain below it. Signed answers must validate, the
unsigned domain must come out insecure, and nothing may be bogus.
CI (`.forgejo/workflows/ci.yml`) runs the same steps plus a short fuzz smoke
run per target.

## Packages for ruddi-os

```sh
sh tools/package.sh rpi1     # also rpi2, rpi3-5
```

Writes `dist/out/ruddi-core-<version>-<build>.tar.gz` and a `.sha256`. The
tarball holds `LICENSE`, the binaries in `usr/bin/`, the reference units
in `usr/lib/systemd/system/` and `usr/lib/tmpfiles.d/ruddi-core.conf`. `SOURCE_DATE_EPOCH` defaults to the last commit
time, so two builds of the same commit are byte-identical. ruddi-os pins
the tarballs by hash with its `tools/import-core.sh`.
