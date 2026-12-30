#!/bin/sh
# Build and test the workspace for the three RuDDI OS image builds, running
# the tests under QEMU user-mode emulation with each board's CPU model:
#   rpi1   arm-unknown-linux-musleabihf     ARM1176 (Pi 1, Zero, Zero W)
#   rpi2   armv7-unknown-linux-musleabihf   Cortex-A7 (Pi 2)
#   rpi3-5 aarch64-unknown-linux-musl       Cortex-A53 (Pi 3, Zero 2 W; runs on Pi 4/5)
# Needs: rustup, qemu-user-static (Debian/Ubuntu: apt install qemu-user-static),
# curl and xz (C cross compilers, see tools/toolchains.sh).
# Without ruddi-release, which only runs on the computers that release.
# Usage: tools/cross-test.sh [rpi1|rpi2|rpi3-5]...   (default: all three)
set -eu

cd "$(dirname "$0")/.."
. ./tools/toolchains.sh

builds="${*:-rpi1 rpi2 rpi3-5}"
for build in $builds; do
    case "$build" in
        rpi1)   target=arm-unknown-linux-musleabihf;   runner="qemu-arm-static -cpu arm1176" ;;
        rpi2)   target=armv7-unknown-linux-musleabihf; runner="qemu-arm-static -cpu cortex-a7" ;;
        rpi3-5) target=aarch64-unknown-linux-musl;     runner="qemu-aarch64-static -cpu cortex-a53" ;;
        *) echo "unknown build: $build" >&2; exit 2 ;;
    esac
    ruddi_toolchain "$target"
    var="CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_RUNNER"
    echo "== $build ($target)"
    env "$var=$runner" cargo test --locked --no-fail-fast --workspace --exclude ruddi-release-tool \
        --all-features --target "$target"
    cargo build --locked --release --workspace --exclude ruddi-release-tool --target "$target"
done
