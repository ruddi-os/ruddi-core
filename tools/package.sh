#!/bin/sh
# Package release binaries for one image build into
#   dist/out/ruddi-core-<version>-<build>.tar.gz  (+ .sha256)
# ruddi-os consumes these by hash (plan section 9.4).
# Set SOURCE_DATE_EPOCH for a reproducible build (default: last commit time).
# Usage: tools/package.sh rpi1|rpi2|rpi3-5
set -eu

cd "$(dirname "$0")/.."
. ./tools/toolchains.sh
build="${1:?usage: tools/package.sh rpi1|rpi2|rpi3-5}"
case "$build" in
    rpi1)   target=arm-unknown-linux-musleabihf ;;
    rpi2)   target=armv7-unknown-linux-musleabihf ;;
    rpi3-5) target=aarch64-unknown-linux-musl ;;
    *) echo "unknown build: $build" >&2; exit 2 ;;
esac

: "${SOURCE_DATE_EPOCH:=$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
export SOURCE_DATE_EPOCH
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)

# Panic messages name source files. Without the directories of this computer
# in them, the same source gives the same binaries everywhere
# (tools/repro-test.sh). This adds to the flags in .cargo/config.toml.
cargo_home=${CARGO_HOME:-$HOME/.cargo}
remap="[\"--remap-path-prefix=$PWD=ruddi-core\", \"--remap-path-prefix=$cargo_home=cargo\"]"

ruddi_toolchain "$target"
cargo build --locked --release --workspace --exclude ruddi-release-tool \
    --target "$target" --config "target.$target.rustflags=$remap"

stage="dist/out/ruddi-core-$version-$build"
rm -rf "$stage"
mkdir -p "$stage/usr/bin" "$stage/usr/lib/systemd/system" "$stage/usr/lib/tmpfiles.d"
for bin in ruddi-sysd ruddictl ruddi-listc ruddi-dnsd ruddi-dhcpd ruddi-apid ruddi-login; do
    install -m 0755 "${CARGO_TARGET_DIR:-target}/$target/release/$bin" "$stage/usr/bin/$bin"
done
install -m 0644 dist/systemd/*.service dist/systemd/*.socket dist/systemd/*.timer \
    dist/systemd/*.path "$stage/usr/lib/systemd/system/"
install -m 0644 dist/tmpfiles.d/ruddi-core.conf "$stage/usr/lib/tmpfiles.d/ruddi-core.conf"
install -m 0644 LICENSE "$stage/LICENSE"
# MAC vendor names for the device inventory (ruddi_common::oui).
if [ -f data/oui.tsv ]; then
    mkdir -p "$stage/usr/share/ruddi"
    cargo run --locked --release -q -p ruddi-common --example oui -- \
        build data/oui.tsv "$stage/usr/share/ruddi/oui.bin"
    chmod 0644 "$stage/usr/share/ruddi/oui.bin"
else
    echo "warning: data/oui.tsv missing, no vendor table in the tarball" >&2
fi
# What the binaries consist of (CycloneDX), for the image's own list.
cargo run --quiet --locked -p ruddi-release-tool -- sbom --target "$target" \
    ruddi-sysd ruddi-ctl ruddi-listc ruddi-dnsd ruddi-dhcpd ruddi-apid ruddi-login \
    > "$stage/ruddi-core.cdx.json"

tarball="$stage.tar.gz"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
    -C "$stage" -cf - . | gzip -n -9 > "$tarball"
(cd dist/out && sha256sum "$(basename "$tarball")" > "$(basename "$tarball").sha256")
echo "$tarball"
cat "$tarball.sha256"
