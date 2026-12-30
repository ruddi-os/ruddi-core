#!/bin/sh
# Builds the ruddi-dnsd test image for ruddi-conformance:
#   sh dist/conformance/build.sh [tag]      (default ruddi-dnsd:dev)
# then, in ruddi-conformance, copy dist/conformance/config.toml to
# env/dnsd/config.toml and run
#   RUDDI_DNSD_IMAGE=ruddi-dnsd:dev PROFILE=subject sh env/run.sh
set -eu
cd "$(dirname "$0")/../.."
tag="${1:-ruddi-dnsd:dev}"
target=x86_64-unknown-linux-musl
. ./tools/toolchains.sh
ruddi_toolchain "$target"
cargo build --locked --release -p ruddi-dnsd -p ruddi-listc --target "$target"
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
cp "target/$target/release/ruddi-dnsd" "target/$target/release/ruddi-listc" \
   dist/conformance/Dockerfile dist/conformance/entrypoint.sh "$ctx/"
docker build -t "$tag" "$ctx"
