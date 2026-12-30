#!/bin/sh
# Whole-system test: builds static x86_64 binaries, puts them with the real
# unit files and tmpfiles.d into a throwaway Alpine container (with stand-ins
# for systemctl and networkctl) and runs dist/system-test/run.sh there:
# boot steps, settings through ruddictl, local records, list downloads and
# blocking, the web API's ports, refusal of a bad config, DHCP on and off (on the container's own
# network, for one invented device only), clean shutdown. Needs Docker; nothing
# leaves the container (the upstreams are never reached: the steps that
# forward turn them off).
#   sh tools/system-test.sh
set -eu
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
. ./tools/toolchains.sh
ruddi_toolchain "$target"
cargo build --locked --release --target "$target" \
  -p ruddi-sysd -p ruddi-ctl -p ruddi-listc -p ruddi-dnsd -p ruddi-dhcpd -p ruddi-apid
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
for b in ruddi-sysd ruddictl ruddi-listc ruddi-dnsd ruddi-dhcpd ruddi-apid; do
  cp "target/$target/release/$b" "$ctx/"
done
cp dist/systemd/* dist/tmpfiles.d/ruddi-core.conf dist/system-test/* "$ctx/"
docker build -q -t ruddi-core-system-test "$ctx" > /dev/null
# Port 53 without root, as CAP_NET_BIND_SERVICE gives it on the device;
# CAP_SYS_ADMIN only for sethostname in the container's own namespace.
exec docker run --rm \
  --sysctl net.ipv4.ip_unprivileged_port_start=53 \
  --cap-add SYS_ADMIN \
  ruddi-core-system-test
