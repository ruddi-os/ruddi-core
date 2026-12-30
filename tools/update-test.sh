#!/bin/sh
# Updates from end to end, with the real RAUC and the real tryboot backend
# and bundle hook of ruddi-os, on a small disk image. Only the Raspberry Pi
# firmware is played by this script (`boot`): it reads autoboot.txt as the
# firmware does, and starts RAUC and ruddi-sysd on the slot it finds.
#
# Checks: a good release is tried and kept; one whose DNS does not answer
# goes back; one that hangs gets one more try and goes back; a power cut in
# the middle of an install leaves an unusable slot that is never started; a
# bundle with a wrong signature or for another device is refused; going back.
#
# Needs root, loop devices, sfdisk, mkfs.ext4, mksquashfs, dbus-daemon,
# openssl, python3 and RAUC 1.15 or newer built with its D-Bus service.
#   sh tools/update-test.sh path/to/ruddi-os [path/to/rauc]
set -eu
cd "$(dirname "$0")/.."
os=$(cd "${1:?usage: tools/update-test.sh path/to/ruddi-os [path/to/rauc]}" && pwd)
rauc=${2:-rauc}
top=$PWD
cargo build --locked -p ruddi-sysd -p ruddi-ctl
bin=$top/target/debug
mkdir -p "$top/target"
W=$(mktemp -d "$top/target/update-test.XXXXXX")
sig=52554444
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$W/bus"
pids=""
loops=""

stop() {
    for p in $pids; do
        kill "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    done
    pids=""
}
clean() {
    status=$?
    trap - EXIT
    stop
    [ -z "${bus:-}" ] || kill "$bus" 2>/dev/null || true
    if [ "$status" != 0 ]; then
        echo "--- sysd.log"; tail -n 40 "$W/sysd.log" || true
        echo "--- rauc.log"; tail -n 30 "$W/rauc.log" || true
    fi
    awk -v r="$W/" 'index($2, r) == 1 { print $2 }' /proc/mounts | sort -r |
        while read -r m; do umount "$m" || true; done
    for l in $loops; do losetup -d "$l" || true; done
    rm -rf "${W:?}"
    exit "$status"
}
trap clean EXIT
trap 'exit 1' INT TERM

fail() { echo "FAILED: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# --- Disk, keys, bundles --------------------------------------------------

mkdir -p "$W/dev" "$W/keys" "$W/bootsel" "$W/tools" "$W/data/rauc" "$W/root/run/ruddi" \
    "$W/root/usr/lib/ruddi" "$W/root/usr/share" "$W/root/proc/sys/kernel/random" "$W/mnt"
sh "$os/tools/gen-dev-keys.sh" "$W/keys" >/dev/null 2>&1
mkdir "$W/other-keys"
sh "$os/tools/gen-dev-keys.sh" "$W/other-keys" >/dev/null 2>&1
truncate -s 80M "$W/disk.img"
# Number, start (MiB) and size (MiB); 5 and 6 are the systems, 2 and 3 their
# boot partitions, as in ruddi-os (partition 1 is a plain folder here).
while read -r n start size; do
    l=$(losetup -f --show -o $((start * 1048576)) --sizelimit $((size * 1048576)) "$W/disk.img")
    loops="$loops $l"
    ln -s "$l" "$W/dev/p$n"
done <<PARTS
2 1 16
3 17 16
5 33 16
6 49 16
PARTS
printf '[all]\ntryboot_a_b=1\nboot_partition=2\n[tryboot]\nboot_partition=3\n' >"$W/bootsel/autoboot.txt"

release() { # version build compatible keys -> $W/<name>.raucb
    d=$W/bundle
    rm -rf "${d:?}"
    mkdir -p "$d/root/usr/lib/ruddi" "$d/boot"
    printf 'RUDDI_VERSION=%s\nRUDDI_UPDATE_URL=\n' "$1" >"$d/root/usr/lib/ruddi/build.conf"
    head -c 6000000 /dev/urandom >"$d/root/usr/lib/filler"
    printf 'root=PARTUUID=%s-05 rootfstype=squashfs ro rootwait rauc.slot=A panic=10 quiet\n' \
        "$sig" >"$d/boot/cmdline.txt"
    mkdir "$d/in"
    mksquashfs "$d/root" "$d/in/rootfs.squashfs" -quiet -noappend -no-progress >/dev/null
    truncate -s 8M "$d/in/boot.ext4"
    mkfs.ext4 -q -d "$d/boot" "$d/in/boot.ext4"
    install -m 755 "$os/board/ruddi/common/rauc/hook.sh" "$d/in/hook.sh"
    # "plain" only because many build machines have no dm-verity.
    cat >"$d/in/manifest.raucm" <<M
[update]
compatible=$3
version=$1
build=$2
[bundle]
format=plain
[hooks]
filename=hook.sh
[image.rootfs]
filename=rootfs.squashfs
[image.boot]
filename=boot.ext4
hooks=post-install
M
    "$rauc" bundle --cert="$W/$4/signing.cert.pem" --key="$W/$4/signing.key.pem" \
        "$d/in" "$W/$5.raucb" >/dev/null 2>&1
}
release 0.4.0 2026010100 ruddi-test keys factory
# The card image: the same release in both slots, written without RAUC.
for n in 5 6; do dd if="$W/bundle/in/rootfs.squashfs" of="$W/dev/p$n" bs=1M conv=fsync status=none; done
for n in 2 3; do dd if="$W/bundle/in/boot.ext4" of="$W/dev/p$n" bs=1M conv=fsync status=none; done
release 0.5.0 2026020100 ruddi-test keys 0.5.0
release 0.6.0 2026030100 ruddi-test keys 0.6.0
release 0.7.0 2026040100 ruddi-other keys other-device
release 0.7.0 2026040100 ruddi-test other-keys wrong-key

sed -e 's/@COMPATIBLE@/ruddi-test/' -e '/^bundle-formats/d' -e 's/type=vfat/type=ext4/' \
    -e "s#/dev/disk/by-partuuid/@DISK_SIGNATURE@-0#$W/dev/p#" \
    -e "s#/etc/rauc/keyring.pem#$W/keys/ca.cert.pem#" \
    -e "s#data-directory=/data/rauc#data-directory=$W/data/rauc#" \
    -e "s#/usr/lib/rauc/ruddi-tryboot-backend#$W/backend#" \
    -e "s#mountprefix=/run/rauc#mountprefix=$W/mnt#" \
    "$os/board/ruddi/common/rauc/system.conf.in" >"$W/system.conf"
cat >"$W/backend" <<B
#!/bin/sh
export RUDDI_NO_MOUNT=1 RUDDI_BOOTSEL_MNT=$W/bootsel RUDDI_CMDLINE=$W/cmdline
export RUDDI_RUN_DIR=$W/root/run/ruddi RUDDI_STATE_DIR=$W/data/rauc RUDDI_BOOTSEL_DEV=none
exec /bin/sh $os/board/ruddi/common/overlay/usr/lib/rauc/ruddi-tryboot-backend "\$@"
B
cat >"$W/bus.conf" <<B
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>system</type><listen>unix:path=$W/bus</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/>
<allow eavesdrop="true"/><allow own="*"/></policy></busconfig>
B

# --- Stand-ins ------------------------------------------------------------

# sysd gives its helpers a clean environment, so the bus is set here.
printf '#!/bin/sh\nDBUS_SYSTEM_BUS_ADDRESS=%s exec %s --conf=%s "$@"\n' "$DBUS_SYSTEM_BUS_ADDRESS" \
    "$(command -v "$rauc")" "$W/system.conf" >"$W/tools/rauc"
printf '#!/bin/sh\nexit 0\n' >"$W/tools/systemctl"
printf '#!/bin/sh\necho "r $*" >>%s/reboots\n' "$W" >"$W/tools/reboot"
chmod +x "$W/backend" "$W/tools/"*
# Answers every question while $W/dns-ok exists.
cat >"$W/dns.py" <<'P'
import os, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
with open(sys.argv[1] + "/dns-port.new", "w") as f:
    f.write(str(s.getsockname()[1]))
os.rename(sys.argv[1] + "/dns-port.new", sys.argv[1] + "/dns-port")
while True:
    q, a = s.recvfrom(512)
    if os.path.exists(sys.argv[1] + "/dns-ok"):
        s.sendto(q[:2] + b"\x81\x80" + q[4:6] + b"\0\1\0\0\0\0" + q[12:], a)
P

ctl() { "$bin/ruddictl" --socket "$W/sysd.sock" "$@"; }
json() { ctl --json update status | python3 -c "import json,sys; s=json.load(sys.stdin); print($1)"; }
until_true() { # what, python expression on the status
    n=0
    until [ "$(json "$2" 2>/dev/null)" = True ]; do
        n=$((n + 1))
        [ $n -lt 150 ] || { ctl update status || true; fail "$1"; }
        sleep 0.2
    done
}
partition() { # all|tryboot: what the firmware would start
    awk -F= -v want="[$1]" '/^\[/ { in_it = ($0 == want) } in_it && $1 == "boot_partition" { print $2 }' \
        "$W/bootsel/autoboot.txt"
}

boots=0
boot() { # [tryboot] [hang]: hang = the new release never starts sysd
    stop
    boots=$((boots + 1))
    case "$(partition "$([ "${1:-}" = tryboot ] && echo tryboot || echo all)")" in
        2) slot=A; root=5 ;;
        3) slot=B; root=6 ;;
        *) fail "autoboot.txt names no partition" ;;
    esac
    [ "${2:-}" != hang ] || { ok "start $boots: slot $slot hangs"; return 0; }
    # /run is empty after a start.
    rm -f "$W/root/run/ruddi/"* "$W/dns-port" "$W/sysd.sock"
    echo "boot-$boots" >"$W/root/proc/sys/kernel/random/boot_id"
    echo "root=PARTUUID=$sig-0$root ro rauc.slot=$slot quiet" >"$W/cmdline"
    cp "$W/cmdline" "$W/root/proc/cmdline"
    unsquashfs -cat "$W/dev/p$root" usr/lib/ruddi/build.conf >"$W/root/usr/lib/ruddi/build.conf" ||
        fail "slot $slot does not hold a system"
    RUDDI_CMDLINE="$W/cmdline" "$rauc" --conf="$W/system.conf" --override-boot-slot="$slot" \
        service >>"$W/rauc.log" 2>&1 &
    rauc_pid=$!
    pids="$pids $rauc_pid"
    python3 "$W/dns.py" "$W" &
    pids="$pids $!"
    while [ ! -s "$W/dns-port" ]; do sleep 0.05; done
    echo "=== start $boots, slot $slot" >>"$W/sysd.log"
    "$bin/ruddi-sysd" --data-dir "$W/data" --socket "$W/sysd.sock" --sysroot "$W/root" \
        --clock-epoch-file "$W/system.conf" --networkd-dir "$W/networkd" \
        --dnsd-config "$W/root/run/ruddi/dnsd.toml" --no-system-changes \
        --tools-dir "$W/tools" --bootsel-dir "$W/bootsel" \
        serve --reboot-command "$W/tools/reboot" \
        --test-policy "200,1500,1,127.0.0.1:$(cat "$W/dns-port"),127.0.0.1:1" \
        >>"$W/sysd.log" 2>&1 &
    pids="$pids $!"
    until_true "sysd did not find the slots" "s['current']['slot'] == '$slot'"
    ok "start $boots: slot $slot, release $(json "s['current']['version']")"
}
restarts=0
restart_asked() { # tryboot|normal
    restarts=$((restarts + 1))
    n=0
    while [ "$(wc -l <"$W/reboots")" -lt $restarts ]; do
        n=$((n + 1))
        [ $n -lt 300 ] || { ctl update status || true; fail "no restart was asked for"; }
        sleep 0.1
    done
    case "$1:$(tail -n 1 "$W/reboots")" in
        "tryboot:r --reboot-argument=0 tryboot" | "normal:r ") ;;
        *) fail "wrong kind of restart: $(tail -n 1 "$W/reboots")" ;;
    esac
}
expect() { # what, python expression on the status
    [ "$(json "$2")" = True ] || { ctl update status || true; fail "$1"; }
    ok "$1"
}
last="s['history'][0]"
rest="s['phase'] in ('idle', 'ready')"

# --- The test -------------------------------------------------------------

: >"$W/reboots"
dbus-daemon --config-file="$W/bus.conf" --nofork --nopidfile &
bus=$!
while [ ! -S "$W/bus" ]; do sleep 0.05; done
touch "$W/dns-ok"
boot
expect "a new card runs slot A" "s['current']['version'] == '0.4.0' and s['phase'] == 'idle'"

for b in other-device wrong-key; do
    if ctl update install "$W/$b.raucb" --yes >"$W/out" 2>&1; then fail "$b was installed"; fi
    ok "refused: $(tail -n 1 "$W/out")"
done
expect "nothing changed" "s['other']['slot'] == 'B' and s['phase'] == 'idle'"

ctl update install "$W/0.5.0.raucb" --yes | sed 's/^/    /'
restart_asked tryboot
[ "$(partition all)" = 2 ] || fail "the default changed before the trial"
boot tryboot
until_true "0.5.0 was not kept" "len(s['history']) == 1 and $rest"
expect "a good release is kept" "$last['outcome'] == 'committed' and s['current']['version'] == '0.5.0'"
[ "$(partition all)" = 3 ] || fail "slot B is not the default"
boot
expect "it is still there after a restart" "s['current'] == {'slot': 'B', 'version': '0.5.0', 'build': '2026020100', 'bootable': True}"

ctl update install "$W/0.6.0.raucb" --yes >/dev/null
restart_asked tryboot
rm "$W/dns-ok"
boot tryboot
restart_asked normal
touch "$W/dns-ok"
boot
until_true "no rollback was recorded" "len(s['history']) == 2 and $rest"
expect "a release without DNS goes back" "$last['outcome'] == 'rolled_back' and s['current']['version'] == '0.5.0'"
ctl diag | grep -q "0.6.0" || fail "no diagnostic about the rollback"
ctl update dismiss >/dev/null

ctl update install "$W/0.6.0.raucb" --yes >/dev/null
restart_asked tryboot
boot tryboot hang
boot
until_true "it does not wait for a second try" "s['phase'] == 'ready'"
ctl update install --yes >/dev/null
restart_asked tryboot
boot tryboot hang
boot
until_true "no rollback was recorded" "len(s['history']) == 3 and $rest"
expect "a release that hangs goes back after two tries" "$last['outcome'] == 'rolled_back'"

ctl update install "$W/0.6.0.raucb" --yes >"$W/out" 2>&1 &
ctl_pid=$!
n=0
until grep -qi "copying\|writing" "$W/rauc.log.cut" 2>/dev/null; do
    n=$((n + 1)); [ $n -lt 400 ] || break
    sleep 0.01
    tail -n 3 "$W/rauc.log" >"$W/rauc.log.cut"
done
kill -9 "$rauc_pid"
wait "$ctl_pid" 2>/dev/null || true
expect "a half-written slot does not look usable" "s['other'] == {'slot': 'A', 'version': None, 'build': None, 'bootable': False}"
[ "$(wc -l <"$W/reboots")" = $restarts ] || fail "the install was faster than the power cut"
boot
expect "it cannot be started after the power cut" "s['other']['bootable'] == False and s['current']['version'] == '0.5.0'"
if ctl update go-back --yes >"$W/out" 2>&1; then fail "went back to a half-written slot"; fi
ok "refused: $(tail -n 1 "$W/out")"

ctl update install "$W/0.6.0.raucb" --yes >/dev/null
restart_asked tryboot
boot tryboot
until_true "0.6.0 was not kept" "s['history'][0]['outcome'] == 'committed' and $rest"
expect "the next try works" "s['current']['version'] == '0.6.0' and s['current']['slot'] == 'A'"
ctl update go-back --yes >/dev/null
restart_asked tryboot
boot tryboot
until_true "going back was not kept" "$last['from_version'] == '0.6.0' and $rest"
expect "went back by hand" "s['current']['version'] == '0.5.0' and $last['outcome'] == 'committed'"
boot
expect "and it stays" "s['current']['slot'] == 'B' and s['phase'] == 'idle'"
ctl update status | sed 's/^/    /'
echo "all update tests passed"
