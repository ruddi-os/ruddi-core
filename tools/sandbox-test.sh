#!/bin/bash
# Runs the daemons under strace, does what they do every day, and fails if
# their own sandbox (docs/sandbox.md) refused anything. Needs root (for a
# network of its own), strace, python3, curl and a kernel with Landlock (6.12
# or newer for all of it). About 20 seconds. VERBOSE=1 lists what each of
# them opens.
#   sudo bash tools/sandbox-test.sh
# BIN_DIR: use these binaries instead of building them.
set -u
cd "$(dirname "$0")/.."

if [ "${1:-}" != --inside ]; then
  for t in ip strace python3 curl unshare; do
    command -v $t > /dev/null || { echo "missing: $t" >&2; exit 2; }
  done
  if [ -z "${BIN_DIR:-}" ]; then
    cargo build --locked -p ruddi-dnsd -p ruddi-apid -p ruddi-dhcpd -p ruddi-listc -p ruddi-sysd || exit 2
    BIN_DIR=$PWD/target/debug
  fi
  export BIN_DIR
  exec unshare --net --mount --pid --mount-proc --kill-child --fork \
    bash tools/sandbox-test.sh --inside
fi

FAILED=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; FAILED=1; }
W=$(mktemp -d)
trap 'rm -rf "${W:?}"' EXIT
ip link set lo up
ip link add eth0 type veth peer name eth0-peer
ip addr add 192.168.50.1/24 dev eth0
ip link set eth0 up
ip link set eth0-peer up
mkdir -p "$W"/{run,lists,history,state,api,ui,dhcp,run-dnsd,run-apid,run-dhcpd,run-ra,web}
for i in $(seq 2000); do echo "ads$i.example"; done > "$W/web/list.txt"
echo '<!doctype html><title>x</title>' > "$W/ui/index.html"
cat > "$W/run/dnsd.toml" <<C
[dns]
listen = ["127.0.0.1:53"]
upstreams = ["127.0.0.1:5353"]
[[dns.lists]]
name = "test"
url = "http://127.0.0.1:8000/list.txt"
# Fetched by curl; nobody answers there, so the attempt is what counts.
[[dns.lists]]
name = "https"
url = "https://127.0.0.1:1/list.txt"
C
cat > "$W/run/dhcpd.toml" <<C
[dhcp]
enabled = true
[[dhcp.scopes]]
name = "lan"
interface = "eth0"
subnet = "192.168.50.0/24"
range_start = "192.168.50.100"
range_end = "192.168.50.199"
router = "192.168.50.254"
C
(cd "$W/web" && exec python3 -m http.server --bind 127.0.0.1 8000 > /dev/null 2>&1) &
# An upstream that answers every question with "no such name".
python3 - <<'P' &
import socket, threading
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 5353))
while True:
    q, a = u.recvfrom(4096)
    u.sendto(q[:2] + b"\x81\x83" + q[4:6] + b"\0\0\0\0\0\0" + q[12:].split(b"\0\0\x29")[0], a)
P

# Every file and socket call of one program; its pid is the first number.
trace() {
  local name=$1; shift
  strace -f -qq -e trace=%file,%network,landlock_restrict_self -o "$W/$name.trace" "$@" > "$W/$name.log" 2>&1
}
ask() {
  python3 - "$1" <<'P'
import socket, sys
q = b"\x12\x34\x01\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(l)]) + l.encode() for l in sys.argv[1].split(".")) + b"\0\0\1\0\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(q, ("127.0.0.1", 53)); r = s.recv(4096)
print("rcode", r[3] & 15, "answers", r[7])
P
}
# After entering the sandbox nothing may be refused.
check() {
  local name=$1 after
  grep -q "landlock_restrict_self.* = 0" "$W/$name.trace" || { bad "$name: no sandbox: $(cat "$W/$name.log")"; return; }
  after=$(sed '1,/landlock_restrict_self/d' "$W/$name.trace")
  if grep -E "= -1 (EACCES|EPERM)" <<< "$after"; then
    bad "$name: refused by its own sandbox (above)"
  else
    ok "$name: $(wc -l <<< "$after") calls, none refused"
  fi
  if [ "${VERBOSE:-}" ]; then
    grep -oE '^[0-9]+ +(open|openat|stat|connect|bind)\([^)]*' <<< "$after" | sed 's/^[0-9]* *//' | sort | uniq -c
  fi
}

for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8000/ && break; sleep 0.1; done
trace listc "$BIN_DIR/ruddi-listc" update --config "$W/run/dnsd.toml" --dir "$W/lists"
grep -q "2000 rules" "$W/listc.log" && ok "listc: list compiled" || bad "listc: $(cat "$W/listc.log")"
grep -qi "https: download failed.*connect" "$W/listc.log" && ok "listc: curl runs" || bad "listc: $(cat "$W/listc.log")"
check listc

trace dnsd "$BIN_DIR/ruddi-dnsd" --config "$W/run/dnsd.toml" --lists "$W/lists/lists.rbl" \
  --control "$W/run/dnsd.sock" --history "$W/history/history.db" --snapshot "$W/state/cache.bin" \
  --diag "$W/run-dnsd/diag.json" --dhcpd-socket "$W/run-dhcpd/dhcpd.sock" &
trace dhcpd "$BIN_DIR/ruddi-dhcpd" --config "$W/run/dhcpd.toml" --state-dir "$W/dhcp" --run-dir "$W/run-dhcpd" &
trace apid "$BIN_DIR/ruddi-apid" --dir "$W/api" --ui "$W/ui" --history "$W/history/history.db" \
  --sysd "$W/run/sysd.sock" --dnsd "$W/run/dnsd.sock" --dhcpd "$W/run-dhcpd/dhcpd.sock" \
  --diag "$W/run-apid/diag.json" --https 127.0.0.1:443 --http 127.0.0.1:80 &
trace ra "$BIN_DIR/ruddi-sysd" watch-ra --file "$W/run-ra/diag.json" &
sleep 4
[ "$(ask ads7.example)" = "rcode 0 answers 1" ] && ok "dnsd: blocks" || bad "dnsd: $(ask ads7.example) $(cat "$W/dnsd.log")"
[ "$(ask fine.example)" = "rcode 3 answers 0" ] && ok "dnsd: forwards" || bad "dnsd: $(ask fine.example)"
code() { curl -sk -o /dev/null -w '%{http_code}' "$1"; }
[ "$(code https://127.0.0.1/)" = 200 ] && ok "apid: serves the UI" || bad "apid: $(cat "$W/apid.log")"
code http://127.0.0.1/healthz > /dev/null
code https://127.0.0.1/api/v1/setup > /dev/null
# New files under the old names, as sysd and listc make them.
for f in run/dnsd.toml run/dhcpd.toml lists/lists.rbl; do
  cp "$W/$f" "$W/$f.new" && mv "$W/$f.new" "$W/$f"
done
pkill -HUP -x ruddi-dnsd; pkill -HUP -x ruddi-dhcpd
sleep 8
grep -q "config reloaded" "$W/dnsd.log" && ok "dnsd: reloads" || bad "dnsd: $(cat "$W/dnsd.log")"
[ "$(ask ads8.example)" = "rcode 0 answers 1" ] && ok "dnsd: blocks after a new list" || bad "dnsd: after reload"
pkill -TERM -x 'ruddi-.*'
sleep 2
[ -s "$W/state/cache.bin" ] && ok "dnsd: snapshot written" || bad "dnsd: no snapshot: $(cat "$W/dnsd.log")"
[ -s "$W/history/history.db" ] && ok "dnsd: history written" || bad "dnsd: no history"
for d in dnsd dhcpd apid ra; do check $d; done
if [ $FAILED = 0 ]; then echo "all passed"; else echo "FAILED"; fi
exit $FAILED
