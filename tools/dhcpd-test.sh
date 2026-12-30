#!/bin/bash
# Tests ruddi-dhcpd with real DHCP clients and another real DHCP server, in
# throwaway network namespaces: nothing reaches the host's network. Needs
# root, iproute2, dnsmasq, udhcpc, dhclient (isc-dhcp-client), dhcpcd,
# busybox and python3. Takes about a minute; the parts run side by side.
#   sudo bash tools/dhcpd-test.sh [part...]
# BIN_DIR: use these ruddi-dhcpd and ruddictl instead of building them.
set -u
cd "$(dirname "$0")/.."
PARTS="clients other_server links many"

if [ "${1:-}" != --inside ]; then
  for t in ip dnsmasq udhcpc dhclient dhcpcd busybox python3 setpriv unshare; do
    command -v $t > /dev/null || { echo "missing: $t" >&2; exit 2; }
  done
  if [ -z "${BIN_DIR:-}" ]; then
    cargo build --locked --release -p ruddi-dhcpd -p ruddi-ctl || exit 2
    BIN_DIR=$PWD/target/release
  fi
  export BIN_DIR
  out=$(mktemp -d)
  pids=
  for part in ${*:-$PARTS}; do
    # The process namespace ends whatever a part leaves running.
    unshare --net --mount --pid --mount-proc --kill-child --fork \
      bash tools/dhcpd-test.sh --inside "$part" > "$out/$part" 2>&1 &
    pids="$pids $!"
  done
  failed=0
  for p in $pids; do wait "$p" || failed=1; done
  for part in ${*:-$PARTS}; do echo "== $part"; cat "$out/$part"; done
  rm -rf "${out:?}"
  if [ $failed = 0 ]; then echo "all passed"; else echo "FAILED"; fi
  exit $failed
fi

# ----- inside a namespace of its own: a bridge is the network -----

part=$2
FAILED=0
W=$(mktemp -d)
mkdir -p /run/netns "$W/run" "$W/state"
chmod 755 "$W"
chown nobody "$W/run" "$W/state"
mount -t tmpfs tmpfs /run/netns
ip link set lo up
ip link add br0 type bridge forward_delay 0 stp_state 0
ip link set br0 up

ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; FAILED=1; }
is() { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got '$2', want '$3'"; fi; }
has() { if printf '%s' "$2" | grep -q -- "$3"; then ok "$1"; else bad "$1: no '$3' in: $2"; fi; }
hasnt() { if printf '%s' "$2" | grep -q -- "$3"; then bad "$1: '$3' in: $2"; else ok "$1"; fi; }
# Waits until a command succeeds.
until_ok() {
  local secs=$1 end; shift
  end=$((SECONDS + secs))
  until "$@" > /dev/null 2>&1; do
    [ $SECONDS -ge $end ] && { bad "not within $secs s: $*"; return 1; }
    sleep 0.1
  done
}
mac() { printf '02:00:00:00:%02x:%02x' $(($1 / 256)) $(($1 % 256)); }
# A device on the network: NAME NUMBER [ADDRESS/PREFIX]
node() {
  ip netns add "$1"
  ip link add "v$1" type veth peer name eth0 netns "$1" address "$(mac "$2")"
  ip link set "v$1" master br0 up
  ip -n "$1" link set lo up
  ip -n "$1" link set eth0 up
  [ -z "${3:-}" ] || ip -n "$1" addr add "$3" dev eth0
}
on() { ip netns exec "$@"; }
# Background commands use `ip netns exec` itself: it becomes the command, so
# that $! is its process. Around a function it would be a subshell.

config() { # extra lines for the scope, for the end, and for [dhcp]
  cat > "$W/dhcpd.toml" <<E
schema = 1
[system]
hostname = "ruddi"
[dns]
local_domain = "home.arpa"
[dhcp]
enabled = true
${3:-}
[[dhcp.scopes]]
name = "lan"
interface = "eth0"
subnet = "192.168.50.0/24"
range_start = "192.168.50.100"
range_end = "192.168.50.199"
router = "192.168.50.1"
${1:-}
${2:-}
E
}
CAPS=-all,+net_bind_service,+net_raw
start_server() {
  # As on the device: not root, with these two capabilities only.
  ip netns exec srv setpriv --reuid nobody --regid nogroup --clear-groups \
    --bounding-set $CAPS --inh-caps $CAPS --ambient-caps $CAPS --no-new-privs \
    "$BIN_DIR/ruddi-dhcpd" --config "$W/dhcpd.toml" --state-dir "$W/state" \
    --run-dir "$W/run" >> "$W/log" 2>&1 &
  SERVER=$!
  until_ok 5 ctl status
}
ctl() { "$BIN_DIR/ruddictl" dhcp --dhcpd-socket "$W/run/dhcpd.sock" "$@" 2>&1; }
state() { ctl status | sed -n 's/^  State: *\(.*\) (for .*/\1/p' | head -1; }
serving() { [ "$(state)" = serving ]; }
silent() { state | grep -q '^silent'; }

# udhcpc's script: records what it got and sets the address.
cat > "$W/script" <<E
#!/bin/sh
case "\$1" in
  bound|renew)
    env > "$W/\$NODE.env"
    [ "\$1" = bound ] || echo renewed >> "$W/\$NODE.renewed"
    ip addr replace "\$ip/\$mask" dev "\$interface" ;;
  nak) echo nak >> "$W/\$NODE.nak" ;;
esac
E
chmod +x "$W/script"
# One lease: NODE [udhcpc options]. Prints the address.
lease() {
  local n=$1; shift
  : > "$W/$n.env"
  NODE=$n on "$n" udhcpc -i eth0 -n -q -t 5 -T 2 -s "$W/script" "$@" > "$W/$n.out" 2>&1
  sed -n 's/^ip=//p' "$W/$n.env"
}
got() { sed -n "s/^$2=//p" "$W/$1.env"; }

part_clients() {
  node srv 2 192.168.50.2/24
  node a 11; node b 12; node nas 13; node d 14; node e 15
  config 'exclude = ["192.168.50.150-192.168.50.199"]
    search = ["corp.example"]
    options = [{ code = 26, type = "u16", value = "1400" }]' '[[dhcp.hosts]]
    mac = "02:00:00:00:00:0d"
    name = "nas"
    ip = "192.168.50.10"'
  # An NTP server that always answers: version 4, stratum 2.
  ip netns exec srv python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('', 123))
while True:
    s.sendto(bytes([0x24, 2]) + bytes(46), s.recvfrom(100)[1])" &
  start_server
  until_ok 10 serving && ok "serves after the check for other servers"

  # udhcpc
  local first
  first=$(lease a -x hostname:Kitchen_TV -O search -O mtu -O ntpsrv)
  has "udhcpc gets an address" "$first" '^192\.168\.50\.1[0-4][0-9]$'
  is "netmask" "$(got a subnet)" 255.255.255.0
  is "router" "$(got a router)" 192.168.50.1
  is "DNS server" "$(got a dns)" 192.168.50.2
  is "domain" "$(got a domain)" home.arpa
  is "search list" "$(got a search)" "home.arpa corp.example"
  is "own option" "$(got a mtu)" 1400
  is "NTP server (option 42)" "$(got a ntpsrv)" 192.168.50.2
  is "the same address again" "$(lease a -x hostname:Kitchen_TV)" "$first"
  is "fixed address" "$(lease nas)" 192.168.50.10
  has "names" "$(ctl leases)" 'kitchen-tv'
  has "configured name" "$(ctl leases)" 'nas .*fixed'

  # ISC dhclient, with its own script replaced: it only sets the address.
  printf '#!/bin/sh\n[ -z "$new_ip_address" ] || ip addr replace $new_ip_address/24 dev $interface\n' > "$W/dhclient-script"
  chmod +x "$W/dhclient-script"
  dhc() { on b dhclient -v -sf "$W/dhclient-script" -lf "$W/b.leases" -pf "$W/b.pid" "$@" eth0 >> "$W/b.out" 2>&1; }
  touch "$W/b.leases"
  if dhc -1; then ok "dhclient gets a lease"; else bad "dhclient: $(tail -5 "$W/b.out")"; fi
  local bip; bip=$(sed -n 's/.*fixed-address \(.*\);/\1/p' "$W/b.leases" | tail -1)
  has "it answers to ping" "$(on srv busybox ping -c 1 -W 2 "$bip")" ' 0% packet loss'
  dhc -r
  sleep 0.3
  hasnt "dhclient releases it" "$(ctl leases)" "$bip "
  has "and it is remembered" "$(ctl leases --all)" "$bip .*ended"

  # dhcpcd: client identifier, and two messages instead of four
  sed -i 's/^router = .*/&\nrapid_commit = true/' "$W/dhcpd.toml"
  kill -HUP $SERVER
  until_ok 10 serving
  printf 'clientid\noption rapid_commit\nnohook resolv.conf\n' > "$W/dhcpcd.conf"
  local out
  out=$(on d timeout 20 dhcpcd -4 -1 -d -f "$W/dhcpcd.conf" eth0 2>&1)
  has "dhcpcd gets a lease" "$out" 'leased 192.168.50.1'
  hasnt "with two messages (Rapid Commit)" "$out" 'offered'
  on d dhcpcd -x eth0 > /dev/null 2>&1

  # Renewal goes straight to the server.
  NODE=e ip netns exec e udhcpc -i eth0 -f -s "$W/script" > "$W/e.out" 2>&1 &
  local udhcpc=$!
  until_ok 10 test -s "$W/e.env"
  kill -USR1 $udhcpc
  until_ok 10 test -f "$W/e.renewed" && ok "renewal"
  is "logged as a new lease only once" "$(grep -c "mac=$(mac 15)" "$W/log")" 1
  kill $udhcpc

  # Restart: leases survive.
  kill $SERVER; wait $SERVER; is "clean stop" $? 0
  start_server
  has "leases are back after a restart" "$(ctl leases)" "$first "
  until_ok 10 serving
  is "same address after a restart" "$(lease a)" "$first"

  # Known devices only, switched on while running.
  sed -i 's/^router = .*/&\nknown_clients_only = true/' "$W/dhcpd.toml"
  kill -HUP $SERVER
  sleep 0.5
  is "settings change without a break" "$(state)" serving
  is "unknown devices get nothing" "$(lease b -t 1 -T 1 -x hostname:visitor)" ""
  has "but are listed" "$(ctl status)" "$(mac 12)  visitor"
  is "known devices are served" "$(lease nas)" 192.168.50.10

  # Bad settings do not stop it.
  echo 'schema = "x"' > "$W/dhcpd.toml"
  kill -HUP $SERVER
  sleep 0.3
  is "keeps the old settings when the new ones are broken" "$(lease nas)" 192.168.50.10
  is "no problems reported" "$(cat "$W/run/diag.json")" "[]"
}

part_other_server() {
  node srv 2 192.168.50.2/24
  node router 1 192.168.50.1/24
  node a 11
  config
  router_on() {
    ip netns exec router dnsmasq --keep-in-foreground --port=0 --conf-file=/dev/null \
      --dhcp-range=192.168.50.20,192.168.50.30,1h --dhcp-leasefile="$W/dnsmasq" \
      --user=root --pid-file= > "$W/dnsmasq.log" 2>&1 &
    ROUTER=$!
    sleep 0.5
  }
  router_on
  is "scan finds the router" "$(on srv "$BIN_DIR/ruddi-dhcpd" scan --interface eth0 --secs 4)" 192.168.50.1
  start_server
  until_ok 10 silent && ok "stays silent while the router serves"
  has "it says which" "$(ctl status)" 'Other servers: 192.168.50.1$'
  has "the client gets the router's address" "$(lease a)" '^192\.168\.50\.[23][0-9]$'
  sleep 2
  has "problem is reported" "$(cat "$W/run/diag.json")" 'dhcp_other_server.*192.168.50.1'

  kill $ROUTER; wait $ROUTER
  ctl check > /dev/null
  until_ok 10 serving && ok "serves once the router stopped"
  has "and takes over the network" "$(lease a)" '^192\.168\.50\.1[0-9][0-9]$'
  sleep 2
  is "problem is gone" "$(cat "$W/run/diag.json")" "[]"

  # The router comes back in the first minutes.
  router_on
  until_ok 45 silent && ok "gives way again when the router comes back early"
  kill $ROUTER

  # Two servers on purpose.
  config '' '' 'ignore_other_servers = true'
  kill -HUP $SERVER
  router_on
  until_ok 10 serving && ok "serves next to another server if told to"
  sleep 2
  is "without complaint" "$(cat "$W/run/diag.json")" "[]"
}

part_links() {
  node srv 2
  node a 11; node squatter 12
  config 'lease_secs = 300' '[[dhcp.scopes]]
    name = "guests"
    interface = "eth1"
    subnet = "10.20.0.0/24"
    range_start = "10.20.0.10"
    range_end = "10.20.0.20"
    router = "0.0.0.0"'
  sed -i 's/"192.168.50.199"/"192.168.50.101"/' "$W/dhcpd.toml"
  start_server
  has "waits for an address" "$(state)" 'no address in 192.168.50.0/24'
  ip -n srv addr add 192.168.50.2/24 dev eth0
  until_ok 12 serving && ok "serves once it has one"

  # Somebody uses an address of the pool without asking.
  ip -n squatter addr add 192.168.50.100/24 dev eth0
  is "an address in use is not given out" "$(lease a)" 192.168.50.101

  # A second network appears.
  ip link add v1 type veth peer name eth1 netns srv
  ip link add v2 type veth peer name eth1 netns a
  ip link add br1 type bridge forward_delay 0 stp_state 0
  ip link set v1 master br1 up
  ip link set v2 master br1 up
  ip link set br1 up
  ip -n srv addr add 10.20.0.1/24 dev eth1
  ip -n srv link set eth1 up
  ip -n a link set eth1 up
  guests() { ctl status | grep -A 1 guests | grep -q serving; }
  until_ok 12 guests && ok "second scope"
  NODE=a on a udhcpc -i eth1 -n -q -s "$W/script" > /dev/null 2>&1
  has "with its own addresses" "$(got a ip)" '^10\.20\.0\.[12][0-9]$'
  is "and no router if it has none" "$(got a router)" ""

  # Cable out and in.
  ip link set vsrv down
  sleep 2.5
  is "cable out" "$(state)" "no cable or no Wi-Fi connection"
  ip link set vsrv up
  sleep 2.5
  has "cable in: looks for other servers first" "$(state)" 'looking'
  until_ok 10 serving && ok "then serves"
  ip -n srv link del eth0
  sleep 2.5
  has "interface gone" "$(state)" 'no network interface'
  hasnt "nothing crashed" "$(cat "$W/log")" 'panicked'
}

part_many() {
  # A house after a power cut: everything asks at once.
  node srv 2 192.168.50.2/24
  local n=60 i
  config 'lease_secs = 3600'
  sed -i "s/\"192.168.50.199\"/\"192.168.50.$((99 + n))\"/" "$W/dhcpd.toml"
  for i in $(seq $n); do node "c$i" $((256 + i)); done
  start_server
  until_ok 10 serving
  local t=$SECONDS pids=
  for i in $(seq $n); do lease "c$i" > /dev/null & pids="$pids $!"; done
  wait $pids
  is "$n devices at once, addresses" "$(cat "$W"/c*.env | sed -n 's/^ip=//p' | sort -u | wc -l)" $n
  ok "took $((SECONDS - t)) s"
  has "all are in use" "$(ctl status)" "$n of $n in use"
  node late 9
  is "one more gets nothing" "$(lease late -t 2)" ""
  sleep 2.2
  has "that is reported" "$(cat "$W/run/diag.json")" dhcp_pool_full
  is "a known one still renews" "$(lease c1)" "$(got c1 ip)"
  echo "memory of ruddi-dhcpd: $(awk '/VmRSS|VmHWM/ {printf "%s %s kB  ", $1, $2}' /proc/$SERVER/status)"
}

"part_$part"
if [ $FAILED = 1 ]; then echo "--- log"; cat "$W/log"; fi
rm -rf "${W:?}"
exit $FAILED
