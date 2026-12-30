#!/bin/bash
# DNSSEC through ruddi-dnsd, as validating clients see it. An authoritative
# server (BIND's named, on loopback) has a signed test root, a signed
# top-level domain `fixture` and an unsigned domain below it, like `com`
# and `githubusercontent.com`. dnsd forwards to it, and two validating
# clients ask dnsd: delv, which walks down from the root itself, and
# unbound as a validating forwarder (what systemd-resolved does with
# DNSSEC=allow-downgrade). Signed answers must validate, the unsigned
# domain must be proven insecure, and nothing may come back bogus.
# Needs bind9 (named, dnssec-keygen, dnssec-signzone), bind9-dnsutils (delv,
# dig), unbound and python3; nothing leaves loopback. About 10 seconds.
#   bash tools/dnssec-test.sh
# BIN_DIR: use this ruddi-dnsd instead of building one.
set -u
cd "$(dirname "$0")/.."
for t in named dnssec-keygen dnssec-signzone delv dig unbound python3; do
  command -v $t > /dev/null || { echo "missing: $t" >&2; exit 2; }
done
if [ -z "${BIN_DIR:-}" ]; then
  cargo build --locked -p ruddi-dnsd || exit 2
  BIN_DIR=$PWD/target/debug
fi
BIN_DIR=$(cd "$BIN_DIR" && pwd)

# Three loopback ports that are free for both UDP and TCP.
read -r AUTH DNSD UNBOUND <<< "$(python3 -I - <<'P'
import socket
ports = []
while len(ports) < 3:
    t = socket.socket(); t.bind(("127.0.0.1", 0)); port = t.getsockname()[1]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.bind(("127.0.0.1", port))
        if port not in ports:
            ports.append(port)
    except OSError:
        pass
    t.close(); u.close()
print(*ports)
P
)"
FAILED=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; FAILED=1; }
W=$(mktemp -d)
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2> /dev/null; done
  wait 2> /dev/null
  [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "${W:?}"
}
trap cleanup EXIT
cd "$W"

soa() {
  printf '$TTL 300\n%s SOA ns.fixture. host.fixture. 1 3600 600 86400 60\n%s NS ns.fixture.\n' "$1" "$1"
}
# Unsigned, below the signed `fixture` (no DS for it there).
{ soa insecure.fixture.; echo "raw.insecure.fixture. A 11.53.0.8"; } > insecure.db
{
  soa fixture.
  echo "ns.fixture. A 127.0.0.1"
  echo "host.fixture. A 11.53.0.7"
  echo "host.fixture. AAAA 2a0f:53::7"
  echo "insecure.fixture. NS ns.fixture."
} > fixture.db
{
  soa .
  echo "fixture. NS ns.fixture."
  echo "ns.fixture. A 127.0.0.1"
} > root.db
sign() {
  local zone=$1 file=$2 key
  key=$(dnssec-keygen -q -K . -a ECDSAP256SHA256 -f KSK -n ZONE "$zone") || exit 2
  cat "$key.key" >> "$file"
  dnssec-signzone -q -z -K . -d . -o "$zone" -f "$file.signed" "$file" "$key" > /dev/null || exit 2
  echo "$key"
}
sign fixture. fixture.db > /dev/null
cat dsset-fixture. >> root.db
rootkey=$(sign . root.db)
read -r flags proto alg pub <<< "$(awk '$3 == "DNSKEY" {k = ""; for (i = 7; i <= NF; i++) k = k $i; print $4, $5, $6, k; exit}' "$rootkey.key")"
echo "trust-anchors { \".\" static-key $flags $proto $alg \"$pub\"; };" > anchor.conf
printf 'trust-anchor: ". DNSKEY %s %s %s %s"\n' "$flags" "$proto" "$alg" "$pub" > anchor.unbound

cat > named.conf <<C
options {
  directory "$W";
  listen-on port $AUTH { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation no;
  querylog yes;
  pid-file none;
};
zone "." { type primary; file "root.db.signed"; };
zone "fixture" { type primary; file "fixture.db.signed"; };
zone "insecure.fixture" { type primary; file "insecure.db"; };
C
named -g -c "$W/named.conf" > named.log 2>&1 &
PIDS+=($!)

cat > dnsd.toml <<C
[dns]
listen = ["127.0.0.1:$DNSD"]
upstreams = ["127.0.0.1:$AUTH"]
C
mkdir -p run state history
"$BIN_DIR/ruddi-dnsd" --config dnsd.toml --lists "$W/none.rbl" --control "$W/run/dnsd.sock" \
  --history "$W/history/history.db" --snapshot "$W/state/cache.bin" --diag "$W/run/diag.json" \
  --dhcpd-socket "$W/run/dhcpd.sock" > dnsd.log 2>&1 &
PIDS+=($!)

cat > unbound.conf <<C
server:
  interface: 127.0.0.1@$UNBOUND
  do-ip6: no
  username: ""
  chroot: ""
  directory: "$W"
  pidfile: ""
  use-syslog: no
  logfile: ""
  do-not-query-localhost: no
  module-config: "validator iterator"
  include: "$W/anchor.unbound"
  val-log-level: 2
forward-zone:
  name: "."
  forward-addr: 127.0.0.1@$DNSD
C
unbound -d -c unbound.conf > unbound.log 2>&1 &
PIDS+=($!)

for _ in $(seq 50); do
  dig +short +tries=1 +time=1 -p "$DNSD" @127.0.0.1 host.fixture A | grep -q 11.53.0.7 && break
  sleep 0.2
done

# delv: <name> <type> <expected line>
delv_says() {
  local out
  out=$(delv -a anchor.conf +root=. -p "$DNSD" @127.0.0.1 "$1" "$2" 2>&1)
  grep -q "^; $3" <<< "$out" && ok "delv $1 $2: $3" || bad "delv $1 $2: $(head -3 <<< "$out" | tr '\n' ' ')"
}
delv_says host.fixture A "fully validated"
delv_says host.fixture AAAA "fully validated"
delv_says fixture SOA "fully validated"
delv_says nothere.fixture A "negative response, fully validated"
delv_says raw.insecure.fixture A "unsigned answer"

# unbound: <name> <type> <rcode> <ad or -> <answer>
unbound_says() {
  local out flags
  out=$(dig +dnssec +tries=1 +time=3 -p "$UNBOUND" @127.0.0.1 "$1" "$2")
  flags=$(grep -o 'flags: [a-z ]*' <<< "$out" | grep -qw ad && echo ad || echo -)
  if grep -q "status: $3" <<< "$out" && grep -q "$5" <<< "$out" && [ "$flags" = "$4" ]; then
    ok "unbound $1 $2: $3 $4"
  else
    bad "unbound $1 $2: $(grep -E 'status|flags' <<< "$out" | tr '\n' ' ')"
  fi
}
unbound_says host.fixture A NOERROR ad 11.53.0.7
unbound_says nothere.fixture A NXDOMAIN ad 'AUTHORITY: [1-9]'
unbound_says raw.insecure.fixture A NOERROR - 11.53.0.8
if grep -qiE 'validation failure|bogus' unbound.log; then
  bad "unbound: $(grep -iE 'validation failure|bogus' unbound.log | head -3)"
fi

# Short local names stay local; only zone questions go upstream.
local_rcode=$(dig +tries=1 +time=2 -p "$DNSD" @127.0.0.1 printer A | grep -o 'status: [A-Z]*')
if [ "$local_rcode" = "status: NXDOMAIN" ] && ! grep -q 'query: printer ' named.log; then
  ok "dnsd printer A: answered locally"
else
  bad "dnsd printer A: $local_rcode, $(grep -c 'query: printer ' named.log) times upstream"
fi

if [ "$FAILED" != 0 ]; then
  echo "--- dnsd"; tail -20 dnsd.log
  echo "--- named"; grep -E 'error|not loaded' named.log | tail -10
fi
exit "$FAILED"
