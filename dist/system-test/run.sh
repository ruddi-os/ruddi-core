#!/bin/sh
# Runs inside the system-test container (see Dockerfile): boots the ruddi-core
# pieces the way the image does, changes settings through ruddictl, and checks
# what the DNS daemon answers. Prints one line per check; exits 1 if any fail.
set -u
failures=0
pass() { echo "ok    $1"; }
fail() {
  echo "FAIL  $1"
  failures=$((failures + 1))
}
check() { # check <description> <command...>
  d=$1
  shift
  if "$@" > /dev/null 2>&1; then pass "$d"; else fail "$d"; fi
}
eventually() { # eventually <seconds> <description> <command...>
  t=$1 d=$2
  shift 2
  i=0
  while [ "$i" -lt "$((t * 4))" ]; do
    if "$@" > /dev/null 2>&1; then
      pass "$d"
      return
    fi
    sleep 0.25
    i=$((i + 1))
  done
  fail "$d"
}
set_upstreams() { # set_upstreams <toml array> < config > config
  awk -v new="$1" '
    skip { if ($0 ~ /^ *\] *$/) skip = 0; next }
    /^upstreams = \[/ { print "upstreams = " new; if ($0 !~ /\] *$/) skip = 1; next }
    { print }'
}

answer() { # answer <name> <expected address> (asks dnsd for A)
  nslookup -type=a "$1" 127.0.0.1 2> /dev/null | grep -q "^Address: $2\$"
}
rcode() { # rcode <name> <NXDOMAIN|SERVFAIL|REFUSED>
  nslookup -type=a "$1" 127.0.0.1 2>&1 | grep -q "$2"
}
mode_owner() { # mode_owner <path> <octal mode> <user:group>
  [ "$(stat -c '%a %U:%G' "$1")" = "$2 $3" ]
}

mkdir -p /run/test /data
: > /run/test/systemctl.log

echo "== boot"
# systemd-tmpfiles, from the shipped file ('d' lines only, as used there)
grep '^d ' /usr/lib/tmpfiles.d/ruddi-core.conf | while read -r _t path mode user group _age; do
  mkdir -p "$path" && chmod "$mode" "$path" && chown "$user:$group" "$path"
done
check "tmpfiles: /data/lists belongs to ruddi-dns" mode_owner /data/lists 755 ruddi-dns:ruddi-dns
check "tmpfiles: /data/lists/src belongs to ruddi-dns" mode_owner /data/lists/src 755 ruddi-dns:ruddi-dns

/usr/bin/ruddi-sysd restore-time > /run/test/restore-time.log 2>&1
check "ruddi-restore-time exits 0 (no CAP_SYS_TIME here, only a warning)" [ $? -eq 0 ]

/usr/bin/ruddi-sysd prepare-network > /run/test/prepare-network.log 2>&1
check "ruddi-network-setup (prepare-network) exits 0" [ $? -eq 0 ]
check "dnsd.toml written, root:ruddi-dns 0640" mode_owner /run/ruddi/dnsd.toml 640 root:ruddi-dns
check "dnsd.toml has the 8 default upstreams, all encrypted" \
  sh -c 'grep -E "^ *\"(tls|https)://" /run/ruddi/dnsd.toml | wc -l | grep -qx 8'
check "wired network file written" grep -q '^\[Match\]' /run/systemd/network/10-ruddi-wired.network
check "hostname set to ruddi" [ "$(hostname)" = ruddi ]

/usr/bin/ruddi-sysd serve > /run/test/sysd.log 2>&1 &
sysd=$!
eventually 10 "ruddi-sysd serves its socket" test -S /run/ruddi/sysd.sock
check "ruddictl ping" ruddictl ping
check "ruddictl status" ruddictl status
check "ruddictl diag" ruddictl diag
check "fresh config.toml stored in /data/config" test -s /data/config/config.toml

# Stand-ins for RuntimeDirectory= and ruddi-dnsd-control.socket: without
# systemd, dnsd binds its control socket itself in its runtime directory.
mkdir -p /run/ruddi-dnsd && chown ruddi-dns:ruddi-dns /run/ruddi-dnsd
su -s /bin/sh -c 'exec /usr/bin/ruddi-dnsd --control /run/ruddi-dnsd/dnsd.sock' ruddi-dns \
  > /run/test/dnsd.log 2>&1 &
dnsd=$!
echo "$dnsd" > /run/test/ruddi-dnsd.pid
eventually 10 "ruddi-dnsd answers localhost" answer localhost 127.0.0.1
check "ruddi-dnsd runs as ruddi-dns" [ "$(stat -c %U /proc/$dnsd)" = ruddi-dns ]
check "ruddi-dnsd read the CA bundle for its encrypted upstreams" \
  sh -c '! grep -q "encrypted upstreams cannot be used" /run/test/dnsd.log'
check "ruddi-dnsd serves its control socket" test -S /run/ruddi-dnsd/dnsd.sock
check "query history in /data/history, group ruddi-api" \
  sh -c '[ "$(stat -c %G /data/history/history.db)" = ruddi-api ]'
eventually 10 "ruddi-dnsd writes its diagnostics for sysd" \
  grep -q '^\[' /run/ruddi-dnsd/diag.json
# The web API, binding its ports itself (no ruddi-apid.socket here) and
# using dnsd's control socket from its stand-in place.
# A one-page stand-in for the web UI (the update health check needs one).
mkdir -p /run/ruddi-apid /test/ui && chown ruddi-api:ruddi-api /run/ruddi-apid
echo '<!doctype html><title>RuDDI</title>' > /test/ui/index.html
su -s /bin/sh -c 'exec /usr/bin/ruddi-apid --ui /test/ui --https 0.0.0.0:443 --http 0.0.0.0:80 --dnsd /run/ruddi-dnsd/dnsd.sock' \
  ruddi-api > /run/test/apid.log 2>&1 &
apid=$!
eventually 20 "ruddi-apid answers the health check on port 80" \
  sh -c 'wget -qO- http://127.0.0.1/healthz | grep -qx ok'
check "port 80 sends browsers to HTTPS" \
  sh -c "printf 'GET /setup HTTP/1.1\r\nHost: ruddi\r\nConnection: close\r\n\r\n' | nc 127.0.0.1 80 | grep -qi '^location: https://ruddi/setup'"
check "port 80 refuses a sign-in in plain text" \
  sh -c "printf 'POST /api/v1/auth/login HTTP/1.1\r\nHost: ruddi\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}' | nc 127.0.0.1 80 | head -n 1 | grep -q ' 403 '"
check "ruddi-apid keeps its accounts and certificate in /data/api, for itself" \
  sh -c '[ "$(stat -c "%a %U" /data/api)" = "700 ruddi-api" ] && [ -n "$(ls /data/api)" ]'
own=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
check "own name ruddi.home.arpa -> $own" answer ruddi.home.arpa "$own"
check "dotless name is NXDOMAIN" rcode printer NXDOMAIN
check "private reverse name is not forwarded (NXDOMAIN)" \
  sh -c 'nslookup 10.99.88.77 127.0.0.1 2>&1 | grep -q NXDOMAIN'

echo "== settings through ruddictl"
cat > /test/www/ads.txt << 'EOF'
# test list
0.0.0.0 tracker.example
ads.example
||doubleclick.example^
EOF
nc -lk -s 127.0.0.1 -p 8080 -e /test/list-server.sh &
ruddictl config show > /tmp/now.toml
set_upstreams '[]' < /tmp/now.toml | sed \
  -e 's|^lists = \[\]|lists = [{ name = "ads", url = "http://127.0.0.1:8080/ads.txt" }]|' \
  -e 's|^records = \[\]|records = [{ name = "nas", type = "A", value = "192.168.1.10" }]|' \
  > /tmp/new.toml
check "test config differs from the stored one" sh -c '! cmp -s /tmp/now.toml /tmp/new.toml'
check "ruddictl config check accepts it" ruddictl config check /tmp/new.toml
check "ruddictl config apply" ruddictl config apply /tmp/new.toml
check "sysd reloaded dnsd" grep -q 'try-reload-or-restart ruddi-dnsd.service' /run/test/systemctl.log
check "sysd started the list download" grep -q 'start ruddi-lists.service' /run/test/systemctl.log
eventually 5 "local record nas.home.arpa -> 192.168.1.10" answer nas.home.arpa 192.168.1.10
eventually 15 "list downloaded and compiled (lists.rbl, owned by ruddi-dns)" \
  sh -c '[ "$(stat -c %U /data/lists/lists.rbl)" = ruddi-dns ]'
check "last good copy kept in /data/lists/src/ads.list" test -s /data/lists/src/ads.list
check "ruddi-lists.service exited 0" grep -qx 'exit 0' /run/test/ruddi-lists.service.log
eventually 10 "listed tracker.example -> 0.0.0.0" answer tracker.example 0.0.0.0
check "listed ads.example -> 0.0.0.0" answer ads.example 0.0.0.0
check "subtree rule blocks x.doubleclick.example" answer x.doubleclick.example 0.0.0.0
check "unlisted name without upstreams -> SERVFAIL" rcode www.unlisted.example SERVFAIL

echo "== a bad config is refused and changes nothing"
ruddictl config show > /tmp/before.toml
set_upstreams '["dns.example"]' < /tmp/before.toml > /tmp/bad.toml
check "ruddictl config apply refuses an upstream that is a name" sh -c '! ruddictl config apply /tmp/bad.toml'
ruddictl config show > /tmp/after.toml
check "stored config unchanged" cmp -s /tmp/before.toml /tmp/after.toml
check "local record still answered" answer nas.home.arpa 192.168.1.10

echo "== a broken list download keeps the last good copy"
mv /test/www/ads.txt /test/www/gone.txt
: > /run/test/ruddi-lists.service.log
/usr/bin/systemctl --no-block start ruddi-lists.service
eventually 15 "ruddi-lists.service finished" grep -q '^exit ' /run/test/ruddi-lists.service.log
check "tracker.example still blocked" answer tracker.example 0.0.0.0

echo "== DHCP"
check "DHCP is off: no settings file for it" [ ! -e /run/ruddi/dhcpd.toml ]
check "ruddi-dhcpd was not started" sh -c '! grep -q dhcpd /run/test/systemctl.log'
subnet=$(ip -4 route show dev eth0 scope link | awk '{print $1; exit}')
base=${own%.*}
ruddictl config show > /tmp/now.toml
# Only the invented device could get an address, so nobody else is served.
awk -v subnet="$subnet" -v base="$base" '
  /^\[/ { dhcp = ($0 == "[dhcp]") }
  dhcp && /^enabled = / { print "enabled = true"; next }
  dhcp && /^scopes = / {
    printf "scopes = [{ name = \"lan\", interface = \"eth0\", subnet = \"%s\", ", subnet
    printf "range_start = \"%s.200\", range_end = \"%s.201\", ", base, base
    print "router = \"0.0.0.0\", known_clients_only = true }]"; next }
  dhcp && /^hosts = / {
    printf "hosts = [{ mac = \"02:00:00:00:00:01\", name = \"printer\", ip = \"%s.210\" }]\n", base; next }
  { print }' /tmp/now.toml > /tmp/dhcp.toml
check "ruddictl config apply turns DHCP on" ruddictl config apply /tmp/dhcp.toml
check "dhcpd.toml written, root:ruddi-dhcp 0640" mode_owner /run/ruddi/dhcpd.toml 640 root:ruddi-dhcp
check "ruddi-dhcp can read it" su -s /bin/sh -c '/usr/bin/ruddi-dhcpd --check' ruddi-dhcp
check "sysd started ruddi-dhcpd" grep -q 'reload-or-restart ruddi-dhcpd.service' /run/test/systemctl.log
# As root here: a container cannot pass on CAP_NET_RAW without more tools
# (tools/dhcpd-test.sh runs it with the unit's two capabilities).
mkdir -p /run/ruddi-dhcpd
/usr/bin/ruddi-dhcpd > /run/test/dhcpd.log 2>&1 &
dhcpd=$!
eventually 5 "ruddictl dhcp status" ruddictl dhcp status
eventually 15 "serving after the check for other servers" \
  sh -c 'ruddictl --json dhcp status | grep -q "\"active\""'
eventually 10 "dnsd knows the device: printer.home.arpa -> $base.210" answer printer.home.arpa "$base.210"
check "and its reverse name" sh -c "nslookup $base.210 127.0.0.1 | grep -q printer.home.arpa"
check "other users are refused" sh -c '! su -s /bin/sh -c "ruddictl dhcp leases" nobody'
check "ruddictl config apply turns DHCP off" ruddictl config apply /tmp/now.toml
check "settings file is gone" [ ! -e /run/ruddi/dhcpd.toml ]
check "sysd stopped ruddi-dhcpd" grep -q 'stop ruddi-dhcpd.service' /run/test/systemctl.log
kill -TERM "$dhcpd"
wait "$dhcpd"
check "ruddi-dhcpd stops cleanly on SIGTERM" [ $? -eq 0 ]

echo "== shutdown"
kill -TERM "$apid"
wait "$apid"
check "ruddi-apid stops cleanly on SIGTERM" [ $? -eq 0 ]
kill -TERM "$dnsd" "$sysd"
wait "$dnsd"
check "ruddi-dnsd stops cleanly on SIGTERM" [ $? -eq 0 ]
check "cache snapshot saved at stop, only for ruddi-dns" \
  sh -c 'test -s /data/state/dnsd/cache.bin && [ "$(stat -c "%a %U" /data/state/dnsd/cache.bin)" = "600 ruddi-dns" ]'
check "query history flushed at stop" \
  sh -c '[ "$(stat -c %s /data/history/history.db)" -gt 0 ] && ! grep -qi "history.*\(error\|failed\)" /run/test/dnsd.log' 
wait "$sysd"
check "ruddi-sysd stops cleanly on SIGTERM" [ $? -eq 0 ]

if [ "$failures" -ne 0 ]; then
  echo
  for f in /run/test/*.log; do
    echo "---- $f"
    tail -n 30 "$f"
  done
  echo "$failures check(s) failed"
  exit 1
fi
echo "all checks passed"
