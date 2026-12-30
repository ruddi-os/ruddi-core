# ruddi-dnsd

The DNS daemon (milestone M3): a filtering, caching forwarder with a local
zone. It runs as the unprivileged user `ruddi-dns` and only holds
`CAP_NET_BIND_SERVICE` (for port 53).

## What happens to a query

In this order; the first step that answers wins.

1. **Not a query** (a response, or under 12 bytes): dropped without an
   answer, so the daemon cannot be used to reflect traffic. Unparseable
   queries get `FORMERR`.
2. **Client allowed?** `dns.allow_clients` (default: loopback, private,
   link-local and CGNAT ranges), and with `dns.allow_local_networks` (on)
   also the networks of the device's own interfaces, such as the home's
   public IPv6 /64, so every device on the same wire can ask. Only
   networks of at least /16 (IPv4) or /48 (IPv6) count; the list is read
   every 30 s. Others get `REFUSED` with EDE 18. The time server of the
   device (`[time] serve_lan`) answers the same clients.
3. **Rate limit**: a token bucket per client address,
   `dns.rate_limit_per_minute` (default 1000, 0 is off). Over the limit:
   `REFUSED` with EDE 18.
4. **Who is asking** (see "Clients and groups"): the client's groups come
   from its MAC address, IP address, host name or network.
5. **Message checks**: opcode other than QUERY gets `NOTIMP`; anything but one
   question gets `FORMERR`; EDNS version above 0 gets `BADVERS`. Class other
   than IN, `AXFR` and `IXFR` get `REFUSED`. `ANY` gets the short RFC 8482
   answer (`HINFO "RFC8482"`).
6. **Special-use names**: `localhost` answers 127.0.0.1 / ::1; `invalid`,
   `test`, `local`, `onion`, `alt` never exist. Always on. `local` and
   `test` are the exception when they are configured here: names in
   `dns.local_domain` (for example `local` or `lab.test`) are answered from
   the local zone, and names in a conditional forwarder's zone (for example
   `corp.local`) go to its servers. `localhost`, `invalid`, `onion` and
   `alt` can be neither the local domain nor a forwarder zone. The special
   domains below keep devices on this resolver; each has its own switch in
   `[dns.special]`, all on by default, and `dns.special_domains = false`
   turns all three off:
   - `doh_canary`: `use-application-dns.net` gets `NXDOMAIN`, so Firefox
     does not turn on its own DNS over HTTPS;
   - `private_relay`: `mask.icloud.com` and `mask-h2.icloud.com` get
     `NXDOMAIN`, so Apple devices say iCloud Private Relay is off on this
     network (turn it off to let Private Relay work, around the filter);
   - `resolver_arpa`: `resolver.arpa` gets an empty answer, so devices are
     not pointed to another encrypted resolver (RFC 9462).
7. **The device's own name**: `<hostname>` and `<hostname>.<local_domain>`
   answer with the address the query was sent to (so each network gets the
   address it can reach), otherwise the first non-loopback interface address.
8. **Local zone**: `dns.records` (A, AAAA, CNAME, PTR, MX, SRV, TXT) under
   `dns.local_domain` (default `home.arpa`). Names without a dot are relative
   to the local domain. Every A/AAAA record gets a PTR record automatically,
   unless an explicit PTR exists. CNAME chains inside local data are followed.
   A CNAME to a name outside the local domain (`shop` → `shop.example.com`)
   is followed once through steps 10 to 12, as if the device had asked for
   the target, so the answer holds the CNAME and the target's addresses;
   the target's lists and rules apply. Asking for the CNAME type itself
   gets the CNAME only.
   Names in the local domain that do not exist get `NXDOMAIN`; the domain
   itself and names with children get an empty answer.
   Devices that got their address from `ruddi-dhcpd` are in the local domain
   too, with a reverse name, unless `dns.records` has the name (see "Names of
   DHCP devices").
9. **Private reverse names** (RFC 6303: 10/8, 172.16/12, 192.168/16,
   127/8, 169.254/16, fc00::/7, fe80::/10 and more) that are not local:
   `NXDOMAIN`, never forwarded, unless a conditional forwarder covers them
   (step 12). **Dotless names** (`nas`, `printer`): `NXDOMAIN`, not
   forwarded, except the questions a validating resolver asks of a
   top-level domain on its way down from the root (`com DS`, `com DNSKEY`;
   types NS, SOA, DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS,
   CDNSKEY). A local answer to those has no signatures, and a validating
   client (systemd-resolved with `DNSSEC=allow-downgrade`, for example)
   would then reject every name in that domain.
10. **Policy** for the client's groups (see "Clients and groups"): pause,
    allow rules, deny rules, lists, regex rules. A blocked name is answered
    here; upstream is not asked.
11. **Conditional forwarders** (`dns.forwarders`): a name in one of their
    zones goes to that zone's servers instead of the upstreams.
12. **Forward** to `dns.upstreams`, through the cache (see "Upstreams"
    below). Without the setting the upstreams are two providers, each over
    DNS over TLS and DNS over HTTPS, interleaved: Quad9
    (`dns.quad9.net` at `9.9.9.9`, `149.112.112.112`, `2620:fe::fe`,
    `2620:fe::9`) and Cloudflare's malware-blocking service
    (`security.cloudflare-dns.com` at `1.1.1.2`, `1.0.0.2`,
    `2606:4700:4700::1112`, `2606:4700:4700::1002`). So a fresh device
    resolves names (list downloads) before anyone configures it, also
    where one provider refuses service (Quad9 refuses all of France since
    2026-11-24) or a network blocks port 853. DHCP-provided servers are not
    used: they often lead back to this device and make a loop.
    `upstreams = []` answers only local names.
13. **CNAME inspection** (`dns.cname_inspection`): each name in the answer's
    CNAME chain, and the target name of each HTTPS or SVCB record (RFC 9460,
    which can point to a tracker the same way and carry its addresses as
    hints), goes through the client's policy; a blocked one blocks the
    whole answer. At most 16 names per answer. A name let through by an
    allow rule or list is never blocked this way.
14. **Rebinding protection** (`dns.rebinding_protection`): a public name whose
    answer contains a private, loopback or link-local address is blocked
    with EDE 17. Zones in `dns.rebinding_allow` and conditional forwarder
    zones are exempt (for example a router's own domain).

## Clients and groups

A group is a set of filtering choices: which list subscriptions apply,
which rules, and how blocked names are answered. `default` is built in;
`dns.groups` adds up to 63 more. Every client is in `default` unless a
`dns.clients` entry says otherwise (an entry's `groups` replaces `default`;
list it to keep it).

- **Which entry**: MAC address first, then an exact IP address, then a host
  name (from local records or DHCP), then the narrowest network prefix. No match:
  `default`.
- **MAC addresses** come from the kernel's neighbour table (over netlink,
  every 15 s, and before the first query from an address that is not in it
  is answered) or from the DHCP lease. They work for clients on the same
  network, over IPv4 and IPv6. If an entry depends on it and the table does
  not have the client yet, the client is asked first (an empty datagram to
  UDP port 9 makes the kernel do it) and its query waits up to 0.15 s, so a
  device does not leave its group with a new IPv6 address. If the table
  cannot be read, the last one stays.
- **Host names from DHCP** are chosen by the device itself, unless
  `dhcp.hosts` names it. Use the MAC or a fixed address for an entry that
  restricts a device.
- **Behind a router**: queries a router forwards all come from the router's
  address. For routers listed in `dns.trusted_routers`, the EDNS Client
  Subnet option (a /32 or /128) and the MAC option (code 65001, 6 bytes or
  text) name the real client. From anyone else those options are ignored,
  and they are never passed upstream.

The policy for a name, in order:

1. **Paused**: a global pause, or a pause of every group the client is in,
   lets the name through.
2. **Allow rules** (exact, subtree or regex) let it through. Allow rules and
   allow lists of a paused group still apply: a pause never blocks more.
3. **Deny rules**, exact and subtree, block it.
4. **Lists** subscribed by the client's groups: an allow list wins over a
   block list.
5. **Deny rules**, regex, block it.

Rules (`dns.rules`, up to 10,000, of which 1,000 regex): a rule can be
limited to record types (`qtypes`), a regex rule can be inverted (block what
does not match), and a deny rule can choose its own answer (`reply`: a
response mode or an IP address). Regexes are case-insensitive, at most 256
characters, compiled with a size limit so no rule can make matching slow.

## Pause

`ruddictl dns pause [5m] [--group G]` (through the control socket)
turns filtering off for everyone or for one group, until resumed or until
the time runs out (at most a week). Pauses live in memory: a restart ends
them.

## Conditional forwarders

`dns.forwarders` (up to 64, each up to 4 servers in the same syntax as
upstreams) send a domain (`lan`, `corp.example`) or the reverse names of a
network (`192.168.1.0/24`) to their own servers, usually a router. The
longest matching zone wins. A private reverse zone covered by a forwarder
is forwarded instead of answered locally. Dotless names are still not
forwarded, apart from the top-level questions above.

## Blocked answers

`dns.response_mode`:

| Mode | A / AAAA | Other types |
|---|---|---|
| `null` (default) | `0.0.0.0` / `::` | empty answer |
| `nxdomain` | `NXDOMAIN` | `NXDOMAIN` |
| `nodata` | empty answer | empty answer |
| `refused` | `REFUSED` | `REFUSED` |
| `ip` | the address in `dns.response_ip` (one IPv4, one IPv6); empty answer for a family not given | empty answer |

TTL `dns.block_ttl` (default 2 seconds, so an unblocked name works again
almost at once). Every blocked answer carries EDE 15 (Blocked) with the
list name, or EDE 17 (Filtered) for rebinding protection, for clients that
send EDNS.

## Lists

`[[dns.lists]]` subscriptions (`name`, `url`, `kind = "block"|"allow"`,
`enabled`). Formats and matching are in [blocklists.md](blocklists.md): hosts
files and plain domains match the name exactly, `||name^` matches the name and
everything under it, and allow rules beat block rules.

`ruddi-listc update` (from `ruddi-lists.timer`: 3 minutes after boot, then
daily with a random delay up to an hour; sysd also starts it when the
subscriptions change):

- downloads each enabled list (`http://` with a built-in client; `https://`
  with the image's `curl`, `--proto =https --tlsv1.2`), at most 64 MiB and
  120 s each; `curl` tries 3 more times, 5 seconds apart, after a short
  failure (a name not found, a refused connection, a timeout, HTTP 408, 429
  or 5xx), not after a 404 or a bad certificate;
- keeps a download only if it contains at least one rule, so an error page
  never replaces a good list; the last good copy stays in
  `/data/lists/src/<name>.list`;
- compiles every copy into `/data/lists/lists.rbl` (renamed into place) when
  something changed.

`ruddi-dnsd` checks the file every 5 seconds and loads a new one without a
restart. Turning a subscription on or off needs no download: the compiled
file holds all of them and the daemon applies the enabled ones. Policy is
applied when an answer is served, so a cached answer is blocked as soon as
its name is listed.

## Upstreams

Each entry of `dns.upstreams` is one of:

| Form | Transport |
|---|---|
| `tls://9.9.9.9#dns.quad9.net`, `tls://[2620:fe::fe]:853#dns.quad9.net` | DNS over TLS (RFC 7858), port 853 unless given |
| `https://1.1.1.2/dns-query#security.cloudflare-dns.com` | DNS over HTTPS (RFC 8484) over HTTP/2, port 443 unless given, path `/dns-query` unless given |
| `9.9.9.9`, `9.9.9.9:53`, `[2620:fe::fe]:53` | plain DNS: UDP, TCP when the answer is truncated |

The address is always an IP address, so reaching an upstream never needs a
lookup. The name after `#` is what the server's certificate must be valid
for (a DNS name, or an IP address for servers whose certificate lists it);
for DNS over HTTPS it is also the host in the request. Up to 16 entries.

- **Certificates** are checked against the CA bundle
  `/etc/ssl/certs/ca-certificates.crt` (`--ca-file`), read once when the
  first encrypted upstream is configured. No fallback to plain DNS and no
  "opportunistic" mode: an upstream with a bad certificate fails like one
  that is down (and is logged and marked, see "Health" below).
- **TLS**: rustls with aws-lc-rs, TLS 1.3 and 1.2 only, the post-quantum
  key exchange X25519MLKEM768 offered first. Session resumption is on;
  0-RTT is off (it can be replayed).
- **Clock behind**: a Pi has no battery-backed clock. After a power cut it
  starts at the time saved at the last shutdown and is behind until NTP
  has run, while servers renew their certificates every few weeks. While
  the kernel says the clock is not synchronised, a certificate that is
  only *not valid yet* is checked at its own start time instead, and
  accepted if everything else is right (chain, signatures, name, usage, not
  expired); a warning is logged. Expired certificates are always refused,
  and once NTP has synchronised the clock there is no exception. If the
  clock state cannot be read, the clock counts as not synchronised (logged
  once), so DNS keeps working.
- **Connections** are reused: one per upstream, opened on first use and
  closed after 20 s without queries. DNS over TLS pipelines queries on it
  (RFC 7766: free random ID per query on the connection, answers matched by
  ID and question); DNS over HTTPS sends each query as its own HTTP/2
  stream (`POST`, `application/dns-message`, ID 0, no user agent or
  cookies). A connection on which queries go unanswered for longer than
  the upstream timeout while nothing at all arrives is closed. A query
  that finds a reused connection closed under it is retried once on a new
  one. A reload that keeps the same upstreams and timeout keeps the
  connections.
- **Padding**: encrypted queries are padded to a multiple of 128 bytes
  (RFC 8467), so their length says little about the name asked.
- **Plain DNS**: each attempt uses a new socket with a random source port
  and a random ID, and accepts only an answer to exactly the question
  asked.

## Cache and forwarding

- Up to `dns.cache_entries` answers (default 10,000), keyed by name, type
  and the client's DO and CD bits. TTLs count down. How long an answer is
  kept:

  | Key | Default | Range | Meaning |
  |---|---|---|---|
  | `cache_min_ttl` | 0 | 0-3600 | kept at least this many seconds, even when its TTL is shorter (0: as the TTL says) |
  | `cache_max_ttl` | 86400 | 60-604800 | kept at most this long, whatever its TTL says |
  | `cache_max_negative_ttl` | 3600 | 0-86400 | "no such name" and "no such record" at most this long (from the SOA minimum, RFC 2308; 0: not kept) |
  | `serve_stale_max_seconds` | 86400 | 60-604800 | how long after expiry an answer may still stand in (serve-stale, below) |
  | `cache_exclude` | `[]` | up to 256 domains | these domains and everything below them are never cached |

  The TTLs in the answer are brought within the same limits, so devices
  keep it as long as the cache does (an answer with TTL 0 is not kept
  unless `cache_min_ttl` says so). `cache_min_ttl` must not be more than
  `cache_max_ttl`. A name under `cache_exclude` goes to the upstreams
  every time with the upstream's own TTLs, is never prefetched, never
  answered stale and never saved in the snapshot. Changing the upstreams,
  the conditional forwarders, `cache_entries`, the three TTL limits or
  `cache_exclude` empties the cache.
- **Upstream order** (`dns.upstream_selection`): `fastest` (default) keeps
  a smoothed answer time per upstream and asks the quickest unmarked one
  first; every 32nd query starts with the second quickest so the times stay
  current. The next one is asked as well when the first has not answered
  after twice its usual time plus 30 ms (at least 100 ms, at most 55% of
  `dns.upstream_timeout_ms`). `failover` asks in the configured order and
  asks the next after 55% of the timeout (default 1800 ms). A single
  upstream is asked twice; the first good answer wins. `SERVFAIL` from one upstream
  moves on to the next. When all fail: `SERVFAIL` with EDE 22 (no reachable
  authority) or EDE 23 (network error).
- Health: an upstream that answers `REFUSED`, `NOTIMP` or `FORMERR`, fails
  on the network, or is still silent after the hedge delay when another
  one answers, is asked last for 30 s, doubling with each further failure
  up to 10 minutes. One good answer clears the mark. Marked upstreams are
  never skipped: when all are marked, all are asked, soonest-recovering
  first. `SERVFAIL` does not mark (it is often one broken domain). The
  marks survive a reload that keeps the same upstreams. Marking and
  recovery are logged.
- Upstream queries carry EDNS (1232 bytes), the client's DO and CD bits and
  AD, and padding on encrypted transports. Nothing else from the client is
  passed on: no EDNS Client Subnet, no cookies. The upstream's AD bit is passed to clients that sent DO or AD
  (RFC 6840). No DNSSEC validation of its own yet.
- **Serve-stale** (`dns.serve_stale`, on): expired answers are kept for
  `dns.serve_stale_max_seconds` (a day). When every upstream fails, the expired answer is given with TTL 30
  and EDE 3 (RFC 8767) instead of `SERVFAIL`. Once every upstream has
  failed and is waiting out its backoff (30 s, doubling up to 10 minutes),
  expired answers are given at once, without waiting
  `dns.upstream_timeout_ms` for each question (the failure recheck timer
  of RFC 8767). Questions with no expired answer still go out, and when the
  first backoff ends the upstreams are asked again.
- **Prefetch** (`dns.prefetch`, on): a name asked at least twice whose
  answer has less than a tenth of its TTL left (TTL at least 10 s) is
  fetched again in the background, at most 4 at a time.
- **Snapshot** (`dns.cache_snapshot`: `auto`, `on`, `off`): on a clean stop
  the cache is written to `/data/state/dnsd/cache.bin` (checksummed) and
  loaded at the next start, with the remaining TTLs reduced by the time the
  daemon was down. `auto` is on unless the system profile is `lite` (under
  768 MiB of RAM, where the card is spared the extra write). A
  damaged file is ignored.
- Answers over UDP fit the client's EDNS size (clamped to 512-1232 bytes),
  or 512 bytes without EDNS; larger answers are truncated with TC set and
  the client retries over TCP.

## Sockets

- Binds `dns.listen` (default `0.0.0.0:53` and `[::]:53`, IPv6 sockets
  IPv6-only). An IPv6 address that cannot be bound is only a warning.
  When `dns.listen` changes, the daemon exits and systemd restarts it.
- Also accepts sockets from systemd socket activation (`LISTEN_FDS`).
- UDP answers leave from the address the query was sent to
  (`IP_PKTINFO` / `IPV6_PKTINFO`), so multi-address devices work.
- At most 1024 UDP queries in progress (more are dropped; clients retry) and
  64 TCP connections. TCP connections close after 10 s without a query.

## Names of DHCP devices

The daemon follows the device names on `ruddi-dhcpd`'s status socket
(`--dhcpd-socket`, see [dhcpd.md](dhcpd.md)) and answers their A and PTR
records with a TTL of at most 60 seconds. An alias (CNAME) in `dns.records`
may point to such a name. Without a connection the names stay for ten
minutes, so a restart of the DHCP server is not noticed.

## Control socket

`/run/ruddi/dnsd.sock`, from `ruddi-dnsd-control.socket` (owner
`ruddi-dns`, group `ruddi-api`, mode 0660). Messages are a 4-byte length and
JSON (`crates/common/src/dnsctl.rs`): `ping`, `status` (counters, cache,
upstreams with answer times, lists, pauses), `pause`, `resume`, `explain`
(which lists and rules match a name, and the verdict for a group or a
client), `lookup` (resolve through dnsd, or ask one upstream, in the config
or not), `history_tail` (live query log), `history_clear`, `flush_cache`. Only
root, the daemon's own user and `ruddi-api` are served; at most 8 connections,
closed after 30 s idle. Without the socket unit the daemon binds the path itself (`--control`).

## Query history and diagnostics

- Every query is handed to the query history (`[dns.history]`, see
  [history.md](history.md)) without waiting; it is written to
  `/data/history/history.db` in batches.
- Every 30 s the daemon writes `/run/ruddi-dnsd/diag.json` with its health
  items (`upstream_unreachable`, `clients_rate_limited`,
  `list_update_failed`, `lists_too_large`, `lists_damaged`,
  `history_not_stored`,
  `history_was_damaged`), which
  ruddi-sysd shows with its own.

## Running

```
ruddi-dnsd [--config /run/ruddi/dnsd.toml] [--lists /data/lists/lists.rbl]
           [--ca-file /etc/ssl/certs/ca-certificates.crt] [--threads N]
           [--control /run/ruddi/dnsd.sock] [--history /data/history/history.db]
           [--snapshot /data/state/dnsd/cache.bin]
           [--diag /run/ruddi-dnsd/diag.json] [--check]
```

- The config file has the same format as `config.toml`; only `[system]`
  (host name) and `[dns]` are used. On the device sysd writes it.
- `SIGHUP` (`systemctl reload ruddi-dnsd`): reread config and lists. A
  broken config is logged and the old one kept.
- `Type=notify` with a watchdog. Counters are logged hourly and at exit.
- `SIGTERM`: saves the cache snapshot (when on) and flushes the history.
- `RUDDI_LOG=debug` logs every query decision (client, name, verdict).

## Memory

Measured 2026-12-28 with the static x86-64 build (64-bit, so an upper
bound for the 32-bit Pi builds), two catalog lists compiled together
(`multi-normal` and `threat-intel-medium`: 454,930 rules, 427,446 names,
a 5 MB `lists.rbl`) and a full cache (10,000 answers) after 40,000 queries:

| | RSS | of it anonymous | of it file pages |
|---|---|---|---|
| after start, lists loaded | 11.8 MB | 0.6 MB | 11.2 MB |
| cache full | 18.6 MB | 7.2 MB | 11.4 MB |

Only the anonymous part can go to swap; the file pages (the binary and the
memory-mapped lists) are dropped and read again under pressure. 7 MB is
1.4% of a 512 MB Pi Zero, well inside the plan's release gate (swap use
with a 400k-domain list below 5% of RAM, plan 4.8). Compiling the same
lists peaks at 22 MB (`ruddi-listc`).

## Conformance

`dist/conformance/` builds a test image and holds the settings for the
`ruddi-conformance` suite:

```sh
sh dist/conformance/build.sh            # image ruddi-dnsd:dev
# in ruddi-conformance:
cp ../ruddi-core/dist/conformance/config.toml env/dnsd/config.toml
RUDDI_DNSD_IMAGE=ruddi-dnsd:dev PROFILE=subject sh env/run.sh
```

First run (2026-12-21): 70 of 70 cases pass, one case skipped by the suite
(it needs a query option the format does not have yet).
