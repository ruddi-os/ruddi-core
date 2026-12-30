# Query history (`ruddi-history`)

What dnsd answered, kept for the query log, the dashboard and the
statistics. Plan sections 6 to 6.2. The code is in `crates/history`, the
record type in `crates/common/src/querylog.rs`, the settings in
`crates/common/src/historyconfig.rs`.

## Who does what

- **dnsd is the only writer.** It hands every finished query to
  `Recorder::record`, which puts it in a ring in RAM and returns. It never
  waits for the card, and a full or broken card never stops DNS.
- A low-priority thread inside the recorder writes the ring to
  `/data/history/history.db` (SQLite, WAL) in one batch every
  `flush_secs`.
- **apid only reads.** It opens the file read-only (`SqliteReader`) and asks
  dnsd for the queries that are not on the card yet (`history_tail` on the
  control socket). So the web UI is live although the card sees one small
  write a minute.
- The storage engine is behind two traits, `HistoryReader` and
  `HistoryStore`. `SqliteStore` is the only implementation.

## Settings: `[dns.history]`

| Key | Default | Meaning |
|---|---|---|
| `privacy` | `"full"` | `full`, `hide_clients`, `hide_domains`, `totals` (only counts per hour), `off` |
| `query_days` | 0 | days to keep single queries; 0 is 30, or 7 on the lite profile |
| `stats_days` | 365 | days to keep statistics; never less than `query_days` |
| `max_mib` | 0 | largest file; the oldest queries go first; 0 is 256, or 64 on lite |
| `flush_secs` | 0 | seconds between writes; 0 is 60, or 180 on lite |
| `exclude_clients` | `[]` | addresses or prefixes that are never recorded or counted |
| `exclude_domains` | `[]` | domains, with everything under them, that are never recorded or counted |

The privacy level and the exclusions apply before a query enters the ring,
so what they hide is in no file, no socket answer and no statistics. A lower
level does not change what is already stored: use *clear* for that
(`history_clear` on dnsd's control socket). Clear empties the ring and
replaces the file, so nothing is left in free pages.

## What is stored

- `queries`: one row per query, in arrival order. Names, clients and other
  repeated texts are numbers that point to `names`, `clients` and `labels`,
  about 57 bytes per query with all tables counted.
- `hours` and `*_hours`: totals, names, clients and block reasons per hour,
  written in the same transaction as the queries. The dashboard never counts
  single queries.
- `days` and `*_days`: the same per day (UTC), made from the hours when the
  queries of that day go. The 200 most asked and the 200 most blocked names
  of each day stay.
- `clients` and `devices` also get the devices on the network that ask for
  nothing here: `dnsd` notes one address and the MAC address of each, about
  once an hour and together with the next queries. Not when the privacy
  level hides clients, and not the excluded ones.
- `segments`: which query ids belong to which hour. A search walks these from
  new to old and skips every hour whose table says the name or client is not
  in it, so a search for a rare name reads little.

A flood of refused queries (over the rate limit) is counted in full, but at
most five of them per client and batch become rows.

## Cuts, damage and versions

- **Power cut**: WAL with `synchronous = NORMAL`. A cut loses the queries
  since the last write (and what the kernel had not written yet, about 30
  seconds), never the file. Queries still in RAM are written on SIGTERM.
- **Damage**: after an unclean stop the file gets SQLite's `quick_check` at
  start. If that or any later read finds damage, the file moves to
  `history.db.damaged`, a new one starts, and dnsd goes on answering all the
  while. The old file is deleted after 7 days.
- **Older release after a rollback**: a file from a newer release moves to
  `history.db.v<N>` and comes back after the next update, if it is newer than
  what was recorded meanwhile.
- **Card gone or full**: recording goes on in RAM only (the newest queries)
  and the writer tries again with growing pauses.

`HistoryHealth` in `history_tail` and dnsd's status tells which of these
holds, for the web UI.

## Files and access

| Path | Owner, mode |
|---|---|
| `/data/history/` | `ruddi-dns:ruddi-api`, 2750 (setgid, so new files get the group) |
| `/data/history/history.db`, `-wal`, `-shm` | `ruddi-dns:ruddi-api`, 0640 |

dnsd needs `ReadWritePaths=/data/history` and `UMask=0027`. apid reads with
the group `ruddi-api`. It cannot change the file and does not need to: SQLite
reads a WAL database through a read-only `-shm` while the writer runs, and
the reader opens a closed one as it lies there.

## Cost

Measured with `cargo run --release -p ruddi-history --example history-bench`
on 50,000 queries a day from 25 clients (a busy home), on ext4:

| | `flush_secs = 60` | 180 | 300 |
|---|---|---|---|
| Written to the card per day | 96 MiB | 52 MiB | 40 MiB |
| CPU per day, x86 server | 0.4 s | 0.3 s | 0.2 s |

In real time ext4 adds a small journal write per batch, about 30 MiB a day at
60 seconds and 10 MiB at 180. At 125 MiB a day a card sees 46 GB a year, a
small part of what even a cheap 32 GB card takes.

Speed under QEMU with the Pi 1's CPU model (a real Pi 1 is several times
slower): newest 100 queries 24 ms, 24-hour top names 100 ms, a search for a
rare name through a full day 130 ms, integrity check of a 3 MB file 150 ms.
Run the bench on a board to get its real numbers:

```sh
history-bench /data/history-test 2 50000 180
```
