# Blocklists

`ruddi-listc` compiles subscribed lists into one `.rbl` file that
`ruddi-dnsd` memory-maps. Code: `crates/listc`.

## Formats (detected per line)

| Format | Example | Matches |
|---|---|---|
| hosts | `0.0.0.0 ads.example.com tracker.example.net` | each name exactly |
| domains | `ads.example.com` | the name exactly |
| ABP subset | `\|\|example.com^` | the name and all names below it |
| ABP exception | `@@\|\|example.com^` | allows the name and all names below it |

Comments (`#`, `!`, `[Adblock Plus 2.0]`) and local names in hosts files
(`localhost`, `ip6-*`, ...) are skipped. Rules that need more than a name
(paths, wildcards, regexes, cosmetic rules, `$` modifiers) are counted as
*unsupported* and skipped; regex rules are configured separately in `dnsd`.
Each list reports rules, invalid lines and unsupported lines, which become
the subscription health shown in the UI.

## Policy

Between lists, allow wins: a name on an allow list (or matched by an `@@`
exception) is not blocked by any block list, whatever level it comes from
(the usual ABP exception semantics). `@@` exceptions in a block list are
stored as a companion allow list with the same name, so a group subscribed
to the list gets both parts.

Rules come around the lists (order in [dnsd.md](dnsd.md), "Clients and
groups"): an allow rule beats everything; an exact or subtree block rule
beats the allow lists; a regex block rule only blocks what no allow list
allows.

## File format

Header (96 bytes), then an FST that maps each *reversed* name (`com.example.ads`;
subtree rules get a trailing dot, `com.example.`) to a mask id, a table of
list bitmasks, and JSON metadata. A CRC-32 covers everything after the header
and is checked when a file is opened. Files are written to a temp file,
fsynced and renamed into place, so `dnsd` can keep using the old mapping until
it switches. Layout details: `crates/listc/src/format.rs`.

A file compiled on one architecture reads the same on the others (checked in
both directions between x86-64, ARMv6 and aarch64). The bytes can differ
slightly between 32- and 64-bit compilers, so compare files by lookups, not
by hash.

## Default catalog

`data/lists.toml` lists well-known block and allow lists with their URL,
homepage, license and category (ads, trackers, security, bypass, adult,
gambling, social, allow), metadata only. `ruddi_common::catalog` builds
it into the programs that offer it (the web UI's list page and the setup
wizard, through the API). `recommended` marks what the wizard preselects:
a small list on `lite` boards, a general list plus a security list on
`standard` ones. The CNAME-tracker list from plan 5.1 step 9 is
`cname-trackers`.

Before a release, check that every URL still works and parses:

```sh
cargo run -p ruddi-listc --example check_catalog
```

## Memory budget

Compiling needs about 31 bytes of RAM per rule (3.7 million rules from 16
real lists peaked at 117 MB on x86-64, 2026-12-28). `ruddi-listc update`
reads its own memory limit (`MemoryMax=128M` in `ruddi-lists.service`) and
compiles at most `(limit - 16 MiB) / 40` rules, about 2.9 million;
`--max-rules` overrides it. When the subscribed lists have more:

1. the copies of disabled subscriptions are left out and the rest is
   compiled (they normally stay in the file so turning a list back on needs
   no download);
2. if the enabled lists alone are still too many, nothing is compiled: the
   previous `lists.rbl` stays in use, `status.json` gets `compile_error`,
   and `ruddi-dnsd` raises the `lists_too_large` diagnostic until a list is
   turned off or removed.

So a too-large set of lists fails with a message instead of the kernel
killing the compiler for running out of memory.

## Spike S4: compile cost on small boards

```sh
ruddi-listc synth --count 400000 > synth.txt          # or a real list
ruddi-listc compile -o s4.rbl --block synth=synth.txt # prints time and peak RSS
ruddi-listc bench s4.rbl --names names.txt            # lookups per second
```

Results so far (400,000 domains, release build):

| Machine | Compile | Peak RSS | File | Lookups/s |
|---|---|---|---|---|
| x86-64 container (one core) | 0.56 s | 21 MB | 3.9 MB | 2.6 million |
| ARMv6 binary under QEMU (arm1176), on x86-64 | 4.4 s | 25 MB | 4.0 MB | 0.43 million |
| aarch64 binary under QEMU (cortex-a53), on x86-64 | | | | 0.61 million |

QEMU timings say nothing about real Pi speed; they only prove the ARM
builds work and that RAM use is well within a 512 MB Pi Zero. Still to do:
run the same commands on a real Pi Zero or Pi 1 and record the numbers here.
