# Security policy

RuDDI OS runs on home and small-office networks as the DNS and DHCP server,
so security reports are welcome and handled first.

Please report vulnerabilities privately, not in public issues: use the
repository's private security advisory feature on Codeberg, or contact the
maintainer listed on the repository page. Include the version
(`ruddictl ping`), the image build (`rpi1`, `rpi2` or `rpi3-5`) and steps to
reproduce.

Supported versions: the latest release on the `stable` and `security-only`
update channels.

Design notes relevant to security: `ruddi-sysd` is the only root daemon and
accepts only typed commands from local clients; all network parsers are Rust
and fuzzed; `unsafe` is confined to `crates/sys`.
