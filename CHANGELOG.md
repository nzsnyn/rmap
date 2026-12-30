# Changelog

Notable changes per release. rmap follows [Semantic Versioning](https://semver.org/):
the JSON report carries a `schema` number that moves only when a field is
renamed or removed.

## [Unreleased]

### Added

- `-iL`/`--input-list` reads targets from a file, and `--exclude` drops an
  address, CIDR block or hostname from the scan set.
- `--oX`/`--output-xml` writes nmap-style XML.
- `-sS`: half-open TCP SYN scan over a raw socket (IPv4 and IPv6, needs root
  or `CAP_NET_RAW`). A SYN/ACK is `open syn-ack`, an RST is `closed reset`,
  and silence is `filtered no-response`. Without a raw socket it falls back
  to the connect scan with a warning. An unanswered probe is sent twice, a
  reply must acknowledge the probe's sequence number, and probes share the
  run-wide `--max-concurrency` limit.
- New `rmap-packet` crate: IPv4/IPv6 TCP header building (with checksums)
  and reply parsing.

### Fixed

- The SERVICE column no longer mislabels development servers: 3000 was
  `ppp` (a PPP daemon, following nmap's table) and is now `dev-http`, and
  5173 (Vite) has a name instead of `unknown`. Names that nmap's data gets
  wrong live in `EXTRA_PORTS`, so regenerating the table keeps them.

## [0.1.2]

### Fixed

- Hostname labels are validated (`.example.com`, `example..com` and 64-char
  labels are rejected instead of failing later in the resolver).
- The summary counts only hosts that gave evidence as up.
- `-p 0` says "port 0 is out of range (valid: 1-65535)" instead of naming
  the maximum.
- `-4`/`-6` filter targets before CIDR expansion and name the missing family.
- Probes are capped by the file-descriptor limit (`RLIMIT_NOFILE`); with
  `ulimit -n 8` a 400-port scan used to return 334 `local-error` rows.
- One retry on a local connect error, so a blip is not reported as a state.
- IPv6 CIDR `len()` no longer subtracts network/broadcast addresses, matching
  what is actually scanned.

### Added

- Tests for target resolution (CIDR, the 65536-host cap, dedup) and for
  IPv6 `len()`/`hosts()` agreement.

### Changed

- `--top-ports 0` is rejected; `ScanConfig::show_closed` is now
  `keep_non_open`; the unused `PortSpec::all()` is gone.

## [0.1.1]

### Fixed

- `-F` and `--top-ports` now probe the most common ports instead of ports
  1..N, and the SERVICE column reads the same table.
- One concurrency limit for the whole run; a multi-host scan no longer
  multiplies `--max-concurrency` by the number of hosts.
- Hosts resolved from a hostname are scanned concurrently.
- `-p 0` is rejected.
- "Host is up." is only printed on real evidence; a target that only timed
  out says "Host seems down.".
- A CIDR block too large to expand is an error instead of one silent host.
- `--reason` shows closed ports without needing `-v`.

### Added

- `-4` / `-6` to scan only IPv4 or only IPv6 addresses.
- `schema` field in the JSON report.
- `scripts/update-services.py` to regenerate the top-1000 port table.
- `-sT` as the explicit connect scan type; other `-s` types are rejected
  with a clear message.
- Test for every state/reason string.

### Changed

- Default output lists only open ports and summarizes the rest
  (`Not shown: 98 filtered tcp ports (no-response)`); `-v` and `--reason`
  print every port.
- README rewritten without the disclaimer block and without emoji.

## [0.1.0]

First release: TCP connect scan, CLI (`-p`, `-F`, `--top-ports`, `-v`,
`--timeout`, `-o`, `--output-json`, `-q`), normal and JSON output, CI on
Linux, macOS and Windows.

[Unreleased]: https://github.com/nzsnyn/rmap/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/nzsnyn/rmap/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/nzsnyn/rmap/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/nzsnyn/rmap/releases/tag/v0.1.0