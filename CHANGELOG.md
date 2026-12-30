# Changelog

Notable changes per release. rmap follows [Semantic Versioning](https://semver.org/):
the JSON report carries a `schema` number that moves only when a field is
renamed or removed.

## [Unreleased]

### Added

- `-4` / `-6` to scan only IPv4 or only IPv6 addresses.
- `schema` field in the JSON report.
- `scripts/update-services.py` to regenerate the top-1000 port table.

### Changed

- Default output lists only open ports and summarizes the rest
  (`Not shown: 98 filtered tcp ports (no-response)`); `-v` and `--reason`
  print every port.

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

- `-sT` as the explicit connect scan type; other `-s` types are rejected
  with a clear message.
- Test for every state/reason string.

### Changed

- README rewritten without the disclaimer block and without emoji.

## [0.1.0]

First release: TCP connect scan, CLI (`-p`, `-F`, `--top-ports`, `-v`,
`--timeout`, `-o`, `--output-json`, `-q`), normal and JSON output, CI on
Linux, macOS and Windows.

[Unreleased]: https://github.com/nzsnyn/rmap/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/nzsnyn/rmap/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/nzsnyn/rmap/releases/tag/v0.1.0
