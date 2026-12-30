#!/usr/bin/env python3
"""Regenerate crates/rmap-core/src/services.rs from nmap's nmap-services.

Usage: scripts/update-services.py [path-to-nmap-services]

Without an argument the file is downloaded from the nmap repository. The
table keeps the 1000 most common TCP ports, sorted by open frequency.
"""

import sys
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-services"
OUT = Path(__file__).resolve().parent.parent / "crates/rmap-core/src/services.rs"


def main() -> None:
    if len(sys.argv) > 1:
        text = Path(sys.argv[1]).read_text()
    else:
        text = urllib.request.urlopen(URL).read().decode()

    entries = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 3 or not parts[1].endswith("/tcp"):
            continue
        try:
            freq = float(parts[2])
        except ValueError:
            continue
        entries.append((int(parts[1].split("/")[0]), parts[0], freq))
    entries.sort(key=lambda e: -e[2])

    seen, top = set(), []
    for port, name, _ in entries:
        if port in seen or port == 0:
            continue
        seen.add(port)
        top.append((port, name))
        if len(top) == 1000:
            break

    # One port per line: this is exactly what rustfmt produces.
    rows = [f'    ({p}, "{n}"),' for p, n in top]
    OUT.write_text(HEADER + "\n".join(rows) + FOOTER)
    print(f"wrote {len(top)} ports to {OUT}")


HEADER = '''//! Most common TCP ports and their service names.
//!
//! Data derived from `nmap-services` (port, service, open frequency), sorted
//! by how often the port is found open. `-F`, `--top-ports` and the default
//! scan all read this table, and so does the SERVICE column.
//!
//! The table is static: regenerate it with `scripts/update-services.py` when
//! nmap's data changes (it downloads `nmap-services` and rewrites this file).

/// The 1000 most common TCP ports as `(port, service)`, most common first.
pub static TOP_TCP_PORTS: [(u16, &str); 1000] = [
'''

FOOTER = '''
];

/// Service name for a port, or `"unknown"`.
pub fn service_name(port: u16) -> &'static str {
    TOP_TCP_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, name)| *name)
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_unique() {
        // 80 is the port most often found open; every port appears once.
        assert_eq!(TOP_TCP_PORTS[0].0, 80);
        let mut ports: Vec<u16> = TOP_TCP_PORTS.iter().map(|(p, _)| *p).collect();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), TOP_TCP_PORTS.len());
    }

    #[test]
    fn service_lookup() {
        assert_eq!(service_name(22), "ssh");
        assert_eq!(service_name(3306), "mysql");
        assert_eq!(service_name(54321), "unknown");
    }
}
'''

if __name__ == "__main__":
    main()
