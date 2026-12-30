#!/usr/bin/env python3
"""Regenerate crates/rmap-core/src/services_table.rs from nmap's nmap-services.

Usage: scripts/update-services.py [path-to-nmap-services]

Without an argument the file is downloaded from the nmap repository. The
table keeps the 1000 most common TCP ports, sorted by open frequency. Only the
table is written: services.rs (lookup, extra ports, tests) is hand-written.
"""

import sys
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-services"
OUT = Path(__file__).resolve().parent.parent / "crates/rmap-core/src/services_table.rs"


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

    # One port per line: this is exactly what rustfmt produces. services.rs
    # does `include!` on this file, so it must be one expression.
    rows = [f'    ({p}, "{n}"),' for p, n in top]
    OUT.write_text("[\n" + "\n".join(rows) + "\n]\n")
    print(f"wrote {len(top)} ports to {OUT}")


if __name__ == "__main__":
    main()
