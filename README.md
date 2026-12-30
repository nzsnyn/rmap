# rmap

A network mapper written in Rust. It scans ports the way nmap does, and the goal
is to grow it into a full scanner: TCP and UDP, service detection, OS
fingerprinting, all in safe Rust.

![rmap scanning 127.0.0.1: the connect scan lists every port with its state, service and reason](docs/screenshot-connect-scan.jpeg)

[![CI](https://github.com/nzsnyn/rmap/actions/workflows/ci.yml/badge.svg)](https://github.com/nzsnyn/rmap/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

## Status

v0.1 is the first working release: a TCP connect scan engine, a real CLI, and
JSON output.

| Feature | v0.1 | Notes |
|---|---|---|
| Target parsing (IP, CIDR, hostname) | done | CIDR is masked and expanded (up to 65536 hosts); network and broadcast addresses are skipped |
| Port specs (`-p`, `--top-ports`, `-F`) | done | `-p 22,80,443,1000-2000` |
| TCP connect scan (`-sT`, default) | done | No privileges needed, async and concurrent |
| Normal output (`-o`), JSON (`--output-json`), XML (`--oX`) | done | See [JSON output](#json-output) for the shape |
| Target lists and exclusions (`-iL`, `--exclude`) | done | One target per line, `#` comments |
| Every port on `-v`, `--reason` column | done | Without them only open ports are listed, plus a `Not shown:` summary |
| Several addresses per hostname | done | All A/AAAA records are scanned, not just the first |
| TCP SYN scan (`-sS`, raw sockets) | done | IPv4 and IPv6; needs root or `CAP_NET_RAW`, falls back to a connect scan without it |
| UDP scan, host discovery | planned | |
| Service/version detection (`-sV`) | planned | |
| OS detection (`-O`) | planned | |
| Scripting engine | planned | Still under design |

## Install

Requires Rust 1.75 or newer.

```bash
git clone https://github.com/nzsnyn/rmap.git
cd rmap
cargo install --path crates/rmap-cli --locked
```

The binary is called `rmap`. Publishing on crates.io will eventually happen as
`rmap-cli`, because the plain `rmap` crate name already belongs to another
project.

## Usage

```bash
# Scan the top 1000 ports of a host
rmap 127.0.0.1

# Specific ports
rmap 192.168.1.10 -p 22,80,443,8000-8100

# Fast scan of a whole subnet
rmap 192.168.1.0/24 -F

# Verbose: show every port, with the reason for each state
rmap scanme.nmap.org -p 22,80,443 -v --reason

# Save JSON output
rmap example.com -p 1-1024 --output-json out.json -q

# Read targets from a file and skip one subnet
rmap -iL targets.txt --exclude 192.168.1.0/24 -F

# nmap-style XML
rmap 127.0.0.1 -p 22,80 --oX out.xml -q

# Half-open SYN scan (needs root or CAP_NET_RAW; falls back to -sT otherwise)
sudo rmap 192.168.1.0/24 -sS -F
```

Example output:

```text
Starting rmap 0.1.2

rmap scan report for 127.0.0.1
Host is up.
PORT         STATE        SERVICE
22/tcp       open         ssh
80/tcp       open         http
Not shown: 998 filtered tcp ports (no-response)

rmap done: 1 IP address (1 host up) scanned, 2 open ports found
```

By default only open ports are listed; everything else is summarized per
state and reason. `-v` prints every port, and `--reason` prints every port
with a REASON column.

| Flag | Meaning |
|---|---|
| `-p, --ports <PORTS>` | Ports to scan: `22,80,443`, `1000-2000`, or a mix |
| `--top-ports <N>` | The N most common ports (max 1000) |
| `-F, --fast` | The 100 most common ports |
| `-s, --connect-scan <TYPE>` | Scan type; `-sT` (connect) is the only one in v0.1 |
| `--timeout <MS>` | Per-port timeout, default 1500 |
| `--max-concurrency <N>` | In-flight probes for the whole run, default 512 |
| `-v, --verbose` | Show every port, including closed and filtered |
| `--reason` | Add a REASON column (shows every port, like `-v`) |
| `-o, --output <FILE>` | Write the normal output to a file |
| `--output-json <FILE>` | Write JSON to a file (alias `--oj`) |
| `-q, --quiet` | Print nothing to stdout |

## JSON output

```json
{"tool":"rmap","version":"0.1.2","schema":1,"results":[{"target":"127.0.0.1","protocol":"tcp","port":22,"state":"open","reason":"conn-accept"}]}
```

Every probed port that is not closed appears in `results`; `state` is one of
`open`, `closed`, `filtered` and `reason` is one of `conn-accept`,
`conn-refused`, `no-response`, `icmp-unreach`, `syn-ack`, `rst`, `arp-reply`,
`local-error`.

## Library usage

rmap is a Cargo workspace, so each layer can be used on its own:

```rust
use rmap_core::PortSpec;
use rmap_scan::{connect_scan, ScanConfig};

#[tokio::main]
async fn main() {
    let config = ScanConfig::new("127.0.0.1".parse().unwrap(), PortSpec::from_ranges([(1, 1024)]));
    for result in connect_scan(config).await {
        println!("{}/tcp {}", result.port, result.state.as_str());
    }
}
```

| Crate | Purpose |
|---|---|
| `rmap-core` | Shared types and parsers: targets, port specs, results |
| `rmap-scan` | Scanning engine (connect scan today) |
| `rmap-cli` | The `rmap` binary |

## Architecture

```
rmap/
├── crates/
│   ├── rmap-core/    # domain types, parsers
│   ├── rmap-scan/    # scan engine(s)
│   └── rmap-cli/     # CLI + output formats
├── docs/
│   └── plan.md       # full project plan and roadmap
└── .github/          # CI, issue templates
```

The long-term plan is in [docs/plan.md](docs/plan.md): a packet layer, a
raw-socket SYN engine, service probes compatible with `nmap-service-probes`, OS
detection with `nmap-os-db`, and a scripting engine.

## Contributing

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md);
tasks suitable for a first contribution are labeled `good first issue`.

## License

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your
option.