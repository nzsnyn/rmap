# rmap

**A network mapper written in Rust.** rmap aims to be a fast, safe and
hackable nmap-style scanner: TCP/UDP port scanning, service detection and OS
fingerprinting, with a clean library-first architecture.

> ⚠️ **Only scan systems you own or have explicit permission to test.**
> Unauthorized scanning can be illegal and is against the project's values.

[![CI](https://github.com/nzsnyn/rmap/actions/workflows/ci.yml/badge.svg)](https://github.com/nzsnyn/rmap/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

## Status: v0.1

v0.1 is the first working milestone: a TCP connect scan engine with a real CLI
and machine-readable output.

| Feature | v0.1 | Notes |
|---|---|---|
| Target parsing (IP, CIDR, hostname) | ✅ | CIDR is masked and expanded, network/broadcast skipped |
| Port specs (`-p`, `--top-ports`, `-F`) | ✅ | `-p 22,80,443,1000-2000` |
| TCP connect scan (`-sT`, default) | ✅ | No privileges needed, async + concurrent |
| Normal output (`-o`), JSON (`--output-json`) | ✅ | JSON is versioned and stable |
| Closed ports on `-v`, `--reason` column | ✅ | |
| TCP SYN scan (raw sockets) | 🚧 | Planned |
| UDP scan, host discovery | 🚧 | Planned |
| Service/version detection (`-sV`) | 🚧 | Planned |
| OS detection (`-O`) | 🚧 | Planned |
| Scripting engine | 🚧 | Under design |

## Install

```bash
# From source (requires Rust 1.75+)
git clone https://github.com/nzsnyn/rmap.git
cd rmap
cargo install --path crates/rmap-cli --locked
```

The binary is called `rmap`. Long term it will ship as `rmap-cli` on
crates.io (the plain `rmap` crate name is already taken by another project).

## Usage

```bash
# Scan the top 1000 ports of a host
rmap 127.0.0.1

# Specific ports
rmap 192.168.1.10 -p 22,80,443,8000-8100

# Fast scan of a whole subnet
rmap 192.168.1.0/24 -F

# Verbose: show closed ports too, with the reason for each state
rmap scanme.nmap.org -p 22,80,443 -v --reason

# Save JSON output
rmap example.com -p 1-1024 --output-json out.json -q
```

Example output:

```text
Starting rmap 0.1.0

rmap scan report for 127.0.0.1
Host is up.
PORT         STATE        SERVICE
22/tcp       open         ssh
80/tcp       open         http
443/tcp      closed       https

rmap done: 1 IP address (1 host up) scanned, 2 open ports found
```

## Library usage

rmap is built as a Cargo workspace so each layer can be embedded separately:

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
| `rmap-core` | Shared types and parsers (targets, port specs, results) |
| `rmap-scan` | Scanning engine (connect scan today) |
| `rmap-cli` | The `rmap` command-line binary |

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

The long-term plan lives in [docs/plan.md](docs/plan.md): packet layer,
raw-socket SYN engine, service probes compatible with `nmap-service-probes`,
OS detection with `nmap-os-db`, and a scripting engine.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md). Good first
issues are labeled `good first issue`.

## License

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your
option.

## Disclaimer

rmap is for authorized security testing, research and education. You are
responsible for complying with the law in your jurisdiction.
