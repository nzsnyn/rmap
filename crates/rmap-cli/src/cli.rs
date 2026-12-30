use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use rmap_core::{PortSpec, TargetSpec};

/// rmap — a network mapper written in Rust.
///
/// Only scan systems you own or have explicit permission to test.
#[derive(Debug, Parser)]
#[command(name = "rmap", version, about, long_about = None)]
pub struct Args {
    /// Target(s): IP, CIDR or hostname. Repeatable, or omitted with -iL.
    #[arg(value_name = "TARGET", required_unless_present = "input_list")]
    pub targets: Vec<TargetSpec>,

    /// Read targets from a file, one per line (blank lines and # comments
    /// are skipped).
    #[arg(
        short = 'L',
        long = "input-list",
        value_name = "FILE",
        visible_alias = "iL"
    )]
    pub input_list: Option<PathBuf>,

    /// Exclude an address, CIDR block or hostname. Repeatable.
    #[arg(long = "exclude", value_name = "TARGET")]
    pub exclude: Vec<TargetSpec>,

    /// Ports to scan: 22, 80, 443, 1000-2000 or a mix.
    #[arg(
        short = 'p',
        long = "ports",
        value_name = "PORTS",
        conflicts_with = "top_ports"
    )]
    pub ports: Option<PortSpec>,

    /// Scan the N most common ports (1-1000).
    #[arg(long = "top-ports", value_name = "N", value_parser = clap::value_parser!(u16).range(1..))]
    pub top_ports: Option<u16>,

    /// Fast scan: the 100 most common ports.
    #[arg(short = 'F', long = "fast", conflicts_with_all = ["ports", "top_ports"])]
    pub fast: bool,

    /// TCP connect scan (the default and only scan type in v0.1). `-sS`
    /// (SYN) arrives in a later milestone.
    #[arg(short = 's', long = "connect-scan", value_name = "TYPE")]
    pub scan_type: Option<String>,

    /// Per-port timeout in milliseconds.
    #[arg(long = "timeout", value_name = "MS", default_value_t = 1500)]
    pub timeout_ms: u64,

    /// Maximum concurrent probes.
    #[arg(long = "max-concurrency", value_name = "N", default_value_t = 512)]
    pub concurrency: usize,

    /// Show every port, including closed and filtered ones.
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,

    /// Print the reason each port got its state (shows every port, like -v).
    #[arg(long = "reason")]
    pub reason: bool,

    /// Write normal output to a file.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub normal_output: Option<PathBuf>,

    /// Write JSON output to a file (stdout still gets normal output; combine
    /// with -q to print nothing).
    #[arg(long = "output-json", value_name = "FILE", visible_alias = "oj")]
    pub json_output: Option<PathBuf>,

    /// Write XML output to a file (nmap-compatible element names).
    #[arg(long = "output-xml", value_name = "FILE", visible_alias = "oX")]
    pub xml_output: Option<PathBuf>,

    /// Do not print normal output to stdout.
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Scan only IPv4 addresses.
    #[arg(short = '4', conflicts_with = "ipv6")]
    pub ipv4: bool,

    /// Scan only IPv6 addresses.
    #[arg(short = '6', conflicts_with = "ipv4")]
    pub ipv6: bool,
}

impl Args {
    pub fn resolved_ports(&self) -> PortSpec {
        if let Some(p) = &self.ports {
            p.clone()
        } else if let Some(n) = self.top_ports {
            PortSpec::top(n)
        } else if self.fast {
            PortSpec::top(100)
        } else {
            PortSpec::top(1000)
        }
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Args {
        Args::try_parse_from(std::iter::once("rmap").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn default_ports_are_top_1000() {
        let a = parse(&["127.0.0.1"]);
        assert_eq!(a.resolved_ports().count(), 1000);
    }

    #[test]
    fn explicit_ports_win() {
        let a = parse(&["127.0.0.1", "-p", "22,80"]);
        assert_eq!(a.resolved_ports().count(), 2);
    }

    #[test]
    fn fast_scan_uses_top_100() {
        let a = parse(&["127.0.0.1", "-F"]);
        assert_eq!(a.resolved_ports().count(), 100);
    }

    #[test]
    fn top_ports_flag() {
        let a = parse(&["127.0.0.1", "--top-ports", "5"]);
        assert_eq!(a.resolved_ports().count(), 5);
    }

    #[test]
    fn top_ports_rejects_zero() {
        assert!(Args::try_parse_from(["rmap", "127.0.0.1", "--top-ports", "0"]).is_err());
    }

    #[test]
    fn ports_and_top_ports_conflict() {
        assert!(
            Args::try_parse_from(["rmap", "127.0.0.1", "-p", "22", "--top-ports", "5"]).is_err()
        );
    }

    #[test]
    fn requires_a_target_or_an_input_list() {
        assert!(Args::try_parse_from(["rmap"]).is_err());
        assert!(Args::try_parse_from(["rmap", "-L", "targets.txt"]).is_ok());
        assert!(Args::try_parse_from(["rmap", "--iL", "targets.txt"]).is_ok());
    }

    #[test]
    fn exclude_is_repeatable() {
        let a = parse(&["127.0.0.1", "--exclude", "10.0.0.0/8", "--exclude", "::1"]);
        assert_eq!(a.exclude.len(), 2);
    }

    #[test]
    fn address_family_flags_conflict() {
        assert!(Args::try_parse_from(["rmap", "127.0.0.1", "-4", "-6"]).is_err());
        assert!(parse(&["127.0.0.1", "-6"]).ipv6);
    }

    #[test]
    fn connect_scan_flag_takes_nmap_style_type() {
        let a = parse(&["127.0.0.1", "-sT"]);
        assert_eq!(a.scan_type.as_deref(), Some("T"));
    }
}
