use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::ParseError;

/// A target to scan: a single address, a CIDR block, or a hostname.
///
/// Hostnames are kept as-is; resolving them is the job of the caller
/// (`rmap-scan`), because resolution can touch the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSpec {
    /// One IPv4 or IPv6 address.
    Ip(IpAddr),
    /// A CIDR block, e.g. `10.0.0.0/24`.
    Cidr { base: IpAddr, prefix: u8 },
    /// A hostname that must be resolved before scanning.
    Hostname(String),
}

impl TargetSpec {
    /// Expand the target into concrete IP addresses.
    ///
    /// For CIDR blocks the network and broadcast addresses are skipped
    /// (matching nmap's behaviour for IPv4), except for prefixes where
    /// there is no usable host otherwise (`/31`, `/32`).
    /// Hostnames cannot be expanded without a resolver and yield nothing.
    pub fn hosts(&self) -> Box<dyn Iterator<Item = IpAddr> + '_> {
        match self {
            TargetSpec::Ip(ip) => Box::new(std::iter::once(*ip)),
            TargetSpec::Hostname(_) => Box::new(std::iter::empty()),
            TargetSpec::Cidr { base, prefix } => match base {
                IpAddr::V4(v4) => {
                    let prefix = *prefix;
                    let n = u32::from(*v4);
                    let host_bits = 32 - prefix;
                    if host_bits == 0 {
                        return Box::new(std::iter::once(IpAddr::V4(*v4)));
                    }
                    let size: u64 = 1u64 << host_bits;
                    let network = u64::from(n) & !(size - 1);
                    // /31 → both addresses usable; otherwise skip network+broadcast.
                    let skip = if host_bits <= 1 { 0 } else { 1 };
                    let start = network + skip;
                    let end = network + size - 1 - skip;
                    Box::new((start..=end).map(|x| IpAddr::V4(Ipv4Addr::from(x as u32))))
                }
                IpAddr::V6(v6) => {
                    let prefix = *prefix;
                    let n = u128::from(*v6);
                    let host_bits = 128 - prefix;
                    if host_bits == 0 {
                        return Box::new(std::iter::once(IpAddr::V6(*v6)));
                    }
                    if host_bits >= 64 {
                        // Enormous block: yield the base address only; a real
                        // scanner must walk the range itself.
                        return Box::new(std::iter::once(IpAddr::V6(*v6)));
                    }
                    let size: u128 = 1u128 << host_bits;
                    let network = n & !(size - 1);
                    Box::new((network..network + size).map(|x| IpAddr::V6(Ipv6Addr::from(x))))
                }
            },
        }
    }

    /// Number of addresses this target expands to, if finite.
    pub fn len(&self) -> Option<u64> {
        match self {
            TargetSpec::Ip(_) => Some(1),
            TargetSpec::Hostname(_) => None,
            TargetSpec::Cidr { base, prefix } => {
                let total_bits = match base {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                let host_bits = total_bits - prefix;
                if host_bits >= 64 {
                    return None;
                }
                let size = 1u64 << host_bits;
                Some(match host_bits {
                    0 | 1 => size,
                    _ => size - 2,
                })
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == Some(0)
    }
}

impl FromStr for TargetSpec {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(ParseError::Empty);
        }
        if let Some((addr, prefix)) = s.split_once('/') {
            let base: IpAddr = addr
                .parse()
                .map_err(|_| ParseError::InvalidTarget(s.to_string()))?;
            let max = match base {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            let prefix: u8 = prefix
                .parse()
                .map_err(|_| ParseError::InvalidTarget(s.to_string()))?;
            if prefix > max {
                return Err(ParseError::InvalidPrefix {
                    input: s.to_string(),
                    max,
                });
            }
            return Ok(TargetSpec::Cidr { base, prefix });
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(TargetSpec::Ip(ip));
        }
        // Hostname validation: labels of [A-Za-z0-9-], dots allowed.
        if s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Ok(TargetSpec::Hostname(s.to_string()));
        }
        Err(ParseError::InvalidTarget(s.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_ip() {
        let t: TargetSpec = "192.168.1.10".parse().unwrap();
        assert_eq!(
            t,
            TargetSpec::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)))
        );
        assert_eq!(t.hosts().count(), 1);
    }

    #[test]
    fn parses_cidr() {
        let t: TargetSpec = "192.168.1.0/30".parse().unwrap();
        assert_eq!(t.hosts().count(), 2);
        assert_eq!(t.len(), Some(2));
    }

    #[test]
    fn cidr_skips_network_and_broadcast() {
        let t: TargetSpec = "10.0.0.0/24".parse().unwrap();
        let hosts: Vec<_> = t.hosts().collect();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(hosts[253], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)));
    }

    #[test]
    fn cidr_base_is_masked() {
        let t: TargetSpec = "10.0.0.77/24".parse().unwrap();
        let hosts: Vec<_> = t.hosts().collect();
        assert_eq!(hosts[0], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn cidr_slash_32_is_single_host() {
        let t: TargetSpec = "127.0.0.1/32".parse().unwrap();
        assert_eq!(t.hosts().count(), 1);
    }

    #[test]
    fn cidr_slash_31_keeps_both() {
        let t: TargetSpec = "10.0.0.0/31".parse().unwrap();
        assert_eq!(t.hosts().count(), 2);
    }

    #[test]
    fn parses_hostname() {
        let t: TargetSpec = "example.com".parse().unwrap();
        assert_eq!(t, TargetSpec::Hostname("example.com".to_string()));
        assert!(t.hosts().next().is_none());
    }

    #[test]
    fn parses_ipv6() {
        let t: TargetSpec = "::1".parse().unwrap();
        assert!(matches!(t, TargetSpec::Ip(IpAddr::V6(_))));
    }

    #[test]
    fn rejects_bad_prefix() {
        assert!(matches!(
            "10.0.0.0/99".parse::<TargetSpec>(),
            Err(ParseError::InvalidPrefix { max: 32, .. })
        ));
    }

    #[test]
    fn rejects_garbage() {
        assert!("hello world!".parse::<TargetSpec>().is_err());
        assert!("".parse::<TargetSpec>().is_err());
    }
}
