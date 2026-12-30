use std::str::FromStr;

use crate::error::ParseError;

/// A set of port numbers parsed from nmap-style syntax:
/// `22`, `22,80,443`, `1000-2000`, or a mix `22,80,1000-1005`.
///
/// Ranges are stored as `(start, end)` pairs (inclusive) so a huge range
/// like `1-65535` costs nothing to represent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortSpec {
    ranges: Vec<(u16, u16)>,
}

impl PortSpec {
    /// Build a spec from explicit ranges.
    pub fn from_ranges(ranges: impl IntoIterator<Item = (u16, u16)>) -> Self {
        let mut sorted: Vec<(u16, u16)> = ranges.into_iter().filter(|(s, e)| s <= e).collect();
        sorted.sort_unstable();
        // Merge overlapping / adjacent ranges.
        let mut merged: Vec<(u16, u16)> = Vec::new();
        for (s, e) in sorted {
            match merged.last_mut() {
                Some((_, last_end)) if s <= last_end.saturating_add(1) => {
                    *last_end = (*last_end).max(e);
                }
                _ => merged.push((s, e)),
            }
        }
        PortSpec { ranges: merged }
    }

    /// All ports 1-65535.
    pub fn all() -> Self {
        PortSpec {
            ranges: vec![(1, 65535)],
        }
    }

    /// The N most common TCP ports, from the `nmap-services` table.
    pub fn top(n: u16) -> Self {
        let n = usize::from(n).min(crate::services::TOP_TCP_PORTS.len());
        PortSpec::from_ranges(
            crate::services::TOP_TCP_PORTS[..n]
                .iter()
                .map(|(p, _)| (*p, *p)),
        )
    }

    /// Iterate every port in the spec, ascending, without duplicates.
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.ranges.iter().flat_map(|&(s, e)| s..=e)
    }

    /// Number of distinct ports.
    pub fn count(&self) -> u64 {
        self.ranges.iter().map(|&(s, e)| u64::from(e - s) + 1).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Contiguous ranges, useful for scanners that work range-by-range.
    pub fn ranges(&self) -> &[(u16, u16)] {
        &self.ranges
    }
}

impl FromStr for PortSpec {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(ParseError::Empty);
        }
        let mut ranges = Vec::new();
        for part in s.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(ParseError::InvalidPort(s.to_string()));
            }
            match part.split_once('-') {
                Some((a, b)) => {
                    let start = parse_port(a)?;
                    let end = parse_port(b)?;
                    if start > end {
                        return Err(ParseError::InvalidPortRange { start, end });
                    }
                    ranges.push((start, end));
                }
                None => {
                    let p = parse_port(part)?;
                    ranges.push((p, p));
                }
            }
        }
        Ok(PortSpec::from_ranges(ranges))
    }
}

/// Parse one port number, rejecting 0 and anything above `u16::MAX`.
fn parse_port(s: &str) -> Result<u16, ParseError> {
    let s = s.trim();
    let n: u32 = s
        .parse()
        .map_err(|_| ParseError::InvalidPort(s.to_string()))?;
    if n == 0 || n > u32::from(u16::MAX) {
        return Err(ParseError::PortOutOfRange(u16::MAX));
    }
    Ok(n as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_ports_are_the_common_ones() {
        let p = PortSpec::top(100);
        assert_eq!(p.count(), 100);
        // 443 is a common port and must be in the fast set; port 1 is not.
        assert!(p.iter().any(|port| port == 443));
        assert!(!p.iter().any(|port| port == 1000));
    }

    #[test]
    fn top_ports_are_sorted_and_capped() {
        let p = PortSpec::top(5);
        let ports: Vec<u16> = p.iter().collect();
        assert_eq!(ports.len(), 5);
        assert!(ports.windows(2).all(|w| w[0] < w[1]));
        // More than the table holds is capped, not a panic.
        assert_eq!(PortSpec::top(65535).count(), 1000);
    }

    #[test]
    fn single_port() {
        let p: PortSpec = "80".parse().unwrap();
        assert_eq!(p.iter().collect::<Vec<_>>(), vec![80]);
    }

    #[test]
    fn list_and_range() {
        let p: PortSpec = "22,80,443,1000-1002".parse().unwrap();
        assert_eq!(p.count(), 6);
        assert_eq!(
            p.iter().collect::<Vec<_>>(),
            vec![22, 80, 443, 1000, 1001, 1002]
        );
    }

    #[test]
    fn overlapping_ranges_are_merged() {
        let p: PortSpec = "20-30,25-40,5".parse().unwrap();
        assert_eq!(p.ranges(), &[(5, 5), (20, 40)]);
        assert_eq!(p.count(), 22);
    }

    #[test]
    fn adjacent_ranges_are_merged() {
        let p: PortSpec = "1-10,11-20".parse().unwrap();
        assert_eq!(p.ranges(), &[(1, 20)]);
    }

    #[test]
    fn full_range_is_cheap() {
        let p: PortSpec = "1-65535".parse().unwrap();
        assert_eq!(p.count(), 65535);
        assert_eq!(p.iter().count(), 65535);
    }

    #[test]
    fn rejects_reversed_range() {
        assert!(matches!(
            "100-50".parse::<PortSpec>(),
            Err(ParseError::InvalidPortRange { .. })
        ));
    }

    #[test]
    fn rejects_out_of_range() {
        assert!(matches!(
            "70000".parse::<PortSpec>(),
            Err(ParseError::PortOutOfRange(_))
        ));
        // Port 0 is not a usable TCP port.
        assert!("0".parse::<PortSpec>().is_err());
        assert!("0-80".parse::<PortSpec>().is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!("abc".parse::<PortSpec>().is_err());
        assert!("80,,443".parse::<PortSpec>().is_err());
        assert!("".parse::<PortSpec>().is_err());
    }
}
