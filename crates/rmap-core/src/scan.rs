use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Transport protocol of a scanned port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

/// State of a port after scanning, following nmap's vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    Unfiltered,
    OpenFiltered,
    ClosedFiltered,
}

impl PortState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::Unfiltered => "unfiltered",
            PortState::OpenFiltered => "open|filtered",
            PortState::ClosedFiltered => "closed|filtered",
        }
    }
}

/// Why a port ended up in its state, for `--reason` and XML output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// Connection accepted (connect scan).
    ConnAccept,
    /// Connection refused (connect scan).
    ConnRefused,
    /// Timed out with no answer.
    NoResponse,
    /// ICMP unreachable arrived.
    IcmpUnreach,
    /// Raw TCP SYN/ACK seen (SYN scan).
    SynAck,
    /// Raw TCP RST seen (SYN scan).
    Reset,
    /// ARP reply (local network discovery).
    ArpResponse,
    /// Local error other than the ones above.
    LocalError,
}

impl Reason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Reason::ConnAccept => "conn-accept",
            Reason::ConnRefused => "conn-refused",
            Reason::NoResponse => "no-response",
            Reason::IcmpUnreach => "icmp-unreach",
            Reason::SynAck => "syn-ack",
            Reason::Reset => "reset",
            Reason::ArpResponse => "arp-response",
            Reason::LocalError => "local-error",
        }
    }
}

/// One line of scan output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    pub target: IpAddr,
    pub protocol: Protocol,
    pub port: u16,
    pub state: PortState,
    pub reason: Reason,
}

impl ScanResult {
    pub fn new(
        target: IpAddr,
        protocol: Protocol,
        port: u16,
        state: PortState,
        reason: Reason,
    ) -> Self {
        ScanResult {
            target,
            protocol,
            port,
            state,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_strings() {
        assert_eq!(PortState::Open.as_str(), "open");
        assert_eq!(PortState::OpenFiltered.as_str(), "open|filtered");
    }

    #[test]
    fn every_variant_has_its_own_string() {
        let states = [
            PortState::Open,
            PortState::Closed,
            PortState::Filtered,
            PortState::Unfiltered,
            PortState::OpenFiltered,
            PortState::ClosedFiltered,
        ];
        let reasons = [
            Reason::ConnAccept,
            Reason::ConnRefused,
            Reason::NoResponse,
            Reason::IcmpUnreach,
            Reason::SynAck,
            Reason::Reset,
            Reason::ArpResponse,
            Reason::LocalError,
        ];
        let mut state_names: Vec<&str> = states.iter().map(|s| s.as_str()).collect();
        let mut reason_names: Vec<&str> = reasons.iter().map(|r| r.as_str()).collect();
        state_names.sort_unstable();
        state_names.dedup();
        reason_names.sort_unstable();
        reason_names.dedup();
        assert_eq!(state_names.len(), states.len());
        assert_eq!(reason_names.len(), reasons.len());
        assert_eq!(Reason::ConnRefused.as_str(), "conn-refused");
    }

    #[test]
    fn serde_roundtrip() {
        let r = ScanResult::new(
            "127.0.0.1".parse().unwrap(),
            Protocol::Tcp,
            22,
            PortState::Open,
            Reason::ConnAccept,
        );
        let j = serde_json::to_string(&r).unwrap();
        let back: ScanResult = serde_json::from_str(&j).unwrap();
        assert_eq!(r, back);
    }
}
