//! Build and parse the handful of TCP/IP headers a SYN scan needs.
//!
//! Only what a half-open scan touches: the IPv4 and IPv6 headers (checksums,
//! addresses), the TCP header (ports, sequence, flags, checksum over the
//! pseudo-header) and the classification of a reply.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;
pub const TCP_HEADER_LEN: usize = 20;
pub const IPPROTO_TCP: u8 = 6;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

/// Internet checksum (RFC 1071): one's complement of the one's complement
/// sum of 16-bit words.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_header(src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
    let mut tcp = vec![0u8; TCP_HEADER_LEN];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    // data offset: 5 words, no options
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    // A typical window; the scan never reads the value.
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
    tcp
}

/// Wrap a TCP segment in an IPv4 header with both checksums filled in.
fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, mut tcp: Vec<u8>) -> Vec<u8> {
    let tcp_sum = tcp_checksum(src, dst, &tcp);
    tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());

    let mut ip = vec![0u8; IPV4_HEADER_LEN];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((IPV4_HEADER_LEN + tcp.len()) as u16).to_be_bytes());
    ip[8] = 64; // ttl
    ip[9] = IPPROTO_TCP;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_sum = checksum(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    ip.extend_from_slice(&tcp);
    ip
}

/// Wrap a TCP segment in an IPv6 header with the TCP checksum filled in.
fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, mut tcp: Vec<u8>) -> Vec<u8> {
    let tcp_sum = tcp_checksum_v6(src, dst, &tcp);
    tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());

    let mut ip = vec![0u8; IPV6_HEADER_LEN];
    ip[0] = 0x60;
    // payload length: the TCP segment
    ip[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    ip[6] = IPPROTO_TCP;
    ip[7] = 64; // hop limit
    ip[8..24].copy_from_slice(&src.octets());
    ip[24..40].copy_from_slice(&dst.octets());

    ip.extend_from_slice(&tcp);
    ip
}

/// Build an IPv4 + TCP SYN segment from `src` to `dst:port`.
pub fn syn_segment(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    seq: u32,
) -> Vec<u8> {
    ipv4_packet(src, dst, tcp_header(src_port, dst_port, seq, 0, TCP_SYN))
}

/// Build an IPv6 + TCP SYN segment from `src` to `dst:port`.
pub fn syn_segment_v6(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    seq: u32,
) -> Vec<u8> {
    ipv6_packet(src, dst, tcp_header(src_port, dst_port, seq, 0, TCP_SYN))
}

/// Build the RST/ACK that closes a half-open connection: sent from us to the
/// host that answered our SYN, acknowledging its sequence number.
pub fn rst_segment(src: IpAddr, src_port: u16, reply: &TcpReply, seq: u32) -> Vec<u8> {
    let tcp = tcp_header(
        src_port,
        reply.src_port,
        seq,
        reply.seq.wrapping_add(1),
        TCP_RST | TCP_ACK,
    );
    match (src, reply.src) {
        (IpAddr::V4(a), IpAddr::V4(b)) => ipv4_packet(a, b, tcp),
        (IpAddr::V6(a), IpAddr::V6(b)) => ipv6_packet(a, b, tcp),
        // A scan probes one family, so the source matches the target.
        _ => unreachable!("source and target have the same family"),
    }
}

/// TCP checksum over the IPv4 pseudo-header plus the segment.
pub fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(IPPROTO_TCP);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

/// TCP checksum over the IPv6 pseudo-header plus the segment.
pub fn tcp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    // the upper-layer length is 32 bits in IPv6
    pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, IPPROTO_TCP]);
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

/// The fields of a reply that a scan cares about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpReply {
    pub src: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
}

impl TcpReply {
    pub fn is_syn_ack(&self) -> bool {
        self.flags & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK)
    }

    pub fn is_rst(&self) -> bool {
        self.flags & TCP_RST != 0
    }

    /// Whether this reply answers a probe with sequence number `seq`.
    ///
    /// A SYN/ACK must acknowledge our SYN (`ack == seq + 1`). A RST may carry
    /// that acknowledgement or none (a RST to a bare SYN often has no ACK
    /// flag), so an ACK-less RST is accepted and anything else must match.
    pub fn answers(&self, seq: u32) -> bool {
        let expected = seq.wrapping_add(1);
        if self.is_syn_ack() {
            return self.ack == expected;
        }
        if self.is_rst() {
            return self.flags & TCP_ACK == 0 || self.ack == expected;
        }
        false
    }
}

/// Parse a bare TCP segment (no IP header), as IPv6 raw sockets deliver
/// them. `src` is the address the segment came from, which the caller knows
/// because one scan probes one target.
pub fn parse_tcp_segment(tcp: &[u8], src: IpAddr) -> Option<TcpReply> {
    if tcp.len() < TCP_HEADER_LEN {
        return None;
    }
    Some(TcpReply {
        src,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
    })
}

/// Parse an IPv4 or IPv6 TCP packet (the payload of a raw socket). Returns
/// `None` for anything that is not a TCP segment with complete headers.
pub fn parse_tcp_reply(buf: &[u8]) -> Option<TcpReply> {
    let (src, tcp) = match buf.first()? >> 4 {
        4 => {
            if buf.len() < IPV4_HEADER_LEN {
                return None;
            }
            let ihl = usize::from(buf[0] & 0x0f) * 4;
            if ihl < IPV4_HEADER_LEN || buf[9] != IPPROTO_TCP {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
            (src, &buf[ihl..])
        }
        6 => {
            if buf.len() < IPV6_HEADER_LEN || buf[6] != IPPROTO_TCP {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[8..24]);
            (IpAddr::V6(Ipv6Addr::from(octets)), &buf[IPV6_HEADER_LEN..])
        }
        _ => return None,
    };
    if tcp.len() < TCP_HEADER_LEN {
        return None;
    }
    Some(TcpReply {
        src,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_an_independently_computed_value() {
        // Header without its checksum field, as verified with a separate
        // one's-complement implementation: the checksum for it is 0x9cbc.
        let mut hdr = [
            0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x68, 0xc0, 0xa8, 0x00, 0x01,
        ];
        assert_eq!(checksum(&hdr), 0x9cbc);
        // A header that carries its own checksum sums to zero.
        hdr[10..12].copy_from_slice(&0x9cbcu16.to_be_bytes());
        assert_eq!(checksum(&hdr), 0);
    }

    #[test]
    fn odd_length_is_padded() {
        assert_eq!(
            checksum(&[0x01, 0x02, 0x03]),
            checksum(&[0x01, 0x02, 0x03, 0x00])
        );
    }

    #[test]
    fn syn_segment_has_a_valid_ip_and_tcp_checksum() {
        let src = Ipv4Addr::new(127, 0, 0, 1);
        let dst = Ipv4Addr::new(127, 0, 0, 1);
        let pkt = syn_segment(src, 40000, dst, 22, 1234);
        assert_eq!(pkt.len(), IPV4_HEADER_LEN + TCP_HEADER_LEN);
        // A correct IP checksum makes the header sum to zero.
        assert_eq!(checksum(&pkt[..IPV4_HEADER_LEN]), 0);
        // A segment carrying its own checksum sums to zero over the
        // pseudo-header, which is how the receiver validates it.
        assert_eq!(tcp_checksum(src, dst, &pkt[IPV4_HEADER_LEN..]), 0);
        assert_eq!(pkt[9], IPPROTO_TCP);
        assert_eq!(pkt[IPV4_HEADER_LEN + 13], TCP_SYN);
    }

    #[test]
    fn ipv6_syn_segment_has_a_valid_tcp_checksum() {
        let src: Ipv6Addr = "::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let pkt = syn_segment_v6(src, 40000, dst, 443, 99);
        assert_eq!(pkt.len(), IPV6_HEADER_LEN + TCP_HEADER_LEN);
        assert_eq!(pkt[0] >> 4, 6);
        assert_eq!(pkt[6], IPPROTO_TCP);
        assert_eq!(tcp_checksum_v6(src, dst, &pkt[IPV6_HEADER_LEN..]), 0);
    }

    #[test]
    fn parse_round_trips_a_syn_ack() {
        // Build a SYN/ACK the same way and parse it back.
        let mut pkt = syn_segment(
            Ipv4Addr::new(10, 0, 0, 1),
            22,
            Ipv4Addr::new(10, 0, 0, 2),
            40000,
            7,
        );
        pkt[IPV4_HEADER_LEN + 13] = TCP_SYN | TCP_ACK;
        let reply = parse_tcp_reply(&pkt).unwrap();
        assert_eq!(reply.src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(reply.src_port, 22);
        assert_eq!(reply.dst_port, 40000);
        assert!(reply.is_syn_ack());
        assert!(!reply.is_rst());
    }

    #[test]
    fn parse_handles_ipv6() {
        let mut pkt = syn_segment_v6(
            "2001:db8::1".parse().unwrap(),
            443,
            "2001:db8::2".parse().unwrap(),
            40000,
            7,
        );
        pkt[IPV6_HEADER_LEN + 13] = TCP_SYN | TCP_ACK;
        let reply = parse_tcp_reply(&pkt).unwrap();
        assert_eq!(reply.src, IpAddr::V6("2001:db8::1".parse().unwrap()));
        assert_eq!(reply.src_port, 443);
        assert!(reply.is_syn_ack());
    }

    #[test]
    fn parse_rejects_non_tcp_and_short_buffers() {
        assert!(parse_tcp_reply(&[]).is_none());
        assert!(parse_tcp_reply(&[0x45; 10]).is_none());
        // IPv4 header claiming UDP
        let mut udp = vec![0u8; 40];
        udp[0] = 0x45;
        udp[9] = 17;
        assert!(parse_tcp_reply(&udp).is_none());
        // IPv6 without a complete TCP header
        let mut v6 = vec![0u8; 50];
        v6[0] = 0x60;
        v6[6] = IPPROTO_TCP;
        assert!(parse_tcp_reply(&v6).is_none());
    }

    #[test]
    fn rst_is_classified_as_closed() {
        let mut pkt = syn_segment(
            Ipv4Addr::new(10, 0, 0, 1),
            22,
            Ipv4Addr::new(10, 0, 0, 2),
            40000,
            7,
        );
        pkt[IPV4_HEADER_LEN + 13] = TCP_RST | TCP_ACK;
        let reply = parse_tcp_reply(&pkt).unwrap();
        assert!(reply.is_rst());
        assert!(!reply.is_syn_ack());
    }

    #[test]
    fn parse_tcp_segment_reads_a_bare_segment() {
        // IPv6 raw sockets deliver only the TCP segment.
        let pkt = syn_segment_v6(
            "2001:db8::1".parse().unwrap(),
            443,
            "2001:db8::2".parse().unwrap(),
            40000,
            7,
        );
        let tcp = &pkt[IPV6_HEADER_LEN..];
        let reply = parse_tcp_segment(tcp, "2001:db8::1".parse().unwrap()).unwrap();
        assert_eq!(reply.src_port, 443);
        assert_eq!(reply.dst_port, 40000);
        assert_eq!(reply.seq, 7);
        assert_eq!(reply.flags, TCP_SYN);
        assert!(parse_tcp_segment(&tcp[..10], "2001:db8::1".parse().unwrap()).is_none());
    }

    #[test]
    fn answers_checks_the_acknowledgement() {
        let base = TcpReply {
            src: "10.0.0.1".parse().unwrap(),
            src_port: 22,
            dst_port: 40000,
            seq: 1,
            ack: 101,
            flags: TCP_SYN | TCP_ACK,
        };
        assert!(base.answers(100));
        assert!(!base.answers(99));
        // A RST without ACK is accepted for any sequence.
        let rst = TcpReply {
            flags: TCP_RST,
            ack: 0,
            ..base.clone()
        };
        assert!(rst.answers(100));
        // A RST with a wrong ACK is not.
        let bad = TcpReply {
            flags: TCP_RST | TCP_ACK,
            ack: 5,
            ..base
        };
        assert!(!bad.answers(100));
    }
}
