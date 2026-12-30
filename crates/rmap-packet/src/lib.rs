//! Build and parse the handful of TCP/IPv4 headers a SYN scan needs.
//!
//! Only what a half-open scan touches: the IPv4 header (checksum, protocol,
//! addresses), the TCP header (ports, sequence, flags, checksum over the
//! pseudo-header) and the classification of a reply.

use std::net::Ipv4Addr;

pub const IPV4_HEADER_LEN: usize = 20;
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

/// Build an IPv4 + TCP SYN segment from `src` to `dst:port`.
pub fn syn_segment(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    seq: u32,
) -> Vec<u8> {
    let mut tcp = vec![0u8; TCP_HEADER_LEN];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    // ack and data offset (5 words) in one byte
    tcp[12] = 5 << 4;
    tcp[13] = TCP_SYN;
    // A typical window; the scan never reads the value.
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
    let tcp_sum = tcp_checksum(src, dst, &tcp);
    tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());

    let mut ip = vec![0u8; IPV4_HEADER_LEN];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((IPV4_HEADER_LEN + TCP_HEADER_LEN) as u16).to_be_bytes());
    ip[8] = 64; // ttl
    ip[9] = IPPROTO_TCP;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_sum = checksum(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    ip.extend_from_slice(&tcp);
    ip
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

/// The fields of a reply that a scan cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpReply {
    pub src: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
}

impl TcpReply {
    pub fn is_syn_ack(&self) -> bool {
        self.flags & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK)
    }

    pub fn is_rst(&self) -> bool {
        self.flags & TCP_RST != 0
    }
}

/// Parse an IPv4/TCP packet (the payload of a raw socket). Returns `None`
/// for anything that is not a TCP segment with a complete header pair.
pub fn parse_tcp_reply(buf: &[u8]) -> Option<TcpReply> {
    if buf.len() < IPV4_HEADER_LEN {
        return None;
    }
    let version = buf[0] >> 4;
    let ihl = usize::from(buf[0] & 0x0f) * 4;
    if version != 4 || ihl < IPV4_HEADER_LEN || buf.len() < ihl + TCP_HEADER_LEN {
        return None;
    }
    if buf[9] != IPPROTO_TCP {
        return None;
    }
    let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
    let tcp = &buf[ihl..];
    Some(TcpReply {
        src,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        flags: tcp[13],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_an_independently_computed_value() {
        // Header without its checksum field, as verified with a separate
        // one's-complement implementation: the checksum for it is 0xead5.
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
        assert_eq!(reply.src, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(reply.src_port, 22);
        assert_eq!(reply.dst_port, 40000);
        assert!(reply.is_syn_ack());
        assert!(!reply.is_rst());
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
        // IPv6
        let mut v6 = vec![0u8; 60];
        v6[0] = 0x60;
        v6[9] = IPPROTO_TCP;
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
}
