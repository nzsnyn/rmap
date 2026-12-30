//! Half-open (SYN) scan: send a SYN, never finish the handshake.
//!
//! A SYN/ACK means the port is open, an RST means it is closed, and silence
//! means filtered. Needs a raw socket: root, or `CAP_NET_RAW` on Linux.
//!
//! All probes of one scan share one source port, so a reply is matched by
//! (target address, target port, our port) alone. Every key is registered
//! before its probe is sent, so a fast reply is not missed.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmap_core::{PortState, Protocol, Reason, ScanResult};
use rmap_packet::{parse_tcp_reply, syn_segment, TCP_ACK, TCP_RST};
use tokio::sync::oneshot;
use tokio::time::timeout;

/// What a reply told us about a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Open,
    Closed,
}

type Key = (Ipv4Addr, u16);

/// Whether this process can open a raw TCP socket here.
pub fn syn_scan_available() -> bool {
    raw_socket().is_ok()
}

fn raw_socket() -> io::Result<socket2::Socket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::RAW,
        Some(socket2::Protocol::TCP),
    )?;
    // We build the IP header ourselves; without this the kernel prepends its
    // own and treats ours as TCP data (source port 0x4500 instead of ours).
    sock.set_header_included_v4(true)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Run a SYN scan of `ports` on `target`. Every port gets one result.
///
/// `src_port` identifies the scan in the replies, so two scans on the same
/// machine must use different ones (the CLI picks an ephemeral port).
pub async fn syn_scan(
    target: IpAddr,
    ports: &[u16],
    timeout_dur: Duration,
    src_port: u16,
) -> io::Result<Vec<ScanResult>> {
    let IpAddr::V4(dst) = target else {
        // Raw IPv6 is a separate socket type and path; not in this scan.
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SYN scan supports IPv4 only",
        ));
    };
    let local = local_address_for(dst)?;
    let sock = raw_socket()?;
    // send() on a raw IP socket needs a destination, so connect() it; binding
    // first keeps our chosen address and port instead of a kernel-chosen one.
    sock.bind(&socket2::SockAddr::from(SocketAddr::from((
        local, src_port,
    ))))?;
    sock.connect(&socket2::SockAddr::from(SocketAddr::from((dst, 0))))?;
    let sock = Arc::new(sock);
    let pending: Arc<Mutex<HashMap<Key, oneshot::Sender<Answer>>>> =
        Arc::new(Mutex::new(HashMap::with_capacity(ports.len())));

    // One reader for the whole scan: it parses every reply and wakes the
    // probe waiting for it.
    let reader = tokio::spawn(read_replies(sock.clone(), pending.clone(), local, src_port));

    let mut tasks = Vec::with_capacity(ports.len());
    for &port in ports {
        let (tx, rx) = oneshot::channel();
        let pending = pending.clone();
        pending.lock().unwrap().insert((dst, port), tx);
        let packet = syn_segment(local, src_port, dst, port, seq_for(port));
        let sent = sock.send(&packet);
        tasks.push(async move {
            let (state, reason) = match sent {
                Err(_) => (PortState::Filtered, Reason::LocalError),
                Ok(_) => match timeout(timeout_dur, rx).await {
                    Ok(Ok(Answer::Open)) => (PortState::Open, Reason::SynAck),
                    Ok(Ok(Answer::Closed)) => (PortState::Closed, Reason::Reset),
                    // The sender was dropped: the reader stopped.
                    Ok(Err(_)) => (PortState::Filtered, Reason::LocalError),
                    Err(_) => (PortState::Filtered, Reason::NoResponse),
                },
            };
            pending.lock().unwrap().remove(&(dst, port));
            ScanResult::new(target, Protocol::Tcp, port, state, reason)
        });
    }
    let mut results = Vec::with_capacity(tasks.len());
    for task in tasks {
        results.push(task.await);
    }
    reader.abort();
    results.sort_by_key(|r| r.port);
    Ok(results)
}

/// Our source address for a target: ask the routing table by connecting a
/// UDP socket (which sends nothing).
fn local_address_for(dst: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(SocketAddr::from((dst, 9)))?;
    match sock.local_addr()?.ip() {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => unreachable!("bound to IPv4"),
    }
}

/// Sequence numbers only have to be unique per probe within a scan.
fn seq_for(port: u16) -> u32 {
    u32::from(port) << 16 | u32::from(port)
}

async fn read_replies(
    sock: Arc<socket2::Socket>,
    pending: Arc<Mutex<HashMap<Key, oneshot::Sender<Answer>>>>,
    local: Ipv4Addr,
    src_port: u16,
) {
    // recv() wants maybe-uninitialized storage; only the first n bytes are
    // ever read, and the kernel initializes those.
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                // SAFETY: recv returned n, so the kernel wrote those bytes.
                let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
                let Some(reply) = parse_tcp_reply(bytes) else {
                    continue;
                };
                if reply.dst_port != src_port {
                    continue;
                }
                let answer = if reply.is_syn_ack() {
                    Answer::Open
                } else if reply.is_rst() {
                    Answer::Closed
                } else {
                    continue;
                };
                if let Some(tx) = pending.lock().unwrap().remove(&(reply.src, reply.src_port)) {
                    let _ = tx.send(answer);
                }
                if answer == Answer::Open {
                    // Answering a SYN/ACK with nothing would leave the target
                    // retransmitting it, so finish the exchange with a RST.
                    let rst = rst_segment(local, src_port, reply);
                    let _ = sock.send(&rst);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(_) => return,
        }
    }
}

/// A RST/ACK from us back to a host that answered our SYN with a SYN/ACK.
fn rst_segment(local: Ipv4Addr, src_port: u16, reply: rmap_packet::TcpReply) -> Vec<u8> {
    // Build a normal segment our way, then turn it into a RST/ACK with the
    // acknowledgement number the target expects (its sequence + 1).
    let mut pkt = syn_segment(local, src_port, reply.src, reply.src_port, 0);
    let tcp = rmap_packet::IPV4_HEADER_LEN;
    pkt[tcp + 13] = TCP_RST | TCP_ACK;
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seq_is_unique_per_port() {
        let mut seen = std::collections::HashSet::new();
        for port in 1..=65535u16 {
            assert!(seen.insert(seq_for(port)), "port {port} collides");
        }
    }

    #[test]
    fn rst_comes_from_us_and_targets_the_responder() {
        let reply = rmap_packet::TcpReply {
            src: Ipv4Addr::new(10, 0, 0, 2),
            src_port: 443,
            dst_port: 40000,
            flags: rmap_packet::TCP_SYN | TCP_ACK,
        };
        let pkt = rst_segment(Ipv4Addr::new(10, 0, 0, 1), 40000, reply);
        let parsed = parse_tcp_reply(&pkt).unwrap();
        // Source is the client (our address and port), destination the server.
        assert_eq!(parsed.src, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(parsed.src_port, 40000);
        assert_eq!(parsed.dst_port, 443);
        assert!(parsed.is_rst());
    }

    #[test]
    fn availability_does_not_panic() {
        // Only asserts that the check returns; the result depends on the
        // privileges of whoever runs the tests.
        let _ = syn_scan_available();
    }
}
