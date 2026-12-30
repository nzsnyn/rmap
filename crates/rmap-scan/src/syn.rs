//! Half-open (SYN) scan: send a SYN, never finish the handshake.
//!
//! A SYN/ACK means the port is open, an RST means it is closed, and silence
//! means filtered. Needs a raw socket: root, or `CAP_NET_RAW` on Linux.
//!
//! All probes of one scan share one source port, so a reply is matched by
//! (target address, target port, our port) and its acknowledgement number.
//! Every key is registered before its probe is sent, so a fast reply is not
//! missed.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmap_core::{PortState, Protocol, Reason, ScanResult};
use rmap_packet::{parse_tcp_reply, parse_tcp_segment, rst_segment, syn_segment, syn_segment_v6};
use tokio::sync::oneshot;
use tokio::time::timeout;

/// What a reply told us about a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Open,
    Closed,
}

type Key = (IpAddr, u16);

/// The raw socket, registered with the runtime where the platform has one.
#[cfg(unix)]
type RawSock = tokio::io::unix::AsyncFd<socket2::Socket>;
#[cfg(not(unix))]
type RawSock = socket2::Socket;

/// How many times an unanswered probe is sent before giving up. A SYN
/// dropped by congestion is otherwise reported as filtered.
const ATTEMPTS: u32 = 2;

/// Whether this process can open a raw TCP socket here.
pub fn syn_scan_available() -> bool {
    raw_socket(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).is_ok()
}

fn raw_socket(target: IpAddr) -> io::Result<socket2::Socket> {
    let domain = if target.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::RAW, Some(socket2::Protocol::TCP))?;
    // We build the IP header ourselves; without this the kernel prepends its
    // own and treats ours as TCP data (source port 0x4500 instead of ours).
    if target.is_ipv4() {
        sock.set_header_included_v4(true)?;
    } else {
        sock.set_header_included_v6(true)?;
    }
    // A burst of replies must fit in the socket queue, or the kernel drops
    // them and open ports look filtered.
    sock.set_recv_buffer_size(4 << 20).ok();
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
    limiter: Arc<tokio::sync::Semaphore>,
) -> io::Result<Vec<ScanResult>> {
    let local = local_address_for(target)?;
    let sock = raw_socket(target)?;
    // send() on a raw IP socket needs a destination, so connect() it; binding
    // first keeps our chosen address and port instead of kernel-chosen ones.
    sock.bind(&socket2::SockAddr::from(SocketAddr::new(local, src_port)))?;
    sock.connect(&socket2::SockAddr::from(SocketAddr::new(target, 0)))?;
    // The reader must wake on readability instead of polling: a burst of
    // replies can overflow the queue between two polls, and a dropped reply
    // turns an open port into "filtered".
    #[cfg(unix)]
    // SAFETY: the AsyncFd owns the socket and keeps it open for its whole
    // lifetime; nothing else closes its descriptor.
    let sock = Arc::new(unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(sock, tokio::io::Interest::READABLE)?
    });
    // Elsewhere (Windows) the socket is used directly and the reader polls.
    #[cfg(not(unix))]
    let sock = Arc::new(sock);
    let pending: Arc<Mutex<HashMap<Key, oneshot::Sender<Answer>>>> =
        Arc::new(Mutex::new(HashMap::with_capacity(ports.len())));

    // One reader for the whole scan: it parses every reply and wakes the
    // probe waiting for it.
    let reader = tokio::spawn(read_replies(
        sock.clone(),
        pending.clone(),
        local,
        target,
        src_port,
    ));

    let mut tasks = Vec::with_capacity(ports.len());
    for &port in ports {
        let (sock, limiter) = (sock.clone(), limiter.clone());
        let (tx, mut rx) = oneshot::channel();
        let pending = pending.clone();
        pending.lock().unwrap().insert((target, port), tx);
        let seq = seq_for(port);
        let packet = segment(local, src_port, target, port, seq);
        // Spawned, not just created: a future only runs while it is polled,
        // so awaiting them one by one would send one SYN, wait for its
        // timeout, then send the next. The reply map is keyed per port.
        tasks.push(tokio::spawn(async move {
            let probe = Probe {
                sock,
                pending,
                target,
                port,
                packet,
                timeout_dur,
                limiter,
            };
            probe_with(&probe, &mut rx).await
        }));
    }
    let mut results = Vec::with_capacity(tasks.len());
    for task in tasks {
        // A probe never panics; treat a joined error as no result.
        if let Ok(result) = task.await {
            results.push(result);
        }
    }
    reader.abort();
    results.sort_by_key(|r| r.port);
    Ok(results)
}

/// Send one probe (retrying once on silence) and turn the outcome into a
/// result.
/// A probe: the socket, the reply map, the port and its limits.
struct Probe {
    sock: Arc<RawSock>,
    pending: Arc<Mutex<HashMap<Key, oneshot::Sender<Answer>>>>,
    target: IpAddr,
    port: u16,
    packet: Vec<u8>,
    timeout_dur: Duration,
    limiter: Arc<tokio::sync::Semaphore>,
}

async fn probe_with(p: &Probe, rx: &mut oneshot::Receiver<Answer>) -> ScanResult {
    // The same run-wide limiter the connect scan uses: without it every port
    // of a big scan would be in flight at once.
    let _permit = p.limiter.acquire().await;
    let mut answered = None;
    let mut sent = true;
    for attempt in 0..ATTEMPTS {
        if send(&p.sock, &p.packet).is_err() {
            sent = false;
            break;
        }
        match timeout(p.timeout_dur, &mut *rx).await {
            Ok(Ok(answer)) => {
                answered = Some(answer);
                break;
            }
            // The sender was dropped: the reader stopped.
            Ok(Err(_)) => break,
            // Silence: send again while attempts remain.
            Err(_) if attempt + 1 == ATTEMPTS => break,
            Err(_) => {}
        }
    }
    let (state, reason) = match (sent, answered) {
        (false, _) => (PortState::Filtered, Reason::LocalError),
        (true, Some(Answer::Open)) => (PortState::Open, Reason::SynAck),
        (true, Some(Answer::Closed)) => (PortState::Closed, Reason::Reset),
        (true, None) => (PortState::Filtered, Reason::NoResponse),
    };
    p.pending.lock().unwrap().remove(&(p.target, p.port));
    ScanResult::new(p.target, Protocol::Tcp, p.port, state, reason)
}

fn segment(local: IpAddr, src_port: u16, target: IpAddr, port: u16, seq: u32) -> Vec<u8> {
    match (local, target) {
        (IpAddr::V4(s), IpAddr::V4(d)) => syn_segment(s, src_port, d, port, seq),
        (IpAddr::V6(s), IpAddr::V6(d)) => syn_segment_v6(s, src_port, d, port, seq),
        // local_address_for keeps the family of the target.
        _ => unreachable!("source and target have the same family"),
    }
}

/// Our source address for a target: ask the routing table by connecting a
/// UDP socket (which sends nothing).
fn local_address_for(target: IpAddr) -> io::Result<IpAddr> {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = std::net::UdpSocket::bind(bind)?;
    sock.connect(SocketAddr::new(target, 9))?;
    Ok(sock.local_addr()?.ip())
}

/// Sequence numbers only have to be unique per probe within a scan.
fn seq_for(port: u16) -> u32 {
    u32::from(port) << 16 | u32::from(port)
}

async fn read_replies(
    sock: Arc<RawSock>,
    pending: Arc<Mutex<HashMap<Key, oneshot::Sender<Answer>>>>,
    local: IpAddr,
    target: IpAddr,
    src_port: u16,
) {
    // recv() wants maybe-uninitialized storage; only the first n bytes are
    // ever read, and the kernel initializes those.
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];
    loop {
        let n = match recv_one(&sock, &mut buf).await {
            Some(n) => n,
            None => return,
        };
        // SAFETY: recv returned n, so the kernel wrote those bytes.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
        // IPv4 raw sockets deliver the IP header, IPv6 ones strip it, so
        // IPv6 replies are bare TCP segments attributed to the target.
        let reply = match parse_tcp_reply(bytes) {
            Some(reply) => reply,
            None if local.is_ipv6() => match parse_tcp_segment(bytes, target) {
                Some(reply) => reply,
                None => continue,
            },
            None => continue,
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
        // Only a reply whose acknowledgement matches the probe's sequence
        // belongs to it.
        if !reply.answers(seq_for(reply.src_port)) {
            continue;
        }
        let key = (reply.src, reply.src_port);
        let sender = pending.lock().unwrap().remove(&key);
        if let Some(tx) = sender {
            let _ = tx.send(answer);
        } else {
            continue;
        }
        if answer == Answer::Open {
            // Answering a SYN/ACK with nothing would leave the target
            // retransmitting it, so finish the exchange with a RST.
            let rst = rst_segment(local, src_port, &reply, 0);
            let _ = send(&sock, &rst);
        }
    }
}

/// Send raw bytes through the socket, whatever its platform wrapper.
fn send(sock: &RawSock, packet: &[u8]) -> io::Result<usize> {
    #[cfg(unix)]
    {
        sock.get_ref().send(packet)
    }
    #[cfg(not(unix))]
    {
        sock.send(packet)
    }
}

/// Receive one reply, or None when the socket fails.
#[cfg(unix)]
async fn recv_one(sock: &RawSock, buf: &mut [std::mem::MaybeUninit<u8>]) -> Option<usize> {
    loop {
        // Wait until the socket is readable, then drain it without ever
        // missing a burst: polling would overflow the queue and drop replies.
        let mut ready = sock.readable().await.ok()?;
        match ready.try_io(|inner| inner.get_ref().recv(buf)) {
            Ok(Ok(n)) => return Some(n),
            // A read error ends the scan; WouldBlock just means another
            // task drained the socket first.
            Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Ok(Err(_)) => return None,
            Err(_) => continue,
        }
    }
}

/// Receive one reply, or None when the socket fails.
#[cfg(not(unix))]
async fn recv_one(sock: &RawSock, buf: &mut [std::mem::MaybeUninit<u8>]) -> Option<usize> {
    loop {
        match sock.recv(buf) {
            Ok(n) => return Some(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(_) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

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
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 443,
            dst_port: 40000,
            seq: 7,
            ack: 40001,
            flags: rmap_packet::TCP_SYN | rmap_packet::TCP_ACK,
        };
        let pkt = rst_segment(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40000, &reply, 0);
        let parsed = parse_tcp_reply(&pkt).unwrap();
        // Source is the client (our address and port), destination the server.
        assert_eq!(parsed.src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(parsed.src_port, 40000);
        assert_eq!(parsed.dst_port, 443);
        assert_eq!(parsed.ack, 8);
        assert!(parsed.is_rst());
    }

    #[test]
    fn segment_family_follows_the_target() {
        let v4 = segment(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            40000,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            22,
            1,
        );
        assert_eq!(v4[0] >> 4, 4);
        let v6 = segment(
            IpAddr::V6("::1".parse().unwrap()),
            40000,
            IpAddr::V6("::1".parse().unwrap()),
            22,
            1,
        );
        assert_eq!(v6[0] >> 4, 6);
    }

    #[test]
    fn local_address_keeps_the_family() {
        assert!(local_address_for("127.0.0.1".parse().unwrap())
            .unwrap()
            .is_ipv4());
        assert!(local_address_for("::1".parse().unwrap()).unwrap().is_ipv6());
    }

    #[test]
    fn availability_does_not_panic() {
        // Only asserts that the check returns; the result depends on the
        // privileges of whoever runs the tests.
        let _ = syn_scan_available();
    }
}
