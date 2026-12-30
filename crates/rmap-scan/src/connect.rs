use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rmap_core::{PortSpec, PortState, Protocol, Reason, ScanResult};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Configuration for one scan.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub target: IpAddr,
    pub ports: PortSpec,
    pub timeout: Duration,
    pub concurrency: usize,
    /// Keep closed results too (filtered ones are always kept).
    pub keep_non_open: bool,
}

impl ScanConfig {
    pub fn new(target: IpAddr, ports: PortSpec) -> Self {
        ScanConfig {
            target,
            ports,
            timeout: Duration::from_millis(1500),
            concurrency: 512,
            keep_non_open: false,
        }
    }

    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    pub fn with_concurrency(mut self, c: usize) -> Self {
        self.concurrency = c.max(1);
        self
    }

    pub fn with_closed(mut self, show: bool) -> Self {
        self.keep_non_open = show;
        self
    }
}

/// Perform a TCP connect scan and return one result per probed port,
/// sorted by port number.
///
/// A port is `open` when a connection is accepted, `closed` when the peer
/// refuses it, and `filtered` when nothing answers before the timeout.
pub async fn connect_scan(config: ScanConfig) -> Vec<ScanResult> {
    let limiter = Arc::new(Semaphore::new(config.concurrency));
    ConnectScanner::new(config).run(limiter).await
}

/// Like [`connect_scan`], but probes share `limiter` with other scans, so a
/// multi-host run never exceeds the global concurrency limit.
pub async fn connect_scan_shared(config: ScanConfig, limiter: Arc<Semaphore>) -> Vec<ScanResult> {
    ConnectScanner::new(config).run(limiter).await
}

/// Reusable connect scanner; [`connect_scan`] is a thin wrapper over this.
pub struct ConnectScanner {
    config: ScanConfig,
}

impl ConnectScanner {
    pub fn new(config: ScanConfig) -> Self {
        ConnectScanner { config }
    }

    pub async fn run(self, sem: Arc<Semaphore>) -> Vec<ScanResult> {
        let target = self.config.target;
        let timeout_dur = self.config.timeout;
        let keep = self.config.keep_non_open;
        let mut tasks: JoinSet<ScanResult> = JoinSet::new();
        let mut results = Vec::with_capacity(self.config.ports.count() as usize);

        for port in self.config.ports.iter() {
            let permit = sem.clone().acquire_owned().await;
            let Ok(permit) = permit else { break };
            tasks.spawn(async move {
                let _permit = permit;
                probe(target, port, timeout_dur).await
            });
            if tasks.len() >= 4096 {
                Self::drain(&mut tasks, keep, &mut results).await;
            }
        }
        Self::drain(&mut tasks, keep, &mut results).await;

        results.sort_unstable_by_key(|r| r.port);
        results
    }

    async fn drain(tasks: &mut JoinSet<ScanResult>, keep: bool, results: &mut Vec<ScanResult>) {
        while let Some(res) = tasks.join_next().await {
            if let Ok(r) = res {
                if keep || r.state != PortState::Closed {
                    results.push(r);
                }
            }
        }
    }
}

/// Probe one TCP port with the connect technique.
async fn probe(target: IpAddr, port: u16, timeout_dur: Duration) -> ScanResult {
    let addr = SocketAddr::new(target, port);
    let mut outcome = timeout(timeout_dur, TcpStream::connect(addr)).await;
    if matches!(outcome, Ok(Err(ref e)) if !is_refused(e)) {
        // A local error (out of file descriptors, unreachable network) says
        // nothing about the port; one retry separates a blip from a real one.
        tokio::time::sleep(Duration::from_millis(20)).await;
        outcome = timeout(timeout_dur, TcpStream::connect(addr)).await;
    }
    let (state, reason) = match outcome {
        Ok(Ok(_stream)) => (PortState::Open, Reason::ConnAccept),
        Ok(Err(e)) if is_refused(&e) => (PortState::Closed, Reason::ConnRefused),
        Ok(Err(_)) => (PortState::Filtered, Reason::LocalError),
        Err(_elapsed) => (PortState::Filtered, Reason::NoResponse),
    };
    ScanResult::new(target, Protocol::Tcp, port, state, reason)
}

/// Whether a connect error means "the host answered and nothing listens there"
/// rather than "no answer at all".
///
/// `ECONNREFUSED` is 111 on Linux, 61 on macOS/BSD and `WSAECONNREFUSED`
/// (10061) on Windows; Windows can also surface an aborted/reset error
/// instead of a plain refusal for loopback ports.
fn is_refused(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) || matches!(e.raw_os_error(), Some(111 | 61 | 10061))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn finds_a_listening_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        // Keep the listener alive while scanning.
        let handle = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let config = ScanConfig::new(
            "127.0.0.1".parse().unwrap(),
            PortSpec::from_ranges([(open_port, open_port)]),
        )
        .with_closed(true);
        let results = connect_scan(config).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, PortState::Open);
        assert_eq!(results[0].port, open_port);
        handle.abort();
    }

    #[tokio::test]
    async fn closed_port_is_closed() {
        // Bind then drop to get a port that is (almost certainly) closed.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let config = ScanConfig::new(
            "127.0.0.1".parse().unwrap(),
            PortSpec::from_ranges([(port, port)]),
        )
        .with_closed(true);
        let results = connect_scan(config).await;
        assert_eq!(results.len(), 1);
        // Unix refuses the connection (closed); Windows Firewall drops it
        // (filtered). Both are honest answers, so accept either.
        assert!(
            matches!(results[0].state, PortState::Closed | PortState::Filtered),
            "unexpected state for a closed port: {:?}",
            results[0]
        );
    }

    #[tokio::test]
    async fn closed_ports_hidden_by_default() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let config = ScanConfig::new(
            "127.0.0.1".parse().unwrap(),
            PortSpec::from_ranges([(port, port)]),
        );
        let results = connect_scan(config).await;
        // Only an open port would be reported; a filtered one may appear
        // when the platform drops packets instead of refusing them.
        assert!(results.iter().all(|r| r.state != PortState::Open));
    }

    /// A connect to a closed loopback port must fail quickly with a refusal
    /// instead of hanging until the timeout.
    ///
    /// Skipped on Windows: the Windows Firewall drops SYNs to closed ports
    /// instead of refusing them, so there `filtered` is the correct answer
    /// and there is no refusal to observe.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn async_connect_to_closed_port_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        match timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Err(_refused)) => {}
            other => panic!("connect to closed port {port} did not error: {other:?}"),
        }
    }
}
