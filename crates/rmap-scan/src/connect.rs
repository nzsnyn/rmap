use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rmap_core::{PortSpec, PortState, Protocol, Reason, ScanResult};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Error type for scan setup failures (bad address, unreachable resolver...).
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("invalid target address: {0}")]
    InvalidTarget(String),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// Configuration for one scan.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Target address to scan.
    pub target: IpAddr,
    /// Ports to try.
    pub ports: PortSpec,
    /// Per-port timeout.
    pub timeout: Duration,
    /// Maximum number of concurrent probes.
    pub concurrency: usize,
    /// Report closed ports too (nmap shows them only with `-v`).
    pub show_closed: bool,
}

impl ScanConfig {
    pub fn new(target: IpAddr, ports: PortSpec) -> Self {
        ScanConfig {
            target,
            ports,
            timeout: Duration::from_millis(1500),
            concurrency: 512,
            show_closed: false,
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
        self.show_closed = show;
        self
    }
}

/// Perform a TCP connect scan and return one result per probed port,
/// sorted by port number.
///
/// A port is `open` when a connection is accepted, `closed` when the peer
/// refuses it, and `filtered` when nothing answers before the timeout.
pub async fn connect_scan(config: ScanConfig) -> Vec<ScanResult> {
    ConnectScanner::new(config).run().await
}

/// Reusable connect scanner; [`connect_scan`] is a thin wrapper over this.
pub struct ConnectScanner {
    config: ScanConfig,
}

impl ConnectScanner {
    pub fn new(config: ScanConfig) -> Self {
        ConnectScanner { config }
    }

    pub async fn run(self) -> Vec<ScanResult> {
        let target = self.config.target;
        let timeout_dur = self.config.timeout;
        let show_closed = self.config.show_closed;
        let sem = Arc::new(Semaphore::new(self.config.concurrency));
        let mut tasks: JoinSet<ScanResult> = JoinSet::new();

        // Probe in small waves so a /0 range does not enqueue 65k tasks at once.
        const WAVE: usize = 4096;
        let mut results = Vec::with_capacity(self.config.ports.count() as usize);
        let mut wave: Vec<u16> = Vec::with_capacity(WAVE);

        for port in self.config.ports.iter() {
            wave.push(port);
            if wave.len() == WAVE {
                Self::run_wave(&mut tasks, &sem, target, &wave, timeout_dur).await;
                while let Some(res) = tasks.join_next().await {
                    if let Ok(r) = res {
                        if show_closed || r.state != PortState::Closed {
                            results.push(r);
                        }
                    }
                }
                wave.clear();
            }
        }
        if !wave.is_empty() {
            Self::run_wave(&mut tasks, &sem, target, &wave, timeout_dur).await;
            while let Some(res) = tasks.join_next().await {
                if let Ok(r) = res {
                    if show_closed || r.state != PortState::Closed {
                        results.push(r);
                    }
                }
            }
        }

        results.sort_unstable_by_key(|r| r.port);
        results
    }

    async fn run_wave(
        tasks: &mut JoinSet<ScanResult>,
        sem: &Arc<Semaphore>,
        target: IpAddr,
        ports: &[u16],
        timeout_dur: Duration,
    ) {
        for &port in ports {
            let permit = sem.clone().acquire_owned().await;
            let Ok(permit) = permit else { break };
            tasks.spawn(async move {
                let _permit = permit;
                probe(target, port, timeout_dur).await
            });
        }
    }
}

/// Probe one TCP port with the connect technique.
async fn probe(target: IpAddr, port: u16, timeout_dur: Duration) -> ScanResult {
    let addr = SocketAddr::new(target, port);
    let outcome = timeout(timeout_dur, TcpStream::connect(addr)).await;
    let (state, reason) = match outcome {
        Ok(Ok(_stream)) => (PortState::Open, Reason::ConnAccept),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
            (PortState::Closed, Reason::ConnRefused)
        }
        Ok(Err(_)) => (PortState::Filtered, Reason::NoResponse),
        Err(_elapsed) => (PortState::Filtered, Reason::NoResponse),
    };
    ScanResult::new(target, Protocol::Tcp, port, state, reason)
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
        assert_eq!(results[0].state, PortState::Closed);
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
        assert!(results.is_empty());
    }
}
