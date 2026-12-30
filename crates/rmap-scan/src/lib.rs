//! Scanning engine for [`rmap`](https://github.com/nzsnyn/rmap).
//!
//! v0.1 implements the TCP connect scan (`-sT`): the most portable technique,
//! it needs no privileges and works against every TCP stack. Raw SYN scanning
//! arrives in a later milestone.
//!
//! # Example
//!
//! ```no_run
//! use rmap_core::PortSpec;
//! use rmap_scan::{ScanConfig, connect_scan};
//!
//! # async fn run() {
//! let config = ScanConfig::new("127.0.0.1".parse().unwrap(), PortSpec::from_ranges([(1, 1024)]));
//! let results = connect_scan(config).await;
//! for r in results {
//!     println!("{} {}", r.port, r.state.as_str());
//! }
//! # }
//! ```

mod connect;
mod syn;

pub use connect::{connect_scan, connect_scan_shared, ConnectScanner, ScanConfig};
pub use syn::{syn_scan, syn_scan_available};
