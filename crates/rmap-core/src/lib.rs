//! Core types and parsers for [`rmap`](https://github.com/nzsnyn/rmap).
//!
//! This crate is dependency-light on purpose: everything that describes a
//! scan (targets, port specifications, results) lives here so that the
//! scanning engine, probe engine and output formats all share one vocabulary.
//!
//! # Example
//!
//! ```
//! use rmap_core::{TargetSpec, PortSpec};
//!
//! let target: TargetSpec = "192.168.1.0/30".parse().unwrap();
//! assert_eq!(target.hosts().count(), 2); // /30 → 2 usable hosts
//!
//! let ports: PortSpec = "22,80,443,1000-1002".parse().unwrap();
//! assert_eq!(ports.iter().count(), 6);
//! ```

pub mod error;
pub mod port;
pub mod scan;
pub mod services;
pub mod target;

pub use error::ParseError;
pub use port::PortSpec;
pub use scan::{PortState, Protocol, Reason, ScanResult};
pub use services::{service_name, TOP_TCP_PORTS};
pub use target::TargetSpec;
