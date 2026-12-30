//! `rmap` command-line interface.
//!
//! Parses nmap-style arguments, runs the scan and prints results in one of
//! several formats. The public logic is split into modules so the integration
//! tests can exercise it through the real binary.

pub mod cli;
pub mod output;
pub mod run;

pub use cli::Args;
pub use run::run_scan;
