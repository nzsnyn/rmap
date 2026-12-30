//! Output formats for scan results.

use std::io::Write;

use rmap_core::{PortState, ScanResult};

pub mod json;
pub mod normal;
pub mod xml;

pub use json::to_json;
pub use normal::render_normal;
pub use xml::to_xml;

/// Anything that can present a finished scan.
pub trait ScanOutput {
    fn render(&self, results: &[ScanResult]) -> String;
}

/// Normal (human) output with or without the reason column.
#[derive(Debug, Clone, Copy)]
pub struct NormalOutput {
    pub show_reason: bool,
    pub show_all: bool,
}

impl ScanOutput for NormalOutput {
    fn render(&self, results: &[ScanResult]) -> String {
        render_normal(results, self.show_reason, self.show_all)
    }
}

/// Write a string to a file, creating parent directories when needed.
pub fn write_to_file(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut f = std::fs::File::create(path)?;
    f.write_all(content.as_bytes())
}

/// Group results by target address, preserving order.
pub fn group_by_target(results: &[ScanResult]) -> Vec<(std::net::IpAddr, Vec<&ScanResult>)> {
    let mut groups: Vec<(std::net::IpAddr, Vec<&ScanResult>)> = Vec::new();
    for r in results {
        match groups.last_mut() {
            Some((ip, list)) if *ip == r.target => list.push(r),
            _ => groups.push((r.target, vec![r])),
        }
    }
    groups
}

/// Count open ports per target.
pub fn open_count(results: &[ScanResult]) -> usize {
    results
        .iter()
        .filter(|r| r.state == PortState::Open)
        .count()
}
