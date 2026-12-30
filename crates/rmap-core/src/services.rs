//! Most common TCP ports and their service names.
//!
//! Data derived from `nmap-services` (port, service, open frequency), sorted
//! by how often the port is found open. `-F`, `--top-ports` and the default
//! scan all read this table, and so does the SERVICE column.
//!
//! The table is static: regenerate it with `scripts/update-services.py` when
//! nmap's data changes (it downloads `nmap-services` and rewrites the table).
//! Ports missing from nmap's data but common in practice are listed in
//! `EXTRA_PORTS` and looked up first; the script only rewrites the table, so
//! hand-made entries survive a regeneration.

/// The 1000 most common TCP ports as `(port, service)`, most common first.
pub static TOP_TCP_PORTS: [(u16, &str); 1000] = include!("services_table.rs");

/// Ports worth naming that `nmap-services` lacks or mislabels, looked up
/// before the table. 3000 is nmap's `ppp` (a PPP daemon), but in practice it
/// is almost always a development server (Grafana, Node, Rails).
static EXTRA_PORTS: [(u16, &str); 2] = [(3000, "dev-http"), (5173, "vite")];

/// Service name for a port, or `"unknown"`.
pub fn service_name(port: u16) -> &'static str {
    EXTRA_PORTS
        .iter()
        .chain(TOP_TCP_PORTS.iter())
        .find(|(p, _)| *p == port)
        .map(|(_, name)| *name)
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_unique() {
        // 80 is the port most often found open; every port appears once.
        assert_eq!(TOP_TCP_PORTS[0].0, 80);
        let mut ports: Vec<u16> = TOP_TCP_PORTS.iter().map(|(p, _)| *p).collect();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), TOP_TCP_PORTS.len());
    }

    #[test]
    fn service_lookup() {
        assert_eq!(service_name(22), "ssh");
        assert_eq!(service_name(3306), "mysql");
        assert_eq!(service_name(54321), "unknown");
        // Extra ports win over the nmap table.
        assert_eq!(service_name(3000), "dev-http");
        assert_eq!(service_name(5173), "vite");
    }
}
