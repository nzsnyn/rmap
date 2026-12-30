use std::fmt::Write as _;

use rmap_core::{service_name, PortState, Reason, ScanResult};

use crate::output::{group_by_target, open_count};

/// Render results in nmap-like normal format:
///
/// ```text
/// Starting rmap 0.1.0
/// Nmap-like output for host 127.0.0.1
/// PORT   STATE SERVICE
/// 22/tcp open  ssh
/// ...
/// rmap done: 1 IP address (1 host up) scanned in 0.12 seconds
/// ```
pub fn render_normal(results: &[ScanResult], show_reason: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Starting rmap {}", env!("CARGO_PKG_VERSION"));

    for (ip, rows) in group_by_target(results) {
        let _ = writeln!(out, "\nrmap scan report for {ip}");
        // A host that only timed out gave no evidence it is up.
        let up = rows
            .iter()
            .any(|r| !(r.state == PortState::Filtered && r.reason == Reason::NoResponse));
        let _ = writeln!(
            out,
            "{}",
            if up {
                "Host is up."
            } else {
                "Host seems down."
            }
        );
        if show_reason {
            let _ = writeln!(
                out,
                "{:<12} {:<12} {:<10} REASON",
                "PORT", "STATE", "SERVICE"
            );
        } else {
            let _ = writeln!(out, "{:<12} {:<12} SERVICE", "PORT", "STATE");
        }
        for r in rows {
            let port = format!("{}/{}", r.port, r.protocol.as_str());
            let service = service_name(r.port);
            if show_reason {
                let _ = writeln!(
                    out,
                    "{:<12} {:<12} {:<10} {}",
                    port,
                    r.state.as_str(),
                    service,
                    r.reason.as_str()
                );
            } else {
                let _ = writeln!(out, "{:<12} {:<12} {}", port, r.state.as_str(), service);
            }
        }
    }

    let hosts = group_by_target(results).len();
    let open = open_count(results);
    let _ = write!(
        out,
        "\nrmap done: {hosts} IP address{} ({} host up) scanned, {} open port{} found",
        if hosts == 1 { "" } else { "es" },
        hosts,
        open,
        if open == 1 { "" } else { "s" }
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmap_core::{PortState, Protocol, Reason};

    fn result(port: u16, state: PortState) -> ScanResult {
        ScanResult::new(
            "127.0.0.1".parse().unwrap(),
            Protocol::Tcp,
            port,
            state,
            Reason::ConnAccept,
        )
    }

    #[test]
    fn renders_ports_and_summary() {
        let out = render_normal(
            &[result(22, PortState::Open), result(80, PortState::Open)],
            false,
        );
        assert!(out.contains("22/tcp"));
        assert!(out.contains("ssh"));
        assert!(out.contains("80/tcp"));
        assert!(out.contains("2 open ports found"));
    }

    #[test]
    fn reason_column_is_optional() {
        let out = render_normal(&[result(22, PortState::Open)], true);
        assert!(out.contains("REASON"));
        assert!(out.contains("conn-accept"));
    }

    #[test]
    fn timeout_only_target_is_not_reported_up() {
        let mut r = result(80, PortState::Filtered);
        r.reason = Reason::NoResponse;
        let out = render_normal(&[r], false);
        assert!(out.contains("Host seems down."));
        assert!(!out.contains("Host is up."));
    }
}
