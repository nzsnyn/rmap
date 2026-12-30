use std::fmt::Write as _;

use rmap_core::ScanResult;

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
        let _ = writeln!(out, "Host is up.");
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

/// Minimal built-in service name guess for well-known ports.
/// A real `nmap-services` database lands in a later version.
pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "domain",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        161 => "snmp",
        389 => "ldap",
        443 => "https",
        445 => "microsoft-ds",
        465 => "smtps",
        514 => "syslog",
        587 => "submission",
        631 => "ipp",
        993 => "imaps",
        995 => "pop3s",
        1080 => "socks",
        1433 => "ms-sql-s",
        1521 => "oracle",
        2049 => "nfs",
        2375 => "docker",
        3000 => "ppp",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        5432 => "postgresql",
        5672 => "amqp",
        5900 => "vnc",
        6379 => "redis",
        6443 => "kubernetes",
        8000 => "http-alt",
        8080 => "http-proxy",
        8443 => "https-alt",
        9000 => "cslistener",
        9092 => "kafka",
        9200 => "elasticsearch",
        11211 => "memcache",
        27017 => "mongodb",
        _ => "unknown",
    }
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
    fn service_table_has_common_names() {
        assert_eq!(service_name(80), "http");
        assert_eq!(service_name(443), "https");
        assert_eq!(service_name(54321), "unknown");
    }
}
