use std::fmt::Write as _;

use rmap_core::{service_name, PortState, Reason, ScanResult};

use crate::output::{group_by_target, open_count};

/// Render results in nmap-like normal format:
///
/// ```text
/// Starting rmap 0.1.1
/// Nmap-like output for host 127.0.0.1
/// PORT   STATE SERVICE
/// 22/tcp open  ssh
/// ...
/// rmap done: 1 IP address (1 host up) scanned in 0.12 seconds
/// ```
pub fn render_normal(results: &[ScanResult], show_reason: bool, show_all: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Starting rmap {}", env!("CARGO_PKG_VERSION"));

    let groups = group_by_target(results);
    for (ip, rows) in &groups {
        let _ = writeln!(out, "\nrmap scan report for {ip}");
        let _ = writeln!(
            out,
            "{}",
            if host_is_up(rows) {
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
            if r.state != PortState::Open && !show_all {
                continue;
            }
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
        if !show_all {
            let hidden = hidden_summary(rows);
            if !hidden.is_empty() {
                let _ = writeln!(out, "Not shown: {}", hidden.join(", "));
            }
        }
    }

    let hosts = groups.len();
    let up = groups.iter().filter(|(_, rows)| host_is_up(rows)).count();
    let open = open_count(results);
    let _ = write!(
        out,
        "\nrmap done: {hosts} IP address{} ({up} host up) scanned, {} open port{} found",
        if hosts == 1 { "" } else { "es" },
        open,
        if open == 1 { "" } else { "s" }
    );
    out
}

/// Whether the host gave any evidence of life: a timeout on every port is
/// not evidence, anything else (accept, refusal, reset) is.
fn host_is_up(rows: &[&ScanResult]) -> bool {
    rows.iter()
        .any(|r| !(r.state == PortState::Filtered && r.reason == Reason::NoResponse))
}

/// One text like `389 filtered tcp ports (no-response)` per non-open
/// state+reason, so the default output stays short without hiding counts.
fn hidden_summary(rows: &[&ScanResult]) -> Vec<String> {
    let mut counts: std::collections::HashMap<(PortState, Reason, &str), u32> =
        std::collections::HashMap::new();
    for r in rows.iter().filter(|r| r.state != PortState::Open) {
        *counts
            .entry((r.state, r.reason, r.protocol.as_str()))
            .or_insert(0) += 1;
    }
    let mut lines: Vec<(u32, String)> = counts
        .into_iter()
        .map(|((state, reason, proto), n)| {
            let line = format!(
                "{n} {} {proto} port{} ({})",
                state.as_str(),
                if n == 1 { "" } else { "s" },
                reason.as_str()
            );
            (n, line)
        })
        .collect();
    // Stable output: most ports first, then alphabetically.
    lines.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    lines.into_iter().map(|(_, line)| line).collect()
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
            false,
        );
        assert!(out.contains("22/tcp"));
        assert!(out.contains("ssh"));
        assert!(out.contains("80/tcp"));
        assert!(out.contains("2 open ports found"));
    }

    #[test]
    fn summary_counts_only_hosts_with_evidence() {
        let mut filtered = result(81, PortState::Filtered);
        filtered.reason = Reason::NoResponse;
        filtered.target = "10.0.0.9".parse().unwrap();
        let out = render_normal(&[result(22, PortState::Open), filtered], false, false);
        assert!(out.contains("2 IP addresses (1 host up) scanned"), "{out}");
    }

    #[test]
    fn reason_column_is_optional() {
        let out = render_normal(&[result(22, PortState::Open)], true, true);
        assert!(out.contains("REASON"));
        assert!(out.contains("conn-accept"));
    }

    #[test]
    fn timeout_only_target_is_not_reported_up() {
        let mut r = result(80, PortState::Filtered);
        r.reason = Reason::NoResponse;
        let out = render_normal(&[r], false, false);
        assert!(out.contains("Host seems down."));
        assert!(!out.contains("Host is up."));
    }

    #[test]
    fn non_open_rows_are_summarized_by_default() {
        let mut filtered = result(81, PortState::Filtered);
        filtered.reason = Reason::NoResponse;
        let out = render_normal(&[result(22, PortState::Open), filtered], false, false);
        assert!(out.contains("22/tcp"));
        assert!(!out.contains("81/tcp"));
        assert!(out.contains("Not shown: 1 filtered tcp port (no-response)"));
    }

    #[test]
    fn reason_prints_every_row_instead_of_the_summary() {
        let mut filtered = result(81, PortState::Filtered);
        filtered.reason = Reason::NoResponse;
        let out = render_normal(&[result(22, PortState::Open), filtered], true, true);
        assert!(out.contains("81/tcp"));
        assert!(!out.contains("Not shown:"));
    }
}
