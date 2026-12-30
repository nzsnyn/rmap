use std::fmt::Write as _;

use rmap_core::ScanResult;

use crate::output::group_by_target;

/// Escape the five XML special characters.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render results as an nmap-style XML document (`-oX`).
pub fn to_xml(results: &[ScanResult]) -> String {
    let mut out = String::new();
    let version = env!("CARGO_PKG_VERSION");
    let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        out,
        r#"<nmaprun scanner="rmap" args="rmap" start="0" version="{version}">"#
    );
    for (ip, rows) in group_by_target(results) {
        let _ = writeln!(
            out,
            r#"<host><status state="{}" reason="connect"/><address addr="{}" addrtype="{}"/>"#,
            if rows
                .iter()
                .any(|r| !(r.state == rmap_core::PortState::Filtered
                    && r.reason == rmap_core::Reason::NoResponse))
            {
                "up"
            } else {
                "down"
            },
            ip,
            if ip.is_ipv4() { "ipv4" } else { "ipv6" }
        );
        let _ = writeln!(out, "<ports>");
        for r in &rows {
            let _ = writeln!(
                out,
                r#"<port protocol="{}" portid="{}"><state state="{}" reason="{}"/><service name="{}" method="table" conf="3"/></port>"#,
                r.protocol.as_str(),
                r.port,
                esc(r.state.as_str()),
                esc(r.reason.as_str()),
                esc(rmap_core::service_name(r.port))
            );
        }
        let _ = writeln!(out, "</ports></host>");
    }
    let _ = writeln!(out, "</nmaprun>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmap_core::{PortState, Protocol, Reason};

    #[test]
    fn xml_has_one_port_element_per_result() {
        let r = ScanResult::new(
            "127.0.0.1".parse().unwrap(),
            Protocol::Tcp,
            22,
            PortState::Open,
            Reason::ConnAccept,
        );
        let x = to_xml(&[r]);
        assert!(x.starts_with("<?xml"));
        assert!(x.contains(r#"<port protocol="tcp" portid="22">"#));
        assert!(x.contains(r#"<state state="open" reason="conn-accept"/>"#));
        assert!(x.contains(r#"<service name="ssh""#));
        assert!(x.trim_end().ends_with("</nmaprun>"));
    }
}
