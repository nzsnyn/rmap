use rmap_core::ScanResult;

/// Serialize results as pretty-printed JSON.
pub fn to_json(results: &[ScanResult]) -> String {
    #[derive(serde::Serialize)]
    struct Report<'a> {
        tool: &'static str,
        version: &'static str,
        results: &'a [ScanResult],
    }
    let report = Report {
        tool: "rmap",
        version: env!("CARGO_PKG_VERSION"),
        results,
    };
    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{\"results\":[]}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmap_core::{PortState, Protocol, Reason};

    #[test]
    fn json_contains_results() {
        let r = ScanResult::new(
            "10.0.0.1".parse().unwrap(),
            Protocol::Tcp,
            443,
            PortState::Open,
            Reason::ConnAccept,
        );
        let j = to_json(&[r]);
        assert!(j.contains("\"port\": 443"));
        assert!(j.contains("\"state\": \"open\""));
        assert!(j.contains("\"tool\": \"rmap\""));
        // Must be valid JSON.
        let _: serde_json::Value = serde_json::from_str(&j).unwrap();
    }
}
