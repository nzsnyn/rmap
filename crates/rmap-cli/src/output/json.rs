use rmap_core::ScanResult;

/// Version of the JSON report shape. Bump it when a field is renamed or
/// removed; adding fields keeps the version.
pub const SCHEMA_VERSION: u32 = 1;

/// Serialize results as pretty-printed JSON.
pub fn to_json(results: &[ScanResult]) -> String {
    #[derive(serde::Serialize)]
    struct Report<'a> {
        tool: &'static str,
        version: &'static str,
        schema: u32,
        results: &'a [ScanResult],
    }
    let report = Report {
        tool: "rmap",
        version: env!("CARGO_PKG_VERSION"),
        schema: SCHEMA_VERSION,
        results,
    };
    // ScanResult only holds plain data, so this cannot fail.
    serde_json::to_string_pretty(&report).expect("serializing a scan report cannot fail")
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
        assert!(j.contains("\"schema\": 1"));
        let _: serde_json::Value = serde_json::from_str(&j).unwrap();
    }
}
