//! End-to-end tests: run the real `rmap` binary against a local listener.

use std::net::TcpListener;

use assert_cmd::Command;
use predicates::prelude::*;

/// A port that is not listening. Candidates are never bound first (only
/// verified with a direct connect), so we avoid platform quirks around
/// just-freed ports.
fn closed_port() -> u16 {
    let start = 20000 + (std::process::id() % 40000) as u16;
    for offset in 0..2000u16 {
        let port = 20000 + (start - 20000).wrapping_add(offset) % 40000;
        if let Err(e) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                return port;
            }
        }
    }
    panic!("could not find a closed port");
}

#[test]
fn scans_a_local_open_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    Command::cargo_bin("rmap")
        .unwrap()
        .args([
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "--reason",
            "--timeout",
            "5000",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")))
        .stdout(predicate::str::contains("open"));

    drop(listener);
}

#[test]
fn closed_port_hidden_without_verbose() {
    let port = closed_port();
    Command::cargo_bin("rmap")
        .unwrap()
        .args([
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "--reason",
            "--timeout",
            "5000",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp open")).not());
}

#[test]
fn verbose_shows_not_listening_port() {
    let port = closed_port();
    Command::cargo_bin("rmap")
        .unwrap()
        .args([
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "-v",
            "--reason",
            "--timeout",
            "5000",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")))
        .stdout(predicate::str::contains(format!("{port}/tcp open")).not());
}

/// What the platform says about a port nobody listens on: unix refuses
/// (`closed`), the Windows Firewall mostly drops (`filtered`). Both honest.
#[cfg(windows)]
const NOT_LISTENING: &[&str] = &["closed", "filtered"];
#[cfg(not(windows))]
const NOT_LISTENING: &[&str] = &["closed"];

#[test]
fn unknown_scan_type_is_rejected() {
    Command::cargo_bin("rmap")
        .unwrap()
        .args(["-sU", "127.0.0.1", "-p", "22"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unsupported scan type"));
}

/// `-sS` runs (as a SYN scan, or a connect scan when raw sockets are not
/// allowed) and still reports the port it scanned.
#[test]
fn syn_scan_flag_is_accepted() {
    Command::cargo_bin("rmap")
        .unwrap()
        .args(["-sS", "127.0.0.1", "-p", "22", "--timeout", "500"])
        .assert()
        .success()
        .stdout(predicate::str::contains("22/tcp"));
}

#[test]
fn connect_scan_type_is_accepted() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    Command::cargo_bin("rmap")
        .unwrap()
        .args([
            "-sT",
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "--timeout",
            "1000",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")))
        .stdout(predicate::str::contains("open"));
}

#[test]
fn reason_shows_closed_port_without_verbose() {
    let port = closed_port();
    Command::cargo_bin("rmap")
        .unwrap()
        .args([
            "--reason",
            "--timeout",
            "5000",
            "127.0.0.1",
            "-p",
            &port.to_string(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")))
        .stdout(predicate::str::contains("REASON"))
        .stdout(predicate::str::contains(NOT_LISTENING[0]));
}

#[test]
fn no_reason_no_closed_rows() {
    let port = closed_port();
    Command::cargo_bin("rmap")
        .unwrap()
        .args(["--timeout", "5000", "127.0.0.1", "-p", &port.to_string()])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")).not())
        .stdout(predicate::str::contains("REASON").not());
}

#[test]
fn fast_scan_probes_common_ports() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // -F probes the 100 most common ports; a random ephemeral port is not
    // one of them, so it must not appear even though it is open.
    Command::cargo_bin("rmap")
        .unwrap()
        .args(["127.0.0.1", "-F", "--timeout", "300"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")).not());
    drop(listener);
}

#[test]
fn writes_json_output_file() {
    let port = closed_port();
    let dir = std::env::temp_dir().join(format!("rmap-test-{}", std::process::id()));
    let path = dir.join("out.json");
    Command::cargo_bin("rmap")
        .unwrap()
        .args([
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "-v",
            "--output-json",
            path.to_str().unwrap(),
            "-q",
        ])
        .assert()
        .success();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"tool\": \"rmap\""));
    assert!(text.contains(&port.to_string()));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn help_shows_usage() {
    Command::cargo_bin("rmap")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("network mapper"));
}

#[test]
fn version_flag() {
    Command::cargo_bin("rmap")
        .unwrap()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn invalid_target_fails() {
    Command::cargo_bin("rmap")
        .unwrap()
        .args(["not a target!", "-p", "80"])
        .assert()
        .failure();
}

#[test]
fn invalid_port_fails() {
    Command::cargo_bin("rmap")
        .unwrap()
        .args(["127.0.0.1", "-p", "99999"])
        .assert()
        .failure();
}
