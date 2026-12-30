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
