//! End-to-end tests: run the real `rmap` binary against a local listener.

use std::net::TcpListener;

use assert_cmd::Command;
use predicates::prelude::*;

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[test]
fn scans_a_local_open_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    Command::cargo_bin("rmap")
        .unwrap()
        .args(["127.0.0.1", "-p", &port.to_string()])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")))
        .stdout(predicate::str::contains("open"));

    drop(listener);
}

#[test]
fn closed_port_hidden_without_verbose() {
    let port = free_port();
    Command::cargo_bin("rmap")
        .unwrap()
        .args(["127.0.0.1", "-p", &port.to_string()])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")).not());
}

#[test]
fn verbose_shows_closed_port() {
    let port = free_port();
    Command::cargo_bin("rmap")
        .unwrap()
        .args(["127.0.0.1", "-p", &port.to_string(), "-v"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("{port}/tcp")))
        .stdout(predicate::str::contains("closed"));
}

#[test]
fn writes_json_output_file() {
    let port = free_port();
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
