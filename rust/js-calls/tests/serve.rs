//! The program's line protocol, as the crawler's adapter speaks it.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn serve_answers_each_line_and_survives_a_bad_one() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wirezap-js-calls"))
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start the program: {e}"));
    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("no stdin"));
    let stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let mut lines = BufReader::new(stdout).lines();
    let mut next = || -> serde_json::Value {
        let line = lines
            .next()
            .unwrap_or_else(|| panic!("no answer"))
            .unwrap_or_else(|e| panic!("unreadable answer: {e}"));
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("answer is not JSON: {e}: {line}"))
    };

    writeln!(
        stdin,
        "{}",
        serde_json::json!({"id": 1, "source": "var api = {get: function (u) { return fetch('/v1' + u); }};"})
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let first = next();
    assert_eq!(first["id"], 1);
    let summaries = first["analysis"]["summaries"].clone();
    assert_eq!(summaries[0]["name"], "api.get");

    writeln!(stdin, "{{not json").unwrap_or_else(|e| panic!("{e}"));
    let bad = next();
    assert!(bad["error"].as_str().unwrap_or("").contains("unreadable"));

    writeln!(
        stdin,
        "{}",
        serde_json::json!({"id": 3, "source": "api.get('/ping');", "known": summaries})
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let third = next();
    assert_eq!(third["id"], 3);
    assert_eq!(third["analysis"]["requests"][0]["url"], "/v1/ping");

    drop(stdin);
    let status = child.wait().unwrap_or_else(|e| panic!("{e}"));
    assert!(status.success());
}

#[test]
fn analyze_prints_one_analysis() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wirezap-js-calls"))
        .arg("analyze")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start the program: {e}"));
    child
        .stdin
        .take()
        .unwrap_or_else(|| panic!("no stdin"))
        .write_all(b"fetch('/health');")
        .unwrap_or_else(|e| panic!("{e}"));
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    assert!(out.status.success());
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(v["requests"][0]["url"], "/health");
}
