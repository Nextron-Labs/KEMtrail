//! End-to-end tests of the `kemtrail` binary: exit codes and CLI messages.

mod common;

use std::process::{Command, Output};

use common::*;

const BIN: &str = env!("CARGO_BIN_EXE_kemtrail");

async fn run(args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || Command::new(BIN).args(&args).output().expect("run kemtrail")).await.unwrap()
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[tokio::test]
async fn help_and_version_exit_zero() {
    let o = run(args(&["--version"])).await;
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("kemtrail "));
    assert_eq!(run(args(&["scan", "--help"])).await.status.code(), Some(0));
}

/// KT-3: usage errors must not share an exit code with policy results.
#[tokio::test]
async fn usage_errors_exit_one() {
    for a in [
        vec!["scan", "--bogus-flag", "example.com"],
        vec!["scan", "--profile", "nope", "example.com"],
        vec![],
        vec!["explain", "KT-DOES-NOT-EXIST"],
    ] {
        let o = run(args(&a)).await;
        assert_eq!(o.status.code(), Some(1), "{a:?}: {}", stderr(&o));
    }
}

/// KT-7: out-of-range values are rejected, not silently clamped.
#[tokio::test]
async fn out_of_range_values_are_rejected() {
    for (a, needle) in [
        (vec!["scan", "-c", "0", "127.0.0.1"], "--concurrency"),
        (vec!["scan", "--per-target", "0", "127.0.0.1"], "--per-target"),
        (vec!["scan", "--per-target", "99", "127.0.0.1"], "--per-target"),
        (vec!["scan", "--retries", "9", "127.0.0.1"], "--retries"),
        (vec!["scan", "--timeout", "0", "127.0.0.1"], "--timeout"),
    ] {
        let o = run(args(&a)).await;
        assert_eq!(o.status.code(), Some(1), "{a:?}");
        assert!(stderr(&o).contains(needle), "{a:?}: {}", stderr(&o));
    }
}

/// KT-4: an nmap file with nothing importable explains why.
#[tokio::test]
async fn nmap_without_importable_ports_explains() {
    let dir = std::env::temp_dir().join(format!("kemtrail-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let xml = dir.join("http-only.xml");
    std::fs::write(
        &xml,
        r#"<nmaprun><host><address addr="192.0.2.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>"#,
    )
    .unwrap();
    let o = run(vec!["scan".into(), "--nmap".into(), xml.to_string_lossy().into()]).await;
    assert_eq!(o.status.code(), Some(1));
    let e = stderr(&o);
    assert!(e.contains("1 open TCP port(s), 1 not recognized"), "{e}");
    assert!(e.contains("--nmap-all-open"), "{e}");
}

/// KT-3: policy results map to 0 / 2 / 3, distinct from errors.
#[tokio::test(flavor = "multi_thread")]
async fn policy_exit_codes() {
    let pq = tls_server(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: true }).await;
    let classical = tls_server(ServerSpec { groups: vec![X25519, P256], tls13: true, tls12: true }).await;
    let scan = |target: String| {
        args(&["scan", "--require", "hybrid", "-q", "-f", "csv", "--sni", "localhost", "-t", "3"])
            .into_iter()
            .chain([target])
            .collect::<Vec<_>>()
    };
    assert_eq!(run(scan(pq.to_string())).await.status.code(), Some(0));
    assert_eq!(run(scan(classical.to_string())).await.status.code(), Some(2));
    assert_eq!(run(scan(closed_port().to_string())).await.status.code(), Some(3));
}

/// `-o report.html` writes a self-contained HTML report next to the text output.
#[tokio::test(flavor = "multi_thread")]
async fn html_output_file() {
    let pq = tls_server(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: true }).await;
    let dir = std::env::temp_dir().join(format!("kemtrail-html-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("report.html");
    let o = run(vec![
        "scan".into(),
        "-q".into(),
        "--sni".into(),
        "localhost".into(),
        "-o".into(),
        out.to_string_lossy().into(),
        pq.to_string(),
    ])
    .await;
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("PQ + CLASSICAL FALLBACK"));
    let html = std::fs::read_to_string(&out).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Post-quantum readiness report"));
    assert!(!html.contains("src=\"http") && !html.contains("<link"), "no external resources");
}

/// Hermes I3: with --ordered, streamed JSONL follows the input order even
/// when an earlier target finishes last.
#[tokio::test(flavor = "multi_thread")]
async fn ordered_jsonl_follows_input_order() {
    let slow = tarpit_server().await;
    let fast = tls_server(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: true }).await;
    let o = run(vec![
        "scan".into(),
        "-q".into(),
        "-f".into(),
        "jsonl".into(),
        "--ordered".into(),
        "--sni".into(),
        "localhost".into(),
        "-t".into(),
        "1".into(),
        "--retries".into(),
        "0".into(),
        slow.to_string(),
        fast.to_string(),
    ])
    .await;
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let ports: Vec<u64> = String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["target"]["port"].as_u64().unwrap())
        .collect();
    assert_eq!(ports, vec![u64::from(slow.port()), u64::from(fast.port())]);
}
