//! End-to-end scans against local servers with known configurations.

mod common;

use common::*;
use kemtrail::assess::{AuthStatus, KxStatus, TargetState};
use kemtrail::model::{EvidenceStrength, ProbeResult, Tri};
use kemtrail::scan::{self, Policy, ScanOptions, Verdict};
use kemtrail::target::{Protocol, TargetOptions, parse_target};
use kemtrail::tls::probe::{ID_CLASSICAL, ID_HRR, ID_MLDSA, ID_MODERN, ID_RSA_KEX, ID_TLS12, Profile};

fn opt<'a>(r: &'a kemtrail::scan::TargetReport, name: &str) -> &'a kemtrail::assess::AlgSupport {
    r.key_exchange.pq_options.iter().find(|o| o.name == name).unwrap_or_else(|| panic!("{name} missing"))
}

#[tokio::test]
async fn hybrid_with_classical_fallback() {
    let addr = tls_server(ServerSpec { groups: vec![HYBRID, X25519, P256], tls13: true, tls12: true }).await;
    let r = scan_one(addr, Protocol::Tls, 3000).await;
    let kx = &r.key_exchange;
    assert_eq!(r.state, TargetState::Assessed);
    assert_eq!(kx.status, KxStatus::PqWithClassicalFallback, "{}", kx.summary);
    assert_eq!(kx.negotiated.as_ref().unwrap().algorithm, "X25519MLKEM768");
    assert_eq!(kx.negotiated.as_ref().unwrap().strength, EvidenceStrength::CompletedHandshake);
    assert_eq!(opt(&r, "X25519MLKEM768").supported, Tri::Yes);
    // Not configured on the server and explicitly rejected (alert), with a
    // working raw template: a real negative.
    assert_eq!(opt(&r, "SecP256r1MLKEM768").supported, Tri::No);
    assert_eq!(opt(&r, "MLKEM1024").supported, Tri::No);
    assert_eq!(kx.classical_accepted, Tri::Yes);
    // rustls servers follow client group order and send HelloRetryRequest
    // when the preferred group has no key share.
    assert_eq!(probe(&r, ID_HRR).result, ProbeResult::Accepted);
    // rustls does not implement static RSA key exchange.
    assert_eq!(probe(&r, ID_RSA_KEX).result, ProbeResult::Rejected);
    // ECDSA test certificate, classical authentication, no ML-DSA.
    assert_eq!(r.authentication.status, AuthStatus::Classical);
    assert_eq!(r.authentication.leaf_key.as_deref(), Some("ECDSA P-256"));
    assert_eq!(r.authentication.pq_auth_available, Tri::No);
    assert_eq!(r.authentication.trust.as_ref().unwrap().status, "self_signed");
    let ids = finding_ids(&r);
    assert!(ids.contains(&"KT-TLS-KX-CLASSICAL-FALLBACK".into()), "{ids:?}");
    assert!(ids.contains(&"KT-TLS12-ACCEPTED".into()));
    assert!(ids.contains(&"KT-TLS-AUTH-CLASSICAL".into()));
    assert!(!ids.contains(&"KT-TLS-KX-NO-HRR-UPGRADE".into()));
    assert!(!ids.contains(&"KT-SCAN-INCONCLUSIVE".into()), "{ids:?}");
}

#[tokio::test]
async fn pq_required() {
    let addr = tls_server(ServerSpec { groups: vec![HYBRID], tls13: true, tls12: false }).await;
    let r = scan_one(addr, Protocol::Tls, 3000).await;
    assert_eq!(r.key_exchange.status, KxStatus::PqRequired, "{}", r.key_exchange.summary);
    assert_eq!(probe(&r, ID_CLASSICAL).result, ProbeResult::Rejected);
    assert_eq!(probe(&r, ID_TLS12).result, ProbeResult::Rejected);
    assert_eq!(probe(&r, ID_RSA_KEX).result, ProbeResult::Skipped);
    assert!(finding_ids(&r).contains(&"KT-TLS-KX-PQ-REQUIRED".into()));
}

#[tokio::test]
async fn classical_only() {
    let addr = tls_server(ServerSpec { groups: vec![X25519, P256], tls13: true, tls12: true }).await;
    let r = scan_one(addr, Protocol::Tls, 3000).await;
    assert_eq!(r.key_exchange.status, KxStatus::ClassicalOnly, "{}", r.key_exchange.summary);
    assert_eq!(r.key_exchange.negotiated.as_ref().unwrap().algorithm, "x25519");
    assert!(r.key_exchange.pq_options.iter().all(|o| o.supported == Tri::No));
    assert_eq!(probe(&r, ID_HRR).result, ProbeResult::Skipped);
    let ids = finding_ids(&r);
    assert_eq!(ids[0], "KT-TLS-KX-CLASSICAL", "highest priority first: {ids:?}");
    // Hermes I2: TLS 1.2 acceptance is a finding here too, as on PQ-capable servers.
    assert!(ids.contains(&"KT-TLS12-ACCEPTED".into()), "{ids:?}");
}

#[tokio::test]
async fn tls12_only_server() {
    let addr = tls_server(ServerSpec { groups: vec![X25519, P256], tls13: false, tls12: true }).await;
    let r = scan_one(addr, Protocol::Tls, 3000).await;
    assert_eq!(r.key_exchange.status, KxStatus::ClassicalOnly, "{}", r.key_exchange.summary);
    assert!(finding_ids(&r).contains(&"KT-TLS-NO-TLS13".into()));
    assert!(!finding_ids(&r).contains(&"KT-TLS12-ACCEPTED".into()), "covered by KT-TLS-NO-TLS13");
    // PQ groups are unavailable because TLS 1.3 is, not because of a guess.
    assert!(opt(&r, "X25519MLKEM768").detail.contains("TLS 1.3 is not available"));
    // No TLS 1.3 handshake to compare against, so no ML-DSA probe.
    assert_eq!(probe(&r, ID_MLDSA).result, ProbeResult::Skipped);
    assert_eq!(r.authentication.status, AuthStatus::Classical);
}

#[tokio::test]
async fn unreachable_target_is_not_classified() {
    let r = scan_one(closed_port(), Protocol::Tls, 1000).await;
    assert_eq!(r.state, TargetState::Unreachable);
    assert_eq!(r.key_exchange.status, KxStatus::NotAssessed);
    assert_eq!(r.key_exchange.pq_supported, Tri::Unknown);
    assert_eq!(finding_ids(&r), vec!["KT-TARGET-UNREACHABLE".to_string()]);
    assert!(r.probes.iter().skip(1).all(|p| p.result == ProbeResult::Skipped));
}

#[tokio::test]
async fn tarpit_is_inconclusive_and_stops_early() {
    let addr = tarpit_server().await;
    let start = std::time::Instant::now();
    let r = scan_one(addr, Protocol::Tls, 400).await;
    assert_eq!(r.key_exchange.status, KxStatus::Inconclusive);
    assert_eq!(r.key_exchange.pq_supported, Tri::Unknown);
    assert_eq!(r.key_exchange.classical_accepted, Tri::Unknown);
    let ids = finding_ids(&r);
    assert!(!ids.iter().any(|i| i.contains("CLASSICAL")), "{ids:?}");
    assert!(ids.contains(&"KT-SCAN-INCONCLUSIVE".into()));
    // Two probes time out, the rest are skipped.
    assert!(start.elapsed() < std::time::Duration::from_secs(3), "{:?}", start.elapsed());
    assert_eq!(r.probes.iter().filter(|p| p.result == ProbeResult::Inconclusive).count(), 2);
}

#[tokio::test]
async fn silent_close_is_inconclusive_not_rejection() {
    let addr = silent_close_server().await;
    let r = scan_one(addr, Protocol::Tls, 1000).await;
    assert_eq!(r.key_exchange.status, KxStatus::Inconclusive);
    assert_ne!(r.key_exchange.pq_supported, Tri::No);
    assert!(!finding_ids(&r).iter().any(|i| i == "KT-TLS-KX-CLASSICAL"));
}

#[tokio::test]
async fn non_tls_service() {
    let addr = http_server().await;
    let r = scan_one(addr, Protocol::Tls, 1000).await;
    assert_eq!(r.state, TargetState::ProtocolMismatch);
    assert_eq!(finding_ids(&r), vec!["KT-TARGET-NOT-TLS".to_string()]);
}

#[tokio::test]
async fn large_client_hello_dropped_by_middlebox() {
    let backend = tls_server(ServerSpec { groups: vec![HYBRID, X25519, P256], tls13: true, tls12: true }).await;
    let proxy = dropping_proxy(backend, 1000).await;
    let r = scan_one(proxy, Protocol::Tls, 1500).await;
    let ids = finding_ids(&r);
    assert!(ids.contains(&"KT-TLS-LARGE-HELLO-FAILS".into()), "{ids:?}");
    // The small HRR probe still shows the server wants X25519MLKEM768 ...
    assert_eq!(opt(&r, "X25519MLKEM768").supported, Tri::Yes);
    assert_eq!(opt(&r, "X25519MLKEM768").strength, Some(EvidenceStrength::HelloRetryRequest));
    // ... but what a modern client ends up with is unknown, and nothing is
    // claimed to be unsupported because of the drops.
    assert_eq!(r.key_exchange.modern_client_negotiates_pq, Tri::Unknown);
    assert_eq!(r.key_exchange.status, KxStatus::PqSupported);
    assert_eq!(opt(&r, "SecP256r1MLKEM768").supported, Tri::Unknown);
    assert!(probe(&r, ID_MODERN).observation.is_transport_failure());
}

#[tokio::test]
async fn smtp_starttls() {
    let addr = smtp_server(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: false }).await;
    let r = scan_one(addr, Protocol::Smtp, 3000).await;
    assert_eq!(r.state, TargetState::Assessed);
    assert_eq!(r.key_exchange.status, KxStatus::PqWithClassicalFallback, "{}", r.key_exchange.summary);
    assert_eq!(probe(&r, ID_TLS12).result, ProbeResult::Rejected);
}

#[tokio::test]
async fn ssh_hybrid_with_fallback() {
    let addr = ssh_server(
        &[
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "curve25519-sha256",
            "ext-info-s",
            "kex-strict-s-v00@openssh.com",
        ],
        &["ssh-ed25519", "rsa-sha2-512"],
        1120,
    )
    .await;
    let r = scan_one(addr, Protocol::Ssh, 2000).await;
    assert_eq!(r.key_exchange.status, KxStatus::PqWithClassicalFallback, "{}", r.key_exchange.summary);
    assert_eq!(r.key_exchange.negotiated.as_ref().unwrap().algorithm, "mlkem768x25519-sha256");
    let mlkem = opt(&r, "mlkem768x25519-sha256");
    assert_eq!(mlkem.strength, Some(EvidenceStrength::ServerKeyShare));
    assert_eq!(opt(&r, "sntrup761x25519-sha512").strength, Some(EvidenceStrength::Advertised));
    // A classical-only client still connects.
    let classical = r
        .key_exchange
        .derived_negotiation
        .iter()
        .find(|d| d.client.as_deref().unwrap().starts_with("classical"))
        .unwrap();
    assert_eq!(classical.algorithm, "curve25519-sha256");
    assert_eq!(r.authentication.status, AuthStatus::Classical);
    assert_eq!(r.authentication.handshake_signature.as_deref(), Some("ssh-ed25519"));
    assert_eq!(r.server_banner.as_deref(), Some("SSH-2.0-TestSSH_1.0"));
    let ids = finding_ids(&r);
    assert!(ids.contains(&"KT-SSH-KX-CLASSICAL-FALLBACK".into()), "{ids:?}");
}

#[tokio::test]
async fn ssh_classical_only_and_malformed_reply() {
    let addr = ssh_server(&["curve25519-sha256", "diffie-hellman-group14-sha256"], &["ssh-ed25519"], 1120).await;
    let r = scan_one(addr, Protocol::Ssh, 2000).await;
    assert_eq!(r.key_exchange.status, KxStatus::ClassicalOnly);
    assert!(finding_ids(&r).contains(&"KT-SSH-KX-CLASSICAL".into()));

    // Advertised, but the reply has the wrong size: advertised evidence only,
    // and the inconclusive confirmation is reported.
    let addr = ssh_server(&["mlkem768x25519-sha256", "curve25519-sha256"], &["ssh-ed25519"], 64).await;
    let r = scan_one(addr, Protocol::Ssh, 2000).await;
    assert_eq!(opt(&r, "mlkem768x25519-sha256").strength, Some(EvidenceStrength::Advertised));
    assert!(finding_ids(&r).contains(&"KT-SCAN-INCONCLUSIVE".into()));
}

#[tokio::test]
async fn ssh_sntrup_only() {
    let addr = ssh_server(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], &["ssh-ed25519"], 1120).await;
    let r = scan_one(addr, Protocol::Ssh, 2000).await;
    assert!(finding_ids(&r).contains(&"KT-SSH-KX-NO-MLKEM".into()));
    assert_eq!(probe(&r, kemtrail::ssh::ID_MLKEM).result, ProbeResult::Skipped);
}

#[tokio::test]
async fn policy_verdicts_and_exit_codes() {
    let pq = tls_server(ServerSpec { groups: vec![HYBRID], tls13: true, tls12: false }).await;
    let fallback = tls_server(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: true }).await;
    let classical = tls_server(ServerSpec { groups: vec![X25519], tls13: true, tls12: true }).await;

    let s = || settings(3000);
    assert_eq!(scan_with(pq, Protocol::Tls, s(), Some(Policy::PqOnly)).await.policy.unwrap().verdict, Verdict::Pass);
    assert_eq!(
        scan_with(fallback, Protocol::Tls, s(), Some(Policy::PqOnly)).await.policy.unwrap().verdict,
        Verdict::Fail
    );
    assert_eq!(
        scan_with(fallback, Protocol::Tls, s(), Some(Policy::Hybrid)).await.policy.unwrap().verdict,
        Verdict::Pass
    );
    assert_eq!(
        scan_with(classical, Protocol::Tls, s(), Some(Policy::Hybrid)).await.policy.unwrap().verdict,
        Verdict::Fail
    );
    let unreachable = scan_with(closed_port(), Protocol::Tls, s(), Some(Policy::Hybrid)).await;
    assert_eq!(unreachable.policy.unwrap().verdict, Verdict::Unknown);

    // Whole-scan exit codes: fail beats unknown; unknown alone is 3.
    let run = |targets: Vec<std::net::SocketAddr>| async move {
        let ts = targets.into_iter().map(|a| target(a, Protocol::Tls)).collect();
        let report = scan::run(
            ts,
            ScanOptions { settings: settings(3000), concurrency: 16, policy: Some(Policy::Hybrid) },
            |_, _, _| {},
        )
        .await;
        scan::exit_code(&report)
    };
    assert_eq!(run(vec![pq, fallback]).await, 0);
    assert_eq!(run(vec![pq, closed_port()]).await, 3);
    assert_eq!(run(vec![pq, classical, closed_port()]).await, 2);
}

#[tokio::test]
async fn quick_profile_runs_fewer_probes() {
    let addr = tls_server(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: true }).await;
    let mut s = settings(3000);
    s.profile = Profile::Quick;
    let r = scan_with(addr, Protocol::Tls, s, None).await;
    assert_eq!(r.probes.len(), 4);
    assert_eq!(r.key_exchange.status, KxStatus::PqWithClassicalFallback);
}

#[tokio::test]
async fn report_serializes_with_evidence_links() {
    let addr = tls_server(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: true }).await;
    let report = scan::run(
        vec![target(addr, Protocol::Tls)],
        ScanOptions { settings: settings(3000), concurrency: 8, policy: None },
        |_, _, _| {},
    )
    .await;
    let json: serde_json::Value = serde_json::from_str(&kemtrail::report::json(&report)).unwrap();
    let t = &json["targets"][0];
    let probe_ids: Vec<&str> = t["probes"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    // Every evidence reference in findings points at a probe in the report.
    for f in t["findings"].as_array().unwrap() {
        for e in f["evidence"].as_array().unwrap() {
            assert!(probe_ids.contains(&e.as_str().unwrap()), "dangling evidence {e}");
        }
    }
    assert_eq!(t["key_exchange"]["negotiated"]["algorithm"], "X25519MLKEM768");
    // No blanket safety claims in anything KEMtrail itself writes (reference
    // URLs of third-party pages are excluded).
    let mut prose = vec![t["key_exchange"]["summary"].to_string(), t["authentication"]["summary"].to_string()];
    for f in t["findings"].as_array().unwrap() {
        for k in ["title", "detail", "recommendation"] {
            prose.push(f[k].to_string());
        }
    }
    let prose = prose.join(" ").to_lowercase();
    assert!(!prose.contains("quantum safe") && !prose.contains("quantum-safe") && !prose.contains("quantum-proof"));
    let csv = kemtrail::report::csv(&report);
    assert_eq!(csv.lines().count(), 2);
    assert!(csv.contains("pq_with_classical_fallback"));
    // Hermes I4: CSV carries the same modern-client and classical-auth facts as JSON.
    let header: Vec<&str> = csv.lines().next().unwrap().split(',').collect();
    let row: Vec<&str> = csv.lines().nth(1).unwrap().rsplitn(3, ',').collect();
    assert_eq!(&header[header.len() - 2..], ["modern_client", "classical_auth_available"]);
    assert_eq!(row[1], t["key_exchange"]["modern_client"].as_str().unwrap());
    assert_eq!(row[0], t["authentication"]["classical_auth_available"].as_str().unwrap());
    assert_eq!((row[1], row[0]), ("pq", "yes"));
}

#[tokio::test]
async fn mlkem_only_server_refuses_browser_like_clients() {
    let addr =
        tls_server(ServerSpec { groups: vec![kemtrail::tls::codepoints::group::MLKEM768], tls13: true, tls12: false })
            .await;
    let r = scan_with(addr, Protocol::Tls, settings(3000), Some(Policy::Hybrid)).await;
    let kx = &r.key_exchange;
    assert_eq!(kx.status, KxStatus::PqRequired, "{}", kx.summary);
    assert_eq!(kx.modern_client, kemtrail::assess::ModernClient::RefusedKeyExchange);
    // The fallback handshake completes with the group the server accepts.
    assert_eq!(opt(&r, "MLKEM768").strength, Some(EvidenceStrength::CompletedHandshake));
    assert!(finding_ids(&r).contains(&"KT-TLS-KX-MODERN-CLIENT-REJECTED".into()));
    // Browser-like clients cannot connect, so the hybrid policy fails (KT-6).
    assert_eq!(r.policy.as_ref().unwrap().verdict, Verdict::Fail);
    // The certificate is still assessed, and ML-DSA was tested with a group
    // the server accepts.
    assert_eq!(r.authentication.status, AuthStatus::Classical);
    assert_eq!(probe(&r, ID_MLDSA).result, ProbeResult::Rejected);
}

/// The HTML report covers every target, every finding and the policy, and
/// every in-page link points at an element that exists.
#[tokio::test]
async fn html_report_links_and_content() {
    let hybrid = tls_server(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: true }).await;
    let classical = tls_server(ServerSpec { groups: vec![X25519, P256], tls13: true, tls12: true }).await;
    let ssh = ssh_server(&["mlkem768x25519-sha256", "curve25519-sha256"], &["ssh-ed25519"], 1120).await;
    let report = scan::run(
        vec![
            target(hybrid, Protocol::Tls),
            target(classical, Protocol::Tls),
            target(ssh, Protocol::Ssh),
            target(closed_port(), Protocol::Tls),
        ],
        ScanOptions { settings: settings(3000), concurrency: 16, policy: Some(Policy::Hybrid) },
        |_, _, _| {},
    )
    .await;
    let html = kemtrail::report::render(
        &report,
        kemtrail::report::Format::Html,
        &kemtrail::report::Style { color: false, verbose: true },
    );
    assert!(html.starts_with("<!DOCTYPE html>"));
    for needle in [
        "PQ + CLASSICAL FALLBACK",
        "CLASSICAL ONLY",
        "NOT ASSESSED",
        "X25519MLKEM768",
        "mlkem768x25519-sha256",
        "<strong>2 of 4</strong>",
        "<strong>2 passed</strong>, 1 failed, 1 unconfirmed",
    ] {
        assert!(html.contains(needle), "missing {needle:?}");
    }
    for (i, t) in report.targets.iter().enumerate() {
        assert!(html.contains(&format!("id=\"t-{i}\"")));
        for f in &t.findings {
            assert!(html.contains(&format!("id=\"f-{}\"", f.id.to_ascii_lowercase())), "{}", f.id);
        }
    }
    let ids: std::collections::HashSet<&str> =
        html.match_indices(" id=\"").map(|(p, _)| html[p + 5..].split('"').next().unwrap()).collect();
    for (p, _) in html.match_indices("href=\"#") {
        let id = html[p + 7..].split('"').next().unwrap();
        assert!(ids.contains(id), "dangling link #{id}");
    }
    // No blanket safety claims in KEMtrail's own text; link targets (third-party
    // URLs) are left out.
    let lower: String = html
        .to_lowercase()
        .split("href=\"")
        .enumerate()
        .map(|(i, s)| if i == 0 { s } else { s.split_once('"').map_or(s, |(_, rest)| rest) })
        .collect();
    assert!(lower.contains("post-quantum readiness report"));
    assert!(!lower.contains("quantum safe") && !lower.contains("quantum-safe") && !lower.contains("quantum-proof"));
}

/// Hermes I6: an IPv6 literal target, parsed as the CLI parses it and scanned
/// end to end over ::1. Skipped where the host has no IPv6 loopback.
#[tokio::test]
async fn ipv6_literal_target() {
    let Some(addr) = tls_server_v6(ServerSpec { groups: vec![HYBRID, X25519], tls13: true, tls12: true }).await else {
        eprintln!("skipping: no IPv6 loopback");
        return;
    };
    let opts = TargetOptions { protocol: None, default_port: None, sni: Some("localhost".into()) };
    let t = parse_target(&format!("[::1]:{}", addr.port()), &opts, "cli").unwrap();
    assert_eq!((t.host.as_str(), t.port), ("::1", addr.port()));
    let report = scan::run(
        vec![t],
        ScanOptions { settings: settings(3000), concurrency: 8, policy: Some(Policy::Hybrid) },
        |_, _, _| {},
    )
    .await;
    let r = &report.targets[0];
    assert_eq!(r.state, TargetState::Assessed, "{}", r.key_exchange.summary);
    assert_eq!(r.key_exchange.status, KxStatus::PqWithClassicalFallback);
    assert_eq!(r.key_exchange.negotiated.as_ref().unwrap().algorithm, "X25519MLKEM768");
    assert_eq!(r.address.as_deref(), Some(format!("[::1]:{}", addr.port()).as_str()));
    assert_eq!(r.policy.as_ref().unwrap().verdict, Verdict::Pass);
    let text = kemtrail::report::text(&report, &kemtrail::report::Style { color: false, verbose: false });
    assert!(text.contains(&format!("[::1]:{} [sni localhost]", addr.port())), "{text}");
}
