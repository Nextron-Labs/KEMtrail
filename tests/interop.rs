//! Interoperability tests against real OpenSSL and OpenSSH servers.
//!
//! Ignored by default because they need external binaries:
//!   cargo test --test interop -- --ignored
//! Requirements: OpenSSL 3.5+ as `openssl` (or set KEMTRAIL_OPENSSL), and
//! `sshd` (or KEMTRAIL_SSHD) for the SSH test. Tests skip with a message if
//! a binary is missing or too old.

mod common;

use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use kemtrail::assess::{AuthStatus, KxStatus};
use kemtrail::model::{EvidenceStrength, Tri};
use kemtrail::target::Protocol;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn is_listening(addr: SocketAddr) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if TcpStream::connect(addr).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn wait_listening(addr: SocketAddr) {
    assert!(is_listening(addr), "server on {addr} did not start");
}

fn openssl() -> Option<String> {
    let bin = std::env::var("KEMTRAIL_OPENSSL").unwrap_or_else(|_| "openssl".into());
    let out = Command::new(&bin).arg("version").output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).to_string();
    // "OpenSSL 3.5.1 ..." -> (3, 5)
    let mut it = v.split_whitespace().nth(1)?.split('.');
    let (major, minor): (u32, u32) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    if (major, minor) < (3, 5) {
        eprintln!("skipping: {v} is older than 3.5");
        return None;
    }
    Some(bin)
}

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("kemtrail-interop-{}-{}", std::process::id(), free_port()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn keypair(bin: &str, dir: &Path, name: &str, alg: &[&str]) -> (PathBuf, PathBuf) {
    let key = dir.join(format!("{name}.key"));
    let cert = dir.join(format!("{name}.pem"));
    let mut cmd = Command::new(bin);
    cmd.args(["req", "-x509", "-nodes", "-days", "2", "-subj", "/CN=localhost"]);
    cmd.args(alg);
    cmd.arg("-keyout").arg(&key).arg("-out").arg(&cert);
    let st = cmd.stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
    assert!(st.success(), "openssl req failed for {name}");
    (cert, key)
}

fn s_server(bin: &str, args: &[&str], cert: &(PathBuf, PathBuf)) -> (Server, SocketAddr) {
    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let child = Command::new(bin)
        .args(["s_server", "-quiet", "-www", "-accept", &addr.to_string()])
        .arg("-cert")
        .arg(&cert.0)
        .arg("-key")
        .arg(&cert.1)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let s = Server(child);
    wait_listening(addr);
    (s, addr)
}

fn opt<'a>(r: &'a kemtrail::scan::TargetReport, name: &str) -> &'a kemtrail::assess::AlgSupport {
    r.key_exchange.pq_options.iter().find(|o| o.name == name).unwrap()
}

#[tokio::test]
#[ignore]
async fn openssl_default_groups_with_dual_certificates() {
    let Some(bin) = openssl() else { return };
    let dir = tmpdir();
    let ec = keypair(&bin, &dir, "ec", &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]);
    let ml = keypair(&bin, &dir, "ml", &["-newkey", "mldsa65"]);
    let dcert = ml.0.to_string_lossy().to_string();
    let dkey = ml.1.to_string_lossy().to_string();
    let (_s, addr) = s_server(&bin, &["-dcert", &dcert, "-dkey", &dkey], &ec);
    let r = scan_one(addr, Protocol::Tls, 3000).await;
    assert_eq!(r.key_exchange.status, KxStatus::PqWithClassicalFallback, "{}", r.key_exchange.summary);
    assert_eq!(r.key_exchange.negotiated.as_ref().unwrap().algorithm, "X25519MLKEM768");
    // OpenSSL's default tuples make it ask for X25519MLKEM768 via HRR.
    assert!(!finding_ids(&r).contains(&"KT-TLS-KX-NO-HRR-UPGRADE".into()));
    assert_eq!(r.authentication.status, AuthStatus::Classical);
    assert_eq!(r.authentication.pq_auth_available, Tri::Yes);
    assert!(finding_ids(&r).contains(&"KT-TLS-AUTH-MLDSA-AVAILABLE".into()));
}

#[tokio::test]
#[ignore]
async fn openssl_server_preferring_classical() {
    let Some(bin) = openssl() else { return };
    let dir = tmpdir();
    let ec = keypair(&bin, &dir, "ec", &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]);
    let (_s, addr) = s_server(&bin, &["-groups", "X25519/X25519MLKEM768"], &ec);
    let r = scan_one(addr, Protocol::Tls, 3000).await;
    assert_eq!(r.key_exchange.status, KxStatus::PqSupportedNotPreferred, "{}", r.key_exchange.summary);
    assert_eq!(r.key_exchange.negotiated.as_ref().unwrap().algorithm, "x25519");
    assert!(finding_ids(&r).contains(&"KT-TLS-KX-PQ-NOT-PREFERRED".into()));
}

#[tokio::test]
#[ignore]
async fn openssl_mlkem1024_only_profile() {
    let Some(bin) = openssl() else { return };
    let dir = tmpdir();
    let ec = keypair(&bin, &dir, "ec", &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"]);
    let (_s, addr) = s_server(&bin, &["-tls1_3", "-groups", "SecP384r1MLKEM1024:MLKEM1024"], &ec);
    let r = scan_one(addr, Protocol::Tls, 3000).await;
    assert_eq!(r.key_exchange.status, KxStatus::PqRequired, "{}", r.key_exchange.summary);
    // rustls cannot offer SecP384r1MLKEM1024; the raw probe still sees it.
    assert_eq!(opt(&r, "SecP384r1MLKEM1024").strength, Some(EvidenceStrength::ServerKeyShare));
    assert_eq!(opt(&r, "MLKEM1024").strength, Some(EvidenceStrength::CompletedHandshake));
    assert_eq!(opt(&r, "X25519MLKEM768").supported, Tri::No);
    assert!(finding_ids(&r).contains(&"KT-TLS-KX-MODERN-CLIENT-REJECTED".into()));
    assert_eq!(r.authentication.leaf_key.as_deref(), Some("ECDSA P-384"));
}

#[tokio::test]
#[ignore]
async fn openssl_mldsa_only_certificate() {
    let Some(bin) = openssl() else { return };
    let dir = tmpdir();
    let ml = keypair(&bin, &dir, "ml", &["-newkey", "mldsa65"]);
    let (_s, addr) = s_server(&bin, &[], &ml);
    let r = scan_with(addr, Protocol::Tls, settings(3000), Some(kemtrail::scan::Policy::Hybrid)).await;
    // Browser-like clients are refused for authentication, not key exchange.
    assert_eq!(r.key_exchange.modern_client, kemtrail::assess::ModernClient::RefusedAuthentication);
    assert_eq!(r.key_exchange.negotiated.as_ref().unwrap().algorithm, "X25519MLKEM768");
    assert_eq!(r.authentication.status, AuthStatus::Pq);
    assert_eq!(r.authentication.handshake_signature.as_deref(), Some("mldsa65"));
    assert_eq!(r.authentication.classical_auth_available, Tri::No);
    let ids = finding_ids(&r);
    assert!(ids.contains(&"KT-TLS-AUTH-PQ-ONLY".into()), "{ids:?}");
    assert!(!ids.contains(&"KT-TLS-KX-MODERN-CLIENT-REJECTED".into()), "{ids:?}");
    assert_eq!(r.policy.unwrap().verdict, kemtrail::scan::Verdict::Pass);
}

#[tokio::test]
#[ignore]
async fn openssl_pure_mlkem_fails_hybrid_policy() {
    let Some(bin) = openssl() else { return };
    let dir = tmpdir();
    let ec = keypair(&bin, &dir, "ec", &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]);
    let (_s, addr) = s_server(&bin, &["-tls1_3", "-groups", "MLKEM768"], &ec);
    let r = scan_with(addr, Protocol::Tls, settings(3000), Some(kemtrail::scan::Policy::Hybrid)).await;
    assert_eq!(r.key_exchange.modern_client, kemtrail::assess::ModernClient::RefusedKeyExchange);
    assert!(finding_ids(&r).contains(&"KT-TLS-KX-MODERN-CLIENT-REJECTED".into()));
    assert_eq!(r.policy.unwrap().verdict, kemtrail::scan::Verdict::Fail);
}

#[tokio::test]
#[ignore]
async fn openssl_classical_with_rsa_key_exchange() {
    let Some(bin) = openssl() else { return };
    let dir = tmpdir();
    let rsa = keypair(&bin, &dir, "rsa", &["-newkey", "rsa:2048"]);
    let (_s, addr) = s_server(
        &bin,
        &["-groups", "X25519:P-256", "-cipher", "AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=1"],
        &rsa,
    );
    let r = scan_one(addr, Protocol::Tls, 3000).await;
    assert_eq!(r.key_exchange.status, KxStatus::ClassicalOnly, "{}", r.key_exchange.summary);
    let ids = finding_ids(&r);
    assert!(ids.contains(&"KT-TLS-KX-CLASSICAL".into()), "{ids:?}");
    assert!(ids.contains(&"KT-TLS12-RSA-KEX".into()), "{ids:?}");
    assert_eq!(r.authentication.leaf_key.as_deref(), Some("RSA-2048"));
}

#[tokio::test]
#[ignore]
async fn openssh_server() {
    let sshd = std::env::var("KEMTRAIL_SSHD").unwrap_or_else(|_| "/usr/sbin/sshd".into());
    if !Path::new(&sshd).exists() {
        eprintln!("skipping: {sshd} not found");
        return;
    }
    let dir = tmpdir();
    let hk = dir.join("hostkey");
    let st = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&hk).status().unwrap();
    assert!(st.success());
    let port = free_port();
    let cfg = dir.join("sshd_config");
    std::fs::write(
        &cfg,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nUsePAM no\nStrictModes no\n",
            hk.display(),
            dir.join("pid").display()
        ),
    )
    .unwrap();
    let child =
        Command::new(&sshd).arg("-D").arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let _s = Server(child);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    // Unprivileged sshd may refuse to start (e.g. missing privilege
    // separation directory on Linux); that is an environment limit.
    if !is_listening(addr) {
        eprintln!("skipping: {sshd} did not start as an unprivileged user");
        return;
    }
    let r = scan_one(addr, Protocol::Ssh, 3000).await;
    eprintln!("server banner: {:?}", r.server_banner);
    let kex: Vec<&str> = r.key_exchange.pq_options.iter().map(|o| o.name.as_str()).collect();
    if !kex.contains(&"mlkem768x25519-sha256") {
        eprintln!("skipping ML-KEM checks: this sshd does not offer mlkem768x25519-sha256 ({kex:?})");
        return;
    }
    // The real server accepted KEMtrail's ML-KEM-768 || X25519 share.
    assert_eq!(opt(&r, "mlkem768x25519-sha256").strength, Some(EvidenceStrength::ServerKeyShare));
    assert_eq!(r.authentication.handshake_signature.as_deref(), Some("ssh-ed25519"));
}
