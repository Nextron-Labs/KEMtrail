//! Local test servers for integration tests.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kemtrail::net::Timeouts;
use kemtrail::scan::{self, Policy, ScanOptions, TargetReport};
use kemtrail::target::{Protocol, Target};
use kemtrail::tls::codepoints::group;
use kemtrail::tls::handshake::rustls_group;
use kemtrail::tls::probe::{Profile, Settings};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

pub const HYBRID: u16 = group::X25519_MLKEM768;
pub const X25519: u16 = group::X25519;
pub const P256: u16 = group::SECP256R1;

pub struct ServerSpec {
    pub groups: Vec<u16>,
    pub tls13: bool,
    pub tls12: bool,
}

fn cert() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    (vec![ck.cert.der().clone()], key)
}

pub fn server_config(spec: &ServerSpec) -> Arc<rustls::ServerConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = spec.groups.iter().map(|g| rustls_group(*g).expect("rustls group")).collect();
    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
    if spec.tls13 {
        versions.push(&rustls::version::TLS13);
    }
    if spec.tls12 {
        versions.push(&rustls::version::TLS12);
    }
    let (chain, key) = cert();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    Arc::new(cfg)
}

async fn serve_tls(cfg: Arc<rustls::ServerConfig>, s: TcpStream) {
    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
    if let Ok(mut tls) = acceptor.accept(s).await {
        let mut buf = [0u8; 256];
        let _ = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf)).await;
    }
}

/// A rustls TLS server.
pub async fn tls_server(spec: ServerSpec) -> SocketAddr {
    let cfg = server_config(&spec);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(serve_tls(cfg.clone(), s));
        }
    });
    addr
}

/// TLS server on the IPv6 loopback; `None` where the host has no IPv6.
pub async fn tls_server_v6(spec: ServerSpec) -> Option<SocketAddr> {
    let cfg = server_config(&spec);
    let l = TcpListener::bind("[::1]:0").await.ok()?;
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(serve_tls(cfg.clone(), s));
        }
    });
    Some(addr)
}

/// SMTP server that offers STARTTLS and then runs a rustls server.
pub async fn smtp_server(spec: ServerSpec) -> SocketAddr {
    let cfg = server_config(&spec);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let cfg = cfg.clone();
            tokio::spawn(async move {
                s.write_all(b"220 mx.test ESMTP\r\n").await.unwrap();
                let mut line = Vec::new();
                for reply in
                    [&b"250-mx.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n"[..], b"220 2.0.0 Ready to start TLS\r\n"]
                {
                    line.clear();
                    loop {
                        let mut b = [0u8; 1];
                        if s.read(&mut b).await.unwrap_or(0) == 0 {
                            return;
                        }
                        line.push(b[0]);
                        if b[0] == b'\n' {
                            break;
                        }
                    }
                    s.write_all(reply).await.unwrap();
                }
                serve_tls(cfg, s).await;
            });
        }
    });
    addr
}

/// Accepts TCP connections and never sends anything.
pub async fn tarpit_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(s);
            });
        }
    });
    addr
}

/// Reads the ClientHello and closes the connection without an alert.
pub async fn silent_close_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

/// Answers anything with an HTTP error.
pub async fn http_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
            });
        }
    });
    addr
}

/// Forwards to `backend`, but drops connections whose first TLS record is
/// larger than `max_record` bytes: a crude model of a middlebox that cannot
/// handle large (PQ) ClientHellos.
pub async fn dropping_proxy(backend: SocketAddr, max_record: usize) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut hdr = [0u8; 5];
                if s.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if len > max_record {
                    // Swallow and close without a response.
                    let mut sink = vec![0u8; len];
                    let _ = s.read_exact(&mut sink).await;
                    drop(s);
                    return;
                }
                let mut b = TcpStream::connect(backend).await.unwrap();
                b.write_all(&hdr).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut b).await;
            });
        }
    });
    addr
}

fn ssh_packet(payload: &[u8]) -> Vec<u8> {
    let mut pad = 8 - ((5 + payload.len()) % 8);
    if pad < 4 {
        pad += 8;
    }
    let mut p = ((1 + payload.len() + pad) as u32).to_be_bytes().to_vec();
    p.push(pad as u8);
    p.extend_from_slice(payload);
    p.extend(std::iter::repeat_n(0u8, pad));
    p
}

fn ssh_string(v: &mut Vec<u8>, s: &[u8]) {
    v.extend_from_slice(&(s.len() as u32).to_be_bytes());
    v.extend_from_slice(s);
}

async fn read_ssh_packet(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await.ok()?;
    let len = u32::from_be_bytes(len) as usize;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.ok()?;
    let pad = body[0] as usize;
    Some(body[1..len - pad].to_vec())
}

/// Minimal SSH server: sends a banner and KEXINIT; answers an
/// mlkem768x25519-sha256 KEX_ECDH_INIT with a reply of `reply_len` bytes.
pub async fn ssh_server(
    kex: &'static [&'static str],
    host_keys: &'static [&'static str],
    reply_len: usize,
) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                s.write_all(b"SSH-2.0-TestSSH_1.0\r\n").await.unwrap();
                let mut p = vec![20u8];
                p.extend_from_slice(&[7u8; 16]);
                ssh_string(&mut p, kex.join(",").as_bytes());
                ssh_string(&mut p, host_keys.join(",").as_bytes());
                for l in ["aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
                    ssh_string(&mut p, l.as_bytes());
                }
                p.push(0);
                p.extend_from_slice(&[0; 4]);
                s.write_all(&ssh_packet(&p)).await.unwrap();
                // Skip the client banner.
                let mut b = [0u8; 1];
                loop {
                    if s.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if b[0] == b'\n' {
                        break;
                    }
                }
                while let Some(pkt) = read_ssh_packet(&mut s).await {
                    if pkt.first() == Some(&30) {
                        let mut reply = vec![31u8];
                        let mut k_s = Vec::new();
                        ssh_string(&mut k_s, b"ssh-ed25519");
                        ssh_string(&mut k_s, &[1u8; 32]);
                        ssh_string(&mut reply, &k_s);
                        ssh_string(&mut reply, &vec![2u8; reply_len]);
                        ssh_string(&mut reply, &[3u8; 83]);
                        s.write_all(&ssh_packet(&reply)).await.unwrap();
                        return;
                    }
                }
            });
        }
    });
    addr
}

pub fn closed_port() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    drop(l);
    a
}

pub fn settings(io_ms: u64) -> Settings {
    Settings {
        timeouts: Timeouts { connect: Duration::from_millis(1500), io: Duration::from_millis(io_ms) },
        retries: 0,
        profile: Profile::Standard,
        alpn: vec![],
        per_target: 4,
    }
}

pub fn target(addr: SocketAddr, protocol: Protocol) -> Target {
    Target {
        input: addr.to_string(),
        host: addr.ip().to_string(),
        port: addr.port(),
        protocol,
        sni: Some("localhost".into()),
        address: None,
        source: "test".into(),
    }
}

pub async fn scan_one(addr: SocketAddr, protocol: Protocol, io_ms: u64) -> TargetReport {
    scan_with(addr, protocol, settings(io_ms), None).await
}

pub async fn scan_with(addr: SocketAddr, protocol: Protocol, s: Settings, policy: Option<Policy>) -> TargetReport {
    let opts = ScanOptions { settings: s, concurrency: 16, policy };
    let limiter = Semaphore::new(16);
    scan::scan_target(0, target(addr, protocol), &opts, &limiter).await
}

pub fn finding_ids(r: &TargetReport) -> Vec<String> {
    r.findings.iter().map(|f| f.id.clone()).collect()
}

pub fn probe<'a>(r: &'a TargetReport, id: &str) -> &'a kemtrail::model::ProbeRecord {
    r.probes.iter().find(|p| p.id == id).unwrap_or_else(|| panic!("probe {id} missing"))
}
