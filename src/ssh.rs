//! SSH key exchange probes.
//!
//! SSH servers list every key exchange and host key algorithm they accept in
//! their KEXINIT message, sent in the clear right after the version banner.
//! Negotiation is deterministic (RFC 4253 section 7.1: the first algorithm in
//! the client's list that the server also lists), so the server's list
//! answers "what is supported" and, given a client's list, "what is
//! negotiated". KEMtrail additionally exercises mlkem768x25519-sha256 up to
//! the server's key exchange reply to confirm the advertisement.
//!
//! Names: mlkem768x25519-sha256 and the NIST-curve variants are RFC 10042;
//! sntrup761x25519-sha512 is RFC 9941.

use std::net::SocketAddr;
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};

use crate::model::{Observation, Offer, ProbeRecord, ProbeResult};
use crate::net::{self, Timeouts, describe_io};
use crate::target::Protocol;
use crate::tls::codepoints::group;
use crate::tls::keyshare::client_share;

pub const CLIENT_BANNER: &str = "SSH-2.0-KEMtrail_0.1";
pub const ID_KEXINIT: &str = "ssh-kexinit";
pub const ID_MLKEM: &str = "ssh-kex-mlkem768x25519";
pub const MLKEM768X25519: &str = "mlkem768x25519-sha256";

const MSG_DISCONNECT: u8 = 1;
const MSG_IGNORE: u8 = 2;
const MSG_UNIMPLEMENTED: u8 = 3;
const MSG_DEBUG: u8 = 4;
const MSG_KEXINIT: u8 = 20;
const MSG_KEX_ECDH_INIT: u8 = 30;
const MSG_KEX_ECDH_REPLY: u8 = 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAlgKind {
    /// Hybrid PQ key exchange (ML-KEM or sntrup761 combined with ECDH).
    PqHybrid,
    /// Experimental or vendor-specific PQ key exchange.
    PqExperimental,
    Classical,
    /// Extension signalling, not a real algorithm (ext-info, kex-strict).
    Pseudo,
    Unknown,
}

impl SshAlgKind {
    pub fn is_pq(self) -> bool {
        matches!(self, SshAlgKind::PqHybrid | SshAlgKind::PqExperimental)
    }
}

pub fn classify_kex(name: &str) -> SshAlgKind {
    let n = name.to_ascii_lowercase();
    match n.as_str() {
        "mlkem768x25519-sha256"
        | "mlkem768nistp256-sha256"
        | "mlkem1024nistp384-sha384"
        | "sntrup761x25519-sha512"
        | "sntrup761x25519-sha512@openssh.com" => SshAlgKind::PqHybrid,
        "ext-info-s" | "ext-info-c" | "kex-strict-s-v00@openssh.com" | "kex-strict-c-v00@openssh.com" => {
            SshAlgKind::Pseudo
        }
        _ if ["mlkem", "kyber", "sntrup", "ntru", "frodo", "bike", "hqc", "mceliece"].iter().any(|k| n.contains(k)) => {
            SshAlgKind::PqExperimental
        }
        _ if n.starts_with("curve25519-")
            || n.starts_with("curve448-")
            || n.starts_with("ecdh-sha2-")
            || n.starts_with("diffie-hellman-")
            || n.starts_with("gss-") =>
        {
            SshAlgKind::Classical
        }
        _ => SshAlgKind::Unknown,
    }
}

pub fn classify_host_key(name: &str) -> SshAlgKind {
    let n = name.to_ascii_lowercase();
    // ssh-mldsa44-ed25519 / ssh-mldsa87-p384: composite ML-DSA + classical
    // (draft-ietf-sshm-composite-sigs), enabled in OpenSSH 10.6.
    if n.starts_with("ssh-mldsa44-ed25519") || n.starts_with("ssh-mldsa87-p384") {
        return SshAlgKind::PqHybrid;
    }
    if ["mldsa", "ml-dsa", "slhdsa", "slh-dsa", "falcon", "dilithium", "sphincs"].iter().any(|k| n.contains(k)) {
        return SshAlgKind::PqExperimental;
    }
    let base = n.trim_start_matches("sk-");
    if base.starts_with("ssh-ed25519")
        || base.starts_with("ssh-ed448")
        || base.starts_with("ecdsa-sha2-")
        || base.starts_with("rsa-sha2-")
        || base.starts_with("ssh-rsa")
        || base.starts_with("ssh-dss")
        || base.starts_with("x509v3-")
    {
        SshAlgKind::Classical
    } else {
        SshAlgKind::Unknown
    }
}

/// A reference client whose negotiation outcome KEMtrail derives from the
/// server's advertised list.
pub struct ReferenceClient {
    pub name: &'static str,
    pub kex: &'static [&'static str],
}

/// Default client KexAlgorithms of common OpenSSH releases (ssh_config(5),
/// myproposal.h) and a classical-only client.
pub static REFERENCE_CLIENTS: &[ReferenceClient] = &[
    ReferenceClient {
        name: "OpenSSH 10.x client defaults",
        kex: &[
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
        ],
    },
    ReferenceClient {
        name: "OpenSSH 9.0-9.8 client defaults",
        kex: &[
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
        ],
    },
    ReferenceClient {
        name: "classical-only client (e.g. OpenSSH < 9.0)",
        kex: &[
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group14-sha1",
        ],
    },
];

/// RFC 4253 section 7.1: first client algorithm that the server also supports.
pub fn negotiate<'a>(client: &[&'a str], server: &[String]) -> Option<&'a str> {
    client.iter().copied().find(|c| server.iter().any(|s| s == c))
}

#[derive(Debug, Clone, Default)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub enc_c2s: Vec<String>,
    pub enc_s2c: Vec<String>,
    pub mac_c2s: Vec<String>,
    pub mac_s2c: Vec<String>,
    pub comp_c2s: Vec<String>,
    pub comp_s2c: Vec<String>,
}

pub fn parse_kexinit(payload: &[u8]) -> Result<KexInit, String> {
    if payload.first() != Some(&MSG_KEXINIT) {
        return Err(format!("expected KEXINIT, got message type {:?}", payload.first()));
    }
    let mut pos = 17; // type + 16-byte cookie
    let mut lists = Vec::new();
    for _ in 0..10 {
        let len = payload
            .get(pos..pos + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
            .ok_or("truncated KEXINIT")?;
        let s = payload.get(pos + 4..pos + 4 + len).ok_or("truncated KEXINIT name-list")?;
        let s = std::str::from_utf8(s).map_err(|_| "non-ASCII name-list")?;
        lists.push(if s.is_empty() { Vec::new() } else { s.split(',').map(str::to_string).collect::<Vec<_>>() });
        pos += 4 + len;
    }
    let mut it = lists.into_iter();
    Ok(KexInit {
        kex: it.next().unwrap(),
        host_keys: it.next().unwrap(),
        enc_c2s: it.next().unwrap(),
        enc_s2c: it.next().unwrap(),
        mac_c2s: it.next().unwrap(),
        mac_s2c: it.next().unwrap(),
        comp_c2s: it.next().unwrap(),
        comp_s2c: it.next().unwrap(),
    })
}

struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    deadline: Instant,
}

impl Conn {
    async fn fill(&mut self, want: usize) -> Result<(), Observation> {
        let mut tmp = [0u8; 8192];
        while self.buf.len() < want {
            match timeout_at(self.deadline, self.stream.read(&mut tmp)).await {
                Err(_) => return Err(Observation::Timeout { stage: "ssh".into() }),
                Ok(Ok(0)) => {
                    return Err(Observation::ConnectionClosed { stage: "ssh".into(), bytes_received: self.buf.len() });
                }
                Ok(Ok(n)) => self.buf.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => return Err(Observation::ConnectionReset { detail: describe_io(&e) }),
            }
        }
        Ok(())
    }

    async fn send(&mut self, data: &[u8]) -> Result<(), Observation> {
        match timeout_at(self.deadline, self.stream.write_all(data)).await {
            Err(_) => Err(Observation::Timeout { stage: "ssh".into() }),
            Ok(Err(e)) => Err(Observation::ConnectionReset { detail: describe_io(&e) }),
            Ok(Ok(())) => Ok(()),
        }
    }

    /// Read the server identification string (RFC 4253 section 4.2),
    /// skipping any pre-banner lines.
    async fn banner(&mut self) -> Result<String, Observation> {
        for _ in 0..32 {
            loop {
                if let Some(p) = self.buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = self.buf.drain(..=p).collect();
                    let line = String::from_utf8_lossy(&line).trim_end().to_string();
                    if line.starts_with("SSH-") {
                        return Ok(line);
                    }
                    break;
                }
                if matches!(self.buf.first(), Some(0x15) | Some(0x16)) {
                    return Err(Observation::NotSsh { preview: "TLS record".into() });
                }
                if self.buf.len() > 8192 {
                    return Err(Observation::NotSsh { preview: preview(&self.buf) });
                }
                let n = self.buf.len() + 1;
                if let Err(e) = self.fill(n).await {
                    if !self.buf.is_empty() && !self.buf.starts_with(b"SSH-") {
                        return Err(Observation::NotSsh { preview: preview(&self.buf) });
                    }
                    return Err(e);
                }
            }
        }
        Err(Observation::NotSsh { preview: "no SSH identification string".into() })
    }

    /// Read one unencrypted binary packet and return its payload.
    async fn packet(&mut self) -> Result<Vec<u8>, Observation> {
        self.fill(5).await?;
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if !(5..=256 * 1024).contains(&len) {
            return Err(Observation::ProtocolError { detail: format!("implausible SSH packet length {len}") });
        }
        self.fill(4 + len).await?;
        let pad = self.buf[4] as usize;
        if pad + 1 > len {
            return Err(Observation::ProtocolError { detail: "SSH padding longer than packet".into() });
        }
        let payload = self.buf[5..4 + len - pad].to_vec();
        self.buf.drain(..4 + len);
        Ok(payload)
    }
}

fn preview(b: &[u8]) -> String {
    b.iter().take(48).map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' }).collect()
}

fn put_string(v: &mut Vec<u8>, s: &[u8]) {
    v.extend_from_slice(&(s.len() as u32).to_be_bytes());
    v.extend_from_slice(s);
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut pad = 8 - ((5 + payload.len()) % 8);
    if pad < 4 {
        pad += 8;
    }
    let mut p = Vec::with_capacity(5 + payload.len() + pad);
    p.extend_from_slice(&((1 + payload.len() + pad) as u32).to_be_bytes());
    p.push(pad as u8);
    p.extend_from_slice(payload);
    let mut padding = vec![0u8; pad];
    aws_lc_rs::rand::fill(&mut padding).expect("rng");
    p.extend_from_slice(&padding);
    p
}

fn client_kexinit(kex: &str, server: &KexInit) -> Vec<u8> {
    let mut cookie = [0u8; 16];
    aws_lc_rs::rand::fill(&mut cookie).expect("rng");
    let mut p = vec![MSG_KEXINIT];
    p.extend_from_slice(&cookie);
    let join = |l: &[String]| l.join(",");
    put_string(&mut p, kex.as_bytes());
    // Mirror the server's lists so only the key exchange is under test.
    for l in [
        &server.host_keys,
        &server.enc_c2s,
        &server.enc_s2c,
        &server.mac_c2s,
        &server.mac_s2c,
        &server.comp_c2s,
        &server.comp_s2c,
    ] {
        put_string(&mut p, join(l).as_bytes());
    }
    put_string(&mut p, b"");
    put_string(&mut p, b"");
    p.push(0); // first_kex_packet_follows
    p.extend_from_slice(&[0, 0, 0, 0]);
    p
}

fn read_string(b: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = u32::from_be_bytes(b.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
    let s = b.get(*pos + 4..*pos + 4 + len)?.to_vec();
    *pos += 4 + len;
    Some(s)
}

async fn open(addr: SocketAddr, t: &Timeouts) -> Result<(Conn, String, KexInit), Observation> {
    let stream = net::connect(addr, Protocol::Ssh, t).await?;
    let mut c = Conn { stream, buf: Vec::new(), deadline: Instant::now() + t.io };
    c.send(format!("{CLIENT_BANNER}\r\n").as_bytes()).await?;
    let banner = c.banner().await?;
    if !(banner.starts_with("SSH-2.0-") || banner.starts_with("SSH-1.99-")) {
        return Err(Observation::ProtocolError { detail: format!("unsupported SSH version: {banner}") });
    }
    loop {
        let p = c.packet().await?;
        match p.first() {
            Some(&MSG_KEXINIT) => {
                let k = parse_kexinit(&p).map_err(|e| Observation::ProtocolError { detail: e })?;
                return Ok((c, banner, k));
            }
            Some(&MSG_IGNORE) | Some(&MSG_DEBUG) => continue,
            Some(&MSG_DISCONNECT) => return Err(disconnect_obs(&p)),
            other => {
                return Err(Observation::ProtocolError {
                    detail: format!("unexpected SSH message {other:?} before KEXINIT"),
                });
            }
        }
    }
}

fn disconnect_obs(p: &[u8]) -> Observation {
    let code = p.get(1..5).map(|b| u32::from_be_bytes(b.try_into().unwrap())).unwrap_or(0);
    let mut pos = 5;
    let desc = read_string(p, &mut pos).map(|s| String::from_utf8_lossy(&s).into_owned()).unwrap_or_default();
    Observation::SshDisconnect { reason_code: code, description: desc }
}

async fn kexinit_once(addr: SocketAddr, t: &Timeouts) -> (Observation, Option<KexInit>) {
    match open(addr, t).await {
        Ok((_, banner, k)) => (
            Observation::SshKexInit { banner, kex_algorithms: k.kex.clone(), host_key_algorithms: k.host_keys.clone() },
            Some(k),
        ),
        Err(o) => (o, None),
    }
}

async fn mlkem_once(addr: SocketAddr, t: &Timeouts) -> (ProbeResult, Observation, Option<String>) {
    let (mut c, _, server) = match open(addr, t).await {
        Ok(x) => x,
        Err(o) => return (ProbeResult::Inconclusive, o, None),
    };
    if !server.kex.iter().any(|k| k == MLKEM768X25519) {
        return (
            ProbeResult::Rejected,
            Observation::SshKexInit {
                banner: String::new(),
                kex_algorithms: server.kex,
                host_key_algorithms: server.host_keys,
            },
            Some("server does not advertise mlkem768x25519-sha256".into()),
        );
    }
    // draft-ietf-sshm-mlkem-hybrid-kex: C_INIT = ML-KEM-768 encapsulation key || X25519 public key.
    let mut q_c = client_share(group::MLKEM768).expect("ML-KEM-768 share").to_vec();
    q_c.extend_from_slice(client_share(group::X25519).expect("X25519 share"));
    let mut init = vec![MSG_KEX_ECDH_INIT];
    put_string(&mut init, &q_c);
    let mut out = frame(&client_kexinit(MLKEM768X25519, &server));
    out.extend(frame(&init));
    if let Err(o) = c.send(&out).await {
        return (ProbeResult::Inconclusive, o, None);
    }
    for _ in 0..16 {
        let p = match c.packet().await {
            Ok(p) => p,
            Err(o) => return (ProbeResult::Inconclusive, o, None),
        };
        match p.first() {
            Some(&MSG_KEX_ECDH_REPLY) => {
                let mut pos = 1;
                let k_s = read_string(&p, &mut pos);
                let q_s = read_string(&p, &mut pos);
                let (Some(k_s), Some(q_s)) = (k_s, q_s) else {
                    return (
                        ProbeResult::Inconclusive,
                        Observation::ProtocolError { detail: "truncated KEX_ECDH_REPLY".into() },
                        None,
                    );
                };
                let mut kp = 0;
                let host_key_type = read_string(&k_s, &mut kp)
                    .map(|s| String::from_utf8_lossy(&s).into_owned())
                    .unwrap_or_else(|| "unknown".into());
                let expected = 1088 + 32;
                let obs = Observation::SshKexReply {
                    kex_algorithm: MLKEM768X25519.into(),
                    host_key_type,
                    server_share_bytes: q_s.len(),
                    expected_share_bytes: expected,
                };
                if q_s.len() == expected {
                    return (ProbeResult::Accepted, obs, None);
                }
                return (ProbeResult::Inconclusive, obs, Some("server reply has an unexpected length".into()));
            }
            Some(&MSG_KEXINIT) | Some(&MSG_IGNORE) | Some(&MSG_DEBUG) | Some(&MSG_UNIMPLEMENTED) | Some(&7) => continue,
            Some(&MSG_DISCONNECT) => {
                return (
                    ProbeResult::Inconclusive,
                    disconnect_obs(&p),
                    Some("server disconnected during an exchange it advertised".into()),
                );
            }
            other => {
                return (
                    ProbeResult::Inconclusive,
                    Observation::ProtocolError { detail: format!("unexpected SSH message {other:?}") },
                    None,
                );
            }
        }
    }
    (ProbeResult::Inconclusive, Observation::ProtocolError { detail: "no KEX_ECDH_REPLY".into() }, None)
}

#[derive(Debug, Clone, Default)]
pub struct SshScan {
    pub probes: Vec<ProbeRecord>,
    pub kexinit: Option<KexInit>,
    pub banner: Option<String>,
}

pub async fn scan(addr: SocketAddr, t: &Timeouts, retries: u32, limiter: &Semaphore) -> SshScan {
    let mut out = SshScan::default();
    let start = Instant::now();
    let mut attempts = 0;
    let (obs, kex) = loop {
        attempts += 1;
        let r = {
            let _p = limiter.acquire().await.expect("semaphore");
            kexinit_once(addr, t).await
        };
        if r.0.is_transport_failure() && attempts <= retries {
            tokio::time::sleep(Duration::from_millis(250 * attempts as u64)).await;
            continue;
        }
        break r;
    };
    let result = if kex.is_some() { ProbeResult::Accepted } else { ProbeResult::Inconclusive };
    if let Observation::SshKexInit { banner, .. } = &obs {
        out.banner = Some(banner.clone());
    }
    let unreachable = matches!(&obs, Observation::ConnectFailed { .. })
        || matches!(&obs, Observation::Timeout { stage } if stage == "tcp_connect");
    out.probes.push(ProbeRecord {
        id: ID_KEXINIT.into(),
        question: "Which key exchange and host key algorithms does the server advertise?".into(),
        offer: Offer { engine: "raw".into(), versions: vec!["SSH-2.0".into()], ..Default::default() },
        result,
        observation: obs,
        note: None,
        attempts,
        duration_ms: start.elapsed().as_millis() as u64,
    });

    let q = "Does the server complete its side of an mlkem768x25519-sha256 key exchange?";
    let advertised = kex.as_ref().is_some_and(|k| k.kex.iter().any(|a| a == MLKEM768X25519));
    out.kexinit = kex;
    if !advertised {
        let why = if unreachable {
            "target unreachable"
        } else if out.kexinit.is_some() {
            "mlkem768x25519-sha256 not advertised"
        } else {
            "no KEXINIT received"
        };
        out.probes.push(ProbeRecord::skipped(ID_MLKEM, q, why));
        return out;
    }
    let start = Instant::now();
    let mut attempts = 0;
    let (result, observation, note) = loop {
        attempts += 1;
        let r = {
            let _p = limiter.acquire().await.expect("semaphore");
            mlkem_once(addr, t).await
        };
        if r.1.is_transport_failure() && attempts <= retries {
            tokio::time::sleep(Duration::from_millis(250 * attempts as u64)).await;
            continue;
        }
        break r;
    };
    out.probes.push(ProbeRecord {
        id: ID_MLKEM.into(),
        question: q.into(),
        offer: Offer {
            engine: "raw".into(),
            versions: vec!["SSH-2.0".into()],
            algorithms: vec![MLKEM768X25519.into()],
            ..Default::default()
        },
        result,
        observation,
        note,
        attempts,
        duration_ms: start.elapsed().as_millis() as u64,
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_kex_names() {
        assert_eq!(classify_kex("mlkem768x25519-sha256"), SshAlgKind::PqHybrid);
        assert_eq!(classify_kex("sntrup761x25519-sha512@openssh.com"), SshAlgKind::PqHybrid);
        assert_eq!(classify_kex("curve25519-sha256"), SshAlgKind::Classical);
        assert_eq!(classify_kex("diffie-hellman-group14-sha256"), SshAlgKind::Classical);
        assert_eq!(classify_kex("kex-strict-s-v00@openssh.com"), SshAlgKind::Pseudo);
        assert_eq!(classify_kex("x25519-kyber-512r3-sha256-d00@amazon.com"), SshAlgKind::PqExperimental);
        assert_eq!(classify_kex("made-up"), SshAlgKind::Unknown);
        assert_eq!(classify_host_key("ssh-ed25519-cert-v01@openssh.com"), SshAlgKind::Classical);
        assert_eq!(classify_host_key("sk-ssh-ed25519@openssh.com"), SshAlgKind::Classical);
        assert_eq!(classify_host_key("ssh-mldsa44-ed25519"), SshAlgKind::PqHybrid);
        assert_eq!(classify_host_key("ssh-mldsa44-ed25519@openssh.com"), SshAlgKind::PqHybrid);
        assert_eq!(classify_host_key("ssh-mldsa-65"), SshAlgKind::PqExperimental);
    }

    #[test]
    fn negotiation_follows_client_order() {
        let server: Vec<String> =
            ["curve25519-sha256", "mlkem768x25519-sha256"].iter().map(|s| s.to_string()).collect();
        assert_eq!(negotiate(REFERENCE_CLIENTS[0].kex, &server), Some("mlkem768x25519-sha256"));
        assert_eq!(negotiate(REFERENCE_CLIENTS[2].kex, &server), Some("curve25519-sha256"));
        assert_eq!(negotiate(&["ecdh-sha2-nistp521"], &server), None);
    }

    #[test]
    fn kexinit_roundtrip() {
        let server = KexInit {
            kex: vec!["a".into(), "b".into()],
            host_keys: vec!["ssh-ed25519".into()],
            enc_c2s: vec!["aes128-ctr".into()],
            enc_s2c: vec!["aes128-ctr".into()],
            mac_c2s: vec!["hmac-sha2-256".into()],
            mac_s2c: vec!["hmac-sha2-256".into()],
            comp_c2s: vec!["none".into()],
            comp_s2c: vec!["none".into()],
        };
        let p = client_kexinit("mlkem768x25519-sha256", &server);
        let parsed = parse_kexinit(&p).unwrap();
        assert_eq!(parsed.kex, vec!["mlkem768x25519-sha256"]);
        assert_eq!(parsed.host_keys, vec!["ssh-ed25519"]);
        assert_eq!(parsed.comp_s2c, vec!["none"]);
        let f = frame(&p);
        assert_eq!(f.len() % 8, 0);
        assert!(f[4] >= 4);
    }

    #[test]
    fn truncated_kexinit_is_error() {
        assert!(parse_kexinit(&[20, 0, 0]).is_err());
        assert!(parse_kexinit(&[21]).is_err());
    }
}
