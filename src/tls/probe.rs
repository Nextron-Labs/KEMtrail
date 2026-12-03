//! TLS probe plan and execution for one endpoint.

use std::net::SocketAddr;
use std::time::Duration;

use futures::StreamExt;
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};

use super::codepoints::{
    AuthKind, CLASSICAL_SIG_SCHEMES, MLDSA_SIG_SCHEMES, Tls12Kex, alert_name, cipher_suite_kex, group, group_info,
    is_negotiation_failure_alert, sig_scheme_kind, tls12_all_suites, tls12_rsa_kex_suites,
};
use super::handshake::{self, HandshakeSpec, Recorded, SigOffer, rustls_group};
use super::wire::{
    ClientHelloSpec, HelloVersion, ReadFailure, ServerFirst, ServerFlight, TLS12, TLS13, read_server_flight,
    tls13_probe_suites,
};
use crate::model::{Group, Observation, Offer, ProbeRecord, ProbeResult, SigScheme, Suite, Version};
use crate::net::{self, Timeouts, describe_io};
use crate::target::Protocol;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Modern handshake, classical-only, X25519MLKEM768-only and TLS 1.2 probes.
    Quick,
    /// Quick plus the other standardized PQ groups, HRR upgrade, RSA key
    /// exchange and ML-DSA authentication probes.
    Standard,
    /// Standard plus MLKEM512 and the obsolete X25519Kyber768Draft00.
    Thorough,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub timeouts: Timeouts,
    pub retries: u32,
    pub profile: Profile,
    pub alpn: Vec<String>,
    /// Maximum concurrent probes against one endpoint.
    pub per_target: usize,
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub protocol: Protocol,
    pub sni: Option<String>,
}

/// Groups a modern browser-like client offers (key shares for the first two).
pub const MODERN_GROUPS: &[u16] = &[group::X25519_MLKEM768, group::X25519, group::SECP256R1, group::SECP384R1];

/// Classical groups offered by the classical-only probe.
pub const CLASSICAL_GROUPS: &[u16] = &[
    group::X25519,
    group::SECP256R1,
    group::SECP384R1,
    group::SECP521R1,
    group::X448,
    group::FFDHE2048,
    group::FFDHE3072,
    group::FFDHE4096,
];

pub fn pq_groups_for(profile: Profile) -> Vec<u16> {
    let mut v = vec![group::X25519_MLKEM768];
    if profile != Profile::Quick {
        v.extend([group::SECP256R1_MLKEM768, group::SECP384R1_MLKEM1024, group::MLKEM768, group::MLKEM1024]);
    }
    if profile == Profile::Thorough {
        v.extend([group::MLKEM512, group::X25519_KYBER768_DRAFT00]);
    }
    v
}

pub fn group_probe_id(g: u16) -> String {
    format!("tls13-group-{}", group_info(g).name.to_ascii_lowercase())
}

pub const ID_MODERN: &str = "tls-modern";
pub const ID_CLASSICAL: &str = "tls13-classical";
pub const ID_HRR: &str = "tls13-pq-hrr";
pub const ID_TLS12: &str = "tls12";
pub const ID_RSA_KEX: &str = "tls12-rsa-kex";
pub const ID_MLDSA: &str = "tls-mldsa";
pub const ID_ALT: &str = "tls-handshake-pq";

/// Everything collected from one TLS endpoint.
#[derive(Debug, Clone, Default)]
pub struct TlsScan {
    pub probes: Vec<ProbeRecord>,
    pub modern: Option<Recorded>,
    pub mldsa: Option<Recorded>,
    /// Recorded data from the fallback PQ handshake (`tls-handshake-pq`).
    pub alt: Option<Recorded>,
    /// Certificates from the TLS 1.2 probe (plaintext in TLS 1.2).
    pub tls12_chain: Vec<Vec<u8>>,
}

impl TlsScan {
    pub fn probe(&self, id: &str) -> Option<&ProbeRecord> {
        self.probes.iter().find(|p| p.id == id)
    }
}

struct Outcome {
    result: ProbeResult,
    observation: Observation,
    note: Option<String>,
    recorded: Option<Recorded>,
    certs: Vec<Vec<u8>>,
}

impl Outcome {
    fn fail(observation: Observation) -> Self {
        Outcome { result: ProbeResult::Inconclusive, observation, note: None, recorded: None, certs: Vec::new() }
    }
}

enum Kind {
    Handshake(HandshakeSpec),
    Raw { spec: ClientHelloSpec, check: RawCheck },
}

#[derive(Clone, Copy)]
enum RawCheck {
    Tls13,
    Tls12,
    Tls12Rsa,
}

struct ProbeDef {
    id: String,
    question: String,
    kind: Kind,
}

impl ProbeDef {
    fn offer(&self) -> Offer {
        match &self.kind {
            Kind::Handshake(h) => Offer {
                engine: "rustls".into(),
                versions: if h.tls12 { vec!["TLS 1.3".into(), "TLS 1.2".into()] } else { vec!["TLS 1.3".into()] },
                groups: h.groups.iter().map(|g| Group(*g)).collect(),
                key_shares: h.groups.iter().take(2).filter(|g| **g != group::SECP256R1).map(|g| Group(*g)).collect(),
                signature_schemes: if h.sigs == SigOffer::MlDsaOnly {
                    MLDSA_SIG_SCHEMES.iter().map(|s| SigScheme(*s)).collect()
                } else {
                    Vec::new()
                },
                ..Default::default()
            },
            Kind::Raw { spec, check } => Offer {
                engine: "raw".into(),
                versions: match spec.version {
                    HelloVersion::Tls13Only => vec!["TLS 1.3".into()],
                    HelloVersion::Tls12Only => vec!["TLS 1.2".into()],
                },
                groups: spec.groups.iter().map(|g| Group(*g)).collect(),
                key_shares: spec.effective_key_shares().into_iter().map(Group).collect(),
                cipher_suites: if matches!(check, RawCheck::Tls12Rsa) {
                    spec.cipher_suites.iter().map(|s| Suite(*s)).collect()
                } else {
                    Vec::new()
                },
                client_hello_bytes: Some(spec.encode().len()),
                ..Default::default()
            },
        }
    }
}

fn raw13(sni: &Option<String>, alpn: &[String], groups: &[u16], shares: &[u16]) -> ClientHelloSpec {
    ClientHelloSpec {
        version: HelloVersion::Tls13Only,
        sni: sni.clone(),
        cipher_suites: tls13_probe_suites(),
        groups: groups.to_vec(),
        key_share_groups: shares.to_vec(),
        sig_schemes: CLASSICAL_SIG_SCHEMES.iter().chain(MLDSA_SIG_SCHEMES).copied().collect(),
        alpn: alpn.to_vec(),
    }
}

fn raw12(sni: &Option<String>, alpn: &[String], suites: Vec<u16>) -> ClientHelloSpec {
    ClientHelloSpec {
        version: HelloVersion::Tls12Only,
        sni: sni.clone(),
        cipher_suites: suites,
        groups: vec![group::X25519, group::SECP256R1, group::SECP384R1, group::SECP521R1],
        key_share_groups: vec![],
        sig_schemes: CLASSICAL_SIG_SCHEMES.to_vec(),
        alpn: alpn.to_vec(),
    }
}

fn server_name(ep: &Endpoint) -> ServerName<'static> {
    if let Some(sni) = &ep.sni
        && let Ok(n) = ServerName::try_from(sni.clone())
    {
        return n;
    }
    ServerName::IpAddress(ep.addr.ip().into())
}

async fn run_once(def: &ProbeDef, ep: &Endpoint, s: &Settings) -> Outcome {
    let mut stream = match net::connect(ep.addr, ep.protocol, &s.timeouts).await {
        Ok(st) => st,
        Err(obs) => return Outcome::fail(obs),
    };
    let deadline = Instant::now() + s.timeouts.io;
    match &def.kind {
        Kind::Handshake(spec) => {
            let out = handshake::run(stream, server_name(ep), spec, deadline).await;
            let (result, note) = classify_handshake(&out.observation, spec.sigs == SigOffer::MlDsaOnly);
            Outcome { result, observation: out.observation, note, recorded: Some(out.recorded), certs: Vec::new() }
        }
        Kind::Raw { spec, check } => {
            let hello = spec.encode();
            match timeout_at(deadline, stream.write_all(&hello)).await {
                Err(_) => return Outcome::fail(Observation::Timeout { stage: "send_client_hello".into() }),
                Ok(Err(e)) => return Outcome::fail(Observation::ConnectionReset { detail: describe_io(&e) }),
                Ok(Ok(())) => {}
            }
            let want_certs = matches!(check, RawCheck::Tls12);
            match read_server_flight(&mut stream, want_certs, deadline).await {
                Err(f) => Outcome::fail(read_failure_observation(f)),
                Ok(flight) => {
                    let (result, observation, note) = match check {
                        RawCheck::Tls13 => classify_tls13(&flight, &spec.groups, &spec.effective_key_shares()),
                        RawCheck::Tls12 => classify_tls12(&flight, false),
                        RawCheck::Tls12Rsa => classify_tls12(&flight, true),
                    };
                    Outcome { result, observation, note, recorded: None, certs: flight.certificates }
                }
            }
        }
    }
}

fn read_failure_observation(f: ReadFailure) -> Observation {
    match f {
        ReadFailure::Timeout { .. } => Observation::Timeout { stage: "server_hello".into() },
        ReadFailure::Closed { bytes_read } => {
            Observation::ConnectionClosed { stage: "server_hello".into(), bytes_received: bytes_read }
        }
        ReadFailure::Io(d) => Observation::ConnectionReset { detail: d },
        ReadFailure::NotTls { preview } => Observation::NotTls { preview },
        ReadFailure::Malformed(d) => Observation::ProtocolError { detail: d },
    }
}

async fn run_probe(def: ProbeDef, ep: &Endpoint, s: &Settings, limiter: &Semaphore) -> (ProbeRecord, Outcome) {
    let start = Instant::now();
    let mut attempts = 0;
    let outcome = loop {
        attempts += 1;
        let out = {
            let _permit = limiter.acquire().await.expect("semaphore closed");
            run_once(&def, ep, s).await
        };
        if out.observation.is_transport_failure() && attempts <= s.retries {
            tokio::time::sleep(Duration::from_millis(250 * attempts as u64)).await;
            continue;
        }
        break out;
    };
    let rec = ProbeRecord {
        offer: def.offer(),
        id: def.id,
        question: def.question,
        result: outcome.result,
        observation: outcome.observation.clone(),
        note: outcome.note.clone(),
        attempts,
        duration_ms: start.elapsed().as_millis() as u64,
    };
    (rec, outcome)
}

fn alert_obs(level: u8, desc: u8) -> Observation {
    Observation::Alert {
        level: if level == 1 { "warning".into() } else { "fatal".into() },
        description: alert_name(desc).into(),
        code: desc,
    }
}

/// Interpret the reply to a TLS 1.3-only ClientHello.
pub fn classify_tls13(
    flight: &ServerFlight,
    offered: &[u16],
    shares: &[u16],
) -> (ProbeResult, Observation, Option<String>) {
    use ProbeResult::*;
    match &flight.first {
        ServerFirst::Alert { level, description } => {
            let obs = alert_obs(*level, *description);
            if is_negotiation_failure_alert(*description) {
                (Rejected, obs, Some("server declined the offer with a negotiation-failure alert".into()))
            } else if *description == 70 {
                (Rejected, obs, Some("protocol_version alert: server does not accept TLS 1.3".into()))
            } else {
                (
                    Inconclusive,
                    obs,
                    Some("alert is not a negotiation failure; it cannot be attributed to the offered groups".into()),
                )
            }
        }
        ServerFirst::Hello(sh) if sh.is_hrr => match sh.key_share_group {
            Some(g) => {
                let obs = Observation::HelloRetryRequest { group: Group(g), cipher_suite: Suite(sh.cipher_suite) };
                if offered.contains(&g) && !shares.contains(&g) {
                    (Accepted, obs, Some(format!("server asked the client to retry with {}", Group(g))))
                } else {
                    (
                        Inconclusive,
                        obs,
                        Some("HelloRetryRequest selected a group that was not offered or already had a key share (protocol violation)".into()),
                    )
                }
            }
            None => (
                Inconclusive,
                Observation::ProtocolError { detail: "HelloRetryRequest without key_share".into() },
                Some("HelloRetryRequest did not select a group (cookie-only retry); group not determined".into()),
            ),
        },
        ServerFirst::Hello(sh) => {
            let obs = Observation::ServerHello {
                version: Version(sh.version()),
                cipher_suite: Suite(sh.cipher_suite),
                group: sh.key_share_group.map(Group),
                key_share_bytes: sh.key_share_len,
                downgrade_sentinel: sh.downgrade_sentinel().map(str::to_string),
            };
            if sh.version() != TLS13 {
                return (
                    Rejected,
                    obs,
                    Some(format!(
                        "server answered with {} although only TLS 1.3 was offered: TLS 1.3 is not available",
                        Version(sh.version())
                    )),
                );
            }
            match sh.key_share_group {
                Some(g) if shares.contains(&g) => {
                    let expected = group_info(g).server_share_len;
                    match (expected, sh.key_share_len) {
                        (Some(exp), Some(got)) if exp != got => (
                            Inconclusive,
                            obs,
                            Some(format!(
                                "server selected {} but sent a {got}-byte key share (expected {exp})",
                                Group(g)
                            )),
                        ),
                        _ => (Accepted, obs, None),
                    }
                }
                Some(g) => (
                    Inconclusive,
                    obs,
                    Some(format!(
                        "server selected {} without a matching client key share (protocol violation)",
                        Group(g)
                    )),
                ),
                None => (Inconclusive, obs, Some("TLS 1.3 ServerHello without key_share".into())),
            }
        }
    }
}

/// Interpret the reply to a TLS 1.2-only ClientHello.
pub fn classify_tls12(flight: &ServerFlight, rsa_only: bool) -> (ProbeResult, Observation, Option<String>) {
    use ProbeResult::*;
    match &flight.first {
        ServerFirst::Alert { level, description } => {
            let obs = alert_obs(*level, *description);
            if *description == 70 {
                (Rejected, obs, Some("protocol_version alert: TLS 1.2 is not accepted".into()))
            } else if is_negotiation_failure_alert(*description) {
                let what = if rsa_only {
                    "no static RSA key exchange suite is accepted"
                } else {
                    "no offered TLS 1.2 suite is accepted"
                };
                (Rejected, obs, Some(what.into()))
            } else {
                (Inconclusive, obs, Some("alert is not a negotiation failure".into()))
            }
        }
        ServerFirst::Hello(sh) => {
            let obs = Observation::ServerHello {
                version: Version(sh.version()),
                cipher_suite: Suite(sh.cipher_suite),
                group: None,
                key_share_bytes: None,
                downgrade_sentinel: sh.downgrade_sentinel().map(str::to_string),
            };
            if sh.is_hrr || sh.version() > TLS12 {
                return (Inconclusive, obs, Some("server negotiated TLS 1.3 without being offered it".into()));
            }
            let kex = cipher_suite_kex(sh.cipher_suite);
            if rsa_only && kex != Tls12Kex::Rsa {
                return (Inconclusive, obs, Some("server chose a suite that was not offered".into()));
            }
            let note = match kex {
                Tls12Kex::Rsa => "static RSA key transport (no forward secrecy)",
                Tls12Kex::Dhe => "finite-field DHE key exchange",
                Tls12Kex::Ecdhe => "ECDHE key exchange",
                _ => "unrecognized key exchange",
            };
            (Accepted, obs, Some(format!("{} with {}", Version(sh.version()), note)))
        }
    }
}

fn classify_handshake(obs: &Observation, want_mldsa: bool) -> (ProbeResult, Option<String>) {
    use ProbeResult::*;
    match obs {
        Observation::HandshakeCompleted { signature_scheme, .. } => {
            if want_mldsa {
                match signature_scheme.map(|s| sig_scheme_kind(s.0)) {
                    Some(AuthKind::Pq) => (Accepted, None),
                    Some(_) => (
                        Rejected,
                        Some(format!(
                            "server ignored the ML-DSA-only signature_algorithms and signed with {}",
                            signature_scheme.unwrap()
                        )),
                    ),
                    None => (Inconclusive, Some("handshake completed without a recorded signature".into())),
                }
            } else {
                (Accepted, None)
            }
        }
        Observation::Alert { code, .. } if is_negotiation_failure_alert(*code) || *code == 70 => (
            Rejected,
            Some(if want_mldsa {
                "server has no certificate it can use with ML-DSA".into()
            } else {
                "server rejected rustls' offer (TLS 1.3 / ECDHE TLS 1.2 suites only)".into()
            }),
        ),
        // A protocol-level abort (not a network failure) of the ML-DSA-only
        // handshake. Seen in practice: some CDN stacks answer with an
        // ApplicationData record before any ServerHello. `scan` downgrades
        // this to inconclusive when no classical-signature handshake
        // completed for comparison (see qualify_mldsa_rejection).
        Observation::Alert { .. } | Observation::ProtocolError { .. } if want_mldsa => {
            (Rejected, Some("server aborted the handshake when offered only ML-DSA signature schemes".into()))
        }
        Observation::Alert { .. } => (Inconclusive, Some("unexpected alert".into())),
        _ => (Inconclusive, None),
    }
}

async fn run_all(defs: Vec<ProbeDef>, ep: &Endpoint, s: &Settings, limiter: &Semaphore) -> Vec<(ProbeRecord, Outcome)> {
    futures::stream::iter(defs).map(|d| run_probe(d, ep, s, limiter)).buffered(s.per_target.max(1)).collect().await
}

/// Run the TLS probe plan against one endpoint.
pub async fn scan(ep: &Endpoint, s: &Settings, limiter: &Semaphore) -> TlsScan {
    let mut out = TlsScan::default();
    let pq_groups = pq_groups_for(s.profile);

    // Stage 1: what does a modern hybrid-capable client get?
    let modern = ProbeDef {
        id: ID_MODERN.into(),
        question: "What does a client offering X25519MLKEM768 and X25519 key shares (like current browsers) negotiate?"
            .into(),
        kind: Kind::Handshake(HandshakeSpec {
            tls12: true,
            groups: MODERN_GROUPS.to_vec(),
            sigs: SigOffer::Classical,
            alpn: s.alpn.clone(),
        }),
    };
    let (rec, o) = run_probe(modern, ep, s, limiter).await;
    let stop_reason = match &rec.observation {
        Observation::ConnectFailed { error } => Some(format!("target unreachable ({error})")),
        Observation::Timeout { stage } if stage == "tcp_connect" => Some("target unreachable (connect timeout)".into()),
        Observation::StartTlsFailed { detail } => Some(format!("STARTTLS failed ({detail})")),
        _ => None,
    };
    out.modern = o.recorded;
    out.probes.push(rec);

    let mut stage2 = vec![ProbeDef {
        id: ID_CLASSICAL.into(),
        question: "Does the server accept a TLS 1.3 client that offers only classical (EC)DH groups?".into(),
        kind: Kind::Raw {
            spec: raw13(&ep.sni, &s.alpn, CLASSICAL_GROUPS, &[group::X25519, group::SECP256R1]),
            check: RawCheck::Tls13,
        },
    }];
    for g in &pq_groups {
        stage2.push(ProbeDef {
            id: group_probe_id(*g),
            question: format!("Does the server accept {} when it is the only group offered?", group_info(*g).name),
            kind: Kind::Raw { spec: raw13(&ep.sni, &s.alpn, &[*g], &[*g]), check: RawCheck::Tls13 },
        });
    }
    stage2.push(ProbeDef {
        id: ID_TLS12.into(),
        question: "Does the server accept TLS 1.2 or earlier (no standardized PQ key exchange)?".into(),
        kind: Kind::Raw { spec: raw12(&ep.sni, &s.alpn, tls12_all_suites()), check: RawCheck::Tls12 },
    });

    if let Some(reason) = stop_reason {
        for d in stage2 {
            out.probes.push(ProbeRecord::skipped(&d.id, &d.question, &reason));
        }
        return out;
    }

    // If the modern handshake got no TLS answer at all, try the small
    // classical ClientHello on its own first. If that also gets nothing, the
    // service does not answer TLS from here (tarpit, filter, wrong port):
    // stop instead of waiting for a timeout on every remaining probe.
    if out.probes[0].observation.is_transport_failure() {
        let classical = stage2.remove(0);
        let (rec, _) = run_probe(classical, ep, s, limiter).await;
        let silent = rec.observation.is_transport_failure();
        out.probes.push(rec);
        if silent {
            for d in stage2 {
                out.probes.push(ProbeRecord::skipped(
                    &d.id,
                    &d.question,
                    "no TLS response to either the modern or the classical ClientHello",
                ));
            }
            return out;
        }
    }

    for (rec, o) in run_all(stage2, ep, s, limiter).await {
        if rec.id == ID_TLS12 {
            out.tls12_chain = o.certs;
        }
        out.probes.push(rec);
    }

    if s.profile == Profile::Quick {
        return out;
    }

    // Stage 3: follow-up probes that only make sense given stage 2.
    let mut tls13_works = matches!(
        out.probe(ID_MODERN).map(|p| &p.observation),
        Some(Observation::HandshakeCompleted { version: Version(TLS13), .. })
    ) || out
        .probes
        .iter()
        .any(|p| (p.id == ID_CLASSICAL || p.id.starts_with("tls13-group-")) && p.result == ProbeResult::Accepted);

    // The browser-like handshake did not complete, but the server accepted
    // a PQ group on its own (e.g. a MLKEM1024-only profile): complete a full
    // handshake with that group, for stronger evidence and the certificate.
    let modern_completed =
        matches!(out.probe(ID_MODERN).map(|p| &p.observation), Some(Observation::HandshakeCompleted { .. }));
    let alt_group = if modern_completed {
        None
    } else {
        pq_groups.iter().copied().find(|g| {
            rustls_group(*g).is_some()
                && out.probe(&group_probe_id(*g)).map(|p| p.result) == Some(ProbeResult::Accepted)
        })
    };
    if let Some(g) = alt_group {
        let alt = ProbeDef {
            id: ID_ALT.into(),
            question: format!(
                "Does a full TLS 1.3 handshake complete with {} (accepted when offered alone)?",
                group_info(g).name
            ),
            kind: Kind::Handshake(HandshakeSpec {
                tls12: false,
                groups: vec![g],
                sigs: SigOffer::Classical,
                alpn: s.alpn.clone(),
            }),
        };
        let (rec, o) = run_probe(alt, ep, s, limiter).await;
        if matches!(rec.observation, Observation::HandshakeCompleted { version: Version(TLS13), .. }) {
            tls13_works = true;
        }
        out.alt = o.recorded;
        out.probes.push(rec);
    }

    // Run the HRR probe when X25519MLKEM768 was accepted, and also when its
    // (large) ClientHello failed at the transport level: the HRR probe's
    // small ClientHello then tells "no PQ support" apart from "large
    // ClientHellos do not get through".
    let x25519mlkem_ok = out.probe(&group_probe_id(group::X25519_MLKEM768)).is_some_and(|p| {
        p.result == ProbeResult::Accepted
            || (p.result == ProbeResult::Inconclusive && p.observation.is_transport_failure())
    });

    let hrr_def = ProbeDef {
        id: ID_HRR.into(),
        question: "Does the server ask a client that advertises X25519MLKEM768 but sends only an X25519 key share to retry with X25519MLKEM768?".into(),
        kind: Kind::Raw {
            spec: raw13(&ep.sni, &s.alpn, &[group::X25519_MLKEM768, group::X25519, group::SECP256R1], &[group::X25519]),
            check: RawCheck::Tls13,
        },
    };
    let rsa_def = ProbeDef {
        id: ID_RSA_KEX.into(),
        question: "Does the server accept static RSA key exchange (TLS 1.2, no forward secrecy)?".into(),
        kind: Kind::Raw { spec: raw12(&ep.sni, &s.alpn, tls12_rsa_kex_suites()), check: RawCheck::Tls12Rsa },
    };
    // The ML-DSA probe offers the browser-like groups, plus any PQ group the
    // server accepted on its own, so that it also completes against servers
    // that refuse the browser-like offer (ML-DSA-only certificates, ML-KEM-only
    // group lists). Its groups differ from tls-modern only when tls-modern
    // did not complete.
    let mut handshake_groups = MODERN_GROUPS.to_vec();
    if !modern_completed {
        handshake_groups.extend(pq_groups.iter().copied().filter(|g| {
            !MODERN_GROUPS.contains(g)
                && rustls_group(*g).is_some()
                && out.probe(&group_probe_id(*g)).map(|p| p.result) == Some(ProbeResult::Accepted)
        }));
    }
    let mldsa_groups = handshake_groups.clone();
    let mldsa_def = ProbeDef {
        id: ID_MLDSA.into(),
        question: "Can the server authenticate with ML-DSA when the client offers only ML-DSA signature schemes?"
            .into(),
        kind: Kind::Handshake(HandshakeSpec {
            tls12: false,
            groups: handshake_groups,
            sigs: SigOffer::MlDsaOnly,
            alpn: s.alpn.clone(),
        }),
    };

    let mut stage3 = Vec::new();
    let mut skipped = Vec::new();
    if x25519mlkem_ok {
        stage3.push(hrr_def);
    } else {
        skipped.push((hrr_def, "X25519MLKEM768 was not accepted on its own"));
    }
    if out.probe(ID_TLS12).map(|p| p.result) == Some(ProbeResult::Rejected) {
        skipped.push((rsa_def, "TLS 1.2 is not accepted"));
    } else {
        stage3.push(rsa_def);
    }
    if tls13_works {
        stage3.push(mldsa_def);
    } else {
        skipped.push((mldsa_def, "TLS 1.3 was not accepted"));
    }
    for (rec, o) in run_all(stage3, ep, s, limiter).await {
        if rec.id == ID_MLDSA {
            out.mldsa = o.recorded;
        }
        out.probes.push(rec);
    }
    qualify_mldsa_rejection(&mut out, &mldsa_groups);
    for (d, why) in skipped {
        out.probes.push(ProbeRecord::skipped(&d.id, &d.question, why));
    }
    out
}

/// Groups the server demonstrably accepts, from completed handshakes and
/// accepted raw probes.
pub fn accepted_groups(scan: &TlsScan) -> Vec<u16> {
    scan.probes
        .iter()
        .filter(|p| p.result == ProbeResult::Accepted && !p.id.ends_with("tls12") && p.id != ID_RSA_KEX)
        .filter_map(|p| match &p.observation {
            Observation::HandshakeCompleted { group: Some(g), .. }
            | Observation::ServerHello { group: Some(g), .. }
            | Observation::HelloRetryRequest { group: g, .. } => Some(g.0),
            _ => None,
        })
        .collect()
}

/// A rejected ML-DSA-only handshake means "no ML-DSA certificate" only if
/// the probe offered a group the server is known to accept. A malformed
/// abort additionally needs a completed classical-signature handshake for
/// comparison. Otherwise the result is downgraded to inconclusive.
fn qualify_mldsa_rejection(out: &mut TlsScan, offered: &[u16]) {
    let accepted = accepted_groups(out);
    let groups_ok = offered.iter().any(|g| accepted.contains(g));
    let classical_sig_handshake = out.probes.iter().any(|p| {
        (p.id == ID_MODERN || p.id == ID_ALT) && matches!(p.observation, Observation::HandshakeCompleted { .. })
    });
    let Some(rec) = out.probes.iter_mut().find(|p| p.id == ID_MLDSA) else { return };
    if rec.result != ProbeResult::Rejected {
        return;
    }
    let aborted = matches!(rec.observation, Observation::ProtocolError { .. });
    if !groups_ok {
        rec.result = ProbeResult::Inconclusive;
        rec.note = Some(
            "none of the offered groups is known to be accepted by the server, so the rejection is not attributed to the signature schemes"
                .into(),
        );
    } else if aborted && !classical_sig_handshake {
        rec.result = ProbeResult::Inconclusive;
        rec.note = Some(
            "server aborted with a malformed response and no classical-signature handshake completed for comparison"
                .into(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::wire::ServerHello;

    fn hello(version: Option<u16>, group: Option<u16>, len: Option<usize>, hrr: bool) -> ServerFlight {
        ServerFlight {
            first: ServerFirst::Hello(ServerHello {
                legacy_version: TLS12,
                random: if hrr { crate::tls::wire::HRR_RANDOM } else { [0; 32] },
                cipher_suite: 0x1301,
                selected_version: version,
                is_hrr: hrr,
                key_share_group: group,
                key_share_len: len,
                extensions: vec![],
            }),
            certificates: vec![],
            bytes_read: 0,
        }
    }

    fn alert(d: u8) -> ServerFlight {
        ServerFlight { first: ServerFirst::Alert { level: 2, description: d }, certificates: vec![], bytes_read: 0 }
    }

    const H: u16 = group::X25519_MLKEM768;

    #[test]
    fn tls13_accept_requires_correct_share_length() {
        let (r, _, _) = classify_tls13(&hello(Some(TLS13), Some(H), Some(1120), false), &[H], &[H]);
        assert_eq!(r, ProbeResult::Accepted);
        let (r, _, note) = classify_tls13(&hello(Some(TLS13), Some(H), Some(32), false), &[H], &[H]);
        assert_eq!(r, ProbeResult::Inconclusive);
        assert!(note.unwrap().contains("expected 1120"));
    }

    #[test]
    fn tls13_alerts() {
        assert_eq!(classify_tls13(&alert(40), &[H], &[H]).0, ProbeResult::Rejected);
        assert_eq!(classify_tls13(&alert(71), &[H], &[H]).0, ProbeResult::Rejected);
        assert_eq!(classify_tls13(&alert(70), &[H], &[H]).0, ProbeResult::Rejected);
        // internal_error / decode_error are not attributable to the group.
        assert_eq!(classify_tls13(&alert(80), &[H], &[H]).0, ProbeResult::Inconclusive);
        assert_eq!(classify_tls13(&alert(50), &[H], &[H]).0, ProbeResult::Inconclusive);
    }

    #[test]
    fn tls13_hrr_and_violations() {
        // HRR for an advertised group without share: accepted.
        let (r, _, _) = classify_tls13(&hello(Some(TLS13), Some(H), None, true), &[H, group::X25519], &[group::X25519]);
        assert_eq!(r, ProbeResult::Accepted);
        // HRR for a group we already sent a share for: protocol violation.
        let (r, _, _) = classify_tls13(&hello(Some(TLS13), Some(H), None, true), &[H], &[H]);
        assert_eq!(r, ProbeResult::Inconclusive);
        // ServerHello with a group that was never offered.
        let (r, _, _) = classify_tls13(&hello(Some(TLS13), Some(group::X25519), Some(32), false), &[H], &[H]);
        assert_eq!(r, ProbeResult::Inconclusive);
        // TLS 1.2 answer to a TLS 1.3-only offer: no TLS 1.3.
        let (r, _, note) = classify_tls13(&hello(None, None, None, false), &[H], &[H]);
        assert_eq!(r, ProbeResult::Rejected);
        assert!(note.unwrap().contains("TLS 1.3 is not available"));
    }

    #[test]
    fn tls12_classification() {
        let mut f = hello(None, None, None, false);
        if let ServerFirst::Hello(h) = &mut f.first {
            h.cipher_suite = 0x009c;
        }
        let (r, _, note) = classify_tls12(&f, true);
        assert_eq!(r, ProbeResult::Accepted);
        assert!(note.unwrap().contains("no forward secrecy"));
        assert_eq!(classify_tls12(&alert(70), false).0, ProbeResult::Rejected);
        assert_eq!(classify_tls12(&alert(10), false).0, ProbeResult::Inconclusive);
    }

    fn mldsa_scan(mldsa: Observation, others: Vec<(&str, ProbeResult, Observation)>) -> TlsScan {
        let mut probes: Vec<ProbeRecord> = others
            .into_iter()
            .map(|(id, result, observation)| ProbeRecord {
                id: id.into(),
                question: String::new(),
                offer: Offer::default(),
                result,
                observation,
                note: None,
                attempts: 1,
                duration_ms: 0,
            })
            .collect();
        probes.push(ProbeRecord {
            id: ID_MLDSA.into(),
            question: String::new(),
            offer: Offer::default(),
            result: ProbeResult::Rejected,
            observation: mldsa,
            note: None,
            attempts: 1,
            duration_ms: 0,
        });
        TlsScan { probes, ..Default::default() }
    }

    fn sh(g: u16) -> Observation {
        Observation::ServerHello {
            version: Version(TLS13),
            cipher_suite: Suite(0x1301),
            group: Some(Group(g)),
            key_share_bytes: None,
            downgrade_sentinel: None,
        }
    }

    #[test]
    fn mldsa_rejection_needs_a_known_group_and_a_baseline() {
        let alert = Observation::Alert { level: "fatal".into(), description: "handshake_failure".into(), code: 40 };
        let abort = Observation::ProtocolError { detail: "got ApplicationData when expecting Handshake".into() };
        let result = |s: &TlsScan| s.probe(ID_MLDSA).unwrap().result;

        // Offered groups include one the server accepted: a real "no ML-DSA".
        let mut s = mldsa_scan(alert.clone(), vec![(ID_CLASSICAL, ProbeResult::Accepted, sh(group::X25519))]);
        qualify_mldsa_rejection(&mut s, MODERN_GROUPS);
        assert_eq!(result(&s), ProbeResult::Rejected);

        // No offered group is known to work (e.g. SecP384r1MLKEM1024-only).
        let mut s = mldsa_scan(
            alert,
            vec![("tls13-group-secp384r1mlkem1024", ProbeResult::Accepted, sh(group::SECP384R1_MLKEM1024))],
        );
        qualify_mldsa_rejection(&mut s, MODERN_GROUPS);
        assert_eq!(result(&s), ProbeResult::Inconclusive);

        // Malformed abort without a completed classical-signature handshake.
        let mut s = mldsa_scan(abort, vec![(ID_CLASSICAL, ProbeResult::Accepted, sh(group::X25519))]);
        qualify_mldsa_rejection(&mut s, MODERN_GROUPS);
        assert_eq!(result(&s), ProbeResult::Inconclusive);
    }

    #[test]
    fn mldsa_classification() {
        let done = |s: u16| Observation::HandshakeCompleted {
            version: Version(TLS13),
            cipher_suite: Suite(0x1301),
            group: Some(Group(H)),
            signature_scheme: Some(SigScheme(s)),
            alpn: None,
        };
        assert_eq!(classify_handshake(&done(0x0905), true).0, ProbeResult::Accepted);
        assert_eq!(classify_handshake(&done(0x0403), true).0, ProbeResult::Rejected);
        assert_eq!(classify_handshake(&done(0x0403), false).0, ProbeResult::Accepted);
        let to = Observation::Timeout { stage: "tls_handshake".into() };
        assert_eq!(classify_handshake(&to, true).0, ProbeResult::Inconclusive);
        let reset = Observation::ConnectionReset { detail: "connection reset".into() };
        assert_eq!(classify_handshake(&reset, true).0, ProbeResult::Inconclusive);
        let abort = Observation::ProtocolError { detail: "got ApplicationData when expecting Handshake".into() };
        assert_eq!(classify_handshake(&abort, true).0, ProbeResult::Rejected);
        assert_eq!(classify_handshake(&abort, false).0, ProbeResult::Inconclusive);
    }
}
