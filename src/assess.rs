//! Turn probe evidence into an assessment and findings.
//!
//! Rules that keep conclusions honest:
//! * Key exchange and authentication are assessed separately.
//! * "Not supported" requires an explicit server answer (alert or a valid
//!   choice of something else) *and* evidence that the same ClientHello
//!   template works against this server. Otherwise the answer is "unknown".
//! * Transport failures (timeouts, resets, silent closes) never count as a
//!   negative answer.
//! * Statements describe the tested scenarios, not the service in general.

use serde::Serialize;

use crate::guidance::{self, Reference};
use crate::model::{EvidenceStrength, Group, Observation, ProbeRecord, ProbeResult, SigScheme, Tri};
use crate::ssh::{self, SshAlgKind, SshScan};
use crate::tls::cert::{CertInfo, analyze_chain};
use crate::tls::codepoints::{AuthKind, GroupKind, group, group_info, sig_scheme_kind};
use crate::tls::handshake::TrustCheck;
use crate::tls::probe::{
    ID_ALT, ID_CLASSICAL, ID_HRR, ID_MLDSA, ID_MODERN, ID_RSA_KEX, ID_TLS12, MODERN_GROUPS, Profile, TlsScan,
    accepted_groups, group_probe_id, pq_groups_for,
};
use crate::tls::wire::TLS13;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KxStatus {
    /// PQ negotiated for a modern client; classical-only offers rejected.
    PqRequired,
    /// PQ negotiated for a modern client; classical still accepted.
    PqWithClassicalFallback,
    /// PQ negotiated for a modern client; classical acceptance not determined.
    PqNegotiated,
    /// PQ accepted when offered alone, but a modern client gets classical.
    PqSupportedNotPreferred,
    /// PQ accepted when offered alone; modern-client outcome not determined.
    PqSupported,
    /// Classical negotiated and every tested PQ option explicitly rejected.
    ClassicalOnly,
    /// Classical negotiated; PQ support could not be determined.
    ClassicalNegotiated,
    Inconclusive,
    NotAssessed,
}

impl KxStatus {
    pub fn label(self) -> &'static str {
        match self {
            KxStatus::PqRequired => "PQ REQUIRED",
            KxStatus::PqWithClassicalFallback => "PQ + CLASSICAL FALLBACK",
            KxStatus::PqNegotiated => "PQ NEGOTIATED",
            KxStatus::PqSupportedNotPreferred => "PQ SUPPORTED, NOT PREFERRED",
            KxStatus::PqSupported => "PQ SUPPORTED",
            KxStatus::ClassicalOnly => "CLASSICAL ONLY",
            KxStatus::ClassicalNegotiated => "CLASSICAL NEGOTIATED",
            KxStatus::Inconclusive => "INCONCLUSIVE",
            KxStatus::NotAssessed => "NOT ASSESSED",
        }
    }

    pub fn has_pq(self) -> bool {
        matches!(
            self,
            KxStatus::PqRequired
                | KxStatus::PqWithClassicalFallback
                | KxStatus::PqNegotiated
                | KxStatus::PqSupportedNotPreferred
                | KxStatus::PqSupported
        )
    }
}

/// Map the three key facts to a status.
///
/// * `a`: some tested PQ option is supported
/// * `b`: a modern client (offering PQ and classical) negotiates PQ
/// * `c`: a classical-only key exchange is still accepted
pub fn kx_status(a: Tri, b: Tri, c: Tri) -> KxStatus {
    use Tri::*;
    match (a, b, c) {
        (_, Yes, No) => KxStatus::PqRequired,
        (_, Yes, Yes) => KxStatus::PqWithClassicalFallback,
        (_, Yes, Unknown) => KxStatus::PqNegotiated,
        (Yes, No, _) => KxStatus::PqSupportedNotPreferred,
        (No, No, _) => KxStatus::ClassicalOnly,
        (Unknown, No, _) => KxStatus::ClassicalNegotiated,
        // PQ accepted, classical explicitly refused: PQ is required even if
        // the browser-like offer did not complete (e.g. MLKEM1024-only).
        (Yes, Unknown, No) => KxStatus::PqRequired,
        (Yes, Unknown, _) => KxStatus::PqSupported,
        (No, Unknown, Yes) => KxStatus::ClassicalOnly,
        (No, Unknown, _) | (Unknown, Unknown, _) => KxStatus::Inconclusive,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AlgSupport {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub kind: String,
    pub supported: Tri,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strength: Option<EvidenceStrength>,
    pub evidence: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Negotiated {
    pub algorithm: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub evidence: String,
    pub strength: EvidenceStrength,
    /// For SSH: the client whose negotiation was derived.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClassicalPath {
    pub path: String,
    pub accepted: Tri,
    pub evidence: Vec<String>,
    pub detail: String,
}

/// What happens to a browser-like client (X25519MLKEM768 + classical groups,
/// classical signature schemes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModernClient {
    /// Negotiates PQ/hybrid key exchange.
    Pq,
    /// Negotiates classical key exchange.
    Classical,
    /// Refused: none of its groups is accepted, though other groups are.
    RefusedKeyExchange,
    /// Refused: the server only completes handshakes when ML-DSA signature
    /// schemes are offered.
    RefusedAuthentication,
    /// Refused for a reason KEMtrail could not attribute.
    Refused,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct KxAssessment {
    pub status: KxStatus,
    pub summary: String,
    pub pq_supported: Tri,
    pub modern_client: ModernClient,
    pub modern_client_negotiates_pq: Tri,
    pub classical_accepted: Tri,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated: Option<Negotiated>,
    pub pq_options: Vec<AlgSupport>,
    pub classical_paths: Vec<ClassicalPath>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub derived_negotiation: Vec<Negotiated>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub caveats: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    Classical,
    Pq,
    Mixed,
    Unknown,
    NotAssessed,
}

impl AuthStatus {
    pub fn label(self) -> &'static str {
        match self {
            AuthStatus::Classical => "CLASSICAL",
            AuthStatus::Pq => "PQ",
            AuthStatus::Mixed => "MIXED",
            AuthStatus::Unknown => "UNKNOWN",
            AuthStatus::NotAssessed => "NOT ASSESSED",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthAssessment {
    pub status: AuthStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaf_key: Option<String>,
    /// TLS CertificateVerify / ServerKeyExchange scheme, or SSH host key type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handshake_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handshake_signature_check: Option<String>,
    pub pq_auth_available: Tri,
    /// Whether clients offering only classical signature schemes can complete
    /// a handshake.
    pub classical_auth_available: Tri,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustCheck>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<CertInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub host_key_algorithms: Vec<String>,
    pub evidence: Vec<String>,
}

impl AuthAssessment {
    fn not_assessed(reason: &str) -> Self {
        AuthAssessment {
            status: AuthStatus::NotAssessed,
            summary: reason.into(),
            leaf_key: None,
            handshake_signature: None,
            handshake_signature_check: None,
            pq_auth_available: Tri::Unknown,
            classical_auth_available: Tri::Unknown,
            trust: None,
            chain: Vec::new(),
            host_key_algorithms: Vec::new(),
            evidence: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Info,
    Low,
    Medium,
    High,
}

impl Priority {
    pub fn label(self) -> &'static str {
        match self {
            Priority::High => "HIGH",
            Priority::Medium => "MEDIUM",
            Priority::Low => "LOW",
            Priority::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    KeyExchange,
    Authentication,
    Protocol,
    Scan,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub priority: Priority,
    pub area: Area,
    pub title: String,
    /// What was observed on this target, with probe references.
    pub detail: String,
    pub evidence: Vec<String>,
    pub recommendation: String,
    pub references: Vec<Reference>,
}

fn finding(id: &str, detail: String, evidence: Vec<String>) -> Finding {
    let c = guidance::lookup(id).unwrap_or_else(|| panic!("finding {id} missing from catalog"));
    Finding {
        id: id.into(),
        priority: c.priority,
        area: c.area,
        title: c.title.into(),
        detail,
        evidence,
        recommendation: c.recommendation.into(),
        references: c.references.to_vec(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetState {
    /// Probes ran; see the assessment.
    Assessed,
    /// DNS resolution failed.
    ResolutionFailed,
    /// TCP connection failed.
    Unreachable,
    /// The service did not speak the expected protocol.
    ProtocolMismatch,
    /// STARTTLS negotiation failed.
    StartTlsFailed,
}

pub struct Assessment {
    pub state: TargetState,
    pub key_exchange: KxAssessment,
    pub authentication: AuthAssessment,
    pub findings: Vec<Finding>,
}

/// Assessment for a target that could not be probed at all.
pub fn not_assessed(state: TargetState, finding_id: &str, why: String) -> Assessment {
    Assessment {
        state,
        key_exchange: kx_not_assessed(&why),
        authentication: AuthAssessment::not_assessed(&why),
        findings: vec![finding(finding_id, why, vec![])],
    }
}

fn tri_of(p: Option<&ProbeRecord>) -> Tri {
    match p.map(|p| p.result) {
        Some(ProbeResult::Accepted) => Tri::Yes,
        Some(ProbeResult::Rejected) => Tri::No,
        _ => Tri::Unknown,
    }
}

fn kx_not_assessed(summary: &str) -> KxAssessment {
    KxAssessment {
        status: KxStatus::NotAssessed,
        summary: summary.into(),
        pq_supported: Tri::Unknown,
        modern_client: ModernClient::Unknown,
        modern_client_negotiates_pq: Tri::Unknown,
        classical_accepted: Tri::Unknown,
        negotiated: None,
        pq_options: Vec::new(),
        classical_paths: Vec::new(),
        derived_negotiation: Vec::new(),
        caveats: Vec::new(),
    }
}

fn kind_str(k: GroupKind) -> String {
    serde_json::to_value(k).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// Check for a target-level failure that prevents any assessment.
fn tls_target_state(scan: &TlsScan) -> Option<(TargetState, String)> {
    let ran: Vec<&ProbeRecord> = scan.probes.iter().filter(|p| p.result != ProbeResult::Skipped).collect();
    let modern = scan.probe(ID_MODERN)?;
    match &modern.observation {
        Observation::ConnectFailed { error } if ran.len() == 1 => {
            return Some((TargetState::Unreachable, format!("TCP connection failed: {error}")));
        }
        Observation::Timeout { stage } if stage == "tcp_connect" && ran.len() == 1 => {
            return Some((TargetState::Unreachable, "TCP connection timed out".into()));
        }
        Observation::StartTlsFailed { detail } if ran.len() == 1 => {
            return Some((TargetState::StartTlsFailed, format!("STARTTLS failed: {detail}")));
        }
        _ => {}
    }
    let any_tls = ran.iter().any(|p| matches!(p.result, ProbeResult::Accepted | ProbeResult::Rejected));
    if !any_tls && let Some(p) = ran.iter().find(|p| matches!(p.observation, Observation::NotTls { .. })) {
        return Some((
            TargetState::ProtocolMismatch,
            format!("service did not answer with TLS ({})", p.observation.short()),
        ));
    }
    None
}

pub fn assess_tls(scan: &TlsScan, profile: Profile) -> Assessment {
    if let Some((state, why)) = tls_target_state(scan) {
        let id = match state {
            TargetState::Unreachable => "KT-TARGET-UNREACHABLE",
            TargetState::StartTlsFailed => "KT-TARGET-STARTTLS-FAILED",
            _ => "KT-TARGET-NOT-TLS",
        };
        return Assessment {
            state,
            key_exchange: kx_not_assessed(&why),
            authentication: AuthAssessment::not_assessed(&why),
            findings: vec![finding(id, why, vec![ID_MODERN.into()])],
        };
    }

    let p = |id: &str| scan.probe(id);
    let modern = p(ID_MODERN);
    let modern_done = match modern.map(|m| &m.observation) {
        Some(Observation::HandshakeCompleted { version, group, .. }) => Some((*version, *group)),
        _ => None,
    };
    let alt = p(ID_ALT);
    let alt_done = match alt.map(|m| &m.observation) {
        Some(Observation::HandshakeCompleted { version, group: Some(g), .. }) if version.0 == TLS13 => Some(g.0),
        _ => None,
    };
    let pq_groups = pq_groups_for(profile);
    let raw13_ids: Vec<String> = std::iter::once(ID_CLASSICAL.to_string())
        .chain(pq_groups.iter().map(|g| group_probe_id(*g)))
        .chain(std::iter::once(ID_HRR.to_string()))
        .collect();
    let raw13_valid = raw13_ids.iter().any(|id| tri_of(p(id)) == Tri::Yes);
    let mut caveats = Vec::new();

    // TLS 1.3 availability.
    let raw_says_no13 = raw13_ids.iter().filter_map(|id| p(id)).any(|r| {
        r.result == ProbeResult::Rejected
            && match &r.observation {
                Observation::ServerHello { version, .. } => version.0 != TLS13,
                Observation::Alert { code, .. } => *code == 70,
                _ => false,
            }
    });
    let tls13 = match modern_done {
        Some((v, _)) if v.0 == TLS13 => Tri::Yes,
        _ if raw13_valid || alt_done.is_some() => Tri::Yes,
        Some((v, _)) if v.0 < TLS13 => Tri::No,
        _ if raw_says_no13 => Tri::No,
        _ => Tri::Unknown,
    };

    // HRR probe: did the server ask to retry with X25519MLKEM768?
    let hrr = p(ID_HRR);
    let hrr_group = match hrr.map(|h| (&h.observation, h.result)) {
        Some((Observation::HelloRetryRequest { group, .. }, ProbeResult::Accepted)) => Some(group.0),
        _ => None,
    };

    // Per-group support.
    let mut pq_options = Vec::new();
    let mut tested: Vec<u16> = pq_groups.clone();
    if let Some((_, Some(g))) = modern_done
        && group_info(g.0).kind.is_pq()
        && !tested.contains(&g.0)
    {
        tested.insert(0, g.0);
    }
    for g in tested {
        let info = group_info(g);
        let pid = group_probe_id(g);
        let probe = p(&pid);
        let mut evidence = Vec::new();
        let (supported, strength, detail) = if modern_done.and_then(|(_, mg)| mg) == Some(Group(g)) {
            evidence.push(ID_MODERN.to_string());
            if probe.is_some() {
                evidence.push(pid.clone());
            }
            (Tri::Yes, Some(EvidenceStrength::CompletedHandshake), "negotiated in a completed handshake".to_string())
        } else if alt_done == Some(g) {
            evidence.push(ID_ALT.to_string());
            if probe.is_some() {
                evidence.push(pid.clone());
            }
            (
                Tri::Yes,
                Some(EvidenceStrength::CompletedHandshake),
                "full handshake completed when offered alone".to_string(),
            )
        } else {
            match probe.map(|r| r.result) {
                Some(ProbeResult::Accepted) => {
                    evidence.push(pid.clone());
                    let r = probe.unwrap();
                    let st = if matches!(r.observation, Observation::HelloRetryRequest { .. }) {
                        EvidenceStrength::HelloRetryRequest
                    } else {
                        EvidenceStrength::ServerKeyShare
                    };
                    (Tri::Yes, Some(st), format!("server selected it when offered alone ({})", r.observation.short()))
                }
                _ if hrr_group == Some(g) => {
                    evidence.push(ID_HRR.to_string());
                    if probe.is_some() {
                        evidence.push(pid.clone());
                    }
                    (
                        Tri::Yes,
                        Some(EvidenceStrength::HelloRetryRequest),
                        "server requested a retry with it (HelloRetryRequest)".to_string(),
                    )
                }
                Some(ProbeResult::Rejected) => {
                    evidence.push(pid.clone());
                    let r = probe.unwrap();
                    if tls13 == Tri::No {
                        (Tri::No, None, "TLS 1.3 is not available on this endpoint".to_string())
                    } else if raw13_valid {
                        (Tri::No, None, format!("explicitly rejected ({})", r.observation.short()))
                    } else {
                        (
                            Tri::Unknown,
                            None,
                            format!(
                                "rejected ({}), but no KEMtrail TLS 1.3 ClientHello succeeded on this endpoint, so the rejection may not be about the group",
                                r.observation.short()
                            ),
                        )
                    }
                }
                Some(ProbeResult::Inconclusive) => {
                    evidence.push(pid.clone());
                    let r = probe.unwrap();
                    let mut d = format!("no reliable answer: {}", r.observation.short());
                    if let Some(n) = &r.note {
                        d.push_str(&format!(" ({n})"));
                    }
                    (Tri::Unknown, None, d)
                }
                _ if tls13 == Tri::No => (Tri::No, None, "TLS 1.3 is not available on this endpoint".to_string()),
                _ => (Tri::Unknown, None, "not tested".to_string()),
            }
        };
        pq_options.push(AlgSupport {
            name: info.name.to_string(),
            code: Some(format!("0x{g:04x}")),
            kind: kind_str(info.kind),
            supported,
            strength,
            evidence,
            detail,
        });
    }
    let considered: Vec<&AlgSupport> = pq_options.iter().filter(|o| o.detail != "not tested").collect();
    let a = if pq_options.iter().any(|o| o.supported == Tri::Yes) {
        Tri::Yes
    } else if !considered.is_empty() && considered.iter().all(|o| o.supported == Tri::No) {
        Tri::No
    } else {
        Tri::Unknown
    };

    // What happens to a browser-like client, and why if it is refused.
    let mldsa_done = match p(ID_MLDSA).map(|m| (&m.observation, m.result)) {
        Some((Observation::HandshakeCompleted { version, group: Some(g), .. }, ProbeResult::Accepted)) => {
            Some((*version, *g))
        }
        _ => None,
    };
    let accepted = accepted_groups(scan);
    let modern_groups_accepted = accepted.iter().any(|g| MODERN_GROUPS.contains(g));
    let classical_sig_handshake = modern_done.is_some() || alt_done.is_some();
    let modern_groups_refused = tri_of(p(&group_probe_id(group::X25519_MLKEM768))) == Tri::No
        && match p(ID_CLASSICAL) {
            Some(r) if r.result == ProbeResult::Rejected => true,
            // Accepted, but only with a group the browser-like offer lacks.
            Some(r) if r.result == ProbeResult::Accepted => !modern_groups_accepted,
            _ => false,
        };
    let modern_client = match modern_done {
        Some((_, Some(g))) if group_info(g.0).kind.is_pq() => ModernClient::Pq,
        Some((_, Some(_))) => ModernClient::Classical,
        Some((_, None)) => ModernClient::Unknown,
        None if tri_of(modern) != Tri::No => ModernClient::Unknown,
        None if !modern_groups_accepted && modern_groups_refused && !accepted.is_empty() => {
            ModernClient::RefusedKeyExchange
        }
        None if mldsa_done.is_some() && !classical_sig_handshake => ModernClient::RefusedAuthentication,
        None => ModernClient::Refused,
    };

    // What the modern client negotiated. If it is refused only because the
    // server requires ML-DSA, report the key exchange of the ML-DSA handshake,
    // which offered the same groups first.
    let mut negotiated = modern_done.and_then(|(v, g)| {
        g.map(|g| Negotiated {
            algorithm: g.to_string(),
            kind: kind_str(group_info(g.0).kind),
            version: Some(v.name()),
            evidence: ID_MODERN.into(),
            strength: EvidenceStrength::CompletedHandshake,
            client: None,
        })
    });
    if modern_client == ModernClient::RefusedAuthentication
        && let Some((v, g)) = mldsa_done
        && MODERN_GROUPS.contains(&g.0)
    {
        negotiated = Some(Negotiated {
            algorithm: g.to_string(),
            kind: kind_str(group_info(g.0).kind),
            version: Some(v.name()),
            evidence: ID_MLDSA.into(),
            strength: EvidenceStrength::CompletedHandshake,
            client: Some("a client offering the same groups with ML-DSA signature schemes".into()),
        });
    }
    let b = match (&negotiated, tls13) {
        (Some(n), _) if group_info(parse_code(&n.algorithm)).kind.is_pq() => Tri::Yes,
        (Some(_), _) => Tri::No,
        (None, Tri::No) => Tri::No,
        _ => Tri::Unknown,
    };
    match modern_client {
        ModernClient::RefusedAuthentication => caveats.push(
            "Browser-like clients are refused because the server only completes handshakes when ML-DSA signature schemes are offered. The key exchange shown comes from a handshake offering the same groups with ML-DSA."
                .into(),
        ),
        ModernClient::Refused => caveats.push(format!(
            "The browser-like handshake was refused ({}), and the cause could not be attributed to key exchange or signature schemes.",
            modern.map(|m| m.observation.short()).unwrap_or_default()
        )),
        _ => {}
    }
    if negotiated.is_none()
        && modern_client != ModernClient::Refused
        && let Some(m) = modern
    {
        caveats.push(format!(
            "The modern-client handshake did not complete ({}); the negotiated key exchange is unknown.",
            m.observation.short()
        ));
    }

    // Classical paths.
    let classical_probe = p(ID_CLASSICAL);
    let modern_classical = modern_done.and_then(|(_, g)| g).is_some_and(|g| !group_info(g.0).kind.is_pq());
    let classical13 = if modern_classical && modern_done.is_some_and(|(v, _)| v.0 == TLS13) {
        Tri::Yes
    } else {
        match tri_of(classical_probe) {
            Tri::No if raw13_valid || tls13 == Tri::No => Tri::No,
            Tri::No => {
                caveats.push(
                    "The classical-only TLS 1.3 offer was rejected, but no KEMtrail TLS 1.3 ClientHello succeeded, so the rejection is not attributed to key exchange.".into(),
                );
                Tri::Unknown
            }
            t => t,
        }
    };
    let tls12_probe = p(ID_TLS12);
    let tls12 = if modern_done.is_some_and(|(v, _)| v.0 < TLS13) { Tri::Yes } else { tri_of(tls12_probe) };
    let rsa_probe = p(ID_RSA_KEX);
    let rsa_kex = match rsa_probe.map(|r| r.result) {
        Some(ProbeResult::Skipped) if tls12 == Tri::No => Tri::No,
        _ => tri_of(rsa_probe),
    };
    let c = match (classical13, tls12) {
        (Tri::Yes, _) | (_, Tri::Yes) => Tri::Yes,
        (Tri::No, Tri::No) => Tri::No,
        _ => Tri::Unknown,
    };
    let mut classical_paths = vec![
        ClassicalPath {
            path: "TLS 1.3 with classical (EC)DH groups only".into(),
            accepted: classical13,
            evidence: if modern_classical {
                vec![ID_MODERN.into(), ID_CLASSICAL.into()]
            } else {
                vec![ID_CLASSICAL.into()]
            },
            detail: classical_probe.map(|r| r.observation.short()).unwrap_or_default(),
        },
        ClassicalPath {
            path: "TLS 1.2 or earlier (classical key exchange only)".into(),
            accepted: tls12,
            evidence: vec![ID_TLS12.into()],
            detail: tls12_probe.map(|r| r.note.clone().unwrap_or_else(|| r.observation.short())).unwrap_or_default(),
        },
    ];
    if rsa_probe.is_some() {
        classical_paths.push(ClassicalPath {
            path: "TLS 1.2 static RSA key exchange (no forward secrecy)".into(),
            accepted: rsa_kex,
            evidence: vec![ID_RSA_KEX.into()],
            detail: rsa_probe.map(|r| r.observation.short()).unwrap_or_default(),
        });
    }

    let status = kx_status(a, b, c);
    let summary = kx_summary_tls(status, &negotiated, &pq_options, tls13);

    let kx = KxAssessment {
        status,
        summary,
        pq_supported: a,
        modern_client,
        modern_client_negotiates_pq: b,
        classical_accepted: c,
        negotiated: negotiated.clone(),
        pq_options: pq_options.clone(),
        classical_paths,
        derived_negotiation: Vec::new(),
        caveats,
    };

    // --- Authentication -----------------------------------------------------
    let auth = assess_tls_auth(scan, modern_client, classical_sig_handshake);

    // --- Findings -----------------------------------------------------------
    let mut f = Vec::new();
    let neg_text = negotiated.as_ref().map(|n| format!("{} ({})", n.algorithm, n.version.clone().unwrap_or_default()));
    match status {
        KxStatus::ClassicalOnly | KxStatus::ClassicalNegotiated if tls13 == Tri::No => {
            f.push(finding(
                "KT-TLS-NO-TLS13",
                "The endpoint did not negotiate TLS 1.3. The standardized hybrid and ML-KEM groups are defined for TLS 1.3 only, so every connection uses classical key exchange.".into(),
                vec![ID_MODERN.into(), ID_CLASSICAL.into()],
            ));
        }
        KxStatus::ClassicalOnly => f.push(finding(
            "KT-TLS-KX-CLASSICAL",
            format!(
                "A client offering X25519MLKEM768 negotiated {}. Every tested PQ group was explicitly rejected.",
                neg_text.clone().unwrap_or_else(|| "a classical group".into())
            ),
            evidence_for(&pq_options, &[ID_MODERN]),
        )),
        KxStatus::ClassicalNegotiated => f.push(finding(
            "KT-TLS-KX-CLASSICAL",
            format!(
                "A client offering X25519MLKEM768 negotiated {}. Whether the server supports any PQ group could not be determined (see inconclusive probes).",
                neg_text.clone().unwrap_or_else(|| "a classical group".into())
            ),
            evidence_for(&pq_options, &[ID_MODERN]),
        )),
        KxStatus::PqSupportedNotPreferred => {
            let sup: Vec<String> =
                pq_options.iter().filter(|o| o.supported == Tri::Yes).map(|o| o.name.clone()).collect();
            f.push(finding(
                "KT-TLS-KX-PQ-NOT-PREFERRED",
                format!(
                    "The server accepts {} when it is the only option, but a client offering both PQ and classical key shares negotiated {}.",
                    sup.join(", "),
                    neg_text.clone().unwrap_or_default()
                ),
                evidence_for(&pq_options, &[ID_MODERN]),
            ));
        }
        KxStatus::PqWithClassicalFallback => f.push(finding(
            "KT-TLS-KX-CLASSICAL-FALLBACK",
            format!(
                "Modern clients negotiate {}, but classical-only clients are still accepted ({}).",
                neg_text.clone().unwrap_or_default(),
                classical_list(classical13, tls12)
            ),
            vec![ID_MODERN.into(), ID_CLASSICAL.into(), ID_TLS12.into()],
        )),
        KxStatus::PqRequired => {
            let accepted: Vec<String> =
                pq_options.iter().filter(|o| o.supported == Tri::Yes).map(|o| o.name.clone()).collect();
            let lead = match &neg_text {
                Some(n) => format!("Modern clients negotiate {n}"),
                None => format!("The server accepts {}", accepted.join(", ")),
            };
            f.push(finding(
                "KT-TLS-KX-PQ-REQUIRED",
                format!("{lead}; the classical-only TLS 1.3 offer and TLS 1.2 were both rejected."),
                evidence_for(&pq_options, &[ID_MODERN, ID_CLASSICAL, ID_TLS12]),
            ));
        }
        KxStatus::PqNegotiated => f.push(finding(
            "KT-TLS-KX-PQ-NEGOTIATED",
            format!(
                "Modern clients negotiate {}. Whether classical-only clients are still accepted could not be determined.",
                neg_text.clone().unwrap_or_default()
            ),
            vec![ID_MODERN.into(), ID_CLASSICAL.into(), ID_TLS12.into()],
        )),
        KxStatus::PqSupported => f.push(finding(
            "KT-TLS-KX-PQ-NEGOTIATED",
            format!(
                "The server accepts {} when offered alone. What a modern client negotiates could not be determined because the full handshake did not complete.",
                pq_options.iter().filter(|o| o.supported == Tri::Yes).map(|o| o.name.clone()).collect::<Vec<_>>().join(", ")
            ),
            evidence_for(&pq_options, &[ID_MODERN]),
        )),
        KxStatus::Inconclusive | KxStatus::NotAssessed => {}
    }
    // The browser-like offer was refused because of its key exchange groups.
    if modern_client == ModernClient::RefusedKeyExchange {
        let accepted: Vec<String> =
            pq_options.iter().filter(|o| o.supported == Tri::Yes).map(|o| o.name.clone()).collect();
        f.push(finding(
            "KT-TLS-KX-MODERN-CLIENT-REJECTED",
            format!(
                "A client offering X25519MLKEM768, x25519, secp256r1 and secp384r1 (like current browsers) was refused ({}). None of those groups is accepted; the server accepts {}.",
                modern.map(|m| m.observation.short()).unwrap_or_default(),
                accepted.join(", ")
            ),
            evidence_for(&pq_options, &[ID_MODERN]),
        ));
    }
    // Reported for every server that also speaks TLS 1.3, including
    // classical-only ones, so the same fact reads the same across a report.
    // Servers without TLS 1.3 get KT-TLS-NO-TLS13 instead.
    if tls12 == Tri::Yes && tls13 != Tri::No {
        let chosen = match tls12_probe.map(|r| &r.observation) {
            Some(Observation::ServerHello { cipher_suite, .. }) => format!(" and chose {cipher_suite}"),
            _ => String::new(),
        };
        f.push(finding(
            "KT-TLS12-ACCEPTED",
            format!(
                "The server accepted a TLS 1.2-only ClientHello{chosen}. TLS 1.2 has no standardized PQ key exchange, so every TLS 1.2 connection uses classical key exchange."
            ),
            vec![ID_TLS12.into()],
        ));
    }
    if rsa_kex == Tri::Yes {
        f.push(finding(
            "KT-TLS12-RSA-KEX",
            format!(
                "The server accepted static RSA key exchange ({}). Recorded sessions that used it can all be decrypted by anyone who later recovers the server's RSA private key, classically or with a quantum computer.",
                rsa_probe.map(|r| r.observation.short()).unwrap_or_default()
            ),
            vec![ID_RSA_KEX.into()],
        ));
    }
    if b == Tri::Yes {
        match hrr.map(|h| (&h.observation, h.result)) {
            Some((Observation::ServerHello { group: Some(g), .. }, ProbeResult::Accepted))
                if !group_info(g.0).kind.is_pq() =>
            {
                f.push(finding(
                    "KT-TLS-KX-NO-HRR-UPGRADE",
                    format!(
                        "A client that listed X25519MLKEM768 but sent only an X25519 key share was not asked to retry; the server proceeded with {g}."
                    ),
                    vec![ID_HRR.into()],
                ));
            }
            _ => {}
        }
    }
    if let Some(o) = pq_options.iter().find(|o| o.code.as_deref() == Some("0x6399") && o.supported == Tri::Yes) {
        f.push(finding(
            "KT-TLS-KX-OBSOLETE-KYBER",
            format!("The server still accepts {} ({}).", o.name, o.detail),
            o.evidence.clone(),
        ));
    }
    if let Some(detail) = large_hello_suspected(scan, hrr_group) {
        f.push(finding("KT-TLS-LARGE-HELLO-FAILS", detail, large_hello_evidence(scan)));
    }

    f.extend(auth_findings_tls(&auth));

    let inconclusive: Vec<&ProbeRecord> =
        scan.probes.iter().filter(|p| p.result == ProbeResult::Inconclusive).collect();
    if !inconclusive.is_empty() || status == KxStatus::Inconclusive {
        let mut lines: Vec<String> =
            inconclusive.iter().map(|p| format!("{}: {}", p.id, p.observation.short())).collect();
        if lines.is_empty() {
            lines.push("the evidence collected was not sufficient to classify key exchange".into());
        }
        f.push(finding(
            "KT-SCAN-INCONCLUSIVE",
            format!(
                "{} probe(s) gave no reliable answer. These are not evidence for or against PQ support: {}",
                inconclusive.len(),
                lines.join("; ")
            ),
            inconclusive.iter().map(|p| p.id.clone()).collect(),
        ));
    }

    Assessment { state: TargetState::Assessed, key_exchange: kx, authentication: auth, findings: sort_findings(f) }
}

fn parse_code(name: &str) -> u16 {
    crate::tls::codepoints::parse_group(name).unwrap_or(0)
}

fn classical_list(classical13: Tri, tls12: Tri) -> String {
    let mut v = Vec::new();
    if classical13 == Tri::Yes {
        v.push("TLS 1.3 with classical groups");
    }
    if tls12 == Tri::Yes {
        v.push("TLS 1.2");
    }
    v.join(" and ")
}

fn evidence_for(opts: &[AlgSupport], extra: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
    for o in opts {
        for e in &o.evidence {
            if !v.contains(e) {
                v.push(e.clone());
            }
        }
    }
    v
}

fn sort_findings(mut f: Vec<Finding>) -> Vec<Finding> {
    f.sort_by_key(|x| std::cmp::Reverse(x.priority));
    f
}

fn kx_summary_tls(status: KxStatus, neg: &Option<Negotiated>, opts: &[AlgSupport], tls13: Tri) -> String {
    let n = neg.as_ref().map(|n| n.algorithm.clone()).unwrap_or_else(|| "unknown".into());
    let sup: Vec<&str> = opts.iter().filter(|o| o.supported == Tri::Yes).map(|o| o.name.as_str()).collect();
    match status {
        KxStatus::PqRequired if neg.is_none() => format!(
            "PQ key exchange accepted ({}); classical-only offers were rejected in the tested scenarios.",
            sup.join(", ")
        ),
        KxStatus::PqRequired => format!(
            "Hybrid/PQ key exchange ({n}) negotiated; classical-only offers were rejected in the tested scenarios."
        ),
        KxStatus::PqWithClassicalFallback => format!(
            "Hybrid/PQ key exchange ({n}) negotiated for modern clients; classical key exchange is still accepted."
        ),
        KxStatus::PqNegotiated => {
            format!("Hybrid/PQ key exchange ({n}) negotiated for modern clients; classical acceptance not determined.")
        }
        KxStatus::PqSupportedNotPreferred => {
            format!("PQ groups accepted when offered alone ({}), but modern clients negotiate {n}.", sup.join(", "))
        }
        KxStatus::PqSupported => {
            format!("PQ groups accepted when offered alone ({}); modern-client outcome not determined.", sup.join(", "))
        }
        KxStatus::ClassicalOnly if tls13 == Tri::No => {
            "TLS 1.3 not available; only classical key exchange is possible.".into()
        }
        KxStatus::ClassicalOnly => format!("Classical key exchange ({n}); all tested PQ groups were rejected."),
        KxStatus::ClassicalNegotiated => format!(
            "Classical key exchange ({n}) negotiated for modern clients; PQ group support could not be determined."
        ),
        KxStatus::Inconclusive => "Key exchange could not be classified from the evidence collected.".into(),
        KxStatus::NotAssessed => "Not assessed.".into(),
    }
}

fn large_hello_evidence(scan: &TlsScan) -> Vec<String> {
    scan.probes
        .iter()
        .filter(|p| is_large_hello(p))
        .map(|p| p.id.clone())
        .chain(std::iter::once(ID_CLASSICAL.to_string()))
        .collect()
}

fn is_large_hello(p: &ProbeRecord) -> bool {
    // rustls offers an X25519MLKEM768 share in tls-modern (and tls-mldsa).
    p.offer.client_hello_bytes.map(|n| n > 1000).unwrap_or(p.offer.engine == "rustls")
}

/// Detect "large ClientHellos fail at the transport level while small ones
/// get TLS answers": a known symptom of middleboxes or servers that cannot
/// handle a ClientHello spanning more than one TCP segment.
fn large_hello_suspected(scan: &TlsScan, hrr_group: Option<u16>) -> Option<String> {
    let ran = |p: &&ProbeRecord| p.result != ProbeResult::Skipped && p.id != ID_MLDSA;
    let large: Vec<&ProbeRecord> = scan.probes.iter().filter(ran).filter(|p| is_large_hello(p)).collect();
    let small_ok = scan
        .probes
        .iter()
        .filter(ran)
        .filter(|p| !is_large_hello(p))
        .any(|p| matches!(p.result, ProbeResult::Accepted | ProbeResult::Rejected));
    if large.is_empty() || !small_ok || !large.iter().all(|p| p.observation.is_transport_failure()) {
        return None;
    }
    let mut d = format!(
        "All {} probe(s) with large ClientHellos (PQ key shares, >1000 bytes) failed at the transport level, while smaller ClientHellos received TLS answers.",
        large.len()
    );
    if hrr_group == Some(group::X25519_MLKEM768) {
        d.push_str(" The server did ask for X25519MLKEM768 via HelloRetryRequest when the ClientHello was small, so it supports the group; something on the path appears to drop large ClientHellos.");
    } else {
        d.push_str(" This is consistent with a middlebox or server that cannot handle a ClientHello split across TCP segments, but other causes (rate limiting, filtering) are possible.");
    }
    Some(d)
}

fn assess_tls_auth(scan: &TlsScan, modern_client: ModernClient, classical_sig_handshake: bool) -> AuthAssessment {
    // Prefer handshakes with classical signature schemes (what browsers get);
    // fall back to the ML-DSA handshake for servers that only complete that.
    let mldsa_completed =
        matches!(scan.probe(ID_MLDSA).map(|p| p.result), Some(ProbeResult::Accepted)) && scan.mldsa.is_some();
    let (modern_rec, hs_id) = match (scan.modern.as_ref(), scan.alt.as_ref(), scan.mldsa.as_ref()) {
        (Some(m), _, _) if !m.chain.is_empty() => (Some(m), ID_MODERN),
        (_, Some(a), _) if !a.chain.is_empty() => (Some(a), ID_ALT),
        (_, _, Some(ml)) if mldsa_completed && !ml.chain.is_empty() => (Some(ml), ID_MLDSA),
        (m, _, _) => (m, ID_MODERN),
    };
    // Classical-signature clients are refused if the browser-like client was
    // refused for authentication reasons, or if the fallback handshake (an
    // accepted group with classical signatures) was refused while the ML-DSA
    // handshake completed.
    let alt_refused = tri_of(scan.probe(ID_ALT)) == Tri::No;
    let classical_auth = if classical_sig_handshake {
        Tri::Yes
    } else if modern_client == ModernClient::RefusedAuthentication || (mldsa_completed && alt_refused) {
        Tri::No
    } else {
        Tri::Unknown
    };
    let (chain_der, source) = match modern_rec {
        Some(r) if !r.chain.is_empty() => (r.chain.clone(), hs_id),
        _ if !scan.tls12_chain.is_empty() => (scan.tls12_chain.clone(), ID_TLS12),
        _ => (Vec::new(), ""),
    };
    let chain = analyze_chain(&chain_der);
    let sig = match scan.probe(hs_id).map(|p| &p.observation) {
        Some(Observation::HandshakeCompleted { signature_scheme, .. }) => *signature_scheme,
        _ => None,
    };
    let mldsa_probe = scan.probe(ID_MLDSA);
    let pq_auth = tri_of(mldsa_probe);
    let mut evidence: Vec<String> = Vec::new();
    if !source.is_empty() {
        evidence.push(source.into());
    }
    if mldsa_probe.is_some() && source != ID_MLDSA {
        evidence.push(ID_MLDSA.into());
    }
    let Some(leaf) = chain.first() else {
        let mut a = AuthAssessment::not_assessed(
            "No certificate was observed, so server authentication could not be assessed.",
        );
        a.status = AuthStatus::Unknown;
        a.pq_auth_available = pq_auth;
        a.classical_auth_available = classical_auth;
        a.evidence = evidence;
        return a;
    };
    let sig_kind = sig.map(|s| sig_scheme_kind(s.0));
    let leaf_kind = leaf.public_key.kind;
    let chain_sig_kinds: Vec<AuthKind> = chain.iter().map(|c| c.signature_kind).collect();
    let status = match (leaf_kind, sig_kind) {
        (AuthKind::Pq, Some(AuthKind::Pq) | None) if chain_sig_kinds.iter().all(|k| *k == AuthKind::Pq) => {
            AuthStatus::Pq
        }
        (AuthKind::Pq, _) => AuthStatus::Mixed,
        (AuthKind::Classical, _) if chain_sig_kinds.contains(&AuthKind::Pq) => AuthStatus::Mixed,
        (AuthKind::Classical, _) => AuthStatus::Classical,
        _ => AuthStatus::Unknown,
    };
    let mut trust = modern_rec.and_then(|r| r.trust.clone());
    if let Some(t) = trust.as_mut()
        && t.status != "trusted"
        && chain.len() == 1
        && leaf.self_signed
    {
        t.status = "self_signed".into();
    }
    let leaf_desc = leaf.public_key.describe();
    let sig_desc = sig.map(|s: SigScheme| s.to_string());
    let summary = match status {
        AuthStatus::Classical => format!(
            "Server authenticates with a classical {} certificate{}.",
            leaf_desc,
            sig_desc.as_ref().map(|s| format!(" (handshake signature {s})")).unwrap_or_default()
        ),
        AuthStatus::Pq if classical_auth == Tri::No => format!(
            "Server authenticates with a PQ {leaf_desc} certificate chain{}; clients that offer only classical signature schemes are refused.",
            sig_desc.as_ref().map(|s| format!(" (handshake signature {s})")).unwrap_or_default()
        ),
        AuthStatus::Pq => format!("Server authenticates with a PQ {leaf_desc} certificate chain."),
        AuthStatus::Mixed => format!("Certificate chain mixes PQ and classical algorithms (leaf {leaf_desc})."),
        _ => format!("Leaf key algorithm {leaf_desc} is not recognized by KEMtrail."),
    };
    AuthAssessment {
        status,
        summary,
        leaf_key: Some(leaf_desc),
        handshake_signature: sig_desc,
        handshake_signature_check: modern_rec.and_then(|r| r.signature_check.clone()),
        pq_auth_available: pq_auth,
        classical_auth_available: classical_auth,
        trust,
        chain,
        host_key_algorithms: Vec::new(),
        evidence,
    }
}

fn auth_findings_tls(a: &AuthAssessment) -> Vec<Finding> {
    let mut f = Vec::new();
    let trust_note = match a.trust.as_ref().map(|t| t.status.as_str()) {
        Some("trusted") | Some("name_mismatch") | Some("expired") => {
            " The chain is anchored in the public WebPKI, so PQ certificates depend on CA and browser root-program support."
        }
        Some("unknown_issuer") | Some("self_signed") => {
            " The chain does not lead to a public root (private CA or self-signed), so you control when PQ certificates can be introduced, subject to your clients' support."
        }
        _ => "",
    };
    match a.status {
        AuthStatus::Classical => {
            f.push(finding("KT-TLS-AUTH-CLASSICAL", format!("{}{}", a.summary, trust_note), a.evidence.clone()))
        }
        AuthStatus::Pq | AuthStatus::Mixed if a.classical_auth_available == Tri::No => {
            f.push(finding("KT-TLS-AUTH-PQ-ONLY", a.summary.clone(), a.evidence.clone()))
        }
        AuthStatus::Pq | AuthStatus::Mixed => f.push(finding("KT-TLS-AUTH-PQ", a.summary.clone(), a.evidence.clone())),
        _ => {}
    }
    if a.pq_auth_available == Tri::Yes && a.status == AuthStatus::Classical {
        f.push(finding(
            "KT-TLS-AUTH-MLDSA-AVAILABLE",
            "When the client offered only ML-DSA signature schemes, the server authenticated with ML-DSA; clients that do not offer ML-DSA get the classical certificate.".into(),
            vec![ID_MLDSA.into()],
        ));
    }
    f
}

// --- SSH --------------------------------------------------------------------

pub fn assess_ssh(scan: &SshScan) -> Assessment {
    let kexinit_probe = scan.probes.iter().find(|p| p.id == ssh::ID_KEXINIT);
    let Some(k) = &scan.kexinit else {
        let obs = kexinit_probe.map(|p| p.observation.clone());
        let (state, id, why) = match &obs {
            Some(Observation::ConnectFailed { error }) => {
                (TargetState::Unreachable, "KT-TARGET-UNREACHABLE", format!("TCP connection failed: {error}"))
            }
            Some(Observation::Timeout { stage }) if stage == "tcp_connect" => {
                (TargetState::Unreachable, "KT-TARGET-UNREACHABLE", "TCP connection timed out".into())
            }
            Some(o @ Observation::NotSsh { .. }) => (
                TargetState::ProtocolMismatch,
                "KT-TARGET-NOT-SSH",
                format!("service did not answer with SSH ({})", o.short()),
            ),
            Some(o) => (TargetState::Assessed, "KT-SCAN-INCONCLUSIVE", format!("no KEXINIT received: {}", o.short())),
            None => (TargetState::Assessed, "KT-SCAN-INCONCLUSIVE", "no KEXINIT received".into()),
        };
        let mut kx = kx_not_assessed(&why);
        if state == TargetState::Assessed {
            kx.status = KxStatus::Inconclusive;
        }
        return Assessment {
            state,
            key_exchange: kx,
            authentication: AuthAssessment::not_assessed(&why),
            findings: vec![finding(id, why, vec![ssh::ID_KEXINIT.into()])],
        };
    };

    let mlkem_probe = scan.probes.iter().find(|p| p.id == ssh::ID_MLKEM);
    let mlkem_confirmed = mlkem_probe.is_some_and(|p| p.result == ProbeResult::Accepted);
    let mut pq_options = Vec::new();
    let mut classical = Vec::new();
    for alg in &k.kex {
        match ssh::classify_kex(alg) {
            kind if kind.is_pq() => {
                let confirmed = alg == ssh::MLKEM768X25519 && mlkem_confirmed;
                let mut evidence = vec![ssh::ID_KEXINIT.to_string()];
                if alg == ssh::MLKEM768X25519 {
                    evidence.push(ssh::ID_MLKEM.into());
                }
                pq_options.push(AlgSupport {
                    name: alg.clone(),
                    code: None,
                    kind: if kind == SshAlgKind::PqHybrid { "hybrid_pq".into() } else { "experimental_pq".into() },
                    supported: Tri::Yes,
                    strength: Some(if confirmed {
                        EvidenceStrength::ServerKeyShare
                    } else {
                        EvidenceStrength::Advertised
                    }),
                    evidence,
                    detail: if confirmed {
                        "advertised; server returned a correctly sized key exchange reply".into()
                    } else {
                        "advertised in server KEXINIT".into()
                    },
                });
            }
            SshAlgKind::Classical => classical.push(alg.clone()),
            _ => {}
        }
    }
    let a = if pq_options.is_empty() { Tri::No } else { Tri::Yes };
    let c = if classical.is_empty() { Tri::No } else { Tri::Yes };
    let derived: Vec<Negotiated> = ssh::REFERENCE_CLIENTS
        .iter()
        .filter_map(|rc| {
            ssh::negotiate(rc.kex, &k.kex).map(|alg| Negotiated {
                algorithm: alg.into(),
                kind: if ssh::classify_kex(alg).is_pq() { "hybrid_pq".into() } else { "classical".into() },
                version: None,
                evidence: ssh::ID_KEXINIT.into(),
                strength: EvidenceStrength::Advertised,
                client: Some(rc.name.into()),
            })
        })
        .collect();
    // In SSH the client's preference decides; use the current OpenSSH client
    // as the "modern client".
    let mut modern = derived.iter().find(|d| d.client.as_deref() == Some(ssh::REFERENCE_CLIENTS[0].name)).cloned();
    if let Some(m) = modern.as_mut()
        && let Some(st) = pq_options.iter().find(|o| o.name == m.algorithm).and_then(|o| o.strength)
    {
        m.strength = st;
        if st > EvidenceStrength::Advertised {
            m.evidence = ssh::ID_MLKEM.into();
        }
    }
    let b = match &modern {
        Some(n) if n.kind == "hybrid_pq" => Tri::Yes,
        Some(_) => Tri::No,
        None if a == Tri::No => Tri::No,
        None => Tri::Unknown,
    };
    let status = kx_status(a, b, c);
    let mut caveats = vec![
        "SSH results are derived from the server's advertised algorithm list (RFC 4253 negotiation is deterministic). Only mlkem768x25519-sha256 is exercised beyond the advertisement.".to_string(),
    ];
    if let Some(p) = mlkem_probe.filter(|p| p.result == ProbeResult::Inconclusive) {
        caveats.push(format!(
            "mlkem768x25519-sha256 is advertised, but the confirmation probe was inconclusive: {}",
            p.observation.short()
        ));
    }
    let n = modern.as_ref().map(|m| m.algorithm.clone()).unwrap_or_else(|| "none".into());
    let summary = match status {
        KxStatus::PqRequired => format!("Only hybrid PQ key exchange is offered ({}).", names(&pq_options)),
        KxStatus::PqWithClassicalFallback => format!(
            "Hybrid PQ key exchange offered ({}); current OpenSSH clients negotiate {n}. Classical key exchange is still offered.",
            names(&pq_options)
        ),
        KxStatus::ClassicalOnly => "Only classical key exchange is offered.".into(),
        _ => format!("Advertised key exchange: {}", k.kex.join(", ")),
    };
    let kx = KxAssessment {
        status,
        summary,
        pq_supported: a,
        modern_client: match b {
            Tri::Yes => ModernClient::Pq,
            Tri::No => ModernClient::Classical,
            Tri::Unknown => ModernClient::Unknown,
        },
        modern_client_negotiates_pq: b,
        classical_accepted: c,
        negotiated: modern.clone(),
        pq_options: pq_options.clone(),
        classical_paths: vec![ClassicalPath {
            path: "classical SSH key exchange".into(),
            accepted: c,
            evidence: vec![ssh::ID_KEXINIT.into()],
            detail: if classical.is_empty() { "none advertised".into() } else { classical.join(", ") },
        }],
        derived_negotiation: derived,
        caveats,
    };

    // Authentication: host key algorithms.
    let host_keys: Vec<String> = k.host_keys.clone();
    let pq_hk = host_keys.iter().any(|h| ssh::classify_host_key(h).is_pq());
    let all_classical =
        !host_keys.is_empty() && host_keys.iter().all(|h| ssh::classify_host_key(h) == SshAlgKind::Classical);
    let used_hk = mlkem_probe.and_then(|p| match &p.observation {
        Observation::SshKexReply { host_key_type, .. } => Some(host_key_type.clone()),
        _ => None,
    });
    let auth_status = if pq_hk && !all_classical {
        if host_keys.iter().all(|h| ssh::classify_host_key(h).is_pq()) { AuthStatus::Pq } else { AuthStatus::Mixed }
    } else if all_classical {
        AuthStatus::Classical
    } else {
        AuthStatus::Unknown
    };
    let auth = AuthAssessment {
        status: auth_status,
        summary: match auth_status {
            AuthStatus::Classical => format!("Host keys are classical ({}).", host_keys.join(", ")),
            AuthStatus::Pq => "Only PQ host key algorithms are offered.".into(),
            AuthStatus::Mixed => format!(
                "PQ host key algorithms are offered alongside classical ones ({}); the client's preference decides which is used.",
                host_keys.join(", ")
            ),
            _ => format!("Host key algorithms not recognized: {}", host_keys.join(", ")),
        },
        leaf_key: None,
        handshake_signature: used_hk,
        handshake_signature_check: None,
        pq_auth_available: if pq_hk { Tri::Yes } else { Tri::No },
        classical_auth_available: if all_classical || auth_status == AuthStatus::Mixed {
            Tri::Yes
        } else {
            Tri::Unknown
        },
        trust: None,
        chain: Vec::new(),
        host_key_algorithms: host_keys,
        evidence: vec![ssh::ID_KEXINIT.into()],
    };

    let mut f = Vec::new();
    match status {
        KxStatus::ClassicalOnly => f.push(finding(
            "KT-SSH-KX-CLASSICAL",
            format!("The server advertises only classical key exchange: {}.", classical.join(", ")),
            vec![ssh::ID_KEXINIT.into()],
        )),
        KxStatus::PqWithClassicalFallback => f.push(finding(
            "KT-SSH-KX-CLASSICAL-FALLBACK",
            format!(
                "Hybrid PQ key exchange is offered ({}), and current OpenSSH clients negotiate {n}. Classical key exchange is still offered for older clients: {}.",
                names(&pq_options),
                classical.join(", ")
            ),
            vec![ssh::ID_KEXINIT.into()],
        )),
        KxStatus::PqRequired => f.push(finding(
            "KT-SSH-KX-PQ-REQUIRED",
            format!("Only hybrid PQ key exchange is advertised ({}).", names(&pq_options)),
            vec![ssh::ID_KEXINIT.into()],
        )),
        _ => {}
    }
    if a == Tri::Yes && !pq_options.iter().any(|o| o.name.starts_with("mlkem")) {
        f.push(finding(
            "KT-SSH-KX-NO-MLKEM",
            format!(
                "PQ key exchange is offered only via {}, which is not based on ML-KEM (FIPS 203).",
                names(&pq_options)
            ),
            vec![ssh::ID_KEXINIT.into()],
        ));
    }
    if auth_status == AuthStatus::Classical {
        f.push(finding("KT-SSH-AUTH-CLASSICAL", auth.summary.clone(), vec![ssh::ID_KEXINIT.into()]));
    } else if matches!(auth_status, AuthStatus::Mixed | AuthStatus::Pq) {
        f.push(finding("KT-SSH-AUTH-PQ", auth.summary.clone(), vec![ssh::ID_KEXINIT.into()]));
    }
    if let Some(p) = mlkem_probe.filter(|p| p.result == ProbeResult::Inconclusive) {
        f.push(finding(
            "KT-SCAN-INCONCLUSIVE",
            format!("{}: {}. This is not evidence against PQ support.", p.id, p.observation.short()),
            vec![p.id.clone()],
        ));
    }
    Assessment { state: TargetState::Assessed, key_exchange: kx, authentication: auth, findings: sort_findings(f) }
}

fn names(opts: &[AlgSupport]) -> String {
    opts.iter().map(|o| o.name.clone()).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use Tri::*;

    #[test]
    fn status_table() {
        assert_eq!(kx_status(Yes, Yes, No), KxStatus::PqRequired);
        assert_eq!(kx_status(Yes, Yes, Yes), KxStatus::PqWithClassicalFallback);
        assert_eq!(kx_status(Yes, Yes, Unknown), KxStatus::PqNegotiated);
        assert_eq!(kx_status(Yes, No, Yes), KxStatus::PqSupportedNotPreferred);
        assert_eq!(kx_status(No, No, Yes), KxStatus::ClassicalOnly);
        assert_eq!(kx_status(Unknown, No, Yes), KxStatus::ClassicalNegotiated);
        assert_eq!(kx_status(Yes, Unknown, Unknown), KxStatus::PqSupported);
        assert_eq!(kx_status(Yes, Unknown, No), KxStatus::PqRequired);
        assert_eq!(kx_status(No, Unknown, Yes), KxStatus::ClassicalOnly);
        // Unknown PQ support and unknown negotiation must never become a
        // negative claim.
        assert_eq!(kx_status(Unknown, Unknown, Yes), KxStatus::Inconclusive);
        assert_eq!(kx_status(Unknown, Unknown, Unknown), KxStatus::Inconclusive);
        assert_eq!(kx_status(No, Unknown, Unknown), KxStatus::Inconclusive);
    }

    // --- Refused browser-like clients (synthetic evidence) -------------------

    use crate::model::{Group, Offer, SigScheme, Suite, Version};
    use crate::scan::{Policy, Verdict, evaluate_policy};
    use crate::tls::handshake::Recorded;

    const MLDSA_CERT: &[u8] = include_bytes!("../tests/fixtures/mldsa65-selfsigned.der");
    const MLDSA65: u16 = 0x0905;
    const ECDSA_P256: u16 = 0x0403;

    fn rec(id: &str, result: ProbeResult, observation: Observation) -> ProbeRecord {
        ProbeRecord {
            id: id.into(),
            question: String::new(),
            offer: Offer { engine: "raw".into(), client_hello_bytes: Some(400), ..Default::default() },
            result,
            observation,
            note: None,
            attempts: 1,
            duration_ms: 1,
        }
    }

    fn alert() -> Observation {
        Observation::Alert { level: "fatal".into(), description: "handshake_failure".into(), code: 40 }
    }

    fn hello(g: u16) -> Observation {
        Observation::ServerHello {
            version: Version(TLS13),
            cipher_suite: Suite(0x1301),
            group: Some(Group(g)),
            key_share_bytes: None,
            downgrade_sentinel: None,
        }
    }

    fn done(g: u16, sig: u16) -> Observation {
        Observation::HandshakeCompleted {
            version: Version(TLS13),
            cipher_suite: Suite(0x1301),
            group: Some(Group(g)),
            signature_scheme: Some(SigScheme(sig)),
            alpn: None,
        }
    }

    fn recorded(chain: Vec<u8>, sig: u16) -> Recorded {
        Recorded { chain: vec![chain], trust: None, sig_scheme: Some(sig), signature_check: Some("valid".into()) }
    }

    fn ids(a: &Assessment) -> Vec<&str> {
        a.findings.iter().map(|f| f.id.as_str()).collect()
    }

    use ProbeResult::{Accepted, Rejected};
    const XMLKEM: &str = "tls13-group-x25519mlkem768";

    /// KT-1/KT-2: ML-DSA-only certificate, ordinary groups.
    #[test]
    fn mldsa_only_server_is_assessed_and_attributed_to_authentication() {
        let scan = TlsScan {
            probes: vec![
                rec(ID_MODERN, Rejected, alert()),
                rec(ID_CLASSICAL, Accepted, hello(group::X25519)),
                rec(XMLKEM, Accepted, hello(group::X25519_MLKEM768)),
                rec(ID_TLS12, Rejected, alert()),
                rec(ID_ALT, Rejected, alert()),
                rec(ID_MLDSA, Accepted, done(group::X25519_MLKEM768, MLDSA65)),
            ],
            mldsa: Some(recorded(MLDSA_CERT.to_vec(), MLDSA65)),
            ..Default::default()
        };
        let a = assess_tls(&scan, Profile::Standard);
        let kx = &a.key_exchange;
        assert_eq!(kx.modern_client, ModernClient::RefusedAuthentication);
        assert_eq!(kx.modern_client_negotiates_pq, Yes);
        let n = kx.negotiated.as_ref().unwrap();
        assert_eq!((n.algorithm.as_str(), n.evidence.as_str()), ("X25519MLKEM768", ID_MLDSA));
        assert_eq!(a.authentication.status, AuthStatus::Pq);
        assert_eq!(a.authentication.leaf_key.as_deref(), Some("ML-DSA-65"));
        assert_eq!(a.authentication.handshake_signature.as_deref(), Some("mldsa65"));
        assert_eq!(a.authentication.classical_auth_available, No);
        assert!(ids(&a).contains(&"KT-TLS-AUTH-PQ-ONLY"), "{:?}", ids(&a));
        assert!(!ids(&a).contains(&"KT-TLS-KX-MODERN-CLIENT-REJECTED"), "{:?}", ids(&a));
        // Policies are about key exchange: hybrid passes, classical TLS 1.3 is
        // still accepted, so pq-only fails.
        assert_eq!(evaluate_policy(Policy::Hybrid, a.state, kx).verdict, Verdict::Pass);
        assert_eq!(evaluate_policy(Policy::PqOnly, a.state, kx).verdict, Verdict::Fail);
    }

    /// KT-6: only MLKEM768 accepted; browser-like clients are refused.
    #[test]
    fn mlkem_only_server_refuses_modern_clients_and_fails_policies() {
        let ec = rcgen::generate_simple_self_signed(vec!["kemtrail.test".into()]).unwrap().cert.der().to_vec();
        let scan = TlsScan {
            probes: vec![
                rec(ID_MODERN, Rejected, alert()),
                rec(ID_CLASSICAL, Rejected, alert()),
                rec(XMLKEM, Rejected, alert()),
                rec("tls13-group-mlkem768", Accepted, hello(group::MLKEM768)),
                rec(ID_TLS12, Rejected, alert()),
                rec(ID_ALT, Accepted, done(group::MLKEM768, ECDSA_P256)),
                rec(ID_MLDSA, Rejected, alert()),
            ],
            alt: Some(recorded(ec, ECDSA_P256)),
            ..Default::default()
        };
        let a = assess_tls(&scan, Profile::Standard);
        let kx = &a.key_exchange;
        assert_eq!(kx.status, KxStatus::PqRequired);
        assert_eq!(kx.modern_client, ModernClient::RefusedKeyExchange);
        assert!(ids(&a).contains(&"KT-TLS-KX-MODERN-CLIENT-REJECTED"));
        assert!(!ids(&a).contains(&"KT-TLS-AUTH-PQ-ONLY"));
        assert_eq!(a.authentication.status, AuthStatus::Classical);
        assert_eq!(a.authentication.classical_auth_available, Yes);
        for policy in [Policy::Hybrid, Policy::PqOnly] {
            assert_eq!(evaluate_policy(policy, a.state, kx).verdict, Verdict::Fail, "{policy:?}");
        }
    }

    /// A refusal that is neither about groups nor about ML-DSA is not
    /// attributed to either.
    #[test]
    fn unexplained_refusal_is_not_blamed_on_key_exchange() {
        let scan = TlsScan {
            probes: vec![
                rec(ID_MODERN, Rejected, alert()),
                rec(ID_CLASSICAL, Accepted, hello(group::X25519)),
                rec(XMLKEM, Accepted, hello(group::X25519_MLKEM768)),
                rec(ID_ALT, Rejected, alert()),
                rec(ID_MLDSA, Rejected, alert()),
            ],
            ..Default::default()
        };
        let a = assess_tls(&scan, Profile::Standard);
        assert_eq!(a.key_exchange.modern_client, ModernClient::Refused);
        assert!(!ids(&a).contains(&"KT-TLS-KX-MODERN-CLIENT-REJECTED"));
        assert!(!ids(&a).contains(&"KT-TLS-AUTH-PQ-ONLY"));
        assert!(a.key_exchange.caveats.iter().any(|c| c.contains("could not be attributed")));
        assert_eq!(evaluate_policy(Policy::Hybrid, a.state, &a.key_exchange).verdict, Verdict::Unknown);
    }
}
