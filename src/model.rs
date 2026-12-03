//! Report data model shared by probes, assessment and output.

use serde::{Serialize, Serializer, ser::SerializeStruct};

use crate::tls::codepoints::{cipher_suite_name, group_info, group_name, sig_scheme_name};

/// A TLS named group, serialized as `{ "name": ..., "code": "0x11ec", "kind": ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Group(pub u16);

impl Serialize for Group {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Group", 3)?;
        st.serialize_field("name", &group_name(self.0))?;
        st.serialize_field("code", &format!("0x{:04x}", self.0))?;
        st.serialize_field("kind", &group_info(self.0).kind)?;
        st.end()
    }
}

impl std::fmt::Display for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&group_name(self.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite(pub u16);

impl Serialize for Suite {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Suite", 2)?;
        st.serialize_field("name", &cipher_suite_name(self.0))?;
        st.serialize_field("code", &format!("0x{:04x}", self.0))?;
        st.end()
    }
}

impl std::fmt::Display for Suite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&cipher_suite_name(self.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigScheme(pub u16);

impl Serialize for SigScheme {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("SigScheme", 2)?;
        st.serialize_field("name", &sig_scheme_name(self.0))?;
        st.serialize_field("code", &format!("0x{:04x}", self.0))?;
        st.end()
    }
}

impl std::fmt::Display for SigScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&sig_scheme_name(self.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version(pub u16);

impl Version {
    pub fn name(&self) -> String {
        match self.0 {
            0x0304 => "TLS 1.3".into(),
            0x0303 => "TLS 1.2".into(),
            0x0302 => "TLS 1.1".into(),
            0x0301 => "TLS 1.0".into(),
            0x0300 => "SSL 3.0".into(),
            v => format!("0x{v:04x}"),
        }
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.name())
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name())
    }
}

/// What a probe concluded about the question it asked, before any
/// cross-probe reasoning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeResult {
    /// The server agreed to proceed with something we offered.
    Accepted,
    /// The server explicitly declined the offer (alert or a choice outside it).
    Rejected,
    /// No reliable answer: network failure, unexpected response, etc.
    Inconclusive,
    /// Not run (target unreachable, not applicable, or profile excluded it).
    Skipped,
}

/// How strong the evidence for an observation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStrength {
    /// Server listed the algorithm in its own advertisement (e.g. SSH KEXINIT).
    Advertised,
    /// Server asked the client to retry with this group (HelloRetryRequest).
    HelloRetryRequest,
    /// Server sent its key share for the parameter (TLS ServerHello, SSH
    /// KEX_ECDH_REPLY), committing to it; the handshake was not completed.
    ServerKeyShare,
    /// A full handshake completed with this parameter (Finished verified).
    CompletedHandshake,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Observation {
    ServerHello {
        version: Version,
        cipher_suite: Suite,
        #[serde(skip_serializing_if = "Option::is_none")]
        group: Option<Group>,
        #[serde(skip_serializing_if = "Option::is_none")]
        key_share_bytes: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        downgrade_sentinel: Option<String>,
    },
    HelloRetryRequest {
        group: Group,
        cipher_suite: Suite,
    },
    HandshakeCompleted {
        version: Version,
        cipher_suite: Suite,
        #[serde(skip_serializing_if = "Option::is_none")]
        group: Option<Group>,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature_scheme: Option<SigScheme>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<String>,
    },
    Alert {
        level: String,
        description: String,
        code: u8,
    },
    ConnectFailed {
        error: String,
    },
    Timeout {
        stage: String,
    },
    ConnectionClosed {
        stage: String,
        bytes_received: usize,
    },
    ConnectionReset {
        detail: String,
    },
    NotTls {
        preview: String,
    },
    ProtocolError {
        detail: String,
    },
    StartTlsFailed {
        detail: String,
    },
    SshKexInit {
        banner: String,
        kex_algorithms: Vec<String>,
        host_key_algorithms: Vec<String>,
    },
    SshKexReply {
        kex_algorithm: String,
        host_key_type: String,
        server_share_bytes: usize,
        expected_share_bytes: usize,
    },
    SshDisconnect {
        reason_code: u32,
        description: String,
    },
    NotSsh {
        preview: String,
    },
    Skipped {
        reason: String,
    },
}

impl Observation {
    /// True when the probe failed for network or transport reasons rather
    /// than because of anything the server said at the protocol level.
    pub fn is_transport_failure(&self) -> bool {
        matches!(
            self,
            Observation::ConnectFailed { .. }
                | Observation::Timeout { .. }
                | Observation::ConnectionClosed { .. }
                | Observation::ConnectionReset { .. }
        )
    }

    pub fn short(&self) -> String {
        match self {
            Observation::ServerHello { version, cipher_suite, group, key_share_bytes, .. } => {
                let mut s = format!("ServerHello {version}");
                if let Some(g) = group {
                    s.push_str(&format!(", group {g}"));
                    if let Some(n) = key_share_bytes {
                        s.push_str(&format!(" ({n}-byte share)"));
                    }
                }
                s.push_str(&format!(", {cipher_suite}"));
                s
            }
            Observation::HelloRetryRequest { group, .. } => format!("HelloRetryRequest selecting {group}"),
            Observation::HandshakeCompleted { version, group, signature_scheme, .. } => {
                let mut s = format!("handshake completed, {version}");
                if let Some(g) = group {
                    s.push_str(&format!(", group {g}"));
                }
                if let Some(sig) = signature_scheme {
                    s.push_str(&format!(", signature {sig}"));
                }
                s
            }
            Observation::Alert { description, code, .. } => format!("alert {description} ({code})"),
            Observation::ConnectFailed { error } => format!("connect failed: {error}"),
            Observation::Timeout { stage } => format!("timeout ({stage})"),
            Observation::ConnectionClosed { stage, bytes_received } => {
                format!("connection closed without alert ({stage}, {bytes_received} bytes received)")
            }
            Observation::ConnectionReset { detail } => format!("connection reset: {detail}"),
            Observation::NotTls { preview } => format!("not TLS (server sent {preview:?})"),
            Observation::ProtocolError { detail } => format!("protocol error: {detail}"),
            Observation::StartTlsFailed { detail } => format!("STARTTLS failed: {detail}"),
            Observation::SshKexInit { kex_algorithms, .. } => {
                format!("KEXINIT with {} key exchange algorithms", kex_algorithms.len())
            }
            Observation::SshKexReply { kex_algorithm, server_share_bytes, .. } => {
                format!("{kex_algorithm} reply received ({server_share_bytes}-byte server share)")
            }
            Observation::SshDisconnect { reason_code, description } => {
                format!("server disconnected (reason {reason_code}: {description})")
            }
            Observation::NotSsh { preview } => format!("not SSH (server sent {preview:?})"),
            Observation::Skipped { reason } => format!("skipped: {reason}"),
        }
    }
}

/// What a probe offered, in protocol terms.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Offer {
    /// "raw" (KEMtrail ClientHello, read to ServerHello) or "rustls" (full handshake).
    pub engine: String,
    pub versions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Group>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_shares: Vec<Group>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signature_schemes: Vec<SigScheme>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cipher_suites: Vec<Suite>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_hello_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeRecord {
    pub id: String,
    pub question: String,
    pub offer: Offer,
    pub result: ProbeResult,
    pub observation: Observation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub attempts: u32,
    pub duration_ms: u64,
}

impl ProbeRecord {
    pub fn skipped(id: &str, question: &str, reason: &str) -> Self {
        ProbeRecord {
            id: id.into(),
            question: question.into(),
            offer: Offer::default(),
            result: ProbeResult::Skipped,
            observation: Observation::Skipped { reason: reason.into() },
            note: None,
            attempts: 0,
            duration_ms: 0,
        }
    }
}

/// Tri-state fact derived from evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    pub fn label(self) -> &'static str {
        match self {
            Tri::Yes => "yes",
            Tri::No => "no",
            Tri::Unknown => "unknown",
        }
    }
}
