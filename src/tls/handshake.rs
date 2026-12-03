//! Full TLS handshakes with rustls (aws-lc-rs provider).
//!
//! A completed handshake is the strongest evidence KEMtrail collects: the key
//! exchange ran end to end and both Finished messages verified. The custom
//! verifier records the certificate chain and the CertificateVerify
//! signature scheme, checks them against the Mozilla root store, and always
//! lets the handshake continue so the observation is not lost.

use std::sync::{Arc, Mutex, OnceLock};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout_at};

use crate::model::{Group, Observation, SigScheme, Suite, Version};
use crate::tls::codepoints::{MLDSA_SIG_SCHEMES, alert_name, group};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigOffer {
    /// The provider's classical schemes, as browsers offer today.
    Classical,
    /// ML-DSA schemes only (draft-ietf-tls-mldsa).
    MlDsaOnly,
}

#[derive(Debug, Clone)]
pub struct HandshakeSpec {
    pub tls12: bool,
    pub groups: Vec<u16>,
    pub sigs: SigOffer,
    pub alpn: Vec<String>,
}

/// rustls key exchange group for a code point, if rustls/aws-lc-rs implements it.
pub fn rustls_group(id: u16) -> Option<&'static dyn SupportedKxGroup> {
    use aws_lc_rs::kx_group as k;
    Some(match id {
        group::X25519_MLKEM768 => k::X25519MLKEM768,
        group::SECP256R1_MLKEM768 => k::SECP256R1MLKEM768,
        group::MLKEM768 => k::MLKEM768,
        group::MLKEM1024 => k::MLKEM1024,
        group::X25519 => k::X25519,
        group::SECP256R1 => k::SECP256R1,
        group::SECP384R1 => k::SECP384R1,
        _ => return None,
    })
}

/// Certificate trust as seen from the Mozilla root store (webpki-roots).
#[derive(Debug, Clone, Serialize)]
pub struct TrustCheck {
    /// trusted | name_mismatch | unknown_issuer | expired | not_yet_valid |
    /// unsupported_algorithm | invalid | not_checked
    pub status: String,
    pub detail: String,
    /// Server name the chain was checked against.
    pub checked_name: String,
}

#[derive(Debug, Default, Clone)]
pub struct Recorded {
    pub chain: Vec<Vec<u8>>,
    pub trust: Option<TrustCheck>,
    pub sig_scheme: Option<u16>,
    /// valid | invalid: ... | unsupported_scheme
    pub signature_check: Option<String>,
}

fn webpki_verifier() -> Arc<WebPkiServerVerifier> {
    static V: OnceLock<Arc<WebPkiServerVerifier>> = OnceLock::new();
    V.get_or_init(|| {
        let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(aws_lc_rs::default_provider()))
            .build()
            .expect("webpki verifier")
    })
    .clone()
}

fn classify_trust(r: &Result<ServerCertVerified, rustls::Error>, name: &str) -> TrustCheck {
    let (status, detail) = match r {
        Ok(_) => ("trusted", "chains to a Mozilla root and matches the server name".to_string()),
        Err(rustls::Error::InvalidCertificate(ce)) => {
            let s = match ce {
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => "name_mismatch",
                CertificateError::UnknownIssuer => "unknown_issuer",
                CertificateError::Expired | CertificateError::ExpiredContext { .. } => "expired",
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => "not_yet_valid",
                CertificateError::UnsupportedSignatureAlgorithmContext { .. } => "unsupported_algorithm",
                _ => "invalid",
            };
            (s, format!("{ce:?}"))
        }
        Err(e) => ("invalid", e.to_string()),
    };
    TrustCheck { status: status.into(), detail, checked_name: name.into() }
}

#[derive(Debug)]
struct RecordingVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    algs: WebPkiSupportedAlgorithms,
    offer: SigOffer,
    rec: Arc<Mutex<Recorded>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let r = self.webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp, now);
        let mut rec = self.rec.lock().unwrap();
        rec.chain = std::iter::once(end_entity).chain(intermediates.iter()).map(|c| c.as_ref().to_vec()).collect();
        rec.trust = Some(classify_trust(&r, &server_name.to_str()));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let check = rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs);
        self.record_sig(dss.scheme, check);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let check = rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs);
        self.record_sig(dss.scheme, check);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mldsa: Vec<SignatureScheme> = MLDSA_SIG_SCHEMES.iter().map(|s| SignatureScheme::from(*s)).collect();
        match self.offer {
            // Browsers do not offer ML-DSA yet; keep the default probe comparable.
            SigOffer::Classical => self.algs.supported_schemes().into_iter().filter(|s| !mldsa.contains(s)).collect(),
            SigOffer::MlDsaOnly => mldsa,
        }
    }
}

impl RecordingVerifier {
    fn record_sig(&self, scheme: SignatureScheme, check: Result<HandshakeSignatureValid, rustls::Error>) {
        let mut rec = self.rec.lock().unwrap();
        rec.sig_scheme = Some(u16::from(scheme));
        rec.signature_check = Some(match check {
            Ok(_) => "valid".into(),
            Err(e) if !self.algs.supported_schemes().contains(&scheme) => {
                format!("not_verified: scheme unsupported by KEMtrail ({e})")
            }
            Err(e) => format!("invalid: {e}"),
        });
    }
}

pub struct HandshakeOutcome {
    pub observation: Observation,
    pub recorded: Recorded,
}

/// Run a full handshake over an already connected stream.
pub async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    server_name: ServerName<'static>,
    spec: &HandshakeSpec,
    deadline: Instant,
) -> HandshakeOutcome {
    let rec = Arc::new(Mutex::new(Recorded::default()));
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = spec.groups.iter().filter_map(|g| rustls_group(*g)).collect();
    let algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(RecordingVerifier { webpki: webpki_verifier(), algs, offer: spec.sigs, rec: rec.clone() });
    let versions: &[&rustls::SupportedProtocolVersion] =
        if spec.tls12 { &[&rustls::version::TLS13, &rustls::version::TLS12] } else { &[&rustls::version::TLS13] };

    let builder = match rustls::ClientConfig::builder_with_provider(Arc::new(provider) as Arc<CryptoProvider>)
        .with_protocol_versions(versions)
    {
        Ok(b) => b,
        Err(e) => {
            return HandshakeOutcome {
                observation: Observation::ProtocolError { detail: format!("client config: {e}") },
                recorded: Recorded::default(),
            };
        }
    };
    let mut config = builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = spec.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();

    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let observation = match timeout_at(deadline, connector.connect(server_name, stream)).await {
        Err(_) => Observation::Timeout { stage: "tls_handshake".into() },
        Ok(Ok(tls)) => {
            let (_, conn) = tls.get_ref();
            Observation::HandshakeCompleted {
                version: Version(conn.protocol_version().map(u16::from).unwrap_or(0)),
                cipher_suite: Suite(conn.negotiated_cipher_suite().map(|s| u16::from(s.suite())).unwrap_or(0)),
                group: conn.negotiated_key_exchange_group().map(|g| Group(u16::from(g.name()))),
                signature_scheme: rec.lock().unwrap().sig_scheme.map(SigScheme),
                alpn: conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()),
            }
        }
        Ok(Err(e)) => map_io_error(&e),
    };
    let recorded = rec.lock().unwrap().clone();
    HandshakeOutcome { observation, recorded }
}

fn map_io_error(e: &std::io::Error) -> Observation {
    if let Some(inner) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        return match inner {
            rustls::Error::AlertReceived(a) => {
                let code = u8::from(*a);
                Observation::Alert { level: "fatal".into(), description: alert_name(code).into(), code }
            }
            rustls::Error::InvalidMessage(m) => {
                Observation::ProtocolError { detail: format!("invalid message from server: {m:?}") }
            }
            other => Observation::ProtocolError { detail: other.to_string() },
        };
    }
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => {
            Observation::ConnectionClosed { stage: "tls_handshake".into(), bytes_received: 0 }
        }
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::BrokenPipe => Observation::ConnectionReset { detail: crate::net::describe_io(e) },
        _ => Observation::ProtocolError { detail: e.to_string() },
    }
}
