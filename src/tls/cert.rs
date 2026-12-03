//! Certificate chain analysis for the authentication assessment.

use serde::Serialize;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use crate::tls::codepoints::AuthKind;

#[derive(Debug, Clone, Serialize)]
pub struct KeyInfo {
    /// RSA, ECDSA, Ed25519, Ed448, ML-DSA-65, SLH-DSA-..., or the OID.
    pub algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bits: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    pub kind: AuthKind,
}

impl KeyInfo {
    pub fn describe(&self) -> String {
        match (&self.bits, &self.curve) {
            (_, Some(c)) => format!("{} {}", self.algorithm, c),
            (Some(b), None) => format!("{}-{}", self.algorithm, b),
            _ => self.algorithm.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    /// 0 = leaf, then intermediates in the order the server sent them.
    pub position: usize,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub public_key: KeyInfo,
    pub signature_algorithm: String,
    pub signature_kind: AuthKind,
    pub self_signed: bool,
    pub sha256: String,
}

/// Name and classification for a public key or signature algorithm OID.
pub fn classify_oid(oid: &str) -> (String, AuthKind) {
    let classical = |n: &str| (n.to_string(), AuthKind::Classical);
    let pq = |n: &str| (n.to_string(), AuthKind::Pq);
    match oid {
        "1.2.840.113549.1.1.1" => classical("RSA"),
        "1.2.840.113549.1.1.10" => classical("RSASSA-PSS"),
        "1.2.840.113549.1.1.5" => classical("sha1WithRSAEncryption"),
        "1.2.840.113549.1.1.11" => classical("sha256WithRSAEncryption"),
        "1.2.840.113549.1.1.12" => classical("sha384WithRSAEncryption"),
        "1.2.840.113549.1.1.13" => classical("sha512WithRSAEncryption"),
        "1.2.840.10045.2.1" => classical("ECDSA"),
        "1.2.840.10045.4.1" => classical("ecdsa-with-SHA1"),
        "1.2.840.10045.4.3.2" => classical("ecdsa-with-SHA256"),
        "1.2.840.10045.4.3.3" => classical("ecdsa-with-SHA384"),
        "1.2.840.10045.4.3.4" => classical("ecdsa-with-SHA512"),
        "1.3.101.112" => classical("Ed25519"),
        "1.3.101.113" => classical("Ed448"),
        // FIPS 204 ML-DSA (RFC 9881 for use in X.509).
        "2.16.840.1.101.3.4.3.17" => pq("ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => pq("ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => pq("ML-DSA-87"),
        // FIPS 205 SLH-DSA.
        "2.16.840.1.101.3.4.3.20" => pq("SLH-DSA-SHA2-128s"),
        "2.16.840.1.101.3.4.3.21" => pq("SLH-DSA-SHA2-128f"),
        "2.16.840.1.101.3.4.3.22" => pq("SLH-DSA-SHA2-192s"),
        "2.16.840.1.101.3.4.3.23" => pq("SLH-DSA-SHA2-192f"),
        "2.16.840.1.101.3.4.3.24" => pq("SLH-DSA-SHA2-256s"),
        "2.16.840.1.101.3.4.3.25" => pq("SLH-DSA-SHA2-256f"),
        "2.16.840.1.101.3.4.3.26" => pq("SLH-DSA-SHAKE-128s"),
        "2.16.840.1.101.3.4.3.27" => pq("SLH-DSA-SHAKE-128f"),
        "2.16.840.1.101.3.4.3.28" => pq("SLH-DSA-SHAKE-192s"),
        "2.16.840.1.101.3.4.3.29" => pq("SLH-DSA-SHAKE-192f"),
        "2.16.840.1.101.3.4.3.30" => pq("SLH-DSA-SHAKE-256s"),
        "2.16.840.1.101.3.4.3.31" => pq("SLH-DSA-SHAKE-256f"),
        // FIPS 203 ML-KEM keys (RFC 9935).
        "2.16.840.1.101.3.4.4.1" => pq("ML-KEM-512"),
        "2.16.840.1.101.3.4.4.2" => pq("ML-KEM-768"),
        "2.16.840.1.101.3.4.4.3" => pq("ML-KEM-1024"),
        other => {
            let arc = |prefix: &str| other.strip_prefix(prefix).and_then(|n| n.parse::<u32>().ok());
            // HashSLH-DSA (RFC 9909): 2.16.840.1.101.3.4.3.35-.46.
            if let Some(n @ 35..=46) = arc("2.16.840.1.101.3.4.3.") {
                return (format!("HashSLH-DSA ({n})"), AuthKind::Pq);
            }
            // Composite ML-DSA (RFC 10073): id-pkix 6.37-.54.
            if let Some(37..=54) = arc("1.3.6.1.5.5.7.6.") {
                return (format!("Composite ML-DSA (RFC 10073, {other})"), AuthKind::Pq);
            }
            (other.to_string(), AuthKind::Unknown)
        }
    }
}

fn curve_name(oid: &str) -> String {
    match oid {
        "1.2.840.10045.3.1.7" => "P-256".into(),
        "1.3.132.0.34" => "P-384".into(),
        "1.3.132.0.35" => "P-521".into(),
        "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1".into(),
        "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1".into(),
        "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1".into(),
        o => o.into(),
    }
}

fn sha256_hex(der: &[u8]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn fmt_time(t: &ASN1Time) -> String {
    t.to_datetime().format(&::time::format_description::well_known::Rfc3339).unwrap_or_else(|_| t.to_string())
}

pub fn analyze_chain(chain: &[Vec<u8>]) -> Vec<CertInfo> {
    let now = ::time::OffsetDateTime::now_utc().unix_timestamp();
    chain
        .iter()
        .enumerate()
        .filter_map(|(i, der)| {
            let (_, cert) = X509Certificate::from_der(der).ok()?;
            let spki = cert.public_key();
            let key_oid = spki.algorithm.algorithm.to_id_string();
            let (alg, kind) = classify_oid(&key_oid);
            let mut key = KeyInfo { algorithm: alg, bits: None, curve: None, kind };
            match spki.parsed() {
                Ok(PublicKey::RSA(rsa)) => key.bits = Some(rsa.key_size()),
                Ok(PublicKey::EC(_)) => {
                    key.curve = spki
                        .algorithm
                        .parameters
                        .as_ref()
                        .and_then(|p| p.as_oid().ok())
                        .map(|o| curve_name(&o.to_id_string()));
                }
                _ => {}
            }
            let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
            let (sig_name, sig_kind) = classify_oid(&sig_oid);
            let not_after = cert.validity().not_after;
            Some(CertInfo {
                position: i,
                subject: cert.subject().to_string(),
                issuer: cert.issuer().to_string(),
                not_before: fmt_time(&cert.validity().not_before),
                not_after: fmt_time(&not_after),
                // Floor division: a certificate that expired an hour ago is -1, not 0.
                days_remaining: (not_after.timestamp() - now).div_euclid(86400),
                public_key: key,
                signature_algorithm: sig_name,
                signature_kind: sig_kind,
                self_signed: cert.subject() == cert.issuer(),
                sha256: sha256_hex(der),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_pq_oids() {
        assert_eq!(classify_oid("2.16.840.1.101.3.4.3.18"), ("ML-DSA-65".into(), AuthKind::Pq));
        assert_eq!(classify_oid("1.2.840.10045.4.3.2").1, AuthKind::Classical);
        assert_eq!(classify_oid("1.2.3.4").1, AuthKind::Unknown);
        assert_eq!(classify_oid("1.3.6.1.5.5.7.6.45").1, AuthKind::Pq);
        assert_eq!(classify_oid("1.3.6.1.5.5.7.6.99").1, AuthKind::Unknown);
        assert_eq!(classify_oid("2.16.840.1.101.3.4.3.40").1, AuthKind::Pq);
    }

    #[test]
    fn analyzes_generated_certificate() {
        let ck = rcgen::generate_simple_self_signed(vec!["kemtrail.test".into()]).unwrap();
        let infos = analyze_chain(&[ck.cert.der().to_vec()]);
        assert_eq!(infos.len(), 1);
        let leaf = &infos[0];
        assert_eq!(leaf.public_key.algorithm, "ECDSA");
        assert_eq!(leaf.public_key.curve.as_deref(), Some("P-256"));
        assert_eq!(leaf.public_key.kind, AuthKind::Classical);
        assert_eq!(leaf.signature_algorithm, "ecdsa-with-SHA256");
        assert!(leaf.self_signed);
        assert_eq!(leaf.sha256.len(), 64);
    }
}
