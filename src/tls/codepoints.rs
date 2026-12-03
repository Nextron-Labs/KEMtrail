//! TLS code points used by KEMtrail and their classification for PQ migration.
//!
//! Values are from the IANA "TLS Parameters" registry and the referenced
//! IETF drafts. Names follow the IANA registry spelling.

use serde::Serialize;

/// How a key-exchange group relates to post-quantum migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// Elliptic-curve or finite-field Diffie-Hellman only.
    Classical,
    /// Classical ECDH combined with ML-KEM (both must be broken).
    HybridPq,
    /// ML-KEM on its own.
    PurePq,
    /// Pre-standard Kyber draft code points; obsolete.
    ObsoleteDraft,
    /// Unknown to this version of KEMtrail.
    Unknown,
}

impl GroupKind {
    pub fn is_pq(self) -> bool {
        matches!(self, GroupKind::HybridPq | GroupKind::PurePq | GroupKind::ObsoleteDraft)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct GroupInfo {
    pub id: u16,
    pub name: &'static str,
    pub kind: GroupKind,
    /// Length of the client key share KEMtrail sends (bytes), if it can generate one.
    pub client_share_len: Option<usize>,
    /// Expected length of the server key share in a ServerHello (bytes).
    pub server_share_len: Option<usize>,
}

pub mod group {
    pub const SECP256R1: u16 = 0x0017;
    pub const SECP384R1: u16 = 0x0018;
    pub const SECP521R1: u16 = 0x0019;
    pub const X25519: u16 = 0x001d;
    pub const X448: u16 = 0x001e;
    pub const FFDHE2048: u16 = 0x0100;
    pub const FFDHE3072: u16 = 0x0101;
    pub const FFDHE4096: u16 = 0x0102;
    pub const MLKEM512: u16 = 0x0200;
    pub const MLKEM768: u16 = 0x0201;
    pub const MLKEM1024: u16 = 0x0202;
    pub const SECP256R1_MLKEM768: u16 = 0x11eb;
    pub const X25519_MLKEM768: u16 = 0x11ec;
    pub const SECP384R1_MLKEM1024: u16 = 0x11ed;
    pub const CURVESM2_MLKEM768: u16 = 0x11ee;
    pub const X25519_KYBER768_DRAFT00: u16 = 0x6399;
    pub const SECP256R1_KYBER768_DRAFT00: u16 = 0x639a;
}

const fn g(
    id: u16,
    name: &'static str,
    kind: GroupKind,
    client_share_len: Option<usize>,
    server_share_len: Option<usize>,
) -> GroupInfo {
    GroupInfo { id, name, kind, client_share_len, server_share_len }
}

use GroupKind::*;

pub static GROUPS: &[GroupInfo] = &[
    g(group::SECP256R1, "secp256r1", Classical, Some(65), Some(65)),
    g(group::SECP384R1, "secp384r1", Classical, Some(97), Some(97)),
    g(group::SECP521R1, "secp521r1", Classical, Some(133), Some(133)),
    g(group::X25519, "x25519", Classical, Some(32), Some(32)),
    g(group::X448, "x448", Classical, None, Some(56)),
    g(group::FFDHE2048, "ffdhe2048", Classical, None, Some(256)),
    g(group::FFDHE3072, "ffdhe3072", Classical, None, Some(384)),
    g(group::FFDHE4096, "ffdhe4096", Classical, None, Some(512)),
    g(0x0103, "ffdhe6144", Classical, None, Some(768)),
    g(0x0104, "ffdhe8192", Classical, None, Some(1024)),
    g(0x001a, "brainpoolP256r1", Classical, None, None),
    g(0x001b, "brainpoolP384r1", Classical, None, None),
    g(0x001c, "brainpoolP512r1", Classical, None, None),
    // draft-ietf-tls-mlkem: ML-KEM on its own.
    g(group::MLKEM512, "MLKEM512", PurePq, Some(800), Some(768)),
    g(group::MLKEM768, "MLKEM768", PurePq, Some(1184), Some(1088)),
    g(group::MLKEM1024, "MLKEM1024", PurePq, Some(1568), Some(1568)),
    // RFC 10024 (was draft-ietf-tls-ecdhe-mlkem): hybrid ECDHE + ML-KEM.
    g(group::SECP256R1_MLKEM768, "SecP256r1MLKEM768", HybridPq, Some(65 + 1184), Some(65 + 1088)),
    g(group::X25519_MLKEM768, "X25519MLKEM768", HybridPq, Some(1184 + 32), Some(1088 + 32)),
    g(group::SECP384R1_MLKEM1024, "SecP384r1MLKEM1024", HybridPq, Some(97 + 1568), Some(97 + 1568)),
    g(group::CURVESM2_MLKEM768, "curveSM2MLKEM768", HybridPq, None, None),
    // Registered from individual drafts; named for reporting, not probed.
    g(0x11e9, "SecP256r1MLKEM512", HybridPq, None, None),
    g(0x11ea, "MLKEM512X25519", HybridPq, None, None),
    g(0x11ef, "MLKEM1024X448", HybridPq, None, None),
    // Pre-standard Kyber round-3 drafts; IANA: obsolete, "D" (discouraged).
    g(group::X25519_KYBER768_DRAFT00, "X25519Kyber768Draft00", ObsoleteDraft, Some(32 + 1184), Some(32 + 1088)),
    g(group::SECP256R1_KYBER768_DRAFT00, "SecP256r1Kyber768Draft00", ObsoleteDraft, None, None),
];

pub fn group_info(id: u16) -> GroupInfo {
    GROUPS.iter().copied().find(|g| g.id == id).unwrap_or(GroupInfo {
        id,
        name: "unknown",
        kind: GroupKind::Unknown,
        client_share_len: None,
        server_share_len: None,
    })
}

/// Human-readable group name; unknown groups render as hex.
pub fn group_name(id: u16) -> String {
    let info = group_info(id);
    if info.kind == GroupKind::Unknown { format!("0x{id:04x}") } else { info.name.to_string() }
}

/// Look up a group by (case-insensitive) name or hex code point.
pub fn parse_group(s: &str) -> Option<u16> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u16::from_str_radix(hex, 16).ok();
    }
    GROUPS.iter().find(|g| g.name.eq_ignore_ascii_case(t)).map(|g| g.id)
}

// --- Signature schemes -----------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    Classical,
    Pq,
    Unknown,
}

pub mod sig {
    pub const RSA_PKCS1_SHA1: u16 = 0x0201;
    pub const ECDSA_SHA1: u16 = 0x0203;
    pub const RSA_PKCS1_SHA256: u16 = 0x0401;
    pub const RSA_PKCS1_SHA384: u16 = 0x0501;
    pub const RSA_PKCS1_SHA512: u16 = 0x0601;
    pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
    pub const ECDSA_SECP384R1_SHA384: u16 = 0x0503;
    pub const ECDSA_SECP521R1_SHA512: u16 = 0x0603;
    pub const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    pub const RSA_PSS_RSAE_SHA384: u16 = 0x0805;
    pub const RSA_PSS_RSAE_SHA512: u16 = 0x0806;
    pub const ED25519: u16 = 0x0807;
    pub const ED448: u16 = 0x0808;
    pub const RSA_PSS_PSS_SHA256: u16 = 0x0809;
    pub const RSA_PSS_PSS_SHA384: u16 = 0x080a;
    pub const RSA_PSS_PSS_SHA512: u16 = 0x080b;
    pub const MLDSA44: u16 = 0x0904;
    pub const MLDSA65: u16 = 0x0905;
    pub const MLDSA87: u16 = 0x0906;
}

pub static SIG_SCHEMES: &[(u16, &str, AuthKind)] = &[
    (sig::RSA_PKCS1_SHA1, "rsa_pkcs1_sha1", AuthKind::Classical),
    (sig::ECDSA_SHA1, "ecdsa_sha1", AuthKind::Classical),
    (sig::RSA_PKCS1_SHA256, "rsa_pkcs1_sha256", AuthKind::Classical),
    (sig::RSA_PKCS1_SHA384, "rsa_pkcs1_sha384", AuthKind::Classical),
    (sig::RSA_PKCS1_SHA512, "rsa_pkcs1_sha512", AuthKind::Classical),
    (sig::ECDSA_SECP256R1_SHA256, "ecdsa_secp256r1_sha256", AuthKind::Classical),
    (sig::ECDSA_SECP384R1_SHA384, "ecdsa_secp384r1_sha384", AuthKind::Classical),
    (sig::ECDSA_SECP521R1_SHA512, "ecdsa_secp521r1_sha512", AuthKind::Classical),
    (sig::RSA_PSS_RSAE_SHA256, "rsa_pss_rsae_sha256", AuthKind::Classical),
    (sig::RSA_PSS_RSAE_SHA384, "rsa_pss_rsae_sha384", AuthKind::Classical),
    (sig::RSA_PSS_RSAE_SHA512, "rsa_pss_rsae_sha512", AuthKind::Classical),
    (sig::ED25519, "ed25519", AuthKind::Classical),
    (sig::ED448, "ed448", AuthKind::Classical),
    (sig::RSA_PSS_PSS_SHA256, "rsa_pss_pss_sha256", AuthKind::Classical),
    (sig::RSA_PSS_PSS_SHA384, "rsa_pss_pss_sha384", AuthKind::Classical),
    (sig::RSA_PSS_PSS_SHA512, "rsa_pss_pss_sha512", AuthKind::Classical),
    (sig::MLDSA44, "mldsa44", AuthKind::Pq),
    (sig::MLDSA65, "mldsa65", AuthKind::Pq),
    (sig::MLDSA87, "mldsa87", AuthKind::Pq),
];

/// SLH-DSA schemes (draft-reddy-tls-slhdsa) occupy 0x0911-0x091C.
fn is_slhdsa(id: u16) -> bool {
    (0x0911..=0x091c).contains(&id)
}

pub fn sig_scheme_name(id: u16) -> String {
    if is_slhdsa(id) {
        return format!("slhdsa (0x{id:04x})");
    }
    SIG_SCHEMES
        .iter()
        .find(|(i, _, _)| *i == id)
        .map(|(_, n, _)| n.to_string())
        .unwrap_or_else(|| format!("0x{id:04x}"))
}

pub fn sig_scheme_kind(id: u16) -> AuthKind {
    if is_slhdsa(id) {
        return AuthKind::Pq;
    }
    SIG_SCHEMES.iter().find(|(i, _, _)| *i == id).map(|(_, _, k)| *k).unwrap_or(AuthKind::Unknown)
}

/// Classical signature schemes offered by default in KEMtrail's ClientHellos.
pub static CLASSICAL_SIG_SCHEMES: &[u16] = &[
    sig::ECDSA_SECP256R1_SHA256,
    sig::ECDSA_SECP384R1_SHA384,
    sig::ECDSA_SECP521R1_SHA512,
    sig::ED25519,
    sig::ED448,
    sig::RSA_PSS_RSAE_SHA256,
    sig::RSA_PSS_RSAE_SHA384,
    sig::RSA_PSS_RSAE_SHA512,
    sig::RSA_PSS_PSS_SHA256,
    sig::RSA_PSS_PSS_SHA384,
    sig::RSA_PSS_PSS_SHA512,
    sig::RSA_PKCS1_SHA256,
    sig::RSA_PKCS1_SHA384,
    sig::RSA_PKCS1_SHA512,
    sig::RSA_PKCS1_SHA1,
    sig::ECDSA_SHA1,
];

pub static MLDSA_SIG_SCHEMES: &[u16] = &[sig::MLDSA65, sig::MLDSA87, sig::MLDSA44];

// --- Cipher suites --------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tls12Kex {
    /// Ephemeral elliptic-curve Diffie-Hellman (forward secret).
    Ecdhe,
    /// Ephemeral finite-field Diffie-Hellman (forward secret).
    Dhe,
    /// Static RSA key transport (no forward secrecy).
    Rsa,
    /// TLS 1.3 suite: key exchange is negotiated separately via groups.
    Tls13,
    Unknown,
}

pub static CIPHER_SUITES: &[(u16, &str, Tls12Kex)] = &[
    (0x1301, "TLS_AES_128_GCM_SHA256", Tls12Kex::Tls13),
    (0x1302, "TLS_AES_256_GCM_SHA384", Tls12Kex::Tls13),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256", Tls12Kex::Tls13),
    (0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", Tls12Kex::Ecdhe),
    (0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", Tls12Kex::Ecdhe),
    (0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", Tls12Kex::Ecdhe),
    (0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", Tls12Kex::Ecdhe),
    (0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", Tls12Kex::Ecdhe),
    (0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", Tls12Kex::Ecdhe),
    (0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", Tls12Kex::Ecdhe),
    (0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", Tls12Kex::Ecdhe),
    (0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", Tls12Kex::Ecdhe),
    (0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", Tls12Kex::Ecdhe),
    (0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", Tls12Kex::Ecdhe),
    (0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", Tls12Kex::Ecdhe),
    (0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Tls12Kex::Ecdhe),
    (0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", Tls12Kex::Ecdhe),
    (0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", Tls12Kex::Dhe),
    (0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", Tls12Kex::Dhe),
    (0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", Tls12Kex::Dhe),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", Tls12Kex::Dhe),
    (0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", Tls12Kex::Dhe),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", Tls12Kex::Dhe),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", Tls12Kex::Dhe),
    (0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256", Tls12Kex::Rsa),
    (0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384", Tls12Kex::Rsa),
    (0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256", Tls12Kex::Rsa),
    (0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256", Tls12Kex::Rsa),
    (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA", Tls12Kex::Rsa),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", Tls12Kex::Rsa),
    (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", Tls12Kex::Rsa),
];

pub fn cipher_suite_name(id: u16) -> String {
    CIPHER_SUITES
        .iter()
        .find(|(i, _, _)| *i == id)
        .map(|(_, n, _)| n.to_string())
        .unwrap_or_else(|| format!("0x{id:04x}"))
}

pub fn cipher_suite_kex(id: u16) -> Tls12Kex {
    CIPHER_SUITES.iter().find(|(i, _, _)| *i == id).map(|(_, _, k)| *k).unwrap_or(Tls12Kex::Unknown)
}

pub static TLS13_SUITES: &[u16] = &[0x1301, 0x1302, 0x1303];

/// TLS 1.2 suites offered by the general TLS 1.2 probe (ECDHE, DHE and RSA).
pub fn tls12_all_suites() -> Vec<u16> {
    CIPHER_SUITES
        .iter()
        .filter(|(_, _, k)| matches!(k, Tls12Kex::Ecdhe | Tls12Kex::Dhe | Tls12Kex::Rsa))
        .map(|(i, _, _)| *i)
        .collect()
}

/// TLS 1.2 suites using static RSA key transport only.
pub fn tls12_rsa_kex_suites() -> Vec<u16> {
    CIPHER_SUITES.iter().filter(|(_, _, k)| *k == Tls12Kex::Rsa).map(|(i, _, _)| *i).collect()
}

// --- Alerts -----------------------------------------------------------------

pub fn alert_name(desc: u8) -> &'static str {
    match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => "unknown_alert",
    }
}

/// Alerts that a conforming server sends when it has no acceptable
/// parameters for the offer. These are treated as explicit rejections.
pub fn is_negotiation_failure_alert(desc: u8) -> bool {
    matches!(desc, 40 | 71)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_share_lengths_match_draft() {
        // draft-ietf-tls-ecdhe-mlkem section 4: share layouts.
        assert_eq!(group_info(group::X25519_MLKEM768).client_share_len, Some(1216));
        assert_eq!(group_info(group::X25519_MLKEM768).server_share_len, Some(1120));
        assert_eq!(group_info(group::SECP256R1_MLKEM768).client_share_len, Some(1249));
        assert_eq!(group_info(group::SECP256R1_MLKEM768).server_share_len, Some(1153));
        assert_eq!(group_info(group::SECP384R1_MLKEM1024).client_share_len, Some(1665));
        assert_eq!(group_info(group::SECP384R1_MLKEM1024).server_share_len, Some(1665));
    }

    #[test]
    fn parse_group_by_name_and_hex() {
        assert_eq!(parse_group("x25519mlkem768"), Some(0x11ec));
        assert_eq!(parse_group("0x11ED"), Some(0x11ed));
        assert_eq!(parse_group("nonsense"), None);
        assert_eq!(group_name(0xfafa), "0xfafa");
    }

    #[test]
    fn pq_classification() {
        assert!(group_info(group::X25519_MLKEM768).kind.is_pq());
        assert!(group_info(group::MLKEM1024).kind.is_pq());
        assert!(!group_info(group::X25519).kind.is_pq());
        assert_eq!(sig_scheme_kind(sig::MLDSA65), AuthKind::Pq);
        assert_eq!(cipher_suite_kex(0x009c), Tls12Kex::Rsa);
    }
}
