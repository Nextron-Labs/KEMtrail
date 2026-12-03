//! Client key shares for raw ClientHello probes, generated with aws-lc-rs.
//!
//! Raw probes stop after the server's first flight, so no shared secret is
//! ever derived. Each share is still a real, well-formed public value (an
//! ML-KEM encapsulation key that passes the FIPS 203 input checks, a valid
//! curve point), so servers react as they would to a real client.
//!
//! Shares are generated once per process and reused across probes: probes
//! never complete a handshake, so reuse leaks nothing and saves CPU on large
//! scans.

use std::collections::HashMap;
use std::sync::OnceLock;

use aws_lc_rs::agreement::{self, PrivateKey};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_512, ML_KEM_768, ML_KEM_1024};

use super::codepoints::group;

fn ecdh_public(alg: &'static agreement::Algorithm) -> Vec<u8> {
    let sk = PrivateKey::generate(alg).expect("aws-lc-rs ECDH key generation");
    sk.compute_public_key().expect("aws-lc-rs ECDH public key").as_ref().to_vec()
}

fn mlkem_public(alg: &'static aws_lc_rs::kem::Algorithm<aws_lc_rs::kem::AlgorithmId>) -> Vec<u8> {
    let dk = DecapsulationKey::generate(alg).expect("aws-lc-rs ML-KEM key generation");
    dk.encapsulation_key().expect("ML-KEM encapsulation key").key_bytes().expect("ML-KEM key bytes").as_ref().to_vec()
}

fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

fn build_all() -> HashMap<u16, Vec<u8>> {
    let x25519 = ecdh_public(&agreement::X25519);
    let p256 = ecdh_public(&agreement::ECDH_P256);
    let p384 = ecdh_public(&agreement::ECDH_P384);
    let p521 = ecdh_public(&agreement::ECDH_P521);
    let mlkem512 = mlkem_public(&ML_KEM_512);
    let mlkem768 = mlkem_public(&ML_KEM_768);
    let mlkem1024 = mlkem_public(&ML_KEM_1024);

    let mut m = HashMap::new();
    m.insert(group::X25519, x25519.clone());
    m.insert(group::SECP256R1, p256.clone());
    m.insert(group::SECP384R1, p384.clone());
    m.insert(group::SECP521R1, p521);
    m.insert(group::MLKEM512, mlkem512);
    m.insert(group::MLKEM768, mlkem768.clone());
    m.insert(group::MLKEM1024, mlkem1024.clone());
    // draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 puts ML-KEM first,
    // the NIST-curve hybrids put the ECDH share first.
    m.insert(group::X25519_MLKEM768, concat(&mlkem768, &x25519));
    m.insert(group::SECP256R1_MLKEM768, concat(&p256, &mlkem768));
    m.insert(group::SECP384R1_MLKEM1024, concat(&p384, &mlkem1024));
    // X25519Kyber768Draft00 is X25519 || Kyber768. A Kyber-768 round-3 public
    // key has the same encoding and size as an ML-KEM-768 encapsulation key.
    m.insert(group::X25519_KYBER768_DRAFT00, concat(&x25519, &mlkem768));
    m
}

static SHARES: OnceLock<HashMap<u16, Vec<u8>>> = OnceLock::new();

/// Returns a client key share for `group`, or `None` if KEMtrail cannot
/// generate one (the probe then offers the group without a share and relies
/// on HelloRetryRequest).
pub fn client_share(group: u16) -> Option<&'static [u8]> {
    SHARES.get_or_init(build_all).get(&group).map(|v| v.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::codepoints::{GROUPS, group_info};

    #[test]
    fn share_lengths_match_codepoint_table() {
        for g in GROUPS {
            if let Some(share) = client_share(g.id) {
                assert_eq!(Some(share.len()), g.client_share_len, "share length for {}", g.name);
            }
        }
        assert_eq!(client_share(group::X25519_MLKEM768).unwrap().len(), 1216);
        assert!(client_share(group::X448).is_none());
        assert_eq!(group_info(group::X448).client_share_len, None);
    }

    #[test]
    fn hybrid_share_layout() {
        let hybrid = client_share(group::X25519_MLKEM768).unwrap();
        let mlkem = client_share(group::MLKEM768).unwrap();
        let x = client_share(group::X25519).unwrap();
        assert_eq!(&hybrid[..1184], mlkem);
        assert_eq!(&hybrid[1184..], x);
        let p = client_share(group::SECP256R1_MLKEM768).unwrap();
        assert_eq!(p[0], 0x04, "uncompressed P-256 point first");
        assert_eq!(&p[65..], mlkem);
    }
}
