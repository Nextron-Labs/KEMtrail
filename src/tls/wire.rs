//! Minimal TLS wire handling for raw probes: build a ClientHello, then read
//! the server's first flight up to ServerHello / HelloRetryRequest / alert
//! (and, for TLS 1.2, the plaintext Certificate message).
//!
//! This is intentionally not a TLS implementation. It never derives keys and
//! never sends anything after the ClientHello.

use std::fmt;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Instant, timeout_at};

use super::codepoints::TLS13_SUITES;
use super::keyshare::client_share;

pub const TLS12: u16 = 0x0303;
pub const TLS13: u16 = 0x0304;

/// SHA-256("HelloRetryRequest"), RFC 8446 section 4.1.3.
pub const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11,
    0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];
const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00];

/// Upper bound on bytes read from a server in one raw probe.
const MAX_FLIGHT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloVersion {
    /// Offer TLS 1.3 only (supported_versions = [TLS 1.3]); also carries
    /// TLS 1.2 suites so a TLS 1.2-only server reveals itself by answering
    /// with a TLS 1.2 ServerHello.
    Tls13Only,
    /// Offer TLS 1.2 only (no supported_versions extension).
    Tls12Only,
}

#[derive(Debug, Clone)]
pub struct ClientHelloSpec {
    pub version: HelloVersion,
    pub sni: Option<String>,
    pub cipher_suites: Vec<u16>,
    pub groups: Vec<u16>,
    /// Groups to include a key share for. Groups KEMtrail cannot generate a
    /// share for are skipped.
    pub key_share_groups: Vec<u16>,
    pub sig_schemes: Vec<u16>,
    pub alpn: Vec<String>,
}

impl ClientHelloSpec {
    /// Groups that actually received a key share in the encoded hello.
    pub fn effective_key_shares(&self) -> Vec<u16> {
        if self.version == HelloVersion::Tls12Only {
            return Vec::new();
        }
        self.key_share_groups.iter().copied().filter(|g| client_share(*g).is_some()).collect()
    }

    /// Encode as a single TLS handshake record.
    pub fn encode(&self) -> Vec<u8> {
        let mut random = [0u8; 32];
        let mut session_id = [0u8; 32];
        aws_lc_rs::rand::fill(&mut random).expect("rng");
        aws_lc_rs::rand::fill(&mut session_id).expect("rng");
        self.encode_with(random, session_id)
    }

    pub fn encode_with(&self, random: [u8; 32], session_id: [u8; 32]) -> Vec<u8> {
        let mut body = Vec::with_capacity(2048);
        put_u16(&mut body, TLS12); // legacy_version
        body.extend_from_slice(&random);
        put_vec8(&mut body, &session_id);
        let mut suites = Vec::new();
        for s in &self.cipher_suites {
            put_u16(&mut suites, *s);
        }
        put_vec16(&mut body, &suites);
        put_vec8(&mut body, &[0]); // compression: null

        let mut exts = Vec::new();
        if let Some(name) = self.sni.as_deref() {
            let mut list = Vec::new();
            list.push(0); // host_name
            put_vec16(&mut list, name.as_bytes());
            let mut sn = Vec::new();
            put_vec16(&mut sn, &list);
            put_ext(&mut exts, 0x0000, &sn);
        }
        // ec_point_formats: uncompressed (TLS 1.2 ECDHE compatibility)
        put_ext(&mut exts, 0x000b, &[1, 0]);
        if !self.groups.is_empty() {
            let mut gl = Vec::new();
            for g in &self.groups {
                put_u16(&mut gl, *g);
            }
            let mut e = Vec::new();
            put_vec16(&mut e, &gl);
            put_ext(&mut exts, 0x000a, &e);
        }
        if !self.sig_schemes.is_empty() {
            let mut sl = Vec::new();
            for s in &self.sig_schemes {
                put_u16(&mut sl, *s);
            }
            let mut e = Vec::new();
            put_vec16(&mut e, &sl);
            put_ext(&mut exts, 0x000d, &e);
        }
        if !self.alpn.is_empty() {
            let mut pl = Vec::new();
            for p in &self.alpn {
                put_vec8(&mut pl, p.as_bytes());
            }
            let mut e = Vec::new();
            put_vec16(&mut e, &pl);
            put_ext(&mut exts, 0x0010, &e);
        }
        put_ext(&mut exts, 0x0017, &[]); // extended_master_secret
        put_ext(&mut exts, 0xff01, &[0]); // renegotiation_info (empty)
        if self.version == HelloVersion::Tls13Only {
            put_ext(&mut exts, 0x002b, &[2, 0x03, 0x04]); // supported_versions
            put_ext(&mut exts, 0x002d, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
            let mut shares = Vec::new();
            for g in &self.key_share_groups {
                if let Some(share) = client_share(*g) {
                    put_u16(&mut shares, *g);
                    put_vec16(&mut shares, share);
                }
            }
            let mut e = Vec::new();
            put_vec16(&mut e, &shares);
            put_ext(&mut exts, 0x0033, &e);
        }
        put_vec16(&mut body, &exts);

        let mut hs = Vec::with_capacity(body.len() + 4);
        hs.push(1); // client_hello
        put_u24(&mut hs, body.len());
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(hs.len() + 5);
        rec.push(22); // handshake
        put_u16(&mut rec, 0x0301); // legacy record version, as browsers send
        put_u16(&mut rec, hs.len() as u16);
        rec.extend_from_slice(&hs);
        rec
    }
}

/// TLS 1.3 + 1.2 suites used by the TLS 1.3 probes.
pub fn tls13_probe_suites() -> Vec<u16> {
    let mut v = TLS13_SUITES.to_vec();
    v.extend(super::codepoints::tls12_all_suites());
    v
}

fn put_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn put_u24(v: &mut Vec<u8>, x: usize) {
    v.extend_from_slice(&(x as u32).to_be_bytes()[1..]);
}
fn put_vec8(v: &mut Vec<u8>, data: &[u8]) {
    v.push(data.len() as u8);
    v.extend_from_slice(data);
}
fn put_vec16(v: &mut Vec<u8>, data: &[u8]) {
    put_u16(v, data.len() as u16);
    v.extend_from_slice(data);
}
fn put_ext(v: &mut Vec<u8>, ty: u16, data: &[u8]) {
    put_u16(v, ty);
    put_vec16(v, data);
}

// --- Parsing the server's first flight ---------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub cipher_suite: u16,
    /// Value of the supported_versions extension, if present.
    pub selected_version: Option<u16>,
    pub is_hrr: bool,
    /// Group from the key_share extension (selected_group for HRR).
    pub key_share_group: Option<u16>,
    /// Length of the server key share (None for HRR).
    pub key_share_len: Option<usize>,
    pub extensions: Vec<u16>,
}

impl ServerHello {
    pub fn version(&self) -> u16 {
        self.selected_version.unwrap_or(self.legacy_version)
    }

    /// RFC 8446 downgrade sentinel in the server random, if present.
    pub fn downgrade_sentinel(&self) -> Option<&'static str> {
        let tail: [u8; 8] = self.random[24..].try_into().unwrap();
        if tail == DOWNGRADE_TLS12 {
            Some("tls12")
        } else if tail == DOWNGRADE_TLS11 {
            Some("tls11_or_below")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFirst {
    Hello(ServerHello),
    Alert { level: u8, description: u8 },
}

#[derive(Debug, Clone)]
pub struct ServerFlight {
    pub first: ServerFirst,
    /// DER certificates from a TLS 1.2 Certificate message (plaintext).
    pub certificates: Vec<Vec<u8>>,
    pub bytes_read: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFailure {
    Timeout { bytes_read: usize },
    Closed { bytes_read: usize },
    Io(String),
    NotTls { preview: String },
    Malformed(String),
}

impl fmt::Display for ReadFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadFailure::Timeout { bytes_read } => {
                write!(f, "timed out waiting for server response ({bytes_read} bytes received)")
            }
            ReadFailure::Closed { bytes_read } => {
                write!(f, "connection closed by peer without a TLS alert ({bytes_read} bytes received)")
            }
            ReadFailure::Io(e) => write!(f, "I/O error: {e}"),
            ReadFailure::NotTls { preview } => write!(f, "response is not TLS: {preview:?}"),
            ReadFailure::Malformed(e) => write!(f, "malformed TLS response: {e}"),
        }
    }
}

fn preview(bytes: &[u8]) -> String {
    bytes.iter().take(48).map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect()
}

struct RecordReader<'a, S> {
    stream: &'a mut S,
    buf: Vec<u8>,
    total: usize,
    deadline: Instant,
}

impl<S: AsyncRead + Unpin> RecordReader<'_, S> {
    /// Read one TLS record: (content_type, payload).
    async fn next_record(&mut self) -> Result<(u8, Vec<u8>), ReadFailure> {
        self.fill(5).await?;
        let ct = self.buf[0];
        let major = self.buf[1];
        let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
        if !(20..=23).contains(&ct) || major != 3 || len > 18432 {
            // Gather a little more for a useful preview before giving up.
            let _ = tokio::time::timeout(std::time::Duration::from_millis(200), self.fill(48.min(self.buf.len() + 43)))
                .await;
            return Err(ReadFailure::NotTls { preview: preview(&self.buf) });
        }
        self.fill(5 + len).await?;
        let payload = self.buf[5..5 + len].to_vec();
        self.buf.drain(..5 + len);
        Ok((ct, payload))
    }

    async fn fill(&mut self, want: usize) -> Result<(), ReadFailure> {
        let mut tmp = [0u8; 8192];
        while self.buf.len() < want {
            if self.total > MAX_FLIGHT_BYTES {
                return Err(ReadFailure::Malformed("server flight exceeds size limit".into()));
            }
            match timeout_at(self.deadline, self.stream.read(&mut tmp)).await {
                Err(_) => return Err(ReadFailure::Timeout { bytes_read: self.total }),
                Ok(Ok(0)) => return Err(ReadFailure::Closed { bytes_read: self.total }),
                Ok(Ok(n)) => {
                    self.total += n;
                    self.buf.extend_from_slice(&tmp[..n]);
                }
                Ok(Err(e)) => {
                    return Err(match e.kind() {
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => {
                            ReadFailure::Io(format!("connection reset ({} bytes received)", self.total))
                        }
                        _ => ReadFailure::Io(e.to_string()),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Read the server's response to a ClientHello.
///
/// Stops at the ServerHello unless `want_tls12_certs` is set and the server
/// negotiated TLS 1.2, in which case it continues to the Certificate message.
pub async fn read_server_flight<S: AsyncRead + Unpin>(
    stream: &mut S,
    want_tls12_certs: bool,
    deadline: Instant,
) -> Result<ServerFlight, ReadFailure> {
    let mut rr = RecordReader { stream, buf: Vec::new(), total: 0, deadline };
    let mut hs_buf: Vec<u8> = Vec::new();
    let mut hello: Option<ServerHello> = None;

    loop {
        let rec = match rr.next_record().await {
            Ok(r) => r,
            Err(e) => {
                // After a ServerHello, failures while reading optional extra
                // messages are not fatal.
                if let Some(h) = hello {
                    return Ok(ServerFlight {
                        first: ServerFirst::Hello(h),
                        certificates: Vec::new(),
                        bytes_read: rr.total,
                    });
                }
                return Err(e);
            }
        };
        match rec.0 {
            21 => {
                if rec.1.len() < 2 {
                    return Err(ReadFailure::Malformed("short alert record".into()));
                }
                if let Some(h) = hello {
                    return Ok(ServerFlight {
                        first: ServerFirst::Hello(h),
                        certificates: Vec::new(),
                        bytes_read: rr.total,
                    });
                }
                return Ok(ServerFlight {
                    first: ServerFirst::Alert { level: rec.1[0], description: rec.1[1] },
                    certificates: Vec::new(),
                    bytes_read: rr.total,
                });
            }
            22 => hs_buf.extend_from_slice(&rec.1),
            20 => continue, // ChangeCipherSpec (TLS 1.3 middlebox compatibility)
            _ => {
                if let Some(h) = hello {
                    return Ok(ServerFlight {
                        first: ServerFirst::Hello(h),
                        certificates: Vec::new(),
                        bytes_read: rr.total,
                    });
                }
                return Err(ReadFailure::Malformed(format!("unexpected record type {} before ServerHello", rec.0)));
            }
        }

        // Process complete handshake messages.
        while hs_buf.len() >= 4 {
            let ty = hs_buf[0];
            let len = ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | hs_buf[3] as usize;
            if hs_buf.len() < 4 + len {
                break;
            }
            let msg: Vec<u8> = hs_buf[4..4 + len].to_vec();
            hs_buf.drain(..4 + len);
            match (ty, &hello) {
                (2, None) => {
                    let sh = parse_server_hello(&msg)?;
                    let done = !want_tls12_certs || sh.is_hrr || sh.version() != TLS12;
                    if done {
                        return Ok(ServerFlight {
                            first: ServerFirst::Hello(sh),
                            certificates: Vec::new(),
                            bytes_read: rr.total,
                        });
                    }
                    hello = Some(sh);
                }
                (_, None) => {
                    return Err(ReadFailure::Malformed(format!(
                        "expected ServerHello, got handshake message type {ty}"
                    )));
                }
                (11, Some(h)) => {
                    let certs = parse_certificate_list(&msg).unwrap_or_default();
                    return Ok(ServerFlight {
                        first: ServerFirst::Hello(h.clone()),
                        certificates: certs,
                        bytes_read: rr.total,
                    });
                }
                (14, Some(h)) => {
                    return Ok(ServerFlight {
                        first: ServerFirst::Hello(h.clone()),
                        certificates: Vec::new(),
                        bytes_read: rr.total,
                    });
                }
                _ => {}
            }
        }
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReadFailure> {
        if self.pos + n > self.data.len() {
            return Err(ReadFailure::Malformed("truncated ServerHello".into()));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ReadFailure> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ReadFailure> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

pub fn parse_server_hello(msg: &[u8]) -> Result<ServerHello, ReadFailure> {
    let mut c = Cursor::new(msg);
    let legacy_version = c.u16()?;
    let random: [u8; 32] = c.take(32)?.try_into().unwrap();
    let sid_len = c.u8()? as usize;
    c.take(sid_len)?;
    let cipher_suite = c.u16()?;
    let _compression = c.u8()?;
    let is_hrr = random == HRR_RANDOM;

    let mut sh = ServerHello {
        legacy_version,
        random,
        cipher_suite,
        selected_version: None,
        is_hrr,
        key_share_group: None,
        key_share_len: None,
        extensions: Vec::new(),
    };
    if c.remaining() == 0 {
        return Ok(sh);
    }
    let ext_len = c.u16()? as usize;
    let ext_bytes = c.take(ext_len)?;
    let mut e = Cursor::new(ext_bytes);
    while e.remaining() > 0 {
        let ty = e.u16()?;
        let len = e.u16()? as usize;
        let data = e.take(len)?;
        sh.extensions.push(ty);
        match ty {
            0x002b if data.len() == 2 => {
                sh.selected_version = Some(u16::from_be_bytes([data[0], data[1]]));
            }
            0x0033 => {
                let mut k = Cursor::new(data);
                sh.key_share_group = Some(k.u16()?);
                if !is_hrr {
                    let kl = k.u16()? as usize;
                    k.take(kl)?;
                    sh.key_share_len = Some(kl);
                }
            }
            _ => {}
        }
    }
    Ok(sh)
}

fn parse_certificate_list(msg: &[u8]) -> Option<Vec<Vec<u8>>> {
    if msg.len() < 3 {
        return None;
    }
    let total = ((msg[0] as usize) << 16) | ((msg[1] as usize) << 8) | msg[2] as usize;
    let mut rest = msg.get(3..3 + total)?;
    let mut certs = Vec::new();
    while rest.len() >= 3 {
        let l = ((rest[0] as usize) << 16) | ((rest[1] as usize) << 8) | rest[2] as usize;
        certs.push(rest.get(3..3 + l)?.to_vec());
        rest = &rest[3 + l..];
    }
    Some(certs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::codepoints::{CLASSICAL_SIG_SCHEMES, group};

    fn spec(groups: &[u16], shares: &[u16]) -> ClientHelloSpec {
        ClientHelloSpec {
            version: HelloVersion::Tls13Only,
            sni: Some("example.com".into()),
            cipher_suites: tls13_probe_suites(),
            groups: groups.to_vec(),
            key_share_groups: shares.to_vec(),
            sig_schemes: CLASSICAL_SIG_SCHEMES.to_vec(),
            alpn: vec![],
        }
    }

    /// Walk the encoded ClientHello and return its extensions.
    fn extensions(rec: &[u8]) -> Vec<(u16, Vec<u8>)> {
        assert_eq!(rec[0], 22);
        let rec_len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
        assert_eq!(rec.len(), 5 + rec_len);
        let hs = &rec[5..];
        assert_eq!(hs[0], 1);
        let body = &hs[4..];
        let mut c = Cursor::new(body);
        c.u16().unwrap();
        c.take(32).unwrap();
        let sid = c.u8().unwrap() as usize;
        c.take(sid).unwrap();
        let cs = c.u16().unwrap() as usize;
        c.take(cs).unwrap();
        let comp = c.u8().unwrap() as usize;
        c.take(comp).unwrap();
        let el = c.u16().unwrap() as usize;
        assert_eq!(c.remaining(), el);
        let mut out = Vec::new();
        while c.remaining() > 0 {
            let ty = c.u16().unwrap();
            let l = c.u16().unwrap() as usize;
            out.push((ty, c.take(l).unwrap().to_vec()));
        }
        out
    }

    #[test]
    fn client_hello_carries_hybrid_share() {
        let rec = spec(&[group::X25519_MLKEM768], &[group::X25519_MLKEM768]).encode();
        let exts = extensions(&rec);
        let ks = &exts.iter().find(|(t, _)| *t == 0x0033).unwrap().1;
        let list_len = u16::from_be_bytes([ks[0], ks[1]]) as usize;
        assert_eq!(list_len, ks.len() - 2);
        assert_eq!(u16::from_be_bytes([ks[2], ks[3]]), group::X25519_MLKEM768);
        assert_eq!(u16::from_be_bytes([ks[4], ks[5]]), 1216);
        let sv = &exts.iter().find(|(t, _)| *t == 0x002b).unwrap().1;
        assert_eq!(sv, &vec![2, 3, 4]);
        let sni = &exts.iter().find(|(t, _)| *t == 0x0000).unwrap().1;
        assert!(sni.ends_with(b"example.com"));
        // A hybrid ClientHello no longer fits a typical 1460-byte segment
        // once headers are added: the size middleboxes stumble over.
        assert!(rec.len() > 1300);
    }

    #[test]
    fn tls12_hello_has_no_tls13_extensions() {
        let mut s = spec(&[group::X25519], &[group::X25519]);
        s.version = HelloVersion::Tls12Only;
        let exts = extensions(&s.encode());
        assert!(exts.iter().all(|(t, _)| *t != 0x002b && *t != 0x0033));
        assert!(s.effective_key_shares().is_empty());
    }

    #[test]
    fn empty_key_share_list_is_encoded() {
        let s = spec(&[group::X448], &[group::X448]);
        let exts = extensions(&s.encode());
        let ks = &exts.iter().find(|(t, _)| *t == 0x0033).unwrap().1;
        assert_eq!(ks, &vec![0, 0]);
    }

    fn server_hello_bytes(random: [u8; 32], suite: u16, exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut m = Vec::new();
        put_u16(&mut m, TLS12);
        m.extend_from_slice(&random);
        put_vec8(&mut m, &[7u8; 32]);
        put_u16(&mut m, suite);
        m.push(0);
        let mut e = Vec::new();
        for (t, d) in exts {
            put_ext(&mut e, *t, d);
        }
        put_vec16(&mut m, &e);
        m
    }

    fn record(ct: u8, payload: &[u8]) -> Vec<u8> {
        let mut r = vec![ct, 3, 3];
        put_u16(&mut r, payload.len() as u16);
        r.extend_from_slice(payload);
        r
    }

    fn handshake(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut h = vec![ty];
        put_u24(&mut h, body.len());
        h.extend_from_slice(body);
        h
    }

    #[test]
    fn parses_tls13_server_hello_with_hybrid_share() {
        let mut ks = Vec::new();
        put_u16(&mut ks, group::X25519_MLKEM768);
        put_vec16(&mut ks, &vec![0xab; 1120]);
        let sh =
            parse_server_hello(&server_hello_bytes([1; 32], 0x1301, &[(0x002b, vec![3, 4]), (0x0033, ks)])).unwrap();
        assert_eq!(sh.version(), TLS13);
        assert!(!sh.is_hrr);
        assert_eq!(sh.key_share_group, Some(group::X25519_MLKEM768));
        assert_eq!(sh.key_share_len, Some(1120));
    }

    #[test]
    fn parses_hello_retry_request() {
        let sh = parse_server_hello(&server_hello_bytes(
            HRR_RANDOM,
            0x1302,
            &[(0x002b, vec![3, 4]), (0x0033, vec![0x11, 0xec])],
        ))
        .unwrap();
        assert!(sh.is_hrr);
        assert_eq!(sh.key_share_group, Some(0x11ec));
        assert_eq!(sh.key_share_len, None);
    }

    #[test]
    fn detects_downgrade_sentinel() {
        let mut r = [9u8; 32];
        r[24..].copy_from_slice(&DOWNGRADE_TLS12);
        let sh = parse_server_hello(&server_hello_bytes(r, 0xc02f, &[])).unwrap();
        assert_eq!(sh.version(), TLS12);
        assert_eq!(sh.downgrade_sentinel(), Some("tls12"));
    }

    #[tokio::test]
    async fn reads_alert() {
        let data = record(21, &[2, 40]);
        let mut s = &data[..];
        let f = read_server_flight(&mut s, false, Instant::now() + std::time::Duration::from_secs(1)).await.unwrap();
        assert_eq!(f.first, ServerFirst::Alert { level: 2, description: 40 });
    }

    #[tokio::test]
    async fn reads_fragmented_server_hello_and_tls12_certificate() {
        let sh = server_hello_bytes([3; 32], 0xc02f, &[]);
        let mut cert_body = Vec::new();
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x05];
        let mut list = Vec::new();
        put_u24(&mut list, der.len());
        list.extend_from_slice(&der);
        put_u24(&mut cert_body, list.len());
        cert_body.extend_from_slice(&list);
        let mut hs = handshake(2, &sh);
        hs.extend(handshake(11, &cert_body));
        // Split the handshake stream across two records.
        let (a, b) = hs.split_at(20);
        let mut data = record(22, a);
        data.extend(record(22, b));
        let mut s = &data[..];
        let f = read_server_flight(&mut s, true, Instant::now() + std::time::Duration::from_secs(1)).await.unwrap();
        match f.first {
            ServerFirst::Hello(h) => assert_eq!(h.cipher_suite, 0xc02f),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(f.certificates, vec![der]);
    }

    #[tokio::test]
    async fn non_tls_response_is_reported_with_preview() {
        let data = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".to_vec();
        let mut s = &data[..];
        let err =
            read_server_flight(&mut s, false, Instant::now() + std::time::Duration::from_secs(1)).await.unwrap_err();
        match err {
            ReadFailure::NotTls { preview } => assert!(preview.starts_with("HTTP/1.1 400")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn eof_before_response_is_closed_not_rejection() {
        let data: Vec<u8> = Vec::new();
        let mut s = &data[..];
        let err =
            read_server_flight(&mut s, false, Instant::now() + std::time::Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(err, ReadFailure::Closed { bytes_read: 0 });
    }
}
