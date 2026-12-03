# Coverage and limitations

What KEMtrail tells you is bounded by what it tested, from where it tested it.

- **Vantage point.** Results describe what this scanner saw from its network location. Load balancers, CDNs and TLS-terminating proxies answer instead of the origin. Different backends behind one address, other SNI names, or other listeners may be configured differently. KEMtrail connects to the first address DNS returns and does not test every A/AAAA record; with round-robin DNS, consecutive scans can reach different servers.
- **PQ in TLS means TLS 1.3.** Hybrid and ML-KEM groups are defined for TLS 1.3 only, so endpoints without TLS 1.3 are reported as classical.
- **Groups tested.** standard: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024. thorough adds MLKEM512 and X25519Kyber768Draft00. curveSM2MLKEM768, MLKEM512X25519, SecP256r1MLKEM512 and MLKEM1024X448 are recognized in output but not probed.
- **Raw probes stop at the server's first flight.** They check that the server selected the group and sent a key share of the correct size. They do not verify the ML-KEM ciphertext. Full verification comes only from the rustls handshakes (`tls-modern`, `tls-handshake-pq`, `tls-mldsa`), and rustls implements X25519MLKEM768, SecP256r1MLKEM768, MLKEM768 and MLKEM1024 but not SecP384r1MLKEM1024.
- **Silent servers.** Some servers do not answer at all when a ClientHello offers only groups they don't support. KEMtrail reports these probes as inconclusive, after a timeout, never as "unsupported".
- **Malformed aborts.** If the server aborts the ML-DSA-only handshake at the protocol level after the classical handshake succeeded (one major CDN sends an ApplicationData record before any ServerHello), KEMtrail counts that as "no ML-DSA". Network failures there stay inconclusive.
- **Server preference is sampled, not mapped.** KEMtrail tests a browser-like offer, single-group offers and one HelloRetryRequest scenario, not every client ordering.
- **mTLS servers** may abort the full handshake when no client certificate is sent. The raw probes still assess key exchange, and the server certificate is usually captured before the abort. Servers that require ALPN need `--alpn`.
- **rustls in TLS 1.2** offers only ECDHE suites. Servers limited to RSA or DHE key exchange are assessed through the raw TLS 1.2 probes, which also capture the plaintext TLS 1.2 certificate chain.
- **Authentication.** Chain algorithms, the handshake signature scheme, ML-DSA availability, and whether clients offering only classical signature schemes can connect are observed. For ML-DSA-only servers the chain comes from the ML-DSA handshake. Trust is checked against the Mozilla root store only (no revocation, no OS trust stores). SLH-DSA is recognized in certificates but not probed as a TLS signature scheme.
- **SSH** results come from the server's advertised lists. Only mlkem768x25519-sha256 is exercised, up to the server's reply; the exchange hash and host key signature are not verified. sntrup761 and the NIST-curve ML-KEM variants are reported as advertised. Derived client outcomes use documented OpenSSH defaults.
- **Not covered:** QUIC/HTTP/3, DTLS, IPsec/IKEv2, WireGuard, STARTTLS for LDAP, XMPP, PostgreSQL, MySQL and FTP, RDP, client-side assessment, data-at-rest cryptography. KEMtrail is not a general TLS hardening scanner; it reports only what bears on PQ migration.
- **Discovery** is out of scope by design. Use nmap or masscan and import their XML (`--nmap`), or feed `host:port` lists from any tool (e.g. naabu).
- **Load on targets.** A standard TLS assessment opens about 11 short connections per target; SSH uses 2. Rate-limiting or intrusion detection may notice. OpenSSH's PerSourcePenalties may delay repeated scans of the same host. Only scan systems you are authorized to assess.

---

[← Back to README](../README.md) · [Documentation index](README.md)
