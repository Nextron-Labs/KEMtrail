# KEMtrail findings

NIST IR 8547 (final, October 2026) deprecates quantum-vulnerable key establishment and signatures (RSA, ECDH, ECDSA, EdDSA, finite-field DH) after 2030 and disallows them after 2035. US federal high-value systems must move key establishment by 31 Dec 2030 and signatures by 31 Dec 2031 (EO 14412, OMB M-26-15). The EU roadmap targets high-risk use cases by end of 2030; the UK NCSC targets priority migrations by 2031 and completion by 2035.

## KT-TLS-KX-CLASSICAL: TLS key exchange is classical

Priority: **high**

**Recommendation:** Enable the hybrid group X25519MLKEM768 (TLS 1.3) ahead of the classical groups; on OpenSSL 3.5+ an explicit group/curve list is the usual reason it is missing.

A client that offered a hybrid post-quantum key share still negotiated classical (EC)DH. Traffic recorded today can be decrypted later by an adversary with a cryptographically relevant quantum computer ("harvest now, decrypt later"). That risk applies to data that must stay confidential for years, regardless of when such a computer exists. Key exchange is therefore the first thing to migrate; authentication can follow.

**What to change**

```text
Enable the hybrid group X25519MLKEM768 and list it first, keeping classical groups after it for
clients that do not support it yet:

  OpenSSL 3.5+ (nginx, Apache httpd, HAProxy, Postfix, Dovecot, ... linked against it)
    X25519MLKEM768 is first in OpenSSL's default group list (4.0 also adds SecP256r1MLKEM768).
    An explicit groups/curves setting replaces that default: add the hybrid group or drop the setting.
      nginx    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
               (the default 'auto' keeps OpenSSL's list)
      Apache   SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1
               (EC parameters appended to the certificate file force a single curve and drop PQ)
      HAProxy  ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384
               (needs a build against OpenSSL 3.5+ or AWS-LC)
    Check the library the server is linked against (nginx -V, haproxy -vv), not the CLI's.
  Go       1.24+ enables X25519MLKEM768 by default (1.26 adds the NIST-curve hybrids). If
           tls.Config.CurvePreferences is set, include tls.X25519MLKEM768. Caddy 2.10+: on by default.
  Java     JDK 27+ (JEP 527) offers X25519MLKEM768 by default; check jdk.tls.namedGroups overrides.
  Node.js  v22.20+ and v24.5+ bundle OpenSSL 3.5; ecdhCurve 'auto' keeps the hybrid group.
  Python   up to 3.14, SSLContext.set_ecdh_curve() pins a single group and removes PQ: do not call it.
           3.15 adds SSLContext.set_groups().
  Windows  Schannel ML-KEM groups are disabled by default where available (Enable-TlsEccCurve or the
           ECC Curve Order policy). Availability depends on the Windows build; see Microsoft's list.
  Managed  pick a PQ policy, e.g. AWS ELB ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 (the CLI and
           CloudFormation default ELBSecurityPolicy-2016-08 has none). Cloudflare, Google Cloud load
           balancers and Azure Front Door offer X25519MLKEM768 on the client side by default.

FIPS: X25519MLKEM768 is FIPS-usable when the ML-KEM implementation is validated (RFC 10024 section 5).
SecP256r1MLKEM768 and SecP384r1MLKEM1024 exist for deployments that need both parts FIPS-approved.
CNSA 2.0 (US national security systems) targets ML-KEM-1024; its draft TLS profile uses pure MLKEM1024.

Verify with KEMtrail afterwards: the tls-modern probe should report X25519MLKEM768.
```

**References**

- [RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)
- [OpenSSL: SSL_CTX_set1_groups_list (group list syntax)](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [nginx: ssl_ecdh_curve](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve)
- [Apache httpd: mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)
- [Go 1.26 release notes (crypto/tls)](https://go.dev/doc/go1.26)
- [JEP 527: Post-Quantum Hybrid Key Exchange for TLS 1.3 (JDK 27)](https://openjdk.org/jeps/527)
- [Microsoft: TLS supported groups in Windows](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later)
- [AWS: Application Load Balancer security policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)
- [NIST IR 8547 (final, Oct 2026): Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)


## KT-TLS-NO-TLS13: TLS 1.3 not available, so no PQ key exchange is possible

Priority: **high**

**Recommendation:** Enable TLS 1.3 first, then X25519MLKEM768. This usually means upgrading the TLS library or appliance firmware.

The standardized hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024; RFC 10024) and the pure ML-KEM groups are defined for TLS 1.3 only. An endpoint limited to TLS 1.2 or earlier can only use classical key exchange, which is exposed to harvest-now-decrypt-later attacks. US federal systems must support TLS 1.3 by 2 Jan 2030 (OMB M-26-15).

**What to change**

```text
1. Enable TLS 1.3 in the server or load balancer configuration (e.g. nginx: ssl_protocols TLSv1.2 TLSv1.3;).
2. If the TLS library is too old for TLS 1.3 (e.g. OpenSSL < 1.1.1), upgrade it, ideally straight to a
   version with ML-KEM hybrids (OpenSSL 3.5+, Go 1.24+, JDK 27+, current BoringSSL/AWS-LC/wolfSSL).
3. Then follow KT-TLS-KX-CLASSICAL to enable X25519MLKEM768.
```

**References**

- [RFC 9846: TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html)
- [RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [NIST IR 8547 (final, Oct 2026): Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [OMB M-26-15: Execution of the Migration to Post-Quantum Cryptography](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)


## KT-TLS-KX-PQ-NOT-PREFERRED: PQ group supported but classical negotiated

Priority: **high**

**Recommendation:** Put X25519MLKEM768 first in the server's group preference so that clients offering it get hybrid key exchange.

The server accepts a hybrid or ML-KEM group when it is the only option, but picks a classical group when the client offers both (as browsers do). In practice clients get classical key exchange, so the PQ support adds no protection.

**What to change**

```text
Move the hybrid group to the front of the server's group list. In OpenSSL 3.5+ group lists, groups in
an earlier '/'-separated tuple win over later ones regardless of client order, e.g.
    X25519MLKEM768 / X25519:prime256v1:secp384r1
A list such as 'X25519/X25519MLKEM768' makes the server prefer classical X25519.
On load balancers, choose the policy variant that prefers ML-KEM.
```

**References**

- [OpenSSL: SSL_CTX_set1_groups_list (group list syntax)](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)


## KT-TLS-KX-MODERN-CLIENT-REJECTED: Clients offering X25519MLKEM768 (like current browsers) cannot connect

Priority: **medium**

**Recommendation:** If general client compatibility matters, also enable X25519MLKEM768. If this is a deliberate high-assurance profile (e.g. ML-KEM-1024 only), confirm that all clients support it.

The server accepts some PQ groups, but refused a ClientHello offering X25519MLKEM768 plus classical groups, which is what current browsers, OpenSSL 3.5+, Go and Java clients send. Profiles that allow only SecP384r1MLKEM1024 or MLKEM1024 (for example CNSA 2.0-oriented configurations) behave like this on purpose; elsewhere it is usually an oversight that locks out common clients.

**What to change**

```text
Add X25519MLKEM768 to the group list if broad compatibility is needed (it is the only PQ group IANA
marks Recommended). Otherwise, document the restriction and test the clients that must connect.
```

**References**

- [RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)
- [IETF draft-becker-cnsa2-tls-profile: CNSA 2.0 TLS profile (ML-KEM-1024, ML-DSA-87)](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/)


## KT-TLS-KX-CLASSICAL-FALLBACK: Hybrid PQ key exchange negotiated; classical fallback still accepted

Priority: **low**

**Recommendation:** Keep the fallback while you still have clients without hybrid support; plan when to remove classical-only key exchange.

Clients that support X25519MLKEM768 get hybrid key exchange. Clients that offer only classical groups, or only TLS 1.2, still get classical key exchange. During the transition this is the expected state for most public services. Whether the fallback can be removed depends on your client population, not on the server.

**What to change**

```text
To require PQ key exchange (only once every client that must connect supports it):
  - list only hybrid groups, e.g. OpenSSL: X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024
  - disable TLS 1.2 (hybrid groups exist only in TLS 1.3)
  - roll out per endpoint while watching handshake failures and client telemetry.
Clients that still lack hybrid support include Windows Schannel in its default configuration, Java
before JDK 27, Python/curl/other tools linked against OpenSSL < 3.5, and many embedded devices and
appliances. Keeping classical key exchange for them during a transition period is a deliberate
tradeoff, not a misconfiguration.
```

**References**

- [RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [NIST IR 8547 (final, Oct 2026): Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [OpenSSL: SSL_CTX_set1_groups_list (group list syntax)](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)


## KT-TLS-KX-PQ-REQUIRED: PQ key exchange required in tested scenarios

Priority: **info**

**Recommendation:** No change needed for key exchange. Keep monitoring for clients that fail to connect.

PQ or hybrid key exchange was accepted, and both a classical-only TLS 1.3 offer and TLS 1.2 were rejected. This covers the scenarios KEMtrail tested from its vantage point. Other listeners, SNI names or load-balancer backends may be configured differently.

**What to change**

```text
Nothing to change. Authentication (certificates) is assessed separately.
```

**References**

- [RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)


## KT-TLS-KX-PQ-NEGOTIATED: PQ key exchange observed; part of the picture unknown

Priority: **info**

**Recommendation:** Re-run with a longer timeout or from another vantage point to settle the inconclusive part.

Hybrid or ML-KEM key exchange was observed, but part of the picture (whether classical-only clients are still accepted, or what a modern client negotiates) could not be determined.

**What to change**

```text
See the inconclusive probes listed for this target. Inconclusive is not a negative result.
```

**References**

- [RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)


## KT-TLS12-ACCEPTED: TLS 1.2 accepted (classical key exchange only)

Priority: **low**

**Recommendation:** Keep TLS 1.2 only as long as required clients need it; it cannot carry PQ key exchange.

TLS 1.2 has no standardized post-quantum or hybrid key exchange. Every TLS 1.2 connection uses classical key exchange, even when the server supports hybrid groups in TLS 1.3. TLS 1.3 downgrade protection keeps an active attacker from forcing TLS 1.3-capable clients onto TLS 1.2, so the exposure is limited to clients that only speak TLS 1.2. KEMtrail reports this for every server that also speaks TLS 1.3; servers without TLS 1.3 get KT-TLS-NO-TLS13 instead.

**What to change**

```text
Find out which clients still negotiate TLS 1.2 (server logs: protocol version per connection). Once
they are upgraded, disable it, e.g. nginx: ssl_protocols TLSv1.3;
```

**References**

- [RFC 9846: TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html)
- [NIST IR 8547 (final, Oct 2026): Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)


## KT-TLS12-RSA-KEX: Static RSA key exchange accepted (no forward secrecy)

Priority: **medium**

**Recommendation:** Disable TLS_RSA_* cipher suites; allow only ECDHE suites for TLS 1.2.

With static RSA key transport, the session key is encrypted to the server's long-term RSA key. Anyone who later recovers that one key, with a quantum computer or through a classical compromise, can decrypt every recorded session that used it. With ephemeral (EC)DH each session has to be attacked separately. That makes RSA key exchange the most urgent harvest-now-decrypt-later exposure in TLS 1.2.

**What to change**

```text
Remove RSA key-exchange suites (TLS_RSA_WITH_*) from the cipher configuration, e.g. OpenSSL cipher
string 'ECDHE+AESGCM:ECDHE+CHACHA20', and keep TLS 1.3 enabled. Check for legacy clients that only
support RSA key exchange before removing them.
```

**References**

- [RFC 9846: TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html)
- [NIST IR 8547 (final, Oct 2026): Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)


## KT-TLS-KX-NO-HRR-UPGRADE: Clients advertising X25519MLKEM768 without a key share are not upgraded

Priority: **info**

**Recommendation:** Consider making the server prefer the hybrid group strongly enough to send a HelloRetryRequest.

Some clients list X25519MLKEM768 in supported_groups but send only an X25519 key share, to keep the first ClientHello small. The server accepted the classical share instead of asking for a retry (HelloRetryRequest) with the hybrid group, so those clients get classical key exchange. A retry costs a round trip, which is why many servers avoid it by default; current browsers send the hybrid share up front and are not affected.

**What to change**

```text
OpenSSL 3.5+: put the hybrid group in its own, earlier tuple, e.g. 'X25519MLKEM768 / X25519:prime256v1'.
Weigh the extra round trip against the benefit for your client mix.
```

**References**

- [OpenSSL: SSL_CTX_set1_groups_list (group list syntax)](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [RFC 9846: TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html)


## KT-TLS-KX-OBSOLETE-KYBER: Obsolete pre-standard Kyber group still accepted

Priority: **low**

**Recommendation:** Remove X25519Kyber768Draft00 once no clients depend on it; use X25519MLKEM768 instead.

X25519Kyber768Draft00 (0x6399) was an experimental code point used before ML-KEM was standardized. IANA now marks it obsolete and discouraged (obsoleted by RFC 10024), and browsers have removed it.

**What to change**

```text
Remove the draft group from the server's group list and keep X25519MLKEM768.
```

**References**

- [RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)


## KT-TLS-LARGE-HELLO-FAILS: Large (PQ) ClientHellos appear to fail on the network path

Priority: **medium**

**Recommendation:** Check middleboxes (firewalls, IPS, TLS inspection, load balancers) for ClientHello size or fragmentation limits.

A hybrid key share adds about 1.2 KB, which pushes the ClientHello past one TCP segment. Some middleboxes and servers read only the first segment and then fail. Clients that send hybrid key shares (current browsers) may then fail to connect or fall back. KEMtrail saw every large ClientHello fail at the transport level while small ones were answered; it cannot tell which device on the path is responsible.

**What to change**

```text
1. Re-test from a different network vantage point to see whether the server or the path is at fault.
2. Check firewall/IPS/TLS-inspection firmware for known issues with large or split ClientHellos
   (tldr.fail lists affected products) and update it.
3. Test the origin directly, bypassing load balancers, to isolate the component.
```

**References**

- [tldr.fail: large ClientHello compatibility issues](https://tldr.fail/)
- [Cloudflare: automatic PQ key exchange for origins](https://blog.cloudflare.com/automatic-key-exchange-for-origins/)


## KT-TLS-AUTH-CLASSICAL: Server authentication uses classical signatures

Priority: **medium**

**Recommendation:** Plan the certificate migration: inventory, automated issuance, crypto agility. Key exchange comes first; PQ authentication is not urgent in the same way.

The certificate chain and handshake signature use RSA, ECDSA or EdDSA. A quantum attacker could forge these, but only in real time, after a cryptographically relevant quantum computer exists; recorded traffic does not become forgeable after the fact. That is why authentication comes after key exchange. It still needs long lead times: CAs, clients, HSMs and trust stores all have to change.

**What to change**

```text
- Public WebPKI: no publicly trusted ML-DSA TLS certificates exist yet. Chrome plans PQ authentication
  through Merkle Tree Certificates rather than PQ X.509 in its root store. Prepare by automating
  issuance and renewal (ACME), so switching algorithms becomes a configuration change.
- Private PKI (internal services, mTLS, devices): evaluate ML-DSA (RFC 9881) or composite ML-DSA
  (RFC 10073) certificates with TLS stacks that support them (e.g. OpenSSL 3.5+). Serve them alongside
  classical certificates; the server picks by the client's signature_algorithms.
- Replace long-lived trust anchors (root and intermediate CAs, firmware signing keys) first; they take
  the longest.

```

**References**

- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 9881: ML-DSA in the Internet X.509 PKI](https://www.rfc-editor.org/rfc/rfc9881.html)
- [RFC 10073: Composite ML-DSA for X.509](https://www.rfc-editor.org/rfc/rfc10073.html)
- [IETF draft-ietf-tls-mldsa: ML-DSA in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)
- [Google: Chrome's plan for PQ HTTPS authentication (Merkle Tree Certificates)](https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/)
- [NIST IR 8547 (final, Oct 2026): Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)


## KT-TLS-AUTH-PQ: PQ algorithms in server authentication

Priority: **info**

**Recommendation:** Make sure the clients that must connect support the PQ chain, or serve a classical chain alongside it.

The server presented a certificate chain that uses post-quantum or composite signature algorithms.

**What to change**

```text
No change needed. Keep a classical chain available for clients without PQ signature support if required.
```

**References**

- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 9881: ML-DSA in the Internet X.509 PKI](https://www.rfc-editor.org/rfc/rfc9881.html)
- [RFC 10073: Composite ML-DSA for X.509](https://www.rfc-editor.org/rfc/rfc10073.html)
- [IETF draft-ietf-tls-mldsa: ML-DSA in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)


## KT-TLS-AUTH-PQ-ONLY: Only clients that offer ML-DSA can connect

Priority: **medium**

**Recommendation:** If clients without ML-DSA support must connect (all major browsers today), also serve a classical certificate; otherwise confirm that every client supports ML-DSA.

The server completed a handshake only when the client offered ML-DSA signature schemes. A browser-like client, which offers only classical signature schemes, was refused even though its key exchange groups are accepted. This is a valid choice for private PKIs whose clients all support ML-DSA (e.g. OpenSSL 3.5+ based clients). Everywhere else it locks out current browsers and most TLS libraries, which do not offer ML-DSA yet.

**What to change**

```text
Serve the ML-DSA chain alongside a classical one and let the server choose by the client's
signature_algorithms, e.g. OpenSSL s_server -cert/-key plus -dcert/-dkey, or two certificate
directives in nginx/Apache built against OpenSSL 3.5+. Check client support before removing the
classical chain.
```

**References**

- [IETF draft-ietf-tls-mldsa: ML-DSA in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)
- [RFC 9881: ML-DSA in the Internet X.509 PKI](https://www.rfc-editor.org/rfc/rfc9881.html)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)


## KT-TLS-AUTH-MLDSA-AVAILABLE: ML-DSA certificate available to clients that ask for it

Priority: **info**

**Recommendation:** No action needed; this is a dual-certificate setup.

When the client offered only ML-DSA signature schemes, the server authenticated with ML-DSA. Clients that offer classical schemes get the classical certificate.

**What to change**

```text
No change needed.
```

**References**

- [IETF draft-ietf-tls-mldsa: ML-DSA in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)
- [RFC 9881: ML-DSA in the Internet X.509 PKI](https://www.rfc-editor.org/rfc/rfc9881.html)


## KT-SSH-KX-CLASSICAL: SSH key exchange is classical

Priority: **high**

**Recommendation:** Upgrade to an SSH server with mlkem768x25519-sha256 (OpenSSH 9.9+, default from 10.0) and make sure KexAlgorithms includes it.

The server offers only classical key exchange (curve25519, ECDH, finite-field DH). Recorded SSH sessions, including everything typed or transferred, are exposed to harvest-now-decrypt-later attacks. OpenSSH 10.1+ clients warn about this on every connection.

**What to change**

```text
OpenSSH 10.0+ uses mlkem768x25519-sha256 by default. An explicit KexAlgorithms line in sshd_config
replaces the default. In SSH the client's preference decides, so on the server what matters is that
the PQ algorithms are listed:
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
OpenSSH 9.0-9.8 can offer sntrup761x25519-sha512@openssh.com as an interim step.
Other servers with ML-KEM hybrids: Dropbear 2025.87, libssh 0.12, wolfSSH 1.5, Apache MINA SSHD
2.15, Erlang/OTP 28.4. For appliances, ask the vendor for firmware with PQ key exchange.
```

**References**

- [OpenSSH: post-quantum cryptography](https://www.openssh.com/pq.html)
- [OpenSSH release notes](https://www.openssh.com/releasenotes.html)
- [sshd_config(5)](https://man.openbsd.org/sshd_config)
- [RFC 10042: PQ/T hybrid key exchange with ML-KEM in SSH](https://www.rfc-editor.org/rfc/rfc10042.html)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)


## KT-SSH-KX-CLASSICAL-FALLBACK: SSH hybrid PQ key exchange offered; classical still offered

Priority: **low**

**Recommendation:** Keep classical algorithms only as long as older clients need them.

In SSH the client's preference decides which key exchange is used. Current OpenSSH clients pick hybrid PQ key exchange from this server; clients without PQ support fall back to the classical algorithms the server still offers.

**What to change**

```text
Once every client supports PQ key exchange (OpenSSH 9.0+ for sntrup761, 9.9+ for ML-KEM), restrict
the server:
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
Automation clients are often last to gain support: libssh2 has no PQ key exchange; Paramiko needs
5.1+, Go x/crypto/ssh v0.38+, PuTTY 0.83+ for ML-KEM. OpenSSH 10.6 sshd can log clients that use
non-PQ key exchange (WarnWeakCrypto), which helps find them.
```

**References**

- [OpenSSH: post-quantum cryptography](https://www.openssh.com/pq.html)
- [sshd_config(5)](https://man.openbsd.org/sshd_config)
- [RFC 10042: PQ/T hybrid key exchange with ML-KEM in SSH](https://www.rfc-editor.org/rfc/rfc10042.html)


## KT-SSH-KX-PQ-REQUIRED: SSH requires hybrid PQ key exchange

Priority: **info**

**Recommendation:** No change needed for key exchange.

The server advertises only hybrid PQ key exchange algorithms.

**What to change**

```text
Nothing to change.
```

**References**

- [OpenSSH: post-quantum cryptography](https://www.openssh.com/pq.html)
- [RFC 10042: PQ/T hybrid key exchange with ML-KEM in SSH](https://www.rfc-editor.org/rfc/rfc10042.html)


## KT-SSH-KX-NO-MLKEM: SSH PQ key exchange only via sntrup761 (not ML-KEM)

Priority: **low**

**Recommendation:** Add mlkem768x25519-sha256 (OpenSSH 9.9+) alongside sntrup761x25519-sha512.

sntrup761x25519-sha512 (RFC 9941) is a hybrid PQ key exchange and protects against harvest-now-decrypt-later attacks, but Streamlined NTRU Prime is not a NIST-standardized algorithm. Environments that must use FIPS 203 ML-KEM need mlkem768x25519-sha256 or the NIST-curve variants (RFC 10042).

**What to change**

```text
Upgrade to OpenSSH 9.9+ (or another implementation with RFC 10042 support) and add mlkem768x25519-sha256 to KexAlgorithms.
```

**References**

- [OpenSSH: post-quantum cryptography](https://www.openssh.com/pq.html)
- [RFC 10042: PQ/T hybrid key exchange with ML-KEM in SSH](https://www.rfc-editor.org/rfc/rfc10042.html)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)


## KT-SSH-AUTH-CLASSICAL: SSH host keys are classical

Priority: **low**

**Recommendation:** Keep classical host keys for now; consider adding a composite ML-DSA host key (OpenSSH 10.6+) once your clients support it.

SSH host authentication uses classical signatures (Ed25519, ECDSA, RSA). As with TLS, forging them requires a quantum computer at connection time, so recorded sessions are not affected. OpenSSH 10.6 added ssh-mldsa44-ed25519, a composite ML-DSA-44 + Ed25519 host key (IETF draft, not yet an RFC).

**What to change**

```text
Inventory host keys and what pins them (known_hosts, SSH certificate authorities), so keys can be
rotated quickly. With OpenSSH 10.6+, a composite host key can be added next to the Ed25519 key
(ssh-keygen -t mldsa44-ed25519 plus a HostKey line); clients that do not support it keep using the
classical key.
```

**References**

- [OpenSSH release notes](https://www.openssh.com/releasenotes.html)
- [IETF draft-ietf-sshm-composite-sigs: composite ML-DSA host keys for SSH](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)


## KT-SSH-AUTH-PQ: SSH PQ host key algorithm offered

Priority: **info**

**Recommendation:** No change needed; clients that support the PQ host key algorithm can use it.

The server offers a PQ or composite (PQ + classical) host key algorithm, e.g. ssh-mldsa44-ed25519. Which host key algorithm is used depends on the client's preference and on known_hosts entries.

**What to change**

```text
No change needed.
```

**References**

- [IETF draft-ietf-sshm-composite-sigs: composite ML-DSA host keys for SSH](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/)
- [OpenSSH release notes](https://www.openssh.com/releasenotes.html)


## KT-TARGET-UNREACHABLE: Target not reachable

Priority: **info**

**Recommendation:** Check the address, port and firewall rules from the scanner's network location, then re-scan.

KEMtrail could not resolve the name or open a TCP connection. Nothing is known about this service's cryptography. This is not evidence about PQ support.

**What to change**

```text
Verify reachability (e.g. nc -vz host port) from the scanning host, or increase --connect-timeout.
```


## KT-TARGET-NOT-TLS: Service did not answer with TLS

Priority: **info**

**Recommendation:** Check the port and protocol. For STARTTLS services use smtp://, imap:// or pop3:// (or --protocol).

The service answered, but not with TLS. Nothing is known about its cryptography.

**What to change**

```text
Specify the correct protocol for the target, or remove it from the target list.
```


## KT-TARGET-NOT-SSH: Service did not answer with SSH

Priority: **info**

**Recommendation:** Check the port and protocol for this target.

The service answered, but not with an SSH identification string.

**What to change**

```text
Specify the correct protocol for the target, or remove it from the target list.
```


## KT-TARGET-STARTTLS-FAILED: STARTTLS negotiation failed

Priority: **info**

**Recommendation:** Check that the service offers STARTTLS on this port and that the scanner may use it.

The plaintext protocol phase did not reach the point where TLS starts, so TLS was not assessed.

**What to change**

```text
Check the server's STARTTLS configuration, or use the implicit-TLS port (465, 993, 995) instead.
```


## KT-SCAN-INCONCLUSIVE: Some probes were inconclusive

Priority: **info**

**Recommendation:** Re-scan with a longer --timeout and more --retries, or from another vantage point.

Some probes ended in timeouts, connection resets, silent connection closes or unexpected responses. KEMtrail does not treat these as negative answers. The conclusions shown for this target are limited to what the conclusive probes established.

**What to change**

```text
Inspect the listed probes in the JSON output (field `probes`). Rate limiting, IPS rules and unreliable
network paths are common causes.
```


