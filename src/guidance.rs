//! Finding catalog: titles, priorities, explanations, remediation and references.
//!
//! The per-target `detail` of a finding says what was observed; this catalog
//! says why it matters and what to change. `kemtrail explain <ID>` prints an
//! entry, `kemtrail explain --all` prints the whole catalog.
//!
//! Facts were checked against the referenced sources in December 2026.

use serde::Serialize;

use crate::assess::{Area, Priority};

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Reference {
    pub title: &'static str,
    pub url: &'static str,
}

pub struct Entry {
    pub id: &'static str,
    pub priority: Priority,
    pub area: Area,
    pub title: &'static str,
    /// One- or two-sentence action, shown with every finding.
    pub recommendation: &'static str,
    /// Why this matters.
    pub explanation: &'static str,
    /// Concrete steps and configuration examples.
    pub remediation: &'static str,
    pub references: &'static [Reference],
}

const fn r(title: &'static str, url: &'static str) -> Reference {
    Reference { title, url }
}

pub const FIPS203: Reference = r("NIST FIPS 203: ML-KEM", "https://csrc.nist.gov/pubs/fips/203/final");
pub const FIPS204: Reference = r("NIST FIPS 204: ML-DSA", "https://csrc.nist.gov/pubs/fips/204/final");
pub const IR8547: Reference = r(
    "NIST IR 8547 (final, Oct 2026): Transition to Post-Quantum Cryptography Standards",
    "https://csrc.nist.gov/pubs/ir/8547/final",
);
pub const RFC10024: Reference = r(
    "RFC 10024: Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3",
    "https://www.rfc-editor.org/rfc/rfc10024.html",
);
pub const TLS_MLDSA: Reference =
    r("IETF draft-ietf-tls-mldsa: ML-DSA in TLS 1.3", "https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/");
pub const IANA_GROUPS: Reference = r(
    "IANA TLS Supported Groups registry",
    "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8",
);
pub const OPENSSL_GROUPS: Reference = r(
    "OpenSSL: SSL_CTX_set1_groups_list (group list syntax)",
    "https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/",
);
pub const NGINX_CURVE: Reference =
    r("nginx: ssl_ecdh_curve", "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve");
pub const APACHE_SSL: Reference = r("Apache httpd: mod_ssl", "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html");
pub const GO_TLS: Reference = r("Go 1.26 release notes (crypto/tls)", "https://go.dev/doc/go1.26");
pub const JEP527: Reference =
    r("JEP 527: Post-Quantum Hybrid Key Exchange for TLS 1.3 (JDK 27)", "https://openjdk.org/jeps/527");
pub const WINDOWS_GROUPS: Reference = r(
    "Microsoft: TLS supported groups in Windows",
    "https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later",
);
pub const AWS_ELB: Reference = r(
    "AWS: Application Load Balancer security policies",
    "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html",
);
pub const TLDR_FAIL: Reference = r("tldr.fail: large ClientHello compatibility issues", "https://tldr.fail/");
pub const CF_ORIGINS: Reference = r(
    "Cloudflare: automatic PQ key exchange for origins",
    "https://blog.cloudflare.com/automatic-key-exchange-for-origins/",
);
pub const RFC9846: Reference = r("RFC 9846: TLS 1.3", "https://www.rfc-editor.org/rfc/rfc9846.html");
pub const OPENSSH_PQ: Reference = r("OpenSSH: post-quantum cryptography", "https://www.openssh.com/pq.html");
pub const OPENSSH_RELNOTES: Reference = r("OpenSSH release notes", "https://www.openssh.com/releasenotes.html");
pub const SSHD_CONFIG: Reference = r("sshd_config(5)", "https://man.openbsd.org/sshd_config");
pub const RFC10042: Reference =
    r("RFC 10042: PQ/T hybrid key exchange with ML-KEM in SSH", "https://www.rfc-editor.org/rfc/rfc10042.html");
pub const RFC9881: Reference =
    r("RFC 9881: ML-DSA in the Internet X.509 PKI", "https://www.rfc-editor.org/rfc/rfc9881.html");
pub const RFC10073: Reference =
    r("RFC 10073: Composite ML-DSA for X.509", "https://www.rfc-editor.org/rfc/rfc10073.html");
pub const CHROME_MTC: Reference = r(
    "Google: Chrome's plan for PQ HTTPS authentication (Merkle Tree Certificates)",
    "https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/",
);
pub const SSH_COMPOSITE: Reference = r(
    "IETF draft-ietf-sshm-composite-sigs: composite ML-DSA host keys for SSH",
    "https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/",
);
pub const OMB_M2615: Reference = r(
    "OMB M-26-15: Execution of the Migration to Post-Quantum Cryptography",
    "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf",
);
pub const CNSA2_TLS: Reference = r(
    "IETF draft-becker-cnsa2-tls-profile: CNSA 2.0 TLS profile (ML-KEM-1024, ML-DSA-87)",
    "https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/",
);

const TLS_ENABLE_HYBRID: &str = "\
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

Verify with KEMtrail afterwards: the tls-modern probe should report X25519MLKEM768.";

const TLS_REQUIRE_PQ: &str = "\
To require PQ key exchange (only once every client that must connect supports it):
  - list only hybrid groups, e.g. OpenSSL: X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024
  - disable TLS 1.2 (hybrid groups exist only in TLS 1.3)
  - roll out per endpoint while watching handshake failures and client telemetry.
Clients that still lack hybrid support include Windows Schannel in its default configuration, Java
before JDK 27, Python/curl/other tools linked against OpenSSL < 3.5, and many embedded devices and
appliances. Keeping classical key exchange for them during a transition period is a deliberate
tradeoff, not a misconfiguration.";

const TIMELINE: &str = "\
NIST IR 8547 (final, October 2026) deprecates quantum-vulnerable key establishment and signatures
(RSA, ECDH, ECDSA, EdDSA, finite-field DH) after 2030 and disallows them after 2035. US federal
high-value systems must move key establishment by 31 Dec 2030 and signatures by 31 Dec 2031
(EO 14412, OMB M-26-15). The EU roadmap targets high-risk use cases by end of 2030; the UK NCSC
targets priority migrations by 2031 and completion by 2035.";

pub static CATALOG: &[Entry] = &[
    Entry {
        id: "KT-TLS-KX-CLASSICAL",
        priority: Priority::High,
        area: Area::KeyExchange,
        title: "TLS key exchange is classical",
        recommendation: "Enable the hybrid group X25519MLKEM768 (TLS 1.3) ahead of the classical groups; on OpenSSL 3.5+ an explicit group/curve list is the usual reason it is missing.",
        explanation: "\
A client that offered a hybrid post-quantum key share still negotiated classical (EC)DH. Traffic
recorded today can be decrypted later by an adversary with a cryptographically relevant quantum
computer (\"harvest now, decrypt later\"). That risk applies to data that must stay confidential for
years, regardless of when such a computer exists. Key exchange is therefore the first thing to
migrate; authentication can follow.",
        remediation: TLS_ENABLE_HYBRID,
        references: &[RFC10024, FIPS203, IANA_GROUPS, OPENSSL_GROUPS, NGINX_CURVE, APACHE_SSL, GO_TLS, JEP527, WINDOWS_GROUPS, AWS_ELB, IR8547],
    },
    Entry {
        id: "KT-TLS-NO-TLS13",
        priority: Priority::High,
        area: Area::KeyExchange,
        title: "TLS 1.3 not available, so no PQ key exchange is possible",
        recommendation: "Enable TLS 1.3 first, then X25519MLKEM768. This usually means upgrading the TLS library or appliance firmware.",
        explanation: "\
The standardized hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024; RFC 10024) and
the pure ML-KEM groups are defined for TLS 1.3 only. An endpoint limited to TLS 1.2 or earlier can
only use classical key exchange, which is exposed to harvest-now-decrypt-later attacks. US federal
systems must support TLS 1.3 by 2 Jan 2030 (OMB M-26-15).",
        remediation: "\
1. Enable TLS 1.3 in the server or load balancer configuration (e.g. nginx: ssl_protocols TLSv1.2 TLSv1.3;).
2. If the TLS library is too old for TLS 1.3 (e.g. OpenSSL < 1.1.1), upgrade it, ideally straight to a
   version with ML-KEM hybrids (OpenSSL 3.5+, Go 1.24+, JDK 27+, current BoringSSL/AWS-LC/wolfSSL).
3. Then follow KT-TLS-KX-CLASSICAL to enable X25519MLKEM768.",
        references: &[RFC9846, RFC10024, IR8547, OMB_M2615],
    },
    Entry {
        id: "KT-TLS-KX-PQ-NOT-PREFERRED",
        priority: Priority::High,
        area: Area::KeyExchange,
        title: "PQ group supported but classical negotiated",
        recommendation: "Put X25519MLKEM768 first in the server's group preference so that clients offering it get hybrid key exchange.",
        explanation: "\
The server accepts a hybrid or ML-KEM group when it is the only option, but picks a classical group
when the client offers both (as browsers do). In practice clients get classical key exchange, so the
PQ support adds no protection.",
        remediation: "\
Move the hybrid group to the front of the server's group list. In OpenSSL 3.5+ group lists, groups in
an earlier '/'-separated tuple win over later ones regardless of client order, e.g.
    X25519MLKEM768 / X25519:prime256v1:secp384r1
A list such as 'X25519/X25519MLKEM768' makes the server prefer classical X25519.
On load balancers, choose the policy variant that prefers ML-KEM.",
        references: &[OPENSSL_GROUPS, RFC10024],
    },
    Entry {
        id: "KT-TLS-KX-MODERN-CLIENT-REJECTED",
        priority: Priority::Medium,
        area: Area::KeyExchange,
        title: "Clients offering X25519MLKEM768 (like current browsers) cannot connect",
        recommendation: "If general client compatibility matters, also enable X25519MLKEM768. If this is a deliberate high-assurance profile (e.g. ML-KEM-1024 only), confirm that all clients support it.",
        explanation: "\
The server accepts some PQ groups, but refused a ClientHello offering X25519MLKEM768 plus classical
groups, which is what current browsers, OpenSSL 3.5+, Go and Java clients send. Profiles that allow
only SecP384r1MLKEM1024 or MLKEM1024 (for example CNSA 2.0-oriented configurations) behave like this
on purpose; elsewhere it is usually an oversight that locks out common clients.",
        remediation: "\
Add X25519MLKEM768 to the group list if broad compatibility is needed (it is the only PQ group IANA
marks Recommended). Otherwise, document the restriction and test the clients that must connect.",
        references: &[RFC10024, IANA_GROUPS, CNSA2_TLS],
    },
    Entry {
        id: "KT-TLS-KX-CLASSICAL-FALLBACK",
        priority: Priority::Low,
        area: Area::KeyExchange,
        title: "Hybrid PQ key exchange negotiated; classical fallback still accepted",
        recommendation: "Keep the fallback while you still have clients without hybrid support; plan when to remove classical-only key exchange.",
        explanation: "\
Clients that support X25519MLKEM768 get hybrid key exchange. Clients that offer only classical
groups, or only TLS 1.2, still get classical key exchange. During the transition this is the expected
state for most public services. Whether the fallback can be removed depends on your client
population, not on the server.",
        remediation: TLS_REQUIRE_PQ,
        references: &[RFC10024, IR8547, OPENSSL_GROUPS],
    },
    Entry {
        id: "KT-TLS-KX-PQ-REQUIRED",
        priority: Priority::Info,
        area: Area::KeyExchange,
        title: "PQ key exchange required in tested scenarios",
        recommendation: "No change needed for key exchange. Keep monitoring for clients that fail to connect.",
        explanation: "\
PQ or hybrid key exchange was accepted, and both a classical-only TLS 1.3 offer and TLS 1.2 were
rejected. This covers the scenarios KEMtrail tested from its vantage point. Other listeners, SNI
names or load-balancer backends may be configured differently.",
        remediation: "Nothing to change. Authentication (certificates) is assessed separately.",
        references: &[RFC10024],
    },
    Entry {
        id: "KT-TLS-KX-PQ-NEGOTIATED",
        priority: Priority::Info,
        area: Area::KeyExchange,
        title: "PQ key exchange observed; part of the picture unknown",
        recommendation: "Re-run with a longer timeout or from another vantage point to settle the inconclusive part.",
        explanation: "\
Hybrid or ML-KEM key exchange was observed, but part of the picture (whether classical-only clients
are still accepted, or what a modern client negotiates) could not be determined.",
        remediation: "See the inconclusive probes listed for this target. Inconclusive is not a negative result.",
        references: &[RFC10024],
    },
    Entry {
        id: "KT-TLS12-ACCEPTED",
        priority: Priority::Low,
        area: Area::Protocol,
        title: "TLS 1.2 accepted (classical key exchange only)",
        recommendation: "Keep TLS 1.2 only as long as required clients need it; it cannot carry PQ key exchange.",
        explanation: "\
TLS 1.2 has no standardized post-quantum or hybrid key exchange. Every TLS 1.2 connection uses
classical key exchange, even when the server supports hybrid groups in TLS 1.3. TLS 1.3 downgrade
protection keeps an active attacker from forcing TLS 1.3-capable clients onto TLS 1.2, so the exposure
is limited to clients that only speak TLS 1.2. KEMtrail reports this for every server that also speaks
TLS 1.3; servers without TLS 1.3 get KT-TLS-NO-TLS13 instead.",
        remediation: "\
Find out which clients still negotiate TLS 1.2 (server logs: protocol version per connection). Once
they are upgraded, disable it, e.g. nginx: ssl_protocols TLSv1.3;",
        references: &[RFC9846, IR8547],
    },
    Entry {
        id: "KT-TLS12-RSA-KEX",
        priority: Priority::Medium,
        area: Area::KeyExchange,
        title: "Static RSA key exchange accepted (no forward secrecy)",
        recommendation: "Disable TLS_RSA_* cipher suites; allow only ECDHE suites for TLS 1.2.",
        explanation: "\
With static RSA key transport, the session key is encrypted to the server's long-term RSA key. Anyone
who later recovers that one key, with a quantum computer or through a classical compromise, can decrypt
every recorded session that used it. With ephemeral (EC)DH each session has to be attacked separately.
That makes RSA key exchange the most urgent harvest-now-decrypt-later exposure in TLS 1.2.",
        remediation: "\
Remove RSA key-exchange suites (TLS_RSA_WITH_*) from the cipher configuration, e.g. OpenSSL cipher
string 'ECDHE+AESGCM:ECDHE+CHACHA20', and keep TLS 1.3 enabled. Check for legacy clients that only
support RSA key exchange before removing them.",
        references: &[RFC9846, IR8547],
    },
    Entry {
        id: "KT-TLS-KX-NO-HRR-UPGRADE",
        priority: Priority::Info,
        area: Area::KeyExchange,
        title: "Clients advertising X25519MLKEM768 without a key share are not upgraded",
        recommendation: "Consider making the server prefer the hybrid group strongly enough to send a HelloRetryRequest.",
        explanation: "\
Some clients list X25519MLKEM768 in supported_groups but send only an X25519 key share, to keep the
first ClientHello small. The server accepted the classical share instead of asking for a retry
(HelloRetryRequest) with the hybrid group, so those clients get classical key exchange. A retry costs
a round trip, which is why many servers avoid it by default; current browsers send the hybrid share
up front and are not affected.",
        remediation: "\
OpenSSL 3.5+: put the hybrid group in its own, earlier tuple, e.g. 'X25519MLKEM768 / X25519:prime256v1'.
Weigh the extra round trip against the benefit for your client mix.",
        references: &[OPENSSL_GROUPS, RFC9846],
    },
    Entry {
        id: "KT-TLS-KX-OBSOLETE-KYBER",
        priority: Priority::Low,
        area: Area::KeyExchange,
        title: "Obsolete pre-standard Kyber group still accepted",
        recommendation: "Remove X25519Kyber768Draft00 once no clients depend on it; use X25519MLKEM768 instead.",
        explanation: "\
X25519Kyber768Draft00 (0x6399) was an experimental code point used before ML-KEM was standardized.
IANA now marks it obsolete and discouraged (obsoleted by RFC 10024), and browsers have removed it.",
        remediation: "Remove the draft group from the server's group list and keep X25519MLKEM768.",
        references: &[RFC10024, IANA_GROUPS],
    },
    Entry {
        id: "KT-TLS-LARGE-HELLO-FAILS",
        priority: Priority::Medium,
        area: Area::KeyExchange,
        title: "Large (PQ) ClientHellos appear to fail on the network path",
        recommendation: "Check middleboxes (firewalls, IPS, TLS inspection, load balancers) for ClientHello size or fragmentation limits.",
        explanation: "\
A hybrid key share adds about 1.2 KB, which pushes the ClientHello past one TCP segment. Some
middleboxes and servers read only the first segment and then fail. Clients that send hybrid key shares
(current browsers) may then fail to connect or fall back. KEMtrail saw every large ClientHello fail at
the transport level while small ones were answered; it cannot tell which device on the path is
responsible.",
        remediation: "\
1. Re-test from a different network vantage point to see whether the server or the path is at fault.
2. Check firewall/IPS/TLS-inspection firmware for known issues with large or split ClientHellos
   (tldr.fail lists affected products) and update it.
3. Test the origin directly, bypassing load balancers, to isolate the component.",
        references: &[TLDR_FAIL, CF_ORIGINS],
    },
    Entry {
        id: "KT-TLS-AUTH-CLASSICAL",
        priority: Priority::Medium,
        area: Area::Authentication,
        title: "Server authentication uses classical signatures",
        recommendation: "Plan the certificate migration: inventory, automated issuance, crypto agility. Key exchange comes first; PQ authentication is not urgent in the same way.",
        explanation: "\
The certificate chain and handshake signature use RSA, ECDSA or EdDSA. A quantum attacker could forge
these, but only in real time, after a cryptographically relevant quantum computer exists; recorded
traffic does not become forgeable after the fact. That is why authentication comes after key exchange.
It still needs long lead times: CAs, clients, HSMs and trust stores all have to change.",
        remediation: "\
- Public WebPKI: no publicly trusted ML-DSA TLS certificates exist yet. Chrome plans PQ authentication
  through Merkle Tree Certificates rather than PQ X.509 in its root store. Prepare by automating
  issuance and renewal (ACME), so switching algorithms becomes a configuration change.
- Private PKI (internal services, mTLS, devices): evaluate ML-DSA (RFC 9881) or composite ML-DSA
  (RFC 10073) certificates with TLS stacks that support them (e.g. OpenSSL 3.5+). Serve them alongside
  classical certificates; the server picks by the client's signature_algorithms.
- Replace long-lived trust anchors (root and intermediate CAs, firmware signing keys) first; they take
  the longest.
",
        references: &[FIPS204, RFC9881, RFC10073, TLS_MLDSA, CHROME_MTC, IR8547],
    },
    Entry {
        id: "KT-TLS-AUTH-PQ",
        priority: Priority::Info,
        area: Area::Authentication,
        title: "PQ algorithms in server authentication",
        recommendation: "Make sure the clients that must connect support the PQ chain, or serve a classical chain alongside it.",
        explanation: "The server presented a certificate chain that uses post-quantum or composite signature algorithms.",
        remediation: "No change needed. Keep a classical chain available for clients without PQ signature support if required.",
        references: &[FIPS204, RFC9881, RFC10073, TLS_MLDSA],
    },
    Entry {
        id: "KT-TLS-AUTH-PQ-ONLY",
        priority: Priority::Medium,
        area: Area::Authentication,
        title: "Only clients that offer ML-DSA can connect",
        recommendation: "If clients without ML-DSA support must connect (all major browsers today), also serve a classical certificate; otherwise confirm that every client supports ML-DSA.",
        explanation: "\
The server completed a handshake only when the client offered ML-DSA signature schemes. A
browser-like client, which offers only classical signature schemes, was refused even though its key
exchange groups are accepted. This is a valid choice for private PKIs whose clients all support ML-DSA
(e.g. OpenSSL 3.5+ based clients). Everywhere else it locks out current browsers and most TLS
libraries, which do not offer ML-DSA yet.",
        remediation: "\
Serve the ML-DSA chain alongside a classical one and let the server choose by the client's
signature_algorithms, e.g. OpenSSL s_server -cert/-key plus -dcert/-dkey, or two certificate
directives in nginx/Apache built against OpenSSL 3.5+. Check client support before removing the
classical chain.",
        references: &[TLS_MLDSA, RFC9881, FIPS204],
    },
    Entry {
        id: "KT-TLS-AUTH-MLDSA-AVAILABLE",
        priority: Priority::Info,
        area: Area::Authentication,
        title: "ML-DSA certificate available to clients that ask for it",
        recommendation: "No action needed; this is a dual-certificate setup.",
        explanation: "\
When the client offered only ML-DSA signature schemes, the server authenticated with ML-DSA. Clients
that offer classical schemes get the classical certificate.",
        remediation: "No change needed.",
        references: &[TLS_MLDSA, RFC9881],
    },
    Entry {
        id: "KT-SSH-KX-CLASSICAL",
        priority: Priority::High,
        area: Area::KeyExchange,
        title: "SSH key exchange is classical",
        recommendation: "Upgrade to an SSH server with mlkem768x25519-sha256 (OpenSSH 9.9+, default from 10.0) and make sure KexAlgorithms includes it.",
        explanation: "\
The server offers only classical key exchange (curve25519, ECDH, finite-field DH). Recorded SSH
sessions, including everything typed or transferred, are exposed to harvest-now-decrypt-later
attacks. OpenSSH 10.1+ clients warn about this on every connection.",
        remediation: "\
OpenSSH 10.0+ uses mlkem768x25519-sha256 by default. An explicit KexAlgorithms line in sshd_config
replaces the default. In SSH the client's preference decides, so on the server what matters is that
the PQ algorithms are listed:
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
OpenSSH 9.0-9.8 can offer sntrup761x25519-sha512@openssh.com as an interim step.
Other servers with ML-KEM hybrids: Dropbear 2025.87, libssh 0.12, wolfSSH 1.5, Apache MINA SSHD
2.15, Erlang/OTP 28.4. For appliances, ask the vendor for firmware with PQ key exchange.",
        references: &[OPENSSH_PQ, OPENSSH_RELNOTES, SSHD_CONFIG, RFC10042, FIPS203],
    },
    Entry {
        id: "KT-SSH-KX-CLASSICAL-FALLBACK",
        priority: Priority::Low,
        area: Area::KeyExchange,
        title: "SSH hybrid PQ key exchange offered; classical still offered",
        recommendation: "Keep classical algorithms only as long as older clients need them.",
        explanation: "\
In SSH the client's preference decides which key exchange is used. Current OpenSSH clients pick
hybrid PQ key exchange from this server; clients without PQ support fall back to the classical
algorithms the server still offers.",
        remediation: "\
Once every client supports PQ key exchange (OpenSSH 9.0+ for sntrup761, 9.9+ for ML-KEM), restrict
the server:
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
Automation clients are often last to gain support: libssh2 has no PQ key exchange; Paramiko needs
5.1+, Go x/crypto/ssh v0.38+, PuTTY 0.83+ for ML-KEM. OpenSSH 10.6 sshd can log clients that use
non-PQ key exchange (WarnWeakCrypto), which helps find them.",
        references: &[OPENSSH_PQ, SSHD_CONFIG, RFC10042],
    },
    Entry {
        id: "KT-SSH-KX-PQ-REQUIRED",
        priority: Priority::Info,
        area: Area::KeyExchange,
        title: "SSH requires hybrid PQ key exchange",
        recommendation: "No change needed for key exchange.",
        explanation: "The server advertises only hybrid PQ key exchange algorithms.",
        remediation: "Nothing to change.",
        references: &[OPENSSH_PQ, RFC10042],
    },
    Entry {
        id: "KT-SSH-KX-NO-MLKEM",
        priority: Priority::Low,
        area: Area::KeyExchange,
        title: "SSH PQ key exchange only via sntrup761 (not ML-KEM)",
        recommendation: "Add mlkem768x25519-sha256 (OpenSSH 9.9+) alongside sntrup761x25519-sha512.",
        explanation: "\
sntrup761x25519-sha512 (RFC 9941) is a hybrid PQ key exchange and protects against
harvest-now-decrypt-later attacks, but Streamlined NTRU Prime is not a NIST-standardized algorithm.
Environments that must use FIPS 203 ML-KEM need mlkem768x25519-sha256 or the NIST-curve variants
(RFC 10042).",
        remediation: "Upgrade to OpenSSH 9.9+ (or another implementation with RFC 10042 support) and add mlkem768x25519-sha256 to KexAlgorithms.",
        references: &[OPENSSH_PQ, RFC10042, FIPS203],
    },
    Entry {
        id: "KT-SSH-AUTH-CLASSICAL",
        priority: Priority::Low,
        area: Area::Authentication,
        title: "SSH host keys are classical",
        recommendation: "Keep classical host keys for now; consider adding a composite ML-DSA host key (OpenSSH 10.6+) once your clients support it.",
        explanation: "\
SSH host authentication uses classical signatures (Ed25519, ECDSA, RSA). As with TLS, forging them
requires a quantum computer at connection time, so recorded sessions are not affected. OpenSSH 10.6
added ssh-mldsa44-ed25519, a composite ML-DSA-44 + Ed25519 host key (IETF draft, not yet an RFC).",
        remediation: "\
Inventory host keys and what pins them (known_hosts, SSH certificate authorities), so keys can be
rotated quickly. With OpenSSH 10.6+, a composite host key can be added next to the Ed25519 key
(ssh-keygen -t mldsa44-ed25519 plus a HostKey line); clients that do not support it keep using the
classical key.",
        references: &[OPENSSH_RELNOTES, SSH_COMPOSITE, FIPS204],
    },
    Entry {
        id: "KT-SSH-AUTH-PQ",
        priority: Priority::Info,
        area: Area::Authentication,
        title: "SSH PQ host key algorithm offered",
        recommendation: "No change needed; clients that support the PQ host key algorithm can use it.",
        explanation: "\
The server offers a PQ or composite (PQ + classical) host key algorithm, e.g. ssh-mldsa44-ed25519.
Which host key algorithm is used depends on the client's preference and on known_hosts entries.",
        remediation: "No change needed.",
        references: &[SSH_COMPOSITE, OPENSSH_RELNOTES],
    },
    Entry {
        id: "KT-TARGET-UNREACHABLE",
        priority: Priority::Info,
        area: Area::Scan,
        title: "Target not reachable",
        recommendation: "Check the address, port and firewall rules from the scanner's network location, then re-scan.",
        explanation: "\
KEMtrail could not resolve the name or open a TCP connection. Nothing is known about this service's
cryptography. This is not evidence about PQ support.",
        remediation: "Verify reachability (e.g. nc -vz host port) from the scanning host, or increase --connect-timeout.",
        references: &[],
    },
    Entry {
        id: "KT-TARGET-NOT-TLS",
        priority: Priority::Info,
        area: Area::Scan,
        title: "Service did not answer with TLS",
        recommendation: "Check the port and protocol. For STARTTLS services use smtp://, imap:// or pop3:// (or --protocol).",
        explanation: "The service answered, but not with TLS. Nothing is known about its cryptography.",
        remediation: "Specify the correct protocol for the target, or remove it from the target list.",
        references: &[],
    },
    Entry {
        id: "KT-TARGET-NOT-SSH",
        priority: Priority::Info,
        area: Area::Scan,
        title: "Service did not answer with SSH",
        recommendation: "Check the port and protocol for this target.",
        explanation: "The service answered, but not with an SSH identification string.",
        remediation: "Specify the correct protocol for the target, or remove it from the target list.",
        references: &[],
    },
    Entry {
        id: "KT-TARGET-STARTTLS-FAILED",
        priority: Priority::Info,
        area: Area::Scan,
        title: "STARTTLS negotiation failed",
        recommendation: "Check that the service offers STARTTLS on this port and that the scanner may use it.",
        explanation: "The plaintext protocol phase did not reach the point where TLS starts, so TLS was not assessed.",
        remediation: "Check the server's STARTTLS configuration, or use the implicit-TLS port (465, 993, 995) instead.",
        references: &[],
    },
    Entry {
        id: "KT-SCAN-INCONCLUSIVE",
        priority: Priority::Info,
        area: Area::Scan,
        title: "Some probes were inconclusive",
        recommendation: "Re-scan with a longer --timeout and more --retries, or from another vantage point.",
        explanation: "\
Some probes ended in timeouts, connection resets, silent connection closes or unexpected responses.
KEMtrail does not treat these as negative answers. The conclusions shown for this target are limited
to what the conclusive probes established.",
        remediation: "\
Inspect the listed probes in the JSON output (field `probes`). Rate limiting, IPS rules and unreliable
network paths are common causes.",
        references: &[],
    },
];

/// Regulatory and standards context shown by `kemtrail explain --all`.
pub fn timeline() -> &'static str {
    TIMELINE
}

pub fn lookup(id: &str) -> Option<&'static Entry> {
    CATALOG.iter().find(|e| e.id.eq_ignore_ascii_case(id))
}

pub fn render_entry(e: &Entry) -> String {
    let mut s = String::new();
    s.push_str(&format!("{}  [{}]  {}\n\n", e.id, e.priority.label(), e.title));
    s.push_str(&format!("Recommendation\n  {}\n\n", e.recommendation));
    s.push_str("Why it matters\n");
    for l in e.explanation.lines() {
        s.push_str(&format!("  {}\n", l.trim_end()));
    }
    s.push_str("\nWhat to change\n");
    for l in e.remediation.lines() {
        s.push_str(&format!("  {}\n", l.trim_end()));
    }
    if !e.references.is_empty() {
        s.push_str("\nReferences\n");
        for r in e.references {
            s.push_str(&format!("  - {}: {}\n", r.title, r.url));
        }
    }
    s
}

pub fn render_markdown(e: &Entry) -> String {
    let mut s = format!("## {}: {}\n\n", e.id, e.title);
    s.push_str(&format!("Priority: **{}**\n\n", e.priority.label().to_lowercase()));
    s.push_str(&format!("**Recommendation:** {}\n\n", e.recommendation));
    s.push_str(&format!("{}\n\n", e.explanation.split_whitespace().collect::<Vec<_>>().join(" ")));
    s.push_str("**What to change**\n\n```text\n");
    s.push_str(e.remediation);
    s.push_str("\n```\n\n");
    if !e.references.is_empty() {
        s.push_str("**References**\n\n");
        for r in e.references {
            s.push_str(&format!("- [{}]({})\n", r.title, r.url));
        }
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_unique_and_well_formed() {
        let mut ids: Vec<&str> = CATALOG.iter().map(|e| e.id).collect();
        ids.sort();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len(), "duplicate finding ids");
        for e in CATALOG {
            assert!(e.id.starts_with("KT-"));
            assert!(!e.recommendation.is_empty());
            for r in e.references {
                assert!(r.url.starts_with("https://"), "{}", r.url);
            }
        }
    }

    #[test]
    fn no_blanket_safety_claims() {
        for e in CATALOG {
            let text = format!("{} {} {} {}", e.title, e.recommendation, e.explanation, e.remediation).to_lowercase();
            assert!(!text.contains("quantum safe"), "{}", e.id);
            assert!(!text.contains("quantum-safe"), "{}", e.id);
            assert!(!text.contains("quantum proof"), "{}", e.id);
        }
    }
}
