# How it works

Every conclusion points to the probes that produced it. Network failures, ambiguous answers and the scanner's own limits are reported as *inconclusive*, never as "no PQ support". KEMtrail does not label anything "quantum safe": it states what was observed, under which conditions.

## What it checks

| Area | Checks |
|---|---|
| **TLS key exchange** | Group a browser-like client negotiates (full handshake). Each PQ group offered alone: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024 (plus MLKEM512 and the obsolete X25519Kyber768Draft00 in `thorough`). TLS 1.3 with classical groups only. TLS 1.2 and static RSA key exchange. HelloRetryRequest upgrade to the hybrid group. Large-ClientHello failures on the network path. |
| **TLS authentication** | Certificate chain algorithms (RSA, ECDSA, EdDSA, ML-DSA, SLH-DSA, composite ML-DSA). CertificateVerify scheme. Trust against Mozilla roots (public WebPKI vs private PKI). Whether the server can authenticate with ML-DSA when a client asks for it. |
| **SSH** | Key exchange and host key algorithms from the server's KEXINIT. An actual `mlkem768x25519-sha256` exchange up to the server's reply. What OpenSSH 10.x, OpenSSH 9.x and classical-only clients would negotiate. |
| **Transports** | Direct TLS (HTTPS, IMAPS, LDAPS, ...), SMTP/IMAP/POP3 STARTTLS, SSH. |

## Two kinds of probes

KEMtrail combines two kinds of probes:

1. **Full handshakes with rustls** (aws-lc-rs provider). The `tls-modern` probe offers what current browsers offer: X25519MLKEM768 and X25519 key shares, plus secp256r1/secp384r1. A completed handshake (both Finished messages verified) is the strongest evidence of what a client actually gets. A recording certificate verifier captures the chain and the CertificateVerify scheme, checks them against the Mozilla roots and lets the handshake continue, so a private PKI does not hide the cryptography.
2. **Hand-built ClientHellos** for enumeration. Each probe sends a real ClientHello and reads only up to the ServerHello, HelloRetryRequest or alert. The key shares are real: ML-KEM encapsulation keys and curve points generated with aws-lc-rs. This covers groups rustls does not implement (SecP384r1MLKEM1024, MLKEM512, the obsolete Kyber draft) and allows controlled comparisons: the classical-only probe and each single-group probe use identical ClientHellos except for the groups offered.

## TLS probes (standard profile)

| Probe | Engine | Question |
|---|---|---|
| `tls-modern` | rustls | What does a client offering X25519MLKEM768 + X25519 key shares (like current browsers) negotiate? |
| `tls13-classical` | raw | Does the server accept a TLS 1.3 client that offers only classical groups? |
| `tls13-group-<group>` | raw | Does the server accept `<group>` when it is the only group offered? (one per PQ group) |
| `tls12` | raw | Does the server accept TLS 1.2 or earlier? (TLS 1.2 has no standardized PQ key exchange) |
| `tls13-pq-hrr` | raw | Does a client that lists X25519MLKEM768 but sends only an X25519 share get a HelloRetryRequest for the hybrid group? |
| `tls12-rsa-kex` | raw | Is static RSA key exchange (no forward secrecy) accepted? |
| `tls-mldsa` | rustls | Can the server authenticate with ML-DSA when the client offers only ML-DSA signature schemes? Runs whenever TLS 1.3 works, so ML-DSA-only servers are assessed too. |
| `tls-handshake-pq` | rustls | Only when `tls-modern` failed: does a full handshake complete with a PQ group the server accepted on its own (e.g. MLKEM1024-only profiles)? |

Probes run in stages. If the target is unreachable, the remaining probes are skipped. If the browser-like and classical ClientHellos both get no TLS answer (a tarpit, a filter, the wrong port), KEMtrail stops instead of waiting out every timeout.

## SSH probes

`ssh-kexinit` reads the server's algorithm lists. SSH negotiation is deterministic (RFC 4253 §7.1: first client algorithm the server also lists), so the lists answer "supported", and, given a client's list, "negotiated". `ssh-kex-mlkem768x25519` runs a real mlkem768x25519-sha256 exchange up to the server's KEX_ECDH_REPLY and checks the 1120-byte server share.

## Evidence and decision rules

Each supported algorithm carries an evidence strength: `completed_handshake` > `server_key_share` (the server sent its ServerHello / KEX reply share) > `hello_retry_request` > `advertised` (SSH KEXINIT).

- **Negative answers need an explicit server signal.** A group counts as rejected only after a `handshake_failure`/`insufficient_security` alert or a valid choice of something else, **and** only if the same ClientHello template got a TLS 1.3 answer elsewhere on that server. Otherwise the rejection could be about the template, so the result is `unknown`.
- Timeouts, resets, silent closes, unexpected alerts and malformed answers are `inconclusive`, never negative. Unreachable targets are `not assessed`.
- Key exchange is summarized from three facts: some PQ option is supported (A), a modern client negotiates PQ (B), classical-only key exchange is accepted (C).
- If the browser-like client is refused, `modern_client` records why:
  - `refused_key_exchange`: none of its groups is accepted, though others are;
  - `refused_authentication`: the server only completes handshakes when ML-DSA signature schemes are offered;
  - `refused`: the cause could not be attributed.

  Otherwise it is `pq`, `classical` or `unknown`. Key exchange and authentication findings follow that attribution.

| Status | Meaning |
|---|---|
| `pq_required` | PQ accepted; classical-only TLS 1.3 offer **and** TLS 1.2 explicitly rejected. |
| `pq_with_classical_fallback` | Modern clients negotiate PQ; classical-only clients still connect. The normal transition state. |
| `pq_negotiated` | Modern clients negotiate PQ; whether classical is accepted could not be determined. |
| `pq_supported_not_preferred` | PQ accepted when offered alone, but a client offering both gets classical. |
| `pq_supported` | PQ accepted when offered alone; the modern-client outcome is unknown. |
| `classical_only` | Classical negotiated, and every tested PQ option explicitly rejected (or no TLS 1.3). |
| `classical_negotiated` | Classical negotiated; PQ support could not be determined. |
| `inconclusive` / `not_assessed` | Not enough evidence / no connection. |

## Policies

Policies judge key exchange as a browser-like client experiences it:
- `--require hybrid` passes when that client negotiates hybrid/PQ key exchange.
- `--require pq-only` additionally requires that classical-only key exchange is refused.
- Both fail when the browser-like client is refused because none of its groups is accepted (e.g. an ML-KEM-only server), or when no tested PQ group is accepted.
- A server that requires ML-DSA authentication is judged on its key exchange; the authentication finding `KT-TLS-AUTH-PQ-ONLY` reports the client impact.
- Anything unsettled is `unknown` (exit code 3), never `pass`.

## Findings

Findings have stable IDs and four priorities:
- **high**: harvest-now-decrypt-later exposure.
- **medium**: plan and act.
- **low**: transition hygiene.
- **info**: observation.

Each finding carries a per-target detail, a short recommendation and references. `kemtrail explain <ID>` prints the full guidance: why it matters, configuration examples for OpenSSL 3.5+ (nginx, Apache, HAProxy), Go, Java, Node.js, Python, Windows Schannel, OpenSSH and managed load balancers, plus FIPS and CNSA 2.0 notes. The complete catalog is in [docs/FINDINGS.md](FINDINGS.md), generated from the same source the tool uses.

The guidance distinguishes environments that need a **transition period** (keep classical fallback for clients without hybrid support, such as default Windows Schannel, Java before JDK 27, and tools linked against OpenSSL < 3.5) from those that can **require PQ** (list only hybrid groups, disable TLS 1.2). It explains how to check which case applies.

---

[← Back to README](../README.md) · [Documentation index](README.md)
