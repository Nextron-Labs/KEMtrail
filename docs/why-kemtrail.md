# Why KEMtrail

## Why now

ML-KEM (FIPS 203) and ML-DSA (FIPS 204) are standardized, and hybrid ECDHE-MLKEM key agreement for TLS 1.3 is [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), final since October 2026, deprecates RSA, ECDH, ECDSA and EdDSA after 2030 and disallows them after 2035. On 2 December 2026, Anthropic, Amazon, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle published a [joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) backing US government [guidance](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) to migrate to NIST's PQC standards as soon as possible. US federal implementation guidance ([OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)) explicitly calls for network scanners in the cryptographic inventory.

Key exchange comes first: traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists ("harvest now, decrypt later"). Forging a signature only helps an attacker at connection time, so authentication follows, but it has long lead times.

## Why a dedicated scanner?

Nmap and vulnerability scanners such as Nessus are good at what they are built for: discovery, inventory, vulnerability management. KEMtrail does not replace them; it imports Nmap's results. For PQ migration it asks narrower questions, and building a tool around those questions pays off in several ways.

**1. It answers the migration questions directly.** Admins need to know: is PQ supported, do clients actually get it, and can classical-only clients still connect? A cipher-suite list does not answer that. TLS 1.3 suites such as `TLS_AES_128_GCM_SHA256` are the same whether the key exchange is X25519 or X25519MLKEM768; the PQ part lives in the negotiated group. Answering also takes several deliberately different ClientHellos, compared with each other.

**2. It runs tests built for PQ behaviour.** Generic tools have little reason to run these:

- single-group offers with real ML-KEM key shares, including groups mainstream TLS libraries rarely offer (SecP384r1MLKEM1024, MLKEM1024 for CNSA 2.0 profiles);
- controlled comparisons: classical-only and PQ-only ClientHellos identical except for the groups offered, so a rejection can be attributed to the key exchange;
- server preference: PQ accepted but not chosen when a client offers both;
- HelloRetryRequest upgrade behaviour;
- large-ClientHello failures on the network path, cross-checked with a small ClientHello;
- ML-DSA authentication for dual-certificate servers;
- a fallback full handshake for PQ-only profiles that refuse browser-like offers;
- for SSH, a real `mlkem768x25519-sha256` exchange and the outcome per client generation.

**3. The difference shows on real servers.** The same four OpenSSL 4.1 servers, scanned with Nmap 7.97's `ssl-enum-ciphers` (the version installed on the test machine) and with KEMtrail:

| Server configuration | Nmap 7.97 `ssl-enum-ciphers`, TLS 1.3 lines | KEMtrail |
|---|---|---|
| OpenSSL defaults (X25519MLKEM768 first) | `TLS_AKE_WITH_AES_128_GCM_SHA256 (secp256r1) - A` | PQ + CLASSICAL FALLBACK, X25519MLKEM768 negotiated |
| Server prefers X25519 over X25519MLKEM768 | `TLS_AKE_WITH_AES_128_GCM_SHA256 (ecdh_x25519) - A` | PQ SUPPORTED, NOT PREFERRED |
| SecP384r1MLKEM1024 + MLKEM1024 only, TLS 1.3 only | *(no output)* | PQ REQUIRED, plus a finding that browser-like clients are refused |
| Classical only (X25519, P-256) | `TLS_AKE_WITH_AES_128_GCM_SHA256 (secp256r1) - A` | CLASSICAL ONLY |

- The hybrid-enabled server and the classical-only server produce identical Nmap output, and every grade is "A".
- The PQ-only server produces no output at all, which in a report looks the same as "no TLS".
- A separate benchmark with Nmap 7.92 on Linux saw the same thing (point 4). Newer Nmap releases may report more.

For SSH, Nmap's `ssh2-enum-algos` (with `-sV` on non-standard ports) lists the same KEXINIT data KEMtrail reads. What KEMtrail adds there:
- classification: PQ vs classical, and ML-KEM vs sntrup761;
- the confirming key exchange;
- derived outcomes for OpenSSH 10.x, OpenSSH 9.x and classical-only clients;
- policy checks and guidance.

Tenable added detection of post-quantum algorithms in TLS and SSH to the Nessus plugin feed in December 2025 ([changelog](https://www.tenable.com/plugins/nessus/66963/changelog/1.92)). That was not tested here; the remaining points apply either way.

**4. Speed comes from asking less.** KEMtrail sends about 11 targeted probes per TLS target (4 in `quick`) instead of enumerating every cipher suite. Probes run concurrently, within global and per-target limits, and hosts that answer nothing are abandoned after two probes.

Side-by-side with Nmap 7.92 ([full benchmark and method](BENCHMARK-NMAP.md)). Setup: KEMtrail v0.2.0, Fedora 43, AMD Ryzen AI 9 HX PRO 370, OpenSSL 3.5.9 test servers, medians of up to 10 runs.

| Scenario | KEMtrail | Nmap |
|---|---|---|
| One TLS endpoint (local) | **0.03 s**, 11 connections, 7.4 MB | 1.61 s, 44 connections, 29.9 MB (`ssl-enum-ciphers`) |
| One SSH endpoint (local) | **0.06 s**, 2 connections, 6.2 MB | 0.24 s, 3 connections, 98 MB (`-sV ssh2-enum-algos`) |
| 100 TLS endpoints (local) | **0.12 s** | 50.1 s (`ssl-enum-ciphers`); 156.5 s (`-sV`) |
| cloudflare.com:443 (internet) | **0.20 s** | 1.44 s (`ssl-enum-ciphers`) |
| github.com:22 (internet) | **0.82 s** | 6.58 s (`-sV ssh2-enum-algos`) |

How to read these numbers:
- **Different jobs.** Nmap enumerates every cipher suite, and `-sV` also identifies services. This compares cost per useful answer, not like-for-like work. Speed only counts on top of output: in this benchmark too, Nmap's output for a hybrid server and a classical-only server was identical.
- **Local runs have no round-trip time.** Over the internet each connection costs a round trip, and the gap narrows to 7–8×.
- **Profile choice matters where probes cost timeouts.** One LAN device does not answer ClientHellos that offer only PQ groups it doesn't support. There `quick` took 1.38 s and `standard` 3.78 s (1 vs 7 inconclusive probes). Nmap took 0.11 s because it never sends such ClientHellos, and it says nothing about PQ.
- **Scale.** KEMtrail's own measurements are under [Performance](performance.md): 1000 endpoints in 0.66 s locally, and 2.4 s at 100 ms simulated round-trip time.

**5. It never reports absence it didn't observe.** Every conclusion names the probes behind it, with the raw observation and an evidence strength (completed handshake, server key share, HelloRetryRequest, advertised). A timeout, reset or missing answer is reported as inconclusive, not as "no PQ". The Nmap example above shows why this matters: a missing result means nothing on its own.

**6. Its output is something to act on.**
- Findings have stable IDs and are prioritized by exposure: harvest-now-decrypt-later key exchange first, authentication second.
- They come with version-specific configuration guidance for the common server stacks.
- They distinguish a deliberate transition period from a service that could already require PQ.

**7. It is built for automation.**
- `--require hybrid|pq-only` gives CI exit codes that keep "fails" (2) apart from "could not confirm" (3).
- JSONL streams per target; CSV for spreadsheets; JSON with probe-level evidence for cryptographic inventories, which OMB M-26-15 expects to be fed by network scanners.

**8. It is easy to run anywhere.** One static binary of about 5 MB. No licence, plugin feed, scanner infrastructure or credentials. Runs on a CI runner, a jump host or a laptop.

Use them together: Nmap or masscan for discovery (`kemtrail scan --nmap scan.xml`), your vulnerability scanner for vulnerability management, KEMtrail for the PQ migration picture.

## References

- NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA), [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (transition)
- IETF [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (hybrid ECDHE-MLKEM for TLS 1.3), [draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/), [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/), [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html) (ML-KEM hybrids in SSH), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) (ML-DSA certificates)
- [IANA TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)
- [OpenSSH and post-quantum cryptography](https://www.openssh.com/pq.html), [tldr.fail](https://tldr.fail/)

---

[← Back to README](../README.md) · [Documentation index](README.md)
