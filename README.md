<p align="center">
  <img src="docs/images/kemtrail-logo.png" alt="KEMtrail" width="420">
</p>

# KEMtrail

KEMtrail is a fast, standalone scanner that assesses network services for post-quantum cryptography (PQC) migration. For each TLS or SSH endpoint it reports, **separately for key exchange and authentication**:

- what the service **supports** (which PQ, hybrid and classical options it accepts),
- what a modern client **actually negotiates** with it,
- whether **classical-only** connections are still accepted,
- what administrators should change, with references to current standards and implementation documentation.

Every conclusion points to the probes that produced it. Network failures, ambiguous answers and the scanner's own limits are reported as **inconclusive**, never as "no PQ support". KEMtrail does not label anything "quantum safe". It states what was observed, under which conditions.

```text
== mail.example.net:443
   Key exchange   PQ + CLASSICAL FALLBACK
                  Hybrid/PQ key exchange (X25519MLKEM768) negotiated for modern clients; classical key
                  exchange is still accepted.
                  negotiated  X25519MLKEM768, TLS 1.3 (completed handshake) [tls-modern]
                  PQ options +X25519MLKEM768 +SecP256r1MLKEM768 -SecP384r1MLKEM1024 -MLKEM768
                  -MLKEM1024
                  classical   TLS 1.3: yes | TLS 1.2: yes | static RSA kex: no
   Authentication CLASSICAL
                  Server authenticates with a classical ECDSA P-256 certificate (handshake signature
                  ecdsa_secp256r1_sha256).
                  trust: self signed | ML-DSA when requested: yes | leaf expires in 29 days
   Findings
     MEDIUM KT-TLS-AUTH-CLASSICAL  Server authentication uses classical signatures
     LOW    KT-TLS-KX-CLASSICAL-FALLBACK  Hybrid PQ key exchange negotiated; classical fallback still accepted
     LOW    KT-TLS12-ACCEPTED  TLS 1.2 accepted (classical key exchange only)
     INFO   KT-TLS-AUTH-MLDSA-AVAILABLE  ML-DSA certificate available to clients that ask for it
```

(This is real output against an OpenSSL 4.1 `s_server` with default groups and both an ECDSA and an ML-DSA-65 certificate. The host name is changed and finding details are shortened.)

## Why now

ML-KEM (FIPS 203) and ML-DSA (FIPS 204) are standardized, and hybrid ECDHE-MLKEM key agreement for TLS 1.3 is [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), final since October 2026, deprecates RSA, ECDH, ECDSA and EdDSA after 2030 and disallows them after 2035. On 2 December 2026, Anthropic, Amazon, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle published a [joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) backing US government [guidance](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) to migrate to NIST's PQC standards as soon as possible. US federal implementation guidance ([OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)) explicitly calls for network scanners in the cryptographic inventory.

Key exchange comes first: traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists ("harvest now, decrypt later"). Forging a signature only helps an attacker at connection time, so authentication follows, but it has long lead times.

## What it checks

| Area | Checks |
|---|---|
| **TLS key exchange** | Group a browser-like client negotiates (full handshake). Each PQ group offered alone: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024 (plus MLKEM512 and the obsolete X25519Kyber768Draft00 in `thorough`). TLS 1.3 with classical groups only. TLS 1.2 and static RSA key exchange. HelloRetryRequest upgrade to the hybrid group. Large-ClientHello failures on the network path. |
| **TLS authentication** | Certificate chain algorithms (RSA, ECDSA, EdDSA, ML-DSA, SLH-DSA, composite ML-DSA). CertificateVerify scheme. Trust against Mozilla roots (public WebPKI vs private PKI). Whether the server can authenticate with ML-DSA when a client asks for it. |
| **SSH** | Key exchange and host key algorithms from the server's KEXINIT. An actual `mlkem768x25519-sha256` exchange up to the server's reply. What OpenSSH 10.x, OpenSSH 9.x and classical-only clients would negotiate. |
| **Transports** | Direct TLS (HTTPS, IMAPS, LDAPS, ...), SMTP/IMAP/POP3 STARTTLS, SSH. |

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

Side-by-side with Nmap 7.92 ([full benchmark and method](docs/BENCHMARK-NMAP.md)). Setup: KEMtrail v0.2.0, Fedora 43, AMD Ryzen AI 9 HX PRO 370, OpenSSL 3.5.9 test servers, medians of up to 10 runs.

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
- **Scale.** KEMtrail's own measurements are under [Performance](#performance): 1000 endpoints in 0.66 s locally, and 2.4 s at 100 ms simulated round-trip time.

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

## Install

### Prebuilt binaries

Each tagged version is published on the [Releases page](https://github.com/Nextron-Labs/KEMtrail/releases) for:
- Linux x86_64 and arm64: static musl binaries that run on any distribution;
- macOS arm64 and x86_64;
- Windows x86_64.

```bash
curl -LO https://github.com/Nextron-Labs/KEMtrail/releases/download/v0.2.0/kemtrail-v0.2.0-x86_64-unknown-linux-musl.tar.gz
curl -LO https://github.com/Nextron-Labs/KEMtrail/releases/download/v0.2.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar xzf kemtrail-v0.2.0-x86_64-unknown-linux-musl.tar.gz
./kemtrail-v0.2.0-x86_64-unknown-linux-musl/kemtrail --version
```

The binaries are not code-signed. On macOS, a download through a browser is quarantined; clear it with `xattr -d com.apple.quarantine kemtrail`.

### From source

Requires Rust 1.85+ and a C compiler. The cryptography comes from [aws-lc-rs](https://github.com/aws/aws-lc-rs) (AWS-LC), which compiles C code; see its [platform requirements](https://aws.github.io/aws-lc-rs/requirements/) for Windows.

```bash
cargo install --path .
```

Or build without installing:

```bash
cargo build --release
```

The result is one self-contained binary, about 4.6 MB on macOS arm64, with no runtime dependencies or configuration files.

## Usage

```bash
# One host (HTTPS on 443)
kemtrail scan www.example.com

# Several targets; ports and protocols from URLs or guessed from the port
kemtrail scan example.com:8443 smtp://mail.example.com imap://mail.example.com:143 ssh://bastion.example.com

# An IP with a specific SNI, and a target list file (second column = SNI)
kemtrail scan 192.0.2.10 --sni www.example.com
kemtrail scan -i targets.txt

# Import from nmap or masscan XML: TLS, SSH and STARTTLS mail ports are picked automatically
nmap -sV -p 22,25,443,465,587,993,995,8443 -oX scan.xml 10.0.0.0/24
kemtrail scan --nmap scan.xml       # skipped ports are reported; --nmap-all-open scans them as TLS

# Machine-readable output; stdout format plus extra report files
kemtrail scan -i targets.txt -f jsonl > results.jsonl
kemtrail scan -i targets.txt -o report.json -o report.csv

# CI gate: exit 0 = pass, 2 = at least one target fails, 3 = could not confirm
# (1 = error, including invalid arguments)
kemtrail scan api.example.com --require hybrid
kemtrail scan internal.example.com --require pq-only

# Show every probe behind the conclusions
kemtrail scan www.example.com -v

# What a finding means and how to fix it
kemtrail explain KT-TLS-KX-CLASSICAL
kemtrail explain --all --markdown > FINDINGS.md
```

Target syntax: `host`, `host:port`, `1.2.3.4:443`, `[2001:db8::1]:443`, or URLs (`https://`, `smtp://`, `submission://`, `imap://`, `pop3://`, `imaps://`, `pop3s://`, `smtps://`, `ldaps://`, `ssh://`). Without a scheme, port 22 is SSH, 25/587 SMTP STARTTLS, 143 IMAP STARTTLS, 110 POP3 STARTTLS, and anything else is TLS. Override with `--protocol`. Target files take one target per line; `#` starts a comment.

Main options:

| Option | Default | Meaning |
|---|---|---|
| `--profile quick\|standard\|thorough` | `standard` | Probe set: 4, ~11 or ~13 TLS probes per target (SSH always uses 2). |
| `-c, --concurrency` | 128 | Maximum simultaneous connections overall (1–4096). KEMtrail raises its open-file limit if needed. |
| `--per-target` | 4 | Maximum simultaneous probes against one target (1–16). |
| `--connect-timeout` / `-t, --timeout` | 5 s / 8 s | TCP connect timeout / per-probe protocol timeout. |
| `--retries` | 1 | Retries for probes that fail at the network level (0–5). |
| `--alpn h2,http/1.1` | none | For servers that require ALPN (e.g. gRPC). |
| `--require hybrid\|pq-only` | none | Policy check and exit code. |

## How it works

KEMtrail combines two kinds of probes:

1. **Full handshakes with rustls** (aws-lc-rs provider). The `tls-modern` probe offers what current browsers offer: X25519MLKEM768 and X25519 key shares, plus secp256r1/secp384r1. A completed handshake (both Finished messages verified) is the strongest evidence of what a client actually gets. A recording certificate verifier captures the chain and the CertificateVerify scheme, checks them against the Mozilla roots and lets the handshake continue, so a private PKI does not hide the cryptography.
2. **Hand-built ClientHellos** for enumeration. Each probe sends a real ClientHello and reads only up to the ServerHello, HelloRetryRequest or alert. The key shares are real: ML-KEM encapsulation keys and curve points generated with aws-lc-rs. This covers groups rustls does not implement (SecP384r1MLKEM1024, MLKEM512, the obsolete Kyber draft) and allows controlled comparisons: the classical-only probe and each single-group probe use identical ClientHellos except for the groups offered.

### TLS probes (standard profile)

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

### SSH probes

`ssh-kexinit` reads the server's algorithm lists. SSH negotiation is deterministic (RFC 4253 §7.1: first client algorithm the server also lists), so the lists answer "supported", and, given a client's list, "negotiated". `ssh-kex-mlkem768x25519` runs a real mlkem768x25519-sha256 exchange up to the server's KEX_ECDH_REPLY and checks the 1120-byte server share.

### Evidence and decision rules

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

Policies judge key exchange as a browser-like client experiences it:
- `--require hybrid` passes when that client negotiates hybrid/PQ key exchange.
- `--require pq-only` additionally requires that classical-only key exchange is refused.
- Both fail when the browser-like client is refused because none of its groups is accepted (e.g. an ML-KEM-only server), or when no tested PQ group is accepted.
- A server that requires ML-DSA authentication is judged on its key exchange; the authentication finding `KT-TLS-AUTH-PQ-ONLY` reports the client impact.
- Anything unsettled is `unknown` (exit code 3), never `pass`.

## Output

- **text** (default): one block per target, then a summary table. Shows probe details with `-v`. With several targets, blocks are printed in completion order.
- **json**: the full report: tool version, settings, summary counts, and per target the assessment, findings (with evidence probe IDs and references) and every probe record (offer, result, observation, note, attempts, timing).
- **jsonl**: one target per line, streamed as targets complete (SIEM and pipeline friendly).
- **csv**: one row per target with the key columns (status, negotiated group, PQ options supported/rejected/unknown, TLS 1.2, RSA key exchange, authentication, policy, finding IDs).

Excerpt of a JSON target:

```json
{
  "state": "assessed",
  "key_exchange": {
    "status": "pq_with_classical_fallback",
    "pq_supported": "yes",
    "modern_client_negotiates_pq": "yes",
    "classical_accepted": "yes",
    "negotiated": { "algorithm": "X25519MLKEM768", "kind": "hybrid_pq", "version": "TLS 1.3",
                    "evidence": "tls-modern", "strength": "completed_handshake" },
    "pq_options": [
      { "name": "SecP256r1MLKEM768", "code": "0x11eb", "kind": "hybrid_pq", "supported": "yes",
        "strength": "server_key_share", "evidence": ["tls13-group-secp256r1mlkem768"],
        "detail": "server selected it when offered alone (ServerHello TLS 1.3, group SecP256r1MLKEM768 (1153-byte share), ...)" }
    ]
  },
  "findings": [ { "id": "KT-TLS-KX-CLASSICAL-FALLBACK", "priority": "low",
                  "evidence": ["tls-modern", "tls13-classical", "tls12"], "...": "..." } ],
  "probes": [
    { "id": "tls13-group-secp384r1mlkem1024",
      "question": "Does the server accept SecP384r1MLKEM1024 when it is the only group offered?",
      "offer": { "engine": "raw", "versions": ["TLS 1.3"], "groups": [{ "name": "SecP384r1MLKEM1024", "code": "0x11ed" }],
                 "client_hello_bytes": 1917 },
      "result": "rejected",
      "observation": { "type": "alert", "level": "fatal", "description": "handshake_failure", "code": 40 },
      "note": "server declined the offer with a negotiation-failure alert", "attempts": 1, "duration_ms": 1 }
  ]
}
```

## Findings and migration guidance

Findings have stable IDs and four priorities:
- **high**: harvest-now-decrypt-later exposure.
- **medium**: plan and act.
- **low**: transition hygiene.
- **info**: observation.

Each finding carries a per-target detail, a short recommendation and references. `kemtrail explain <ID>` prints the full guidance: why it matters, configuration examples for OpenSSL 3.5+ (nginx, Apache, HAProxy), Go, Java, Node.js, Python, Windows Schannel, OpenSSH and managed load balancers, plus FIPS and CNSA 2.0 notes. The complete catalog is in [docs/FINDINGS.md](docs/FINDINGS.md), generated from the same source the tool uses.

The guidance distinguishes environments that need a **transition period** (keep classical fallback for clients without hybrid support, such as default Windows Schannel, Java before JDK 27, and tools linked against OpenSSL < 3.5) from those that can **require PQ** (list only hybrid groups, disable TLS 1.2). It explains how to check which case applies.

## Performance

Measured on an Apple M5 Pro (15 cores, macOS), release build, default settings unless noted. "Wall" is the scan duration KEMtrail reports.

| Scenario | Targets | Probes | Wall | Peak RSS |
|---|---|---|---|---|
| Local servers, no added latency, `--profile quick -c 256` | 1000 | 4,000 | 0.33 s | 52 MB |
| Local servers, no added latency, standard, `-c 256` | 1000 | 10,000 | 0.66 s | 77 MB |
| 100 ms simulated RTT, standard, 1 target | 1 | 11 | 0.48 s | 7 MB |
| 100 ms simulated RTT, standard, `-c 128` | 1000 | 10,000 | 8.7 s | 61 MB |
| 100 ms simulated RTT, standard, `-c 512` | 1000 | 10,000 | 2.4 s | 98 MB |
| 100 ms simulated RTT, quick, `-c 512` | 1000 | 4,000 | 1.0 s | 66 MB |
| Tarpits (accept TCP, never answer), defaults, `-c 256` | 200 | 409 | 32.6 s | — |
| Tarpits, `-c 256 --timeout 3 --retries 0` | 200 | 409 | 6.0 s | — |

Setup and caveats:
- The local farm is 16 rustls servers in four configurations (hybrid with fallback, PQ-only, classical, TLS 1.2-only). Every one of the 1000 targets was classified as configured.
- Simulated latency delays every byte by 50 ms in each direction, but **not** the TCP handshake. Over the internet, add about one RTT per probe for connection setup.
- Throughput scales with `--concurrency` until bandwidth, CPU or the remote side limits it.
- Unresponsive hosts are the expensive case: about 2 probes × (1 + retries) × timeout each, running in parallel. Lower `--timeout` and `--retries` for large sweeps of unknown address space.
- **Internet.** 50 major public HTTPS sites (544 probes) took 17 s to 67 s per run over a tethered mobile connection. That range reflects the link, not the scanner, so it is not a throughput claim. The slowest targets were sites that never answer ClientHellos offering only groups they don't support; each such probe costs `--timeout` × (1 + `--retries`).

Reproduce:

```bash
cargo run --release --example bench_servers -- 16 1000 50 > targets.txt &   # 16 servers, 1000 targets, 50 ms one-way delay
kemtrail scan -i targets.txt -q -f jsonl -o bench.json -c 512
```

The fourth `bench_servers` argument adds tarpit ports.

## Real-world sanity check

A scan of 50 major public HTTPS sites from one location in December 2026, with three repeated runs, gave:
- 44 negotiate X25519MLKEM768 with classical fallback; 6 are classical-only.
- All 50 authenticate with classical certificates, and none offers ML-DSA.
- All 50 accept TLS 1.2, and 25 still accept static RSA key exchange.
- 3 sites accept MLKEM1024 and 2 accept SecP256r1MLKEM768.

The only inconclusive probes were silent non-answers, which are reported as such. Between two runs, one site changed status because its DNS name rotated between mirrors with different configurations; see "Vantage point" below.

## Coverage and limitations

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

## Troubleshooting

- **Everything is "unreachable" or "inconclusive"** while browsers work: check for a local outbound firewall (e.g. Little Snitch, LuLu) holding connections from the new `kemtrail` binary, or a proxy requirement. KEMtrail makes direct TCP connections and does not use HTTP proxies.
- **STARTTLS failures**: check the port and protocol (`smtp://` for 25/587, `imap://` for 143, `pop3://` for 110). Some SMTP servers delay their greeting; raise `--timeout`.
- **`KT-TLS-LARGE-HELLO-FAILS`**: re-test from another network location to separate server problems from middlebox problems.

## Development

```bash
cargo test                                  # unit tests + integration tests against local servers
cargo test --test interop -- --ignored      # tests against real OpenSSL 3.5+ and OpenSSH servers
```

The integration tests run rustls servers in different configurations on localhost, plus misbehaving endpoints: a tarpit, a server that closes silently, a non-TLS service, a proxy that drops large ClientHellos, a STARTTLS mail server and mock SSH servers. They check the classifications, and they check that network failures never turn into negative claims. The interop tests use `openssl s_server` (dual ECDSA/ML-DSA certificates, server-side classical preference, an MLKEM1024-only profile, static RSA key exchange) and a real `sshd`.

Layout: `src/tls/` (ClientHello wire format, key shares, rustls handshakes, certificate analysis, probe plan), `src/ssh.rs`, `src/assess.rs` (evidence → assessment and findings), `src/guidance.rs` (finding catalog), `src/report.rs` (text, JSON, JSONL, CSV), `src/import.rs` (nmap XML).

### Releasing

Releases are built by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a version tag is pushed:

1. Set `version` in `Cargo.toml` and run `cargo build` so `Cargo.lock` follows. Add a section for the version to [CHANGELOG.md](CHANGELOG.md); it becomes the release notes.
2. Regenerate the findings document: `cargo run --release -- explain --all --markdown > docs/FINDINGS.md`.
3. Commit, then tag and push:

```bash
git tag v0.2.0
git push origin v0.2.0
```

The workflow then:
- checks that the tag matches `Cargo.toml` (`v0.2.0`, or `v0.2` for `0.2.0`) and runs the tests;
- builds the five targets with `--locked`, smoke-tests every binary that can run on its build host, and checks that the Linux binaries are statically linked;
- publishes a GitHub release with `.tar.gz`/`.zip` archives (binary, README, LICENSE, docs/FINDINGS.md) and `SHA256SUMS`. The notes are the CHANGELOG section followed by GitHub's generated list of changes.

Tags with a suffix (`v0.2.0-rc1`) become pre-releases. Pull requests that change the workflow, `Cargo.toml` or `Cargo.lock`, and manual runs ("Run workflow"), run the same builds and upload the archives as workflow artifacts without publishing anything.

## References

- NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA), [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (transition)
- IETF [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (hybrid ECDHE-MLKEM for TLS 1.3), [draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/), [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/), [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html) (ML-KEM hybrids in SSH), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) (ML-DSA certificates)
- [IANA TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)
- [OpenSSH and post-quantum cryptography](https://www.openssh.com/pq.html), [tldr.fail](https://tldr.fail/)

## License

Apache License 2.0, see [LICENSE](LICENSE).
