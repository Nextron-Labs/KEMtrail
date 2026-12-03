<p align="center">
  <img src="docs/images/kemtrail-logo.png" alt="KEMtrail" width="420">
</p>

# KEMtrail

**Find out which of your TLS and SSH services are ready for post-quantum cryptography, and what to change.**

KEMtrail is a fast, standalone scanner for post-quantum (PQ) migration. For every endpoint it reports, separately for key exchange and authentication:

- **Supported:** which PQ, hybrid and classical options the service accepts
- **Negotiated:** what a modern client actually gets
- **Fallback:** whether classical-only clients can still connect
- **Fix:** what to change, with configuration examples and references

Failed or ambiguous probes are reported as *inconclusive*, never as "no PQ support".

<p align="center">
  <img src="docs/images/screenshot-summary.svg" alt="KEMtrail summary of six lab endpoints, with colored key exchange status and policy results">
</p>

## Why

- **Key exchange is urgent.** Traffic recorded today can be decrypted once a quantum computer exists ("harvest now, decrypt later"). [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) deprecates RSA and elliptic-curve cryptography after 2030.
- **General scanners can't see it.** With nmap's `ssl-enum-ciphers`, a hybrid PQ server and a classical-only server produce identical output.
- **It's fast.** About 11 targeted probes per endpoint instead of a full cipher enumeration: 0.12 s for 100 local endpoints, where nmap needs 50 s.

More: [Why a dedicated scanner](docs/why-kemtrail.md) · [nmap benchmark](docs/BENCHMARK-NMAP.md)

## Install

Download a binary for Linux, macOS or Windows from the [Releases page](https://github.com/Nextron-Labs/KEMtrail/releases). The Linux binaries are static and run on any distribution.

Or build from source (Rust 1.85+ and a C compiler):

```bash
cargo install --path .
```

## Quick start

```bash
# One HTTPS endpoint; mail and SSH
kemtrail scan www.example.com
kemtrail scan smtp://mail.example.com ssh://bastion.example.com

# Import nmap/masscan results, save an HTML report to share (also JSON, JSONL, CSV)
kemtrail scan --nmap scan.xml -o report.html

# CI gate: exit 0 = pass, 2 = fail, 3 = unconfirmed
kemtrail scan api.example.com --require hybrid

# What a finding means and how to fix it
kemtrail explain KT-TLS-KX-CLASSICAL
```

More: [Usage, options and output formats](docs/usage.md)

## What a result looks like

<p align="center">
  <img src="docs/images/screenshot-target.svg" alt="KEMtrail result for a classical-only TLS endpoint, with findings and recommended fixes">
</p>

For colleagues and management, `-o report.html` writes a single HTML file: an overview, what to change for each finding, and the evidence for every service.

<p align="center">
  <img src="docs/images/screenshot-html-report.png" width="900" alt="KEMtrail HTML report: overview cards with key exchange status counts, key points in plain language, and the most urgent findings with what to do">
</p>

## What it checks

| Area | Checks |
|---|---|
| TLS key exchange | What a browser-like client negotiates; each PQ group on its own (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024); classical fallback, TLS 1.2, static RSA |
| TLS authentication | Certificate algorithms, ML-DSA availability, public or private PKI |
| SSH | PQ key exchange (mlkem768x25519, sntrup761), host key algorithms |
| Transports | TLS, SMTP/IMAP/POP3 STARTTLS, SSH |

More: [How it works](docs/how-it-works.md) · [Limitations](docs/limitations.md)

## Documentation

| | |
|---|---|
| [Why KEMtrail](docs/why-kemtrail.md) | Motivation, comparison with nmap and Nessus |
| [Usage](docs/usage.md) | Install, targets, options, output formats, exit codes, troubleshooting |
| [How it works](docs/how-it-works.md) | Probes, evidence rules, statuses, policies |
| [Findings](docs/FINDINGS.md) | Every finding with migration guidance |
| [Performance](docs/performance.md) | Measurements; [nmap benchmark](docs/BENCHMARK-NMAP.md) |
| [Limitations](docs/limitations.md) | What the results do and don't cover |
| [Development](docs/development.md) | Tests, screenshots, releases |
| [Changelog](CHANGELOG.md) | Release history |

## License

Apache License 2.0, see [LICENSE](LICENSE).
