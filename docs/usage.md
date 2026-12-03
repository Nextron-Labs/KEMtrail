# Usage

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

## Examples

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

# HTML report to share; the terminal still shows the text output
kemtrail scan --nmap scan.xml -o report.html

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

## Targets

Target syntax: `host`, `host:port`, `1.2.3.4:443`, `[2001:db8::1]:443`, or URLs (`https://`, `smtp://`, `submission://`, `imap://`, `pop3://`, `imaps://`, `pop3s://`, `smtps://`, `ldaps://`, `ssh://`). Without a scheme, port 22 is SSH, 25/587 SMTP STARTTLS, 143 IMAP STARTTLS, 110 POP3 STARTTLS, and anything else is TLS. Override with `--protocol`. Target files take one target per line; `#` starts a comment.

## Options

| Option | Default | Meaning |
|---|---|---|
| `--profile quick\|standard\|thorough` | `standard` | Probe set: 4, ~11 or ~13 TLS probes per target (SSH always uses 2). |
| `-c, --concurrency` | 128 | Maximum simultaneous connections overall (1–4096). KEMtrail raises its open-file limit if needed. |
| `--per-target` | 4 | Maximum simultaneous probes against one target (1–16). |
| `--connect-timeout` / `-t, --timeout` | 5 s / 8 s | TCP connect timeout / per-probe protocol timeout. |
| `--retries` | 1 | Retries for probes that fail at the network level (0–5). |
| `--alpn h2,http/1.1` | none | For servers that require ALPN (e.g. gRPC). |
| `--require hybrid\|pq-only` | none | Policy check and exit code. |
| `--ordered` | off | Print targets on stdout in input order instead of completion order (still streamed). Use it when you diff the output of repeated scans. |

Run `kemtrail scan --help` for the full list.

## Output formats

- **text** (default): one block per target, then a summary table. Shows probe details with `-v`. With several targets, blocks are printed in completion order, or in input order with `--ordered`.
- **html**: a report for people who don't read JSON: an overview with status counts and key points in plain language, findings grouped by ID with the affected services and how to fix them, a results table, and per service the assessment and the probe evidence (collapsed). It is one self-contained file with no external resources, prints cleanly, and expands all sections when printed. Every value from the scanned servers is escaped, and a Content-Security-Policy allows only the page's own script.
- **json**: the full report: tool version, settings, summary counts, and per target the assessment, findings (with evidence probe IDs and references) and every probe record (offer, result, observation, note, attempts, timing).
- **jsonl**: one target per line, streamed as targets complete (SIEM and pipeline friendly). Two identical scans can therefore print lines in a different order; for diffs use `--ordered` on stdout, or write the file with `-o report.jsonl`, which is always in input order.
- **csv**: one row per target with the key columns (status, negotiated group, PQ options supported/rejected/unknown, TLS 1.2, RSA key exchange, authentication, policy, finding IDs, and at the end `modern_client` and `classical_auth_available`, which tell `refused_key_exchange` apart from `refused_authentication`).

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

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success; with `--require`, every target passes |
| 1 | Error, including invalid arguments |
| 2 | `--require`: at least one target fails the policy |
| 3 | `--require`: no failures, but at least one target could not be confirmed |

## Troubleshooting

- **Everything is "unreachable" or "inconclusive"** while browsers work: check for a local outbound firewall (e.g. Little Snitch, LuLu) holding connections from the new `kemtrail` binary, or a proxy requirement. KEMtrail makes direct TCP connections and does not use HTTP proxies.
- **STARTTLS failures**: check the port and protocol (`smtp://` for 25/587, `imap://` for 143, `pop3://` for 110). Some SMTP servers delay their greeting; raise `--timeout`.
- **`KT-TLS-LARGE-HELLO-FAILS`**: re-test from another network location to separate server problems from middlebox problems.

---

[← Back to README](../README.md) · [Documentation index](README.md)
