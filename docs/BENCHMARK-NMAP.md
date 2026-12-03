# KEMtrail vs nmap — performance comparison

Measured 2026-12-03 and summarized in the README ("Why a dedicated scanner?"). Everything below
is reproducible with the commands in "Method". Numbers are wall-clock medians; ratios are
included for convenience.

## Environment

| | |
|---|---|
| Host | Fedora 43, kernel 7.2.11, AMD Ryzen AI 9 HX PRO 370 (24 threads), 58 GB RAM |
| KEMtrail | v0.2.0, release build (`lto = "thin"`, `codegen-units = 1`) |
| nmap | 7.92 (`ssl-enum-ciphers`, `ssh2-enum-algos` from the distribution package) |
| Test servers | OpenSSL 3.5.9 `s_server` (7 configurations), local `sshd` |
| Timing | `/usr/sbin/time -f '%e %M %U %S'`, peak RSS = `%M` |

## 1. One TLS endpoint (localhost, no network variance)

OpenSSL `s_server` with `-groups X25519MLKEM768:X25519`, n = 10 runs, median.

| Tool | Wall | Peak RSS | CPU (user+sys) | TCP connections |
|---|---|---|---|---|
| `kemtrail scan --profile quick` | **0.04 s** | 7.4 MB | 0.03 s | 4 |
| `kemtrail scan` (standard) | **0.03 s** | 7.4 MB | 0.02 s | 11 |
| `kemtrail scan --profile thorough` | **0.03 s** | 7.4 MB | 0.02 s | 13 |
| `nmap --script ssl-enum-ciphers` | 1.61 s | 29.9 MB | 0.17 s | 44 |
| `nmap -p 4443` (port scan only) | 0.04 s | 20.1 MB | 0.03 s | 1 |

**Standard profile is ~54× faster than `ssl-enum-ciphers`** (0.03 s vs 1.61 s) while opening 4×
fewer connections (11 vs 44).

## 2. One SSH endpoint (localhost sshd, OpenSSH 10.0)

n = 10, median.

| Tool | Wall | Peak RSS | CPU | TCP connections |
|---|---|---|---|---|
| `kemtrail scan 127.0.0.1:22` | **0.06 s** | 6.2 MB | 0.03 s | 2 |
| `nmap -sV --script ssh2-enum-algos` | 0.24 s | 98.0 MB | 0.23 s | 3 |
| `nmap -p 22` (port scan only) | 0.03 s | 20.1 MB | 0.02 s | 1 |

## 3. 100 TLS endpoints (20 loopback addresses × 5 ports)

Local lab; kemtrail n = 5, nmap n = 2, median.

| Tool | Wall | Peak RSS | CPU | Throughput |
|---|---|---|---|---|
| `kemtrail scan -i targets.txt` | **0.12 s** | 13.9 MB | 0.10 s | ~830 targets/s |
| `nmap --script ssl-enum-ciphers` | 50.1 s | 35.0 MB | 1.33 s | ~2 targets/s |
| `nmap -sV --version-light` | 156.5 s | 111.0 MB | 0.67 s | ~0.6 targets/s |

KEMtrail is ~420× faster than the cipher-enumeration script and ~1,300× faster than `-sV` on this
lab. Both nmap runs are network-bound (low CPU, high wall), which is exactly the cost KEMtrail
avoids by asking 11 targeted questions instead of enumerating every cipher suite.

## 4. Internet targets (3 runs each, median; variance is the link)

| Target | KEMtrail | nmap | Ratio |
|---|---|---|---|
| `cloudflare.com:443` (TLS) | 0.20 s | 1.44 s (`ssl-enum-ciphers`) | 7× |
| `github.com:22` (SSH) | 0.82 s | 6.58 s (`-sV ssh2-enum-algos`) | 8× |

The ratios shrink over the internet because round-trip time dominates: KEMtrail's probes run
concurrently (4 per target by default), while nmap's cipher enumeration is largely sequential.

## 4b. Real-world endpoint: where profile choice actually matters

A LAN device that **does not answer** ClientHellos offering only PQ groups it does not support, n = 10 interleaved runs, median:

| Profile | Wall | Probes | Connection attempts | Inconclusive |
|---|---|---|---|---|
| quick | **1.38 s** | 4 | 5 | 1 |
| standard | 3.78 s | 11 | 18 | 7 |
| thorough | 3.78 s | 13 | 22 | 9 |
| nmap `ssl-enum-ciphers` | 0.11 s | — | — | — |

**quick is 2.7× faster than standard here**, because each silent non-answer costs ~1 s (timeout +
one retry), and standard triggers seven of them against one for quick. nmap is fastest and answers
nothing about PQ: it never sends a PQ-only ClientHello, so it never hits the silent-drop penalty.

Why this differs from §1: on a fast, well-behaved local server all profiles are dominated by a
fixed per-process cost (§5), so probe count is invisible. Against real devices that drop unknown
groups, probe count (and the timeout per probe) is the whole cost.

## 5. Read this before quoting the numbers

* **Different jobs.** nmap `ssl-enum-ciphers` enumerates every cipher suite per TLS version and
  `-sV` adds service/version detection and host discovery. KEMtrail runs ~11 targeted probes and
  answers three questions (PQ supported? modern client negotiates it? classical still accepted?).
  This is an illustration of cost per useful answer, not a like-for-like benchmark.
* **Output capability differs more than speed.** nmap cannot distinguish hybrid PQ from classical
  key exchange at all — a hybrid-serving and a classical-only server produce identical
  `ssl-enum-ciphers` output, and a PQ-only server produces none. Speed is only meaningful on top
  of that.
* **Loopback has no RTT.** The 100-endpoint and single-endpoint numbers are a best case; on real
  networks add one RTT per connection (11 for standard, 44+ for the nmap script).
* **Single-target local runs are init-bound, not probe-bound.** ~28–30 ms of every run against a
  local server is the first rustls handshake plus aws-lc-rs initialisation; the raw probes cost
  <1 ms each. That is why quick/standard/thorough are indistinguishable in §1 (31.0 / 31.7 / 31.8 ms
  over 30 interleaved runs) and why a 10 ms-resolution timer can make one look slower than another.
  Profile choice only shows up where probes cost round trips or timeouts (§4b).
* **Peak RSS** is the process maximum including shared libraries; KEMtrail settles at ~7 MB for a
  single target and ~14 MB for 100.
* nmap's plain port scan (0.04 s) shows that discovery is cheap; the cost is enumeration, not
  connecting.

## Method (reproduce)

```bash
# one TLS endpoint
time kemtrail scan 127.0.0.1:4443 --sni kemtest.local
time nmap -Pn -n -p 4443 --script ssl-enum-ciphers 127.0.0.1

# one SSH endpoint
time kemtrail scan 127.0.0.1:22
time nmap -Pn -n -p 22 -sV --script ssh2-enum-algos 127.0.0.1

# 100 endpoints (targets.txt: host:port, see README target syntax)
time kemtrail scan -i targets100.txt -q -f jsonl
time nmap -Pn -n -p 4443,4444,4445,4446,4447 --script ssl-enum-ciphers 127.0.0.1-20

# connections per scan (Linux)
tcpdump -i lo -n 'tcp[tcpflags] & tcp-syn != 0 and dst port 4443'   # count SYNs while scanning
```

Raw per-run data (CSV: label,run,elapsed_s,maxrss_kb,user_s,sys_s) stayed on the test host and is
not part of the repository.
