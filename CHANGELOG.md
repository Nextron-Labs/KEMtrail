# Changelog

All notable changes to KEMtrail. The release workflow publishes the section
for the tagged version as the GitHub release notes.

## [Unreleased]

### Added

- **HTML report.** `-o report.html` (or `-f html`) writes a self-contained
  report to hand to colleagues and management: an overview with status counts
  and key points in plain language, findings grouped by ID with the affected
  services and how to fix them, a results table, and per-service details with
  the probe evidence. One file, no external resources, print-friendly. Values
  from scanned servers are escaped, and a Content-Security-Policy allows only
  the page's own script.

## [0.2.0] - 2026-12-03

Fixes from external testing of v0.1.0. Two behaviour changes may affect CI
pipelines: invalid arguments now exit 1 instead of 2, and both `--require`
policies now fail for servers that refuse browser-like clients.

### Fixed

- **ML-DSA-only servers are assessed (KT-1).** Servers with only an ML-DSA
  certificate refuse the browser-like handshake. KEMtrail used to skip the
  ML-DSA probe and report authentication as `unknown`. The ML-DSA probe now runs
  whenever TLS 1.3 works, and the authentication assessment uses its
  certificate chain (e.g. `pq`, ML-DSA-65, handshake signature `mldsa65`).
- **Refused clients are attributed to the right cause (KT-2).**
  `KT-TLS-KX-MODERN-CLIENT-REJECTED` used to fire for any refusal, including
  signature-algorithm failures. It now fires only when none of the browser-like
  groups is accepted. Servers that only complete ML-DSA handshakes get the new
  `KT-TLS-AUTH-PQ-ONLY` finding instead, and unexplained refusals are reported
  as a caveat.
- **`--require hybrid` no longer passes servers that refuse modern clients
  (KT-6).** An ML-KEM-only server (e.g. `MLKEM768` or `MLKEM1024` only) used to
  pass while KEMtrail reported that browser-like clients cannot connect. Both
  policies now fail in that case.
- **Usage errors no longer share an exit code with policy failures (KT-3).**
  Invalid arguments exit 1. Exit codes 2 (policy fail) and 3 (unconfirmed) are
  unchanged, and help and `--version` exit 0.
- **Empty nmap imports explain themselves (KT-4).** When an nmap/masscan file
  yields no TLS, SSH or STARTTLS mail ports, KEMtrail reports how many open
  ports were skipped and points to `--nmap-all-open`. Partial imports print a
  note.
- **Certificate expiry wording (KT-5).** "1 day" instead of "1 days", "expires
  today", and "expired N days ago" for recently expired certificates.
- **Out-of-range options are rejected (KT-7).** `--concurrency 0`,
  `--per-target 0` and `--retries` above 5 used to be silently clamped; they
  are now rejected with a clear message.

### Added

- JSON field `key_exchange.modern_client`: what happens to a browser-like
  client (`pq`, `classical`, `refused_key_exchange`, `refused_authentication`,
  `refused`, `unknown`).
- JSON field `authentication.classical_auth_available`: whether clients that
  offer only classical signature schemes can connect.
- Finding `KT-TLS-AUTH-PQ-ONLY` (medium): only clients that offer ML-DSA can
  connect.
- CLI end-to-end tests for exit codes and argument validation, and OpenSSL
  interop tests for ML-DSA-only and pure ML-KEM servers.

### Changed

- A rejected ML-DSA probe counts as "no ML-DSA" only if it offered a group the
  server is known to accept. A malformed abort additionally needs a completed
  classical-signature handshake for comparison; otherwise the result is
  inconclusive.
- Release notes are taken from this changelog.

## [0.1.0] - 2026-12-03

First release: TLS (direct and SMTP/IMAP/POP3 STARTTLS) and SSH assessment
for post-quantum migration. It covers key exchange and authentication
separately, findings linked to evidence, migration guidance, policy exit codes,
text/JSON/JSONL/CSV output and nmap/masscan import.
