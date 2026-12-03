# Development

```bash
cargo test                                  # unit tests + integration tests against local servers
cargo test --test interop -- --ignored      # tests against real OpenSSL 3.5+ and OpenSSH servers
```

The integration tests run rustls servers in different configurations on localhost, plus misbehaving endpoints: a tarpit, a server that closes silently, a non-TLS service, a proxy that drops large ClientHellos, a STARTTLS mail server and mock SSH servers. They check the classifications, and they check that network failures never turn into negative claims. The interop tests use `openssl s_server` (dual ECDSA/ML-DSA certificates, server-side classical preference, an MLKEM1024-only profile, static RSA key exchange) and a real `sshd`.

Layout: `src/tls/` (ClientHello wire format, key shares, rustls handshakes, certificate analysis, probe plan), `src/ssh.rs`, `src/assess.rs` (evidence → assessment and findings), `src/guidance.rs` (finding catalog), `src/report.rs` (text, JSON, JSONL, CSV), `src/import.rs` (nmap XML).

## Screenshots

The README screenshots are real KEMtrail output from a local lab (OpenSSL 3.5+ `s_server` instances and an `sshd`), imported through an nmap XML file that maps names under the reserved `.example` domain to 127.0.0.1. To regenerate them after changing the text output:

```bash
kemtrail scan --nmap lab.xml --require hybrid --color always -q > summary.ansi
python3 scripts/terminal-svg.py summary.ansi docs/images/screenshot-summary.svg --command "kemtrail scan --nmap lab.xml --require hybrid" --title kemtrail
```

`scripts/terminal-svg.py` turns ANSI-colored output into an SVG terminal window; it has no dependencies.

The HTML report screenshot is the top of `report.html` from the same lab, rendered by WebKit on macOS in a browser-window frame:

```bash
kemtrail scan --nmap lab.xml --require hybrid -q -o lab/report.html
cp scripts/screenshot-frame.html lab/frame.html
(cd lab && python3 -m http.server 8765 --bind 127.0.0.1) &
swift scripts/page-screenshot.swift http://127.0.0.1:8765/frame.html shot.png 1330 1154 1
sips -Z 1800 shot.png --out docs/images/screenshot-html-report.png
```

## Releasing

Releases are built by [`.github/workflows/release.yml`](../.github/workflows/release.yml) when a version tag is pushed:

1. Set `version` in `Cargo.toml` and run `cargo build` so `Cargo.lock` follows. Add a section for the version to [CHANGELOG.md](../CHANGELOG.md); it becomes the release notes.
2. Regenerate the findings document: `cargo run --release -- explain --all --markdown > docs/FINDINGS.md`.
3. Commit, then tag and push:

```bash
git tag v0.2.0
git push origin v0.2.0
```

The workflow then:
- checks that the tag matches `Cargo.toml` (`v0.2.0`, or `v0.2` for `0.2.0`) and runs the tests;
- builds the five targets with `--locked`, smoke-tests every binary that can run on its build host, and checks that the Linux binaries are statically linked;
- publishes a GitHub release with `.tar.gz`/`.zip` archives (binary, README, LICENSE and the docs pages) and `SHA256SUMS`. The notes are the CHANGELOG section followed by GitHub's generated list of changes.

Tags with a suffix (`v0.2.0-rc1`) become pre-releases. Pull requests that change the workflow, `Cargo.toml` or `Cargo.lock`, and manual runs ("Run workflow"), run the same builds and upload the archives as workflow artifacts without publishing anything.

---

[← Back to README](../README.md) · [Documentation index](README.md)
