# Calibration targets

`calibration-targets.txt` in this directory lists five public hosts with
known answers. It is a smoke test for a KEMtrail installation and for the
network it runs on. From a repository checkout:

```bash
kemtrail scan -i docs/calibration-targets.txt
```

Scope: TLS on port 443 only.

If the results match the table below, the scanner, its probe set and your
network path to these hosts are working. The list is kept small. A PQ host
is listed only if the operator's own public documentation states
post-quantum support for it; every host meeting that rule today is
operated by a large CDN or cloud operator, so in practice the list
calibrates your path to those operators' edges. It is not a sample of the
wider web, and a match here says nothing about any other host.

## Expected results

Verified 2026-12-04 with KEMtrail 0.2.0 (standard profile, the default),
from a residential network in Japan, running the command above unchanged.
Status strings are KEMtrail's own key-exchange statuses.

| Host | Status | Negotiated group | Verified | PQ support stated in |
|---|---|---|---|---|
| `www.google.com` | `pq_with_classical_fallback` | X25519MLKEM768 | 2026-12-04 | [Google Cloud PQC roadmap](https://cloud.google.com/blog/products/identity-security/pqc-in-plaintext-google-clouds-post-quantum-cryptography-roadmap) |
| `cloudflare.com` | `pq_with_classical_fallback` | X25519MLKEM768 | 2026-12-04 | [PQC in Cloudflare products](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/) |
| `www.fastly.com` | `pq_with_classical_fallback` | X25519MLKEM768 | 2026-12-04 | [Fastly: end-to-end post-quantum](https://www.fastly.com/blog/post-quantum-key-exchange-origins) |
| `www.akamai.com` | `pq_with_classical_fallback` | X25519MLKEM768 | 2026-12-04 | [Akamai TechDocs: PQC client to edge](https://techdocs.akamai.com/property-mgr/reference/ga-pqc-client-to-edge) |
| `kernel.org` (control) | `classical_only` | x25519 | 2026-12-04 | — (measured control, see below) |

Notes:

- Fastly's document states that ML-KEM key exchange is live on its edge
  but does not name the group. The X25519MLKEM768 attribution for
  `www.fastly.com` is from the verification measurement, not the document.
- A host may accept further PQ groups when they are offered alone
  (`www.google.com` also accepts MLKEM1024). That is not a mismatch; the
  expectation is the status and the group a modern client negotiates.
- All four PQ hosts present classical certificates. Classical
  authentication alongside PQ key exchange is the expected result.

A matching result looks like this (trimmed):

```
== cloudflare.com:443  (104.16.133.229:443)
   Key exchange   PQ + CLASSICAL FALLBACK
                  Hybrid/PQ key exchange (X25519MLKEM768) negotiated for modern clients; classical key
                  exchange is still accepted.
                  negotiated  X25519MLKEM768, TLS 1.3 (completed handshake) [tls-modern]
   Authentication CLASSICAL
```

## If a result does not match

Check your network path first.

- **PQ host reports classical.** An on-path device cannot silently
  remove the post-quantum key share from a ClientHello: in TLS 1.3 that
  breaks the handshake transcript and the connection fails. A clean
  classical result on a documented PQ host means something on the path
  terminated the TLS connection and negotiated on your behalf — a
  TLS-intercepting proxy that offers only classical groups. It presents
  its own certificate instead of the server's; check the certificate
  issuer KEMtrail reports.
- **Probes report inconclusive.** Blocked or dropped offers produce
  inconclusive results, not classical ones. A run full of inconclusive
  results — common behind a proxy, an outbound filter, or a DNS setup
  that does not resolve the way the scanner expects — is a statement
  about the vantage point, not about the targets. Re-run the
  calibration from the least restricted network available.
- **Control reports PQ.** Run the proxy check in reverse before
  concluding the control has drifted: a PQ-capable intercepting proxy
  negotiates PQ on the client side while speaking classical TLS to the
  server, and makes a classical host look post-quantum. Check the
  certificate issuer first.

## The control host

Criterion: TLS 1.3, classical key exchange negotiated, and every
post-quantum group explicitly rejected by the server. A silent host is
not a control.

As of 2026-12-04, to the best of our knowledge, there is no
badssl.com-style stable, purpose-run classical-only reference endpoint
(badssl.com's own endpoint list, checked 2026-12-04, has no such
reference either: its protocol section stops at TLS 1.2, and its
key-exchange section covers finite-field DH and static RSA). The
control is therefore a measured production host, not a guaranteed
fixture.

`kernel.org` met the criterion on 2026-12-04 from the vantage point
above: x25519 negotiated, and all five PQ groups KEMtrail offers
rejected with `handshake_failure` alerts.

The control is the entry most likely to drift. Nothing about a
production host's "no PQ" is permanent: a CDN enablement or a TLS stack
upgrade can flip it at any time, without advance notice. It carries its
verification date for that reason and needs periodic re-checking. If it
starts negotiating a post-quantum group — after the proxy check above —
it has stopped being a control. Please report it on the project's issue
tracker with the KEMtrail version, the date, your network, and the scan
output.
