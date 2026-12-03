# Performance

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

For a side-by-side comparison with nmap, see [BENCHMARK-NMAP.md](BENCHMARK-NMAP.md).

## Real-world sanity check

A scan of 50 major public HTTPS sites from one location in December 2026, with three repeated runs, gave:
- 44 negotiate X25519MLKEM768 with classical fallback; 6 are classical-only.
- All 50 authenticate with classical certificates, and none offers ML-DSA.
- All 50 accept TLS 1.2, and 25 still accept static RSA key exchange.
- 3 sites accept MLKEM1024 and 2 accept SecP256r1MLKEM768.

The only inconclusive probes were silent non-answers, which are reported as such. Between two runs, one site changed status because its DNS name rotated between mirrors with different configurations; see [Vantage point](limitations.md).

---

[← Back to README](../README.md) · [Documentation index](README.md)
