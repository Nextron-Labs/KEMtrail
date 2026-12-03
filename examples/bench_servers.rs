//! Local server farm for throughput measurements (see README, "Performance").
//!
//!   cargo run --release --example bench_servers -- <ports> <targets> [one_way_delay_ms] [tarpit_ports] > targets.txt
//!
//! Starts `<ports>` rustls servers on 127.0.0.1 with a mix of configurations
//! (hybrid + fallback, PQ-only, classical, TLS 1.2-only), prints `<targets>`
//! target lines spread across them (unique SNI names keep them distinct),
//! then serves until killed. With a delay, every byte in each direction is
//! delivered that many milliseconds after it was sent (TCP connection setup
//! itself is not delayed). Tarpit ports accept connections and never answer.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use kemtrail::tls::codepoints::group;
use kemtrail::tls::handshake::rustls_group;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;

/// Forward bytes from `r` to `w`, each chunk delivered `d` after it arrived.
async fn delayed<R: AsyncRead + Unpin + Send + 'static, W: AsyncWrite + Unpin + Send + 'static>(
    mut r: R,
    mut w: W,
    d: Duration,
) {
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send((Instant::now() + d, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });
    while let Some((at, chunk)) = rx.recv().await {
        tokio::time::sleep_until(at).await;
        if w.write_all(&chunk).await.is_err() {
            break;
        }
    }
    let _ = w.shutdown().await;
}

async fn serve(cfg: Arc<rustls::ServerConfig>, s: TcpStream, delay: Duration) {
    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
    if delay.is_zero() {
        if let Ok(mut tls) = acceptor.accept(s).await {
            let mut b = [0u8; 64];
            let _ = tokio::time::timeout(Duration::from_secs(1), tls.read(&mut b)).await;
        }
        return;
    }
    let (inner, outer) = tokio::io::duplex(65536);
    let (sr, sw) = s.into_split();
    let (or, ow) = tokio::io::split(outer);
    tokio::spawn(delayed(sr, ow, delay));
    tokio::spawn(delayed(or, sw, delay));
    if let Ok(mut tls) = acceptor.accept(inner).await {
        let mut b = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_secs(1) + delay * 2, tls.read(&mut b)).await;
    }
}

fn config(i: usize) -> Arc<rustls::ServerConfig> {
    let (groups, versions): (Vec<u16>, Vec<&'static rustls::SupportedProtocolVersion>) = match i % 4 {
        0 => (
            vec![group::X25519_MLKEM768, group::X25519, group::SECP256R1],
            vec![&rustls::version::TLS13, &rustls::version::TLS12],
        ),
        1 => (vec![group::X25519_MLKEM768, group::MLKEM768], vec![&rustls::version::TLS13]),
        2 => (vec![group::X25519, group::SECP256R1], vec![&rustls::version::TLS13, &rustls::version::TLS12]),
        _ => (vec![group::X25519, group::SECP256R1], vec![&rustls::version::TLS12]),
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups.iter().map(|g| rustls_group(*g).unwrap()).collect();
    let ck = rcgen::generate_simple_self_signed(vec!["bench.test".into()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key)
            .unwrap(),
    )
}

#[tokio::main]
async fn main() {
    let args: Vec<usize> = std::env::args().skip(1).map(|a| a.parse().expect("number")).collect();
    let ports = args.first().copied().unwrap_or(16);
    let targets = args.get(1).copied().unwrap_or(1000);
    let delay = Duration::from_millis(args.get(2).copied().unwrap_or(0) as u64);
    let tarpits = args.get(3).copied().unwrap_or(0);
    let mut addrs = Vec::new();
    for i in 0..ports + tarpits {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(l.local_addr().unwrap());
        if i >= ports {
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((s, _)) = l.accept().await {
                    held.push(s);
                }
            });
            continue;
        }
        let cfg = config(i);
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { continue };
                tokio::spawn(serve(cfg.clone(), s, delay));
            }
        });
    }
    let mut out = std::io::stdout().lock();
    for t in 0..targets {
        writeln!(out, "{} host{t}.bench.test", addrs[t % addrs.len()]).unwrap();
    }
    out.flush().unwrap();
    drop(out);
    eprintln!("serving {ports} TLS ports, {tarpits} tarpit ports, one-way delay {delay:?}; Ctrl-C to stop");
    std::future::pending::<()>().await;
}
