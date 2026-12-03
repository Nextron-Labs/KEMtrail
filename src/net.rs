//! TCP connection setup and STARTTLS preambles.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

use crate::model::Observation;
use crate::target::Protocol;

#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// TCP connect timeout.
    pub connect: Duration,
    /// Budget for each protocol exchange after connecting (STARTTLS, handshake).
    pub io: Duration,
}

/// Connect to `addr` and run the STARTTLS preamble for `protocol` if needed.
///
/// On failure, returns the observation describing what went wrong.
pub async fn connect(addr: SocketAddr, protocol: Protocol, t: &Timeouts) -> Result<TcpStream, Observation> {
    let mut stream = match timeout(t.connect, TcpStream::connect(addr)).await {
        Err(_) => return Err(Observation::Timeout { stage: "tcp_connect".into() }),
        Ok(Err(e)) => return Err(Observation::ConnectFailed { error: describe_io(&e) }),
        Ok(Ok(s)) => s,
    };
    let _ = stream.set_nodelay(true);
    let deadline = Instant::now() + t.io;
    match protocol {
        Protocol::Smtp => smtp_starttls(&mut stream, deadline).await?,
        Protocol::Imap => imap_starttls(&mut stream, deadline).await?,
        Protocol::Pop3 => pop3_stls(&mut stream, deadline).await?,
        Protocol::Tls | Protocol::Ssh => {}
    }
    Ok(stream)
}

pub fn describe_io(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => "connection refused".into(),
        ConnectionReset => "connection reset".into(),
        HostUnreachable => "host unreachable".into(),
        NetworkUnreachable => "network unreachable".into(),
        AddrNotAvailable => "address not available".into(),
        _ => e.to_string(),
    }
}

/// Line-oriented reader for the plaintext STARTTLS phase. It reads in small
/// chunks; servers send nothing after the "go ahead" reply until the client
/// starts TLS, so no TLS bytes are consumed here.
struct LineReader<'a> {
    stream: &'a mut TcpStream,
    buf: Vec<u8>,
    deadline: Instant,
}

impl LineReader<'_> {
    async fn line(&mut self) -> Result<String, Observation> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(String::from_utf8_lossy(&line).trim_end().to_string());
            }
            if self.buf.len() > 16 * 1024 {
                return Err(Observation::StartTlsFailed { detail: "overlong line from server".into() });
            }
            let mut tmp = [0u8; 1024];
            match timeout_at(self.deadline, self.stream.read(&mut tmp)).await {
                Err(_) => return Err(Observation::Timeout { stage: "starttls".into() }),
                Ok(Ok(0)) => {
                    return Err(Observation::ConnectionClosed {
                        stage: "starttls".into(),
                        bytes_received: self.buf.len(),
                    });
                }
                Ok(Ok(n)) => self.buf.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => return Err(Observation::ConnectionReset { detail: describe_io(&e) }),
            }
        }
    }

    async fn send(&mut self, s: &str) -> Result<(), Observation> {
        match timeout_at(self.deadline, self.stream.write_all(s.as_bytes())).await {
            Err(_) => Err(Observation::Timeout { stage: "starttls".into() }),
            Ok(Err(e)) => Err(Observation::ConnectionReset { detail: describe_io(&e) }),
            Ok(Ok(())) => Ok(()),
        }
    }

    /// Read an SMTP reply (possibly multi-line). Returns (code, lines).
    async fn smtp_reply(&mut self) -> Result<(u16, Vec<String>), Observation> {
        let mut lines = Vec::new();
        loop {
            let l = self.line().await?;
            let code = l.get(..3).and_then(|c| c.parse::<u16>().ok()).ok_or_else(|| Observation::StartTlsFailed {
                detail: format!("unexpected SMTP reply {:?}", truncate(&l)),
            })?;
            let cont = l.as_bytes().get(3) == Some(&b'-');
            lines.push(l);
            if !cont {
                return Ok((code, lines));
            }
            if lines.len() > 200 {
                return Err(Observation::StartTlsFailed { detail: "SMTP reply too long".into() });
            }
        }
    }
}

fn truncate(s: &str) -> String {
    s.chars().take(80).collect()
}

async fn smtp_starttls(stream: &mut TcpStream, deadline: Instant) -> Result<(), Observation> {
    let mut r = LineReader { stream, buf: Vec::new(), deadline };
    let (code, lines) = r.smtp_reply().await?;
    if code != 220 {
        return Err(Observation::StartTlsFailed { detail: format!("SMTP greeting {:?}", truncate(&lines[0])) });
    }
    r.send("EHLO kemtrail.invalid\r\n").await?;
    let (code, lines) = r.smtp_reply().await?;
    if code != 250 {
        return Err(Observation::StartTlsFailed { detail: format!("EHLO rejected: {:?}", truncate(&lines[0])) });
    }
    if !lines.iter().any(|l| l.get(4..).is_some_and(|c| c.trim().eq_ignore_ascii_case("STARTTLS"))) {
        return Err(Observation::StartTlsFailed { detail: "server does not advertise STARTTLS".into() });
    }
    r.send("STARTTLS\r\n").await?;
    let (code, lines) = r.smtp_reply().await?;
    if code != 220 {
        return Err(Observation::StartTlsFailed { detail: format!("STARTTLS refused: {:?}", truncate(&lines[0])) });
    }
    Ok(())
}

async fn imap_starttls(stream: &mut TcpStream, deadline: Instant) -> Result<(), Observation> {
    let mut r = LineReader { stream, buf: Vec::new(), deadline };
    let greeting = r.line().await?;
    if !greeting.starts_with("* OK") {
        return Err(Observation::StartTlsFailed { detail: format!("IMAP greeting {:?}", truncate(&greeting)) });
    }
    r.send("K1 STARTTLS\r\n").await?;
    for _ in 0..50 {
        let l = r.line().await?;
        if let Some(rest) = l.strip_prefix("K1 ") {
            if rest.starts_with("OK") {
                return Ok(());
            }
            return Err(Observation::StartTlsFailed { detail: format!("STARTTLS refused: {:?}", truncate(&l)) });
        }
    }
    Err(Observation::StartTlsFailed { detail: "no tagged reply to STARTTLS".into() })
}

async fn pop3_stls(stream: &mut TcpStream, deadline: Instant) -> Result<(), Observation> {
    let mut r = LineReader { stream, buf: Vec::new(), deadline };
    let greeting = r.line().await?;
    if !greeting.starts_with("+OK") {
        return Err(Observation::StartTlsFailed { detail: format!("POP3 greeting {:?}", truncate(&greeting)) });
    }
    r.send("STLS\r\n").await?;
    let l = r.line().await?;
    if !l.starts_with("+OK") {
        return Err(Observation::StartTlsFailed { detail: format!("STLS refused: {:?}", truncate(&l)) });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    async fn mock(script: &'static [(&'static str, &'static str)], greeting: &'static str) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (rd, mut wr) = s.into_split();
            let mut rd = BufReader::new(rd);
            wr.write_all(greeting.as_bytes()).await.unwrap();
            for (expect, reply) in script {
                let mut line = String::new();
                rd.read_line(&mut line).await.unwrap();
                assert!(line.starts_with(expect), "got {line:?}");
                wr.write_all(reply.as_bytes()).await.unwrap();
            }
            // Hold the connection open briefly.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        addr
    }

    fn t() -> Timeouts {
        Timeouts { connect: Duration::from_secs(2), io: Duration::from_secs(2) }
    }

    #[tokio::test]
    async fn smtp_starttls_multiline() {
        let addr = mock(
            &[
                ("EHLO", "250-mx.example\r\n250-SIZE 100\r\n250-STARTTLS\r\n250 HELP\r\n"),
                ("STARTTLS", "220 2.0.0 Ready\r\n"),
            ],
            "220-mx.example ESMTP\r\n220 more banner\r\n",
        )
        .await;
        connect(addr, Protocol::Smtp, &t()).await.unwrap();
    }

    #[tokio::test]
    async fn smtp_without_starttls_is_reported() {
        let addr = mock(&[("EHLO", "250-mx.example\r\n250 SIZE 100\r\n")], "220 mx ESMTP\r\n").await;
        match connect(addr, Protocol::Smtp, &t()).await {
            Err(Observation::StartTlsFailed { detail }) => assert!(detail.contains("does not advertise")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn imap_and_pop3() {
        let addr = mock(&[("K1 STARTTLS", "K1 OK Begin TLS\r\n")], "* OK IMAP ready\r\n").await;
        connect(addr, Protocol::Imap, &t()).await.unwrap();
        let addr = mock(&[("STLS", "+OK go\r\n")], "+OK POP3 ready\r\n").await;
        connect(addr, Protocol::Pop3, &t()).await.unwrap();
    }

    #[tokio::test]
    async fn refused_connection() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        match connect(addr, Protocol::Tls, &t()).await {
            Err(Observation::ConnectFailed { error }) => assert_eq!(error, "connection refused"),
            other => panic!("unexpected {other:?}"),
        }
    }
}
