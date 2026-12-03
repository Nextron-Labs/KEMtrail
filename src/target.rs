//! Target specification parsing.

use std::collections::HashSet;
use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// TLS from the first byte (HTTPS, IMAPS, LDAPS, ...).
    Tls,
    /// SMTP with STARTTLS.
    Smtp,
    /// IMAP with STARTTLS.
    Imap,
    /// POP3 with STLS.
    Pop3,
    /// SSH key exchange.
    Ssh,
}

impl Protocol {
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Tls => 443,
            Protocol::Smtp => 25,
            Protocol::Imap => 143,
            Protocol::Pop3 => 110,
            Protocol::Ssh => 22,
        }
    }

    /// Protocol guess for a bare `host:port` when none was given.
    pub fn for_port(port: u16) -> Protocol {
        match port {
            22 => Protocol::Ssh,
            25 | 587 => Protocol::Smtp,
            143 => Protocol::Imap,
            110 => Protocol::Pop3,
            _ => Protocol::Tls,
        }
    }

    pub fn is_tls(self) -> bool {
        !matches!(self, Protocol::Ssh)
    }

    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tls => "tls",
            Protocol::Smtp => "smtp+starttls",
            Protocol::Imap => "imap+starttls",
            Protocol::Pop3 => "pop3+starttls",
            Protocol::Ssh => "ssh",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Target {
    /// The text this target was parsed from.
    pub input: String,
    /// Host name or IP literal used to connect.
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
    /// Server name sent in TLS SNI and used for certificate name checks.
    /// `None` for IP literals without an explicit SNI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Address to connect to instead of resolving `host` (from imports).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    pub source: String,
}

impl Target {
    pub fn display(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        let mut s = format!("{host}:{}", self.port);
        if self.protocol != Protocol::Tls {
            s.push_str(&format!(" ({})", self.protocol.label()));
        }
        if let Some(sni) = &self.sni
            && sni != &self.host
            && self.protocol.is_tls()
        {
            s.push_str(&format!(" [sni {sni}]"));
        }
        s
    }

    fn key(&self) -> (String, u16, Option<String>, Protocol, Option<IpAddr>) {
        (self.host.to_ascii_lowercase(), self.port, self.sni.clone(), self.protocol, self.address)
    }
}

pub struct TargetOptions {
    /// Protocol for targets that do not specify one; `None` = guess from port.
    pub protocol: Option<Protocol>,
    pub default_port: Option<u16>,
    pub sni: Option<String>,
}

fn is_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

/// Parse one target specification.
///
/// Accepted forms: `host`, `host:port`, `1.2.3.4:443`, `[2001:db8::1]:443`,
/// `2001:db8::1`, and URLs (`https://host/path`, `smtp://host`, `ssh://host:2222`).
/// An optional second whitespace-separated field sets the SNI.
pub fn parse_target(line: &str, opts: &TargetOptions, source: &str) -> Result<Target> {
    let mut fields = line.split_whitespace();
    let spec = fields.next().context("empty target")?;
    let sni_field = fields.next().map(|s| s.trim_start_matches("sni=").to_string());
    if fields.next().is_some() {
        bail!("unexpected extra fields in target {line:?}");
    }

    let (scheme_proto, rest) = match spec.split_once("://") {
        Some((scheme, rest)) => {
            let p = match scheme.to_ascii_lowercase().as_str() {
                "https" | "tls" | "imaps" | "pop3s" | "smtps" | "ldaps" | "ftps" | "wss" => Protocol::Tls,
                "smtp" | "submission" => Protocol::Smtp,
                "imap" => Protocol::Imap,
                "pop3" => Protocol::Pop3,
                "ssh" => Protocol::Ssh,
                other => bail!("unsupported scheme {other:?} in {spec:?}"),
            };
            let default_port = match scheme.to_ascii_lowercase().as_str() {
                "https" | "wss" => 443,
                "imaps" => 993,
                "pop3s" => 995,
                "smtps" => 465,
                "ldaps" => 636,
                "ftps" => 990,
                "submission" => 587,
                _ => p.default_port(),
            };
            // Strip path, query and userinfo.
            let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            let authority = authority.rsplit_once('@').map(|(_, a)| a).unwrap_or(authority);
            (Some((p, default_port)), authority.to_string())
        }
        None => (None, spec.to_string()),
    };

    let (host, port) = split_host_port(&rest)?;
    if host.is_empty() {
        bail!("missing host in {spec:?}");
    }
    let protocol = match (scheme_proto, opts.protocol) {
        (Some((p, _)), _) => p,
        (None, Some(p)) => p,
        (None, None) => Protocol::for_port(port.or(opts.default_port).unwrap_or(443)),
    };
    let port = port
        .or_else(|| scheme_proto.map(|(_, dp)| dp))
        .or(opts.default_port)
        .unwrap_or_else(|| protocol.default_port());

    let sni = sni_field.or_else(|| opts.sni.clone()).or_else(|| if is_ip(&host) { None } else { Some(host.clone()) });

    Ok(Target { input: line.trim().to_string(), host, port, protocol, sni, address: None, source: source.to_string() })
}

fn split_host_port(s: &str) -> Result<(String, Option<u16>)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']').context("unterminated '[' in IPv6 target")?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().with_context(|| format!("bad port {p:?}"))?),
            None if after.is_empty() => None,
            None => bail!("unexpected text after ']' in {s:?}"),
        };
        return Ok((host.to_string(), port));
    }
    if s.matches(':').count() > 1 {
        // Bare IPv6 literal without port.
        if s.parse::<IpAddr>().is_ok() {
            return Ok((s.to_string(), None));
        }
        bail!("ambiguous target {s:?}: put IPv6 addresses in brackets, e.g. [2001:db8::1]:443");
    }
    match s.rsplit_once(':') {
        Some((h, p)) => {
            let port = p.parse::<u16>().with_context(|| format!("bad port {p:?} in {s:?}"))?;
            if port == 0 {
                bail!("port 0 in {s:?}");
            }
            Ok((h.to_string(), Some(port)))
        }
        None => Ok((s.to_string(), None)),
    }
}

/// Parse a target list (one per line; `#` comments and blank lines ignored).
pub fn parse_target_list(text: &str, opts: &TargetOptions, source: &str) -> Result<Vec<Target>> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let t = parse_target(line, opts, &format!("{source}:{}", i + 1))
            .with_context(|| format!("{source} line {}", i + 1))?;
        out.push(t);
    }
    Ok(out)
}

/// Remove duplicate targets, keeping the first occurrence.
pub fn dedupe(targets: Vec<Target>) -> Vec<Target> {
    let mut seen = HashSet::new();
    targets.into_iter().filter(|t| seen.insert(t.key())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> TargetOptions {
        TargetOptions { protocol: None, default_port: None, sni: None }
    }

    #[test]
    fn parses_common_forms() {
        let t = parse_target("example.com", &opts(), "cli").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.protocol), ("example.com", 443, Protocol::Tls));
        assert_eq!(t.sni.as_deref(), Some("example.com"));

        let t = parse_target("192.0.2.1:8443", &opts(), "cli").unwrap();
        assert_eq!(t.port, 8443);
        assert_eq!(t.sni, None, "no SNI for IP literals");

        let t = parse_target("[2001:db8::1]:993", &opts(), "cli").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("2001:db8::1", 993));

        let t = parse_target("2001:db8::1", &opts(), "cli").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("2001:db8::1", 443));

        let t = parse_target("https://www.example.org:8443/path?q=1", &opts(), "cli").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("www.example.org", 8443));
    }

    #[test]
    fn protocol_from_scheme_and_port() {
        assert_eq!(parse_target("mail.example.com:25", &opts(), "x").unwrap().protocol, Protocol::Smtp);
        assert_eq!(parse_target("mail.example.com:587", &opts(), "x").unwrap().protocol, Protocol::Smtp);
        assert_eq!(parse_target("host:22", &opts(), "x").unwrap().protocol, Protocol::Ssh);
        let t = parse_target("ssh://host:2222", &opts(), "x").unwrap();
        assert_eq!((t.protocol, t.port), (Protocol::Ssh, 2222));
        let t = parse_target("imaps://mail.example.com", &opts(), "x").unwrap();
        assert_eq!((t.protocol, t.port), (Protocol::Tls, 993));
        let t = parse_target("smtp://mail.example.com", &opts(), "x").unwrap();
        assert_eq!((t.protocol, t.port), (Protocol::Smtp, 25));
        let o = TargetOptions { protocol: Some(Protocol::Tls), default_port: None, sni: None };
        assert_eq!(parse_target("host:25", &o, "x").unwrap().protocol, Protocol::Tls);
    }

    #[test]
    fn sni_column_and_override() {
        let t = parse_target("192.0.2.10:443 www.example.com", &opts(), "f").unwrap();
        assert_eq!(t.sni.as_deref(), Some("www.example.com"));
        let o = TargetOptions { protocol: None, default_port: None, sni: Some("api.example.com".into()) };
        let t = parse_target("192.0.2.10", &o, "f").unwrap();
        assert_eq!(t.sni.as_deref(), Some("api.example.com"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_target("host:notaport", &opts(), "x").is_err());
        assert!(parse_target("ftp://host", &opts(), "x").is_err());
        assert!(parse_target("2001:db8::1:443x", &opts(), "x").is_err());
        assert!(parse_target("[::1", &opts(), "x").is_err());
    }

    #[test]
    fn list_parsing_and_dedupe() {
        let text = "# comment\nexample.com\n\nexample.com:443  # same\nexample.com:8443\n";
        let ts = parse_target_list(text, &opts(), "list.txt").unwrap();
        assert_eq!(ts.len(), 3);
        assert_eq!(ts[0].source, "list.txt:2");
        assert_eq!(dedupe(ts).len(), 2);
    }
}
