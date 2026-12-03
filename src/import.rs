//! Import targets from nmap XML (`nmap -oX`), which masscan (`-oX`) also writes.

use anyhow::{Context, Result};
use quick_xml::Reader;
use quick_xml::events::Event;

use crate::target::{Protocol, Target};

/// Ports treated as implicit TLS when nmap did not identify the service.
const TLS_PORTS: &[u16] = &[443, 465, 636, 853, 989, 990, 992, 993, 994, 995, 5061, 5986, 6443, 8443, 9443];

#[derive(Default)]
struct Host {
    addr: Option<String>,
    user_hostname: Option<String>,
    ports: Vec<Port>,
}

#[derive(Default, Clone)]
struct Port {
    port: u16,
    tcp: bool,
    open: bool,
    service: Option<String>,
    tunnel_ssl: bool,
}

/// Decide whether and how to scan an open port.
fn protocol_for(p: &Port, all_open: bool) -> Option<Protocol> {
    let svc = p.service.as_deref().unwrap_or("").to_ascii_lowercase();
    if svc == "ssh" {
        return Some(Protocol::Ssh);
    }
    if p.tunnel_ssl {
        return Some(Protocol::Tls);
    }
    match svc.as_str() {
        "https" | "ssl" | "imaps" | "pop3s" | "smtps" | "ldaps" | "ftps" | "https-alt" | "sip-tls" | "domain-s" => {
            return Some(Protocol::Tls);
        }
        "smtp" | "submission" => return Some(Protocol::Smtp),
        "imap" => return Some(Protocol::Imap),
        "pop3" => return Some(Protocol::Pop3),
        _ => {}
    }
    if TLS_PORTS.contains(&p.port) {
        return Some(Protocol::Tls);
    }
    if p.port == 22 {
        return Some(Protocol::Ssh);
    }
    if all_open { Some(Protocol::Tls) } else { None }
}

#[allow(deprecated)]
fn attr(e: &quick_xml::events::BytesStart<'_>, name: &str) -> Option<String> {
    e.attributes()
        .flatten()
        .find(|a| a.key.as_ref() == name)
        .and_then(|a| a.unescape_value().ok().map(|v| v.into_owned()))
}

/// Result of an nmap import, with counts for explaining empty imports.
#[derive(Debug, Default)]
pub struct NmapImport {
    pub targets: Vec<Target>,
    pub hosts: usize,
    pub open_tcp_ports: usize,
    /// Open TCP ports not recognized as TLS, SSH or STARTTLS mail.
    pub skipped_open_ports: usize,
}

/// Parse nmap XML and return targets for open TCP ports that look like TLS,
/// STARTTLS-capable mail services or SSH. With `all_open`, every other open
/// TCP port is imported as TLS too.
pub fn parse_nmap_xml(xml: &str, source: &str, all_open: bool) -> Result<Vec<Target>> {
    Ok(import_nmap_xml(xml, source, all_open)?.targets)
}

/// Like [`parse_nmap_xml`], with import statistics.
pub fn import_nmap_xml(xml: &str, source: &str, all_open: bool) -> Result<NmapImport> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut out = NmapImport::default();
    let mut host: Option<Host> = None;
    let mut port: Option<Port> = None;
    loop {
        let ev = reader.read_event().with_context(|| format!("parsing {source}"))?;
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let is_empty = matches!(ev, Event::Empty(_));
                match e.name().as_ref() {
                    "host" => host = Some(Host::default()),
                    "address" => {
                        if let Some(h) = host.as_mut() {
                            let ty = attr(e, "addrtype").unwrap_or_default();
                            if (ty == "ipv4" || ty == "ipv6") && h.addr.is_none() {
                                h.addr = attr(e, "addr");
                            }
                        }
                    }
                    "hostname" => {
                        if let Some(h) = host.as_mut()
                            && attr(e, "type").as_deref() == Some("user")
                            && h.user_hostname.is_none()
                        {
                            h.user_hostname = attr(e, "name");
                        }
                    }
                    "port" => {
                        let p = Port {
                            port: attr(e, "portid").and_then(|p| p.parse().ok()).unwrap_or(0),
                            tcp: attr(e, "protocol").as_deref() == Some("tcp"),
                            ..Default::default()
                        };
                        if is_empty {
                            if let Some(h) = host.as_mut() {
                                h.ports.push(p);
                            }
                        } else {
                            port = Some(p);
                        }
                    }
                    "state" => {
                        if let Some(p) = port.as_mut() {
                            p.open = attr(e, "state").as_deref() == Some("open");
                        }
                    }
                    "service" => {
                        if let Some(p) = port.as_mut() {
                            p.service = attr(e, "name");
                            p.tunnel_ssl = attr(e, "tunnel").as_deref() == Some("ssl");
                        }
                    }
                    _ => {}
                }
            }
            Event::End(ref e) => match e.name().as_ref() {
                "port" => {
                    if let (Some(h), Some(p)) = (host.as_mut(), port.take()) {
                        h.ports.push(p);
                    }
                }
                "host" => {
                    if let Some(h) = host.take() {
                        emit(h, source, all_open, &mut out);
                    }
                }
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(out)
}

fn emit(h: Host, source: &str, all_open: bool, out: &mut NmapImport) {
    let Some(addr) = h.addr else { return };
    out.hosts += 1;
    let ip = addr.parse().ok();
    for p in h.ports.iter().filter(|p| p.tcp && p.open && p.port != 0) {
        out.open_tcp_ports += 1;
        let Some(protocol) = protocol_for(p, all_open) else {
            out.skipped_open_ports += 1;
            continue;
        };
        let host = h.user_hostname.clone().unwrap_or_else(|| addr.clone());
        out.targets.push(Target {
            input: format!("{}:{} ({})", host, p.port, p.service.as_deref().unwrap_or("unknown")),
            host,
            port: p.port,
            protocol,
            sni: h.user_hostname.clone(),
            address: ip,
            source: source.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac"/>
<hostnames><hostname name="www.example.com" type="user"/><hostname name="ptr.example.net" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
<port protocol="tcp" portid="25"><state state="open"/><service name="smtp"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
<port protocol="tcp" portid="8443"><state state="closed"/></port>
<port protocol="udp" portid="443"><state state="open"/></port>
</ports></host>
<host><address addr="2001:db8::5" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="993"><state state="open"/></port></ports></host>
</nmaprun>"#;

    #[test]
    fn imports_tls_ssh_and_starttls_ports() {
        let ts = parse_nmap_xml(XML, "scan.xml", false).unwrap();
        let got: Vec<(String, u16, Protocol, Option<String>)> =
            ts.iter().map(|t| (t.host.clone(), t.port, t.protocol, t.sni.clone())).collect();
        assert_eq!(
            got,
            vec![
                ("www.example.com".into(), 22, Protocol::Ssh, Some("www.example.com".into())),
                ("www.example.com".into(), 25, Protocol::Smtp, Some("www.example.com".into())),
                ("www.example.com".into(), 443, Protocol::Tls, Some("www.example.com".into())),
                ("2001:db8::5".into(), 993, Protocol::Tls, None),
            ]
        );
        assert_eq!(ts[0].address, Some("192.0.2.10".parse().unwrap()));
    }

    #[test]
    fn import_counts_skipped_ports() {
        let r = import_nmap_xml(XML, "scan.xml", false).unwrap();
        assert_eq!((r.hosts, r.open_tcp_ports, r.skipped_open_ports, r.targets.len()), (2, 5, 1, 4));
        let r = import_nmap_xml(XML, "scan.xml", true).unwrap();
        assert_eq!(r.skipped_open_ports, 0);
    }

    #[test]
    fn all_open_includes_unknown_ports() {
        let ts = parse_nmap_xml(XML, "scan.xml", true).unwrap();
        assert!(ts.iter().any(|t| t.port == 80 && t.protocol == Protocol::Tls));
    }

    #[test]
    fn masscan_style_empty_port_elements() {
        let xml = r#"<nmaprun><host><address addr="198.51.100.7" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/></port></ports></host></nmaprun>"#;
        let ts = parse_nmap_xml(xml, "m.xml", false).unwrap();
        assert_eq!(ts.len(), 1);
        assert_eq!(ts[0].port, 443);
    }
}
