//! Output renderers: text and HTML (people), JSON / JSONL / CSV (automation).

use std::fmt::Write as _;

use crate::assess::{AuthStatus, KxStatus, Priority, TargetState};
use crate::model::{ProbeResult, Tri};
use crate::scan::{ScanReport, TargetReport, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// Text per target and a summary table
    Text,
    /// Full report with every probe
    Json,
    /// One target per line, streamed
    Jsonl,
    /// One row per target
    Csv,
    /// Self-contained HTML report to share
    Html,
}

impl Format {
    pub fn from_path(p: &str) -> Option<Format> {
        let l = p.to_ascii_lowercase();
        if l.ends_with(".jsonl") || l.ends_with(".ndjson") {
            Some(Format::Jsonl)
        } else if l.ends_with(".json") {
            Some(Format::Json)
        } else if l.ends_with(".csv") {
            Some(Format::Csv)
        } else if l.ends_with(".html") || l.ends_with(".htm") {
            Some(Format::Html)
        } else if l.ends_with(".txt") || l.ends_with(".log") {
            Some(Format::Text)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
pub struct Style {
    pub color: bool,
    pub verbose: bool,
}

impl Style {
    fn c(&self, code: &str, s: &str) -> String {
        if self.color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    fn bold(&self, s: &str) -> String {
        self.c("1", s)
    }
    fn dim(&self, s: &str) -> String {
        self.c("2", s)
    }
    fn kx(&self, st: KxStatus) -> String {
        let code = match st {
            KxStatus::PqRequired | KxStatus::PqWithClassicalFallback | KxStatus::PqNegotiated => "1;32",
            KxStatus::PqSupportedNotPreferred | KxStatus::PqSupported => "1;33",
            KxStatus::ClassicalOnly | KxStatus::ClassicalNegotiated => "1;31",
            KxStatus::Inconclusive | KxStatus::NotAssessed => "1;90",
        };
        self.c(code, st.label())
    }
    fn auth(&self, st: AuthStatus) -> String {
        let code = match st {
            AuthStatus::Pq => "1;32",
            AuthStatus::Mixed => "1;33",
            AuthStatus::Classical => "1;33",
            _ => "1;90",
        };
        self.c(code, st.label())
    }
    fn prio(&self, p: Priority) -> String {
        let code = match p {
            Priority::High => "1;31",
            Priority::Medium => "1;33",
            Priority::Low => "36",
            Priority::Info => "90",
        };
        self.c(code, &format!("{:<6}", p.label()))
    }
}

fn mark(t: Tri) -> &'static str {
    match t {
        Tri::Yes => "+",
        Tri::No => "-",
        Tri::Unknown => "?",
    }
}

fn wrap(text: &str, width: usize, indent: &str) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for w in text.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + w.len() > width {
            let _ = writeln!(out, "{indent}{line}");
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(w);
    }
    if !line.is_empty() {
        let _ = writeln!(out, "{indent}{line}");
    }
    out
}

pub fn text_target(r: &TargetReport, st: &Style) -> String {
    let mut s = String::new();
    let mut head = r.target.display();
    if let Some(a) = &r.address
        && (r.target.host.parse::<std::net::IpAddr>().is_err() || r.target.address.is_some())
    {
        head.push_str(&format!("  {}", st.dim(&format!("({a})"))));
    }
    let _ = writeln!(s, "{} {}", st.bold("=="), st.bold(&head));
    if let Some(b) = &r.server_banner {
        let _ = writeln!(s, "   {}", st.dim(b));
    }
    if r.state != TargetState::Assessed && r.key_exchange.status == KxStatus::NotAssessed {
        let _ = writeln!(s, "   {:<15}{}", "Not assessed", r.key_exchange.summary);
        let _ = writeln!(s, "   {}", st.dim("No conclusion about PQ support can be drawn for this target."));
        s.push('\n');
        return s;
    }

    let kx = &r.key_exchange;
    let _ = writeln!(s, "   {:<15}{}", "Key exchange", st.kx(kx.status));
    s.push_str(&wrap(&kx.summary, 84, "                  "));
    if let Some(n) = &kx.negotiated {
        let strength =
            serde_json::to_value(n.strength).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let mut line = format!("negotiated  {}", n.algorithm);
        if let Some(v) = &n.version {
            line.push_str(&format!(", {v}"));
        }
        if let Some(c) = &n.client {
            line.push_str(&format!(" by {c}"));
        }
        line.push_str(&format!(" ({}) [{}]", strength.replace('_', " "), n.evidence));
        let _ = writeln!(s, "                  {line}");
    }
    if !kx.pq_options.is_empty() {
        let items: Vec<String> = kx.pq_options.iter().map(|o| format!("{}{}", mark(o.supported), o.name)).collect();
        s.push_str(&wrap(&format!("PQ options  {}", items.join("  ")), 84, "                  "));
    }
    if !kx.classical_paths.is_empty() {
        let items: Vec<String> =
            kx.classical_paths.iter().map(|c| format!("{}: {}", short_path(&c.path), c.accepted.label())).collect();
        s.push_str(&wrap(&format!("classical   {}", items.join(" | ")), 84, "                  "));
    }
    if st.verbose {
        for d in &kx.derived_negotiation {
            let _ = writeln!(
                s,
                "                  {} {} -> {}",
                st.dim("derived:"),
                d.client.as_deref().unwrap_or("client"),
                d.algorithm
            );
        }
    }
    for c in &kx.caveats {
        s.push_str(&wrap(&format!("note: {c}"), 84, "                  "));
    }

    let a = &r.authentication;
    let _ = writeln!(s, "   {:<15}{}", "Authentication", st.auth(a.status));
    s.push_str(&wrap(&a.summary, 84, "                  "));
    let mut bits = Vec::new();
    if let Some(t) = &a.trust {
        bits.push(format!("trust: {}", t.status.replace('_', " ")));
    }
    if r.target.protocol.is_tls() {
        bits.push(format!("ML-DSA when requested: {}", a.pq_auth_available.label()));
    }
    if let Some(leaf) = a.chain.first() {
        bits.push(expiry_text(leaf.days_remaining));
    }
    if !bits.is_empty() {
        let _ = writeln!(s, "                  {}", bits.join(" | "));
    }

    if let Some(p) = &r.policy {
        let v = match p.verdict {
            Verdict::Pass => st.c("1;32", "PASS"),
            Verdict::Fail => st.c("1;31", "FAIL"),
            Verdict::Unknown => st.c("1;90", "UNKNOWN"),
        };
        let pol = serde_json::to_value(p.policy).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let _ = writeln!(s, "   {:<15}{} ({}): {}", "Policy", v, pol, p.reason);
    }

    if !r.findings.is_empty() {
        let _ = writeln!(s, "   Findings");
        for f in &r.findings {
            let _ = writeln!(s, "     {} {}  {}", st.prio(f.priority), st.bold(&f.id), f.title);
            s.push_str(&wrap(&f.detail, 80, "            "));
            if f.priority > Priority::Info {
                s.push_str(&wrap(&format!("-> {}", f.recommendation), 80, "            "));
            }
            if st.verbose && !f.evidence.is_empty() {
                let _ = writeln!(s, "            {}", st.dim(&format!("evidence: {}", f.evidence.join(", "))));
            }
        }
    }

    if st.verbose {
        let _ = writeln!(s, "   Probes");
        for p in &r.probes {
            let res = match p.result {
                ProbeResult::Accepted => "accepted",
                ProbeResult::Rejected => "rejected",
                ProbeResult::Inconclusive => "inconclusive",
                ProbeResult::Skipped => "skipped",
            };
            let mut line = format!("     {:<28} {:<13} {}", p.id, res, p.observation.short());
            if p.result != ProbeResult::Skipped {
                line.push_str(&format!("  {}", st.dim(&format!("{} ms, {} attempt(s)", p.duration_ms, p.attempts))));
            }
            let _ = writeln!(s, "{line}");
            if let Some(n) = &p.note {
                let _ = writeln!(s, "     {:<28} {}", "", st.dim(n));
            }
        }
    }
    s.push('\n');
    s
}

/// Wrap a comma-separated list without splitting an item across lines.
fn wrap_items(prefix: &str, items: &[String], width: usize, indent: &str) -> String {
    let mut out = String::new();
    let mut line = prefix.to_string();
    for (i, item) in items.iter().enumerate() {
        let piece = if i + 1 < items.len() { format!("{item},") } else { item.clone() };
        if i > 0 && line.len() + 1 + piece.len() > width {
            let _ = writeln!(out, "{indent}{line}");
            line = piece;
        } else {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(&piece);
        }
    }
    if !line.is_empty() {
        let _ = writeln!(out, "{indent}{line}");
    }
    out
}

fn plural(n: i64) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Human wording for whole days until the leaf certificate expires.
pub fn expiry_text(days: i64) -> String {
    match days {
        d if d < 0 => format!("leaf expired {} day{} ago", -d, plural(-d)),
        0 => "leaf expires today".into(),
        d => format!("leaf expires in {d} day{}", plural(d)),
    }
}

pub(crate) fn short_path(p: &str) -> &str {
    if p.starts_with("TLS 1.3") {
        "TLS 1.3"
    } else if p.starts_with("TLS 1.2 static RSA") {
        "static RSA kex"
    } else if p.starts_with("TLS 1.2") {
        "TLS 1.2"
    } else if p.contains("SSH") {
        "offered"
    } else {
        p
    }
}

pub fn text_header(report: &ScanReport) -> String {
    format!(
        "KEMtrail {}  |  {} target(s)  |  profile {}  |  {:.2} s\n\n",
        report.tool.version,
        report.summary.targets,
        serde_json::to_value(report.settings.profile)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default(),
        report.duration_ms as f64 / 1000.0
    )
}

/// Widest target label the summary shows in full. Longer labels are shortened
/// with a visible ellipsis, never cut silently.
const SUMMARY_LABEL_MAX: usize = 64;

/// Fit `s` into `w` characters. Labels that are too long keep their start
/// (host or address) and end (port, SNI) around an ellipsis.
fn fit(s: &str, w: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= w {
        return s.to_string();
    }
    let keep = w.saturating_sub(1);
    let tail = keep / 2;
    let head = keep - tail;
    let mut out: String = chars[..head].iter().collect();
    out.push('\u{2026}');
    out.extend(&chars[chars.len() - tail..]);
    out
}

/// The IP address a target was assessed at (without the port).
pub(crate) fn assessed_ip(t: &TargetReport) -> Option<String> {
    let a = t.address.as_deref()?;
    Some(a.parse::<std::net::SocketAddr>().map(|s| s.ip().to_string()).unwrap_or_else(|_| a.to_string()))
}

/// Summaries get an address column when some target was given by name: its
/// label does not say which address was assessed (round-robin DNS, several
/// backends behind one name).
pub(crate) fn show_addresses(report: &ScanReport) -> bool {
    report.targets.iter().any(|t| t.address.is_some() && t.target.host.parse::<std::net::IpAddr>().is_err())
}

pub fn text_summary(report: &ScanReport, st: &Style) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{}", st.bold("Summary"));
    let w = report
        .targets
        .iter()
        .map(|t| t.target.display().chars().count())
        .max()
        .unwrap_or(6)
        .clamp(6, SUMMARY_LABEL_MAX);
    let addresses = show_addresses(report);
    let aw = report.targets.iter().filter_map(assessed_ip).map(|a| a.len()).max().unwrap_or(0).clamp(7, 39);
    let address_cell = |a: &str| if addresses { format!("{a:<aw$}  ") } else { String::new() };
    let _ = writeln!(
        s,
        "  {:<w$}  {}{:<28} {:<22} {:<10} {:<10}{}",
        "TARGET",
        address_cell("ADDRESS"),
        "KEY EXCHANGE",
        "NEGOTIATED",
        "CLASSICAL",
        "AUTH",
        if report.settings.policy.is_some() { " POLICY" } else { "" },
        w = w
    );
    for t in &report.targets {
        let kx = &t.key_exchange;
        let neg = kx.negotiated.as_ref().map(|n| n.algorithm.clone()).unwrap_or_else(|| "-".into());
        let pol = t
            .policy
            .as_ref()
            .map(|p| {
                let (code, text) = match p.verdict {
                    Verdict::Pass => ("32", "pass"),
                    Verdict::Fail => ("31", "fail"),
                    Verdict::Unknown => ("90", "unknown"),
                };
                format!(" {}", st.c(code, text))
            })
            .unwrap_or_default();
        let name = fit(&t.target.display(), w);
        let label = kx.status.label();
        let pad = 28usize.saturating_sub(label.len());
        let alabel = t.authentication.status.label();
        let apad = 10usize.saturating_sub(alabel.len());
        let _ = writeln!(
            s,
            "  {:<w$}  {}{}{} {:<22} {:<10} {}{}{}",
            name,
            address_cell(&assessed_ip(t).unwrap_or_else(|| "-".into())),
            st.kx(kx.status),
            " ".repeat(pad),
            neg,
            kx.classical_accepted.label(),
            st.auth(t.authentication.status),
            " ".repeat(apad),
            pol,
            w = w
        );
    }
    let sm = &report.summary;
    let _ = writeln!(
        s,
        "\n  {} assessed, {} not assessed, {} probes, {:.2} s",
        sm.assessed,
        sm.not_assessed,
        sm.probes,
        report.duration_ms as f64 / 1000.0
    );
    if !sm.findings.is_empty() {
        let mut v: Vec<_> = sm.findings.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let items: Vec<String> = v.iter().map(|(k, n)| format!("{k} x{n}")).collect();
        s.push_str(&wrap_items("findings:", &items, 90, "  "));
    }
    let _ = writeln!(s, "  {}", st.dim("Details for a finding: kemtrail explain <ID>"));
    s
}

pub fn text(report: &ScanReport, st: &Style) -> String {
    let mut s = text_header(report);
    for t in &report.targets {
        s.push_str(&text_target(t, st));
    }
    s.push_str(&text_summary(report, st));
    s
}

pub fn json(report: &ScanReport) -> String {
    serde_json::to_string_pretty(report).expect("serialize report") + "\n"
}

pub fn jsonl_line(t: &TargetReport) -> String {
    serde_json::to_string(t).expect("serialize target") + "\n"
}

pub fn jsonl(report: &ScanReport) -> String {
    report.targets.iter().map(jsonl_line).collect()
}

const CSV_HEADER: &[&str] = &[
    "target",
    "host",
    "port",
    "protocol",
    "sni",
    "address",
    "state",
    "kx_status",
    "negotiated",
    "pq_supported",
    "modern_client_negotiates_pq",
    "classical_accepted",
    "pq_options_supported",
    "pq_options_rejected",
    "pq_options_unknown",
    "tls12_accepted",
    "rsa_kex_accepted",
    "auth_status",
    "leaf_key",
    "handshake_signature",
    "trust",
    "pq_auth_available",
    "policy",
    "findings",
    "summary",
    // Added in 0.3.0 at the end so existing column positions stay the same.
    "modern_client",
    "classical_auth_available",
];

fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
}

pub fn csv(report: &ScanReport) -> String {
    let mut s = CSV_HEADER.join(",") + "\n";
    for t in &report.targets {
        let kx = &t.key_exchange;
        let opts = |want: Tri| {
            kx.pq_options.iter().filter(|o| o.supported == want).map(|o| o.name.clone()).collect::<Vec<_>>().join(";")
        };
        let path = |prefix: &str| {
            kx.classical_paths
                .iter()
                .find(|c| c.path.starts_with(prefix))
                .map(|c| c.accepted.label().to_string())
                .unwrap_or_default()
        };
        let label = |v: serde_json::Value| v.as_str().unwrap_or_default().to_string();
        let row = [
            t.target.display(),
            t.target.host.clone(),
            t.target.port.to_string(),
            t.target.protocol.label().to_string(),
            t.target.sni.clone().unwrap_or_default(),
            t.address.clone().unwrap_or_default(),
            label(serde_json::to_value(t.state).unwrap()),
            label(serde_json::to_value(kx.status).unwrap()),
            kx.negotiated.as_ref().map(|n| n.algorithm.clone()).unwrap_or_default(),
            kx.pq_supported.label().into(),
            kx.modern_client_negotiates_pq.label().into(),
            kx.classical_accepted.label().into(),
            opts(Tri::Yes),
            opts(Tri::No),
            opts(Tri::Unknown),
            path("TLS 1.2 or earlier"),
            path("TLS 1.2 static RSA"),
            label(serde_json::to_value(t.authentication.status).unwrap()),
            t.authentication.leaf_key.clone().unwrap_or_default(),
            t.authentication.handshake_signature.clone().unwrap_or_default(),
            t.authentication.trust.as_ref().map(|x| x.status.clone()).unwrap_or_default(),
            t.authentication.pq_auth_available.label().into(),
            t.policy.as_ref().map(|p| label(serde_json::to_value(p.verdict).unwrap())).unwrap_or_default(),
            t.findings.iter().map(|f| f.id.clone()).collect::<Vec<_>>().join(";"),
            kx.summary.clone(),
            label(serde_json::to_value(kx.modern_client).unwrap()),
            t.authentication.classical_auth_available.label().into(),
        ];
        s.push_str(&row.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
        s.push('\n');
    }
    s
}

pub fn render(report: &ScanReport, f: Format, st: &Style) -> String {
    match f {
        Format::Text => text(report, st),
        Format::Json => json(report),
        Format::Jsonl => jsonl(report),
        Format::Csv => csv(report),
        Format::Html => crate::html::render(report),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assess::{self, TargetState};
    use crate::scan::{SettingsSummary, Summary, ToolInfo};
    use crate::target::{Protocol, Target};
    use crate::tls::probe::Profile;

    fn tls_target(host: &str, sni: Option<&str>) -> Target {
        Target {
            input: host.into(),
            host: host.into(),
            port: 443,
            protocol: Protocol::Tls,
            sni: sni.map(str::to_string),
            address: None,
            source: "test".into(),
        }
    }

    /// A report with one not-assessed entry per target (enough for layout tests).
    fn report_for(targets: Vec<(Target, Option<&str>)>) -> ScanReport {
        let targets = targets
            .into_iter()
            .enumerate()
            .map(|(index, (target, address))| {
                let a = assess::not_assessed(TargetState::Unreachable, "KT-TARGET-UNREACHABLE", "refused".into());
                TargetReport {
                    target,
                    address: address.map(str::to_string),
                    state: a.state,
                    duration_ms: 0,
                    key_exchange: a.key_exchange,
                    authentication: a.authentication,
                    findings: a.findings,
                    policy: None,
                    server_banner: None,
                    probes: Vec::new(),
                    index,
                }
            })
            .collect::<Vec<_>>();
        ScanReport {
            tool: ToolInfo { name: "kemtrail", version: "0.0.0" },
            started_at: "2026-12-03T00:00:00Z".into(),
            duration_ms: 0,
            settings: SettingsSummary {
                profile: Profile::Standard,
                concurrency: 1,
                per_target: 1,
                connect_timeout_ms: 1000,
                io_timeout_ms: 1000,
                retries: 0,
                policy: None,
            },
            summary: Summary { targets: targets.len(), not_assessed: targets.len(), ..Default::default() },
            targets,
        }
    }

    const PLAIN: Style = Style { color: false, verbose: false };

    /// Hermes I1: an IP target with an SNI override was cut at 48 characters,
    /// in the middle of the name.
    #[test]
    fn summary_shows_sni_labels_in_full() {
        let r = report_for(vec![
            (tls_target("192.0.2.130", Some("support.customer-services.example")), None),
            (tls_target("www.example.com", None), None),
        ]);
        let s = text_summary(&r, &PLAIN);
        assert!(s.contains("192.0.2.130:443 [sni support.customer-services.example]  NOT ASSESSED"), "{s}");
        // Columns stay aligned: both rows start the status at the same position.
        let col = |needle: &str| s.lines().find(|l| l.contains(needle)).unwrap().find("NOT ASSESSED").unwrap();
        assert_eq!(col("192.0.2.130"), col("www.example.com"));
    }

    #[test]
    fn summary_shortens_very_long_labels_visibly() {
        let host = format!("{}.example.com", "a".repeat(80));
        let r = report_for(vec![(tls_target(&host, None), None)]);
        let s = text_summary(&r, &PLAIN);
        let line = s.lines().find(|l| l.contains("NOT ASSESSED")).unwrap();
        assert!(line.contains('\u{2026}'), "{line}");
        assert!(line.contains(".example.com:443  NOT ASSESSED"), "end of the label is kept: {line}");
    }

    /// Hermes I5: with round-robin names the summary must say which address
    /// was assessed.
    #[test]
    fn summary_shows_assessed_address_for_names() {
        let r = report_for(vec![
            (tls_target("support.example.com", None), Some("192.0.2.130:443")),
            (tls_target("192.0.2.9", None), Some("192.0.2.9:443")),
            (tls_target("v6.example.com", None), Some("[2001:db8::1]:443")),
            (tls_target("unresolved.example.com", None), None),
        ]);
        let s = text_summary(&r, &PLAIN);
        let row = |needle: &str| s.lines().find(|l| l.contains(needle)).unwrap().to_string();
        assert!(row("TARGET").contains("ADDRESS"), "{s}");
        assert!(row("support.example.com").contains("192.0.2.130 "), "{s}");
        assert!(row("v6.example.com").contains("2001:db8::1 "), "{s}");
        assert!(row("unresolved.example.com").contains(" - "), "{s}");
        let col = |needle: &str| row(needle).find("NOT ASSESSED").unwrap();
        assert_eq!(col("support.example.com"), col("v6.example.com"));
        assert_eq!(col("support.example.com"), col("192.0.2.9:443"));
    }

    #[test]
    fn summary_without_names_has_no_address_column() {
        let r = report_for(vec![(tls_target("192.0.2.9", None), Some("192.0.2.9:443"))]);
        assert!(!text_summary(&r, &PLAIN).contains("ADDRESS"));
    }

    #[test]
    fn fit_keeps_start_and_end() {
        assert_eq!(fit("abcdefghij", 5), "ab\u{2026}ij");
        assert_eq!(fit("short", 10), "short");
        assert_eq!(fit("h\u{e9}h\u{e9}h\u{e9}h\u{e9}", 5), "h\u{e9}\u{2026}h\u{e9}");
        assert_eq!(fit("abcdefghij", 5).chars().count(), 5);
    }

    #[test]
    fn csv_escaping_and_formula_guard() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("=cmd()"), "'=cmd()");
    }

    #[test]
    fn format_from_extension() {
        assert_eq!(Format::from_path("out.JSON"), Some(Format::Json));
        assert_eq!(Format::from_path("out.jsonl"), Some(Format::Jsonl));
        assert_eq!(Format::from_path("out.csv"), Some(Format::Csv));
        assert_eq!(Format::from_path("report.html"), Some(Format::Html));
        assert_eq!(Format::from_path("REPORT.HTM"), Some(Format::Html));
        assert_eq!(Format::from_path("out.bin"), None);
    }

    #[test]
    fn expiry_wording() {
        assert_eq!(expiry_text(1), "leaf expires in 1 day");
        assert_eq!(expiry_text(29), "leaf expires in 29 days");
        assert_eq!(expiry_text(0), "leaf expires today");
        assert_eq!(expiry_text(-1), "leaf expired 1 day ago");
        assert_eq!(expiry_text(-3), "leaf expired 3 days ago");
    }

    #[test]
    fn wrap_items_keeps_items_whole() {
        let items: Vec<String> = ["KT-AAAA x4", "KT-BBBBBBBB x2", "KT-CC x1"].iter().map(|s| s.to_string()).collect();
        let w = wrap_items("findings:", &items, 26, "  ");
        assert_eq!(w, "  findings: KT-AAAA x4,\n  KT-BBBBBBBB x2, KT-CC x1\n");
        assert!(w.lines().all(|l| !l.trim_end().ends_with("x") && !l.trim_start().starts_with('x')));
    }

    #[test]
    fn wrap_respects_width() {
        let w = wrap("aaa bbb ccc ddd", 7, "> ");
        assert_eq!(w, "> aaa bbb\n> ccc ddd\n");
    }
}
