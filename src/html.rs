//! Self-contained HTML report, for people who would rather not read JSON.
//!
//! One file with no external resources: inline CSS, a few lines of inline
//! script (expand all sections, and expand them for printing), and a
//! Content-Security-Policy that allows nothing else. Every value that comes
//! from a scanned server, an import file or the command line is escaped.
//! The markup is also well-formed XML, which the tests check.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::assess::{AuthStatus, Finding, KxStatus, ModernClient, Priority, TargetState};
use crate::guidance;
use crate::model::{ProbeResult, Tri};
use crate::report::{assessed_ip, expiry_text, short_path, show_addresses};
use crate::scan::{ScanReport, TargetReport, Verdict};

const REPO: &str = "https://github.com/Nextron-Labs/KEMtrail";
const FINDINGS_DOC: &str = "https://github.com/Nextron-Labs/KEMtrail/blob/main/docs/FINDINGS.md";

/// Escape text for HTML element content and quoted attribute values.
/// Control characters that are invalid in XML are replaced.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            '\n' | '\t' => o.push(c),
            c if c.is_control() => o.push('\u{fffd}'),
            c => o.push(c),
        }
    }
    o
}

fn label<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The four groups shown in the overview.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bucket {
    Pq = 0,
    Partial = 1,
    Classical = 2,
    Unknown = 3,
}

fn bucket(s: KxStatus) -> Bucket {
    match s {
        KxStatus::PqRequired | KxStatus::PqWithClassicalFallback | KxStatus::PqNegotiated => Bucket::Pq,
        KxStatus::PqSupportedNotPreferred | KxStatus::PqSupported => Bucket::Partial,
        KxStatus::ClassicalOnly | KxStatus::ClassicalNegotiated => Bucket::Classical,
        KxStatus::Inconclusive | KxStatus::NotAssessed => Bucket::Unknown,
    }
}

const BUCKETS: [(&str, &str, &str); 4] = [
    ("good", "Hybrid / PQ key exchange", "negotiated with current clients, or required by the server"),
    ("warn", "PQ supported, not used", "accepted when offered alone, but current clients don't get it"),
    ("bad", "Classical key exchange", "current clients get classical key exchange only"),
    ("muted", "Not determined", "unreachable or inconclusive: no conclusion drawn"),
];

fn kx_tone(s: KxStatus) -> &'static str {
    BUCKETS[bucket(s) as usize].0
}

fn auth_tone(s: AuthStatus) -> &'static str {
    match s {
        AuthStatus::Pq => "good",
        AuthStatus::Mixed | AuthStatus::Classical => "warn",
        AuthStatus::Unknown | AuthStatus::NotAssessed => "muted",
    }
}

fn prio_tone(p: Priority) -> &'static str {
    match p {
        Priority::High => "bad",
        Priority::Medium => "warn",
        Priority::Low => "info",
        Priority::Info => "muted",
    }
}

fn verdict(v: Verdict) -> (&'static str, &'static str) {
    match v {
        Verdict::Pass => ("good", "PASS"),
        Verdict::Fail => ("bad", "FAIL"),
        Verdict::Unknown => ("muted", "UNCONFIRMED"),
    }
}

fn badge(tone: &str, text: &str) -> String {
    format!("<span class=\"badge {tone}\">{}</span>", esc(text))
}

fn kx_meaning(s: KxStatus) -> &'static str {
    match s {
        KxStatus::PqRequired => {
            "Hybrid or PQ key exchange is negotiated, and clients that offer only classical key exchange are refused."
        }
        KxStatus::PqWithClassicalFallback => {
            "Current clients get hybrid or PQ key exchange; older clients can still connect with classical key exchange."
        }
        KxStatus::PqNegotiated => {
            "Current clients get hybrid or PQ key exchange; whether classical-only clients are accepted was not determined."
        }
        KxStatus::PqSupportedNotPreferred => {
            "PQ is accepted when offered alone, but current clients, which also offer classical options, get classical key exchange."
        }
        KxStatus::PqSupported => "PQ is accepted when offered alone; what current clients get was not determined.",
        KxStatus::ClassicalOnly => "Classical key exchange only: every tested PQ option was rejected.",
        KxStatus::ClassicalNegotiated => {
            "Current clients get classical key exchange; whether PQ is supported could not be determined."
        }
        KxStatus::Inconclusive => "The probes got no reliable answers. This is not evidence that PQ is missing.",
        KxStatus::NotAssessed => "The service was unreachable or did not speak the expected protocol.",
    }
}

const ALL_KX: [KxStatus; 9] = [
    KxStatus::PqRequired,
    KxStatus::PqWithClassicalFallback,
    KxStatus::PqNegotiated,
    KxStatus::PqSupportedNotPreferred,
    KxStatus::PqSupported,
    KxStatus::ClassicalOnly,
    KxStatus::ClassicalNegotiated,
    KxStatus::Inconclusive,
    KxStatus::NotAssessed,
];

/// "2026-12-03T20:41:12.5Z" -> "2026-12-03 20:41 UTC"
fn when(s: &str) -> String {
    if s.is_ascii() && s.len() >= 16 && s.ends_with('Z') && s.as_bytes()[10] == b'T' {
        format!("{} {} UTC", &s[..10], &s[11..16])
    } else {
        s.to_string()
    }
}

fn anchor(i: usize) -> String {
    format!("t-{i}")
}

fn finding_anchor(id: &str) -> String {
    format!("f-{}", id.to_ascii_lowercase())
}

/// Findings across all targets, grouped by ID, most urgent first.
struct Group<'a> {
    first: &'a Finding,
    targets: Vec<usize>,
}

fn group_findings(r: &ScanReport) -> Vec<Group<'_>> {
    let mut m: BTreeMap<&str, Group> = BTreeMap::new();
    for (i, t) in r.targets.iter().enumerate() {
        for f in &t.findings {
            let g = m.entry(f.id.as_str()).or_insert(Group { first: f, targets: Vec::new() });
            if g.targets.last() != Some(&i) {
                g.targets.push(i);
            }
        }
    }
    let mut v: Vec<Group> = m.into_values().collect();
    v.sort_by(|a, b| {
        b.first
            .priority
            .cmp(&a.first.priority)
            .then(b.targets.len().cmp(&a.targets.len()))
            .then(a.first.id.cmp(&b.first.id))
    });
    v
}

pub fn render(r: &ScanReport) -> String {
    let mut h = String::with_capacity(32 * 1024 + r.targets.len() * 6 * 1024);
    let date = when(&r.started_at);
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\" />\n");
    // csp() is a constant plus base64: nothing to escape.
    let _ = writeln!(h, "<meta http-equiv=\"Content-Security-Policy\" content=\"{}\" />", csp());
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n");
    h.push_str("<meta name=\"referrer\" content=\"no-referrer\" />\n");
    let _ = writeln!(h, "<meta name=\"generator\" content=\"KEMtrail {}\" />", esc(r.tool.version));
    let _ = writeln!(h, "<title>Post-quantum readiness report, {}</title>", esc(&date));
    let _ = writeln!(h, "<style>{CSS}</style>\n</head>\n<body>");

    let n = r.targets.len();
    let _ = writeln!(
        h,
        "<header class=\"top\"><div class=\"in\"><div class=\"brand\">KEMtrail</div>\
         <h1>Post-quantum readiness report</h1>\
         <div class=\"meta\">{} scanned on {} · KEMtrail {}</div></div></header>",
        esc(&plural(n, "service", "services")),
        esc(&date),
        esc(r.tool.version)
    );
    h.push_str("<main>\n");
    overview(&mut h, r);
    actions(&mut h, r);
    results(&mut h, r);
    details(&mut h, r);
    about(&mut h, r);
    h.push_str("</main>\n");
    let _ = writeln!(
        h,
        "<footer><div class=\"in\">Generated by KEMtrail {} · <a href=\"{REPO}\" rel=\"noopener noreferrer\">{}</a></div></footer>",
        esc(r.tool.version),
        esc(REPO.trim_start_matches("https://"))
    );
    let _ = writeln!(h, "<script>{SCRIPT}</script>\n</body>\n</html>");
    h
}

fn overview(h: &mut String, r: &ScanReport) {
    let n = r.targets.len();
    let mut counts = [0usize; 4];
    for t in &r.targets {
        counts[bucket(t.key_exchange.status) as usize] += 1;
    }
    h.push_str("<section id=\"overview\">\n<h2>Overview</h2>\n<div class=\"cards\">\n");
    for (i, (tone, title, desc)) in BUCKETS.iter().enumerate() {
        let _ = writeln!(
            h,
            "<div class=\"card {tone}\"><div class=\"n\">{}</div><div class=\"l\">{}</div><div class=\"d\">{}</div></div>",
            counts[i],
            esc(title),
            esc(desc)
        );
    }
    h.push_str("</div>\n");
    if n > 0 {
        h.push_str("<div class=\"bar\" role=\"img\" aria-label=\"Key exchange status of all services\">");
        for (i, (tone, title, _)) in BUCKETS.iter().enumerate() {
            if counts[i] > 0 {
                let _ = write!(
                    h,
                    "<span class=\"{tone}\" style=\"width:{:.3}%\" title=\"{}: {}\"></span>",
                    100.0 * counts[i] as f64 / n as f64,
                    esc(title),
                    counts[i]
                );
            }
        }
        h.push_str("</div>\n");
    }

    // Key points in plain language.
    let assessed: Vec<&TargetReport> = r.targets.iter().filter(|t| t.state == TargetState::Assessed).collect();
    let classical_for_modern =
        assessed.iter().filter(|t| t.key_exchange.modern_client_negotiates_pq == Tri::No).count();
    let refused = assessed.iter().filter(|t| t.key_exchange.modern_client == ModernClient::RefusedKeyExchange).count();
    let auth_classical = r.targets.iter().filter(|t| t.authentication.status == AuthStatus::Classical).count();
    let mldsa_on_request = r
        .targets
        .iter()
        .filter(|t| t.authentication.status == AuthStatus::Classical && t.authentication.pq_auth_available == Tri::Yes)
        .count();
    let auth_known = r
        .targets
        .iter()
        .filter(|t| !matches!(t.authentication.status, AuthStatus::Unknown | AuthStatus::NotAssessed))
        .count();
    let mut points: Vec<String> = Vec::new();
    points.push(format!(
        "<strong>{} of {n}</strong> negotiate hybrid or post-quantum key exchange, or require it.",
        counts[Bucket::Pq as usize]
    ));
    if classical_for_modern > 0 {
        points.push(format!(
            "<strong>{}</strong> give current clients classical key exchange. Traffic recorded from these \
             connections today could be decrypted once a cryptographically relevant quantum computer exists \
             (\u{201c}harvest now, decrypt later\u{201d}). Changing this comes first.",
            esc(&plural(classical_for_modern, "service", "services"))
        ));
    }
    if refused > 0 {
        points.push(format!(
            "<strong>{}</strong> refuse current clients: they accept only key exchange groups those clients don\u{2019}t offer.",
            esc(&plural(refused, "service", "services"))
        ));
    }
    if auth_classical > 0 {
        let also = if mldsa_on_request > 0 {
            format!(" ({mldsa_on_request} of them also offer ML-DSA to clients that ask for it)")
        } else {
            String::new()
        };
        points.push(format!(
            "<strong>{auth_classical} of {auth_known}</strong> authenticate with classical signatures{also}. \
             This is less urgent: recorded traffic cannot be used to forge a signature later, so authentication \
             only has to change before such a computer exists."
        ));
    }
    if counts[Bucket::Unknown as usize] > 0 {
        points.push(format!(
            "<strong>{}</strong> could not be assessed or gave inconclusive answers. \
             The report draws no conclusion about their PQ support.",
            esc(&plural(counts[Bucket::Unknown as usize], "service", "services"))
        ));
    }
    if let (Some(p), Some(pc)) = (r.settings.policy, &r.summary.policy) {
        let get = |k: &str| pc.get(k).copied().unwrap_or(0);
        points.push(format!(
            "Policy <code>--require {}</code>: <strong>{} passed</strong>, {} failed, {} unconfirmed.",
            esc(&label(&p)),
            get("pass"),
            get("fail"),
            get("unknown")
        ));
    }
    h.push_str("<ul class=\"points\">\n");
    for p in points {
        let _ = writeln!(h, "<li>{p}</li>");
    }
    h.push_str("</ul>\n</section>\n");
}

fn target_link(r: &ScanReport, i: usize) -> String {
    format!("<a href=\"#{}\">{}</a>", anchor(i), esc(&r.targets[i].target.display()))
}

fn actions(h: &mut String, r: &ScanReport) {
    let groups = group_findings(r);
    let (todo, notes): (Vec<&Group>, Vec<&Group>) = groups.iter().partition(|g| g.first.priority > Priority::Info);
    h.push_str("<section id=\"actions\">\n<h2>What to do</h2>\n");
    if todo.is_empty() {
        h.push_str("<p>No findings that need action.</p>\n");
    } else {
        let _ = writeln!(
            h,
            "<p class=\"lead\">{}, most urgent first. Each one lists the affected services and what to change.</p>",
            esc(&plural(todo.len(), "finding", "findings"))
        );
    }
    for g in todo {
        finding_card(h, r, g, "Affected");
    }
    if !notes.is_empty() {
        h.push_str("<h3 class=\"sub\">Notes</h3>\n<p class=\"lead\">Observations that need no change.</p>\n");
        for g in notes {
            finding_card(h, r, g, "Services");
        }
    }
    h.push_str("</section>\n");
}

fn finding_card(h: &mut String, r: &ScanReport, g: &Group, services: &str) {
    let f = g.first;
    let tone = prio_tone(f.priority);
    let _ = writeln!(h, "<article class=\"finding {tone}\" id=\"{}\">", esc(&finding_anchor(&f.id)));
    let _ = writeln!(
        h,
        "<div class=\"fhead\">{} <code>{}</code><h3>{}</h3><span class=\"count\">{}</span></div>",
        badge(tone, f.priority.label()),
        esc(&f.id),
        esc(&f.title),
        esc(&plural(g.targets.len(), "service", "services"))
    );
    if f.priority > Priority::Info {
        let _ = writeln!(h, "<p class=\"rec\"><strong>What to do:</strong> {}</p>", esc(&f.recommendation));
    }
    const SHOWN: usize = 12;
    let links: Vec<String> = g.targets.iter().map(|&i| target_link(r, i)).collect();
    let _ = write!(
        h,
        "<p class=\"affected\"><span class=\"k\">{}:</span> {}",
        esc(services),
        links[..links.len().min(SHOWN)].join(", ")
    );
    if links.len() > SHOWN {
        let _ = write!(
            h,
            "</p>\n<details class=\"more\"><summary>{} more</summary><p class=\"affected\">{}",
            links.len() - SHOWN,
            links[SHOWN..].join(", ")
        );
        h.push_str("</p></details>\n");
    } else {
        h.push_str("</p>\n");
    }
    if let Some(e) = guidance::lookup(&f.id) {
        let summary = if f.priority > Priority::Info { "Why it matters and how to fix it" } else { "More about this" };
        let _ = writeln!(h, "<details><summary>{summary}</summary>");
        let _ = writeln!(h, "<p>{}</p>", esc(&e.explanation.split_whitespace().collect::<Vec<_>>().join(" ")));
        let _ = writeln!(h, "<pre>{}</pre>", esc(e.remediation));
        if !e.references.is_empty() {
            h.push_str("<ul class=\"refs\">\n");
            for rf in e.references {
                let _ = writeln!(
                    h,
                    "<li><a href=\"{}\" rel=\"noopener noreferrer\">{}</a></li>",
                    esc(rf.url),
                    esc(rf.title)
                );
            }
            h.push_str("</ul>\n");
        }
        h.push_str("</details>\n");
    }
    h.push_str("</article>\n");
}

fn findings_cell(t: &TargetReport) -> String {
    let mut parts = Vec::new();
    for p in [Priority::High, Priority::Medium, Priority::Low] {
        let c = t.findings.iter().filter(|f| f.priority == p).count();
        if c > 0 {
            parts.push(badge(prio_tone(p), &format!("{c} {}", p.label().to_ascii_lowercase())));
        }
    }
    if parts.is_empty() { "<span class=\"dim\">none</span>".into() } else { parts.join(" ") }
}

fn results(h: &mut String, r: &ScanReport) {
    let policy = r.settings.policy.is_some();
    let addresses = show_addresses(r);
    h.push_str(
        "<section id=\"results\">\n<h2>Results by service</h2>\n<div class=\"scroll\"><table class=\"results\">\n",
    );
    let _ = writeln!(
        h,
        "<thead><tr><th>Service</th>{}<th>Key exchange</th><th>Negotiated</th><th>Classical accepted</th>\
         <th>Authentication</th>{}<th>Findings</th></tr></thead>\n<tbody>",
        if addresses { "<th>Address</th>" } else { "" },
        if policy { "<th>Policy</th>" } else { "" }
    );
    for (i, t) in r.targets.iter().enumerate() {
        let kx = &t.key_exchange;
        let neg = kx.negotiated.as_ref().map(|n| n.algorithm.as_str()).unwrap_or("\u{2013}");
        let pol = if policy {
            let cell = t
                .policy
                .as_ref()
                .map(|p| {
                    let (tone, text) = verdict(p.verdict);
                    badge(tone, text)
                })
                .unwrap_or_default();
            format!("<td>{cell}</td>")
        } else {
            String::new()
        };
        let addr = if addresses {
            format!("<td class=\"mono\">{}</td>", esc(&assessed_ip(t).unwrap_or_else(|| "\u{2013}".into())))
        } else {
            String::new()
        };
        let _ = writeln!(
            h,
            "<tr><td>{}</td>{addr}<td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td>{pol}<td>{}</td></tr>",
            target_link(r, i),
            badge(kx_tone(kx.status), kx.status.label()),
            esc(neg),
            esc(kx.classical_accepted.label()),
            badge(auth_tone(t.authentication.status), t.authentication.status.label()),
            findings_cell(t)
        );
    }
    h.push_str("</tbody></table></div>\n</section>\n");
}

fn details(h: &mut String, r: &ScanReport) {
    h.push_str(
        "<section id=\"details\">\n<div class=\"tools\"><h2>Service details</h2><span class=\"toolbar\">\
         <button type=\"button\" data-act=\"open\">Expand all</button> \
         <button type=\"button\" data-act=\"close\">Collapse all</button></span></div>\n",
    );
    for (i, t) in r.targets.iter().enumerate() {
        target_card(h, i, t);
    }
    h.push_str("</section>\n");
}

fn dl(h: &mut String, rows: &[(&str, String)]) {
    if rows.is_empty() {
        return;
    }
    h.push_str("<dl>");
    for (k, v) in rows {
        let _ = write!(h, "<dt>{}</dt><dd>{v}</dd>", esc(k));
    }
    h.push_str("</dl>\n");
}

fn tri_chip(name: &str, t: Tri) -> String {
    let (class, title) = match t {
        Tri::Yes => ("yes", "accepted"),
        Tri::No => ("no", "rejected"),
        Tri::Unknown => ("unknown", "not determined"),
    };
    let mark = if t == Tri::Unknown { "?" } else { "" };
    format!("<span class=\"chip {class}\" title=\"{title}\">{}{mark}</span>", esc(name))
}

fn target_card(h: &mut String, i: usize, t: &TargetReport) {
    let kx = &t.key_exchange;
    let a = &t.authentication;
    let _ = writeln!(h, "<article class=\"target\" id=\"{}\">", anchor(i));
    let mut head = format!("<h3>{}", esc(&t.target.display()));
    if let Some(addr) = &t.address
        && (t.target.host.parse::<std::net::IpAddr>().is_err() || t.target.address.is_some())
    {
        let _ = write!(head, " <span class=\"addr\">{}</span>", esc(addr));
    }
    head.push_str("</h3>");
    let _ = writeln!(h, "{head}");
    if let Some(b) = &t.server_banner {
        let _ = writeln!(h, "<p class=\"banner mono\">{}</p>", esc(b));
    }

    if t.state != TargetState::Assessed && kx.status == KxStatus::NotAssessed {
        let _ = writeln!(
            h,
            "<p>{} {}</p>\n<p class=\"dim\">No conclusion about PQ support can be drawn for this service.</p>",
            badge("muted", kx.status.label()),
            esc(&kx.summary)
        );
    } else {
        h.push_str("<div class=\"cols\">\n<div>\n");
        let _ = writeln!(h, "<h4>Key exchange {}</h4>", badge(kx_tone(kx.status), kx.status.label()));
        let _ = writeln!(h, "<p>{}</p>", esc(&kx.summary));
        let mut rows: Vec<(&str, String)> = Vec::new();
        if let Some(n) = &kx.negotiated {
            let mut s = format!("<span class=\"mono\">{}</span>", esc(&n.algorithm));
            if let Some(v) = &n.version {
                let _ = write!(s, ", {}", esc(v));
            }
            if let Some(c) = &n.client {
                let _ = write!(s, " by {}", esc(c));
            }
            let _ = write!(
                s,
                " <span class=\"dim\">({}, probe {})</span>",
                esc(&label(&n.strength).replace('_', " ")),
                esc(&n.evidence)
            );
            rows.push(("Negotiated", s));
        }
        if !kx.pq_options.is_empty() {
            rows.push((
                "PQ options",
                kx.pq_options.iter().map(|o| tri_chip(&o.name, o.supported)).collect::<Vec<_>>().join(" "),
            ));
        }
        if !kx.classical_paths.is_empty() {
            rows.push((
                "Classical",
                kx.classical_paths
                    .iter()
                    .map(|c| tri_chip(short_path(&c.path), c.accepted))
                    .collect::<Vec<_>>()
                    .join(" "),
            ));
        }
        dl(h, &rows);
        for c in &kx.caveats {
            let _ = writeln!(h, "<p class=\"note\">{}</p>", esc(c));
        }
        h.push_str("</div>\n<div>\n");
        let _ = writeln!(h, "<h4>Authentication {}</h4>", badge(auth_tone(a.status), a.status.label()));
        let _ = writeln!(h, "<p>{}</p>", esc(&a.summary));
        let mut rows: Vec<(&str, String)> = Vec::new();
        if let Some(k) = &a.leaf_key {
            rows.push(("Certificate key", esc(k)));
        }
        if let Some(s) = &a.handshake_signature {
            rows.push((
                if t.target.protocol.is_tls() { "Signature" } else { "Host key" },
                format!("<span class=\"mono\">{}</span>", esc(s)),
            ));
        }
        if let Some(tr) = &a.trust {
            rows.push(("Trust", esc(&tr.status.replace('_', " "))));
        }
        if t.target.protocol.is_tls() {
            rows.push(("ML-DSA when requested", esc(a.pq_auth_available.label())));
        }
        if let Some(leaf) = a.chain.first() {
            rows.push(("Expiry", esc(&expiry_text(leaf.days_remaining).replacen("leaf ", "certificate ", 1))));
        }
        dl(h, &rows);
        h.push_str("</div>\n</div>\n");
    }

    if let Some(p) = &t.policy {
        let (tone, text) = verdict(p.verdict);
        let _ = writeln!(
            h,
            "<p class=\"policy\">{} <code>--require {}</code>: {}</p>",
            badge(tone, text),
            esc(&label(&p.policy)),
            esc(&p.reason)
        );
    }

    if !t.findings.is_empty() {
        h.push_str("<h4>Findings</h4>\n<ul class=\"tfind\">\n");
        for f in &t.findings {
            let _ = writeln!(
                h,
                "<li>{} <a href=\"#{}\"><code>{}</code></a> {}<div class=\"fd\">{}</div></li>",
                badge(prio_tone(f.priority), f.priority.label()),
                esc(&finding_anchor(&f.id)),
                esc(&f.id),
                esc(&f.title),
                esc(&f.detail)
            );
        }
        h.push_str("</ul>\n");
    }

    evidence(h, t);
    h.push_str("</article>\n");
}

fn evidence(h: &mut String, t: &TargetReport) {
    let a = &t.authentication;
    let ran = t.probes.iter().filter(|p| p.result != ProbeResult::Skipped).count();
    if ran == 0 && a.chain.is_empty() && a.host_key_algorithms.is_empty() {
        return;
    }
    let _ = writeln!(
        h,
        "<details class=\"evidence\"><summary>Evidence: {}</summary>",
        esc(&plural(ran, "probe", "probes"))
    );
    if !t.probes.is_empty() {
        h.push_str(
            "<div class=\"scroll\"><table class=\"probes\"><thead><tr><th>Probe</th><th>Question</th><th>Result</th>\
             <th>What the server did</th><th>Time</th></tr></thead><tbody>\n",
        );
        for p in &t.probes {
            let (tone, res) = match p.result {
                ProbeResult::Accepted => ("good", "accepted"),
                ProbeResult::Rejected => ("bad", "rejected"),
                ProbeResult::Inconclusive => ("muted", "inconclusive"),
                ProbeResult::Skipped => ("muted", "skipped"),
            };
            let mut obs = esc(&p.observation.short());
            if let Some(n) = &p.note {
                let _ = write!(obs, "<div class=\"dim\">{}</div>", esc(n));
            }
            let time = if p.result == ProbeResult::Skipped {
                String::new()
            } else {
                format!(
                    "{} ms{}",
                    p.duration_ms,
                    if p.attempts > 1 { format!(", {} attempts", p.attempts) } else { String::new() }
                )
            };
            let _ = writeln!(
                h,
                "<tr><td class=\"mono\">{}</td><td>{}</td><td><span class=\"res {tone}\">{res}</span></td><td>{obs}</td><td class=\"nowrap\">{}</td></tr>",
                esc(&p.id),
                esc(&p.question),
                esc(&time)
            );
        }
        h.push_str("</tbody></table></div>\n");
    }
    if !a.chain.is_empty() {
        h.push_str(
            "<h5>Certificate chain as sent by the server</h5><div class=\"scroll\"><table class=\"probes\"><thead><tr>\
             <th>#</th><th>Subject</th><th>Issuer</th><th>Key</th><th>Signature</th><th>Valid until</th></tr></thead><tbody>\n",
        );
        for c in &a.chain {
            let mut key = c.public_key.algorithm.clone();
            if let Some(b) = c.public_key.bits {
                let _ = write!(key, " {b}");
            }
            if let Some(cv) = &c.public_key.curve {
                let _ = write!(key, " {cv}");
            }
            let _ = writeln!(
                h,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"nowrap\">{}</td></tr>",
                c.position,
                esc(&c.subject),
                esc(&c.issuer),
                esc(&key),
                esc(&c.signature_algorithm),
                esc(&c.not_after)
            );
        }
        h.push_str("</tbody></table></div>\n");
    }
    if !a.host_key_algorithms.is_empty() {
        let _ = writeln!(
            h,
            "<h5>Host key algorithms offered</h5><p class=\"mono\">{}</p>",
            esc(&a.host_key_algorithms.join(", "))
        );
    }
    h.push_str("</details>\n");
}

fn about(h: &mut String, r: &ScanReport) {
    h.push_str("<section id=\"about\">\n<h2>How to read this report</h2>\n");
    h.push_str(
        "<p><em>Current clients</em> means a client that offers both hybrid PQ and classical options, \
         like current browsers for TLS and OpenSSH 10 for SSH. Key exchange status:</p>\n",
    );
    h.push_str("<table class=\"legend\"><tbody>\n");
    for s in ALL_KX {
        let _ = writeln!(h, "<tr><td>{}</td><td>{}</td></tr>", badge(kx_tone(s), s.label()), esc(kx_meaning(s)));
    }
    h.push_str("</tbody></table>\n");
    let _ = writeln!(
        h,
        "<p>PQ options and classical paths: {} accepted, {} rejected, {} not determined.</p>",
        tri_chip("name", Tri::Yes),
        tri_chip("name", Tri::No),
        tri_chip("name", Tri::Unknown)
    );
    h.push_str("<ul class=\"points\">\n");
    for p in [
        "A timeout, reset or missing answer is reported as inconclusive. It is never counted as missing PQ support.",
        "Results describe what these services negotiated with the scanning host at the time of the scan. \
         Load balancers, CDNs and other network paths can give other clients different results.",
        "KEMtrail tests key exchange and server authentication of TLS (including STARTTLS) and SSH. \
         It does not cover client certificates, applications, stored data or other protocols.",
    ] {
        let _ = writeln!(h, "<li>{}</li>", esc(p));
    }
    let _ = writeln!(
        h,
        "<li>Every finding is documented with configuration examples in <a href=\"{FINDINGS_DOC}\" rel=\"noopener noreferrer\">FINDINGS.md</a>; \
         <code>kemtrail explain &lt;ID&gt;</code> prints the same. For automation, write JSON with <code>-o report.json</code>.</li>"
    );
    h.push_str("</ul>\n");

    let s = &r.settings;
    let mut rows: Vec<(&str, String)> = vec![
        ("Started", esc(&when(&r.started_at))),
        ("Duration", format!("{:.2} s", r.duration_ms as f64 / 1000.0)),
        (
            "Services",
            format!("{} ({} assessed, {} not assessed)", r.summary.targets, r.summary.assessed, r.summary.not_assessed),
        ),
        ("Probes", r.summary.probes.to_string()),
        ("Profile", esc(&label(&s.profile))),
        ("Concurrency", format!("{} connections, {} per service", s.concurrency, s.per_target)),
        (
            "Timeouts",
            format!(
                "connect {:.1} s, protocol {:.1} s, {} retries",
                s.connect_timeout_ms as f64 / 1000.0,
                s.io_timeout_ms as f64 / 1000.0,
                s.retries
            ),
        ),
    ];
    if let Some(p) = s.policy {
        rows.push(("Policy", format!("<code>--require {}</code>", esc(&label(&p)))));
    }
    h.push_str("<h3>Scan settings</h3>\n");
    dl(h, &rows);
    h.push_str("</section>\n");
}

/// The page's only script: expand/collapse all sections, and expand them
/// while printing. Kept free of `<` and `&` so the page stays valid XML.
const SCRIPT: &str = "(function(){\
var all=function(o){document.querySelectorAll(\"details\").forEach(function(d){d.open=o})};\
document.querySelectorAll(\"[data-act]\").forEach(function(b){b.addEventListener(\"click\",function(){all(b.getAttribute(\"data-act\")==\"open\")})});\
addEventListener(\"beforeprint\",function(){document.querySelectorAll(\"details\").forEach(function(d){d.setAttribute(\"data-was\",d.open?\"1\":\"0\");d.open=true})});\
addEventListener(\"afterprint\",function(){document.querySelectorAll(\"details[data-was]\").forEach(function(d){d.open=d.getAttribute(\"data-was\")==\"1\";d.removeAttribute(\"data-was\")})});\
})();";

fn csp() -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, SCRIPT.as_bytes());
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{}'; base-uri 'none'; form-action 'none'",
        base64(digest.as_ref())
    )
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(T[((n >> shift) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

const CSS: &str = r#"
:root{--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--soft:#f6f8fa;--good:#1a7f37;--good-bg:#dafbe1;--warn:#9a6700;--warn-bg:#fff8c5;--bad:#cf222e;--bad-bg:#ffebe9;--info:#0969da;--info-bg:#ddf4ff;--accent:#f5b82e}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;color:var(--fg);background:#fff}
a{color:var(--info);text-decoration:none}
a:hover{text-decoration:underline}
.in{max-width:1120px;margin:0 auto;padding:0 32px}
main{max-width:1120px;margin:0 auto;padding:4px 32px 40px}
header.top{background:#111418;color:#f0f3f6;border-top:6px solid var(--accent)}
header.top .in{padding:26px 32px 24px}
.brand{font:700 13px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.18em;text-transform:uppercase;color:var(--accent)}
h1{font-size:30px;line-height:1.2;margin:10px 0 6px}
.meta{color:#9aa4ae;font-size:14px}
h2{font-size:21px;margin:36px 0 14px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:17px;margin:0}
h4{font-size:15px;margin:14px 0 6px}
h5{font-size:13px;margin:14px 0 6px;color:var(--muted)}
p{margin:6px 0}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
pre{background:var(--soft);border:1px solid var(--line);border-radius:6px;padding:12px 14px;white-space:pre-wrap;overflow-wrap:anywhere}
.dim{color:var(--muted)}
.nowrap{white-space:nowrap}
.lead{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.card{border:1px solid var(--line);border-top:4px solid var(--muted);border-radius:10px;padding:12px 16px 14px}
.card .n{font-size:34px;font-weight:700;line-height:1.15}
.card .l{font-weight:600}
.card .d{color:var(--muted);font-size:13px;line-height:1.4;margin-top:2px}
.card.good{border-top-color:var(--good)}.card.good .n{color:var(--good)}
.card.warn{border-top-color:#d4a72c}.card.warn .n{color:var(--warn)}
.card.bad{border-top-color:var(--bad)}.card.bad .n{color:var(--bad)}
.card.muted .n{color:var(--muted)}
.bar{display:flex;height:10px;border-radius:5px;overflow:hidden;margin:14px 0 6px;background:var(--soft)}
.bar span{display:block;height:100%}
.bar .good{background:var(--good)}.bar .warn{background:#d4a72c}.bar .bad{background:var(--bad)}.bar .muted{background:#afb8c1}
.points{padding-left:20px}
.points li{margin:6px 0}
.badge{display:inline-block;font-size:11.5px;font-weight:700;letter-spacing:.03em;line-height:1.5;padding:1px 8px;border-radius:999px;white-space:nowrap;vertical-align:1px}
.badge.good{color:var(--good);background:var(--good-bg)}
.badge.warn{color:var(--warn);background:var(--warn-bg)}
.badge.bad{color:var(--bad);background:var(--bad-bg)}
.badge.info{color:var(--info);background:var(--info-bg)}
.badge.muted{color:var(--muted);background:var(--soft);border:1px solid var(--line)}
.finding{border:1px solid var(--line);border-left:5px solid var(--muted);border-radius:8px;padding:12px 18px;margin:12px 0}
.finding.bad{border-left-color:var(--bad)}.finding.warn{border-left-color:#d4a72c}.finding.info{border-left-color:var(--info)}
.fhead{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 10px}
.fhead code{color:var(--muted)}
.fhead h3{flex:1 1 auto}
.count{color:var(--muted);font-size:14px;white-space:nowrap}
.rec{margin-top:8px}
.affected .k{color:var(--muted)}
details{margin:8px 0}
details>summary{cursor:pointer;color:var(--info);font-weight:600;font-size:14px}
details[open]>summary{margin-bottom:6px}
.refs{font-size:14px;padding-left:20px}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);border-bottom:2px solid var(--line);padding:7px 8px}
td{border-bottom:1px solid var(--line);padding:7px 8px;vertical-align:top}
table.results td:first-child{font-weight:600}
table.probes{font-size:13px}
table.legend td:first-child{white-space:nowrap;width:1%}
.tools{display:flex;justify-content:space-between;align-items:baseline;gap:12px;border-bottom:1px solid var(--line);margin:36px 0 14px}
.tools h2{border:0;margin:0}
.toolbar{font-size:13px;font-weight:400;white-space:nowrap}
h3.sub{font-size:17px;margin:28px 0 2px}
button{font:inherit;font-size:13px;padding:3px 10px;border:1px solid var(--line);border-radius:6px;background:var(--soft);color:var(--fg);cursor:pointer}
.target{border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin:14px 0}
.addr{font-weight:400;color:var(--muted);font-size:14px}
.banner{color:var(--muted);margin:2px 0 0}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:4px 28px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:3px 14px;margin:8px 0;font-size:14px}
dt{color:var(--muted)}
dd{margin:0;overflow-wrap:anywhere}
.chip{display:inline-block;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:0 6px;border-radius:4px;margin:1px 0;border:1px solid var(--line)}
.chip.yes{color:var(--good);background:var(--good-bg);border-color:#aceebb}
.chip.no{color:var(--muted);text-decoration:line-through}
.chip.unknown{color:var(--warn);border-style:dashed}
.note{font-size:13px;color:var(--muted)}
.policy{margin-top:10px}
.tfind{list-style:none;padding:0;margin:4px 0}
.tfind li{margin:6px 0}
.tfind .fd{color:var(--muted);font-size:14px;margin:2px 0 0 2px}
.res{font-weight:600}.res.good{color:var(--good)}.res.bad{color:var(--bad)}.res.muted{color:var(--muted)}
footer{border-top:1px solid var(--line);color:var(--muted);font-size:13px}
footer .in{padding:16px 32px 28px}
@media (max-width:820px){.cards{grid-template-columns:1fr 1fr}.cols{grid-template-columns:1fr}main,.in,header.top .in{padding-left:16px;padding-right:16px}}
@media print{
body{font-size:12px}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
header.top{background:#fff;color:var(--fg);border-top-width:4px}
header.top .meta{color:var(--muted)}
.toolbar{display:none}
main{padding:0 8px}
.target,.finding,.card,tr{break-inside:avoid}
h2{break-after:avoid}
details>summary{color:var(--fg)}
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assess::{self, KxStatus};
    use crate::model::ProbeRecord;
    use crate::scan::{Policy, SettingsSummary, Summary, ToolInfo};
    use crate::target::{Protocol, Target};
    use crate::tls::probe::Profile;

    const EVIL: &str = "<script>alert(1)</script><img src=x onerror=alert(2)>\"'&\u{1}";

    fn hostile_report() -> ScanReport {
        let a =
            assess::not_assessed(TargetState::Unreachable, "KT-TARGET-UNREACHABLE", format!("connect failed: {EVIL}"));
        let policy = crate::scan::evaluate_policy(Policy::Hybrid, a.state, &a.key_exchange);
        let probe = ProbeRecord {
            id: EVIL.into(),
            question: EVIL.into(),
            offer: Default::default(),
            result: ProbeResult::Inconclusive,
            observation: crate::model::Observation::ConnectFailed { error: EVIL.into() },
            note: Some(EVIL.into()),
            attempts: 2,
            duration_ms: 5,
        };
        let t = TargetReport {
            target: Target {
                input: EVIL.into(),
                host: EVIL.into(),
                port: 443,
                protocol: Protocol::Ssh,
                sni: Some(EVIL.into()),
                address: None,
                source: EVIL.into(),
            },
            address: Some(EVIL.into()),
            state: a.state,
            duration_ms: 1,
            key_exchange: a.key_exchange,
            authentication: a.authentication,
            findings: a.findings,
            policy: Some(policy),
            server_banner: Some(EVIL.into()),
            probes: vec![probe, ProbeRecord::skipped(EVIL, EVIL, EVIL)],
            index: 0,
        };
        ScanReport {
            tool: ToolInfo { name: "kemtrail", version: "0.0.0" },
            started_at: "2026-12-03T20:41:12.5Z".into(),
            duration_ms: 1234,
            settings: SettingsSummary {
                profile: Profile::Standard,
                concurrency: 4,
                per_target: 2,
                connect_timeout_ms: 3000,
                io_timeout_ms: 8000,
                retries: 1,
                policy: Some(Policy::Hybrid),
            },
            summary: Summary { targets: 1, not_assessed: 1, ..Default::default() },
            targets: vec![t],
        }
    }

    /// Parse the page as XML and return the element names in document order.
    fn elements(html: &str) -> Vec<String> {
        use quick_xml::Reader;
        use quick_xml::events::Event;
        let mut reader = Reader::from_str(html);
        reader.config_mut().check_end_names = true;
        let mut names = Vec::new();
        loop {
            match reader.read_event().expect("well-formed markup") {
                Event::Start(e) | Event::Empty(e) => names.push(e.name().as_ref().to_string()),
                Event::Eof => break,
                _ => {}
            }
        }
        names
    }

    #[test]
    fn escapes_everything_from_the_network() {
        let html = render(&hostile_report());
        let names = elements(&html);
        assert_eq!(names.iter().filter(|n| *n == "script").count(), 1, "only the page's own script");
        assert!(!names.iter().any(|n| n == "img"));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains('\u{1}'));
    }

    #[test]
    fn csp_hash_matches_the_script() {
        let html = render(&hostile_report());
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, SCRIPT.as_bytes());
        assert!(html.contains(&format!("script-src 'sha256-{}'", base64(digest.as_ref()))));
        assert!(html.contains(&format!("<script>{SCRIPT}</script>")));
        assert!(html.contains("default-src 'none'"));
        assert!(!SCRIPT.contains('<') && !SCRIPT.contains('&'));
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn not_assessed_target_is_not_classified() {
        let html = render(&hostile_report());
        assert!(html.contains("NOT ASSESSED"));
        assert!(html.contains("No conclusion about PQ support can be drawn"));
        assert!(html.contains("UNCONFIRMED"));
        assert!(html.contains("<strong>0 of 1</strong>"));
        assert!(!html.to_lowercase().contains("quantum safe") && !html.to_lowercase().contains("quantum-safe"));
    }

    #[test]
    fn every_status_has_a_meaning() {
        for s in ALL_KX {
            assert!(!kx_meaning(s).is_empty());
        }
        assert_eq!(bucket(KxStatus::PqSupported) as usize, 1);
    }

    #[test]
    fn timestamp_wording() {
        assert_eq!(when("2026-12-03T20:41:12.123Z"), "2026-12-03 20:41 UTC");
        assert_eq!(when("garbage"), "garbage");
    }
}
