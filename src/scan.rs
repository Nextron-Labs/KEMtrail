//! Scan orchestration: resolve targets, run probes concurrently, assess.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use futures::StreamExt;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::assess::{self, AuthAssessment, Finding, KxAssessment, ModernClient, Priority, TargetState};
use crate::model::{ProbeRecord, Tri};
use crate::ssh;
use crate::target::{Protocol, Target};
use crate::tls::probe::{self, Endpoint, Profile, Settings};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    /// Browser-like clients must negotiate hybrid/PQ key exchange.
    Hybrid,
    /// Hybrid, and classical-only key exchange must be refused.
    PqOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
    /// The evidence does not settle it (inconclusive or not assessed).
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyResult {
    pub policy: Policy,
    pub verdict: Verdict,
    pub reason: String,
}

pub fn evaluate_policy(policy: Policy, state: TargetState, kx: &KxAssessment) -> PolicyResult {
    // Both policies are about key exchange as seen by a browser-like client;
    // pq-only additionally requires that classical-only clients are refused.
    let b = kx.modern_client_negotiates_pq;
    let c = kx.classical_accepted;
    let (verdict, reason): (Verdict, String) = if state != TargetState::Assessed {
        (Verdict::Unknown, "target was not assessed".into())
    } else if kx.modern_client == ModernClient::RefusedKeyExchange {
        (
            Verdict::Fail,
            "clients offering X25519MLKEM768 and classical groups (like current browsers) are refused: none of their groups is accepted"
                .into(),
        )
    } else if kx.pq_supported == Tri::No {
        (Verdict::Fail, "no tested PQ or hybrid group is accepted".into())
    } else {
        match (policy, b, c) {
            (_, Tri::No, _) => (Verdict::Fail, "modern clients negotiate classical key exchange".into()),
            (Policy::Hybrid, Tri::Yes, _) => (Verdict::Pass, "modern clients negotiate hybrid/PQ key exchange".into()),
            (Policy::PqOnly, _, Tri::Yes) => (Verdict::Fail, "classical-only key exchange is still accepted".into()),
            (Policy::PqOnly, Tri::Yes, Tri::No) => {
                (Verdict::Pass, "hybrid/PQ key exchange negotiated and classical-only offers rejected".into())
            }
            _ => (Verdict::Unknown, "the evidence does not settle this policy".into()),
        }
    };
    PolicyResult { policy, verdict, reason }
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetReport {
    pub target: Target,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub state: TargetState,
    pub duration_ms: u64,
    pub key_exchange: KxAssessment,
    pub authentication: AuthAssessment,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_banner: Option<String>,
    pub probes: Vec<ProbeRecord>,
    #[serde(skip)]
    pub index: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolInfo {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SettingsSummary {
    pub profile: Profile,
    pub concurrency: usize,
    pub per_target: usize,
    pub connect_timeout_ms: u64,
    pub io_timeout_ms: u64,
    pub retries: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Summary {
    pub targets: usize,
    pub assessed: usize,
    pub not_assessed: usize,
    pub key_exchange: BTreeMap<String, usize>,
    pub authentication: BTreeMap<String, usize>,
    pub findings: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<BTreeMap<String, usize>>,
    pub probes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub tool: ToolInfo,
    pub started_at: String,
    pub duration_ms: u64,
    pub settings: SettingsSummary,
    pub summary: Summary,
    pub targets: Vec<TargetReport>,
}

pub struct ScanOptions {
    pub settings: Settings,
    pub concurrency: usize,
    pub policy: Option<Policy>,
}

fn label<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

async fn resolve(t: &Target, limit: std::time::Duration) -> Result<SocketAddr, String> {
    if let Some(ip) = t.address {
        return Ok(SocketAddr::new(ip, t.port));
    }
    if let Ok(ip) = t.host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, t.port));
    }
    match tokio::time::timeout(limit, tokio::net::lookup_host((t.host.as_str(), t.port))).await {
        Err(_) => Err(format!("timed out after {} s", limit.as_secs())),
        Ok(Ok(mut addrs)) => addrs.next().ok_or_else(|| "no addresses".to_string()),
        Ok(Err(e)) => Err(e.to_string()),
    }
}

pub async fn scan_target(index: usize, t: Target, opts: &ScanOptions, limiter: &Semaphore) -> TargetReport {
    let start = Instant::now();
    // getaddrinfo has its own (long) retry schedule; bound it.
    let dns_limit = (opts.settings.timeouts.connect * 2).max(std::time::Duration::from_secs(5));
    let addr = match resolve(&t, dns_limit).await {
        Ok(a) => a,
        Err(e) => {
            let a = assess::not_assessed(
                TargetState::ResolutionFailed,
                "KT-TARGET-UNREACHABLE",
                format!("DNS resolution failed: {e}"),
            );
            let policy = opts.policy.map(|p| evaluate_policy(p, a.state, &a.key_exchange));
            return TargetReport {
                target: t,
                address: None,
                state: a.state,
                duration_ms: start.elapsed().as_millis() as u64,
                key_exchange: a.key_exchange,
                authentication: a.authentication,
                findings: a.findings,
                policy,
                server_banner: None,
                probes: vec![],
                index,
            };
        }
    };

    let (a, probes, banner) = if t.protocol == Protocol::Ssh {
        let s = ssh::scan(addr, &opts.settings.timeouts, opts.settings.retries, limiter).await;
        (assess::assess_ssh(&s), s.probes, s.banner)
    } else {
        let ep = Endpoint { addr, protocol: t.protocol, sni: t.sni.clone() };
        let s = probe::scan(&ep, &opts.settings, limiter).await;
        (assess::assess_tls(&s, opts.settings.profile), s.probes, None)
    };
    let policy = opts.policy.map(|p| evaluate_policy(p, a.state, &a.key_exchange));
    TargetReport {
        target: t,
        address: Some(addr.to_string()),
        state: a.state,
        duration_ms: start.elapsed().as_millis() as u64,
        key_exchange: a.key_exchange,
        authentication: a.authentication,
        findings: a.findings,
        policy,
        server_banner: banner,
        probes,
        index,
    }
}

/// Scan all targets. `on_result` is called as each target completes
/// (completion order); the returned report is in input order.
pub async fn run<F: FnMut(&TargetReport, usize, usize)>(
    targets: Vec<Target>,
    opts: ScanOptions,
    mut on_result: F,
) -> ScanReport {
    let started_at =
        time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    let start = Instant::now();
    let total = targets.len();
    let limiter = Arc::new(Semaphore::new(opts.concurrency.max(1)));
    let opts = Arc::new(opts);
    let mut results: Vec<TargetReport> = Vec::with_capacity(total);
    let mut stream = futures::stream::iter(targets.into_iter().enumerate())
        .map(|(i, t)| {
            let opts = opts.clone();
            let limiter = limiter.clone();
            async move { scan_target(i, t, &opts, &limiter).await }
        })
        .buffer_unordered(opts.concurrency.max(1));
    while let Some(r) = stream.next().await {
        on_result(&r, results.len() + 1, total);
        results.push(r);
    }
    results.sort_by_key(|r| r.index);

    let mut summary = Summary { targets: total, ..Default::default() };
    for r in &results {
        if r.state == TargetState::Assessed {
            summary.assessed += 1;
        } else {
            summary.not_assessed += 1;
        }
        *summary.key_exchange.entry(label(&r.key_exchange.status)).or_default() += 1;
        *summary.authentication.entry(label(&r.authentication.status)).or_default() += 1;
        for f in &r.findings {
            if f.priority > Priority::Info {
                *summary.findings.entry(f.id.clone()).or_default() += 1;
            }
        }
        if let Some(p) = &r.policy {
            *summary.policy.get_or_insert_with(BTreeMap::new).entry(label(&p.verdict)).or_default() += 1;
        }
        summary.probes += r.probes.iter().filter(|p| p.result != crate::model::ProbeResult::Skipped).count();
    }

    ScanReport {
        tool: ToolInfo { name: "kemtrail", version: env!("CARGO_PKG_VERSION") },
        started_at,
        duration_ms: start.elapsed().as_millis() as u64,
        settings: SettingsSummary {
            profile: opts.settings.profile,
            concurrency: opts.concurrency,
            per_target: opts.settings.per_target,
            connect_timeout_ms: opts.settings.timeouts.connect.as_millis() as u64,
            io_timeout_ms: opts.settings.timeouts.io.as_millis() as u64,
            retries: opts.settings.retries,
            policy: opts.policy,
        },
        summary,
        targets: results,
    }
}

/// Process exit code for a finished scan.
/// 0: no policy, or every target passes; 2: at least one target fails the
/// policy; 3: none fail, but at least one could not be confirmed.
pub fn exit_code(report: &ScanReport) -> i32 {
    if report.settings.policy.is_none() {
        return 0;
    }
    let verdicts: Vec<Verdict> = report.targets.iter().filter_map(|t| t.policy.as_ref().map(|p| p.verdict)).collect();
    if verdicts.contains(&Verdict::Fail) {
        2
    } else if verdicts.contains(&Verdict::Unknown) {
        3
    } else {
        0
    }
}
