use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};

use kemtrail::guidance;
use kemtrail::import::import_nmap_xml;
use kemtrail::net::Timeouts;
use kemtrail::report::{self, Format, Style};
use kemtrail::scan::{self, Policy, ScanOptions};
use kemtrail::target::{Protocol, Target, TargetOptions, dedupe, parse_target, parse_target_list};
use kemtrail::tls::probe::{Profile, Settings};

#[derive(Parser)]
#[command(
    name = "kemtrail",
    version,
    about = "Assess TLS and SSH services for post-quantum cryptography migration",
    long_about = "KEMtrail probes TLS (including SMTP/IMAP/POP3 STARTTLS) and SSH services and reports, \
separately for key exchange and authentication, what each service supports, what a modern client \
actually negotiates, and whether classical-only connections are still accepted. Every conclusion \
links to the probes that support it; network failures are reported as inconclusive, never as \
missing PQ support."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan targets.
    Scan(ScanArgs),
    /// Explain a finding ID (or list all findings).
    Explain {
        /// Finding ID, e.g. KT-TLS-KX-CLASSICAL.
        id: Option<String>,
        /// Print every catalog entry.
        #[arg(long)]
        all: bool,
        /// Markdown output.
        #[arg(long)]
        markdown: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Args)]
struct ScanArgs {
    /// Targets: host, host:port, [v6]:port, or URLs such as https://host, smtp://host, ssh://host:2222.
    targets: Vec<String>,

    /// Read targets from a file (one per line, optional second column = SNI; "-" for stdin).
    #[arg(short = 'i', long = "input", value_name = "FILE")]
    inputs: Vec<PathBuf>,

    /// Import targets from nmap/masscan XML (-oX). Imports TLS, SSH and mail STARTTLS ports.
    #[arg(long = "nmap", value_name = "FILE")]
    nmap: Vec<PathBuf>,

    /// With --nmap: also import open TCP ports nmap did not identify as TLS (scanned as TLS).
    #[arg(long)]
    nmap_all_open: bool,

    /// Protocol for targets without a URL scheme (default: guessed from the port).
    #[arg(short = 'P', long, value_enum)]
    protocol: Option<Protocol>,

    /// Port for targets without one (default: protocol default, 443 for TLS).
    #[arg(short = 'p', long)]
    port: Option<u16>,

    /// SNI / certificate name for targets given without one.
    #[arg(long)]
    sni: Option<String>,

    /// Probe set: quick (4 TLS probes), standard (~11), thorough (~13).
    #[arg(long, value_enum, default_value = "standard")]
    profile: Profile,

    /// Maximum simultaneous connections across all targets (1-4096).
    #[arg(short = 'c', long, default_value_t = 128, value_parser = clap::value_parser!(u32).range(1..=4096))]
    concurrency: u32,

    /// Maximum simultaneous probes against a single target (1-16).
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u32).range(1..=16))]
    per_target: u32,

    /// TCP connect timeout in seconds.
    #[arg(long, default_value_t = 5.0)]
    connect_timeout: f64,

    /// Per-probe protocol timeout in seconds (STARTTLS + handshake).
    #[arg(short = 't', long, default_value_t = 8.0)]
    timeout: f64,

    /// Retries for probes that fail at the network level, e.g. timeouts and resets (0-5).
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(0..=5))]
    retries: u32,

    /// ALPN protocols to offer (comma-separated), e.g. h2,http/1.1.
    #[arg(long, value_delimiter = ',')]
    alpn: Vec<String>,

    /// Evaluate a key-exchange policy and set the exit code (0 pass, 2 fail, 3 unconfirmed).
    #[arg(long, value_enum)]
    require: Option<Policy>,

    /// Output format for stdout.
    #[arg(short = 'f', long, value_enum, default_value = "text")]
    format: Format,

    /// Also write the report to FILE; format from extension (.html, .json, .jsonl, .csv, .txt). Repeatable.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    outputs: Vec<PathBuf>,

    /// Print targets on stdout in input order instead of completion order (text and JSONL;
    /// still streamed). Files written with -o are always in input order.
    #[arg(long)]
    ordered: bool,

    /// Show probe-level evidence in text output.
    #[arg(short, long)]
    verbose: bool,

    /// Colored text output.
    #[arg(long, value_enum, default_value = "auto")]
    color: ColorMode,

    /// No progress output on stderr.
    #[arg(short, long)]
    quiet: bool,
}

fn read_source(p: &PathBuf) -> Result<String> {
    if p.as_os_str() == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).context("reading stdin")?;
        Ok(s)
    } else {
        std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))
    }
}

fn collect_targets(a: &ScanArgs) -> Result<Vec<Target>> {
    let opts = TargetOptions { protocol: a.protocol, default_port: a.port, sni: a.sni.clone() };
    let mut targets = Vec::new();
    for t in &a.targets {
        targets.push(parse_target(t, &opts, "cli").with_context(|| format!("target {t:?}"))?);
    }
    for p in &a.inputs {
        let text = read_source(p)?;
        targets.extend(parse_target_list(&text, &opts, &p.display().to_string())?);
    }
    let mut nmap_notes = Vec::new();
    for p in &a.nmap {
        let text = read_source(p)?;
        let imported = import_nmap_xml(&text, &p.display().to_string(), a.nmap_all_open)?;
        if imported.skipped_open_ports > 0 {
            nmap_notes.push(format!(
                "{}: {} host(s), {} open TCP port(s), {} not recognized as TLS, SSH or STARTTLS mail and skipped",
                p.display(),
                imported.hosts,
                imported.open_tcp_ports,
                imported.skipped_open_ports
            ));
        } else if imported.open_tcp_ports == 0 {
            nmap_notes.push(format!("{}: {} host(s), no open TCP ports", p.display(), imported.hosts));
        }
        targets.extend(imported.targets);
    }
    let targets = dedupe(targets);
    if !a.nmap.is_empty() && !nmap_notes.is_empty() {
        let hint = if a.nmap_all_open { "" } else { "; add --nmap-all-open to scan every open TCP port as TLS" };
        if targets.is_empty() {
            bail!("no importable targets ({}){hint}", nmap_notes.join("; "));
        }
        if !a.quiet {
            eprintln!("kemtrail: note: {}{hint}", nmap_notes.join("; "));
        }
    }
    Ok(targets)
}

fn secs(v: f64, name: &str) -> Result<Duration> {
    if !(v > 0.0 && v <= 600.0) {
        bail!("--{name} must be between 0 and 600 seconds");
    }
    Ok(Duration::from_secs_f64(v))
}

async fn run_scan(a: ScanArgs) -> Result<i32> {
    let targets = collect_targets(&a)?;
    if targets.is_empty() {
        bail!("no targets given (pass targets as arguments, -i FILE or --nmap FILE)");
    }
    let mut outputs = Vec::new();
    for p in &a.outputs {
        let f = Format::from_path(&p.to_string_lossy()).with_context(|| {
            format!("cannot infer format from {}; use .html, .json, .jsonl, .csv or .txt", p.display())
        })?;
        outputs.push((p.clone(), f));
    }
    let settings = Settings {
        timeouts: Timeouts { connect: secs(a.connect_timeout, "connect-timeout")?, io: secs(a.timeout, "timeout")? },
        retries: a.retries,
        profile: a.profile,
        alpn: a.alpn.clone(),
        per_target: a.per_target as usize,
    };
    let concurrency = fit_concurrency(a.concurrency as usize);
    let opts = ScanOptions { settings, concurrency, policy: a.require };

    let stdout_tty = std::io::stdout().is_terminal();
    let color = match a.color {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => stdout_tty && std::env::var_os("NO_COLOR").is_none(),
    };
    let style = Style { color, verbose: a.verbose };
    let progress = !a.quiet && std::io::stderr().is_terminal();
    let stream_text = a.format == Format::Text && targets.len() > 1;
    let stream_jsonl = a.format == Format::Jsonl;

    let mut stdout = std::io::stdout().lock();
    // With --ordered, results that finish early wait here until every earlier
    // target (in input order) has been printed.
    let ordered = a.ordered;
    let mut waiting: std::collections::BTreeMap<usize, String> = std::collections::BTreeMap::new();
    let mut next = 0usize;
    let report = scan::run(targets, opts, |r, done, total| {
        if progress {
            eprint!("\r\x1b[2K[{done}/{total}] {}", r.target.display());
        }
        let out = if stream_jsonl {
            report::jsonl_line(r)
        } else if stream_text {
            if progress {
                eprint!("\r\x1b[2K");
            }
            report::text_target(r, &style)
        } else {
            return;
        };
        if ordered {
            waiting.insert(r.index, out);
            while let Some(o) = waiting.remove(&next) {
                let _ = stdout.write_all(o.as_bytes());
                next += 1;
            }
        } else {
            let _ = stdout.write_all(out.as_bytes());
        }
        let _ = stdout.flush();
    })
    .await;
    if progress {
        eprint!("\r\x1b[2K");
    }

    match a.format {
        Format::Jsonl => {}
        Format::Text if stream_text => {
            stdout.write_all(b"\n")?;
            stdout.write_all(report::text_summary(&report, &style).as_bytes())?;
        }
        Format::Text => {
            stdout.write_all(report::text_header(&report).as_bytes())?;
            for t in &report.targets {
                stdout.write_all(report::text_target(t, &style).as_bytes())?;
            }
        }
        f => stdout.write_all(report::render(&report, f, &style).as_bytes())?,
    }
    let file_style = Style { color: false, verbose: true };
    for (path, f) in outputs {
        std::fs::write(&path, report::render(&report, f, &file_style))
            .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(scan::exit_code(&report))
}

/// Raise the open-file soft limit if needed, and lower concurrency if the
/// limit cannot accommodate it (every connection is a file descriptor).
#[cfg(unix)]
fn fit_concurrency(wanted: usize) -> usize {
    let needed = (wanted as u64) + 64;
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit/setrlimit only read/write the struct we pass.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return wanted;
        }
        if lim.rlim_cur < needed {
            let target = needed.min(lim.rlim_max);
            let mut new = lim;
            new.rlim_cur = target as libc::rlim_t;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &new) == 0 {
                lim = new;
            }
        }
    }
    let available = lim.rlim_cur.saturating_sub(64).max(1) as usize;
    if available < wanted {
        eprintln!(
            "kemtrail: open-file limit {} allows only {available} connections; lowering --concurrency",
            lim.rlim_cur
        );
        return available;
    }
    wanted
}

#[cfg(not(unix))]
fn fit_concurrency(wanted: usize) -> usize {
    wanted
}

fn explain(id: Option<String>, all: bool, markdown: bool) -> Result<i32> {
    let render = |e: &guidance::Entry| if markdown { guidance::render_markdown(e) } else { guidance::render_entry(e) };
    if all {
        if markdown {
            println!(
                "# KEMtrail findings\n\n{}\n",
                guidance::timeline().split_whitespace().collect::<Vec<_>>().join(" ")
            );
        } else {
            println!("Context\n{}\n", guidance::timeline());
        }
        for e in guidance::CATALOG {
            println!("{}", render(e));
        }
        return Ok(0);
    }
    match id {
        Some(id) => match guidance::lookup(&id) {
            Some(e) => {
                print!("{}", render(e));
                Ok(0)
            }
            None => bail!("unknown finding ID {id:?}; run `kemtrail explain --all` for the list"),
        },
        None => {
            for e in guidance::CATALOG {
                println!("{:<33} {:<7} {}", e.id, e.priority.label(), e.title);
            }
            Ok(0)
        }
    }
}

/// Exit codes: 0 success / policy pass, 1 error (including invalid
/// arguments), 2 policy fail, 3 policy unconfirmed.
fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            // Help and --version are not errors. Everything else (unknown
            // flags, bad values) exits 1, keeping 2 and 3 for policy results.
            let _ = e.print();
            return if e.use_stderr() { ExitCode::from(1) } else { ExitCode::SUCCESS };
        }
    };
    let result = match cli.command {
        Command::Explain { id, all, markdown } => explain(id, all, markdown),
        Command::Scan(a) => {
            tokio::runtime::Builder::new_multi_thread().enable_all().build().context("starting runtime").and_then(
                |rt| {
                    let r = rt.block_on(run_scan(a));
                    // Do not wait for abandoned blocking DNS lookups on exit.
                    rt.shutdown_timeout(Duration::from_millis(200));
                    r
                },
            )
        }
    };
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("kemtrail: error: {e:#}");
            ExitCode::from(1)
        }
    }
}
