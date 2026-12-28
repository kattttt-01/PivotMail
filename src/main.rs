mod correlator;
mod engine;
mod pivot;
mod report;
mod rules;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use correlator::{correlate_findings, ConfidenceTier, PivotContext};
use engine::{build_http_client, run_email_checks, run_handle_scans, TOR_PROXY_URL};
use pivot::{
    email_sha256, fetch_github_pivot, fetch_gravatar_pivot, generate_handle_variants,
    is_valid_email,
};
use report::{build_report, write_html_report, write_json_report};
use rules::load_rules;

#[derive(Debug, Parser)]
#[command(
    name = "pivotmail",
    version,
    about = "Native Rust OSINT & Attack Surface Correlation Engine"
)]
struct Cli {
    /// Target email address to audit.
    email: String,

    /// Known handle to include in the verified pivot queue.
    #[arg(short = 'u', long = "username")]
    username: Option<String>,

    /// Maximum concurrent asynchronous HTTP tasks.
    #[arg(short = 'c', long = "concurrency", default_value_t = 50)]
    concurrency: usize,

    /// Path to directory containing TOML signature files.
    #[arg(short = 'r', long = "rules-dir", default_value = "./rules")]
    rules_dir: PathBuf,

    /// Export path for structured JSON findings.
    #[arg(short = 'o', long = "output", default_value = "report.json")]
    output: PathBuf,

    /// Export path for standalone interactive HTML report.
    #[arg(long = "html", default_value = "report.html")]
    html: PathBuf,

    /// Route DNS and HTTP traffic through Tor (socks5h://127.0.0.1:9050).
    #[arg(long = "tor", default_value_t = false)]
    tor: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(message) = run(cli).await {
        eprintln!("error: {message}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run(cli: Cli) -> Result<(), String> {
    if !is_valid_email(&cli.email) {
        return Err(format!("Invalid email address: '{}'", cli.email));
    }

    let client = build_http_client(cli.tor)?;
    let email_hash = email_sha256(&cli.email);
    let proxy = cli.tor.then(|| TOR_PROXY_URL.to_string());

    // [1/5] Cryptographic & API pivoting
    let mut pivots = PivotContext::default();
    let mut queue = BTreeSet::new();

    for variant in generate_handle_variants(&cli.email) {
        queue.insert(variant);
    }
    if let Some(explicit) = cli.username.as_deref() {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            pivots.explicit_handles.insert(trimmed.to_lowercase());
            queue.insert(trimmed.to_string());
        }
    }

    let gravatar_hit = fetch_gravatar_pivot(&client, &email_hash).await;
    let gravatar_count = usize::from(gravatar_hit.is_some());
    if let Some(grav) = gravatar_hit {
        if let Some(preferred) = grav.preferred_username {
            pivots.gravatar_handles.insert(preferred.to_lowercase());
            queue.insert(preferred);
        }
    }

    let github_logins = fetch_github_pivot(&client, &cli.email).await;
    let github_count = github_logins.len();
    for login in github_logins {
        pivots.github_handles.insert(login.to_lowercase());
        queue.insert(login);
    }
    println!(
        "[1/5] Pivoting cryptographic sources ... SHA-256 Gravatar ({gravatar_count} hit), GitHub API ({github_count} hit)"
    );

    // [2/5] Load declarative TOML rules
    let rule_set = load_rules(&cli.rules_dir)?;
    println!(
        "[2/5] Loading TOML signatures ........ {} email endpoints · {} handle platforms",
        rule_set.email_endpoints.len(),
        rule_set.handle_platforms.len()
    );

    // [3/5] Probe email registration endpoints concurrently
    let route_note = proxy.as_deref().unwrap_or("direct");
    println!(
        "[3/5] Probing email registrations ..... {} concurrent tasks via {route_note}",
        cli.concurrency
    );
    let (email_hits, email_errors) = run_email_checks(
        client.clone(),
        rule_set.email_endpoints,
        cli.email.clone(),
        email_hash,
        cli.concurrency,
    )
    .await;

    // [4/5] Scan active handle profiles concurrently
    let handles: Vec<String> = queue.into_iter().collect();
    println!(
        "[4/5] Scanning active profiles ....... {} handles queued",
        handles.len()
    );
    let (profile_hits, profile_errors) =
        run_handle_scans(client, rule_set.handle_platforms, handles, cli.concurrency).await;

    // [5/5] Deterministic correlation & report export
    let findings = correlate_findings(&email_hits, &profile_hits, &pivots);
    let total_errors = email_errors + profile_errors;
    let report = build_report(&cli.email, proxy, findings, total_errors);

    println!(
        "[5/5] Correlating findings ........... {} CONFIRMED · {} HIGH · {} LOW · {} errors",
        report.summary.confirmed,
        report.summary.high,
        report.summary.low,
        report.summary.errors
    );

    if !report.findings.is_empty() {
        println!(
            "\n{:<11} {:>5}  {:<12} {:<16} EVIDENCE",
            "TIER", "SCORE", "PLATFORM", "HANDLE"
        );
        for f in &report.findings {
            let tier = match f.tier {
                ConfidenceTier::Confirmed => "CONFIRMED",
                ConfidenceTier::High => "HIGH",
                ConfidenceTier::Low => "LOW",
            };
            println!(
                "{:<11} {:>5}  {:<12} {:<16} {}",
                tier,
                f.score,
                f.platform,
                f.handle,
                f.evidence.join(" + ")
            );
        }
    }

    let json_bytes = write_json_report(&cli.output, &report)?;
    let html_bytes = write_html_report(&cli.html, &report)?;
    println!(
        "\nExported: {} ({:.1} KB) · {} ({:.1} KB)",
        cli.output.display(),
        json_bytes as f64 / 1024.0,
        cli.html.display(),
        html_bytes as f64 / 1024.0
    );

    Ok(())
}
