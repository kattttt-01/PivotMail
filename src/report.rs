use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::correlator::{ConfidenceTier, Finding};

#[derive(Debug, Serialize)]
pub struct AuditReport {
    pub schema_version: &'static str,
    pub target_email: String,
    pub generated_at: String,
    pub transport: TransportMeta,
    pub summary: ReportSummary,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Serialize)]
pub struct TransportMeta {
    pub proxy: Option<String>,
    pub tls: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ReportSummary {
    pub confirmed: usize,
    pub high: usize,
    pub low: usize,
    pub errors: usize,
}

pub fn build_report(
    target_email: &str,
    proxy: Option<String>,
    findings: Vec<Finding>,
    errors: usize,
) -> AuditReport {
    let confirmed = findings
        .iter()
        .filter(|f| f.tier == ConfidenceTier::Confirmed)
        .count();
    let high = findings
        .iter()
        .filter(|f| f.tier == ConfidenceTier::High)
        .count();
    let low = findings
        .iter()
        .filter(|f| f.tier == ConfidenceTier::Low)
        .count();

    AuditReport {
        schema_version: "1.0",
        target_email: target_email.to_string(),
        generated_at: utc_timestamp_iso8601(),
        transport: TransportMeta {
            proxy,
            tls: "rustls",
        },
        summary: ReportSummary {
            confirmed,
            high,
            low,
            errors,
        },
        findings,
    }
}

pub fn write_json_report(path: &Path, report: &AuditReport) -> Result<usize, String> {
    let json = serde_json::to_string_pretty(report)
        .map_err(|err| format!("Failed serializing JSON report: {err}"))?;
    fs::write(path, &json)
        .map_err(|err| format!("Failed writing {}: {err}", path.display()))?;
    Ok(json.len())
}

pub fn write_html_report(path: &Path, report: &AuditReport) -> Result<usize, String> {
    let mut rows = String::new();
    for finding in &report.findings {
        let tier_label = match finding.tier {
            ConfidenceTier::Confirmed => "CONFIRMED",
            ConfidenceTier::High => "HIGH",
            ConfidenceTier::Low => "LOW",
        };
        let evidence = escape_html(&finding.evidence.join(" + "));
        let platform = escape_html(&finding.platform);
        let handle = escape_html(&finding.handle);
        let url = escape_html(&finding.url);

        rows.push_str(&format!(
            "<tr data-tier=\"{tier_label}\"><td><strong>{tier_label}</strong></td><td class=\"num\">{score}</td><td>{platform}</td><td><code>{handle}</code></td><td><a href=\"{url}\" target=\"_blank\" rel=\"noreferrer\">{url}</a></td><td>{evidence}</td></tr>\n",
            score = finding.score
        ));
    }

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>PivotMail Audit — {email}</title>
<style>
  body {{ font-family: ui-sans-serif, system-ui, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  h1 {{ margin: 0 0 8px; font-size: 24px; }}
  .meta {{ color: #8b949e; font-size: 13px; margin-bottom: 20px; font-family: ui-monospace, monospace; }}
  .filters {{ display: flex; gap: 8px; margin-bottom: 16px; }}
  button {{ background: #161b22; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 12px; }}
  button.active {{ border-color: #d97706; color: #fbbf24; }}
  table {{ width: 100%; border-collapse: collapse; background: #0d1117; border: 1px solid #30363d; font-size: 13px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #21262d; text-align: left; vertical-align: top; }}
  th {{ background: #161b22; color: #c9d1d9; }}
  .num {{ font-variant-numeric: tabular-nums; font-family: ui-monospace, monospace; }}
  a {{ color: #58a6ff; text-decoration: none; word-break: break-all; }}
  code {{ font-family: ui-monospace, monospace; font-size: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>PivotMail Audit Report</h1>
  <div class="meta">{email} · {ts} · {confirmed} CONFIRMED · {high} HIGH · {low} LOW · {errors} errors</div>
  <div class="filters">
    <button class="active" onclick="filterTier('ALL', this)">All</button>
    <button onclick="filterTier('CONFIRMED', this)">Confirmed ({confirmed})</button>
    <button onclick="filterTier('HIGH', this)">High ({high})</button>
    <button onclick="filterTier('LOW', this)">Low ({low})</button>
  </div>
  <table>
    <thead><tr><th>Tier</th><th>Score</th><th>Platform</th><th>Handle</th><th>Profile URL</th><th>Evidence</th></tr></thead>
    <tbody id="rows">{rows}</tbody>
  </table>
</div>
<script>
function filterTier(tier, btn) {{
  document.querySelectorAll('button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#rows tr').forEach(tr => {{
    tr.style.display = (tier === 'ALL' || tr.dataset.tier === tier) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"#,
        email = escape_html(&report.target_email),
        ts = escape_html(&report.generated_at),
        confirmed = report.summary.confirmed,
        high = report.summary.high,
        low = report.summary.low,
        errors = report.summary.errors,
        rows = rows
    );

    fs::write(path, &html)
        .map_err(|err| format!("Failed writing {}: {err}", path.display()))?;
    Ok(html.len())
}

pub fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn utc_timestamp_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant civil_from_days algorithm (UTC, zero external deps).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_payloads() {
        let escaped = escape_html(r#"<script>alert("x")</script>"#);
        assert!(!escaped.contains("<script>"));
        assert!(escaped.contains("&lt;script&gt;"));
        assert!(escaped.contains("&quot;x&quot;"));
    }
}
