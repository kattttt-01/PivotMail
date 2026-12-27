<p align="center">
  <img src="assets/pivotmail-banner.svg" alt="PivotMail — Native Rust OSINT & Attack Surface Correlation Engine" width="100%" />
</p>

<h1 align="center">PivotMail</h1>

<p align="center">
  <strong>A standalone, high-concurrency Rust OSINT engine for silent email exposure checks, cryptographic handle pivoting, and deterministic External Attack Surface Management (EASM).</strong>
</p>

<p align="center">
  <a href="https://github.com/your-username/PivotMail/releases"><img src="https://img.shields.io/badge/Version-v0.4.0-D97706?style=flat-square" alt="Version" /></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.78%2B-B7410E?style=flat-square" alt="Rust MSRV" /></a>
  <a href="https://tokio.rs"><img src="https://img.shields.io/badge/Async-Tokio-1F2937?style=flat-square" alt="Tokio Async" /></a>
  <a href="#reproducible-benchmark-methodology"><img src="https://img.shields.io/badge/Binary-under_6.8_MB-0F766E?style=flat-square" alt="Binary Size" /></a>
  <a href="#reproducible-benchmark-methodology"><img src="https://img.shields.io/badge/Memory-under_18_MB_RAM-334155?style=flat-square" alt="RAM Footprint" /></a>
  <a href="#opsec--threat-model"><img src="https://img.shields.io/badge/TLS-rustls-475569?style=flat-square" alt="Pure Rust TLS" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-0284C7?style=flat-square" alt="License" /></a>
</p>

<p align="center">
  <a href="#why-pivotmail">Why PivotMail</a> ·
  <a href="#system-architecture">Architecture</a> ·
  <a href="#quick-demo">Quick Demo</a> ·
  <a href="#confidence-scoring-model">Scoring Model</a> ·
  <a href="#build--installation">Installation</a> ·
  <a href="#declarative-rule-engine">TOML Rules</a> ·
  <a href="#engineering-roadmap">Roadmap</a>
</p>

Single native binary, zero Python or OpenSSL runtime dependencies, and deterministic correlation backed by verifiable HTTP evidence. **PivotMail** unifies silent email registration probes, cryptographic pivoting (SHA-256 Gravatar & GitHub API), and concurrent public profile verification into a single **Tokio** async pipeline.

---

## Why PivotMail

The open-source OSINT ecosystem is heavily fragmented across slow, dependency-heavy Python scripts. When auditing an email address's external exposure, practitioners hit three structural bottlenecks:

1. **Dependency & Environment Fragility:** Chaining tools like `Holehe`, `Maigret`, and `GHunt` means juggling conflicting virtual environments (`PEP 668`), sluggish interpreter startup, and brittle third-party wrappers.
2. **Blind Username Guessing:** Prefix-only scanners trigger high false-positive rates (homonyms) and miss accounts whenever a target does not reuse the email local-part as their public handle.
3. **Unverified Correlation & Cloud LLM Risks:** Existing aggregators either dump unlinked logs or require sending sensitive reconnaissance targets to external LLM APIs for triage.

**PivotMail replaces Python wrapper chains with four core Rust pillars:**

* **Zero Runtime Dependencies:** Ships as a single portable binary (`< 6.8 MB`) with pure-Rust TLS (`rustls`) and native SOCKS5h/Tor routing.
* **True Asynchronous Concurrency (`Tokio`):** Runs hundreds of non-blocking HTTP/2 checks concurrently behind a semaphore pool (`< 18 MB RAM`).
* **Declarative Rule Engine (`.toml`):** Platform signatures live outside the compiled binary so community PRs ship without recompiling Rust code.
* **Deterministic Cross-Domain Verification:** Mathematically correlates confirmed email registrations against active public profile endpoints to eliminate homonym noise.

---

## Architectural Comparison

| Capability | Legacy Python Tools *(Maigret / Holehe)* | Python Multi-Wrappers *(Dove / Clearfront)* | **PivotMail (Native Rust Engine)** |
| :--- | :---: | :---: | :---: |
| **Execution Model** | Single-process / GIL-bound async | Subprocess spawning / LLM agents | **Native `Tokio` multi-threaded async I/O** |
| **Deployment Footprint** | Python + 30+ pip dependencies | Multiple `venv`/`pipx` environments | **Single self-contained binary (`< 6.8 MB`)** |
| **Email + Handle Correlation** | Manual cross-referencing | Unlinked output or LLM-dependent | **Built-in deterministic scoring engine** |
| **Cryptographic Pre-Pivoting** | None | None | **Native SHA-256 Gravatar + GitHub API pivot** |
| **Signature Extensibility** | Hardcoded Python modules | Dependent on upstream updates | **Hot-swappable declarative `.toml` rules** |
| **Native OPSEC Routing** | External `proxychains` or flags | Partial | **Built-in `rustls` + `socks5h://` (`--tor`)** |

---

## System Architecture

```mermaid
flowchart TD
    Input([Audited Email · clap CLI]) --> Pivot[1. Pivot Engine · pivot.rs]
    Input --> Email[2. Email Checks · engine.rs]
    Rules[(rules/*.toml)] --> Loader[3. Rule Loader · rules.rs]

    Pivot -->|SHA-256 Gravatar + GitHub API| Scanner
    Loader -->|Status codes + body signatures| Email
    Loader -->|URL templates + CSS selectors| Scanner

    Email -->|Verified email domains| Correlator
    Scanner[4. Async Handle Scanner · Tokio + Semaphore] -->|HTTP/2 · rel=me · optional --tor| Correlator[5. Correlator & Scoring · correlator.rs]

    Correlator --> HTML([report.html · interactive])
    Correlator --> JSON([findings.json · SIEM / Graph])
```

<details>
<summary><strong>Repository Structure</strong></summary>

```text
PivotMail/
├── .github/workflows/ci.yml    # Clippy, rustfmt, tests & release matrix
├── assets/pivotmail-banner.svg # Vector SVG banner for README header
├── Cargo.toml                  # Crate manifest & LTO/strip release profile
├── rules/
│   ├── email_endpoints.toml    # Declarative silent email registration rules
│   └── handle_platforms.toml   # Declarative public profile & CSS extractors
├── src/
│   ├── main.rs                 # CLI entrypoint (clap) & pipeline orchestration
│   ├── pivot.rs                # SHA-256 hashing, Gravatar JSON & variants
│   ├── rules.rs                # TOML signature parser & schema validator
│   ├── engine.rs               # Tokio HTTP/2 client, semaphore & HTML scraper
│   ├── correlator.rs           # Cross-domain matching & triage scoring
│   └── report.rs               # Self-contained HTML5 & JSON exporters
├── CONTRIBUTING.md             # Guide for submitting .toml rule PRs
├── SECURITY.md                 # Responsible disclosure policy
└── README.md
```

</details>

---

## Quick Demo

```text
$ pivotmail john.doe@example.com -u jdoe_sec --tor -c 30

[1/5] Pivoting cryptographic sources ... SHA-256 Gravatar (1 hit), GitHub API (1 hit)
[2/5] Loading TOML signatures ........ 42 email endpoints · 118 handle platforms
[3/5] Probing email registrations ..... 30 concurrent tasks via socks5h://127.0.0.1:9050
[4/5] Scanning active profiles ....... rel="me" link discovered -> keybase.io/jdoe_sec
[5/5] Correlating findings ........... 2 CONFIRMED · 2 HIGH · 1 LOW · 0 errors

TIER        SCORE  PLATFORM   HANDLE     EVIDENCE
CONFIRMED      85  GitHub     jdoe_sec   email_match + profile_200 + commit_pivot
CONFIRMED      80  GitLab     jdoe_sec   email_match + profile_200
HIGH           55  Gravatar   jdoe_sec   sha256_email_hash_match
HIGH           45  Keybase    jdoe_sec   mutual_rel_me_link
LOW            20  Reddit     john.doe   prefix_heuristic_only

Exported: report.json (3.4 KB) · report.html (18.2 KB)
```

<details>
<summary><strong>Inspect structured output schema (<code>findings.json</code>)</strong></summary>

```json
{
  "schema_version": "1.0",
  "target_email": "john.doe@example.com",
  "generated_at": "2026-12-27T12:00:00Z",
  "transport": { "proxy": "socks5h://127.0.0.1:9050", "tls": "rustls" },
  "summary": { "confirmed": 2, "high": 2, "low": 1, "errors": 0 },
  "findings": [
    {
      "platform": "GitHub",
      "domain": "github.com",
      "handle": "jdoe_sec",
      "url": "https://github.com/jdoe_sec",
      "tier": "CONFIRMED",
      "score": 85,
      "evidence": [
        "email_registration_verified",
        "active_profile_http_200",
        "github_commit_email_pivot"
      ],
      "extracted_links": ["https://keybase.io/jdoe_sec"]
    },
    {
      "platform": "Gravatar",
      "domain": "gravatar.com",
      "handle": "jdoe_sec",
      "url": "https://gravatar.com/jdoe_sec",
      "tier": "HIGH",
      "score": 55,
      "evidence": ["sha256_email_hash_match"],
      "extracted_links": ["https://gitlab.com/jdoe_sec"]
    }
  ]
}
```

</details>

---

## Confidence Scoring Model

Every discovered endpoint receives a deterministic score (`0–100`) computed strictly from captured HTTP and cryptographic evidence:

| Verified Signal | Weight | Signal Class |
| :--- | :---: | :--- |
| Email registration verified + active profile on same domain | `+60` | Cross-domain proof |
| Silent email registration check only | `+30` | Partial verification |
| SHA-256 Gravatar linked identity | `+25` | Cryptographic pivot |
| GitHub API / commit email pivot | `+25` | Verified API pivot |
| Mutual `rel="me"` bidirectional link | `+20` | Bidirectional proof |
| Perceptual avatar hash match | `+10` | Visual corroboration |
| Email prefix handle heuristic | `+10` | Textual heuristic |

* **`CONFIRMED [Email + Handle Match]`:** The silent email engine verified an active registration on the platform's domain **AND** the async scanner confirmed an active public profile for the linked handle.
* **`HIGH [Cryptographic / API Pivot]`:** The profile belongs to a handle extracted directly from a verified source tied to the email (SHA-256 Gravatar profile, GitHub commit/user API, or `rel="me"` link).
* **`LOW [Possible Homonym]`:** A textual handle match derived from email prefix heuristics without corroborating registration proof.

---

## OPSEC & Threat Model

| Surface | Default Behavior | Built-in Mitigation |
| :--- | :--- | :--- |
| **DNS Resolution** | System or proxy-routed | With `--tor`, `socks5h://` enforces remote DNS resolution to prevent leaks. |
| **TLS Stack** | Zero OpenSSL linkage | Pure-Rust `rustls` with bundled `webpki-roots` for deterministic builds. |
| **Rate Limiting** | Semaphore-capped (`-c 50`) | Per-domain `rate_limit_ms` + exponential backoff on HTTP `429` / `503`. |
| **Telemetry / LLMs** | Zero outbound telemetry | 100% local deterministic correlation. No target data ever leaves the host. |
| **Passive Boundary** | No authentication attempts | Only public endpoints and standard registration-check interfaces. |

---

## Build & Installation

### Prerequisites
* **Rust Toolchain** (`1.78+` recommended). Install via `rustup`:
  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  source "$HOME/.cargo/env"
  ```

### Compile Optimized Release Binary
```bash
git clone https://github.com/your-username/PivotMail.git
cd PivotMail
cargo build --release
sudo cp target/release/pivotmail /usr/local/bin/
```

### Static Linux Build (`musl`)
```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

---

## Usage & Assessment Workflows

### Standard Digital Footprint Audit
```bash
./target/release/pivotmail john.doe@example.com
```

### Scoped Audit With Known Handle (`-u`)
```bash
./target/release/pivotmail john.doe@example.com -u jdoe_sec
```

### High-Concurrency Audit Over Tor (`--tor`)
```bash
sudo service tor start
./target/release/pivotmail john.doe@example.com --tor -c 30 -o audit_report.json
```

### CLI Options

| Flag | Long Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `-u` | `--username` | `None` | Known handle to include in the verified pivot queue. |
| `-c` | `--concurrency` | `50` | Maximum concurrent asynchronous HTTP tasks. |
| `-r` | `--rules-dir` | `./rules` | Path to custom TOML signature files. |
| `-o` | `--output` | `report.json` | Export path for structured JSON findings. |
| — | `--html` | `report.html` | Export path for standalone interactive HTML report. |
| — | `--tor` | `false` | Route DNS and HTTP through Tor (`socks5h://127.0.0.1:9050`). |

---

## Declarative Rule Engine

Adding support for new platforms requires zero Rust code changes. Append a properly formatted block to `rules/handle_platforms.toml` or `rules/email_endpoints.toml`:

```toml
[[platform]]
name = "GitLab"
domain = "gitlab.com"
url_template = "https://gitlab.com/{handle}"
expected_status = 200
error_strings = ["Sign in", "404 Not Found"]
bio_selector = "div.profile-user-bio"
rate_limit_ms = 200
```

```toml
[[endpoint]]
name = "Example Service"
domain = "example.com"
method = "POST"
url_template = "https://example.com/api/check?email={email}"
expected_status = 200
rate_limit_ms = 500
```

---

## Reproducible Benchmark Methodology

Rather than quoting unverifiable numbers, reproduce binary size, peak RSS, and startup latency directly on your own host:

```bash
# 1. Verify release binary size (stripped + fat LTO)
cargo build --release
ls -lh target/release/pivotmail

# 2. Measure cold startup overhead with hyperfine
hyperfine --warmup 2 --runs 10 './target/release/pivotmail --version'

# 3. Measure peak RSS memory under 50 concurrent Tokio tasks
/usr/bin/time -v ./target/release/pivotmail test@example.com -c 50 -o /tmp/bench.json
```

| Metric | Engineering Target | Verification Command |
| :--- | :--- | :--- |
| Binary Footprint | `< 6.8 MB` (stripped, LTO) | `ls -lh target/release/pivotmail` |
| Peak Memory (RSS) | `< 18 MB` at `-c 50` | `/usr/bin/time -v` (Max resident set size) |
| Runtime Dependencies | `0` (no Python / OpenSSL) | `ldd target/release/pivotmail` |

---

## FAQ

<details>
<summary><strong>Why declarative TOML instead of hardcoded Rust matchers?</strong></summary>

Platform endpoints drift frequently. Decoupling signatures into `rules/*.toml` enables one-file community PRs, automated CI schema validation, and instant signature updates without recompiling the binary.
</details>

<details>
<summary><strong>Why no LLM triage layer?</strong></summary>

Sending target email addresses to external LLM APIs violates operational confidentiality and breaks deterministic auditability. Every confidence tier in PivotMail is mathematically reproducible from captured HTTP evidence.
</details>

<details>
<summary><strong>Can PivotMail run as a static Linux binary inside minimal containers?</strong></summary>

Yes. Because TLS is handled by pure-Rust `rustls` without OpenSSL system libraries, it cross-compiles cleanly to `x86_64-unknown-linux-musl` and runs inside `scratch` or `distroless` images.
</details>

---

## Engineering Roadmap

- [x] Asynchronous Tokio HTTP/2 engine with `rustls` and native `socks5h://` Tor support.
- [x] SHA-256 Gravatar cryptographic pivoting and cross-domain confidence scoring.
- [x] Declarative TOML rule engine (`rules.rs`) decoupled from the Rust core.
- [ ] Recursive `rel="me"` & bio link extraction for automated second-pass pivots.
- [ ] Perceptual avatar hashing to correlate visual similarity across unrelated handles.
- [ ] Native Neo4j / Maltego export (`Email -> Handle -> Platform` Cypher & CSV).

---

## Governance, Legal & Ethical Use

**PivotMail** is engineered strictly for authorized security assessments, External Attack Surface Management (EASM), defensive threat intelligence, and personal privacy auditing.

* **Passive Methodology:** Interacts exclusively with publicly accessible endpoints and standard registration-check interfaces without attempting authentication bypass or unauthorized access.
* **Operator Responsibility:** Ensure explicit authorization and compliance with applicable data protection laws (GDPR, CCPA) and platform Terms of Service prior to running assessments.
* **Security Disclosure:** Review [`SECURITY.md`](SECURITY.md) before reporting vulnerabilities.

Released under the **MIT** License. See [`LICENSE`](LICENSE) for full details.

## 🙏 Acknowledgements & Development Notes
* Architecture design, threat-modeling workflows, and initial Rust async scaffolding were developed in collaboration with **Google Gemini**.
