<p align="center">
  <img src="assets/pivotmail-banner.svg" alt="PivotMail — Native Rust OSINT & Attack Surface Correlation Engine" width="100%" />
</p>

<h1 align="center">PivotMail</h1>

<p align="center">
  <strong>A standalone, high-concurrency Rust OSINT engine for silent email exposure checks, cryptographic handle pivoting, and deterministic External Attack Surface Management (EASM).</strong>
</p>

<p align="center">
  <a href="https://github.com/your-username/PivotMail/releases"><img src="https://img.shields.io/badge/Version-v0.4.0-D97706?style=flat-square" alt="Version" /></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.78%2B-B7410E?style=flat-square&logo=rust&logoColor=white" alt="Rust MSRV" /></a>
  <a href="https://tokio.rs"><img src="https://img.shields.io/badge/Async-Tokio-1F2937?style=flat-square" alt="Tokio Async" /></a>
  <a href="#reproducible-benchmark-methodology"><img src="https://img.shields.io/badge/Binary-%3C_6.8_MB-0F766E?style=flat-square" alt="Binary Size" /></a>
  <a href="#reproducible-benchmark-methodology"><img src="https://img.shields.io/badge/Memory-%3C_18_MB_RAM-334155?style=flat-square" alt="RAM Footprint" /></a>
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
