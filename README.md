# ⚡ HELIX CLI

<p align="center">
  <strong>Autonomous AI Cybersecurity & Web Penetration Testing Agent — Built in Rust</strong><br>
  <em>Created by Vinay (<a href="https://github.com/V1N4Y007">V1N4Y007</a>)</em>
</p>

<p align="center">
  <img alt="Language: Rust" src="https://img.shields.io/badge/built%20with-Rust-orange?style=flat-square&logo=rust">
  <img alt="Unsafe Code: Forbidden" src="https://img.shields.io/badge/unsafe__code-forbid-brightgreen?style=flat-square">
  <img alt="Platform: Windows | Linux | Kali" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20Kali-blue?style=flat-square">
  <img alt="Focus: Offensive & Web Security" src="https://img.shields.io/badge/focus-AppSec%20%26%20Pentesting-red?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square">
  <a href="https://toolindex.org/tools/helix-cli-8d5119bc/"><img alt="Listed in ToolIndex" src="https://toolindex.org/badges/helix-cli-8d5119bc.svg"></a>
</p>

> [!CAUTION]
> **Authorized Targets Only.** HELIX CLI / HELIX-SEC is built strictly for authorized security assessments, penetration testing, CTF labs, and defensive research. Scanning or testing systems without explicit written permission is illegal.

---

**HELIX CLI** is a native Rust autonomous security agent designed for **end-to-end web vulnerability assessment, reconnaissance, CVE correlation, and penetration testing**. It is not a generic coding assistant — it pairs a zero-dependency built-in Rust scanner (`WebSecScan`) with runtime orchestration of external offensive security tools, **59 modular security playbooks**, multi-provider LLM routing (including security-tuned and local models), and automated HTML vulnerability reporting.

---

## 🛡️ What Makes HELIX Different

- **Zero-Dependency Core Scanner (`WebSecScan`):** Written natively in Rust — crawls targets, discovers forms and parameters, audits security headers and cookies, injects payload suites, and enriches findings with CVSS and CWE metadata before any external binary is needed.
- **7-Phase Hybrid Scan Pipeline (`/vulnscan`):** Automatically detects installed CLI security tools at runtime via `where` (Windows) or `which` (Linux/macOS), with WSL detection on Windows. The LLM only receives instructions for tools confirmed present on the host.
- **Autonomous AI Adaptive Investigation:** When external CLI tools are absent, HELIX-SEC pivots to targeted, LLM-driven follow-up testing (boolean/time-based SQLi checks, XSS verification, header/response analysis, and PoC/remediation guidance) using the attack surface discovered in Phase 1.
- **59 Modular Security Skills (`.claw/skills/`):** On-demand offensive and assessment methodologies covering OWASP Top 10, API security, Active Directory, cloud, red team ops, wireless/RF, exploit dev, and reporting.
- **False-Positive Hardening:** Skips active injection when no query/form parameters are discovered, uses a high-entropy SSTI canary (`7777*7777=60481729`), differentiates raw vs. HTML-encoded XSS reflection, classifies DB-error/HTTP 500 SQLi accurately, and purges `helix-sec-findings.json` on each new run.
- **Dark-Themed HTML Reporting (`VulnReport` / `/sec-report`):** Produces `helix-sec-report.html` with a severity dashboard, CVSS v3.1 scores, CWE IDs, collapsible evidence logs, impact, remediation, and raw JSON output.
- **Security-Ready Multi-Provider LLM Routing:** Supports security-specialized models (`secgpt`), NVIDIA NIM, Hugging Face Inference Providers, local private LLMs via OpenAI-compatible endpoints (e.g., Ollama), Anthropic, xAI, OpenAI, DashScope, and Moonshot AI.
- **Memory-Safe & Windows-Resilient:** Compiled with `#![forbid(unsafe_code)]` at the workspace level (`rust/Cargo.toml`), with native Windows `cmd.exe`/PowerShell execution fixes, quote sanitization, HTTP fallback in `WebFetch`, and hardened LLM tool-call deserialization.

---

## ⚙️ 7-Phase Hybrid Scan Pipeline (`/vulnscan`)

Each phase activates automatically when the corresponding tool is available on your machine:

```text
Phase 1   Rust WebSecScan     Always runs (zero dependencies). Crawls target, discovers
                              forms/params, audits headers & cookies, runs payload suite.
Phase 2   WAF Detection       wafw00f (informs tamper/bypass strategy for later phases).
Phase 3   Recon & OSINT       subfinder, amass, dnsx, httpx, gau, waybackurls.
Phase 4   Network             nmap (-sV -sC + vuln/ssl NSE scripts).
Phase 5   Discovery           feroxbuster, ffuf, gobuster (dir + vhost), arjun (params).
Phase 6   Exploitation        nuclei (auto-updates templates), nikto, sqlmap, dalfox, wfuzz.
Phase 7   Secret Scanning     trufflehog, gitleaks.
Final     VulnReport          Generates helix-sec-report.html with CVSS, CWE & evidence.
```

> Full Kali Linux installation instructions for every external tool are in [HELIX-SEC.md](HELIX-SEC.md).

### Built-In `WebSecScan` Capabilities

| Capability | Details |
|---|---|
| **Modes** | `recon` (attack surface mapping), `full` / `owasp` (crawl + automated testing), `targeted` (LLM-crafted URLs & payloads) |
| **Multi-Level Crawling** | Follows same-origin links, probes common paths, extracts query params and HTML form fields (`input`, `select`, `textarea`) |
| **Active Injection Checks** | SQL Injection (GET & POST, error-based HTTP 500 detection), XSS (raw vs. HTML-encoded reflection), Command Injection, LFI, SSRF, SSTI (`7777*7777=60481729` canary) |
| **Header & Cookie Audits** | Checks `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Server`/`X-Powered-By`/`X-AspNet-Version` disclosure, and cookie `Secure`/`SameSite` flags |
| **CWE & CVSS Enrichment** | Auto-maps findings to CVSS and CWE IDs (`CWE-89`, `CWE-79`, `CWE-78`, `CWE-22`, `CWE-918`, `CWE-94`, `CWE-601`, `CWE-614`, `CWE-693`, `CWE-209`, `CWE-200`) |
| **Resilience** | 3-attempt retry with backoff, optimized request timeout, `VulnScan` tool alias, input quote trimming, and actionable fallback hints |

---

## 🎯 Security Commands

| Command | Aliases | Description |
|---|---|---|
| `/vulnscan <url>` | `/va`, `/pentest` | Run the autonomous multi-phase web vulnerability assessment (auto-enables `danger-full-access`) |
| `/recon <url>` | — | Passive/active web recon: headers, tech fingerprinting, security headers, common paths, CVE lookup |
| `/exploit-db <product> [version]` | `/cve` | Search NVD, CVE databases, and Exploit-DB for known vulnerabilities and PoCs |
| `/sec-report [context]` | — | Generate a dark-themed HTML vulnerability assessment report (`helix-sec-report.html`) |
| `/security-review [scope]` | — | Perform a security review of a target scope or repository |
| `/bughunter [scope]` | — | Hunt for bug and vulnerability patterns across local source files |

Other helpful REPL controls: `/model`, `/providers`, `/permissions`, `/skills`, `/sandbox`, `/status`, `/diff`, `/resume`, `/help`.

---

## 🧩 Security Skill Library (59 Skills)

Located under [`.claw/skills/`](.claw/skills/), anchored by the [`helix-sec`](.claw/skills/helix-sec/SKILL.md) orchestrator and 58 specialized offensive security playbooks:

| Domain | Included Skills |
|---|---|
| **Web & API Security** | `offensive-sqli`, `offensive-xss`, `offensive-rce`, `offensive-ssrf`, `offensive-ssti`, `offensive-xxe`, `offensive-idor`, `offensive-file-upload`, `offensive-deserialization`, `offensive-graphql`, `offensive-jwt`, `offensive-oauth`, `offensive-open-redirect`, `offensive-waf-bypass`, `offensive-request-smuggling`, `offensive-race-condition`, `offensive-parameter-pollution`, `offensive-business-logic`, `offensive-toctou`, `offensive-fast-checking` |
| **Red Team, Cloud & AD** | `offensive-active-directory`, `offensive-advanced-redteam`, `offensive-cloud`, `offensive-edr-evasion`, `offensive-initial-access`, `offensive-osint`, `offensive-osint-methodology`, `offensive-ai-security`, `offensive-mobile`, `offensive-iot`, `offensive-reporting` |
| **Wireless & Hardware** | `offensive-wifi`, `offensive-wifi-recon`, `offensive-wpa2-psk`, `offensive-wpa3-sae`, `offensive-wpa-enterprise`, `offensive-wps`, `offensive-krack-fragattacks`, `offensive-evil-twin`, `offensive-deauth-disassoc`, `offensive-bluetooth-ble`, `offensive-bluetooth-classic`, `offensive-zigbee-thread-matter`, `offensive-z-wave`, `offensive-lorawan-sub-ghz` |
| **Binary, Fuzzing & Exploit Dev** | `offensive-bug-identification`, `offensive-vuln-classes`, `offensive-fuzzing`, `offensive-fuzzing-course`, `offensive-crash-analysis`, `offensive-basic-exploitation`, `offensive-exploit-development`, `offensive-exploit-dev-course`, `offensive-shellcode`, `offensive-mitigations`, `offensive-windows-boundaries`, `offensive-windows-mitigations`, `offensive-keylogger-arch` |

---

## 🤖 Supported LLM Providers & Models

HELIX routes models automatically by alias or prefix:

| Provider | Env Var(s) | Example Models / Aliases | Default Base URL |
|---|---|---|---|
| **Hugging Face (Featherless AI)** | `HF_API_KEY` or `HF_TOKEN` | `secgpt` (`clouditera/secgpt:featherless-ai`), `hf/*`, `clouditera/*` | `https://router.huggingface.co/v1` |
| **NVIDIA NIM** | `NVIDIA_API_KEY` | `meta/llama-3.3-70b-instruct`, `glm` / `glm-5.1`, `nvidia/*`, `deepseek/*`, `mistralai/*`, `google/*`, `microsoft/*`, `z-ai/*` | `https://integrate.api.nvidia.com/v1` |
| **Ollama (Local / Private)** | `OPENAI_BASE_URL` | `gemma4:e4b` and other local models | `http://localhost:11434/v1` |
| **Anthropic** | `ANTHROPIC_API_KEY` | `opus`, `sonnet`, `haiku`, `claude-*` | Anthropic API default |
| **xAI** | `XAI_API_KEY` | `grok`, `grok-3`, `grok-mini`, `grok-2` | `https://api.x.ai/v1` |
| **OpenAI** | `OPENAI_API_KEY` | `openai/*`, `gpt-*` | `https://api.openai.com/v1` |
| **Alibaba DashScope** | `DASHSCOPE_API_KEY` | `kimi` (`kimi-k2.5`), `qwen/*` | `https://dashscope.aliyuncs.com/compatible-mode/v1` |
| **Moonshot AI** | `MOONSHOT_API_KEY` | Native Moonshot Kimi endpoint | `https://api.moonshot.cn/v1` |

> See [docs/MODEL_COMPATIBILITY.md](docs/MODEL_COMPATIBILITY.md) for provider behavior notes.

---

## 🚀 Quick Start

### Prerequisites

- **Rust toolchain** from [rustup.rs](https://rustup.rs/)
- At least one configured LLM provider (cloud API key or local Ollama endpoint)
- *(Optional)* External pentesting tools (see [HELIX-SEC.md](HELIX-SEC.md) for Kali Linux, Scoop, and Chocolatey setup)

### 1. Clone & Build

```bash
git clone https://github.com/V1N4Y007/Helix-CLI.git
cd Helix-CLI/rust
cargo build --release
```

### 2. Configure a Provider

```powershell
# Windows (PowerShell) — security-tuned SecGPT via Hugging Face
$env:HF_API_KEY = "your_hf_token"

# Or NVIDIA NIM (Llama 3.3 70B / GLM 5.1)
$env:NVIDIA_API_KEY = "your_nvidia_key"

# Or Anthropic
$env:ANTHROPIC_API_KEY = "your_anthropic_key"
```

```bash
# Linux / Kali Linux
export NVIDIA_API_KEY="your_nvidia_key"
# or
export HF_API_KEY="your_hf_token"
```

### 3. Run HELIX & Launch a Scan

```powershell
# Windows (PowerShell)
.\target\release\claw.exe --model secgpt
```

```bash
# Linux / Kali Linux
./target/release/claw --model meta/llama-3.3-70b-instruct
```

Inside the interactive REPL:

```text
> /recon https://authorized-target.example.com
> /vulnscan https://authorized-target.example.com
> /exploit-db Apache 2.4.49
> /sec-report
```

After `/vulnscan` completes, open `helix-sec-report.html` in your browser to inspect the full vulnerability report.

---

## 🏗️ Hardening & Engineering Work

Key reliability and security-agent engineering implemented across the workspace:

- **Strict LLM Output & Tool-Call Hardening:** Enforced structured JSON responses for LLaMA-style models, hardened `bash` argument deserialization against stringified array hallucinations, clarified CLI-vs-tool routing so models invoke real binaries through shell tools, and fixed stream termination in `openai_compat` so terminal events are never dropped.
- **Cross-Platform Shell & Web Reliability:** Fixed Windows `cmd.exe` quoting and `/C` handling, added surrounding-quote sanitization in shell execution, enabled direct HTTP fetching and URL extraction in `WebFetch`, and ensured network access for `/vulnscan` commands.
- **Workspace Safety & Hygiene:** Enforced `unsafe_code = "forbid"` in `rust/Cargo.toml`, added permission modes (`read-only`, `workspace-write`, `danger-full-access`), ignored `.env` files, runtime `.claw/plugins`, session logs, and scratch artifacts in git, and kept CI passing across `cargo fmt`, `clippy`, and tests.

---

## 📁 Architecture

```text
Helix-CLI/
├── .claw/skills/             # 59 security skills (helix-sec + 58 offensive playbooks)
├── docs/                     # Container & model compatibility docs
├── HELIX-SEC.md              # Full 7-phase engine docs & Kali Linux tool setup guide
├── USAGE.md                  # Detailed CLI & REPL command usage
└── rust/
    └── crates/
        ├── rusty-claude-cli/ # REPL, /vulnscan, /recon, /exploit-db, /sec-report orchestration
        ├── tools/            # Built-in WebSecScan, VulnReport HTML generator, WebFetch, shell tools
        ├── api/              # Multi-provider client, alias registry, SSE streaming (HF, NIM, Ollama, Anthropic, etc.)
        ├── commands/         # Slash command specs, aliases, and parser
        ├── runtime/          # Permissions, sandbox, sessions, config, MCP lifecycle, hooks
        ├── plugins/          # Plugin manager and lifecycle hooks
        ├── telemetry/        # Diagnostics and metrics
        └── compat-harness/   # Compatibility and parity testing
```

---

## 📄 License

Released under the **MIT License**. Built by **Vinay** ([V1N4Y007](https://github.com/V1N4Y007)).
