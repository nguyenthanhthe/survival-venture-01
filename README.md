# ZeroEgress DevSec Suite

[![CI Verify & Self-Dogfood](https://github.com/nguyenthanhthe/survival-venture-01/actions/workflows/ci.yml/badge.svg)](https://github.com/nguyenthanhthe/survival-venture-01/actions/workflows/ci.yml)
[![Deploy OSS Demo to GitHub Pages](https://github.com/nguyenthanhthe/survival-venture-01/actions/workflows/deploy-pages.yml/badge.svg)](https://github.com/nguyenthanhthe/survival-venture-01/actions/workflows/deploy-pages.yml)

**100% client-side, zero-upload developer security, privacy & CI FinOps studio + zero-dependency standalone ESM CLI + reusable GitHub Action.**

ZeroEgress pairs two local-first security and FinOps tools in a single TypeScript monorepo:

- **RedacTrail** — Zero-upload PII, **100+ provider secret** (AWS, GCP, Stripe, GitHub, OpenAI, Anthropic, DeepSeek, Mistral, Tavily, LangSmith, Pinecone, ElevenLabs, Cloudflare, Upstash, Gumroad, Creem & more), HAR 1.2 trace, JSON, JSONL, RFC-4180 CSV, `.env`, SQL, log, and AI-prompt sanitizer with 4 redaction modes, deterministic reversible AI-prompt tokenization/rehydration, PBKDF2 (600,000 iterations) + AES-256-GCM encrypted vaults, ReDoS-guarded `.redactrail.yml` policies, and NIST / SOC 2 / GDPR / ISO 27001 compliance receipts + SARIF 2.1.0 & JUnit XML.
- **PipeGuard** — Client-side GitHub Actions, Dockerfile, multi-document Kubernetes YAML, and Docker Compose security auditor (**70+ rules** across OWASP CI/CD Top 10, CIS Docker Benchmark, and NSA/CISA K8s Hardening — including deprecated Node 16/20 actions & missing dependency caching) + **Nov 2026 GitHub Actions runner cost & whole-minute rounding simulator** with per-job ARM64 savings breakdown, deterministic `git apply`-compatible auto-fix diffs, `.pipeguard.yml` monthly spend budget gates, `--baseline` diffing, and executive HTML/PDF reports.

---

## Live Studios & Instant Access

| Surface | Live URL | Notes |
|---|---|---|
| **Commercial Web Studio & Perpetual Pro/Team Plans** | [zeroegress-devsec-suite.pages.dev](https://zeroegress-devsec-suite.pages.dev/) | Cloudflare Pages · Strict HTTP CSP · Instant offline `ZS1.*` Pro/Team key delivery + B2B invoice generator |
| **Pricing & Instant Perpetual Licenses** | [zeroegress-devsec-suite.pages.dev/pricing/](https://zeroegress-devsec-suite.pages.dev/pricing/) | One-time perpetual licenses (`$29`–`$149`), zero subscriptions, zero license server calls |
| **OSS Demo Studio (GitHub Pages)** | [nguyenthanhthe.github.io/survival-venture-01](https://nguyenthanhthe.github.io/survival-venture-01/) | Open-source interactive tools & docs (`oss-demo` track, `connect-src 'self'`) |
| **Standalone CLI Releases (`v1.2.0`)** | [GitHub Releases](https://github.com/nguyenthanhthe/survival-venture-01/releases/latest) | Zero-dependency Node 22+ ESM bundles (`redactrail.mjs`, `pipeguard.mjs`, `devsec-kit.mjs`) + `SHA256SUMS.txt` |

Direct interactive entry points:
- **RedacTrail:** [HAR 1.2 Sanitizer](https://zeroegress-devsec-suite.pages.dev/redactrail/har-sanitizer/) · [AI Prompt Reversible Vault](https://zeroegress-devsec-suite.pages.dev/redactrail/ai-prompt-redactor/) · [Log & `.env` Scrubber](https://zeroegress-devsec-suite.pages.dev/redactrail/log-env-scrubber/)
- **PipeGuard:** [GitHub Actions Audit & 2026 Cost Simulator](https://zeroegress-devsec-suite.pages.dev/pipeguard/github-actions-audit/) · [Dockerfile CIS Linter](https://zeroegress-devsec-suite.pages.dev/pipeguard/dockerfile-linter/) · [Kubernetes & RBAC Hardening](https://zeroegress-devsec-suite.pages.dev/pipeguard/k8s-hardening/)

---

## Verifiable Zero-Egress Architecture

Every web route enforces a strict Content-Security-Policy (`connect-src 'self'; script-src 'self'; form-action 'none'; object-src 'none'`). Open browser DevTools → Network → **Offline**, and every parser, secret scanner, Web Worker, AES-256-GCM vault cipher, auto-fix diff generator, and WebCrypto ECDSA P-256 / Ed25519 offline license check keeps working with **0 bytes uploaded**.

---

## Zero-Install Standalone CLI (Node 22+, Zero Dependencies)

Download verified single-file ESM bundles directly from GitHub Releases — no `node_modules` required:

```bash
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/redactrail.mjs
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/pipeguard.mjs
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
```

### Example 1 — RedacTrail Reversible AI-Prompt & HAR Sanitization

```bash
# Sanitize a production HAR trace or incident log and emit SARIF 2.1.0 or Markdown PR summary
node redactrail.mjs scan incident.har --mode tokenize --out incident.clean.har --vault-out session.vault.json --format sarif --report-out redactrail.sarif

# Convert a Chrome DevTools .har trace into sanitized cURL commands (4xx/5xx errors only, 0 uploads)
node redactrail.mjs scan incident.har --format curl --errors-only --fail-on none

# Rehydrate an LLM reply locally using your plain or AES-256-GCM encrypted vault
node redactrail.mjs rehydrate --input llm-reply.txt --vault session.vault.json --passphrase "$VAULT_PASSPHRASE"
```

Before → After (Reversible Tokenize Mode):
```text
Before: Customer Jane Doe reported 502 on Authorization: Bearer <jwt> for account [customer-email]
After:  Customer Jane Doe reported 502 on Authorization: Bearer [JWT_01] for account [EMAIL_01]
Residual Risk Check: 0 enabled findings remaining (PASS)
```

### Example 2 — PipeGuard GitHub Actions Security + Nov 2026 Cost Audit

```bash
# Audit workflow, simulate Nov 2026 whole-minute billing, and generate deterministic git-apply autofix
node pipeguard.mjs audit .github/workflows/ci.yml --runs-per-month 1000 --avg-seconds 65 --autofix --out ci.fixed.yml

# Emit a Markdown summary table for PR comments or GitHub Actions Job Summaries
node pipeguard.mjs audit .github/workflows/ci.yml --format markdown

# Fail only on NEW regressions relative to an existing baseline
node pipeguard.mjs audit Dockerfile --baseline-out baseline.json
node pipeguard.mjs audit Dockerfile --baseline baseline.json --fail-on high
```

Nov 2026 GitHub Actions Runner Cost Reference (whole-minute rounding: `ceil(seconds / 60)`):

| Runner | Nov 2026 Rate | 1,000 runs @ 65s (billed 2 min) | Savings Moving to `ubuntu-24.04-arm` |
|---|---:|---:|---:|
| `ubuntu-24.04-arm` | `$0.005/min` | `$10.00/mo` | Baseline (lowest hosted rate) |
| `ubuntu-24.04` (x64) | `$0.006/min` | `$12.00/mo` | **Save 16.7%** (`$2.00/mo` per job) |
| `windows-latest` | `$0.010/min` | `$20.00/mo` | **Save 50.0%** (`$10.00/mo` per job) |
| `macos-latest` | `$0.062/min` | `$124.00/mo` | **Save 91.9%** (`$114.00/mo` per job) |

*Self-dogfood verification:* All 5 workflows in this repository (`.github/workflows/*.yml`) score **100/100 (Grade A, 0 findings)** on `pipeguard.mjs`.

### Deterministic Exit Codes
- `0`: Zero findings above `--fail-on` threshold and within `--max-monthly-cost` budget.
- `1`: Findings above `--fail-on` threshold or monthly CI spend budget exceeded.
- `2`: Usage error, missing file, parse error, invalid policy/baseline, decryption failure, or Pro feature requested without a valid offline license key.

---

## Reusable GitHub Action (`nguyenthanhthe/survival-venture-01@v1`)

Self-bootstrapping composite Action (downloads & SHA-256 verifies `devsec-kit.mjs` in <1s with zero `npm install`), automatically renders a Markdown **GitHub Actions Job Summary** (`step-summary: 'true'`), and emits SARIF 2.1.0 for GitHub Code Scanning:

```yaml
- name: Audit workflows with PipeGuard
  uses: nguyenthanhthe/survival-venture-01@v1
  with:
    tool: pipeguard
    path: .github/workflows/ci.yml
    format: sarif
    fail-on: high
    report-out: pipeguard.sarif
    step-summary: 'true'
```

---

## Local `pre-commit` Hooks (Zero Upload)

Block leaked API keys and insecure CI/Docker manifests before they ever touch git history:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/nguyenthanhthe/survival-venture-01
    rev: v1.3.0
    hooks:
      - id: redactrail-scan
      - id: pipeguard-audit
```

See [docs/pre-commit.md](docs/pre-commit.md) for SHA-256 caching and custom threshold options.

---

## Reproducible Local Benchmarks (`node scripts/benchmark.mjs`)

| Workload (Single-Core Node 22, Zero Network) | Avg Latency |
|---|---:|
| RedacTrail AI Prompt reversible tokenize (112 secret rules + PII) | **2.04 ms** |
| RedacTrail HAR 1.2 scrub + residual-risk verification | **16.38 ms** |
| PipeGuard Dockerfile CIS audit + deterministic `git apply` autofix | **2.91 ms** |
| PipeGuard Multi-doc Kubernetes + RBAC audit + autofix | **8.17 ms** |
| PipeGuard GitHub Actions RCE + Nov 2026 cost simulation + autofix | **9.17 ms** |

See full methodology and numbers in [docs/benchmarks.md](docs/benchmarks.md).

---

## Practical Engineering Playbooks

- [Sanitizing HAR 1.2 Traces & Production Logs for LLM Debugging (Zero Cloud Upload)](docs/guides/har-sanitization-for-llm-debugging.md)
- [Sanitizing MCP Server Configs (`mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`)](docs/guides/mcp-config-secret-sanitization.md)
- [2026 GitHub Actions Security & FinOps Hardening Guide (Whole-Minute Rounding, ARM64 & RCE Prevention)](docs/guides/github-actions-2026-cost-and-security-hardening.md)
- [Dockerfile CIS & Kubernetes NSA/CISA Hardening with Deterministic `git apply` Auto-Fix](docs/guides/dockerfile-and-kubernetes-cis-hardening.md)
- [Local `pre-commit` Hook Setup (Zero-Upload Secret & CI/Docker Gates)](docs/pre-commit.md)
- [Reproducible Local Benchmarks](docs/benchmarks.md)
- [Policy Configuration Examples (`.redactrail.yml` & `.pipeguard.yml`)](docs/launch-kit/policy-examples.md)

---

## Perpetual Offline Pro & Team Licensing

Core single-file scanning, HAR inspection, AI tokenization, security auditing, 2026 cost simulation, and auto-fix preview are **MIT-licensed and free forever**.

Paid Pro and Team tiers unlock **ZIP/directory batch processing, PBKDF2+AES-256-GCM encrypted vault export, custom `.redactrail.yml`/`.pipeguard.yml` policy & budget gates, SARIF/JUnit/Compliance HTML certificates, unified `.patch` + fixed ZIP exports, and CI team seats** — delivered as **one-time perpetual offline keys** (`ZS1.*` ECDSA P-256) with zero subscriptions and zero license-server phone-home:

| Product | Pro (1 Seat, Perpetual) | Team (10 Seats + CI, Perpetual) |
|---|---:|---:|
| **RedacTrail** | [\$29 — Instant Key](https://zeroegress-devsec-suite.pages.dev/pricing/) | [\$99 — Instant Key](https://zeroegress-devsec-suite.pages.dev/pricing/) |
| **PipeGuard** | [\$39 — Instant Key](https://zeroegress-devsec-suite.pages.dev/pricing/) | [\$129 — Instant Key](https://zeroegress-devsec-suite.pages.dev/pricing/) |
| **ZeroEgress Suite Bundle** | [\$59 (Save \$9) — Instant Key](https://zeroegress-devsec-suite.pages.dev/pricing/) | [\$149 (Save \$79) — Instant Key](https://zeroegress-devsec-suite.pages.dev/pricing/) |

Need an accounting invoice for expense reimbursement or corporate procurement? Generate a local printable HTML/PDF invoice at [zeroegress-devsec-suite.pages.dev/pricing/#b2b-invoice](https://zeroegress-devsec-suite.pages.dev/pricing/#b2b-invoice).

---

## Building from Source & Quality Gates

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
pnpm test            # 390+ unit tests across all core/shared packages
pnpm build:commercial
```

- `packages/shared-config`, `packages/shared-license`, `packages/shared-reporters` — Zero-egress config, dual-algorithm offline license verification, SARIF 2.1.0, JUnit XML, unified diffs, compliance & B2B invoice HTML renderers.
- `packages/redactrail-core` — Pure-TS RedacTrail engine (`RT-01`..`RT-13`).
- `packages/pipeguard-core` — Pure-TS PipeGuard engine (`PG-01`..`PG-13`).
- `packages/cli` — Zero-dependency esbuild-bundled ESM CLIs (`cli.mjs`, `redactrail.mjs`, `pipeguard.mjs`).
- `apps/web` — Pre-rendered 11-route Vite 6 + React 19 + Tailwind v4 studio (`oss-demo` for GitHub Pages and `commercial` for Cloudflare Pages).
- `e2e` — Self-contained 372-test opaque-box Playwright + CLI verification suite.

See [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md), and [LICENSE](LICENSE) (MIT).
