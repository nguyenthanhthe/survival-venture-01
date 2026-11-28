# Project: ZeroEgress DevSec Suite (`survival-venture-01`)

> **Autonomous 30-Day $0-Budget Survival Venture** — A 100% client-side, zero-egress developer security, privacy & CI FinOps platform built in one strict TypeScript/pnpm monorepo, combining **RedacTrail** (zero-upload PII/secret/HAR/AI-prompt reversible sanitizer + CI leak gate) and **PipeGuard** (client-side GitHub Actions, Dockerfile, Kubernetes & Docker Compose security + 2026 CI cost auditor with deterministic auto-fix diffs & SARIF).

---

## Architecture

### Core Design Pillars
1. **Zero-Egress Client-Side Moat ($0 Hosting + Security Advantage)**:
   - Every analysis, redaction, encryption, cost simulation, and report export executes 100% locally in the browser (main thread + Web Workers) or local CLI/GitHub Action — zero user inputs ever leave the device.
   - Enforced at the browser engine level via strict Content-Security-Policy (`connect-src 'self'`).
2. **Dual-Track ToS-Compliant Hosting Strategy** (verified Nov 2026):
   - **Track A — GitHub Pages (`VITE_DEPLOY_MODE=oss-demo`, `VITE_BASE_PATH=/survival-venture-01/`)**: 100% compliant with GitHub Pages Terms — hosts open-source docs, free interactive tools, CLI/Action guides, and GitHub Sponsors / donation links (no commercial checkout storefront on GitHub Pages).
   - **Track B — Cloudflare Pages Free (`VITE_DEPLOY_MODE=commercial`, `VITE_BASE_PATH=/`)**: Explicitly permits commercial SaaS at $0/mo (no credit card, unlimited static bandwidth) — hosts full commercial Pro/Team checkout links (Polar.sh / Creem / Gumroad MoR; **NOT** Lemon Squeezy, which closed Nov 16, 2026 and shuts down Mar 31, 2027), offline license activation, and B2B self-serve invoice generator.
   - **Track C — GitHub Releases + Reusable GitHub Action**: Ships standalone single-file ESM CLI bundles (`redactrail.mjs`, `pipeguard.mjs`), offline static HTML archive, `SHA256SUMS.txt`, and `action.yml`.
3. **Dual-Algorithm Offline Cryptographic Licensing (`@suite/license`)**:
   - Supports **ECDSA P-256 (`ZS1.<b64url(payload)>.<b64url(sig)>`)** as default universal offline key format (100% browser WebCrypto coverage) AND **Ed25519 (`ZS1E.<b64url(payload)>.<b64url(sig)>`)** on modern browsers/Node 22.
   - Zero network calls required to verify licenses (preserving strict `connect-src 'self'` CSP). Keys minted offline can be uploaded directly into Polar.sh / Creem / Gumroad license pools.
   - **Security Rule**: Production private signing keys are NEVER committed to git. Only a clearly labeled `dev-test` keypair is committed for unit/E2E verification and local demo previews.
4. **Shared Monorepo Architecture (2× Market Surface for ~1.35× Cost)**:
   - Shared packages (`@suite/config`, `@suite/license`, `@suite/reporters`) power both core engines (`@suite/redactrail-core`, `@suite/pipeguard-core`), the unified CLI/Action (`packages/cli`), and the pre-rendered 11-route Vite + React 19 + Tailwind v4 web studio (`apps/web`).

### Data Flow
```text
Browser Input / File / ZIP ─▶ Web Worker ─▶ @suite/redactrail-core ─┐
                                         └─▶ @suite/pipeguard-core  ├─▶ @suite/reporters (SARIF / JUnit / Diff / HTML-PDF)
CLI / GitHub Action ────────▶ Node 22 ESM ─┘                        │
                                                                    └─▶ @suite/license (WebCrypto / node:crypto offline gate)
```

---

## Feature Inventory

Every feature identified during Step 0 Survey is listed below and explicitly assigned to milestones (zero unassigned features).

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| 1 | **RT-01** Multi-Format Auto-Detection & Format-Preserving Parser | Auto-detect & parse HAR 1.2, JSON, JSONL, RFC-4180 CSV/TSV, `.env`, SQL, logs, plain text (with manual override); preserve structural validity post-redaction (`JSON.parse()`-able JSON/HAR, valid CSV quoting/columns, valid `.env` keys/comments). | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 2 | **RT-02** HAR 1.2 Deep Inspector & Selective Sanitizer | Parse HAR 1.2 entries; display method, URL, status, timing, secret counts; filter `4xx`/`5xx`; selectively scrub `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, query tokens, JWTs, request/response bodies while preserving debug metadata. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 3 | **RT-03** Checksum-Validated PII Detector Engine | Detect Email, E.164/US Phone, IPv4/IPv6, Credit Card (**Luhn checksum verified**), IBAN (**ISO 7064 Mod-97 verified**), US SSN (valid area/group/serial rules), MAC address with 1-indexed line/col & byte offsets. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 4 | **RT-04** 55+ Provider Secret Fingerprinter + JWT Decoder | Detect 55+ provider secrets (AWS, GitHub, Stripe, OpenAI, Anthropic, Google, Slack, Twilio, SendGrid, npm, PyPI, etc.), PEM/OpenSSH private keys, credentialed DB URIs, and 3-part JWTs (redacting signature/sensitive claims while showing safe `alg`/`exp`). | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 5 | **RT-05** Shannon Entropy + Contextual Key-Name Heuristic Engine | Score high-entropy strings (default `>= 4.2` bits/char, len >= 20) boosted by adjacent secret key names (`secret`, `token`, `password`, `apikey`, `dsn`, `auth`) while suppressing benign placeholders (`EXAMPLE`, `YOUR_KEY_HERE`) and non-secret hashes. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 6 | **RT-06** 4 Redaction Modes & Per-Finding Toggle Control | Switch live between (1) Category Mask `[REDACTED:TYPE]`, (2) Reversible Deterministic Token `[TYPE_01]`, (3) Partial Mask `AKIA****MPLE`, (4) SHA-256 Pseudonym `sha256:a1b2c3d4`; toggle individual findings or categories on/off. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 7 | **RT-07** Reversible AI-Prompt Vault & 1-Click Local Rehydration | Assign deterministic consistent tokens across a document; store mapping in local vault; paste AI output containing `[EMAIL_01]`/`[IPV4_02]` into Rehydrate panel and restore originals 100% locally. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 8 | **RT-08** Interactive Side-by-Side Diff & Residual-Risk Verifier | Synchronized Original vs Sanitized diff with severity badges (`critical`/`high`/`medium`/`low`) and post-redaction re-scan pass verifying `0` enabled residual findings remain. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 9 | **RT-09** Built-In Synthetic Sample Datasets & Safe Preset URLs | 1-click realistic synthetic fixtures (Leaked HAR, Incident Log, AI Debug Prompt, Dirty Customer CSV, Prod `.env`) + hash-state preset sharing (`#sample=...&mode=...`) that NEVER serializes user input into URLs. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 10 | **RT-10** Multi-File / ZIP Batch Processor & Redacted ZIP Export (Pro) | Process multiple files or `.zip` archive in Web Worker with live progress; per-file finding table; export clean `sanitized-bundle.zip` 100% locally. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 11 | **RT-11** Custom Policy Ruleset Editor (YAML/JSON) & Allowlist Engine (Pro) | Load/edit/validate/export `.redactrail.yml` custom named regex detectors (with ReDoS safety guards), allowlists (`*@example.com`), severity overrides, fail-closed option. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 12 | **RT-12** AES-256-GCM Encrypted Reversible Vault Export & Restore (Pro) | Encrypt reversible vault table with WebCrypto PBKDF2 (600,000 iterations, SHA-256) + AES-256-GCM passphrase into `.vault.json`, and deterministically restore or reject wrong passphrase. | M2 (core), M5 (web), M6 (E2E) | survey_3 |
| 13 | **RT-13** Compliance Sanitization Certificate + SARIF 2.1.0 + JUnit XML + CLI/Action (Pro) | Self-contained XSS-escaped HTML/Print-PDF & JSON receipt (SHA-256 input/output digests, ZERO raw secrets, mapped to NIST 800-53 / SOC 2 CC6.1 / GDPR Art. 32 / ISO 27001), plus SARIF 2.1.0 & JUnit XML shared with `redactrail` CLI. | M1 (reporters), M2 (core), M4 (cli), M5 (web), M6 (E2E) | survey_3 |
| 14 | **PG-01** Multi-Artifact Config Auto-Detector & Exact Line/Col AST Parser | Auto-detect & parse GitHub Actions YAML, Dockerfile (multi-stage `AS`, `\`, comments, heredocs), multi-document Kubernetes YAML (`---`), Docker Compose with exact 1-indexed line & column offsets. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 15 | **PG-02** GitHub Actions Security Engine (20+ OWASP CI/CD Rules) | Detect `pull_request_target` + head checkout RCE, `${{ ... }}` script injection in `run:`, unpinned actions (non-40-hex SHA), `permissions: write-all` / missing top-level `permissions`, `secrets: inherit`, `curl \| bash`, hardcoded secrets in `env:`, etc. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 16 | **PG-03** GitHub Actions 2026 Cost & Whole-Minute Rounding Simulator | Extract `strategy.matrix`, `runs-on` labels, job counts; calculate monthly spend at Nov 2026 rates (`$0.006` Linux x64, `$0.005` ARM64, `$0.010` Win, `$0.062` macOS), highlighting whole-minute rounding waste, missing `concurrency`/`timeout-minutes`, and concrete `$ savings/mo`. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 17 | **PG-04** Dockerfile CIS Security & Layer-Cache Optimizer (20+ Rules) | Detect missing non-root `USER`, `:latest`/unpinned base, secrets in `ENV`/`ARG`, `ADD` remote URL, `apt-get` missing `--no-install-recommends`/cleanup, `COPY . .` before dep install, `sudo`/`chmod 777`, missing `HEALTHCHECK`, single-stage heavy builds, etc. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 18 | **PG-05** Kubernetes Multi-Doc Hardening & RBAC Analyzer (20+ Rules) | Traverse all `---` docs (`Deployment`, `Pod`, `DaemonSet`, `StatefulSet`, `CronJob`, `Ingress`, `Role`, `ClusterRole`, `RoleBinding`); flag `privileged`, `allowPrivilegeEscalation`, missing `runAsNonRoot`/`readOnlyRootFilesystem`/`capabilities.drop: ALL`, `hostNetwork`/`hostPID`/`hostPath`, missing limits/requests, `:latest`, `default` ns, wildcard RBAC / `cluster-admin`. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 19 | **PG-06** Docker Compose Hardening Analyzer (10+ Rules) | Flag `privileged: true`, `/var/run/docker.sock` mount, `network_mode: host`, `0.0.0.0` DB/admin port bindings (`5432`/`3306`/`6379`/`27017`), plaintext passwords in `environment:`, missing `read_only`, missing `cap_drop: [ALL]`, etc. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 20 | **PG-07** Deterministic Auto-Fix Generator & Side-by-Side Unified Diff | Generate valid patched configs & unified `---`/`+++` diffs for mechanical fixes (GHA `permissions`/`timeout-minutes`/`concurrency`, Dockerfile `USER`/apt cleanup, K8s `securityContext`/limits, Compose hardening) that deterministically reduce findings upon re-scan. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 21 | **PG-08** Posture Score (0–100 Grade) & Standards Filter | Weighted `0–100` (`A`–`F`) posture score with filters by severity, category (`security`/`cost`/`reliability`), and framework (OWASP CI/CD Top 10, CIS Docker Benchmark, NSA/CISA K8s Hardening). | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 22 | **PG-09** Built-In Vulnerable Config Fixtures & Safe Shareable Presets | 1-click fixtures (RCE + macOS Cost-Bomb GHA, Root Bloated Dockerfile, Privileged K8s + Wildcard RBAC, Exposed Docker Compose) + safe hash preset URLs (`#sample=gha-rce-cost`). | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 23 | **PG-10** Multi-File / Repo ZIP Batch Audit & Posture Dashboard (Pro) | Process multiple config files or repo `.zip` in Web Worker; discover & classify artifacts; display repo posture grade, top offenders, and rolled-up monthly CI spend. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 24 | **PG-11** Custom Org Policy Pack & CI Monthly Spend Budget Gate (Pro) | Load/edit/validate `.pipeguard.yml`: rule suppressions with expiry/reason, severity overrides, pinned-SHA requirement, and `maxMonthlyCiCostUsd` threshold causing deterministic policy fail. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 25 | **PG-12** Downloadable Auto-Fix `.patch` & Fixed Artifact ZIP Bundle (Pro) | Export deterministic fixes as `git apply`-compatible `.patch` file and/or downloadable `.zip` of patched manifests. | M3 (core), M5 (web), M6 (E2E) | survey_3 |
| 26 | **PG-13** Executive Security & FinOps HTML/Print-PDF Report + SARIF 2.1.0 + JUnit XML + CLI/Action (Pro) | Self-contained XSS-escaped executive audit report (posture grade, framework coverage, CI savings, prioritized checklist) + SARIF 2.1.0 + JUnit XML + `--baseline` diffing in `pipeguard` CLI & GitHub Action. | M1 (reporters), M3 (core), M4 (cli), M5 (web), M6 (E2E) | survey_3 |
| 27 | **PL-01** Zero-Egress CSP & Verifiable Offline Trust Badge | Strict `<meta http-equiv="Content-Security-Policy">` (`connect-src 'self'`) + Cloudflare `_headers`; interactive Offline Trust modal with runtime network verification badge. | M5 (web), M4 (deploy headers), M6 (E2E) | survey_2, survey_3 |
| 28 | **PL-02** Dual-Algorithm Offline License Verifier & Activation Flow | Offline WebCrypto + Node 22 verification for ECDSA P-256 (`ZS1.*`) & Ed25519 (`ZS1E.*`), product/tier/expiry enforcement, `localStorage` persistence, tamper rejection, plus CLI keygen/mint tool using `dev-test` keypair ONLY in repo. | M1 (core), M4 (keygen/cli), M5 (web), M6 (E2E) | survey_2, survey_3 |
| 29 | **PL-03** Dual-Track ToS-Compliant Commerce & Self-Serve Invoice Generator | `oss-demo` mode (GitHub Pages: OSS showcase, Sponsors, zero e-commerce violation) vs `commercial` mode (Cloudflare Pages: Polar.sh/Creem/Gumroad checkout links + zero-stall GitHub Issue Pro Request fallback + printable B2B HTML/PDF invoice generator). | M1 (config/invoice), M5 (web), M6 (E2E) | survey_2, survey_3 |
| 30 | **PL-04** Build-Time Static Multi-Route Prerendering & SEO Assets | Pre-render all 11 HTTP-200 routes under configurable `VITE_BASE_PATH` (`/survival-venture-01/` and `/`) with unique titles/meta/canonicals, static SVG/PNG OG images, JSON-LD (`SoftwareApplication` + `FAQPage`), `sitemap.xml`, `robots.txt`, `404.html`, `PRIVACY.md`, `SECURITY.md`. | M1 (meta/legal), M5 (web/prerender), M6 (E2E) | survey_2, survey_3 |
| 31 | **PL-05** Unified Bundled ESM CLI, Reusable GitHub Action & CI/CD Pipelines | Zero-dep esbuild-bundled CLI (`redactrail`, `pipeguard`, `devsec-kit`), `action.yml`, `ci.yml` (with self-dogfooding scan), `deploy-pages.yml` (OSS demo), `deploy-cloudflare.yml` (conditional commercial), `release.yml`, `.github/FUNDING.yml`, issue templates. | M4 (cli/workflows), M6 (E2E) | survey_1, survey_2, survey_3 |
| 32 | **PL-06** Autonomous Venture Durability & Self-Evolving Operations | Git sync to `origin/main`, `.gitignore` (preserving `.agents/environment.json`, excluding `.agents/teamwork/`), `STATE.json`, `LEDGER.md`, `HUMAN_CHECKPOINTS.md` (CP-1..CP-5), `scripts/venture-telemetry.mjs`, `.github/workflows/venture-pulse.yml`, `README.md`, `docs/launch-kit/`, git commit & push durability. | M1 (init/sync), M4 (ops/docs), M6 (final lock) | survey_1, survey_2, survey_3 |

---

## Milestones

### Implementation Track

| # | Name | Scope | Dependencies | Status | Sub-Orchestrator Conv ID |
|---|------|-------|-------------|--------|--------------------------|
| **M1** | Foundation, Git Hygiene, Venture State & Shared Packages | Git sync to `origin/main`, `.gitignore`, pnpm monorepo scaffold, `LICENSE`/`PRIVACY.md`/`SECURITY.md`, initial `STATE.json`/`LEDGER.md`/`HUMAN_CHECKPOINTS.md`, `@suite/config`, `@suite/license` (ECDSA P-256 + Ed25519), `@suite/reporters` (SARIF 2.1.0, JUnit, Diff, HTML/PDF compliance & B2B invoice), commit+push M1. | none | DONE (`088e68b`, 114/114 tests, 5/5 PASS) | `662005f69dd5c122fbc9c4459ffdbea4` |
| **M2** | RedacTrail Core Engine | `packages/redactrail-core`: `RT-01`..`RT-13` parsers, HAR inspector, checksum PII detectors, 55+ secret detectors, JWT, entropy/heuristics, 4 modes, reversible vault, residual-risk verifier, samples, ZIP batch, ReDoS-safe policy YAML/JSON, PBKDF2+AES-256-GCM vault encryption, compliance receipt integration + full Vitest suite. | M1 | IN_PROGRESS | `3efa4136e4e64d39d9fe8bc50d18ee3a` |
| **M3** | PipeGuard Core Engine | `packages/pipeguard-core`: `PG-01`..`PG-13` multi-artifact detector, YAML `LineCounter` + Dockerfile lexer/parser, 20+ GHA security rules, 2026 GHA cost/rounding simulator, 20+ Dockerfile rules, 20+ K8s/RBAC rules, 10+ Compose rules, deterministic auto-fix & unified diff, posture score, fixtures, ZIP batch, `.pipeguard.yml` budget gate, `.patch`/ZIP export + full Vitest suite. | M1 | IN_PROGRESS | `36183e70d6415a3f386c51258d36566c` |
| **M4** | Unified CLI, GitHub Action, CI/CD & Venture Ops | `packages/cli` (esbuild bundled ESM CLI `redactrail`/`pipeguard`/`devsec-kit`), `tools/license-keygen.mjs`, `action.yml`, `.github/workflows/` (`ci.yml`, `deploy-pages.yml`, `deploy-cloudflare.yml`, `release.yml`, `venture-pulse.yml`), `.github/FUNDING.yml`, `.github/ISSUE_TEMPLATE/`, `scripts/venture-telemetry.mjs`, `README.md`, `docs/launch-kit/`, commit+push M2+M3+M4. | M2, M3 | PLANNED | — |
| **M5** | ZeroEgress Web Studio, Web Workers & 11-Route Static SEO | `apps/web`: Vite 6 + React 19 + TypeScript + Tailwind v4 studio, Web Workers (`scan.worker.ts`), strict CSP (`connect-src 'self'`), Offline Trust Badge, Dual-Track `oss-demo`/`commercial` UX, License Modal + Invoice Generator, full RedacTrail (`RT-01`..`RT-13`) & PipeGuard (`PG-01`..`PG-13`) workbenches, `scripts/prerender.mjs` emitting all 11 HTTP-200 SEO routes + OG images + JSON-LD + `sitemap.xml` + `robots.txt` + `404.html` + Cloudflare `_headers`. | M2, M3 | PLANNED | — |
| **M6** | Final Milestone — E2E Pass (Tiers 1–4), Tier 5 Hardening & Durability Lock | Phase 1: Wait for `TEST_READY.md`, run sequential Tier 1 → Tier 2 → Tier 3 → Tier 4 E2E gates fixing any bugs until 100% pass. Phase 2: Inverted Tier 5 Adversarial Coverage Hardening (Challenger → Worker → Reviewer + Auditor) until zero remaining gaps. Whole-project Forensic Audit, verify both `oss-demo` & `commercial` builds, update GitHub repo metadata safely (preserving private visibility per CP-1), update `STATE.json`/`LEDGER.md`/`HUMAN_CHECKPOINTS.md`, final commit & push! | M4, M5, `TEST_READY.md` | PLANNED | — |

### Parallel E2E Testing Track (Opaque-Box, Requirement-Driven)

| # | Name | Scope | Dependencies | Status | Sub-Orchestrator Conv ID |
|---|------|-------|-------------|--------|--------------------------|
| **E2E** | Opaque-Box 4-Tier E2E Test Suite (`TEST_INFRA.md`, `e2e/`, `TEST_READY.md`) | Independently derive requirement-driven opaque-box E2E infrastructure & 4-tier test suite (`>= 5` Tier 1 + `>= 5` Tier 2 per feature, `>= 32` Tier 3 pairwise, `>= 16` Tier 4 real-world workloads; static server mounted at `/survival-venture-01/` + Playwright + CLI opaque-box runner) covering all 32 features (`RT-01`..`RT-13`, `PG-01`..`PG-13`, `PL-01`..`PL-06`), publishing `TEST_INFRA.md` and `TEST_READY.md`. | none (runs in parallel with M1–M5 using `PROJECT.md` contracts) | DONE (`TEST_READY.md` published, 372 tests / 71 files, 5/5 PASS) | `5006e6a37b1a3f2195145b55ba775a54` |

---

## Interface Contracts

### 1. Monorepo Package Names & Workspace Commands
- Workspace packages:
  - `@suite/config` → `packages/shared-config`
  - `@suite/license` → `packages/shared-license`
  - `@suite/reporters` → `packages/shared-reporters`
  - `@suite/redactrail-core` → `packages/redactrail-core`
  - `@suite/pipeguard-core` → `packages/pipeguard-core`
  - `@suite/cli` → `packages/cli`
  - `@suite/web` → `apps/web`
- Root `package.json` canonical scripts:
  - `pnpm typecheck` — TypeScript strict check across all workspaces
  - `pnpm test` — Vitest unit & integration test suite across `packages/*`
  - `pnpm build` — Builds all packages + bundled CLI + `apps/web` (with static prerendering using `VITE_BASE_PATH`, default `/survival-venture-01/`)
  - `pnpm build:commercial` — Builds `apps/web` with `VITE_DEPLOY_MODE=commercial VITE_BASE_PATH=/`
  - `pnpm test:e2e` — Runs full E2E suite (`pnpm --dir e2e test`)
  - `pnpm test:e2e:tier1` .. `pnpm test:e2e:tier4` — Runs individual E2E tiers (`pnpm --dir e2e test:tier1` .. `tier4`)

### 2. `@suite/reporters` ↔ Core Engines & CLI
```ts
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ToolId = 'redactrail' | 'pipeguard';

export interface AuditFinding {
  id: string;                 // e.g. "RT-AWS-001" | "PG-GHA-001"
  tool: ToolId;
  severity: Severity;
  category: string;           // e.g. "secret", "pii", "rce", "cost", "privilege", "reliability"
  title: string;
  message: string;
  file: string;
  line: number;               // 1-indexed
  column: number;             // 1-indexed
  endLine?: number;
  endColumn?: number;
  standards: string[];        // e.g. ["OWASP-CICD-4", "SOC2-CC6.1", "NIST-800-53-SC-28"]
  remediation: string;
  fixable?: boolean;
  maskedExcerpt?: string;     // NEVER contains raw unredacted secrets!
}

export interface SarifExportOptions { tool: ToolId; version: string; findings: AuditFinding[]; }
export interface ComplianceReceiptInput {
  tool: ToolId;
  generatedAt: string;
  files: Array<{ name: string; inputSha256: string; outputSha256: string; findingCount: number }>;
  findings: AuditFinding[];
  postureScore?: { score: number; grade: 'A' | 'B' | 'C' | 'D' | 'F' };
  monthlyCostSummary?: { currentUsd: number; optimizedUsd: number; savingsUsd: number };
}
export interface InvoiceInput {
  invoiceNumber: string;
  issueDate: string;
  buyerName: string;
  buyerEmail: string;
  buyerCompany?: string;
  buyerTaxId?: string;
  productName: string;
  tier: 'pro' | 'team';
  seats: number;
  amountUsd: number;
  licenseReference?: string;
}
// Exported pure functions:
// toSarif(opts: SarifExportOptions): string (valid SARIF 2.1.0 JSON)
// toJunitXml(tool: ToolId, findings: AuditFinding[]): string (valid JUnit XML)
// createUnifiedDiff(fileName: string, original: string, updated: string): string
// renderComplianceHtml(input: ComplianceReceiptInput): string (XSS-escaped self-contained HTML/Print-PDF)
// renderInvoiceHtml(input: InvoiceInput): string (XSS-escaped self-contained B2B invoice HTML/Print-PDF)
// escapeHtml(str: string): string
```

### 3. `@suite/license` ↔ Web Studio & CLI
```ts
export type LicenseProduct = 'redactrail' | 'pipeguard' | 'suite';
export type LicenseTier = 'pro' | 'team';
export type LicenseAlgorithm = 'ES256' | 'EdDSA';

export interface LicensePayload {
  v: 1;
  iss: 'survival-venture-01';
  kid: string;                // e.g. "dev-test-p256-v1" | "dev-test-ed25519-v1" | "prod-k1"
  prod: LicenseProduct;
  tier: LicenseTier;
  seats: number;
  sub: string;                // customer label / email hash
  iat: number;                // unix epoch seconds
  exp: number | null;         // null = perpetual one-time license
}

export interface LicenseVerificationResult {
  valid: boolean;
  algorithm?: LicenseAlgorithm;
  payload?: LicensePayload;
  isDemoKey?: boolean;
  error?: 'INVALID_FORMAT' | 'UNKNOWN_KEY_ID' | 'INVALID_SIGNATURE' | 'EXPIRED' | 'PRODUCT_MISMATCH' | 'MALFORMED_PAYLOAD' | 'UNSUPPORTED_CRYPTO';
}

// Key Formats:
// - ECDSA P-256 (default universal): "ZS1.<base64url(canonicalJsonPayload)>.<base64url(64ByteRawSig)>"
// - Ed25519 (modern compact):        "ZS1E.<base64url(canonicalJsonPayload)>.<base64url(64ByteRawSig)>"
// Exported functions (browser WebCrypto + Node 22 compatible):
// verifyLicenseKey(key: string, expectedProduct?: LicenseProduct, options?: { nowUnix?: number; publicKeys?: Record<string, JsonWebKey> }): Promise<LicenseVerificationResult>
// signLicensePayload(payload: LicensePayload, privateJwk: JsonWebKey, algorithm?: LicenseAlgorithm): Promise<string>
// generateKeyPair(algorithm?: LicenseAlgorithm): Promise<{ publicJwk: JsonWebKey; privateJwk: JsonWebKey }>
// DEV_TEST_PUBLIC_KEYS & DEV_TEST_DEMO_LICENSE_KEY (clearly labeled dev-test/demo preview ONLY; never production keys!)
```

### 4. `@suite/config` ↔ Web Studio, CLI & Deployment Tracks
```ts
export type DeployMode = 'oss-demo' | 'commercial';
export interface CommerceConfig {
  mode: DeployMode;
  provider: 'polar' | 'creem' | 'gumroad' | 'unconfigured';
  sponsorsUrl: string;                 // https://github.com/sponsors/nguyenthanhthe
  proRequestIssueUrl: string;          // https://github.com/nguyenthanhthe/survival-venture-01/issues/new?template=pro-license-request.yml
  checkoutUrls: {
    redactrailPro: string;             // empty until CP-3 completed
    redactrailTeam: string;
    pipeguardPro: string;
    pipeguardTeam: string;
    suitePro: string;
    suiteTeam: string;
  };
}
export const SUITE_ROUTES = [
  '/',
  '/redactrail/',
  '/redactrail/har-sanitizer/',
  '/redactrail/ai-prompt-redactor/',
  '/redactrail/log-env-scrubber/',
  '/pipeguard/',
  '/pipeguard/github-actions-audit/',
  '/pipeguard/dockerfile-linter/',
  '/pipeguard/k8s-hardening/',
  '/pricing/',
  '/docs/',
] as const;
```

### 5. CLI Invocation Contract (`packages/cli/dist/cli.mjs`)
- Executable via `node packages/cli/dist/cli.mjs <tool> [subcommand] [options]` (plus wrapper bins `redactrail.mjs`, `pipeguard.mjs`):
  - `redactrail scan <path>` (or `--stdin`):
    - `--format text|json|sarif|junit|html` (default `text`)
    - `--mode mask|tokenize|partial|pseudonym` (default `mask`)
    - `--out <file>` (writes sanitized output)
    - `--report-out <file>` (writes formatted report)
    - `--batch` (Pro: directory or `.zip` archive scan)
    - `--policy <file>` (Pro: `.redactrail.yml`/`.json`)
    - `--fail-on critical|high|medium|low|none` (default `high`)
    - `--license-key <key>` (or env `ZEROEGRESS_LICENSE_KEY`)
  - `redactrail rehydrate --input <file> --vault <file> [--passphrase <pass>]`
  - `pipeguard audit <path>` (or `--stdin`):
    - `--type auto|github-actions|dockerfile|kubernetes|compose` (default `auto`)
    - `--format text|json|sarif|junit|html` (default `text`)
    - `--autofix` (prints or writes patched config with `--out <file>`)
    - `--patch-out <file>` (Pro: unified `.patch` file)
    - `--runs-per-month <n> --avg-seconds <n>` (cost simulator params)
    - `--max-monthly-cost <usd>` (Pro: FinOps budget gate)
    - `--policy <file>` (Pro: `.pipeguard.yml`)
    - `--baseline <file>` (Pro: JSON baseline findings file; only new findings fail)
    - `--fail-on critical|high|medium|low|none` (default `high`)
    - `--license-key <key>` (or env `ZEROEGRESS_LICENSE_KEY`)
- **Deterministic Exit Codes**:
  - `0`: Completed with zero findings above `--fail-on` threshold (and within budget if set).
  - `1`: Findings above `--fail-on` threshold OR monthly cost budget exceeded.
  - `2`: Usage error, missing file, parse error, invalid policy, or Pro feature requested without valid license key.

### 6. Stable Opaque-Box Web UI Contracts (For `apps/web` & Independent `e2e/` Suite)
To keep the E2E Testing Track completely opaque-box yet immune to CSS/markup churn, `apps/web` MUST expose these stable `data-testid` anchors on the 11 routes (mounted under `VITE_BASE_PATH`, default `/survival-venture-01/`):
- **Global Navigation & Trust**:
  - `data-testid="nav-home"`, `data-testid="nav-redactrail"`, `data-testid="nav-pipeguard"`, `data-testid="nav-pricing"`, `data-testid="nav-docs"`
  - `data-testid="zero-egress-badge"` (opens `data-testid="trust-modal"` showing CSP proof & runtime check)
  - `data-testid="license-status-btn"` (opens `data-testid="license-modal"` containing `data-testid="license-key-input"`, `data-testid="license-activate-btn"`, `data-testid="license-demo-btn"`, `data-testid="license-clear-btn"`, `data-testid="license-feedback"`)
- **RedacTrail Workbench (`/redactrail/*`)**:
  - `data-testid="rt-input"` (textarea), `data-testid="rt-file-input"` (hidden/visible `<input type="file" multiple>`), `data-testid="rt-format-select"` (`auto|har|json|jsonl|csv|env|sql|log|text`), `data-testid="rt-mode-select"` (`mask|tokenize|partial|pseudonym`)
  - Sample buttons: `data-testid="rt-sample-har"`, `data-testid="rt-sample-log"`, `data-testid="rt-sample-ai"`, `data-testid="rt-sample-csv"`, `data-testid="rt-sample-env"`
  - Outputs & panels: `data-testid="rt-output"`, `data-testid="rt-findings-list"`, `data-testid="rt-residual-badge"`, `data-testid="rt-diff-view"`, `data-testid="rt-har-table"`, `data-testid="rt-har-filter-errors"`
  - Reversible AI Rehydrate: `data-testid="rt-rehydrate-input"`, `data-testid="rt-rehydrate-btn"`, `data-testid="rt-rehydrate-output"`
  - Pro tools: `data-testid="rt-policy-input"`, `data-testid="rt-policy-apply-btn"`, `data-testid="rt-vault-passphrase"`, `data-testid="rt-vault-export-btn"`, `data-testid="rt-vault-import-input"`, `data-testid="rt-export-receipt-btn"`, `data-testid="rt-export-sarif-btn"`, `data-testid="rt-export-junit-btn"`, `data-testid="rt-export-zip-btn"`, `data-testid="rt-copy-preset-btn"`
- **PipeGuard Workbench (`/pipeguard/*`)**:
  - `data-testid="pg-input"` (textarea), `data-testid="pg-file-input"` (`<input type="file" multiple>`), `data-testid="pg-type-select"` (`auto|github-actions|dockerfile|kubernetes|compose`)
  - Sample buttons: `data-testid="pg-sample-gha"`, `data-testid="pg-sample-dockerfile"`, `data-testid="pg-sample-k8s"`, `data-testid="pg-sample-compose"`
  - Outputs & panels: `data-testid="pg-posture-score"`, `data-testid="pg-posture-grade"`, `data-testid="pg-findings-list"`, `data-testid="pg-filter-severity"`, `data-testid="pg-filter-standard"`
  - Cost simulator: `data-testid="pg-runs-input"`, `data-testid="pg-duration-input"`, `data-testid="pg-monthly-cost"`, `data-testid="pg-rounding-waste"`, `data-testid="pg-savings-estimate"`
  - Auto-fix: `data-testid="pg-autofix-btn"`, `data-testid="pg-autofix-diff"`, `data-testid="pg-autofix-apply-btn"`
  - Pro tools: `data-testid="pg-policy-input"`, `data-testid="pg-policy-apply-btn"`, `data-testid="pg-budget-status"`, `data-testid="pg-export-patch-btn"`, `data-testid="pg-export-zip-btn"`, `data-testid="pg-export-report-btn"`, `data-testid="pg-export-sarif-btn"`, `data-testid="pg-export-junit-btn"`
- **Pricing & Invoice (`/pricing/`)**:
  - `data-testid="pricing-grid"`, `data-testid="invoice-form"`, `data-testid="invoice-buyer-name"`, `data-testid="invoice-buyer-email"`, `data-testid="invoice-generate-btn"`, `data-testid="invoice-preview"`

---

## Code Layout (Exclusive Write Ownership)

```text
/home/antigravity/nguyenthanhthe/survival-venture-01/
├── .agents/
│   ├── environment.json          # Tracked runtime setup (DO NOT DELETE)
│   └── teamwork/                 # Gitignored agent metadata ONLY (NO source/tests/data!)
├── PROJECT.md                    # Owned by Project Orchestrator
├── TEST_INFRA.md                 # Owned by E2E Testing Track
├── TEST_READY.md                 # Owned by E2E Testing Track
├── .gitignore                    # Owned by M1
├── package.json                  # Owned by M1
├── pnpm-workspace.yaml           # Owned by M1
├── tsconfig.base.json            # Owned by M1
├── vitest.config.ts              # Owned by M1
├── LICENSE                       # Owned by M1
├── PRIVACY.md                    # Owned by M1
├── SECURITY.md                   # Owned by M1
├── STATE.json                    # Initialized by M1; updated by M4 & M6
├── LEDGER.md                     # Initialized by M1; appended by M4 & M6
├── HUMAN_CHECKPOINTS.md          # Initialized by M1; updated by M4 & M6
├── packages/
│   ├── shared-config/            # Owned by M1
│   ├── shared-license/           # Owned by M1
│   ├── shared-reporters/         # Owned by M1
│   ├── redactrail-core/          # Owned by M2
│   ├── pipeguard-core/           # Owned by M3
│   └── cli/                      # Owned by M4
├── tools/                        # Owned by M4 (license-keygen.mjs)
├── scripts/                      # Owned by M4 (venture-telemetry.mjs)
├── action.yml                    # Owned by M4
├── .github/                      # Owned by M4 (workflows, FUNDING.yml, ISSUE_TEMPLATE)
├── README.md                     # Owned by M4
├── docs/                         # Owned by M4 (launch-kit, architecture, policies)
├── apps/
│   └── web/                      # Owned by M5 (Vite+React+TS+Tailwind+Workers+prerender+OG+CSP)
└── e2e/                          # Owned by E2E Testing Track (self-contained package.json, server, Tiers 1-4; Tier 5 added in M6 Phase 2)
```
