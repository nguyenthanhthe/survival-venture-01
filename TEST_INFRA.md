# Test Infrastructure & Requirement-Driven Opaque-Box E2E Specification (`TEST_INFRA.md`)

> **Project:** ZeroEgress DevSec Suite (`survival-venture-01`) — **RedacTrail** (`RT-01`..`RT-13`), **PipeGuard** (`PG-01`..`PG-13`), and **Platform / Operations** (`PL-01`..`PL-06`)  
> **Derived Strictly From:** `.agents/teamwork/ORIGINAL_REQUEST.md` and `PROJECT.md` (Interface Contracts #1–#6)  
> **Track Ownership:** Parallel E2E Testing Track (`TEST_INFRA.md`, `e2e/**`, and post-verification `TEST_READY.md`)

---

## 1. Test Philosophy & Strict Opaque-Box Boundary

### 1.1 Opaque-Box Principles
1. **Zero Implementation Source Coupling:**
   - Every test in `e2e/**` is derived strictly from external user requirements (`ORIGINAL_REQUEST.md`) and published interface contracts (`PROJECT.md` Interface Contracts #2–#6).
   - `e2e/**` **MUST NEVER** import, require, or read source code from `packages/*/src/**`, `apps/web/src/**`, or `@suite/*`.
2. **Dual Observable Surfaces Only:**
   - **Browser Surface (HTTP + DOM):** Drives the built static web output (`apps/web/dist/`) served by `e2e/scripts/serve-static.mjs` over `http://127.0.0.1:<port>` mounted at configurable `E2E_BASE_PATH`:
     - **Track A (OSS Demo — GitHub Pages parity, default):** `E2E_DEPLOY_MODE=oss-demo`, `E2E_BASE_PATH=/survival-venture-01/`
     - **Track B (Commercial — Cloudflare Pages parity):** `E2E_DEPLOY_MODE=commercial`, `E2E_BASE_PATH=/`
   - **CLI Surface (Subprocess):** Spawns the bundled ESM CLI artifacts (`node packages/cli/dist/cli.mjs`, `packages/cli/dist/redactrail.mjs`, `packages/cli/dist/pipeguard.mjs`) via `child_process.spawn`, asserting strictly on deterministic exit codes (`0`/`1`/`2`), `stdout`, `stderr`, and filesystem outputs (`--out`, `--report-out`, `--patch-out`).
3. **Mandatory Zero-Egress Enforcement on Every Browser Test:**
   - Every Playwright spec MUST import `{ test, expect }` from `../../helpers/zero-egress` (NEVER directly from `@playwright/test`).
   - Three-layer network interception (`context.route('**/*')`, `context.on('request')`, and WebSocket interception `context.routeWebSocket` + `page.on('websocket')`) allows ONLY `http://127.0.0.1:*`, `http://localhost:*`, `http://[::1]:*`, `data:*`, `blob:*`, and `about:*`.
   - Any external HTTP/HTTPS/WS/WSS request is immediately aborted (`blockedbyclient`) AND recorded as a fatal test failure on teardown.
   - Uncaught `pageerror` exceptions fail every browser test automatically (unless a negative test explicitly opts in via `allowPageErrors`).
   - `serve-static.mjs` deliberately does **NOT** inject a synthetic `Content-Security-Policy` HTTP header so `PL-01` genuinely validates `apps/web`'s own `<meta http-equiv="Content-Security-Policy">` tag (matching GitHub Pages reality).

### 1.2 Anti-Cheating & Non-Vacuous Assertion Standard
Enforced both by peer review/Forensic Audit and automatically via TypeScript AST scanning in `e2e/scripts/verify-harness.mjs`:
- **Hard Bans:**
  - ZERO `test.skip`, `test.fixme`, `test.only`, `test.fail`, `describe.skip`, or conditional early-return skips.
  - ZERO imports from `packages/`, `apps/`, or `@suite/`.
  - ZERO direct value imports of `test` from `'@playwright/test'` in `e2e/tests/**/*.spec.ts`.
  - ZERO arbitrary sleeps (`waitForTimeout`).
  - ZERO uncontracted `data-testid` anchors — every `getByTestId(...)` call MUST belong to the verbatim 76-anchor Contract #6 allowlist.
  - ZERO tautological/vacuous assertions (`expect(true).toBe(true)`, assertion-less tests, or permissive exit-code ranges masking errors).
  - ZERO live/production secrets or production signing keys committed to disk — all synthetic secrets are assembled at runtime via `syn(...)` and omit placeholder words (`EXAMPLE`, `DUMMY`, `FAKE`, `TEST`, `YOUR_`) on positive test tokens so they never collide with `RT-05` placeholder suppression.
- **Required Falsifiable Assertions:**
  - **Format preservation:** `JSON.parse()` on JSON/HAR/JSONL lines, strict RFC-4180 column/quoting parity on CSV, intact comments/keys on `.env`, valid YAML/Dockerfile re-parse post-auto-fix.
  - **Checksum & false-positive precision:** Luhn-valid CCs & ISO 7064 Mod-97 valid IBANs redacted; 1-digit-flipped Luhn/Mod-97 invalid numbers, SSA-invalid SSNs (`000-`, `666-`, `9xx-`, `-00-`, `-0000`), and out-of-range IPv4s (`256.x.x.x`) preserved untouched.
  - **Nov 2026 CI Cost & Rounding Math:** Numeric USD verification at `$0.006` (Linux x64), `$0.005` (Linux ARM64), `$0.010` (Windows), `$0.062` (macOS) with exact `Math.ceil(seconds / 60)` boundary checks (`1s` === `60s` billed 1 min; `61s` jumps to 2 min; `$0.00` waste at `60s` vs positive waste at `61s`).
  - **Auto-Fix & Patches:** Unified diff `---`/`+++`/`@@` headers, strictly lower finding count (`afterCount < beforeCount`), strictly higher numeric `pg-posture-score`, idempotency (`fix(fix(x)) === fix(x)`), and real `git apply --check` / `git apply` validation.
  - **SARIF 2.1.0 & JUnit XML:** Schema validation (`version === '2.1.0'`, `runs[0].tool.driver.name`, 1-indexed `startLine`/`startColumn`, `<testsuite>`/`<testcase>`/`<failure>` entity escaping) plus ZERO raw secret leakage.
  - **XSS Escaping:** Hostile `<script>window.__xss=1</script>` & `<img src=x onerror="window.__xss=2">` payloads verified both escaped in HTML source (`&lt;script&gt;`) and evaluating `window.__xss === undefined` when rendered in Playwright.
  - **Cryptographic Ground Truth:** PBKDF2-SHA256 (600,000 iterations) + AES-256-GCM `.vault.json` export contains zero plaintext, varies across runs (random salt/IV), rejects wrong passphrases & 1-byte tampered ciphertext, and decrypts cleanly cross-runtime (WebCrypto ↔ Node `node:crypto`). Compliance Receipt SHA-256 digests match independent `node:crypto` hashes.
  - **Deterministic CLI Exit Codes:** Exact integer assertions: `0` (clean / within `--fail-on` & budget), `1` (findings above `--fail-on` OR monthly CI cost exceeded), `2` (usage/file/parse/policy/passphrase/missing-license error).

---

## 2. Test Architecture & Self-Contained Harness (`e2e/`)

### 2.1 Self-Contained Isolation & VM Browser Optimization
- `e2e/` maintains its own `e2e/package.json` and `e2e/pnpm-lock.yaml` with **zero edits** to root `package.json` or root `pnpm-lock.yaml`.
- **Exact Pinned DevDependencies (Verified Nov 2026 VM Compatibility):**
  - `@playwright/test`: `"1.65.1"` (exact revision match to pre-installed `/opt/ms-playwright/chromium-1255`)
  - `typescript`: `"5.9.3"` (full JS Compiler API `ts.createProgram`/`ts.createSourceFile` required for scoped typecheck & AST anti-cheat scanning; avoids `typescript@7.x` Go port API removal)
  - `@types/node`: `"22.20.7"` (matches VM Node `v22.23.5`)
- **Mandatory Install Command:**
  ```bash
  PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 pnpm --dir e2e install --ignore-workspace
  ```
- **Browser Resolution (`e2e/playwright.config.ts`):** Uses `process.env.CHROME_EXECUTABLE || '/usr/bin/google-chrome'` (Google Chrome 158 on VM) with automatic fallback to pre-installed `/opt/ms-playwright/chromium-1255` (set `E2E_USE_PLAYWRIGHT_CHROMIUM=1` to force Playwright Chromium). Runs headless with live `Xvfb :99`, `workers: 2` (2-vCPU-friendly), `retries: 0`, `acceptDownloads: true`.

### 2.2 Directory Layout & Module Responsibilities
```text
e2e/
├── package.json                 # Self-contained scripts & pinned devDependencies
├── pnpm-lock.yaml               # Standalone lockfile (--ignore-workspace)
├── tsconfig.json                # Strict ES2022/DOM TS config isolated to e2e/
├── playwright.config.ts         # Browser resolution, dynamic basePath/port, webServer
├── scripts/
│   ├── serve-static.mjs         # Zero-dep Node 22 static HTTP server (/survival-venture-01/ & / parity)
│   ├── typecheck-scoped.mjs     # TS 5.9.3 Compiler API scoped checker for parallel test waves
│   └── verify-harness.mjs       # Dual-mode server smoke + real Chromium zero-egress + helper self-tests + AST anti-cheat + count gate
├── helpers/
│   ├── zero-egress.ts           # Extended Playwright test/expect + 3-layer egress guard + Contract #6 TEST_IDS + UI helpers
│   ├── cli.ts                   # Opaque-box CLI subprocess runner + temp workspace + SARIF/JUnit/JSON validators + demo key waterfall
│   ├── crypto-fixtures.ts       # WebCrypto ECDSA P-256 (ZS1.*) & Ed25519 (ZS1E.*) minter/tamperer + PBKDF2/AES-GCM + SHA-256
│   ├── zip-fixtures.ts          # Zero-dep IEEE 802.3 CRC-32 STORE/DEFLATE ZIP writer, Central-Dir parser, corrupt & zip-slip builders
│   └── data-fixtures.ts         # Verified Luhn/Mod-97/SSN/entropy/HAR/61-secret/CSV/GHA-2026/Dockerfile/K8s/Compose/policy fixtures
└── tests/
    ├── tier1/                   # 32 files (rt-01..13, pg-01..13, pl-01..06) — >= 5 tests/feature (>= 160)
    ├── tier2/                   # 32 files (rt-01..13, pg-01..13, pl-01..06) — >= 5 tests/feature (>= 160)
    ├── tier3/                   # 3 files (pairwise-{redactrail,pipeguard,platform-cross}.spec.ts) — 36 tests (>= 32)
    └── tier4/                   # 4 files (scenario-{incident-response,ai-workflow,devsecops-finops,release-and-commerce}.spec.ts) — 16 tests (>= 16)
```

### 2.3 Verbatim Contract #6 `data-testid` Allowlist (76 Exact Anchors)
- **Global Navigation & Trust (14):** `nav-home`, `nav-redactrail`, `nav-pipeguard`, `nav-pricing`, `nav-docs`, `zero-egress-badge`, `trust-modal`, `license-status-btn`, `license-modal`, `license-key-input`, `license-activate-btn`, `license-demo-btn`, `license-clear-btn`, `license-feedback`
- **RedacTrail Workbench `/redactrail/*` (28):** `rt-input`, `rt-file-input`, `rt-format-select`, `rt-mode-select`, `rt-sample-har`, `rt-sample-log`, `rt-sample-ai`, `rt-sample-csv`, `rt-sample-env`, `rt-output`, `rt-findings-list`, `rt-residual-badge`, `rt-diff-view`, `rt-har-table`, `rt-har-filter-errors`, `rt-rehydrate-input`, `rt-rehydrate-btn`, `rt-rehydrate-output`, `rt-policy-input`, `rt-policy-apply-btn`, `rt-vault-passphrase`, `rt-vault-export-btn`, `rt-vault-import-input`, `rt-export-receipt-btn`, `rt-export-sarif-btn`, `rt-export-junit-btn`, `rt-export-zip-btn`, `rt-copy-preset-btn`
- **PipeGuard Workbench `/pipeguard/*` (28):** `pg-input`, `pg-file-input`, `pg-type-select`, `pg-sample-gha`, `pg-sample-dockerfile`, `pg-sample-k8s`, `pg-sample-compose`, `pg-posture-score`, `pg-posture-grade`, `pg-findings-list`, `pg-filter-severity`, `pg-filter-standard`, `pg-runs-input`, `pg-duration-input`, `pg-monthly-cost`, `pg-rounding-waste`, `pg-savings-estimate`, `pg-autofix-btn`, `pg-autofix-diff`, `pg-autofix-apply-btn`, `pg-policy-input`, `pg-policy-apply-btn`, `pg-budget-status`, `pg-export-patch-btn`, `pg-export-zip-btn`, `pg-export-report-btn`, `pg-export-sarif-btn`, `pg-export-junit-btn`
- **Pricing & Invoice `/pricing/` (6):** `pricing-grid`, `invoice-form`, `invoice-buyer-name`, `invoice-buyer-email`, `invoice-generate-btn`, `invoice-preview`

### 2.4 Opaque-Box Contract Alignment Rules (G1–G9)
1. **G1 (CLI Demo License Acquisition):** `resolveDemoLicenseKey()` uses 3-tier opaque-box precedence without importing `packages/shared-license/src`: (a) `E2E_DEMO_LICENSE_KEY` / `ZEROEGRESS_LICENSE_KEY`, (b) `node tools/license-keygen.mjs demo` (and fallback mint probes), (c) Playwright Contract #6 `license-status-btn` → `license-demo-btn` extraction from `license-key-input` / `localStorage` / `license-feedback`.
2. **G2 (Dual-Track Zero-Skip Parameterization):** Never `test.skip` based on mode. Tests read `E2E_DEPLOY_MODE` (`oss-demo` | `commercial`) and `E2E_BASE_PATH` (`/survival-venture-01/` | `/`) and enforce the active mode's exact contract. M6 executes the full suite against both `pnpm build` (`oss-demo`) and `pnpm build:commercial` (`commercial`).
3. **G3 (Locked Pro Controls):** `assertProActionGated(page, btn)` verifies EITHER `btn.isDisabled()` is `true` OR clicking `btn` triggers zero download and surfaces `license-modal` / Pro-lock feedback.
4. **G4 (Vault Interop):** Export real `.vault.json` from Web Studio (`rt-vault-export-btn`) and reuse it in fresh Playwright contexts (`rt-vault-import-input`) and CLI (`redactrail rehydrate --input <file> --vault <file> [--passphrase <pass>]`), using schema-agnostic corruption (`corruptVaultJson`) for tamper tests.
5. **G5 (Policy Schemas):** Canonical `.redactrail.yml` uses `customRules`, `allowlist`, `severityOverrides`, `failClosed`; canonical `.pipeguard.yml` uses `suppressions` (`ruleId`, `reason`, `expires`), `severityOverrides`, `requirePinnedSha`, `maxMonthlyCiCostUsd`.
6. **G6 (Scoped Semantic Locators):** Per-finding checkboxes/switches, HAR rows, and table cells are queried semantically beneath parent Contract #6 containers (`rt-findings-list`, `rt-har-table`, `pg-findings-list`).
7. **G7 (Tag-Agnostic Text Reading):** `readFieldText(locator)` handles `<textarea>`/`<input>` (`inputValue()`) and `<pre>`/`<code>`/`<div>` (`innerText()`) seamlessly.
8. **G8 (CLI JSON Findings Normalization):** `parseCliFindingsJson(stdout)` parses valid JSON and validates `AuditFinding[]` whether returned at top level or wrapped under `{ findings: [...] }`.
9. **G9 (Preset URLs):** RedacTrail preset tests round-trip URLs copied from `rt-copy-preset-btn`; PipeGuard tests verbatim `#sample=gha-rce-cost`.

---

## 3. Complete 32-Feature Inventory Matrix (Tiers 1 & 2)

Every feature has `>= 5` distinct Tier 1 happy-path equivalence-class tests (`[ID] T1-1`..`T1-5`) and `>= 5` distinct Tier 2 boundary/corner/security/negative tests (`[ID] T2-1`..`T2-5`).

| # | ID | Feature Name | Observable Surfaces (Contracts #4/#5/#6) | Tier 1 (`>= 5`) Focus | Tier 2 (`>= 5`) Focus | Spec Files |
|---|---|---|---|---|---|---|
| 1 | **RT-01** | Multi-Format Auto-Detection & Format-Preserving Parser | Web `rt-input`, `rt-format-select`, `rt-output`, `rt-findings-list`; CLI `redactrail scan` | JSON/JSONL validity, RFC-4180 CSV column parity, `.env` keys/comments, SQL/logs, manual override + CLI `--stdin` | Malformed JSON fallback, empty/missing file (CLI exit 2), 25-level JSON & 5k-line log, CSV `""`/CRLF, UTF-8/emoji 1-indexed offsets | `tier{1,2}/rt-01.spec.ts` |
| 2 | **RT-02** | HAR 1.2 Deep Inspector & Selective Sanitizer | `/redactrail/har-sanitizer/`, `rt-har-table`, `rt-har-filter-errors`, `rt-output`; CLI `redactrail scan` | Table metadata/counts, `4xx`/`5xx` filter toggle, header/cookie/query scrubbing + HAR 1.2 schema, body JWT redaction, CLI HAR `--out` | Malformed HAR fallback, 0-entry/all-2xx filter, XSS in HAR URLs/headers, mixed-case headers & base64 bodies, duplicate/encoded query tokens | `tier{1,2}/rt-02.spec.ts` |
| 3 | **RT-03** | Checksum-Validated PII Detector Engine | Web `rt-input`, `rt-output`, `rt-findings-list`; CLI `redactrail scan --format json` | Email/phone/IPv4/IPv6/MAC, Luhn-valid CCs, Mod-97 IBANs, valid SSN + 1-indexed offsets, CLI exit 1 + clean `--out` | Luhn-invalid CC suppression, Mod-97-invalid IBAN suppression, SSA-invalid SSN rules (`000`/`666`/`9xx`/`00`/`0000`), invalid IPv4 (`256.x`), adjacent single-line spans | `tier{1,2}/rt-03.spec.ts` |
| 4 | **RT-04** | 55+ Provider Secret Fingerprinter + JWT Decoder | Web `rt-input`, `rt-output`, `rt-findings-list`; CLI `redactrail scan --format json` | Cloud/VCS secrets, Payment/AI/SaaS secrets, PEM/OpenSSH & DB URIs, 3-part JWT decode (`alg`/`exp`) + sig redact, 25+ provider CLI sweep w/ zero raw leaks | Malformed pseudo-JWTs, under-length prefixes, public PEM/SSH non-flagged, credential-less DB URI non-flagged, XSS inside JWT claims | `tier{1,2}/rt-04.spec.ts` |
| 5 | **RT-05** | Shannon Entropy + Contextual Key-Name Heuristic Engine | Web `rt-input`, `rt-output`, `rt-findings-list`; CLI `redactrail scan` | High-entropy (`>=4.2`, len `>=20`) + secret key names, 5 assignment syntaxes, placeholder suppression (`EXAMPLE`/`YOUR_KEY_HERE`), git SHA/UUID suppression, CLI exit 1 | Length `<20` vs `>=20` boundary, 0-entropy repeated chars, benign file paths, empty assignments (`PASSWORD=`), mixed-case key names | `tier{1,2}/rt-05.spec.ts` |
| 6 | **RT-06** | 4 Redaction Modes & Per-Finding Toggle Control | Web `rt-mode-select`, `rt-output`, `rt-findings-list`, `rt-residual-badge`; CLI `--mode` | `mask` (`[REDACTED:TYPE]`), `tokenize` (`[TYPE_01]`), `partial` (`****`), `pseudonym` (`sha256:...` Web↔CLI parity), per-finding toggle | Rapid mode cycling preserves `rt-input`, short-value partial safety, CLI invalid `--mode` exit 2, toggle-off updates output/residual, distinct pseudonym hashes | `tier{1,2}/rt-06.spec.ts` |
| 7 | **RT-07** | Reversible AI-Prompt Vault & 1-Click Local Rehydration | `/redactrail/ai-prompt-redactor/`, `rt-rehydrate-{input,btn,output}`, `rt-sample-ai`; CLI `redactrail rehydrate --input <file> --vault <file>` | Deterministic multi-occurrence tokens, local rehydration (0 egress), reordered/repeated code-block tokens, AI subroute workflow, CLI `rehydrate` | Unknown/hallucinated tokens preserved, empty rehydrate preserves vault, `$&`/`$$`/`$1` literal restoration, XSS in LLM reply escaped, CLI missing/malformed vault exit 2 | `tier{1,2}/rt-07.spec.ts` |
| 8 | **RT-08** | Interactive Side-by-Side Diff & Residual-Risk Verifier | Web `rt-diff-view`, `rt-residual-badge`, `rt-findings-list`, `rt-mode-select` | Synchronized diff view, severity badges, `0` enabled residual badge, mode-switch sync, clean input unchanged diff + `0` residual | Toggle-off live diff update, XSS escaped on both diff sides, multi-line PEM surrounding preservation, 10k-char single line, 5 consecutive identical secret lines | `tier{1,2}/rt-08.spec.ts` |
| 9 | **RT-09** | Built-In Synthetic Sample Datasets & Safe Preset URLs | Web `rt-sample-{har,log,ai,csv,env}`, `rt-copy-preset-btn`, `rt-mode-select` | HAR sample + table, Log & Env samples, AI & CSV samples, `rt-copy-preset-btn` round-trip, direct preset URL with `mode=partial` | Custom user input NEVER in URL/clipboard, invalid hash slug fallback, XSS in hash blocked, rapid sample cycling clears stale state, basePath honored | `tier{1,2}/rt-09.spec.ts` |
| 10 | **RT-10** | Multi-File / ZIP Batch Processor & Redacted ZIP Export (Pro) | Web `rt-file-input`, `rt-export-zip-btn`; CLI `--batch --out <zip> --license-key` | 3-file multi-upload, ZIP upload extraction, downloaded `sanitized-bundle.zip` verified via `parseZip`, CLI `--batch` dir, CLI `--batch` ZIP | Pro gate (Web locked / CLI exit 2), corrupt ZIP (CLI exit 2), zip-slip traversal neutralization, empty/clean ZIP (exit 0), mixed binary PNG + text ZIP | `tier{1,2}/rt-10.spec.ts` |
| 11 | **RT-11** | Custom Policy Ruleset Editor (YAML/JSON) & Allowlist Engine (Pro) | Web `rt-policy-input`, `rt-policy-apply-btn`; CLI `--policy <file> --license-key` | Custom YAML regex detector, allowlist (`*@example.com`), severity override, JSON policy parity, CLI `--policy` exit 1 | Pro gate (CLI exit 2), ReDoS guard (`(a+)+$`) rejection `<3s` & CLI exit 2, invalid YAML/regex exit 2, `failClosed` behavior, XSS in rule name escaped | `tier{1,2}/rt-11.spec.ts` |
| 12 | **RT-12** | AES-256-GCM Encrypted Reversible Vault Export & Restore (Pro) | Web `rt-vault-passphrase`, `rt-vault-export-btn`, `rt-vault-import-input`; CLI `redactrail rehydrate --input <file> --vault <file> --passphrase <pass>` | Export `.vault.json` w/ 0 plaintext, fresh-context restore & rehydrate, fresh salt/IV distinctness, CLI `rehydrate` cross-runtime decrypt, 600k PBKDF2 metadata | Wrong passphrase reject (CLI exit 2), tampered ciphertext auth-tag fail (CLI exit 2), empty passphrase & Pro gate, corrupt JSON upload, Unicode passphrase round-trip | `tier{1,2}/rt-12.spec.ts` |
| 13 | **RT-13** | Compliance Sanitization Certificate + SARIF 2.1.0 + JUnit XML + CLI/Action (Pro) | Web `rt-export-{receipt,sarif,junit}-btn`; CLI `--format sarif\|junit\|html --report-out` | HTML certificate (SHA-256 + NIST/SOC2/GDPR/ISO27001), SARIF 2.1.0 schema, JUnit XML structure, CLI 3-format emission, exact `node:crypto` SHA-256 parity | Pro gate on all 3 Web exports, XSS escaping verified in Playwright DOM, XML entity escaping (`&<>"'`), zero raw secrets across all 4 formats, clean 0-finding export | `tier{1,2}/rt-13.spec.ts` |
| 14 | **PG-01** | Multi-Artifact Config Auto-Detector & Exact Line/Col AST Parser | Web `pg-input`, `pg-type-select`, `pg-findings-list`; CLI `pipeguard audit --type` | GHA auto-detect + exact 1-indexed line/col, multi-stage Dockerfile (`\`/`<<EOF`), multi-doc K8s `---` monotonic lines, Compose + manual override, CLI `--stdin` | Malformed YAML (CLI exit 2), empty/comment-only/missing file (exit 2), forced `--type` mismatch resilience, CRLF & UTF-8 BOM line accuracy, invalid `--type` exit 2 | `tier{1,2}/pg-01.spec.ts` |
| 15 | **PG-02** | GitHub Actions Security Engine (20+ OWASP CI/CD Rules) | `/pipeguard/github-actions-audit/`, `pg-input`, `pg-sample-gha`; CLI `pipeguard audit` | `pull_request_target` + head checkout RCE, `${{ }}` script injection, unpinned actions + `permissions: write-all`, `secrets: inherit`/`curl\|bash`/hardcoded `env:`, `>=10` distinct rules + CLI exit 1 | Hardened workflow 0 high/crit (exit 0), safe `env:` indirection not flagged, local `./actions/` exempt, 39-char/non-hex SHA flagged, zero raw secret leak in reports | `tier{1,2}/pg-02.spec.ts` |
| 16 | **PG-03** | GitHub Actions 2026 Cost & Whole-Minute Rounding Simulator | Web `pg-{runs,duration}-input`, `pg-{monthly-cost,rounding-waste,savings-estimate}`; CLI `--runs-per-month --avg-seconds` | Linux x64 `$0.006/min` (`1000×65s` → `$12.00` / `$5.50` waste), macOS/Win/ARM64 rates, matrix multiplier, missing `concurrency`/`timeout-minutes` savings, live input recalculation | Exact `60s` (`$0` waste) vs `61s` (`$5.90` waste) rounding boundary, `0` runs & `1s` zero-NaN, negative/non-numeric CLI exit 2, `self-hosted` `$0.00`, mixed OS matrix | `tier{1,2}/pg-03.spec.ts` |
| 17 | **PG-04** | Dockerfile CIS Security & Layer-Cache Optimizer (20+ Rules) | `/pipeguard/dockerfile-linter/`, `pg-sample-dockerfile`; CLI `--type dockerfile` | Missing `USER`/`:latest`/ENV secrets, `ADD` URL & `apt-get` cache cleanup, `COPY . .` before deps & single-stage, `sudo`/`chmod 777`/`HEALTHCHECK`, `>=10` rules + CLI exit 1 | Hardened multi-stage 0 high/crit (exit 0), final-stage `USER` scope awareness, explicit `USER root`/`USER 0` caught, lowercase instructions + `\`, zero raw ENV secret leak | `tier{1,2}/pg-04.spec.ts` |
| 18 | **PG-05** | Kubernetes Multi-Doc Hardening & RBAC Analyzer (20+ Rules) | `/pipeguard/k8s-hardening/`, `pg-sample-k8s`; CLI `--type kubernetes` | `privileged`/`allowPrivilegeEscalation`/`runAsNonRoot`/`readOnlyRootFilesystem`/`drop ALL`, `hostNetwork`/`hostPID`/`hostPath`, limits/`:latest`/`default` ns, `ClusterRole` `*` & `cluster-admin`, StatefulSet/DaemonSet/CronJob/Ingress | Hardened Deployment 0 high/crit (exit 0), insecure sidecar/`initContainer` caught, empty `---` docs handled cleanly, pod-level `runAsNonRoot` inheritance, least-privilege `Role` not flagged | `tier{1,2}/pg-05.spec.ts` |
| 19 | **PG-06** | Docker Compose Hardening Analyzer (10+ Rules) | Web `pg-sample-compose`, `pg-type-select` (`compose`); CLI `--type compose` | `privileged`/`docker.sock`/`network_mode: host`, `0.0.0.0` DB ports (`5432`/`3306`/`6379`/`27017`), plaintext `environment:` (list & map), `read_only`/`cap_drop`/`:latest`, `>=8` rules + CLI exit 1 | Hardened Compose 0 high/crit (exit 0), `127.0.0.1:5432` not flagged, long-syntax volumes/ports caught, `${POSTGRES_PASSWORD}` interpolation not flagged, zero raw password leak | `tier{1,2}/pg-06.spec.ts` |
| 20 | **PG-07** | Deterministic Auto-Fix Generator & Side-by-Side Unified Diff | Web `pg-autofix-{btn,diff,apply-btn}`, `pg-posture-score`; CLI `--autofix --out` | GHA auto-fix + `---`/`+++` diff + fewer findings, Dockerfile auto-fix, K8s auto-fix, Compose auto-fix, CLI `--autofix --out` re-scan drop | Idempotency (`fix(fix(x)) === fix(x)`), clean config no-op, mixed fixable/non-fixable valid syntax, multi-doc K8s preserves all `---` docs, XSS in YAML escaped in diff | `tier{1,2}/pg-07.spec.ts` |
| 21 | **PG-08** | Posture Score (0–100 Grade) & Standards Filter | Web `pg-posture-{score,grade}`, `pg-filter-{severity,standard}`; CLI `--fail-on` | `0–100` score & `A–F` grade ordering, severity filter + reset, standard filter (OWASP/CIS/NSA), security/cost/reliability categories, post-autofix score increase | Lower clamp `>=0` (`F`), upper clamp `===100` (`A`), empty combined filter recovery, filters do not mutate overall score, CLI `--fail-on` threshold matrix | `tier{1,2}/pg-08.spec.ts` |
| 22 | **PG-09** | Built-In Vulnerable Config Fixtures & Safe Shareable Presets | Web `pg-sample-{gha,dockerfile,k8s,compose}`, `#sample=gha-rce-cost` | GHA sample + positive cost, Dockerfile sample, K8s multi-doc sample, Compose sample, direct `#sample=gha-rce-cost` preset URL | Custom YAML never leaked in URL, unknown `#sample=` fallback, XSS in hash blocked, rapid sample switching clears stale diff/cost, dedicated subroutes active | `tier{1,2}/pg-09.spec.ts` |
| 23 | **PG-10** | Multi-File / Repo ZIP Batch Audit & Posture Dashboard (Pro) | Web `pg-file-input`, `pg-posture-{score,grade}`, `pg-monthly-cost`; CLI `pipeguard audit <dir>` | 4-file multi-upload classification, repo ZIP discovery (0 egress), rolled-up CI monthly spend sum, CLI directory recursion, aggregate grade & top offenders | Pro gate before activation, corrupt ZIP graceful error, non-config files ignored safely, empty ZIP zero-NaN score, zip-slip traversal neutralization | `tier{1,2}/pg-10.spec.ts` |
| 24 | **PG-11** | Custom Org Policy Pack & CI Monthly Spend Budget Gate (Pro) | Web `pg-policy-{input,apply-btn}`, `pg-budget-status`; CLI `--policy --max-monthly-cost` | Future-dated suppression removes finding, severity override + CLI exit 1, `maxMonthlyCiCostUsd` PASS/FAIL status, `requirePinnedSha` enforcement, CLI budget exit 1 even with `--fail-on none` | Pro gate (CLI exit 2), expired suppression (`2020-01-01`) ignored, malformed YAML / negative budget exit 2, exact `$0.00` vs `$0.01` over boundary, XSS in suppression reason escaped | `tier{1,2}/pg-11.spec.ts` |
| 25 | **PG-12** | Downloadable Auto-Fix `.patch` & Fixed Artifact ZIP Bundle (Pro) | Web `pg-export-{patch,zip}-btn`; CLI `--autofix --patch-out` | Unified `.patch` download, real `git apply --check` verification, fixed ZIP re-audit reduction, CLI `--patch-out` + `git apply`, all 4 artifact types | Pro gate (CLI exit 2), clean 0-fixable graceful handling, missing-trailing-newline patch compatibility, unwritable `--patch-out` parent exit 2, safe relative ZIP paths | `tier{1,2}/pg-12.spec.ts` |
| 26 | **PG-13** | Executive Security & FinOps HTML/Print-PDF Report + SARIF 2.1.0 + JUnit XML + CLI/Action (Pro) | Web `pg-export-{report,sarif,junit}-btn`; CLI `--format --baseline` | Executive HTML (grade, frameworks, CI savings, checklist), SARIF 2.1.0 schema, JUnit XML structure, CLI 3-format emission, CLI `--baseline` ratchet (0 unchanged vs 1 regression) | Pro gate (CLI `--baseline` exit 2), XSS escaping verified in Playwright DOM, missing/corrupt `--baseline` exit 2, JUnit XML escaping (`${{ }}`/`&<>`), clean 0-finding Grade A exports | `tier{1,2}/pg-13.spec.ts` |
| 27 | **PL-01** | Zero-Egress CSP & Verifiable Offline Trust Badge | All 11 routes, `zero-egress-badge`, `trust-modal`, `<meta CSP>`, `apps/web/dist/_headers` | `<meta CSP>` `connect-src 'self'` on all 11 routes, trust modal CSP proof, full studio scans with 0 external requests, Cloudflare `_headers` CSP, `context.setOffline(true)` scans | Browser CSP blocks external `fetch()`, no wildcard `connect-src *`/`https:`, zero third-party CDN/analytics scripts in built HTML, trust modal open/close across routes, zero console/CSP errors | `tier{1,2}/pl-01.spec.ts` |
| 28 | **PL-02** | Dual-Algorithm Offline License Verifier & Activation Flow | `license-*` modal controls; CLI `--license-key` & `ZEROEGRESS_LICENSE_KEY` | Demo Pro activation (0 egress), `localStorage` reload + cross-route persistence, `license-clear-btn` revocation, manual valid `ZS1.*` entry, CLI flag & env activation | Malformed keys rejected (CLI exit 2), 1-byte tampered payload/sig rejected (exit 2), forged untrusted P-256 `ZS1.*` & Ed25519 `ZS1E.*` rejected, expired & product-mismatched keys rejected, zero prod private keys in `apps/web/dist` | `tier{1,2}/pl-02.spec.ts` |
| 29 | **PL-03** | Dual-Track ToS-Compliant Commerce & Self-Serve Invoice Generator | `/pricing/`, `pricing-grid`, `invoice-*` controls | `pricing-grid` mode-appropriate CTAs, local B2B invoice generation (0 egress), live buyer edit refresh, `nav-pricing` from 3 routes, zero Lemon Squeezy + exact Sponsors/Pro-Issue URLs | XSS in buyer name/email escaped (`window.__xss === undefined`), empty name/bad email validation, `oss-demo` excludes commercial MoR checkouts, 200-char Unicode/CJK buyer name, zero buyer PII in URL/network | `tier{1,2}/pl-03.spec.ts` |
| 30 | **PL-04** | Build-Time Static Multi-Route Prerendering & SEO Assets | All 11 `SUITE_ROUTES`, `nav-*`, `sitemap.xml`, `robots.txt`, `404.html`, OG image, legal docs | All 11 routes direct HTTP 200 non-empty HTML, 11 unique `<title>` + meta + canonical, valid JSON-LD + HTTP 200 `og:image`, `sitemap.xml` & `robots.txt`, top nav honoring `E2E_BASE_PATH` | Unknown route HTTP 404 + `404.html`, zero 404 assets across 11 routes, hard refresh on deep subroutes HTTP 200, `LICENSE`/`PRIVACY.md`/`SECURITY.md` presence, 375×812 mobile no overflow | `tier{1,2}/pl-04.spec.ts` |
| 31 | **PL-05** | Unified Bundled ESM CLI, Reusable GitHub Action & CI/CD Pipelines | `cli.mjs`, `redactrail.mjs`, `pipeguard.mjs`, `action.yml`, `.github/workflows/*`, `FUNDING.yml`, `ISSUE_TEMPLATE/` | All 3 bins `--help` exit 0, standalone execution from `/tmp` outside monorepo, valid `action.yml`, all 4 CI/CD workflows valid YAML + dual-track config, `FUNDING.yml` & `pro-license-request.yml` | Unknown tool/subcommand/missing target exit 2, missing file exit 2 (concise stderr), self-dogfooding PipeGuard on `.github/workflows/*.yml` (0 crit RCE), unknown/dangling CLI flag exit 2, offline CLI execution | `tier{1,2}/pl-05.spec.ts` |
| 32 | **PL-06** | Autonomous Venture Durability & Self-Evolving Operations | `STATE.json`, `LEDGER.md`, `HUMAN_CHECKPOINTS.md`, `.gitignore`, `.agents/environment.json`, `scripts/venture-telemetry.mjs`, `venture-pulse.yml`, `README.md`, `docs/launch-kit/` | Valid `STATE.json` schema, `LEDGER.md` & `HUMAN_CHECKPOINTS.md` (`CP-1`..`CP-5`), `.gitignore` keeps `environment.json` & ignores `teamwork/`, `venture-telemetry.mjs` syntax & `venture-pulse.yml` schedule, `README.md` & `docs/launch-kit/` | Dogfooding `redactrail scan` on venture state/docs exits 0 (0 leaks), `$0` spend & zero Lemon Squeezy compliance, `git ls-files .agents/teamwork` empty, zero raw tokens in checkpoints, `venture-pulse.yml` PipeGuard clean | `tier{1,2}/pl-06.spec.ts` |

---

## 4. Tier 3 Cross-Feature Pairwise Catalog (`36` Tests: `T3-01`..`T3-36`)

- **`e2e/tests/tier3/pairwise-redactrail.spec.ts` (`12` tests: `T3-01`..`T3-12`):**
  - `[T3-01]` `RT-01 × RT-06`: JSON/CSV/ENV format preservation across all 4 redaction modes
  - `[T3-02]` `RT-02 × RT-06`: HAR 1.2 inspector + `tokenize`/`partial` consistent tokens & `4xx`/`5xx` filter
  - `[T3-03]` `RT-03 × RT-04`: Checksum PII (valid+invalid Luhn/IBAN) + 55+ provider secrets + JWT co-existence
  - `[T3-04]` `RT-04 × RT-05`: Provider fingerprinter + Shannon entropy heuristics + placeholder suppression
  - `[T3-05]` `RT-06 × RT-07`: Per-finding toggle + reversible AI rehydration
  - `[T3-06]` `RT-06 × RT-08`: Mode switching + finding toggles + live diff & residual-risk verifier
  - `[T3-07]` `RT-07 × RT-12`: Reversible AI tokenization + AES-256-GCM vault export & fresh-context restore
  - `[T3-08]` `RT-09 × RT-02`: HAR sample + safe preset URL round-trip (zero secret leakage in URL)
  - `[T3-09]` `RT-10 × RT-11`: Multi-file ZIP batch + custom `.redactrail.yml` regex & allowlist
  - `[T3-10]` `RT-10 × RT-13`: Multi-file ZIP batch + Compliance Receipt, SARIF 2.1.0 & JUnit XML (Web + CLI)
  - `[T3-11]` `RT-11 × RT-08`: Custom policy allowlist/severity override + residual-risk `0` verification
  - `[T3-12]` `RT-12 × RT-13`: Encrypted vault + Compliance Receipt + SARIF zero-leak & CLI rehydrate parity
- **`e2e/tests/tier3/pairwise-pipeguard.spec.ts` (`12` tests: `T3-13`..`T3-24`):**
  - `[T3-13]` `PG-01 × PG-05`: Multi-doc AST line counter + 3-doc K8s & RBAC exact physical line offsets
  - `[T3-14]` `PG-02 × PG-03`: GHA OWASP security + 2026 cost/rounding simulator & category filtering
  - `[T3-15]` `PG-02 × PG-07`: GHA security findings + deterministic auto-fix & posture jump
  - `[T3-16]` `PG-03 × PG-11`: 2026 cost simulator + `maxMonthlyCiCostUsd` PASS/FAIL boundary (Web + CLI)
  - `[T3-17]` `PG-04 × PG-07`: Dockerfile CIS/cache linter + deterministic auto-fix & re-scan reduction
  - `[T3-18]` `PG-05 × PG-07`: Multi-doc K8s hardening + auto-fix preserving sibling `---` manifests
  - `[T3-19]` `PG-06 × PG-07`: Docker Compose hardening + deterministic auto-fix & posture jump
  - `[T3-20]` `PG-07 × PG-08`: Auto-fix + posture score monotonic increase & standards filter sync
  - `[T3-21]` `PG-07 × PG-12`: Auto-fix + downloadable `.patch` + real `git apply` & CLI re-audit parity
  - `[T3-22]` `PG-09 × PG-13`: Built-in GHA/K8s fixtures + Executive HTML, SARIF 2.1.0 & JUnit exports
  - `[T3-23]` `PG-10 × PG-11`: Repo ZIP batch audit + `.pipeguard.yml` suppression & rolled-up CI budget gate
  - `[T3-24]` `PG-10 × PG-13`: Repo batch audit + CLI `--baseline` diffing & regression-only SARIF
- **`e2e/tests/tier3/pairwise-platform-cross.spec.ts` (`12` tests: `T3-25`..`T3-36`):**
  - `[T3-25]` `PL-01 × RT-10`: Offline flight-mode (`setOffline(true)`) + RedacTrail ZIP batch export
  - `[T3-26]` `PL-01 × PG-10`: Offline flight-mode (`setOffline(true)`) + PipeGuard repo ZIP audit & Executive HTML
  - `[T3-27]` `PL-02 × RT-11/12/13`: Full offline license lifecycle (lock → activate → reload → clear) on RedacTrail Pro
  - `[T3-28]` `PL-02 × PG-11/12/13`: Full offline license lifecycle (lock → activate → reload → clear) on PipeGuard Pro
  - `[T3-29]` `PL-02 × PL-05`: Offline license parity between Web Studio & CLI (valid & tampered keys)
  - `[T3-30]` `PL-03 × PL-01`: Dual-track pricing & XSS-tested B2B invoice under strict zero-egress CSP
  - `[T3-31]` `PL-04 × RT-09/PG-09`: All 6 pre-rendered tool SEO subroutes HTTP 200 + live workbench scan
  - `[T3-32]` `RT-04 × PG-02/04/06`: Cross-product secret-in-infra pipeline (RedacTrail scrubs secrets preserving valid YAML for PipeGuard)
  - `[T3-33]` `RT-13 × PG-13`: Cross-product `@suite/reporters` SARIF 2.1.0 & JUnit XML schema consistency
  - `[T3-34]` `PL-05 × RT-13/PG-13`: Unified `cli.mjs` vs wrapper `redactrail.mjs`/`pipeguard.mjs` output parity
  - `[T3-35]` `PL-05 × PL-06`: Unified repository self-dogfooding gate (PipeGuard workflows + RedacTrail state docs)
  - `[T3-36]` `PL-02 × PL-03`: Evaluation → `/pricing/` invoice → demo Pro activation → unlocked RedacTrail & PipeGuard

---

## 5. Tier 4 Real-World Application Scenarios (`16` Full Workloads: `T4-01`..`T4-16`)

1. **`[T4-01]` Production Outage HAR Triage & Vendor Support Handoff** (`scenario-incident-response.spec.ts`): Cold-load `/redactrail/har-sanitizer/` → 6-entry HAR (`200`/`401`/`500`, Bearer JWT, Cookies, X-API-Key, Stripe, Luhn CC) → `4xx`/`5xx` filter → HAR 1.2 validity + `0` residual → Pro Compliance HTML Certificate with SHA-256 digests & zero raw secrets.
2. **`[T4-02]` Multi-Service Incident Bundle (ZIP) Sanitization with Custom Org Policy** (`scenario-incident-response.spec.ts`): Pro + `.redactrail.yml` (`ACME-ACCT-\d{6}` + `*@status.example.com` allowlist) → 4-file ZIP (`.env`, `app.log`, `customers.csv`, `trace.json`) → `sanitized-bundle.zip` verified via `parseZip` + SARIF 2.1.0 + JUnit XML.
3. **`[T4-03]` CI/CD Pre-Commit & PR Secret Leak Gate (CLI End-to-End)** (`scenario-incident-response.spec.ts`): Bundled `redactrail.mjs --batch --policy --format sarif --report-out --out --fail-on high --license-key` exits `1` on dirty repo dir → re-scan of `--out` exits `0` with `0` findings.
4. **`[T4-04]` GDPR / SOC 2 Customer Export Pseudonymization & Digest Audit (Web + CLI Parity)** (`scenario-incident-response.spec.ts`): Dirty RFC-4180 CSV in `--mode pseudonym` across Web & CLI → identical `sha256:` tags, checksum-invalid IDs untouched, exact `node:crypto` SHA-256 receipt parity.
5. **`[T4-05]` Zero-Egress Offline AI Debugging Loop** (`scenario-ai-workflow.spec.ts`): `/redactrail/ai-prompt-redactor/` offline (`setOffline(true)`) → tokenize stack trace/DB URI/emails/IPs/API keys → simulated LLM reply with reordered/repeated code-block tokens + hallucinated `[EMAIL_99]` → exact local rehydration.
6. **`[T4-06]` Encrypted Cross-Team Vault Handoff (Browser Export → Fresh Context + CLI Decrypt)** (`scenario-ai-workflow.spec.ts`): Tokenize secrets with `$&`/`$$1` metacharacters → PBKDF2-600k + AES-256-GCM `.vault.json` with Unicode passphrase → fresh `browser.newContext()` wrong-pass reject + right-pass restore + CLI `redactrail rehydrate` decrypt parity.
7. **`[T4-07]` Human-in-the-Loop Selective Redaction & Safe Preset Sharing** (`scenario-ai-workflow.spec.ts`): Multi-format input → diff review across 4 modes → toggle off 1 finding → `rt-copy-preset-btn` verified zero user input in URL/clipboard.
8. **`[T4-08]` Hostile Attacker Log Sanitization (XSS + Malicious JWT + ReDoS Bait + PII)** (`scenario-ai-workflow.spec.ts`): Combined hostile log → diff view + HTML Certificate + JUnit XML → Playwright DOM verifies `window.__xss === undefined`, zero hang, all real secrets scrubbed.
9. **`[T4-09]` GitHub Actions RCE Remediation + 2026 CI FinOps Cost-Cutting Sprint** (`scenario-devsecops-finops.spec.ts`): `/pipeguard/github-actions-audit/` on RCE + `macos-latest` 3×2 matrix → verify D/F posture & 2026 rounding waste → apply auto-fix → score jump → export `.patch` → real `git apply` + CLI re-audit verification.
10. **`[T4-10]` Full-Stack Container & Kubernetes Hardening Journey** (`scenario-devsecops-finops.spec.ts`): Sequential audit & auto-fix of Dockerfile, 3-doc K8s + RBAC, and Compose across dedicated routes → score gains on all 3 → fixed ZIP + Executive HTML + SARIF + JUnit.
11. **`[T4-11]` Multi-Repo ZIP Audit + Org Policy Pack + FinOps Monthly Budget Gate (Web + CLI)** (`scenario-devsecops-finops.spec.ts`): 4-artifact repo ZIP + `.pipeguard.yml` (valid suppression + expired suppression + severity override + `maxMonthlyCiCostUsd`) → Web FAIL→PASS transition matching CLI exit `1`→`0`.
12. **`[T4-12]` Brownfield DevSecOps Adoption via CLI `--baseline` Ratchet Gate** (`scenario-devsecops-finops.spec.ts`): Legacy baseline JSON → unchanged exit `0` → inject 1 regression → exit `1` (regression-only SARIF/JUnit) → `--autofix --patch-out` + `git apply` → return to exit `0`.
13. **`[T4-13]` Full 11-Route Pre-Rendered SEO, Zero-Egress & Offline Smoke Walk** (`scenario-release-and-commerce.spec.ts`): Cold-load all 11 routes + nav traversal + `trust-modal` + unique titles + JSON-LD + HTTP 200 OG image + `sitemap.xml` + `robots.txt` + `404.html` + 0 broken assets + 0 egress.
14. **`[T4-14]` Dual-Track Commerce, B2B Self-Serve Procurement & Offline Pro Unlock** (`scenario-release-and-commerce.spec.ts`): `/pricing/` ToS checks + XSS-safe B2B invoice → tampered key rejected → Pro activated + persisted across reload → RedacTrail Certificate + PipeGuard Executive Report unlocked.
15. **`[T4-15]` Cross-Product Incident Pipeline (Sanitize Leaked Infra → Audit & Auto-Fix → Certify)** (`scenario-release-and-commerce.spec.ts`): Vulnerable GHA/Compose with leaked AWS/Stripe keys → RedacTrail removes raw secrets preserving valid YAML → PipeGuard audits & auto-fixes → `.patch` & SARIF verified zero raw secrets + improved posture.
16. **`[T4-16]` Autonomous Survival Venture Self-Audit & Release Readiness Gate** (`scenario-release-and-commerce.spec.ts`): Standalone CLI from `/tmp`, `action.yml` & all 5 `.github/workflows/*.yml` PipeGuard dogfooding, RedacTrail self-scan of `STATE.json`/`LEDGER.md`/`HUMAN_CHECKPOINTS.md`/`PRIVACY.md`/`SECURITY.md`, `.gitignore` hygiene, and `_headers` CSP.

---

## 6. Coverage Thresholds & Verification Commands

| Tier | Scope | Minimum Floor | Planned Target | Spec Files | Runner Command |
|---|---|---:|---:|---|---|
| **Tier 1** | Feature Coverage (`RT-01..13`, `PG-01..13`, `PL-01..06`) | `>= 160` (`>= 5`/feature) | **160** (`5` × 32) | `e2e/tests/tier1/{rt,pg,pl}-*.spec.ts` (32) | `pnpm --dir e2e test:tier1` |
| **Tier 2** | Boundary, Corner, Invalid, Security & Error Gates | `>= 160` (`>= 5`/feature) | **160** (`5` × 32) | `e2e/tests/tier2/{rt,pg,pl}-*.spec.ts` (32) | `pnpm --dir e2e test:tier2` |
| **Tier 3** | Cross-Feature Pairwise Interactions (`T3-01..36`) | `>= 32` | **36** (`12` × 3) | `e2e/tests/tier3/pairwise-*.spec.ts` (3) | `pnpm --dir e2e test:tier3` |
| **Tier 4** | Real-World End-to-End Workloads (`T4-01..16`) | `>= 16` | **16** (`4` × 4) | `e2e/tests/tier4/scenario-*.spec.ts` (4) | `pnpm --dir e2e test:tier4` |
| **Total (T1–T4)** | **All 32 Features** | **`>= 368`** | **372** | **71 spec files** | `pnpm --dir e2e test` |
| **Tier 5** | Adversarial Hardening (M6 Phase 2) | Added post-T4 | Added in M6 | `e2e/tests/tier5/*.spec.ts` | `pnpm --dir e2e test tests/tier5` |

### Canonical Verification Commands
```bash
# 1. Self-contained harness install (no browser download, no root workspace bleed)
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 pnpm --dir e2e install --ignore-workspace

# 2. Pre-build harness & anti-cheat verification (works before apps/web/dist exists)
pnpm --dir e2e typecheck
pnpm --dir e2e verify:harness -- --mode infra    # Wave 0 (infra & helpers)
pnpm --dir e2e verify:harness -- --scope rt      # Wave 1A (RedacTrail T1+T2)
pnpm --dir e2e verify:harness -- --scope pg      # Wave 1B (PipeGuard T1+T2)
pnpm --dir e2e verify:harness -- --scope pl      # Wave 2A (Platform T1+T2)
pnpm --dir e2e verify:harness -- --scope t34     # Wave 2B (Tiers 3 & 4)
pnpm --dir e2e verify:harness                    # Wave 3 & M6 (Full >= 368 suite)

# 3. Full sequential execution against built Track A (OSS Demo) & Track B (Commercial)
pnpm build
pnpm --dir e2e test:tier1
pnpm --dir e2e test:tier2
pnpm --dir e2e test:tier3
pnpm --dir e2e test:tier4

pnpm build:commercial
E2E_DEPLOY_MODE=commercial E2E_BASE_PATH=/ E2E_PORT=4174 pnpm --dir e2e test
```
