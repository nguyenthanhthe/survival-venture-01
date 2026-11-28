# ZeroEgress DevSec Suite

**100% client-side, zero-upload developer security, privacy & CI FinOps studio + standalone ESM CLI + reusable GitHub Action.**

ZeroEgress combines two complementary local-first tools inside a single TypeScript/pnpm monorepo:

- **RedacTrail** — Zero-upload PII, 55+ provider secret, HAR 1.2 trace, JSON, CSV, `.env`, SQL, log, and AI-prompt sanitizer with 4 redaction modes, deterministic reversible AI-prompt tokenization/rehydration, AES-256-GCM encrypted vaults, custom `.redactrail.yml` policy rules (ReDoS-guarded), and NIST/SOC 2/GDPR/ISO 27001 compliance receipts + SARIF 2.1.0 & JUnit XML.
- **PipeGuard** — Client-side GitHub Actions, Dockerfile, multi-document Kubernetes YAML, and Docker Compose security auditor (70+ rules across OWASP CI/CD Top 10, CIS Docker Benchmark, NSA/CISA K8s Hardening) + **Nov 2026 GitHub Actions cost & whole-minute rounding simulator**, deterministic `git apply`-compatible auto-fix patches, `.pipeguard.yml` monthly spend budget gates, `--baseline` diffing, and executive reports.

## Zero-Egress Guarantee

Every web route enforces a strict Content-Security-Policy (`connect-src 'self'; script-src 'self'; form-action 'none'; object-src 'none'`). All scanning, parsing, redaction, auto-fix diffing, ZIP batch processing, PBKDF2/AES-256-GCM vault encryption, and WebCrypto ECDSA P-256 / Ed25519 offline license verification execute strictly on your device with zero server uploads or phone-home telemetry.

## Standalone Bundled CLI (`cli.mjs`, `redactrail.mjs`, `pipeguard.mjs`)

Build the standalone zero-dependency Node 22 ESM bundles:

```bash
pnpm install
pnpm build
```

Run directly from any directory:

```bash
# RedacTrail: sanitize a file and emit SARIF 2.1.0
node packages/cli/dist/redactrail.mjs scan sample.env --mode mask --out clean.env --format sarif --report-out redactrail.sarif

# RedacTrail: rehydrate an AI response using a local or AES-256-GCM encrypted vault
node packages/cli/dist/redactrail.mjs rehydrate --input reply.txt --vault session.vault.json --passphrase "your-passphrase"

# PipeGuard: audit a GitHub Actions workflow with 2026 cost simulation and deterministic auto-fix
node packages/cli/dist/pipeguard.mjs audit .github/workflows/ci.yml --runs-per-month 1000 --avg-seconds 65 --autofix --out ci.fixed.yml

# Unified entrypoint
node packages/cli/dist/cli.mjs pipeguard audit Dockerfile --type dockerfile --format json
```

### Deterministic Exit Codes
- `0`: Completed with zero findings above `--fail-on` threshold (and within `--max-monthly-cost` budget).
- `1`: Findings above `--fail-on` threshold or monthly CI spend budget exceeded.
- `2`: Usage error, missing file, parse error, invalid policy/baseline, decryption failure, or Pro feature requested without a valid offline license key.

## Reusable GitHub Action (`action.yml`)

```yaml
- name: Audit workflows with PipeGuard
  uses: nguyenthanhthe/survival-venture-01@v1
  with:
    tool: pipeguard
    path: .github/workflows/ci.yml
    format: sarif
    fail-on: high
    report-out: pipeguard.sarif
```

## Offline Perpetual Licensing

Paid Pro and Team tiers are **one-time perpetual offline licenses** verified via WebCrypto / Node 22 ECDSA P-256 (`ZS1.*`) or Ed25519 (`ZS1E.*`) with zero subscriptions and zero license-server calls:

| Product | Pro (1 Seat, Perpetual) | Team (10 Seats + CI, Perpetual) |
|---|---:|---:|
| **RedacTrail** | \$29 | \$99 |
| **PipeGuard** | \$39 | \$129 |
| **ZeroEgress Suite Bundle** | \$59 (Save \$9) | \$149 (Save \$79) |

## Repository Structure & Quality Gates

- `packages/shared-config`, `packages/shared-license`, `packages/shared-reporters` — Shared zero-egress config, dual-algorithm offline license verification, SARIF 2.1.0, JUnit XML, unified diffs, compliance & B2B invoice HTML renderers.
- `packages/redactrail-core` — Pure-TS RedacTrail engine (`RT-01`..`RT-13`).
- `packages/pipeguard-core` — Pure-TS PipeGuard engine (`PG-01`..`PG-13`).
- `packages/cli` — Zero-dependency esbuild-bundled ESM CLIs (`cli.mjs`, `redactrail.mjs`, `pipeguard.mjs`).
- `apps/web` — Pre-rendered 11-route Vite + React 19 + Tailwind v4 studio (`oss-demo` for GitHub Pages and `commercial` for Cloudflare Pages).
- `e2e` — Self-contained 372-test opaque-box Playwright + CLI verification suite.

See [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md), and [LICENSE](LICENSE) (MIT).
