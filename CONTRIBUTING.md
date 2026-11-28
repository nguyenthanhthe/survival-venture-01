# Contributing to ZeroEgress DevSec Suite

Thank you for contributing to **RedacTrail** and **PipeGuard**!

## Core Principles (Non-Negotiable)
1. **100% Zero-Egress Architecture:** Never add external network calls, analytics, CDN scripts, or telemetry. Strict `connect-src 'self'` CSP must remain intact.
2. **ReDoS-Safe Deterministic Detectors:** All new RedacTrail secret detectors and PipeGuard rules must run in bounded linear time (no catastrophic backtracking) and include positive + false-positive-resistant unit tests.
3. **Zero Secrets in Git:** Use synthetic, obviously fake fixtures (split across string chunks if needed to avoid push protection false positives). Never commit real keys, tokens, emails, or PII.

## Local Development Setup

Requires **Node.js 22+** and **pnpm 9+**.

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
pnpm test
```

## Self-Dogfooding Checks Before Opening a PR

```bash
# Audit workflows with PipeGuard (must pass Grade A / 0 high findings)
for wf in .github/workflows/*.yml; do
  node packages/cli/dist/pipeguard.mjs audit "$wf" --fail-on high
done

# Scan docs with RedacTrail (must pass 0 high findings)
node packages/cli/dist/redactrail.mjs scan README.md --fail-on high
```

## High-Value Contribution Areas
- **New RedacTrail secret detectors** (`packages/redactrail-core/src/detectors/secretsCatalog.ts`)
- **New PipeGuard GitHub Actions, Dockerfile, Compose, or Kubernetes rules** (`packages/pipeguard-core/src/rules/`)
- **Auto-fix patch generators & 2026 CI cost model refinements** (`packages/pipeguard-core/src/cost/`)
