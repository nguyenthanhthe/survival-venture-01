# Reproducible Local Benchmarks — ZeroEgress DevSec Suite (`v1.2.0`)

Every benchmark below runs **100% locally on a single CPU core** with zero network calls, zero native binary dependencies, and zero server uploads (`Node.js v22.23.5`, Ubuntu 24.04, 2 vCPU VM).

## Reproduce Locally

```bash
pnpm install --frozen-lockfile
pnpm build
node scripts/benchmark.mjs
```

## Measured Single-Core Throughput

| Workload | Rule Coverage | Iterations | Avg Latency |
|---|---|---:|---:|
| **RedacTrail:** AI Prompt reversible tokenize | 102 secret rules (94 providers) + PII + entropy | 50 | **2.04 ms** |
| **RedacTrail:** Production `.env` scrub | 102 secret rules + multiline key coalescing + residual verify | 50 | **3.63 ms** |
| **RedacTrail:** HAR 1.2 scrub + residual verify | Structural HAR parser + headers/cookies/JWT/PII | 20 | **16.38 ms** |
| **RedacTrail:** 5,000-line multi-line log scan | Full-file linear-time scan (runs in Web Worker on web) | 3 | **1,237 ms** |
| **PipeGuard:** Dockerfile CIS audit + deterministic autofix | Multi-stage CIS Docker rules + `git apply` diff | 40 | **2.91 ms** |
| **PipeGuard:** Docker Compose audit + deterministic autofix | Compose exposure, secrets & hardening rules + diff | 40 | **3.71 ms** |
| **PipeGuard:** Multi-doc Kubernetes + RBAC audit + autofix | Multi-doc YAML AST + NSA/CISA + RBAC rules + diff | 40 | **8.17 ms** |
| **PipeGuard:** GitHub Actions RCE audit + Nov 2026 cost + autofix | OWASP CI/CD Top 10 + whole-minute rounding simulator + diff | 40 | **9.17 ms** |

## Verification & Quality Gates

- **Unit test suite:** `47` test files, `390` passing assertions (including `102 × 4 = 408` secret-rule × redaction-mode residual-risk checks and `git apply` fuzzing).
- **Opaque-box E2E verification:** `372` Playwright + CLI tests across 4 tiers enforcing zero third-party network egress (`connect-src 'self'`).
- **Self-dogfooding:** All 5 `.github/workflows/*.yml` score **100/100 (Grade A, 0 findings)** on PipeGuard; all state and documentation files scan **0 high findings** on RedacTrail.
