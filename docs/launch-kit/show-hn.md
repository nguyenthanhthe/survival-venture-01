# Show HN Draft: ZeroEgress DevSec Suite — 100% Browser-Local PII/HAR Sanitizer & CI/CD Security + Cost Auditor

**Title:** Show HN: ZeroEgress – Browser-local HAR/AI-prompt PII redactor & GitHub Actions security/cost auditor

**Body:**

Hi HN,

I built **ZeroEgress DevSec Suite**, an open-source, 100% client-side toolkit enforced by `Content-Security-Policy: connect-src 'self'` so zero inputs ever leave your browser or CI runner.

It bundles two utilities that share a single pure-TypeScript monorepo and standalone zero-dependency Node 22 ESM CLI:

1. **RedacTrail (PII, Secret, HAR 1.2 & AI-Prompt Sanitizer)**
   - Format-preserving parsers for HAR 1.2, JSON, JSONL, RFC-4180 CSV, `.env`, SQL, and logs.
   - Checksum-validated PII (Luhn cards, Mod-97 IBANs, SSA-validated SSNs), 55+ provider secret patterns, JWT safe-header decoding, and Shannon entropy heuristics.
   - Reversible AI-prompt workflow: swap entities into deterministic tokens like `[EMAIL_01]` before pasting into an LLM, then rehydrate the AI response 100% locally (with optional PBKDF2-600k + AES-256-GCM encrypted `.vault.json` export).

2. **PipeGuard (CI/CD, Dockerfile, Kubernetes & Compose Auditor + 2026 FinOps Simulator)**
   - Exact 1-indexed line/column AST linting across GitHub Actions, multi-stage Dockerfiles, multi-document Kubernetes YAML, and Docker Compose (OWASP CI/CD Top 10, CIS Docker, NSA/CISA K8s).
   - Nov 2026 GitHub Actions runner cost calculator modeling matrix expansion and whole-minute rounding waste (`$0.006` Linux x64, `$0.005` ARM64, `$0.010` Windows, `$0.062` macOS).
   - Deterministic auto-fix engine generating `git apply`-compatible unified `.patch` diffs, SARIF 2.1.0, and JUnit XML.

You can test the zero-egress guarantee directly by switching DevTools to Offline mode — every scanner, diff viewer, and WebCrypto ECDSA P-256/Ed25519 offline license check keeps working.

Happy to answer questions on the format-preserving parsers, ReDoS NFA guard, or offline licensing design!
