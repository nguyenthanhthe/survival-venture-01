# Show HN Draft: ZeroEgress DevSec Suite — 100% Browser-Local PII/HAR/MCP Sanitizer & CI/CD Security + 2026 Cost Auditor

**Title:** Show HN: ZeroEgress – Browser-local HAR/MCP/AI-prompt PII redactor & GitHub Actions security/cost auditor

**Body:**

Hi HN,

I built **ZeroEgress DevSec Suite**, an MIT-licensed, 100% client-side developer security & CI FinOps toolkit enforced by `Content-Security-Policy: connect-src 'self'` so zero inputs ever leave your browser or CI runner.

It bundles two utilities that share a single pure-TypeScript monorepo, standalone zero-dependency Node 22 ESM CLIs, a self-bootstrapping GitHub Action (`nguyenthanhthe/survival-venture-01@v1`), and native `pre-commit` hooks:

1. **RedacTrail (PII, Secret, HAR 1.2, MCP Config & AI-Prompt Sanitizer)**
   - Format-preserving parsers for HAR 1.2, JSON (`mcp.json` / `claude_desktop_config.json`), JSONL, RFC-4180 CSV, `.env`, SQL, and logs.
   - Checksum-validated PII (Luhn cards, Mod-97 IBANs, SSA-validated SSNs), **112 secret rules across 104+ providers** (including Brave Search, Firecrawl, E2B, Browserbase, xAI, LangSmith, Tavily, Pinecone, AWS, GitHub, Stripe, OpenAI, Anthropic), JWT safe-header decoding, and Shannon entropy heuristics.
   - Active zero-upload replacement for archived HAR sanitizers (scrubs headers, cookies, query tokens, POST/response bodies, and exports 1-click sanitized cURL commands via Web UI or `node redactrail.mjs scan capture.har --format curl --errors-only`).
   - Reversible AI-prompt workflow: swap entities into deterministic tokens like `[EMAIL_01]` before pasting into an LLM (`2.04 ms` local latency), then rehydrate the AI response 100% locally (with optional PBKDF2-600k + AES-256-GCM encrypted `.vault.json` export).

2. **PipeGuard (CI/CD, Dockerfile, Kubernetes & Compose Auditor + Nov 2026 FinOps Simulator)**
   - Exact 1-indexed line/column AST linting across GitHub Actions (`28+` rules including script injection RCE, unpinned SHAs, deprecated Node 16/20 tags, missing caches, and `PG-GHA-028` unpinned `npx -y`/`uvx`/`pipx` supply-chain execution), multi-stage Dockerfiles (CIS), multi-document Kubernetes/RBAC YAML (NSA/CISA), and Docker Compose.
   - Verified Nov 2026 GitHub Actions runner cost calculator modeling matrix expansion and whole-minute rounding waste (`$0.006` Linux x64, `$0.005` ARM64, `$0.002` `ubuntu-slim`, `$0.010` Windows, `$0.052` GPU, `$0.062` macOS).
   - Deterministic auto-fix engine generating `git apply`-compatible unified `.patch` diffs, Markdown Job Summaries, SARIF 2.1.0, and JUnit XML.

You can verify the zero-egress guarantee directly by switching DevTools to Offline mode — every scanner, diff viewer, and WebCrypto ECDSA P-256/Ed25519 offline license check keeps working locally.

- **Live OSS Demo (Zero Upload):** https://nguyenthanhthe.github.io/survival-venture-01/
- **Commercial Storefront (One-Time Perpetual Pro/Team Keys):** https://zeroegress-devsec-suite.pages.dev/pricing/

Happy to answer questions on the format-preserving parsers, ReDoS NFA guard, HAR-to-cURL sanitizer, or offline licensing design!
