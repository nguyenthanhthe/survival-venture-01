# Sanitizing HAR 1.2 Traces & Production Logs for LLM Debugging (Zero Cloud Upload)

Sharing a browser HAR capture or production JSON log with a vendor support engineer or an AI coding assistant is one of the fastest ways to leak live `Authorization` headers, `Cookie` sessions, JWTs, signed S3 URLs, database URIs, and customer PII.

Online "HAR cleaners" typically upload your capture to a third-party server — trading one leak vector for another. **RedacTrail** solves this strictly inside your browser (enforced by `connect-src 'self'`) or locally via a single-file Node 22 ESM CLI.

- **Try in browser (zero uploads):** [zeroegress-devsec-suite.pages.dev/redactrail/har-sanitizer/](https://zeroegress-devsec-suite.pages.dev/redactrail/har-sanitizer/)
- **Reversible AI Prompt Vault:** [zeroegress-devsec-suite.pages.dev/redactrail/ai-prompt-redactor/](https://zeroegress-devsec-suite.pages.dev/redactrail/ai-prompt-redactor/)

---

## Step 1: Scrub a HAR 1.2 Capture While Preserving Valid Schema

RedacTrail parses HAR 1.2 structurally so your sanitized file still opens cleanly in Chrome DevTools, Charles, or vendor ticket portals:

```bash
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/redactrail.mjs

# Mask Authorization headers, Set-Cookie/Cookie values, JWTs, query tokens & response PII
node redactrail.mjs scan browser-capture.har --mode mask --out browser-capture.clean.har
```

What gets scrubbed automatically:
1. Sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Proxy-Authorization`, `X-Auth-Token`).
2. Query string secrets (`?api_key=...`, `?access_token=...`, `?sig=...`).
3. **102 secret rules across 94+ providers** (AWS, GCP, Stripe, GitHub, OpenAI, Anthropic, Slack, Supabase, Neon, Tavily, LangSmith, Pinecone, DeepSeek, Mistral, Cloudflare, etc.) and high-entropy credential values.
4. Checksum-validated PII (Luhn credit cards, Mod-97 IBANs, emails, SSNs, phones, IPv4/IPv6).
5. JWT tokens (replaced while optionally surfacing safe non-secret metadata like `alg` and `exp`).

In the Web Studio, enable **Filter 4xx / 5xx Errors Only** to isolate failing API calls, then click **Copy Sanitized cURL** or **Copy AI Prompt** in one click.

### Why RedacTrail vs. Chrome Sanitized Export & Archived `har-sanitizer` (2026)

| Capability | Chrome DevTools Sanitized HAR | Google `har-sanitizer` (Archived Apr 2026) | **RedacTrail (ZeroEgress)** |
| --- | :---: | :---: | :---: |
| Strips `Authorization` & `Cookie` headers | Yes | Yes | **Yes** |
| Scrubs query-string tokens, POST bodies & response PII | No | Partial | **Yes (102 secret rules + PII)** |
| Works on `.env`, JSON, CSV, SQL & production logs | No | No | **Yes (9 auto-detected formats)** |
| Reversible AI-prompt tokenization + AES-256-GCM vault | No | No | **Yes** |
| 1-click Sanitized cURL + Standalone CLI + `pre-commit` | No | No | **Yes (MIT OSS)** |

---

## Step 2: Reversible AI-Prompt Tokenization & Local Rehydration

When debugging an incident with an LLM, replacing every secret with `[REDACTED]` destroys referential identity (the model cannot tell if two stack frames share the same account or token).

Use **Tokenize Mode** (`--mode tokenize`) to replace sensitive values with deterministic placeholders like `[EMAIL_01]`, `[JWT_01]`, and `[IPV4_01]` while keeping the reverse lookup map strictly on your machine:

```bash
# 1. Tokenize the prompt/log and save an AES-256-GCM encrypted vault (PBKDF2 600,000 iterations)
node redactrail.mjs scan incident-trace.log \
  --mode tokenize \
  --out prompt-safe.log \
  --vault incident.vault.json \
  --passphrase "$VAULT_PASSPHRASE"

# 2. Paste prompt-safe.log into your LLM of choice (zero real secrets sent)

# 3. Restore real identifiers locally inside the LLM's remediation reply
node redactrail.mjs rehydrate \
  --input llm-reply.md \
  --vault incident.vault.json \
  --passphrase "$VAULT_PASSPHRASE" \
  --out llm-reply-restored.md
```

---

## Step 3: Enforce Zero-Leak Gates in CI & Generate Compliance Proof (Pro / Team)

Need to sanitize multi-file ZIP support bundles, enforce custom `.redactrail.yml` rules (with ReDoS safety checks), or attach a zero-secret NIST 800-53 / SOC 2 / GDPR / ISO 27001 sanitization certificate to customer support tickets?

- Generate a printable HTML/PDF compliance receipt or SARIF 2.1.0 report offline with a one-time perpetual **RedacTrail Pro (`$29`)** or **Team (`$99`, 10 seats + CI)** key at [zeroegress-devsec-suite.pages.dev/pricing/](https://zeroegress-devsec-suite.pages.dev/pricing/).
