# Security Policy — ZeroEgress DevSec Suite

**Effective Date:** 2026-11-27  
**Scope:** `@suite/config`, `@suite/license`, `@suite/reporters`, `@suite/redactrail-core`, `@suite/pipeguard-core`, `@suite/cli`, `apps/web`, and `action.yml`.

## 1. Reporting a Vulnerability

We take security vulnerabilities seriously — especially bypasses in zero-egress enforcement, XSS in HTML/PDF reports, ReDoS in regex detectors, or cryptographic flaws in offline licensing and vault encryption.

- **Preferred Channel (Once Public):** Report privately via GitHub Security Advisories at `https://github.com/nguyenthanhthe/survival-venture-01/security/advisories/new`.
- **Fallback Channel:** If private advisories are unavailable, open a minimal issue at `https://github.com/nguyenthanhthe/survival-venture-01/issues` titled `[SECURITY] Private disclosure request` **without** posting exploit payloads or real credentials.
- **Disclosure Rules:** Please use synthetic test fixtures only (never submit live production API keys, PII, or third-party credentials) and do not perform unauthorized scanning against third-party hosts.
- **Target Response:** Initial acknowledgement within 48 hours; deterministic fix + regression test prioritized in the next release cycle.

## 2. Cryptographic & Key Management Model

### Offline License Verification (`@suite/license`)
- Supports dual asymmetric signature verification with **zero outbound network requests**:
  - **ECDSA P-256 + SHA-256 (`ZS1.<b64url(payload)>.<b64url(sig)>`)**: Universal browser WebCrypto (`crypto.subtle`) and Node 22 default.
  - **Ed25519 (`ZS1E.<b64url(payload)>.<b64url(sig)>`)**: Compact format supported natively in modern browsers (Chrome 137+, Firefox 129+, Safari 17+) and Node 22.
- Enforces strict version (`v: 1`), issuer (`iss: "survival-venture-01"`), key ID (`kid`), product scope (`redactrail` / `pipeguard` / `suite`), expiration (`exp`), and cryptographic signature checks. Any tampering invalidates the key deterministically.
- **Zero Production Signing Keys in Repository:** Production private JWKs are **never** committed to Git, CI environment variables, or release artifacts. Only clearly labeled `dev-test` keypairs (`kid: "dev-test-p256-v1"`, `kid: "dev-test-ed25519-v1"`) exist in source/tests for automated verification and sandbox demo previews.

### Encrypted Reversible Vault (`RT-12`)
- Pro reversible vault exports encrypt mapping tables locally via WebCrypto `PBKDF2` (**600,000 iterations**, `SHA-256`, random 16-byte salt) + **`AES-256-GCM`** (random 12-byte IV). Wrong passphrases or tampered ciphertexts fail authenticated decryption deterministically.

## 3. Application & Parser Defenses

- **Zero-Egress CSP:** Strict `connect-src 'self'`, `script-src 'self'`, `form-action 'none'`, `base-uri 'self'` blocks data exfiltration even if untrusted text is inspected.
- **XSS Prevention:** All generated HTML/Print-PDF Compliance Sanitization Certificates, Executive Audit Reports, and B2B Invoices strictly escape every dynamic field via `escapeHtml`.
- **Zero Raw Secret Leakage in Reports:** Compliance certificates record SHA-256 input/output digests and finding counts only; SARIF/JUnit/HTML exports use redacted/masked excerpts (`maskedExcerpt`) and never write raw secrets.
- **ReDoS Protection:** Custom user policy regex detectors enforce length limits and reject known catastrophic nested-quantifier patterns before compilation.

## 4. Truthful Static Analysis & Redaction Scope Disclaimer

**Important Engineering Disclaimer:** RedacTrail (format-preserving parsing, checksum-validated PII detection, secret fingerprinting, and entropy heuristics) and PipeGuard (static AST linting, security checks, and 2026 CI cost simulation) substantially reduce accidental secret exposure, CI/CD misconfigurations, and runner spend waste. However, **no static analyzer or automated redactor can guarantee 100% detection of every custom secret format, semantic vulnerability, or runtime attack vector**. Always review sanitized artifacts before external sharing, rotate any secret suspected of exposure, and pair static checks with least-privilege IAM and runtime security controls.
