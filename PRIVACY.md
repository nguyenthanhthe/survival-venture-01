# Privacy Policy — ZeroEgress DevSec Suite (`RedacTrail` & `PipeGuard`)

**Effective Date:** 2026-11-27  
**Repository:** `nguyenthanhthe/survival-venture-01`

## 1. Zero-Egress Client-Side Architecture

ZeroEgress DevSec Suite (**RedacTrail** and **PipeGuard**) is architected so that **100% of user data processing happens locally on your device** — inside your web browser (main thread + Web Workers) or inside your local CLI / CI runner.

- **Zero uploads:** HAR traces, `.env` files, production logs, JSON/CSV/SQL dumps, AI prompts, GitHub Actions workflows, Dockerfiles, Kubernetes manifests, Docker Compose files, reversible vault tables, and generated reports **never leave your device**.
- **Zero backend data processing:** We operate no cloud ingestion API, no log storage database, and no server-side analysis queue.

## 2. Browser-Enforced Content Security Policy (`connect-src 'self'`)

Every page of the ZeroEgress Web Studio enforces a strict Content Security Policy (via HTML `<meta http-equiv="Content-Security-Policy">` and Cloudflare `_headers` on Track B):

```text
default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; form-action 'none'; base-uri 'self';
```

- `connect-src 'self'` structurally blocks third-party `fetch`, `XHR`, WebSocket, and `sendBeacon` egress at the browser engine level.
- Users can verify this in real time via the **Offline Trust Badge** in the application header and via browser DevTools Network inspection.
- Offline Pro/Team license keys (`ZS1.*` ECDSA P-256 and `ZS1E.*` Ed25519) verify cryptographically via browser WebCrypto (`crypto.subtle`) with **zero network calls**.

## 3. Zero Cookies, Zero Trackers, Zero Fingerprinting

- **Cookies:** Zero first-party or third-party HTTP cookies are set by the application.
- **Third-Party Analytics / Ads:** Zero Google Analytics, Meta Pixel, Sentry, Hotjar, or third-party tracking scripts are loaded.
- **Fingerprinting:** Zero canvas, WebGL, audio, or device fingerprinting is performed.
- **Aggregate Metrics Only:** Project maintenance relies exclusively on aggregate, cookieless platform metrics (GitHub Repository Traffic API for repo/release statistics, and optional cookieless Cloudflare Web Analytics on Track B Cloudflare Pages deployments).

## 4. Functional Browser `localStorage` Disclosure

To provide user-requested local functionality without cookies or servers, the web studio stores strictly necessary local preferences in browser `localStorage` (never transmitted over the network):

| Key | Purpose | Contains User Input/Secrets? | How to Clear |
|---|---|---|---|
| `zeroegress:prefs` | Remembers UI preferences (theme, selected redaction mode, filter settings) | **No** | Browser Site Data / DevTools |
| `zeroegress:license` | Stores an activated offline Pro/Team license key string locally across reloads | **No** (signed license payload only) | Click **Clear License** in the License modal or clear browser Site Data |

- **Reversible AI-Prompt Vaults:** Token mappings stay strictly in volatile browser session memory and are discarded on tab close unless you explicitly export an encrypted `.vault.json` (passphrase-protected locally via PBKDF2 + AES-256-GCM) to your own disk.
- **Shareable Preset URLs:** Preset links (`#sample=...&mode=...`) encode only built-in synthetic sample IDs and tool settings — **never** user-supplied text or files.

## 5. External Navigation Links (Sponsors, GitHub Issues & Checkout)

If you explicitly click an outbound link to **GitHub Sponsors**, **GitHub Issues** (Pro License Request), or a **Merchant-of-Record Checkout** (Polar.sh, Creem, or Gumroad on Track B commercial deployments), your browser navigates to that external service, which operates under its own privacy policy. No tool inputs are ever passed in outbound links.

## 6. Contact

For privacy questions or data inquiries, please open an issue at `https://github.com/nguyenthanhthe/survival-venture-01/issues`.
