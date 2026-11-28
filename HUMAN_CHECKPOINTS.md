# Human Checkpoints — External Gates Only (`survival-venture-01`)

> **Autonomous Operating Rule:** Only genuine external gates requiring human account ownership, repository visibility approval, KYC/payout banking, or registry authentication are listed here. **Zero autonomous engineering is stalled** — full M1–M6 product implementation, local 4-Tier + Tier-5 E2E verification, dual-track static builds, bundled ESM CLIs, GitHub Action, CI/CD workflows, and launch kit proceed immediately in parallel.

## Status Summary

| ID | Gate | Priority | Est. Time | Status | Unlocks |
|---|---|---|---|---|---|
| **CP-1** | Make GitHub repo Public & enable GitHub Pages (Actions) | **P0 (Critical)** | ~1 min | `COMPLETED` | Live Track A OSS Demo (`https://nguyenthanhthe.github.io/survival-venture-01/` — 11/11 routes HTTP 200), unlimited public Actions mins, public `v1.0.0` Releases & Action reuse |
| **CP-2** | Connect repo to Cloudflare Pages Free (Track B) | **P1 (High)** | ~1 min | `COMPLETED` | Live Track B commercial storefront (`https://zeroegress-devsec-suite.pages.dev/` — 14/14 routes & assets HTTP 200 with strict HTTP CSP header); `CLOUDFLARE_ACCOUNT_ID` secret set (optional `CLOUDFLARE_API_TOKEN` for CI auto-redeploy) |
| **CP-3** | Set up Polar.sh (or Creem/Gumroad) MoR + mint production keys | **P1 (High)** | ~2 min | `COMPLETED` | 6 live Gumroad MoR SKUs (`toanhinh.gumroad.com/l/*`) with instant offline `prod-k1` key delivery wired into Track B commercial storefront (`https://zeroegress-devsec-suite.pages.dev/pricing/`) |
| **CP-4** | Enroll in GitHub Sponsors | **P2 (Optional)** | ~2 min | `OPEN` | `0%`-fee OSS funding rail compliant on GitHub Pages (`.github/FUNDING.yml`) |
| **CP-5** | Configure npm Trusted Publisher (OIDC) / Marketplace Action | **P3 (Optional)** | ~2 min | `OPEN` | Direct `npmjs.com` CLI package publishing (interim distribution live via GitHub Releases `v1.0.0`) |

---

## CP-1 — Make Repository Public & Enable GitHub Pages (P0 — Completed)

- **Status:** `COMPLETED` (`2026-11-28T10:03:22Z`, executed via `gh` CLI upon explicit owner authorization).
- **Verified Outcomes:**
  1. Repository `nguyenthanhthe/survival-venture-01` switched to `PUBLIC` with homepage, description, and discovery topics configured.
  2. GitHub Pages enabled with `build_type: workflow` and `https_enforced: true`.
  3. `Deploy OSS Demo to GitHub Pages` and `CI Verify & Self-Dogfood` both succeeded; all 11 pre-rendered routes + `sitemap.xml`, `robots.txt`, and `og/suite.svg` verified **HTTP 200** at `https://nguyenthanhthe.github.io/survival-venture-01/`.
  4. Track C `v1.0.0` / `v1` release & reusable GitHub Action (`uses: nguyenthanhthe/survival-venture-01@v1`) unlocked.

---

## CP-2 — Connect Cloudflare Pages Free for Track B Commercial Hosting (P1 — Completed)

- **Status:** `COMPLETED` (`2026-11-28T10:42:00Z`, created project & published Track B production bundle via Cloudflare Pages).
- **Verified Outcomes:**
  1. Cloudflare Pages project `zeroegress-devsec-suite` created with `VITE_DEPLOY_MODE=commercial`, `VITE_BASE_PATH=/`, `NODE_VERSION=22`, and strict `_headers` HTTP CSP (`frame-ancestors 'none'`).
  2. Live Track B commercial site verified **HTTP 200** across all 11 pre-rendered routes + `sitemap.xml`, `robots.txt`, and `og/suite.svg` at `https://zeroegress-devsec-suite.pages.dev/` (14/14 passed).
  3. `CLOUDFLARE_ACCOUNT_ID` configured in GitHub Actions repository secrets.
- **Optional CI Auto-Redeploy Enhancement:** Add a scoped `CLOUDFLARE_API_TOKEN` (`Cloudflare Pages: Edit`) secret in repository Actions secrets (or connect GitHub in Cloudflare Pages dashboard) so `.github/workflows/deploy-cloudflare.yml` redeploys automatically on every push to `main`.

---

## CP-3 — Merchant-of-Record Checkout & Offline Production License Key Pool (P1 — Completed)

- **Status:** `COMPLETED` (`2026-11-28T11:43:00Z`, all 6 Gumroad MoR products published live with instant `prod-k1` ECDSA P-256 offline license key delivery and wired strictly into Track B commercial builds).
- **Live Gumroad Checkout SKUs (`provider: 'gumroad'`, Track B Commercial Only):**
  - `RedacTrail Pro` (`$29`): `https://toanhinh.gumroad.com/l/redactrail-pro`
  - `RedacTrail Team (10 seats)` (`$99`): `https://toanhinh.gumroad.com/l/redactrail-team`
  - `PipeGuard Pro` (`$39`): `https://toanhinh.gumroad.com/l/pipeguard-pro`
  - `PipeGuard Team (10 seats)` (`$129`): `https://toanhinh.gumroad.com/l/pipeguard-team`
  - `ZeroEgress Suite Bundle Pro` (`$59`): `https://toanhinh.gumroad.com/l/zeroegress-suite-pro`
  - `ZeroEgress Suite Bundle Team (10 seats)` (`$149`): `https://toanhinh.gumroad.com/l/zeroegress-suite-team`
- **Why This Is an External Gate:** Lawful payment collection and global VAT/sales-tax compliance require human identity/KYC + bank/Stripe Connect verification. Production signing private keys must also be generated and stored strictly offline outside this repository.
- **Warning (Verified Nov 2026):** **Do NOT use Lemon Squeezy** — it closed new store sign-ups on **November 16, 2026** and shuts down **March 31, 2027**. Use **Polar.sh** (`$0/mo`, `5% + $0.50`, MoR, GitHub-native) or **Creem** (`$0/mo`, `3.9% + $0.40`, MoR) or **Gumroad** fallback.
- **Exact 2-Minute Action:**
  1. Sign in to `https://polar.sh/` (via GitHub OAuth + Stripe Connect payout KYC) or `https://www.creem.io/`.
  2. On your local machine (NOT inside this repo), generate a production keypair:
     `node tools/license-keygen.mjs init --alg ES256 --kid prod-k1`
     Keep the private JWK strictly offline; copy ONLY the **public JWK** into `PROD_PUBLIC_KEYS` in `packages/shared-license/src/publicKeys.ts`.
  3. Mint offline license key pools (`node tools/license-keygen.mjs mint --prod redactrail --tier pro --count 100`, etc.) and attach them to 6 SKUs:
     - `RedacTrail Pro` (`$29` one-time), `RedacTrail Team (10 seats)` (`$99` one-time)
     - `PipeGuard Pro` (`$39` one-time), `PipeGuard Team (10 seats)` (`$129` one-time)
     - `ZeroEgress Suite Pro` (`$59` one-time), `ZeroEgress Suite Team (10 seats)` (`$149` one-time)
  4. Paste the hosted Checkout Link URLs into `packages/shared-config/src/commerce.ts` (and set `provider: 'polar'`), then commit & push.
- **Unblocked Parallel Engineering Proceeding Right Now:** Full `@suite/license` ECDSA P-256 + Ed25519 verifier, `tools/license-keygen.mjs`, zero-stall GitHub Issue Pro Request fallback (`.github/ISSUE_TEMPLATE/pro-license-request.yml`), interactive demo preview key, and printable B2B invoice generator.

---

## CP-4 — GitHub Sponsors Enrollment (P2 Optional — ~2 min)

- **Status:** `OPEN`
- **Why This Is an External Gate:** `gh api graphql` confirmed `hasSponsorsListing: false` for `nguyenthanhthe`. Enrolling requires GitHub 2FA, Stripe Connect / bank details, tax form, and GitHub review.
- **Exact 2-Minute Action:** Visit `https://github.com/sponsors/accounts`, complete payout/tax onboarding for `nguyenthanhthe`, and publish your Sponsors profile. Pre-wired `.github/FUNDING.yml` and Track A (`oss-demo`) Sponsors CTAs activate automatically at `0%` personal sponsorship fee.
- **Unblocked Parallel Engineering Proceeding Right Now:** `.github/FUNDING.yml` and Track A Sponsors UI links (`https://github.com/sponsors/nguyenthanhthe`) are pre-configured cleanly.

---

## CP-5 — npm Trusted Publisher (OIDC) & Optional Marketplace Listing (P3 Optional — ~2 min)

- **Status:** `OPEN`
- **Why This Is an External Gate:** Publishing packages to `npmjs.com` requires npm account ownership (and GitHub Marketplace Action listing requires a one-time human click to accept the GitHub Marketplace Developer Agreement).
- **Exact 2-Minute Action:** Sign in to `https://www.npmjs.com/`, configure an OIDC Trusted Publisher bound to `nguyenthanhthe/survival-venture-01` workflow `.github/workflows/release.yml` (no long-lived npm tokens needed). Optionally publish `action.yml` to GitHub Marketplace after CP-1 makes the repo public.
- **Unblocked Parallel Engineering Proceeding Right Now:** Zero-checkpoint CLI distribution via standalone zero-dependency bundled ESM files (`redactrail.mjs`, `pipeguard.mjs`, `SHA256SUMS.txt`) attached to GitHub Releases, plus direct Action consumption (`uses: nguyenthanhthe/survival-venture-01@v1`) once CP-1 completes.
