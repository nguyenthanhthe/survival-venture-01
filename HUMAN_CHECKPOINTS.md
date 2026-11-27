# Human Checkpoints — External Gates Only (`survival-venture-01`)

> **Autonomous Operating Rule:** Only genuine external gates requiring human account ownership, repository visibility approval, KYC/payout banking, or registry authentication are listed here. **Zero autonomous engineering is stalled** — full M1–M6 product implementation, local 4-Tier + Tier-5 E2E verification, dual-track static builds, bundled ESM CLIs, GitHub Action, CI/CD workflows, and launch kit proceed immediately in parallel.

## Status Summary

| ID | Gate | Priority | Est. Time | Status | Unlocks |
|---|---|---|---|---|---|
| **CP-1** | Make GitHub repo Public & enable GitHub Pages (Actions) | **P0 (Critical)** | ~1 min | `OPEN` | Live Track A OSS Demo (`https://nguyenthanhthe.github.io/survival-venture-01/`), unlimited public Actions mins, public Releases & Action reuse |
| **CP-2** | Connect repo to Cloudflare Pages Free (Track B) | **P1 (High)** | ~1 min | `OPEN` | 100% ToS-compliant `$0/mo` commercial SaaS storefront with unlimited bandwidth |
| **CP-3** | Set up Polar.sh (or Creem/Gumroad) MoR + mint production keys | **P1 (High)** | ~2 min | `OPEN` | Real `$` revenue collection, automated VAT/sales tax compliance, live Pro/Team license pool |
| **CP-4** | Enroll in GitHub Sponsors | **P2 (Optional)** | ~2 min | `OPEN` | `0%`-fee OSS funding rail compliant on GitHub Pages (`.github/FUNDING.yml`) |
| **CP-5** | Configure npm Trusted Publisher (OIDC) / Marketplace Action | **P3 (Optional)** | ~2 min | `OPEN` | Direct `npmjs.com` CLI package publishing (interim distribution works via GitHub Releases) |

---

## CP-1 — Make Repository Public & Enable GitHub Pages (P0 — ~1 min)

- **Status:** `OPEN`
- **Why This Is an External Gate:** `nguyenthanhthe/survival-venture-01` is currently `PRIVATE` on a **GitHub Free** account (verified via `HTTP 403` on `/rulesets` and `HTTP 404` on `/pages`). GitHub Free requires a **public** repository to enable GitHub Pages, public Releases, unlimited public Actions minutes, and reusable Action consumption (`uses: nguyenthanhthe/survival-venture-01@v1`). Changing a private repository to public requires owner governance review.
- **Exact 1-Minute Action:**
  1. Confirm zero private keys or sensitive logs exist in the repository (our repo contains zero production secrets; only labeled `dev-test` test keys).
  2. Open `https://github.com/nguyenthanhthe/survival-venture-01/settings` → **Danger Zone** → **Change repository visibility** → **Change to public**.
  3. Open `https://github.com/nguyenthanhthe/survival-venture-01/settings/pages` → **Build and deployment** → **Source** = **GitHub Actions**.
- **Unblocked Parallel Engineering Proceeding Right Now:** Full 11-route static prerender build under `/survival-venture-01/`, `.github/workflows/deploy-pages.yml`, and local HTTP-200 + strict CSP Playwright E2E verification.

---

## CP-2 — Connect Cloudflare Pages Free for Track B Commercial Hosting (P1 — ~1 min)

- **Status:** `OPEN`
- **Why This Is an External Gate:** GitHub Pages Terms of Service prohibit commercial SaaS/e-commerce storefronts, whereas **Cloudflare Pages Free** explicitly allows commercial SaaS at `$0/mo` (no credit card, unlimited static bandwidth). Connecting Cloudflare requires human account sign-in/OAuth.
- **Exact 1-Minute Action (Choose Option A or Option B):**
  - **Option A (Fastest — Cloudflare Git Integration):** Sign in to `https://dash.cloudflare.com/` → **Workers & Pages** → **Create** → **Pages** → **Connect to Git** → select `nguyenthanhthe/survival-venture-01` with:
    - **Build command:** `pnpm install --frozen-lockfile && pnpm build:commercial`
    - **Build output directory:** `apps/web/dist`
    - **Environment variables:** `NODE_VERSION=22`, `VITE_DEPLOY_MODE=commercial`, `VITE_BASE_PATH=/`
  - **Option B (GitHub Actions Deploy):** Create a Cloudflare API token with `Cloudflare Pages: Edit` permission, then add `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` to `https://github.com/nguyenthanhthe/survival-venture-01/settings/secrets/actions` to activate `.github/workflows/deploy-cloudflare.yml`.
- **Unblocked Parallel Engineering Proceeding Right Now:** `pnpm build:commercial`, Cloudflare strict CSP `_headers`, `.github/workflows/deploy-cloudflare.yml`, and full dual-track `oss-demo` / `commercial` E2E verification.

---

## CP-3 — Merchant-of-Record Checkout & Offline Production License Key Pool (P1 — ~2 min)

- **Status:** `OPEN`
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
