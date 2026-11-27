import type { CommerceSku } from './commerce.js';

export type PricingProduct = 'redactrail' | 'pipeguard' | 'suite';
export type PaidTier = 'pro' | 'team';

export interface PricingTierSpec {
  sku: CommerceSku;
  product: PricingProduct;
  productName: string;
  tier: PaidTier;
  label: string;
  priceUsd: number;
  billingModel: 'one-time-perpetual';
  seats: number;
  savingsUsd?: number;
  recommended?: boolean;
  summary: string;
  highlights: readonly string[];
}

export interface FreeTierSpec {
  id: 'free';
  productName: string;
  priceUsd: 0;
  billingModel: 'free-forever';
  summary: string;
  highlights: readonly string[];
}

export interface PricingComparisonRow {
  capability: string;
  tool: PricingProduct;
  free: string;
  pro: string;
  team: string;
}

/**
 * Structural mirror of PROJECT.md's InvoiceInput (zero runtime dependency on @suite/reporters).
 */
export interface InvoiceDefaultInput {
  invoiceNumber: string;
  issueDate: string;
  buyerName: string;
  buyerEmail: string;
  buyerCompany?: string;
  buyerTaxId?: string;
  productName: string;
  tier: PaidTier;
  seats: number;
  amountUsd: number;
  licenseReference?: string;
}

export interface InvoiceDefaultOverrides {
  buyerName: string;
  buyerEmail: string;
  buyerCompany?: string;
  buyerTaxId?: string;
  licenseReference?: string;
  invoiceNumber?: string;
  issueDate?: string;
}

export const FREE_TIER_SPEC: Readonly<FreeTierSpec> = Object.freeze({
  id: 'free',
  productName: 'ZeroEgress DevSec Suite Community',
  priceUsd: 0,
  billingModel: 'free-forever',
  summary:
    '100% browser-local single-file PII/secret sanitization, CI/CD security linting, 2026 runner cost simulation, and deterministic auto-fix previews.',
  highlights: Object.freeze([
    'Zero-upload browser & Web Worker execution under strict connect-src self CSP',
    'RedacTrail: HAR/JSON/CSV/.env/SQL/log single-file sanitizer + 55+ secret detectors + reversible AI-prompt vault',
    'PipeGuard: GitHub Actions, Dockerfile, Kubernetes & Compose linting + 2026 runner cost calculator + auto-fix preview',
    'Standalone MIT open-source single-file CLI scans with deterministic exit codes',
  ]),
});

export const PRICING_TIERS: Readonly<Record<CommerceSku, PricingTierSpec>> = Object.freeze({
  redactrailPro: Object.freeze({
    sku: 'redactrailPro',
    product: 'redactrail',
    productName: 'RedacTrail Pro',
    tier: 'pro',
    label: 'Indie / Single Engineer',
    priceUsd: 29,
    billingModel: 'one-time-perpetual',
    seats: 1,
    summary:
      'Offline perpetual Pro license for RedacTrail batch ZIP sanitization, encrypted vaults, custom policy YAML, and compliance receipts.',
    highlights: Object.freeze([
      'Multi-file & ZIP archive batch sanitization in local Web Worker',
      'AES-256-GCM + PBKDF2 (600k iterations) encrypted reversible vault export/restore',
      'Custom .redactrail.yml regex detectors, allowlists & severity overrides',
      'Self-contained NIST/SOC 2/GDPR/ISO 27001 HTML/Print-PDF receipt + SARIF 2.1.0 & JUnit XML',
    ]),
  }),
  redactrailTeam: Object.freeze({
    sku: 'redactrailTeam',
    product: 'redactrail',
    productName: 'RedacTrail Team',
    tier: 'team',
    label: 'Engineering Team (10 Seats)',
    priceUsd: 99,
    billingModel: 'one-time-perpetual',
    seats: 10,
    summary:
      '10-seat offline perpetual Team license for organization-wide RedacTrail CLI/CI leak gates and compliance certificates.',
    highlights: Object.freeze([
      'All RedacTrail Pro capabilities for up to 10 engineers + unlimited CI runners',
      'Shared .redactrail.yml organization policy packs with fail-closed enforcement',
      'Zero-egress offline license verification (ZS1.* ECDSA P-256 / ZS1E.* Ed25519)',
      'Self-serve B2B printable HTML/PDF invoice included',
    ]),
  }),
  pipeguardPro: Object.freeze({
    sku: 'pipeguardPro',
    product: 'pipeguard',
    productName: 'PipeGuard Pro',
    tier: 'pro',
    label: 'Indie / Single Engineer',
    priceUsd: 39,
    billingModel: 'one-time-perpetual',
    seats: 1,
    summary:
      'Offline perpetual Pro license for PipeGuard repo ZIP audits, CI monthly spend budget gates, git-apply patches, and executive reports.',
    highlights: Object.freeze([
      'Multi-file & repository ZIP batch auditing with posture grade dashboard',
      'Custom .pipeguard.yml policy packs, baseline diffing & maxMonthlyCiCostUsd budget gate',
      'Downloadable git apply-compatible .patch & patched manifest ZIP bundles',
      'Executive OWASP/CIS/NSA-CISA HTML/Print-PDF audit report + SARIF 2.1.0 & JUnit XML',
    ]),
  }),
  pipeguardTeam: Object.freeze({
    sku: 'pipeguardTeam',
    product: 'pipeguard',
    productName: 'PipeGuard Team',
    tier: 'team',
    label: 'Engineering Team (10 Seats)',
    priceUsd: 129,
    billingModel: 'one-time-perpetual',
    seats: 10,
    summary:
      '10-seat offline perpetual Team license for standardized DevSecOps & CI FinOps guardrails across repositories.',
    highlights: Object.freeze([
      'All PipeGuard Pro capabilities for up to 10 engineers + unlimited CI workflows',
      'Baseline regression diffing (--baseline) for incremental legacy repo hardening',
      'GitHub Code Scanning SARIF 2.1.0 + JUnit XML + monthly spend cap enforcement',
      'Self-serve B2B printable HTML/PDF invoice included',
    ]),
  }),
  suitePro: Object.freeze({
    sku: 'suitePro',
    product: 'suite',
    productName: 'ZeroEgress Suite Bundle Pro',
    tier: 'pro',
    label: 'Full Suite — Indie (Save $9)',
    priceUsd: 59,
    billingModel: 'one-time-perpetual',
    seats: 1,
    savingsUsd: 9,
    recommended: true,
    summary:
      'One offline perpetual license key unlocking every Pro capability in both RedacTrail and PipeGuard.',
    highlights: Object.freeze([
      'Unlocks both RedacTrail Pro ($29) and PipeGuard Pro ($39) — save $9',
      'Single offline cryptographic suite key works in Web Studio, CLI & GitHub Action',
      'Zero recurring subscription, zero telemetry, works 100% air-gapped',
      'Includes self-serve B2B printable HTML/PDF invoice',
    ]),
  }),
  suiteTeam: Object.freeze({
    sku: 'suiteTeam',
    product: 'suite',
    productName: 'ZeroEgress Suite Bundle Team',
    tier: 'team',
    label: 'Full Suite — Team 10 Seats (Save $79)',
    priceUsd: 149,
    billingModel: 'one-time-perpetual',
    seats: 10,
    savingsUsd: 79,
    summary:
      '10-seat offline perpetual Suite license unlocking RedacTrail Team + PipeGuard Team with maximum savings.',
    highlights: Object.freeze([
      'Unlocks both RedacTrail Team ($99) and PipeGuard Team ($129) — save $79',
      '10 developer seats + unlimited CI/CD GitHub Action & CLI runs',
      'Zero-egress compliance certificates, SARIF 2.1.0, JUnit XML & FinOps budget gates',
      'Self-serve B2B printable HTML/PDF invoice with company & Tax/VAT fields',
    ]),
  }),
});

export const PRICING_TIER_LIST: readonly PricingTierSpec[] = Object.freeze([
  PRICING_TIERS.redactrailPro,
  PRICING_TIERS.redactrailTeam,
  PRICING_TIERS.pipeguardPro,
  PRICING_TIERS.pipeguardTeam,
  PRICING_TIERS.suitePro,
  PRICING_TIERS.suiteTeam,
]);

export const PRICING_COMPARISON_ROWS: readonly PricingComparisonRow[] = Object.freeze([
  Object.freeze({
    capability: 'Single-file PII, Secret, HAR 1.2 & AI-Prompt Sanitization',
    tool: 'redactrail',
    free: 'Included',
    pro: 'Included',
    team: 'Included',
  }),
  Object.freeze({
    capability: 'Multi-file / ZIP Batch Sanitization & Redacted ZIP Export',
    tool: 'redactrail',
    free: 'Single file',
    pro: 'Unlimited local ZIP',
    team: 'Unlimited local ZIP',
  }),
  Object.freeze({
    capability: 'AES-256-GCM Encrypted Reversible Vault & .redactrail.yml Policy',
    tool: 'redactrail',
    free: 'In-memory session',
    pro: 'Included',
    team: 'Org-wide policy packs',
  }),
  Object.freeze({
    capability: 'Compliance Sanitization Certificate (HTML/PDF) + SARIF/JUnit',
    tool: 'redactrail',
    free: 'Diff & residual check',
    pro: 'Included',
    team: 'Included + CI gate',
  }),
  Object.freeze({
    capability: 'Single-file GHA, Dockerfile, K8s & Compose Audit + 2026 Cost Sim',
    tool: 'pipeguard',
    free: 'Included',
    pro: 'Included',
    team: 'Included',
  }),
  Object.freeze({
    capability: 'Multi-file / Repo ZIP Batch Audit & Posture Dashboard',
    tool: 'pipeguard',
    free: 'Single artifact',
    pro: 'Unlimited local ZIP',
    team: 'Unlimited local ZIP',
  }),
  Object.freeze({
    capability: '.pipeguard.yml Budget Gate, Baseline Diffing & .patch Export',
    tool: 'pipeguard',
    free: 'Inline diff preview',
    pro: 'Included',
    team: 'Included + CI gate',
  }),
  Object.freeze({
    capability: 'Executive Security & FinOps HTML/PDF Report + SARIF/JUnit',
    tool: 'pipeguard',
    free: 'On-screen score',
    pro: 'Included',
    team: 'Included',
  }),
  Object.freeze({
    capability: 'Offline Perpetual License Key (ECDSA P-256 / Ed25519) & Seats',
    tool: 'suite',
    free: 'No key needed',
    pro: '1 seat (perpetual)',
    team: '10 seats + CI runners',
  }),
  Object.freeze({
    capability: 'Self-Serve B2B Printable HTML/PDF Invoice Generator',
    tool: 'suite',
    free: 'N/A',
    pro: 'Included',
    team: 'Included',
  }),
]);

export function getPricingTier(sku: CommerceSku): PricingTierSpec {
  return PRICING_TIERS[sku];
}

export function getPricingTiersForProduct(product: PricingProduct): readonly PricingTierSpec[] {
  return PRICING_TIER_LIST.filter((tier) => tier.product === product);
}

/**
 * Generates deterministic InvoiceInput defaults for a selected SKU.
 * Omits blank optional fields so downstream HTML invoice renderers never print empty rows.
 */
export function buildInvoiceDefaults(
  sku: CommerceSku,
  overrides: InvoiceDefaultOverrides,
): InvoiceDefaultInput {
  const tierSpec = PRICING_TIERS[sku];
  const issueDate =
    overrides.issueDate && overrides.issueDate.trim().length > 0
      ? overrides.issueDate.trim()
      : new Date().toISOString().slice(0, 10);
  const compactDate = issueDate.replace(/-/g, '');
  const invoiceNumber =
    overrides.invoiceNumber && overrides.invoiceNumber.trim().length > 0
      ? overrides.invoiceNumber.trim()
      : `ZE-${compactDate}-${sku.toUpperCase()}`;

  const result: InvoiceDefaultInput = {
    invoiceNumber,
    issueDate,
    buyerName: overrides.buyerName.trim(),
    buyerEmail: overrides.buyerEmail.trim(),
    productName: tierSpec.productName,
    tier: tierSpec.tier,
    seats: tierSpec.seats,
    amountUsd: tierSpec.priceUsd,
  };

  const buyerCompany = overrides.buyerCompany?.trim();
  if (buyerCompany) {
    result.buyerCompany = buyerCompany;
  }

  const buyerTaxId = overrides.buyerTaxId?.trim();
  if (buyerTaxId) {
    result.buyerTaxId = buyerTaxId;
  }

  const licenseReference = overrides.licenseReference?.trim();
  if (licenseReference) {
    result.licenseReference = licenseReference;
  }

  return result;
}
