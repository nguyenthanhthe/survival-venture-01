import { DEFAULT_PRO_REQUEST_ISSUE_URL, DEFAULT_SPONSORS_URL } from './constants.js';

export type DeployMode = 'oss-demo' | 'commercial';
export type CommerceProvider = 'polar' | 'creem' | 'gumroad' | 'unconfigured';

export type CommerceSku =
  | 'redactrailPro'
  | 'redactrailTeam'
  | 'pipeguardPro'
  | 'pipeguardTeam'
  | 'suitePro'
  | 'suiteTeam';

export interface CheckoutUrls {
  redactrailPro: string;
  redactrailTeam: string;
  pipeguardPro: string;
  pipeguardTeam: string;
  suitePro: string;
  suiteTeam: string;
}

export interface CommerceConfig {
  mode: DeployMode;
  provider: CommerceProvider;
  sponsorsUrl: string;
  proRequestIssueUrl: string;
  checkoutUrls: CheckoutUrls;
}

export interface CommerceConfigOverrides {
  mode?: string;
  provider?: string;
  sponsorsUrl?: string;
  proRequestIssueUrl?: string;
  checkoutUrls?: Partial<CheckoutUrls>;
}

export type CommerceEnvInput = Record<string, string | boolean | undefined>;

export const DEFAULT_CHECKOUT_URLS: Readonly<CheckoutUrls> = Object.freeze({
  redactrailPro: '',
  redactrailTeam: '',
  pipeguardPro: '',
  pipeguardTeam: '',
  suitePro: '',
  suiteTeam: '',
});

export const DEFAULT_COMMERCE_CONFIG: Readonly<CommerceConfig> = Object.freeze({
  mode: 'oss-demo',
  provider: 'unconfigured',
  sponsorsUrl: DEFAULT_SPONSORS_URL,
  proRequestIssueUrl: DEFAULT_PRO_REQUEST_ISSUE_URL,
  checkoutUrls: DEFAULT_CHECKOUT_URLS,
});

const ALLOWED_ACTIVE_PROVIDERS: ReadonlySet<string> = new Set(['polar', 'creem', 'gumroad']);

/**
 * Validates and normalizes an HTTPS URL. Rejects http:, javascript:, data:, and malformed URLs.
 */
export function sanitizeHttpsUrl(raw?: string): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || !parsed.hostname) {
      return '';
    }
    return parsed.toString();
  } catch {
    return '';
  }
}

/**
 * Fail-safe DeployMode parser: defaults to 'oss-demo' (GitHub Pages ToS safe)
 * unless explicitly set to 'commercial'.
 */
export function normalizeDeployMode(raw?: string): DeployMode {
  if (typeof raw === 'string' && raw.trim().toLowerCase() === 'commercial') {
    return 'commercial';
  }
  return 'oss-demo';
}

/**
 * Infers or validates the Merchant-of-Record provider from configured HTTPS checkout URLs.
 * Always returns 'unconfigured' if no valid checkout URLs are configured.
 * Explicitly rejects deprecated/closed providers (e.g. Lemon Squeezy).
 */
export function detectCommerceProvider(
  checkoutUrls: CheckoutUrls,
  explicitProvider?: string,
): CommerceProvider {
  const validUrls = Object.values(checkoutUrls)
    .map((url) => sanitizeHttpsUrl(url))
    .filter((url) => url.length > 0);

  if (validUrls.length === 0) {
    return 'unconfigured';
  }

  if (typeof explicitProvider === 'string') {
    const normalized = explicitProvider.trim().toLowerCase();
    if (ALLOWED_ACTIVE_PROVIDERS.has(normalized)) {
      return normalized as Exclude<CommerceProvider, 'unconfigured'>;
    }
  }

  for (const url of validUrls) {
    try {
      const host = new URL(url).hostname.toLowerCase();
      if (host === 'polar.sh' || host.endsWith('.polar.sh')) {
        return 'polar';
      }
      if (host === 'creem.io' || host.endsWith('.creem.io')) {
        return 'creem';
      }
      if (host === 'gumroad.com' || host.endsWith('.gumroad.com') || host === 'gum.co') {
        return 'gumroad';
      }
    } catch {
      // Unreachable after sanitizeHttpsUrl, kept defensive.
    }
  }

  return 'unconfigured';
}

/**
 * Constructs a sanitized, ToS-compliant CommerceConfig from partial overrides.
 */
export function createCommerceConfig(overrides?: CommerceConfigOverrides): CommerceConfig {
  const mode = normalizeDeployMode(overrides?.mode);
  const rawUrls = overrides?.checkoutUrls;
  const checkoutUrls: CheckoutUrls = {
    redactrailPro: sanitizeHttpsUrl(rawUrls?.redactrailPro ?? DEFAULT_CHECKOUT_URLS.redactrailPro),
    redactrailTeam: sanitizeHttpsUrl(
      rawUrls?.redactrailTeam ?? DEFAULT_CHECKOUT_URLS.redactrailTeam,
    ),
    pipeguardPro: sanitizeHttpsUrl(rawUrls?.pipeguardPro ?? DEFAULT_CHECKOUT_URLS.pipeguardPro),
    pipeguardTeam: sanitizeHttpsUrl(rawUrls?.pipeguardTeam ?? DEFAULT_CHECKOUT_URLS.pipeguardTeam),
    suitePro: sanitizeHttpsUrl(rawUrls?.suitePro ?? DEFAULT_CHECKOUT_URLS.suitePro),
    suiteTeam: sanitizeHttpsUrl(rawUrls?.suiteTeam ?? DEFAULT_CHECKOUT_URLS.suiteTeam),
  };

  const sponsorsUrl = sanitizeHttpsUrl(overrides?.sponsorsUrl) || DEFAULT_SPONSORS_URL;
  const proRequestIssueUrl =
    sanitizeHttpsUrl(overrides?.proRequestIssueUrl) || DEFAULT_PRO_REQUEST_ISSUE_URL;
  const provider = detectCommerceProvider(checkoutUrls, overrides?.provider);

  return {
    mode,
    provider,
    sponsorsUrl,
    proRequestIssueUrl,
    checkoutUrls,
  };
}

function readEnvString(env: CommerceEnvInput, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const val = env[key];
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed.length > 0) {
        return trimmed;
      }
    }
  }
  return undefined;
}

/**
 * Resolves CommerceConfig from either Vite import.meta.env or Node process.env.
 * Browser- and Web-Worker-safe when called with no arguments.
 */
export function resolveCommerceConfig(env?: CommerceEnvInput): CommerceConfig {
  const globalWithProcess = globalThis as {
    process?: { env?: CommerceEnvInput };
  };
  const sourceEnv: CommerceEnvInput = env ?? globalWithProcess.process?.env ?? {};

  return createCommerceConfig({
    mode: readEnvString(sourceEnv, 'VITE_DEPLOY_MODE', 'DEPLOY_MODE'),
    provider: readEnvString(sourceEnv, 'VITE_COMMERCE_PROVIDER', 'COMMERCE_PROVIDER'),
    sponsorsUrl: readEnvString(sourceEnv, 'VITE_SPONSORS_URL', 'SPONSORS_URL'),
    proRequestIssueUrl: readEnvString(
      sourceEnv,
      'VITE_PRO_REQUEST_ISSUE_URL',
      'PRO_REQUEST_ISSUE_URL',
    ),
    checkoutUrls: {
      redactrailPro: readEnvString(
        sourceEnv,
        'VITE_CHECKOUT_REDACTRAIL_PRO',
        'CHECKOUT_REDACTRAIL_PRO',
      ),
      redactrailTeam: readEnvString(
        sourceEnv,
        'VITE_CHECKOUT_REDACTRAIL_TEAM',
        'CHECKOUT_REDACTRAIL_TEAM',
      ),
      pipeguardPro: readEnvString(
        sourceEnv,
        'VITE_CHECKOUT_PIPEGUARD_PRO',
        'CHECKOUT_PIPEGUARD_PRO',
      ),
      pipeguardTeam: readEnvString(
        sourceEnv,
        'VITE_CHECKOUT_PIPEGUARD_TEAM',
        'CHECKOUT_PIPEGUARD_TEAM',
      ),
      suitePro: readEnvString(sourceEnv, 'VITE_CHECKOUT_SUITE_PRO', 'CHECKOUT_SUITE_PRO'),
      suiteTeam: readEnvString(sourceEnv, 'VITE_CHECKOUT_SUITE_TEAM', 'CHECKOUT_SUITE_TEAM'),
    },
  });
}

/**
 * ToS-enforcing check: ALWAYS returns false in 'oss-demo' mode (GitHub Pages),
 * even if checkout URLs are configured.
 */
export function hasLiveCheckout(config: CommerceConfig, sku?: CommerceSku): boolean {
  if (config.mode !== 'commercial') {
    return false;
  }
  if (sku !== undefined) {
    return sanitizeHttpsUrl(config.checkoutUrls[sku]).length > 0;
  }
  return Object.values(config.checkoutUrls).some((url) => sanitizeHttpsUrl(url).length > 0);
}

/**
 * Returns the sanitized HTTPS checkout URL for a SKU iff live commercial checkout is active.
 */
export function getCheckoutUrl(config: CommerceConfig, sku: CommerceSku): string | null {
  if (!hasLiveCheckout(config, sku)) {
    return null;
  }
  const url = sanitizeHttpsUrl(config.checkoutUrls[sku]);
  return url.length > 0 ? url : null;
}
