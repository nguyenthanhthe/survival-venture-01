import { buildCanonicalUrl, normalizeBasePath } from './basePath.js';
import type { DeployMode } from './commerce.js';
import { REPO_URL, SUITE_NAME, SUITE_VERSION } from './constants.js';
import { PRICING_TIERS } from './pricing.js';
import { ROUTE_SEO_META, type SuiteRoute } from './routes.js';

export interface JsonLdOptions {
  mode?: DeployMode;
}

export interface ParsedOriginBase {
  origin: string;
  basePath: string;
}

// eslint-disable-next-line no-control-regex
const ORIGIN_BASE_DISALLOWED_CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

/**
 * Parses an origin+base URL string (e.g. "https://nguyenthanhthe.github.io/survival-venture-01/"
 * or "https://zeroegress.pages.dev") into clean origin + normalized basePath.
 * Aligns strictly with `normalizeOrigin` (`basePath.ts`) and `sanitizeHttpsUrl` (`commerce.ts`):
 * rejects non-string inputs, non-whitespace C0/DEL control bytes, `/[\\?#@]/`,
 * non-ASCII Unicode whitespace, non-http(s) protocols, credentials, queries, and hashes
 * with `TypeError`.
 */
export function parseOriginAndBase(originBaseUrl: string): ParsedOriginBase {
  if (typeof originBaseUrl !== 'string') {
    throw new TypeError(
      `parseOriginAndBase requires a string http(s) origin+base URL, received: ${typeof originBaseUrl}`,
    );
  }
  if (ORIGIN_BASE_DISALLOWED_CONTROL_RE.test(originBaseUrl) || /[\\?#@]/.test(originBaseUrl)) {
    throw new TypeError(
      `parseOriginAndBase received malformed http(s) origin+base URL: "${originBaseUrl}"`,
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(originBaseUrl);
  } catch {
    throw new TypeError(
      `parseOriginAndBase received invalid http(s) origin+base URL: "${originBaseUrl}"`,
    );
  }
  if (
    (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
    parsed.origin === 'null' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new TypeError(
      `parseOriginAndBase requires an http(s) origin+base URL without credentials, query, or hash: "${originBaseUrl}"`,
    );
  }
  return {
    origin: parsed.origin,
    basePath: normalizeBasePath(parsed.pathname),
  };
}

/**
 * Builds a Schema.org SoftwareApplication JSON-LD payload for a given suite route.
 * In default 'oss-demo' mode, emits only the Free ($0) offer to stay 100% GitHub Pages ToS compliant.
 * In 'commercial' mode, appends route-relevant perpetual Pro/Team Offer objects.
 */
export function buildSoftwareApplicationJsonLd(
  route: SuiteRoute,
  originBaseUrl: string,
  options?: JsonLdOptions,
): Record<string, unknown> {
  const meta = ROUTE_SEO_META[route];
  const { origin, basePath } = parseOriginAndBase(originBaseUrl);
  const mode: DeployMode = options?.mode === 'commercial' ? 'commercial' : 'oss-demo';

  const appName =
    meta.tool === 'redactrail'
      ? 'RedacTrail'
      : meta.tool === 'pipeguard'
        ? 'PipeGuard'
        : SUITE_NAME;

  const offers: Array<Record<string, unknown>> = [
    {
      '@type': 'Offer',
      name: 'Free Tier',
      price: '0',
      priceCurrency: 'USD',
      availability: 'https://schema.org/InStock',
    },
  ];

  if (mode === 'commercial') {
    const paidSpecs =
      meta.tool === 'redactrail'
        ? [PRICING_TIERS.redactrailPro, PRICING_TIERS.redactrailTeam]
        : meta.tool === 'pipeguard'
          ? [PRICING_TIERS.pipeguardPro, PRICING_TIERS.pipeguardTeam]
          : [PRICING_TIERS.suitePro, PRICING_TIERS.suiteTeam];

    for (const spec of paidSpecs) {
      offers.push({
        '@type': 'Offer',
        name: spec.productName,
        price: String(spec.priceUsd),
        priceCurrency: 'USD',
        availability: 'https://schema.org/InStock',
      });
    }
  }

  return {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: appName,
    applicationCategory: meta.softwareCategory,
    operatingSystem: 'Web Browser, Linux, macOS, Windows',
    softwareVersion: SUITE_VERSION,
    url: buildCanonicalUrl(route, origin, basePath),
    image: buildCanonicalUrl(meta.ogImagePath, origin, basePath),
    description: meta.description,
    isAccessibleForFree: true,
    offers,
    publisher: {
      '@type': 'Organization',
      name: SUITE_NAME,
      url: REPO_URL,
    },
  };
}

/**
 * Builds a Schema.org FAQPage JSON-LD payload from route-specific FAQ entries.
 */
export function buildFaqPageJsonLd(route: SuiteRoute): Record<string, unknown> {
  const meta = ROUTE_SEO_META[route];
  return {
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    mainEntity: meta.faqItems.map((item) => ({
      '@type': 'Question',
      name: item.question,
      acceptedAnswer: {
        '@type': 'Answer',
        text: item.answer,
      },
    })),
  };
}

/**
 * Serializes JSON-LD safely for embedding inside <script type="application/ld+json">,
 * escaping <, >, &, U+2028, and U+2029 so "</script>" injection cannot break out.
 */
export function serializeJsonLd(data: Record<string, unknown>): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}
