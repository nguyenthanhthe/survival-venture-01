export const SUITE_NAME = 'ZeroEgress DevSec Suite' as const;
export const SUITE_SHORT_NAME = 'ZeroEgress' as const;
export const SUITE_VERSION = '1.1.0' as const;
export const SUITE_TAGLINE =
  '100% Client-Side, Zero-Upload PII Sanitizer & CI/CD Security + Cost Auditor' as const;

export const REPO_OWNER = 'nguyenthanhthe' as const;
export const REPO_NAME = 'survival-venture-01' as const;
export const REPO_SLUG = `${REPO_OWNER}/${REPO_NAME}` as const;
export const REPO_URL = `https://github.com/${REPO_SLUG}` as const;

export const DEFAULT_BASE_PATH = '/survival-venture-01/' as const;
export const DEFAULT_OSS_ORIGIN = 'https://nguyenthanhthe.github.io' as const;
export const DEFAULT_COMMERCIAL_ORIGIN = 'https://zeroegress-devsec-suite.pages.dev' as const;

export const DEFAULT_SPONSORS_URL = 'https://github.com/sponsors/nguyenthanhthe' as const;
export const DEFAULT_PRO_REQUEST_ISSUE_URL =
  'https://github.com/nguyenthanhthe/survival-venture-01/issues/new?template=pro-license-request.yml' as const;

/**
 * Meta-tag safe strict CSP (omits frame-ancestors because browsers log console
 * warnings/errors when frame-ancestors appears inside <meta http-equiv="Content-Security-Policy">).
 */
export const STRICT_META_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; form-action 'none'; base-uri 'self';" as const;

/**
 * HTTP-header strict CSP for Cloudflare Pages _headers (adds frame-ancestors 'none').
 */
export const STRICT_HEADER_CSP = `${STRICT_META_CSP} frame-ancestors 'none';` as const;
