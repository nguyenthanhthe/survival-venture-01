import { DEFAULT_BASE_PATH } from './constants.js';

const EXTERNAL_OR_SPECIAL_SCHEME_RE = /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i;

/**
 * Normalizes a deployment base path so it ALWAYS starts and ends with "/".
 * Root cases (undefined, "", "/", "///", whitespace) return "/".
 * Subpaths ("survival-venture-01", "/survival-venture-01", "///a//b///") return "/survival-venture-01/", "/a/b/".
 */
export function normalizeBasePath(basePath?: string): string {
  if (!basePath) return '/';
  const trimmed = basePath.trim();
  if (!trimmed || /^\/+$/.test(trimmed)) return '/';
  const stripped = trimmed
    .replace(/^\/+/, '')
    .replace(/\/+$/, '')
    .replace(/\/{2,}/g, '/');
  return stripped ? `/${stripped}/` : '/';
}

/**
 * Prefixes an internal path with the normalized base path cleanly:
 * - External URLs (https:, http:, mailto:, tel:, data:, blob:, //cdn...) -> returned untouched.
 * - Pure same-document fragment anchors ("#faq", "#sample=har") -> returned untouched (RFC 3986 §4.4).
 * - Empty path ("") -> normalized base ("/survival-venture-01/" or "/").
 * - Pure query ("?a=1") -> "<base>?a=1".
 * - Root + hash ("/#sample=har") -> "<base>#sample=har".
 * - Already-prefixed paths ("/survival-venture-01", "/survival-venture-01/", "/survival-venture-01/docs/?a=1#b")
 *   are idempotent and NEVER double-prefixed.
 * - False-prefix lookalikes ("/survival-venture-01-extra/") ARE prefixed cleanly
 *   -> "/survival-venture-01/survival-venture-01-extra/".
 */
export function withBase(path: string, basePath: string = DEFAULT_BASE_PATH): string {
  const base = normalizeBasePath(basePath);
  const trimmed = path.trim();
  if (trimmed === '') return base;
  if (EXTERNAL_OR_SPECIAL_SCHEME_RE.test(trimmed)) return trimmed;
  if (trimmed.startsWith('#')) return trimmed;

  const suffixIdx = trimmed.search(/[?#]/);
  const rawPathname = suffixIdx === -1 ? trimmed : trimmed.slice(0, suffixIdx);
  const suffix = suffixIdx === -1 ? '' : trimmed.slice(suffixIdx);

  if (rawPathname === '') {
    return `${base}${suffix}`;
  }

  const cleanPathname = `/${rawPathname.replace(/^\/+/, '').replace(/\/{2,}/g, '/')}`;
  if (base === '/') {
    return `${cleanPathname}${suffix}`;
  }

  const baseNoTrailing = base.slice(0, -1);
  if (cleanPathname === baseNoTrailing) {
    return `${base}${suffix}`;
  }
  if (cleanPathname.startsWith(base)) {
    return `${cleanPathname}${suffix}`;
  }
  if (cleanPathname === '/') {
    return `${base}${suffix}`;
  }
  return `${base}${cleanPathname.slice(1)}${suffix}`;
}

/**
 * Strips the deployment base path prefix from a location pathname for route matching.
 * Avoids stripping false-prefix lookalikes ("/survival-venture-01-extra/").
 */
export function stripBase(pathname: string, basePath: string = DEFAULT_BASE_PATH): string {
  const base = normalizeBasePath(basePath);
  const clean = `/${pathname.trim().replace(/^\/+/, '').replace(/\/{2,}/g, '/')}`;
  if (base === '/') return clean;
  const baseNoTrailing = base.slice(0, -1);
  if (clean === baseNoTrailing || clean === base) return '/';
  if (clean.startsWith(base)) return `/${clean.slice(base.length)}`;
  return clean;
}

/**
 * Builds an absolute canonical URL from origin + route + basePath with no double slashes.
 */
export function buildCanonicalUrl(
  route: string,
  origin: string,
  basePath: string = DEFAULT_BASE_PATH,
): string {
  const cleanOrigin = origin.trim().replace(/\/+$/, '');
  return `${cleanOrigin}${withBase(route, basePath)}`;
}
