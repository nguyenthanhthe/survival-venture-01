import { DEFAULT_BASE_PATH } from './constants.js';

// eslint-disable-next-line no-control-regex
const ASCII_CONTROL_RE = /[\u0000-\u001f\u007f]/g;
const EXTERNAL_OR_SPECIAL_SCHEME_RE = /^(?:[a-z][a-z0-9+.-]*:|\/\/[^/\\\s?#])/i;
const BACKSLASH_PROTOCOL_RELATIVE_RE = /^(?:\/\\|\\\/|\\\\)[^\\/\s?#]/;

/**
 * Strips ASCII C0 control characters (including \t, \r, \n per WHATWG URL Standard §4.3)
 * and DEL (0x7F), then trims surrounding ASCII whitespace.
 */
function stripControlChars(value: string): string {
  if (typeof value !== 'string') return '';
  return value.replace(ASCII_CONTROL_RE, '').trim();
}

/**
 * Normalizes an internal pathname:
 * - Converts backslashes to forward slashes ("/\\evil.com" -> "//evil.com", "..\\..\\" -> "../../").
 * - Collapses repeated slashes ("///docs//" -> "/docs/").
 * - Resolves "." and ".." dot segments (clamping ".." at root so paths cannot escape).
 * - Preserves trailing slash intent for directories (trailing "/", "/.", or "/..").
 */
function normalizePathname(rawPathname: string): string {
  const collapsed = rawPathname.replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  const rawSegments = collapsed.split('/');
  const lastRaw = rawSegments[rawSegments.length - 1] ?? '';
  const preserveTrailingSlash = collapsed.endsWith('/') || lastRaw === '.' || lastRaw === '..';

  const stack: string[] = [];
  for (const seg of rawSegments) {
    if (seg === '' || seg === '.') {
      continue;
    }
    if (seg === '..') {
      stack.pop();
      continue;
    }
    stack.push(seg);
  }

  if (stack.length === 0) {
    return '/';
  }
  return `/${stack.join('/')}${preserveTrailingSlash ? '/' : ''}`;
}

/**
 * Normalizes a deployment base path so it ALWAYS starts and ends with "/".
 * Root cases (undefined, "", "/", "///", whitespace, control chars) return "/".
 * Subpaths ("survival-venture-01", "/survival-venture-01", "///a//b///") return "/survival-venture-01/", "/a/b/".
 */
export function normalizeBasePath(basePath?: string): string {
  if (!basePath) return '/';
  const trimmed = stripControlChars(basePath);
  if (!trimmed || /^[\\/]+$/.test(trimmed)) return '/';
  const normalized = normalizePathname(trimmed);
  if (normalized === '/') return '/';
  return normalized.endsWith('/') ? normalized : `${normalized}/`;
}

/**
 * Prefixes an internal path with the normalized base path cleanly:
 * - ASCII control characters (\t, \r, \n, C0/DEL) are stripped before classification (WHATWG §4.3).
 * - External URLs (https:, http:, mailto:, tel:, data:, blob:, //cdn...) -> returned untouched.
 * - Pure same-document fragment anchors ("#faq", "#sample=har") -> returned untouched (RFC 3986 §4.4).
 * - Empty path ("") or repeated slashes ("//", "///", "////") -> normalized base ("/survival-venture-01/" or "/").
 * - Pure query ("?a=1") -> "<base>?a=1".
 * - Root + hash ("/#sample=har") -> "<base>#sample=har".
 * - Backslashes and dot segments ("." and "..") are normalized safely so internal paths cannot escape origin or basePath.
 * - Already-prefixed paths ("/survival-venture-01", "/survival-venture-01/", "/survival-venture-01/docs/?a=1#b")
 *   are idempotent and NEVER double-prefixed.
 * - False-prefix lookalikes ("/survival-venture-01-extra/") ARE prefixed cleanly
 *   -> "/survival-venture-01/survival-venture-01-extra/".
 */
export function withBase(path: string, basePath: string = DEFAULT_BASE_PATH): string {
  const base = normalizeBasePath(basePath);
  const trimmed = stripControlChars(path);
  if (trimmed === '') return base;
  if (EXTERNAL_OR_SPECIAL_SCHEME_RE.test(trimmed)) return trimmed;
  if (trimmed.startsWith('#')) return trimmed;

  const suffixIdx = trimmed.search(/[?#]/);
  const rawPathname = suffixIdx === -1 ? trimmed : trimmed.slice(0, suffixIdx);
  const suffix = suffixIdx === -1 ? '' : trimmed.slice(suffixIdx);

  if (rawPathname === '') {
    return `${base}${suffix}`;
  }

  const cleanPathname = normalizePathname(rawPathname);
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
 * Strips control chars, normalizes backslashes, collapses dot segments cleanly,
 * and avoids stripping false-prefix lookalikes ("/survival-venture-01-extra/").
 */
export function stripBase(pathname: string, basePath: string = DEFAULT_BASE_PATH): string {
  const base = normalizeBasePath(basePath);
  const clean = normalizePathname(stripControlChars(pathname));
  if (base === '/') return clean;
  const baseNoTrailing = base.slice(0, -1);
  if (clean === baseNoTrailing || clean === base) return '/';
  if (clean.startsWith(base)) return `/${clean.slice(base.length)}`;
  return clean;
}

/**
 * Builds an absolute canonical URL from origin + route + basePath with no double slashes.
 * Strips ASCII control characters before validation, rejects external schemes and
 * protocol-relative URLs (including WHATWG backslash variants /\host, \/host, \\host)
 * by throwing a TypeError, and anchors bare fragment routes ("#section") onto the normalized base path.
 */
export function buildCanonicalUrl(
  route: string,
  origin: string,
  basePath: string = DEFAULT_BASE_PATH,
): string {
  const cleanOrigin = stripControlChars(origin).replace(/\/+$/, '');
  const trimmedRoute = stripControlChars(route);
  if (
    EXTERNAL_OR_SPECIAL_SCHEME_RE.test(trimmedRoute) ||
    BACKSLASH_PROTOCOL_RELATIVE_RE.test(trimmedRoute)
  ) {
    throw new TypeError(
      `buildCanonicalUrl requires an internal route path, received external or protocol-relative URL: "${trimmedRoute}"`,
    );
  }
  if (trimmedRoute.startsWith('#')) {
    return `${cleanOrigin}${normalizeBasePath(basePath)}${trimmedRoute}`;
  }
  return `${cleanOrigin}${withBase(trimmedRoute, basePath)}`;
}
