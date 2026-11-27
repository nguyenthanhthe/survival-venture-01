import { DEFAULT_BASE_PATH } from './constants.js';

/**
 * Dual distinct-scheme RFC 2606 `.invalid` sentinels for native WHATWG `new URL(...)`
 * classification.
 *
 * Under WHATWG URL Standard §4.3, a URL reference is strictly same-origin, scheme-less,
 * and authority-less IF AND ONLY IF resolving it against BOTH `SENTINEL_HTTPS_BASE` and
 * `SENTINEL_HTTP_BASE` succeeds and preserves BOTH sentinel protocols and origins:
 * - Any explicit scheme (`http:`, `https:`, `https:docs/`, `http:docs/`, `javascript:`,
 *   `data:`, `blob:https://sentinel-a.zeroegress.invalid/1`, `file:`, `mailto:`, ...)
 *   fails at least one sentinel's protocol+origin check.
 * - Any explicit authority (`//host`, `/\host`, `\/host`, `\\host`, `//\host`, `///\host`,
 *   or sentinel-collision attempts like `https://sentinel-a.zeroegress.invalid/x` or
 *   `//sentinel-a.zeroegress.invalid/x`) cannot match two distinct sentinel hostnames.
 */
const SENTINEL_HTTPS_ORIGIN = 'https://sentinel-a.zeroegress.invalid';
const SENTINEL_HTTP_ORIGIN = 'http://sentinel-b.zeroegress.invalid';
const SENTINEL_HTTPS_BASE = `${SENTINEL_HTTPS_ORIGIN}/`;
const SENTINEL_HTTP_BASE = `${SENTINEL_HTTP_ORIGIN}/`;

// eslint-disable-next-line no-control-regex
const ASCII_CONTROL_GLOBAL_RE = /[\u0000-\u001f\u007f]/g;
// Non-global predicates so `.lastIndex` never mutates across calls.
// eslint-disable-next-line no-control-regex
const HAS_ASCII_CONTROL_RE = /[\u0000-\u001f\u007f]/;
// eslint-disable-next-line no-control-regex
const ORIGIN_DISALLOWED_CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

/**
 * Matches clean RFC 3986 protocol-relative prefix (`//` followed by a non-`/` non-`\` char),
 * excluding pure repeated slashes (`//`, `///`, `///docs/`) and backslash protocol-relative
 * variants (`/\host`, `\/host`, `\\host`, `//\host`, `///\host`, ...).
 */
const CLEAN_PROTOCOL_RELATIVE_PREFIX_RE = /^\/\/[^/\\]/;

/**
 * Matches pure repeated forward-slash internal routes (`//`, `///`, `////`, `//?a=1`, `//#hash`,
 * `///docs/`, `////docs/?q=1#top`) with ZERO backslashes or whitespace after the leading slash run.
 * Using `[^/\\\s]` prevents regex backtracking from matching `////\evil.com` or `/// \evil.com`.
 */
const PURE_REPEATED_FORWARD_SLASH_RE = /^(?:\/{2,}(?:$|[?#])|\/{3,}[^/\\\s])/;

interface DualSentinelCheck {
  readonly valid: boolean;
  readonly isStrictlyRelative: boolean;
}

/**
 * Trims ONLY leading/trailing ASCII space (0x20), matching WHATWG URL preprocessing when
 * C0 control characters are absent, without stripping non-ASCII Unicode whitespace
 * (`\u00a0`, `\u1680`, `\u2000`, `\u2028`, `\u2029`, `\u3000`, `\ufeff`) that WHATWG does
 * NOT treat as ignorable whitespace.
 */
function trimAsciiSpaces(value: string): string {
  if (typeof value !== 'string') return '';
  return value.replace(/^ +| +$/g, '');
}

/**
 * Strips ASCII C0 control characters (0x00..0x1F, including \t, \r, \n) and DEL (0x7F),
 * then trims surrounding ASCII space (0x20) only. Used ONLY on internal path normalization —
 * NEVER before external-passthrough detection (so inert control-char or Unicode-whitespace
 * inputs can never be mutated into `//evil.com`, `https://evil.com`, or `javascript:alert(1)`).
 */
function stripControlChars(value: string): string {
  if (typeof value !== 'string') return '';
  return trimAsciiSpaces(value.replace(ASCII_CONTROL_GLOBAL_RE, ''));
}

/**
 * Classifies `candidate` natively via Node/Browser WHATWG `new URL(...)` against both
 * distinct-scheme sentinel origins, verifying BOTH protocol and origin on each sentinel.
 */
function parseAgainstDualSentinels(candidate: string): DualSentinelCheck {
  try {
    const httpsUrl = new URL(candidate, SENTINEL_HTTPS_BASE);
    const httpUrl = new URL(candidate, SENTINEL_HTTP_BASE);
    return {
      valid: true,
      isStrictlyRelative:
        httpsUrl.protocol === 'https:' &&
        httpsUrl.origin === SENTINEL_HTTPS_ORIGIN &&
        httpUrl.protocol === 'http:' &&
        httpUrl.origin === SENTINEL_HTTP_ORIGIN,
    };
  } catch {
    return { valid: false, isStrictlyRelative: false };
  }
}

/**
 * Returns the ASCII-space-trimmed external/special-scheme/protocol-relative URL ONLY when
 * the raw input:
 * 1. Contains ZERO ASCII C0/DEL control bytes (0x00..0x1F, 0x7F),
 * 2. Is not empty and not a bare same-document fragment (`#...`),
 * 3. If slash/backslash-prefixed, starts strictly with clean RFC 3986 `//<non-slash/backslash>`,
 * 4. Parses cleanly via native WHATWG `new URL(...)` as non-relative (different origin or explicit scheme).
 *
 * Otherwise returns `null` so the input flows into on-origin internal normalization.
 */
function getCleanExternalPassthrough(raw: string): string | null {
  if (typeof raw !== 'string' || HAS_ASCII_CONTROL_RE.test(raw)) {
    return null;
  }
  const spaceTrimmed = trimAsciiSpaces(raw);
  if (spaceTrimmed === '' || spaceTrimmed.startsWith('#')) {
    return null;
  }
  if (spaceTrimmed.startsWith('/') || spaceTrimmed.startsWith('\\')) {
    if (!CLEAN_PROTOCOL_RELATIVE_PREFIX_RE.test(spaceTrimmed)) {
      return null;
    }
  }
  const check = parseAgainstDualSentinels(spaceTrimmed);
  if (check.valid && !check.isStrictlyRelative) {
    return spaceTrimmed;
  }
  return null;
}

/**
 * Normalizes an internal pathname via native WHATWG `new URL(...)`:
 * - Converts backslashes to forward slashes and collapses repeated slashes to a single leading `/`
 *   BEFORE invoking `new URL(...)` (since WHATWG does not collapse internal `//` and would pop
 *   empty segments on `/a//../b`).
 * - Delegates full WHATWG §4.3 dot-segment resolution (`.`, `..`, `%2e`, `%2E`, `.%2e`, `%2e.`,
 *   `%2e%2e`, `%2E%2E`) and trailing-slash preservation directly to `new URL(...)`.
 * - Defensively collapses any remaining `/{2,}` -> `/` and guarantees a single-leading-slash pathname.
 */
function normalizePathname(rawPathname: string): string {
  const singleLeadingSlash = `/${rawPathname.replace(/\\/g, '/')}`.replace(/\/{2,}/g, '/');
  const resolved = new URL(singleLeadingSlash, SENTINEL_HTTPS_BASE);
  const collapsed = resolved.pathname.replace(/\/{2,}/g, '/');
  return collapsed.startsWith('/') ? collapsed : `/${collapsed}`;
}

/**
 * Runtime post-condition assertion proving that any internal path returned by `withBase`
 * resolves strictly on-origin (same protocol + same origin) and within `base` under native
 * WHATWG `new URL(...)` against both HTTPS and HTTP sentinels.
 */
function assertInternalPostCondition(result: string, base: string): void {
  const verifiedHttps = new URL(result, SENTINEL_HTTPS_BASE);
  const verifiedHttp = new URL(result, SENTINEL_HTTP_BASE);
  if (
    verifiedHttps.protocol !== 'https:' ||
    verifiedHttps.origin !== SENTINEL_HTTPS_ORIGIN ||
    !verifiedHttps.pathname.startsWith(base) ||
    verifiedHttp.protocol !== 'http:' ||
    verifiedHttp.origin !== SENTINEL_HTTP_ORIGIN ||
    !verifiedHttp.pathname.startsWith(base)
  ) {
    throw new TypeError(
      `Internal path post-condition violated: "${result}" escaped base "${base}"`,
    );
  }
}

/**
 * Resolves a control-stripped, non-empty, non-fragment internal path against a normalized `base`
 * and verifies the native WHATWG post-condition invariant.
 */
function resolveInternalWithBase(cleaned: string, base: string): string {
  const suffixIdx = cleaned.search(/[?#]/);
  const rawPathname = suffixIdx === -1 ? cleaned : cleaned.slice(0, suffixIdx);
  const suffix = suffixIdx === -1 ? '' : cleaned.slice(suffixIdx);

  let result: string;
  if (rawPathname === '') {
    result = `${base}${suffix}`;
  } else {
    const cleanPathname = normalizePathname(rawPathname);
    if (base === '/') {
      result = `${cleanPathname}${suffix}`;
    } else {
      const baseNoTrailing = base.slice(0, -1);
      if (cleanPathname === baseNoTrailing) {
        result = `${base}${suffix}`;
      } else if (cleanPathname.startsWith(base)) {
        result = `${cleanPathname}${suffix}`;
      } else if (cleanPathname === '/') {
        result = `${base}${suffix}`;
      } else {
        result = `${base}${cleanPathname.slice(1)}${suffix}`;
      }
    }
  }

  assertInternalPostCondition(result, base);
  return result;
}

/**
 * Strictly validates and canonicalizes an `http:` or `https:` origin string for `buildCanonicalUrl`.
 * Rejects non-string inputs, non-whitespace ASCII control chars (`0x00..0x08`, `0x0b`, `0x0c`,
 * `0x0e..0x1f`, `0x7f`), `/[\\?#@]/`, invalid URLs, non-http(s) protocols, credentials,
 * non-empty search/hash, or non-slash pathnames with `TypeError`, while cleanly accepting
 * trailing slashes (`https://host///`), CRLF/space-padded origins, and `http://localhost:*`.
 */
function normalizeOrigin(origin: string): string {
  if (
    typeof origin !== 'string' ||
    ORIGIN_DISALLOWED_CONTROL_RE.test(origin) ||
    /[\\?#@]/.test(origin)
  ) {
    throw new TypeError(`buildCanonicalUrl received malformed origin: "${String(origin)}"`);
  }
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new TypeError(`buildCanonicalUrl received invalid origin URL: "${origin}"`);
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.origin === 'null' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    !/^\/+$/.test(parsed.pathname)
  ) {
    throw new TypeError(
      `buildCanonicalUrl requires an http(s) origin without credentials, path, query, or hash: "${origin}"`,
    );
  }
  return parsed.origin;
}

/**
 * Returns `true` ONLY when `route` is a valid internal route for `buildCanonicalUrl`:
 * - Empty route or pure same-document fragment (`#...`) after ASCII control stripping, OR
 * - Clean pure repeated forward-slash shorthand (`//`, `///`, `////`, `//?a=1`, `//#hash`,
 *   `///docs/`) with ZERO ASCII C0/DEL control characters and ZERO leading backslashes/spaces, OR
 * - Strictly same-origin, scheme-less, authority-less under native WHATWG `new URL(...)`
 *   dual-sentinel verification on the raw input, ASCII-control-stripped input, AND
 *   Unicode-whitespace-trimmed input (strictly rejecting Unicode-space-prefixed schemes/hosts
 *   like `"\u00a0https://evil.com"` or `"\ufeffjavascript:alert(1)"` too).
 */
function isAllowedCanonicalRoute(route: string): boolean {
  if (typeof route !== 'string') return true;
  const rawSpaceTrimmed = trimAsciiSpaces(route);
  const stripped = stripControlChars(route);
  if (stripped === '' || stripped.startsWith('#')) {
    return true;
  }
  if (!HAS_ASCII_CONTROL_RE.test(route) && PURE_REPEATED_FORWARD_SLASH_RE.test(rawSpaceTrimmed)) {
    return true;
  }
  const rawCheck = parseAgainstDualSentinels(route);
  if (!rawCheck.valid || !rawCheck.isStrictlyRelative) {
    return false;
  }
  if (stripped !== route) {
    const strippedCheck = parseAgainstDualSentinels(stripped);
    if (!strippedCheck.valid || !strippedCheck.isStrictlyRelative) {
      return false;
    }
  }
  const unicodeTrimmed = stripped.trim();
  if (unicodeTrimmed !== stripped) {
    const unicodeTrimmedCheck = parseAgainstDualSentinels(unicodeTrimmed);
    if (!unicodeTrimmedCheck.valid || !unicodeTrimmedCheck.isStrictlyRelative) {
      return false;
    }
  }
  return true;
}

/**
 * Normalizes a deployment base path so it ALWAYS starts and ends with "/".
 * Root cases (undefined, "", "/", "///", "\\\\", whitespace, control chars, "/survival-venture-01/%2e%2e/")
 * return "/". Subpaths ("survival-venture-01", "/survival-venture-01", "///a//b///", "/a/b/%2e%2e/c/")
 * return "/survival-venture-01/", "/a/b/", "/a/c/".
 */
export function normalizeBasePath(basePath?: string): string {
  if (typeof basePath !== 'string' || basePath === '') return '/';
  const trimmed = stripControlChars(basePath);
  if (trimmed === '' || /^[\\/]+$/.test(trimmed)) return '/';
  const normalized = normalizePathname(trimmed);
  if (normalized === '/') return '/';
  return normalized.endsWith('/') ? normalized : `${normalized}/`;
}

/**
 * Prefixes an internal path with the normalized base path cleanly:
 * - Clean external URLs (`https:`, `http:`, `mailto:`, `tel:`, `data:`, `blob:`, `//cdn...`)
 *   with ZERO ASCII C0/DEL control bytes -> returned untouched (ASCII-space trimmed only).
 * - Control-char-obfuscated inputs (`/\x00/evil.com`, `java\x00script:alert(1)`, `/\t/docs/`,
 *   `h\x00ttps://evil.com`), Unicode-whitespace-prefixed inputs (`\u00a0https://evil.com`,
 *   `\ufeffjavascript:alert(1)`), and backslash protocol-relative variants (`/\evil.com`,
 *   `\\evil.com`, `\/evil.com`, `//\evil.com`, `///\evil.com`, `////\evil.com`) NEVER pass
 *   through as external/scheme URLs; they are neutralized strictly on-origin inside `basePath`.
 * - Pure same-document fragment anchors (`#faq`, `#sample=har`) -> returned untouched (RFC 3986 §4.4).
 * - Empty path (`""`) or repeated slashes (`//`, `///`, `////`) -> normalized base.
 * - Pure query (`?a=1`) -> `<base>?a=1`; root + hash (`/#sample=har`) -> `<base>#sample=har`.
 * - Dot segments (`.`, `..`, `%2e`, `%2E`, `.%2e`, `%2e.`, `%2e%2e`, `%2E%2E`) and backslashes
 *   are resolved natively via WHATWG `new URL(...)` so internal paths cannot escape origin or `basePath`.
 * - Already-prefixed paths are idempotent; false-prefix lookalikes (`/survival-venture-01-extra/`)
 *   are prefixed cleanly.
 */
export function withBase(path: string, basePath: string = DEFAULT_BASE_PATH): string {
  const base = normalizeBasePath(basePath);
  const external = getCleanExternalPassthrough(path);
  if (external !== null) {
    return external;
  }

  const cleaned = stripControlChars(path);
  if (cleaned === '') return base;
  if (cleaned.startsWith('#')) return cleaned;

  return resolveInternalWithBase(cleaned, base);
}

/**
 * Strips the deployment base path prefix from a location pathname for route matching.
 * Strips ASCII control chars, normalizes backslashes, resolves all WHATWG §4.3 dot segments
 * (literal and percent-encoded `%2e`/`%2e%2e`) natively via `new URL(...)`, and avoids
 * stripping false-prefix lookalikes (`/survival-venture-01-extra/`).
 */
export function stripBase(pathname: string, basePath: string = DEFAULT_BASE_PATH): string {
  const base = normalizeBasePath(basePath);
  const cleaned = stripControlChars(pathname);
  if (cleaned === '') return '/';
  const clean = normalizePathname(cleaned);
  if (base === '/') return clean;
  const baseNoTrailing = base.slice(0, -1);
  if (clean === baseNoTrailing || clean === base) return '/';
  if (clean.startsWith(base)) return `/${clean.slice(base.length)}`;
  return clean;
}

/**
 * Builds an absolute canonical URL from `origin` + `route` + `basePath` with no double slashes.
 * Uses native WHATWG `new URL(...)` dual-sentinel verification to reject ALL external schemes,
 * protocol-relative URLs, backslash protocol-relative variants (`/\host`, `\/host`, `\\host`,
 * `//\host`, `/\\host`, `\\\host`, `\//host`, `\\/host`, `///\host`, `////\host`, ...),
 * control-char smuggled variants (`//\tcdn.example.com`, `java\tscript:alert(1)`,
 * `java\x00script:alert(1)`, `/\x00/evil.com`, ...), Unicode-whitespace-prefixed schemes,
 * and malformed/non-http(s) origins by throwing `TypeError`, while normalizing repeated
 * pure forward slashes (`///`, `///docs/`), dot segments (literal & `%2e`), and bare fragment
 * routes (`#section`).
 */
export function buildCanonicalUrl(
  route: string,
  origin: string,
  basePath: string = DEFAULT_BASE_PATH,
): string {
  const cleanOrigin = normalizeOrigin(origin);
  const base = normalizeBasePath(basePath);

  if (!isAllowedCanonicalRoute(route)) {
    throw new TypeError(
      `buildCanonicalUrl requires an internal route path, received external or protocol-relative URL: "${stripControlChars(route)}"`,
    );
  }

  const cleaned = stripControlChars(route);
  const internalPath =
    cleaned === ''
      ? base
      : cleaned.startsWith('#')
        ? `${base}${cleaned}`
        : resolveInternalWithBase(cleaned, base);

  const canonical = `${cleanOrigin}${internalPath}`;
  const verified = new URL(canonical);
  if (
    (verified.protocol !== 'https:' && verified.protocol !== 'http:') ||
    verified.origin !== cleanOrigin ||
    !verified.pathname.startsWith(base)
  ) {
    throw new TypeError(
      `buildCanonicalUrl post-condition violated: "${canonical}" escaped origin "${cleanOrigin}" or base "${base}"`,
    );
  }
  return canonical;
}
