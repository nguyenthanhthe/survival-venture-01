import { scrubRawSecrets } from '@suite/reporters';
import { scanJwts } from '../detectors/jwt.js';
import { scanPii } from '../detectors/pii.js';
import { scanPrivateKeyBlocks } from '../detectors/privateKeys.js';
import { scanProviderSecrets } from '../detectors/secretsCatalog.js';
import { scanCredentialedUris } from '../detectors/uris.js';
import { shannonEntropy } from '../detectors/validators.js';
import { isRedactedPlaceholder, normalizeTypeLabel } from './placeholders.js';

// eslint-disable-next-line no-control-regex
const STRUCTURAL_BREAKER_RE = /[\s"'\\,<>&*\u0000-\u001F\u007F]/;
const AUTH_SCHEME_RE = /^(Bearer|Basic|Token|ApiKey|Digest)\s+(.+)$/i;
const EMAIL_TLD_RE = /(\.[A-Za-z]{2,24})$/;
const PEM_HEADER_LABEL_RE = /^-----BEGIN ([A-Z0-9 ]{1,16}) PRIVATE KEY-----/;
const URI_SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]{0,20}):\/\//;
const JWT_SHAPE_RE = /^ey[A-Za-z0-9_-]{6,}\.ey[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{10,}$/;

const COOKIE_ATTR_NAMES: ReadonlySet<string> = new Set([
  'path',
  'domain',
  'expires',
  'max-age',
  'httponly',
  'secure',
  'samesite',
  'priority',
  'partitioned',
]);

// Subset of RFC 6265 cookie-name token: excludes whitespace, '=', ';', '|', '@', ':', '*',
// quotes, brackets, and control chars; bounded to 64 chars.
// Omitting '*' ensures partial-mode masks (e.g. `Bear****=xyz`, `dXNl****bQ==`, `secr****_x=1`)
// can never be misclassified as keyed cookie names on rescan.
export const SAFE_COOKIE_NAME_RE = /^[A-Za-z0-9!#$%&'+\-.^_`~]{1,64}$/;

const BARE_PADDED_BASE64_RE = /^[A-Za-z0-9_+/\-]+={1,2}$/;
const SIGNED_BASE64_LEFT_RE = /^[A-Za-z0-9_+/\-]{12,}$/;
const SIGNED_BASE64_SEP_RE = /^(?:[.:|~]|--)/;

function safeDecodePercentOnly(s: string): string {
  if (!s.includes('%')) return s;
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/**
 * Single-source-of-truth classifier determining whether a `;`-delimited Cookie / Set-Cookie
 * segment is an unkeyed opaque token rather than a keyed RFC-6265 `name=value` pair.
 *
 * Shared by `maskCookiePartial()` (`src/redaction/partial.ts`) and HAR `Cookie` / `Set-Cookie`
 * sanitization (`src/har/sanitizer.ts`).
 */
export function isUnkeyedCookieSegment(segment: string): boolean {
  const trimmed = segment.trim();
  if (trimmed.length === 0) return true;

  // 0. Already-redacted placeholder across all 4 modes (incl. `dXNl****bQ==`, `Bear****=xyz`,
  //    `a****=1`, `AKIA****LE=1`, `[REDACTED:COOKIE]`, `[COOKIE_01]`, `sha256:xxxxxxxx`, `****`).
  if (isRedactedPlaceholder(trimmed)) return true;

  const eqIdx = trimmed.indexOf('=');
  // 1. No `=` delimiter at all
  if (eqIdx < 0) return true;

  // 2. Bare standard/URL-safe base64 token ending in `=` or `==`
  if (BARE_PADDED_BASE64_RE.test(trimmed)) return true;

  const left = trimmed.slice(0, eqIdx).trim();
  const afterEq = trimmed.slice(eqIdx + 1).trim();

  // 3. Leading `=`, empty value, or double-`==` (covers `==`, `==.sig`, `==:sig`, `==|sig`, `==~sig`, `==--sig`)
  if (left.length === 0 || afterEq.length === 0 || afterEq.startsWith('=')) {
    return true;
  }

  // 4. Single-`=` signed base64 payload (covers `=.sig`, `=:sig`, `=|sig`, `=~sig`, Rails `=--sig`)
  if (SIGNED_BASE64_LEFT_RE.test(left) && SIGNED_BASE64_SEP_RE.test(afterEq)) {
    return true;
  }

  // 4b. Percent-encoded signed or bare padded base64 (e.g. `eyJ...=%3Asig`, `eyJ...=%7Csig`, `eyJ...=%3D.sig`)
  if (trimmed.includes('%')) {
    const decodedTrimmed = safeDecodePercentOnly(trimmed).trim();
    if (isRedactedPlaceholder(decodedTrimmed) || BARE_PADDED_BASE64_RE.test(decodedTrimmed)) {
      return true;
    }
    const decodedLeft = safeDecodePercentOnly(left).trim();
    const decodedAfterEq = safeDecodePercentOnly(afterEq).trim();
    if (decodedAfterEq.startsWith('=')) {
      return true;
    }
    if (SIGNED_BASE64_LEFT_RE.test(decodedLeft) && SIGNED_BASE64_SEP_RE.test(decodedAfterEq)) {
      return true;
    }
  }

  // 5. Non-RFC-6265 cookie name (spaces, `|`, `@`, `:`, `*`, quotes, >64 chars, etc.)
  if (!SAFE_COOKIE_NAME_RE.test(left)) {
    return true;
  }

  return false;
}

function maskGenericCodePoints(raw: string): string {
  const chars = Array.from(raw);
  const n = chars.length;
  if (n <= 4) {
    return '****';
  }
  const maxVis = Math.floor(n * 0.4);
  if (maxVis < 2) {
    return '****';
  }
  const headCount = Math.min(4, Math.floor(maxVis / 2));
  const tailCount = Math.min(4, maxVis - headCount);
  const head = chars.slice(0, headCount).join('');
  const tail = tailCount > 0 ? chars.slice(n - tailCount).join('') : '';
  if (STRUCTURAL_BREAKER_RE.test(head) || STRUCTURAL_BREAKER_RE.test(tail)) {
    return '****';
  }
  return `${head}****${tail}`;
}

function maskEmailPartial(raw: string): string {
  const atIdx = raw.lastIndexOf('@');
  if (atIdx <= 0 || atIdx >= raw.length - 1) {
    return '****@****';
  }
  const local = Array.from(raw.slice(0, atIdx));
  const domainStr = raw.slice(atIdx + 1);
  const domain = Array.from(domainStr);
  const totalLen = Array.from(raw).length;
  const budget = Math.floor(totalLen * 0.4);

  const tldMatch = EMAIL_TLD_RE.exec(domainStr);
  const tld = tldMatch?.[1] ?? '';

  const localFirst = local[0] ?? '';
  const domainFirst = domain[0] ?? '';
  const localSafe = localFirst.length === 1 && !STRUCTURAL_BREAKER_RE.test(localFirst);
  const domainSafe = domainFirst.length === 1 && !STRUCTURAL_BREAKER_RE.test(domainFirst);

  if (
    local.length >= 2 &&
    domain.length >= 4 &&
    tld.length > 0 &&
    localSafe &&
    domainSafe &&
    2 + tld.length <= budget
  ) {
    return `${localFirst}****@${domainFirst}****${tld}`;
  }
  if (local.length >= 2 && tld.length > 0 && localSafe && 1 + tld.length <= budget) {
    return `${localFirst}****@****${tld}`;
  }
  if (local.length >= 2 && localSafe && 1 <= budget) {
    return `${localFirst}****@****`;
  }
  return '****@****';
}

function maskPhonePartial(raw: string): string {
  const digits = raw.replace(/\D/g, '');
  const k = Math.min(4, Math.floor(digits.length * 0.4));
  if (k >= 2) {
    return `****-${digits.slice(-k)}`;
  }
  return '****';
}

function maskIpv4Partial(raw: string): string {
  const m = /^(\d{1,3})\./.exec(raw);
  const first = m?.[1];
  if (first && first.length <= Math.floor(raw.length * 0.4)) {
    return `${first}.****.****`;
  }
  return '****.****';
}

function maskIpv6Partial(raw: string): string {
  const m = /^([0-9a-fA-F]{1,4}):/.exec(raw);
  const first = m?.[1];
  if (first && first.length <= Math.floor(raw.length * 0.4)) {
    return `${first}:****:****`;
  }
  return '****:****';
}

function maskCreditCardPartial(raw: string): string {
  const digits = raw.replace(/\D/g, '');
  if (digits.length >= 10) {
    return `****-****-****-${digits.slice(-4)}`;
  }
  return '****';
}

function maskIbanPartial(raw: string): string {
  const clean = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}[A-Z0-9]{4,}$/.test(clean)) {
    return '****';
  }
  const tail = Math.min(4, Math.max(0, Math.floor(clean.length * 0.4) - 2));
  return `${clean.slice(0, 2)}****${tail > 0 ? clean.slice(-tail) : ''}`;
}

function maskSsnPartial(raw: string): string {
  const digits = raw.replace(/\D/g, '');
  if (digits.length === 9) {
    return `***-**-**${digits.slice(-2)}`;
  }
  return '***-**-****';
}

function maskMacPartial(raw: string): string {
  if (/^[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}$/.test(raw)) {
    return `${raw.slice(0, 4)}.****.****`;
  }
  const sep = raw.includes('-') ? '-' : ':';
  const parts = raw.split(/[:-]/);
  if (parts.length === 6 && parts[0] && parts[1]) {
    return `${parts[0]}${sep}${parts[1]}${sep}****${sep}****`;
  }
  return '****:****';
}

function maskPrivateKeyPartial(raw: string, normalizedType: string): string {
  if (normalizedType === 'OPENSSH_PRIVATE_KEY') {
    return 'PRIVATE_KEY(OPENSSH):****';
  }
  if (normalizedType === 'PGP_PRIVATE_KEY') {
    return 'PRIVATE_KEY(PGP):****';
  }
  const m = PEM_HEADER_LABEL_RE.exec(raw);
  if (m?.[1]) {
    const label = m[1]
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 16);
    if (label.length > 0 && /^[A-Z0-9_]{1,16}$/.test(label)) {
      return `PRIVATE_KEY(${label}):****`;
    }
  }
  return 'PRIVATE_KEY:****';
}

function maskUriPartial(raw: string): string {
  const m = URI_SCHEME_RE.exec(raw);
  const scheme = m?.[1];
  if (scheme && scheme.length <= Math.floor(raw.length * 0.4)) {
    return `${scheme.toLowerCase()}://****:****@****`;
  }
  return 'uri://****:****@****';
}

function maskAuthHeaderPartial(raw: string): string {
  const m = AUTH_SCHEME_RE.exec(raw.trim());
  if (!m?.[1] || !m[2]) {
    return maskGenericCodePoints(raw);
  }
  const scheme = m[1];
  const token = m[2].trim();
  const maskedToken = JWT_SHAPE_RE.test(token)
    ? 'eyJ****.****.****'
    : maskGenericCodePoints(token);
  return `${scheme} ${maskedToken}`;
}

const COOKIE_DOMAIN_SHAPE_RE = /^\.?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}$/i;
const BENIGN_WORD_RE = /^(?:[A-Za-z]{1,16}\d{0,4}|\d{1,8})$/;

function isBenignMultiWordCookieIdent(tok: string): boolean {
  if (!tok.includes('_') && !tok.includes('-')) return false;
  const parts = tok.split(/[_-]+/);
  if (parts.length < 3) return false;
  for (let i = 0; i < parts.length; i += 1) {
    const p = parts[i];
    if (!p || !BENIGN_WORD_RE.test(p)) return false;
  }
  return true;
}

function isHighEntropyCookiePiece(tok: string): boolean {
  if (tok.length < 20 || /\s/.test(tok)) return false;
  if (isBenignMultiWordCookieIdent(tok)) return false;
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  for (let i = 0; i < tok.length; i += 1) {
    const c = tok.charCodeAt(i);
    if (c >= 97 && c <= 122) hasLower = true;
    else if (c >= 65 && c <= 90) hasUpper = true;
    else if (c >= 48 && c <= 57) hasDigit = true;
  }
  if (!hasDigit || !(hasLower || hasUpper)) return false;
  return shannonEntropy(tok) >= 4.2;
}

function hasHighEntropyCookieSegment(trimmed: string): boolean {
  if (trimmed.length < 20 || /\s/.test(trimmed)) return false;
  if (trimmed.includes('/')) {
    const segs = trimmed.split('/');
    for (let i = 0; i < segs.length; i += 1) {
      const seg = segs[i];
      if (!seg || seg.length < 20) continue;
      if (seg.includes('.')) {
        const labels = seg.split('.');
        for (let j = 0; j < labels.length; j += 1) {
          const lbl = labels[j];
          if (lbl && isHighEntropyCookiePiece(lbl)) return true;
        }
        if (!COOKIE_DOMAIN_SHAPE_RE.test(seg) && isHighEntropyCookiePiece(seg)) return true;
      } else if (isHighEntropyCookiePiece(seg)) {
        return true;
      }
    }
    return false;
  }
  if (trimmed.includes('.')) {
    const labels = trimmed.split('.');
    for (let i = 0; i < labels.length; i += 1) {
      const lbl = labels[i];
      if (lbl && isHighEntropyCookiePiece(lbl)) return true;
    }
    if (!COOKIE_DOMAIN_SHAPE_RE.test(trimmed) && isHighEntropyCookiePiece(trimmed)) {
      return true;
    }
    return false;
  }
  return isHighEntropyCookiePiece(trimmed);
}

function isSingleSensitiveCookieToken(s: string): boolean {
  const trimmed = s.trim();
  if (trimmed.length === 0 || isRedactedPlaceholder(trimmed)) return false;

  // 1. All 83 provider secret families, JWTs, PEM/OpenSSH/PGP, credentialed URIs, & @suite/reporters
  if (scrubRawSecrets(trimmed) !== trimmed) return true;
  if (trimmed.length >= 10) {
    if (scanPrivateKeyBlocks(trimmed).length > 0) return true;
    if (scanCredentialedUris(trimmed).length > 0) return true;
    if (scanProviderSecrets(trimmed).length > 0) return true;
    if (scanJwts(trimmed).length > 0) return true;
  }

  // 2. All 8 PII detectors (Email, Phone, IPv4, IPv6, Luhn CC, Mod-97 IBAN, US SSN, MAC — incl. path-embedded)
  if (trimmed.length >= 4 || (trimmed.length === 3 && trimmed.includes(':'))) {
    if (scanPii({ text: trimmed }).length > 0) return true;
  }

  // 3. Segment-aware high-entropy fallback (splits '/' paths & '.' domain labels; preserves benign multi-word identifiers)
  if (hasHighEntropyCookieSegment(trimmed)) return true;

  return false;
}

function looksLikeSensitiveCookieToken(s: string): boolean {
  if (isSingleSensitiveCookieToken(s)) return true;
  if (s.includes('%')) {
    const decoded = safeDecodePercentOnly(s);
    if (decoded !== s && isSingleSensitiveCookieToken(decoded)) return true;
  }
  return false;
}

function maskCookiePartial(raw: string): string {
  const trimmedRaw = raw.trim();
  if (trimmedRaw.length === 0) {
    return '****';
  }
  if (!raw.includes(';')) {
    if (isUnkeyedCookieSegment(trimmedRaw)) {
      return isRedactedPlaceholder(trimmedRaw) ? trimmedRaw : maskGenericCodePoints(trimmedRaw);
    }
  }
  const parts = raw.split(';');
  const maskedParts = parts.map((segment, idx) => {
    const trimmedSeg = segment.trim();
    if (trimmedSeg.length === 0) {
      return segment;
    }
    const leadWsLen = segment.length - segment.trimStart().length;
    const trailWsLen = segment.length - segment.trimEnd().length;
    const leadWs = segment.slice(0, leadWsLen);
    const trailWs = trailWsLen > 0 ? segment.slice(segment.length - trailWsLen) : '';

    // Preserve safe flag attributes (HttpOnly, Secure, Partitioned) at idx > 0
    if (idx > 0 && !trimmedSeg.includes('=') && COOKIE_ATTR_NAMES.has(trimmedSeg.toLowerCase())) {
      return segment;
    }

    if (isUnkeyedCookieSegment(trimmedSeg)) {
      const masked = isRedactedPlaceholder(trimmedSeg)
        ? trimmedSeg
        : maskGenericCodePoints(trimmedSeg);
      return `${leadWs}${masked}${trailWs}`;
    }

    const eqIdx = segment.indexOf('=');
    const left = segment.slice(0, eqIdx);
    const leftTrimmed = left.trim();
    const val = segment.slice(eqIdx + 1).trim();

    if (idx > 0 && COOKIE_ATTR_NAMES.has(leftTrimmed.toLowerCase())) {
      if (!looksLikeSensitiveCookieToken(val)) {
        return segment;
      }
      return `${left}=${isRedactedPlaceholder(val) ? val : maskGenericCodePoints(val)}`;
    }

    // If the left-hand cookie name itself embeds a secret/PII/high-entropy token, mask the entire segment.
    if (looksLikeSensitiveCookieToken(leftTrimmed)) {
      return `${leadWs}${maskGenericCodePoints(trimmedSeg)}${trailWs}`;
    }

    return `${left}=${isRedactedPlaceholder(val) ? val : maskGenericCodePoints(val)}`;
  });
  return maskedParts.join(';');
}

/**
 * Type-specific partial masking guaranteeing:
 * 1. <= 40% exposure of original sensitive code points
 * 2. Zero re-trigger across all RedacTrail detectors and @suite/reporters scrubRawSecrets
 * 3. Unicode surrogate-pair safety & structural safety (no quotes/newlines/delimiters)
 */
export function maskPartialValue(value: string, type: string): string {
  const normalized = normalizeTypeLabel(type);
  switch (normalized) {
    case 'EMAIL':
      return maskEmailPartial(value);
    case 'PHONE':
      return maskPhonePartial(value);
    case 'IPV4':
      return maskIpv4Partial(value);
    case 'IPV6':
      return maskIpv6Partial(value);
    case 'CREDIT_CARD':
      return maskCreditCardPartial(value);
    case 'IBAN':
      return maskIbanPartial(value);
    case 'SSN':
    case 'US_SSN':
      return maskSsnPartial(value);
    case 'MAC_ADDRESS':
      return maskMacPartial(value);
    case 'JWT':
      return 'eyJ****.****.****';
    case 'PRIVATE_KEY':
    case 'OPENSSH_PRIVATE_KEY':
    case 'PGP_PRIVATE_KEY':
      return maskPrivateKeyPartial(value, normalized);
    case 'DB_URI':
    case 'HTTP_AUTH_URI':
    case 'CLOUDINARY_URL':
      return maskUriPartial(value);
    case 'AUTH_HEADER':
    case 'BEARER_TOKEN':
      return maskAuthHeaderPartial(value);
    case 'COOKIE':
      return maskCookiePartial(value);
    default:
      return maskGenericCodePoints(value);
  }
}
