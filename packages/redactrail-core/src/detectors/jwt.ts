import { scrubRawSecrets } from '@suite/reporters';
import { decodeBase64UrlJwt } from '../crypto/bytes.js';
import { findProtectedPlaceholderRanges } from '../redaction/placeholders.js';
import { DETECTOR_PRIORITY, type JwtSafeMetadata, type RawCandidate } from '../types.js';
import { scanProviderSecrets } from './secretsCatalog.js';
import { shannonEntropy } from './validators.js';

const STD_JWT_SECRET: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'NIST-800-53-IA-5',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
  'ISO-27001-A.5.17',
]);

const TEXT_DECODER_FATAL = new TextDecoder('utf-8', { fatal: true });

const JWT_CANDIDATE_RE =
  /(?<![A-Za-z0-9_\-])(ey[A-Za-z0-9_-]{6,1024})\.(ey[A-Za-z0-9_-]{2,8192})\.([A-Za-z0-9_-]{10,1024})(?![A-Za-z0-9_\-])/g;

const JWT_PRECEDED_EMAIL_RE =
  /(?:^|[^A-Za-z0-9._%+\-*])[A-Za-z0-9._%+\-*]{1,64}@[A-Za-z0-9*-]{1,63}(?:\.[A-Za-z0-9*-]{1,63}){1,10}$/;

const JWT_FOLLOWED_EMAIL_RE =
  /^([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10})(?![A-Za-z0-9-])/;

function isJwtPrefixWordCode(c: number): boolean {
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    c === 0x5f || // '_'
    c === 0x2d // '-'
  );
}

function isEmailOrPseudoPrefixCode(c: number): boolean {
  return (
    isJwtPrefixWordCode(c) ||
    c === 0x2e || // '.'
    c === 0x25 || // '%'
    c === 0x2b || // '+'
    c === 0x40 || // '@'
    c === 0x2a || // '*'
    c === 0x3a // ':'
  );
}

function decodeJsonObjectPart(b64url: string): Record<string, unknown> | null {
  const bytes = decodeBase64UrlJwt(b64url);
  if (!bytes || bytes.byteLength < 2) return null;
  let decoded: string;
  try {
    decoded = TEXT_DECODER_FATAL.decode(bytes);
  } catch {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return null;
  }
  return parsed as Record<string, unknown>;
}

/**
 * Decodes a 3-part JWT using pure-JS base64url (browser & Node ESM compatible) and extracts ONLY the strict
 * non-sensitive allowlisted metadata (`alg`, `typ`, safe `kid`, `exp`, `iat`, `nbf`, `expIso`).
 * NEVER exposes `sub`, `email`, `name`, custom claims, or signature bytes.
 */
export function decodeJwtSafeHeaderPayload(token: string): JwtSafeMetadata | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const hPart = parts[0];
  const pPart = parts[1];
  const sPart = parts[2];
  if (!hPart || !pPart || !sPart || sPart.length < 10) return null;

  const header = decodeJsonObjectPart(hPart);
  if (!header) return null;
  const payload = decodeJsonObjectPart(pPart);
  if (!payload) return null;

  const alg = header['alg'];
  if (typeof alg !== 'string' || !/^[A-Za-z0-9_-]{2,16}$/.test(alg)) {
    return null;
  }

  const meta: JwtSafeMetadata = { alg };

  const typ = header['typ'];
  if (typeof typ === 'string' && /^[A-Za-z0-9/+._-]{1,24}$/.test(typ)) {
    meta.typ = typ;
  }

  const kid = header['kid'];
  if (
    typeof kid === 'string' &&
    /^[A-Za-z0-9._:-]{1,48}$/.test(kid) &&
    scrubRawSecrets(kid) === kid &&
    shannonEntropy(kid) < 4.2
  ) {
    meta.kid = kid;
  }

  const exp = payload['exp'];
  if (typeof exp === 'number' && Number.isFinite(exp) && Number.isInteger(exp)) {
    meta.exp = exp;
    if (exp >= 0 && exp <= 4_102_444_800) {
      meta.expIso = new Date(exp * 1000).toISOString();
    }
  }

  const iat = payload['iat'];
  if (typeof iat === 'number' && Number.isFinite(iat) && Number.isInteger(iat)) {
    meta.iat = iat;
  }

  const nbf = payload['nbf'];
  if (typeof nbf === 'number' && Number.isFinite(nbf) && Number.isInteger(nbf)) {
    meta.nbf = nbf;
  }

  return meta;
}

/**
 * Scans text for valid 3-part JSON Web Tokens in linear O(N) time.
 */
export function scanJwts(text: string, knownTypes?: ReadonlySet<string>): RawCandidate[] {
  const out: RawCandidate[] = [];
  if (text.length < 22 || !text.includes('ey')) return out;

  JWT_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = JWT_CANDIDATE_RE.exec(text)) !== null) {
    if (
      m.index >= 2 &&
      text.charCodeAt(m.index - 1) === 0x2e /* '.' */ &&
      isJwtPrefixWordCode(text.charCodeAt(m.index - 2))
    ) {
      const walkMin = Math.max(0, m.index - 1 - 320);
      let tokStart = m.index - 1;
      while (tokStart > walkMin && isEmailOrPseudoPrefixCode(text.charCodeAt(tokStart - 1))) {
        tokStart -= 1;
      }
      const prefixToken = text.slice(tokStart, m.index - 1);
      const precededByEmail = JWT_PRECEDED_EMAIL_RE.test(prefixToken);
      const precededByPseudo = /(?:^|[^A-Za-z0-9])sha256:[0-9a-f]{8}$/.test(prefixToken);
      if (!precededByEmail && !precededByPseudo) {
        continue;
      }
    }
    const full = m[0];
    const end = m.index + full.length;
    // Reject 4/5-part JWE or dotted chains UNLESS the suffix after `.` starts an email,
    // a provider secret, or a RedacTrail protected placeholder.
    if (
      end + 1 < text.length &&
      text.charCodeAt(end) === 0x2e /* '.' */ &&
      isJwtPrefixWordCode(text.charCodeAt(end + 1))
    ) {
      const suffixSlice = text.slice(end + 1, Math.min(text.length, end + 1 + 1024));
      const em = JWT_FOLLOWED_EMAIL_RE.exec(suffixSlice);
      const followedByEmail = em !== null && /\.[A-Za-z]{2,24}$/.test(em[2] ?? '');
      const followedByPlaceholder =
        !followedByEmail &&
        (suffixSlice.includes('[') ||
          suffixSlice.includes('*') ||
          suffixSlice.startsWith('sha256:')) &&
        findProtectedPlaceholderRanges(suffixSlice, knownTypes).some((r) => r.start === 0);
      const followedBySecret =
        !followedByEmail &&
        !followedByPlaceholder &&
        suffixSlice.length >= 12 &&
        scanProviderSecrets(suffixSlice, undefined, knownTypes).some((c) => c.start === 0);
      if (!followedByEmail && !followedByPlaceholder && !followedBySecret) {
        continue;
      }
    }

    const meta = decodeJwtSafeHeaderPayload(full);
    if (!meta) continue;

    const metaParts: string[] = [`alg=${meta.alg}`];
    if (meta.typ) metaParts.push(`typ=${meta.typ}`);
    if (meta.expIso) metaParts.push(`exp=${meta.expIso}`);
    else if (meta.exp !== undefined) metaParts.push(`exp=${meta.exp}`);

    out.push({
      ruleId: 'RT-SEC-JWT',
      type: 'JWT',
      provider: 'JWT',
      category: 'secret',
      title: 'JSON Web Token (JWT)',
      message: `Detected 3-part JSON Web Token (${metaParts.join(', ')}).`,
      severity: 'high',
      standards: STD_JWT_SECRET,
      remediation:
        'Revoke or expire leaked bearer JWTs and scrub Authorization headers and cookies from captured traffic.',
      start: m.index,
      end: m.index + full.length,
      rawValue: full,
      priorityTier: DETECTOR_PRIORITY.JWT,
      specificity: 10,
      confidence: 0.97,
      jwtMetadata: meta,
    });
  }

  return out;
}
