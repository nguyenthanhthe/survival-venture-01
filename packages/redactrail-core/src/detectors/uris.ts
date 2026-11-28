import { DETECTOR_PRIORITY, type RawCandidate } from '../types.js';
import { isAlreadyMaskedOrBenign } from './validators.js';

const STD_DB_SECRET: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'NIST-800-53-IA-5',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
  'ISO-27001-A.5.17',
]);

const DB_URI_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse|cockroachdb|neo4j(?:\+s)?|bolt(?:\+s)?|s?ftps?|ldaps?|smtps?):\/\/[^\s"'`<>)\]}]{4,512}/gi;

const HTTP_AUTH_URI_RE = /\bhttps?:\/\/[^\s"'`<>)\]}]{4,512}/gi;

function trimTrailingPunctuation(raw: string): string {
  let end = raw.length;
  while (end > 0) {
    const ch = raw.charAt(end - 1);
    if (ch === ',' || ch === ';' || ch === '.') {
      end -= 1;
    } else {
      break;
    }
  }
  return raw.slice(0, end);
}

/**
 * Exact RFC 3986 authority parser for credentialed URIs.
 * Handles empty username (`redis://:pass@host`), `@` inside passwords (`postgres://u:P@ss@host`),
 * and cleanly ignores emails appearing inside URL paths or query strings.
 */
function hasEmbeddedUriPassword(raw: string): boolean {
  const schemeSep = raw.indexOf('://');
  if (schemeSep <= 0) return false;
  const afterScheme = raw.slice(schemeSep + 3);

  let authEnd = afterScheme.length;
  for (let i = 0; i < afterScheme.length; i += 1) {
    const c = afterScheme.charAt(i);
    if (c === '/' || c === '?' || c === '#') {
      authEnd = i;
      break;
    }
  }

  const authority = afterScheme.slice(0, authEnd);
  const atIdx = authority.lastIndexOf('@');
  if (atIdx <= 0) return false;

  const userinfo = authority.slice(0, atIdx);
  const hostport = authority.slice(atIdx + 1);
  if (hostport.length === 0 || !/[A-Za-z0-9]/.test(hostport)) return false;

  const colonIdx = userinfo.indexOf(':');
  if (colonIdx < 0) return false;

  const password = userinfo.slice(colonIdx + 1);
  if (password.length === 0) return false;
  if (isAlreadyMaskedOrBenign(password)) return false;

  return true;
}

/**
 * Scans for credentialed database/broker URIs and HTTP Basic Auth URIs in linear O(N) time.
 */
export function scanCredentialedUris(text: string): RawCandidate[] {
  const out: RawCandidate[] = [];
  if (text.length < 10 || !text.includes('://')) return out;

  // 1. Database / Broker / Mail / Directory URIs
  {
    DB_URI_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = DB_URI_RE.exec(text)) !== null) {
      const cleaned = trimTrailingPunctuation(m[0]);
      if (!hasEmbeddedUriPassword(cleaned)) continue;
      out.push({
        ruleId: 'RT-SEC-DB-URI',
        type: 'DB_URI',
        provider: 'Database / Broker URI',
        category: 'secret',
        title: 'Credentialed Database / Service URI',
        message: 'Detected database or service connection URI containing embedded credentials.',
        severity: 'critical',
        standards: STD_DB_SECRET,
        remediation:
          'Rotate embedded database credentials immediately and inject connection secrets via environment or secret manager.',
        start: m.index,
        end: m.index + cleaned.length,
        rawValue: cleaned,
        priorityTier: DETECTOR_PRIORITY.EXPLICIT_SECRET,
        specificity: 12,
        confidence: 0.97,
      });
    }
  }

  // 2. HTTP(S) Basic Auth URIs
  {
    HTTP_AUTH_URI_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = HTTP_AUTH_URI_RE.exec(text)) !== null) {
      const cleaned = trimTrailingPunctuation(m[0]);
      if (!hasEmbeddedUriPassword(cleaned)) continue;
      out.push({
        ruleId: 'RT-SEC-HTTP-BASIC-AUTH-URI',
        type: 'HTTP_AUTH_URI',
        provider: 'HTTP Basic Auth URI',
        category: 'secret',
        title: 'HTTP(S) URI with Embedded Credentials',
        message: 'Detected HTTP(S) URL containing embedded basic-auth credentials.',
        severity: 'critical',
        standards: STD_DB_SECRET,
        remediation:
          'Remove inline credentials from HTTP(S) URLs and rotate the exposed password or access token.',
        start: m.index,
        end: m.index + cleaned.length,
        rawValue: cleaned,
        priorityTier: DETECTOR_PRIORITY.EXPLICIT_SECRET,
        specificity: 12,
        confidence: 0.96,
      });
    }
  }

  return out;
}
