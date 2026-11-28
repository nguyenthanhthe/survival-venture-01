import {
  findProtectedPlaceholderRanges,
  getStrippedSameLinePrefix,
  getStrippedSameLinePrefixWithAfterPlaceholder,
  stripProtectedPlaceholders,
} from '../redaction/placeholders.js';
import {
  DETECTOR_PRIORITY,
  type RawCandidate,
} from '../types.js';
import type { EntropyScanConfig } from './entropy.js';
import { scanJwts } from './jwt.js';
import { scanProviderSecrets } from './secretsCatalog.js';
import {
  IBAN_COUNTRY_LENGTHS,
  isValidCardIinAndLength,
  isValidIban,
  isValidIpv4,
  isValidIpv6,
  isValidLuhn,
  isValidUsSsn,
  shannonEntropy,
} from './validators.js';

export interface PiiScanContext {
  text: string;
  fieldName?: string;
  knownTypes?: ReadonlySet<string>;
  secretSpanStarts?: ReadonlySet<number>;
  secretSpanEnds?: ReadonlySet<number>;
  protectedSpanStarts?: ReadonlySet<number>;
  protectedSpanEnds?: ReadonlySet<number>;
  entropyConfig?: Partial<EntropyScanConfig>;
}

const STD_PII_GENERAL: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'NIST-800-53-SI-12',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
]);

const STD_PII_CARD: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
  'PCI-DSS-3.5',
]);

// 1. Email (allow `/` before email so emails in REST URL paths like `/users/alice@acme.com/profile` are detected)
const EMAIL_CANDIDATE_RE =
  /(?<![A-Za-z0-9._%+\-\\])([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10})(?![A-Za-z0-9-])/g;
const LEADING_EMAIL_RE =
  /^([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10})(?![A-Za-z0-9-])/;
const RETINA_ASSET_RE = /^[1-4]x\.(?:png|jpe?g|gif|webp|svg|avif|ico|bmp)$/i;
const GIT_SSH_PATH_RE = /^:[A-Za-z0-9._-]+\//;

// 2. Phone (4 disjoint linear patterns)
const PHONE_E164_COMPACT_RE =
  /(?<![A-Za-z0-9_+.\-])\+[1-9]\d{7,14}(?![A-Za-z0-9_])/g;
const PHONE_E164_FMT_RE =
  /(?<![A-Za-z0-9_+.\-])\+[1-9]\d{0,2}(?:[ \-.]?\(\d{1,4}\)[ \-.]?\d{1,8}(?:[ \-.]\d{1,8}){1,3}|(?:[ \-.]\d{1,10}){1,5})(?![A-Za-z0-9_])/g;
const PHONE_US_PAREN_RE =
  /(?<![A-Za-z0-9_.\-])(?:1[ \-.])?\([2-9]\d{2}\)[ \-.]?[2-9]\d{2}[ \-.]\d{4}(?![A-Za-z0-9_.\-])/g;
const PHONE_US_SEP_RE =
  /(?<![A-Za-z0-9_.\-/])(?:1[ \-.])?[2-9]\d{2}[ \-.][2-9]\d{2}[ \-.]\d{4}(?![A-Za-z0-9_.\-/])/g;
const PHONE_CONTEXT_RE = /\b(?:phone|tel|telephone|mobile|cell|fax|sms|whatsapp|contact)\b/i;

// 3. IPv4
const IPV4_CANDIDATE_RE =
  /(?<![A-Za-z0-9._])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![A-Za-z0-9_])/g;
const VERSION_PREFIX_RE = /(?:version|ver|release|pkg|semver|tag|@)\s*[:=]?\s*["']?$/i;

// 4. IPv6
const IPV6_CANDIDATE_RE =
  /(?<![A-Za-z0-9_.:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}\.\d{1,3}\.\d{1,3})?(?![A-Za-z0-9_.:])/g;

// 5. Credit Card
const CREDIT_CARD_CANDIDATE_RE =
  /(?<![A-Za-z0-9.\-])\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?(?![A-Za-z0-9.\-])|(?<![A-Za-z0-9.\-])\d{4}[ -]\d{6}[ -]\d{4,5}(?![A-Za-z0-9.\-])|(?<![A-Za-z0-9.\-])\d{13,19}(?![A-Za-z0-9.\-])/g;

// 6. IBAN prefix scanner
const IBAN_HEAD_RE = /(?<![A-Za-z0-9])([A-Z]{2})(\d{2})(?=[ A-Z0-9])/g;

// 7. US SSN
const SSN_HYPHEN_RE = /(?<![A-Za-z0-9\-])(\d{3})-(\d{2})-(\d{4})(?![A-Za-z0-9\-])/g;
const SSN_CONTEXTUAL_RE = /(?<![A-Za-z0-9])(\d{3} \d{2} \d{4}|\d{9})(?![A-Za-z0-9])/g;
const SSN_CONTEXT_KEY_RE =
  /\b(?:ssn|social[ _-]?sec(?:urity)?(?:[ _-]?num(?:ber)?)?|tax[ _-]?id|tin)\b/i;

// 8. MAC Address
const MAC_IEEE_RE =
  /(?<![A-Za-z0-9:\-])[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}(?![A-Za-z0-9:\-])/g;
const MAC_CISCO_RE =
  /(?<![A-Za-z0-9.])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![A-Za-z0-9.])/g;

const LEADING_OPAQUE_SECRET_RE = /^[A-Za-z0-9_+/\-]{12,510}={0,2}(?![A-Za-z0-9_+/=\-])/;
const EMAIL_SECRET_FIELD_RE =
  /(?:secret|token|password|passwd|pwd|apikey|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|signing[_-]?key|webhook[_-]?secret|encryption[_-]?key|master[_-]?key|dsn|auth|authorization|bearer|credential|credentials|db[_-]?pass|passphrase|session[_-]?key|hmac|x-api-key|x-auth-token)/i;
const EMAIL_PURE_HEX_HASH_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i;
const EMAIL_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function startsWithHighEntropyOpaqueToken(
  suffixSlice: string,
  hasSecretFieldContext: boolean,
  entropyConfig?: Partial<EntropyScanConfig>,
): boolean {
  if (entropyConfig?.enabled === false) return false;
  const threshold = entropyConfig?.threshold ?? 4.2;
  const minLength = entropyConfig?.minLength ?? 20;
  const contextualBoost = entropyConfig?.contextualBoost ?? 0.7;
  const ctxMinLen = Math.min(minLength, 12);
  const standaloneMinLen = Math.max(12, minLength);
  const effectiveMinLen = hasSecretFieldContext ? ctxMinLen : standaloneMinLen;
  if (suffixSlice.length < effectiveMinLen) return false;
  const m = LEADING_OPAQUE_SECRET_RE.exec(suffixSlice);
  if (!m) return false;
  const tok = m[0];
  if (tok.length < effectiveMinLen) return false;

  // Exclude benign pure hex hashes and UUIDs in standalone mode (aligned with Stage-2 entropy.ts)
  if (!hasSecretFieldContext) {
    if (EMAIL_PURE_HEX_HASH_RE.test(tok)) return false;
    const strippedPrefixUuid = tok.replace(/^[a-z]{2,8}-/i, '');
    if (EMAIL_UUID_RE.test(tok) || EMAIL_UUID_RE.test(strippedPrefixUuid)) return false;
  }

  let hasUpper = false;
  let hasLower = false;
  let hasDigit = false;
  let hasSymbol = false;
  for (let i = 0; i < tok.length; i += 1) {
    const c = tok.charCodeAt(i);
    if (c >= 65 && c <= 90) hasUpper = true;
    else if (c >= 97 && c <= 122) hasLower = true;
    else if (c >= 48 && c <= 57) hasDigit = true;
    else hasSymbol = true;
  }
  const classes =
    (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);

  // Exclude pure-alpha words and snake/kebab-case pure-alpha identifiers without digits in standalone mode
  if (!hasSecretFieldContext) {
    if (!hasDigit && !hasSymbol) return false;
    if (!hasDigit && /^[a-z]+(?:[_-][a-z]+)+$/i.test(tok)) return false;
  }

  const entropy = shannonEntropy(tok);
  if (hasSecretFieldContext) {
    const ctxThreshold = Math.max(3.0, threshold - contextualBoost);
    return tok.length >= ctxMinLen && classes >= 2 && entropy >= ctxThreshold;
  }
  return (
    (tok.length >= standaloneMinLen && classes >= 3 && entropy >= threshold) ||
    (tok.length >= 28 && classes >= 2 && entropy >= threshold + 0.3)
  );
}

function scanEmails(
  text: string,
  out: RawCandidate[],
  knownTypes?: ReadonlySet<string>,
  secretSpanStarts?: ReadonlySet<number>,
  secretSpanEnds?: ReadonlySet<number>,
  piiSpanStarts?: ReadonlySet<number>,
  protectedSpanStarts?: ReadonlySet<number>,
  protectedSpanEnds?: ReadonlySet<number>,
  cleanFieldName?: string,
  entropyConfig?: Partial<EntropyScanConfig>,
): void {
  if (text.length < 6 || !text.includes('@')) return;
  let localProtectedStarts = protectedSpanStarts;
  let localProtectedEnds = protectedSpanEnds;
  if (
    (localProtectedStarts === undefined || localProtectedEnds === undefined) &&
    (text.includes('[') || text.includes('*') || text.includes('sha256:'))
  ) {
    const ranges = findProtectedPlaceholderRanges(text, knownTypes);
    if (ranges.length > 0) {
      const s = new Set<number>();
      const e = new Set<number>();
      for (let i = 0; i < ranges.length; i += 1) {
        const r = ranges[i];
        if (r) {
          s.add(r.start);
          e.add(r.end);
        }
      }
      if (localProtectedStarts === undefined) localProtectedStarts = s;
      if (localProtectedEnds === undefined) localProtectedEnds = e;
    }
  }
  const hasSecretFieldCtx =
    cleanFieldName !== undefined && EMAIL_SECRET_FIELD_RE.test(cleanFieldName);

  const seenStarts = new Set<number>();
  const pendingEmailStarts: number[] = [];

  const enqueueStart = (pos: number): void => {
    if (pos > 0 && pos < text.length && !seenStarts.has(pos)) {
      pendingEmailStarts.push(pos);
    }
  };

  const processEmailMatch = (start: number, local: string, domain: string): void => {
    if (seenStarts.has(start)) return;
    seenStarts.add(start);
    const full = `${local}@${domain}`;
    const end = start + full.length;

    if (local.length > 64 || domain.length > 253) return;
    if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return;
    if (/REDACTED/i.test(local) || /REDACTED/i.test(domain)) return;
    if (RETINA_ASSET_RE.test(domain)) return;

    // Ignore pre-masked email local parts like `a****h@meridian-pay.io`, `john****ab@domain.io`, or
    // Markdown-bold `**a****h@meridian-pay.io**` (bounded 1..4-char alphanumeric prefix + **+ + 1..2-char
    // suffix@domain) while still detecting raw emails preceded by punctuated/long prefixes (`host.****ab@acme.io`,
    // `foo-****ab@acme.io`, `ref_****a@acme.io`, `prefix****ab@acme.io`) or wrapped in asterisks (`****a@acme.io****`).
    if (start >= 3 && text.charCodeAt(start - 1) === 0x2a /* '*' */) {
      let starStart = start - 1;
      while (starStart > 0 && text.charCodeAt(starStart - 1) === 0x2a) starStart -= 1;
      if (start - starStart >= 2 && starStart > 0 && local.length <= 2) {
        let prefixStart = starStart;
        while (prefixStart > 0) {
          const ch = text.charCodeAt(prefixStart - 1);
          const isAlnum =
            (ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
          if (!isAlnum) break;
          prefixStart -= 1;
        }
        const prefixLen = starStart - prefixStart;
        if (prefixLen >= 1 && prefixLen <= 4) {
          const prevBeforePrefix = prefixStart > 0 ? text.charAt(prefixStart - 1) : '';
          const cleanLeftBoundary =
            prefixStart === 0 || !/[A-Za-z0-9._%+\-]/.test(prevBeforePrefix);
          if (cleanLeftBoundary) {
            const hasTrailingBold = text.slice(end, end + 2) === '**';
            const isSymmetricMarkdownBold =
              hasTrailingBold &&
              prefixStart >= 2 &&
              text.slice(prefixStart - 2, prefixStart) === '**' &&
              (prefixStart === 2 || text.charCodeAt(prefixStart - 3) !== 0x2a) &&
              text.charCodeAt(end + 2) !== 0x2a;
            if (!hasTrailingBold || isSymmetricMarkdownBold) {
              return;
            }
          }
        }
      }
    }

    const labels = domain.split('.');
    if (labels.length < 2) return;

    // Trim trailing `.EMAIL` / `.SECRET` / `.PII` / `.<placeholder>` label(s) (e.g.
    // `alice@acme.com.bob@acme.com`, `alice@acme.com.AKIA...`, `alice@acme.com.sl.<80chars>`,
    // `alice@acme.com.eyJ...`, `alice@acme.com.482-73-9104`, `alice@acme.com.DE89...`,
    // `alice@acme.com.<high-entropy>`, `alice@acme.com.<custom>`, `alice@acme.com.AKIA****3T2S`)
    // whenever >= 2 valid domain labels with an alphabetic TLD remain AND the suffix right after `.`
    // starts another valid email, a Stage-1/PII/custom/high-entropy token, or a RedacTrail
    // placeholder (zero FP on `user@sub.host123` and `user@a.b.host123`).
    let effectiveLabels = labels;
    let effectiveDomain = domain;
    let effectiveFull = full;
    let effectiveEnd = end;

    if (labels.length >= 3) {
      const domainStart = start + local.length + 1;
      const dotPositions: number[] = [];
      for (let i = 0; i < domain.length; i += 1) {
        if (domain.charCodeAt(i) === 0x2e /* '.' */) {
          dotPositions.push(domainStart + i);
        }
      }
      let trimmedKeepCount = -1;

      // Pass A0: Dot-chained email (`alice@acme.com.bob@acme.com`) where EMAIL_CANDIDATE_RE
      // swallowed `.bob` right up to the second `@`.
      if (end < text.length && text.charCodeAt(end) === 0x40 /* '@' */) {
        for (let keepCount = labels.length - 1; keepCount >= 2; keepCount -= 1) {
          const candidateTld = labels[keepCount - 1] ?? '';
          if (!/^[A-Za-z]{2,24}$/.test(candidateTld)) continue;
          const dotPos = dotPositions[keepCount - 1];
          if (dotPos === undefined) continue;
          const suffixStart = dotPos + 1;
          const suffixSlice = text.slice(suffixStart, Math.min(text.length, suffixStart + 320));
          const em = LEADING_EMAIL_RE.exec(suffixSlice);
          if (em && em[2] && /\.[A-Za-z]{2,24}$/.test(em[2])) {
            trimmedKeepCount = keepCount;
            enqueueStart(suffixStart);
            break;
          }
        }
      }

      // Pass A: Exact Stage-1 secret, JWT, custom rule, PII, or placeholder starts
      if (trimmedKeepCount < 0) {
        for (let keepCount = labels.length - 1; keepCount >= 2; keepCount -= 1) {
          const candidateTld = labels[keepCount - 1] ?? '';
          if (!/^[A-Za-z]{2,24}$/.test(candidateTld)) continue;
          const dotPos = dotPositions[keepCount - 1];
          if (dotPos === undefined) continue;
          const suffixStart = dotPos + 1;
          let exactMatch =
            (secretSpanStarts !== undefined && secretSpanStarts.has(suffixStart)) ||
            (piiSpanStarts !== undefined && piiSpanStarts.has(suffixStart)) ||
            (localProtectedStarts !== undefined && localProtectedStarts.has(suffixStart));
          if (!exactMatch && secretSpanStarts === undefined) {
            const suffixSlice = text.slice(suffixStart, Math.min(text.length, suffixStart + 1024));
            if (
              (suffixSlice.length >= 12 &&
                scanProviderSecrets(suffixSlice, undefined, knownTypes).some((c) => c.start === 0)) ||
              (suffixSlice.length >= 22 &&
                suffixSlice.startsWith('ey') &&
                scanJwts(suffixSlice, knownTypes).some((c) => c.start === 0))
            ) {
              exactMatch = true;
            }
          }
          if (exactMatch) {
            trimmedKeepCount = keepCount;
            break;
          }
        }
      }

      // Pass B: Standalone high-entropy opaque token suffix (only when no exact email/Stage-1/PII/placeholder matched)
      if (trimmedKeepCount < 0) {
        for (let keepCount = labels.length - 1; keepCount >= 2; keepCount -= 1) {
          const candidateTld = labels[keepCount - 1] ?? '';
          if (!/^[A-Za-z]{2,24}$/.test(candidateTld)) continue;
          const dotPos = dotPositions[keepCount - 1];
          if (dotPos === undefined) continue;
          const suffixStart = dotPos + 1;
          const suffixSlice = text.slice(suffixStart, Math.min(text.length, suffixStart + 1024));
          if (startsWithHighEntropyOpaqueToken(suffixSlice, hasSecretFieldCtx, entropyConfig)) {
            trimmedKeepCount = keepCount;
            break;
          }
        }
      }

      if (trimmedKeepCount >= 2) {
        effectiveLabels = labels.slice(0, trimmedKeepCount);
        effectiveDomain = effectiveLabels.join('.');
        effectiveFull = `${local}@${effectiveDomain}`;
        effectiveEnd = start + effectiveFull.length;
      }
    }

    if (RETINA_ASSET_RE.test(effectiveDomain)) return;

    // Reject SSH git remotes: git@github.com:org/repo.git
    if (local.toLowerCase() === 'git' && GIT_SSH_PATH_RE.test(text.slice(effectiveEnd, effectiveEnd + 64))) {
      return;
    }

    if (effectiveLabels.length < 2) return;
    let labelsValid = true;
    for (let i = 0; i < effectiveLabels.length; i += 1) {
      const lbl = effectiveLabels[i];
      if (!lbl || lbl.length > 63 || lbl.startsWith('-') || lbl.endsWith('-')) {
        labelsValid = false;
        break;
      }
    }
    if (!labelsValid) return;

    const tld = effectiveLabels[effectiveLabels.length - 1] ?? '';
    if (!/^[A-Za-z]{2,24}$/.test(tld)) return;

    out.push({
      ruleId: 'RT-PII-EMAIL',
      type: 'EMAIL',
      category: 'pii',
      title: 'Email Address',
      message: 'Detected email address (PII).',
      severity: 'medium',
      standards: STD_PII_GENERAL,
      remediation: 'Mask, tokenize, or pseudonymize personal email addresses before sharing or logging.',
      start,
      end: effectiveEnd,
      rawValue: effectiveFull,
      priorityTier: DETECTOR_PRIORITY.PII,
      specificity: 5,
      confidence: 0.95,
    });
  };

  EMAIL_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = EMAIL_CANDIDATE_RE.exec(text)) !== null) {
    processEmailMatch(m.index, m[1] ?? '', m[2] ?? '');
  }

  // Also check emails dot-chained immediately AFTER a Stage-1 secret/JWT/placeholder span
  // (e.g. `<JWT>.alice@acme.com`, `AKIA....alice@acme.com`, `eyJ****.****.****.alice@acme.com`)
  if (secretSpanEnds !== undefined) {
    for (const endPos of secretSpanEnds) {
      if (endPos + 1 < text.length && text.charCodeAt(endPos) === 0x2e /* '.' */) {
        enqueueStart(endPos + 1);
      }
    }
  } else if (text.includes('ey') && text.includes('.')) {
    const jwts = scanJwts(text, knownTypes);
    for (let i = 0; i < jwts.length; i += 1) {
      const j = jwts[i];
      if (j && j.end + 1 < text.length && text.charCodeAt(j.end) === 0x2e /* '.' */) {
        enqueueStart(j.end + 1);
      }
    }
  }
  if (localProtectedEnds !== undefined) {
    for (const endPos of localProtectedEnds) {
      if (endPos + 1 < text.length && text.charCodeAt(endPos) === 0x2e /* '.' */) {
        enqueueStart(endPos + 1);
      }
    }
  }

  for (let i = 0; i < pendingEmailStarts.length; i += 1) {
    const pos = pendingEmailStarts[i]!;
    if (seenStarts.has(pos)) continue;
    const slice = text.slice(pos, Math.min(text.length, pos + 320));
    const em = LEADING_EMAIL_RE.exec(slice);
    if (em && em[1] && em[2]) {
      processEmailMatch(pos, em[1], em[2]);
    }
  }
}

function isValidNanpTen(ten: string): boolean {
  if (ten.length !== 10) return false;
  const npa0 = ten.charCodeAt(0) - 48;
  const nxx0 = ten.charCodeAt(3) - 48;
  if (npa0 < 2 || npa0 > 9 || nxx0 < 2 || nxx0 > 9) return false;
  // Reject N11 service codes (911, 411, 211, etc.)
  if (ten.charAt(1) === '1' && ten.charAt(2) === '1') return false;
  if (ten.charAt(4) === '1' && ten.charAt(5) === '1') return false;
  return true;
}

function scanPhones(
  text: string,
  cleanFieldName: string | undefined,
  out: RawCandidate[],
  knownTypes?: ReadonlySet<string>,
): void {
  if (text.length < 9) return;
  const pushPhone = (start: number, end: number, raw: string) => {
    out.push({
      ruleId: 'RT-PII-PHONE',
      type: 'PHONE',
      category: 'pii',
      title: 'Phone Number',
      message: 'Detected telephone number (PII).',
      severity: 'medium',
      standards: STD_PII_GENERAL,
      remediation: 'Mask or tokenize personal phone numbers prior to external sharing or analytics.',
      start,
      end,
      rawValue: raw,
      priorityTier: DETECTOR_PRIORITY.PII,
      specificity: 2,
      confidence: 0.85,
    });
  };

  // 2A. Compact E.164
  if (text.includes('+')) {
    PHONE_E164_COMPACT_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PHONE_E164_COMPACT_RE.exec(text)) !== null) {
      const full = m[0];
      const digits = full.slice(1);
      if (digits.length < 8 || digits.length > 15) continue;
      if (/^(\d)\1+$/.test(digits)) continue;
      if (digits.startsWith('1') && digits.length === 11 && !isValidNanpTen(digits.slice(1))) {
        continue;
      }
      pushPhone(m.index, m.index + full.length, full);
    }

    // 2B. Formatted E.164
    PHONE_E164_FMT_RE.lastIndex = 0;
    while ((m = PHONE_E164_FMT_RE.exec(text)) !== null) {
      let full = m[0];
      const start = m.index;

      // Reject positive decimal numbers like +1.23456789
      const dotCount = (full.match(/\./g) ?? []).length;
      if (dotCount === 1 && !full.includes(' ') && !full.includes('-') && !full.includes('(')) {
        continue;
      }
      // Reject dotted version-like strings like +1.2.3.4
      if (dotCount >= 2 && !full.includes(' ') && !full.includes('-')) {
        const segs = full.slice(1).split('.');
        if (segs.every((s) => s.length <= 2)) continue;
      }

      // Trim trailing space-delimited token(s) on NANP +1 formatted numbers (e.g. "+1 415 555 0199 2026")
      if (/^\+1[ \-.(]/.test(full)) {
        let digitsNow = full.replace(/\D/g, '');
        while (digitsNow.length > 11 && full.includes(' ')) {
          const lastSpace = full.lastIndexOf(' ');
          if (lastSpace <= 0) break;
          full = full.slice(0, lastSpace);
          digitsNow = full.replace(/\D/g, '');
        }
        if (digitsNow.length !== 11 || !isValidNanpTen(digitsNow.slice(1))) {
          continue;
        }
      }

      const digits = full.replace(/\D/g, '');
      if (digits.length < 8 || digits.length > 15) continue;
      if (/^(\d)\1+$/.test(digits)) continue;

      pushPhone(start, start + full.length, full);
    }
  }

  // 2C. US parenthesized
  if (text.includes('(')) {
    PHONE_US_PAREN_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PHONE_US_PAREN_RE.exec(text)) !== null) {
      const full = m[0];
      const digits = full.replace(/\D/g, '');
      const ten = digits.length === 11 ? digits.slice(1) : digits;
      if (!isValidNanpTen(ten)) continue;
      pushPhone(m.index, m.index + full.length, full);
    }
  }

  // 2D. US separated 3-3-4
  {
    PHONE_US_SEP_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = PHONE_US_SEP_RE.exec(text)) !== null) {
      const full = m[0];
      const digits = full.replace(/\D/g, '');
      const ten = digits.length === 11 ? digits.slice(1) : digits;
      if (!isValidNanpTen(ten)) continue;

      // Enforce consistent separator between NPA-NXX-XXXX (reject mixed 415-555.0199)
      const tail = digits.length === 11 ? full.slice(2) : full;
      const sep1 = tail.charAt(3);
      const sep2 = tail.charAt(7);
      if (sep1 !== sep2) continue;

      // Guard space-only numbers against numeric table columns unless phone context exists
      if (sep1 === ' ') {
        const before = text.slice(Math.max(0, m.index - 2), m.index);
        const after = text.slice(m.index + full.length, m.index + full.length + 2);
        const flankedByDigits = /\d $/.test(before) || /^ \d/.test(after);
        if (flankedByDigits) {
          const { afterLastPlaceholder: cleanPrefix } =
            getStrippedSameLinePrefixWithAfterPlaceholder(text, m.index, 40, knownTypes);
          const hasCtx =
            (cleanFieldName !== undefined && PHONE_CONTEXT_RE.test(cleanFieldName)) ||
            PHONE_CONTEXT_RE.test(cleanPrefix);
          if (!hasCtx) continue;
        }
      }

      pushPhone(m.index, m.index + full.length, full);
    }
  }
}

function scanIpv4(
  text: string,
  cleanFieldName: string | undefined,
  out: RawCandidate[],
  knownTypes?: ReadonlySet<string>,
  secretSpanStarts?: ReadonlySet<number>,
  protectedSpanStarts?: ReadonlySet<number>,
  entropyConfig?: Partial<EntropyScanConfig>,
): void {
  if (text.length < 7 || !text.includes('.')) return;
  let localProtectedStarts = protectedSpanStarts;
  let computedLocalProtected = protectedSpanStarts !== undefined;
  const hasSecretFieldCtx =
    cleanFieldName !== undefined && EMAIL_SECRET_FIELD_RE.test(cleanFieldName);

  IPV4_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IPV4_CANDIDATE_RE.exec(text)) !== null) {
    const full = m[0];
    if (!isValidIpv4(full)) continue;

    const start = m.index;
    const end = start + full.length;

    // Reject dotted chains like `1.2.3.4.5` or `10.20.30.40.example.com`, allowing `.`
    // followed by alphanumeric ONLY when `end + 1` starts a known Stage-1 secret/JWT/custom,
    // high-entropy opaque token, or RedacTrail protected placeholder.
    if (
      end + 1 < text.length &&
      text.charCodeAt(end) === 0x2e /* '.' */ &&
      isAsciiAlnum(text.charCodeAt(end + 1))
    ) {
      if (
        !computedLocalProtected &&
        (text.includes('[') || text.includes('*') || text.includes('sha256:'))
      ) {
        computedLocalProtected = true;
        const ranges = findProtectedPlaceholderRanges(text, knownTypes);
        if (ranges.length > 0) {
          const s = new Set<number>();
          for (let i = 0; i < ranges.length; i += 1) {
            const r = ranges[i];
            if (r) s.add(r.start);
          }
          localProtectedStarts = s;
        }
      }
      const suffixStart = end + 1;
      let allowedDotSuffix =
        (secretSpanStarts !== undefined && secretSpanStarts.has(suffixStart)) ||
        (localProtectedStarts !== undefined && localProtectedStarts.has(suffixStart));
      if (!allowedDotSuffix) {
        const suffixSlice = text.slice(suffixStart, Math.min(text.length, suffixStart + 1024));
        if (
          secretSpanStarts === undefined &&
          ((suffixSlice.length >= 12 &&
            scanProviderSecrets(suffixSlice, undefined, knownTypes).some((c) => c.start === 0)) ||
            (suffixSlice.length >= 22 &&
              suffixSlice.startsWith('ey') &&
              scanJwts(suffixSlice, knownTypes).some((c) => c.start === 0)))
        ) {
          allowedDotSuffix = true;
        } else if (
          startsWithHighEntropyOpaqueToken(suffixSlice, hasSecretFieldCtx, entropyConfig)
        ) {
          allowedDotSuffix = true;
        }
      }
      if (!allowedDotSuffix) continue;
    }

    // Reject prerelease version strings like 1.2.3.4-beta / 1.2.3.4-rc1
    if (/^-[A-Za-z]/.test(text.slice(end, end + 8))) continue;

    // Reject explicit version context
    if (cleanFieldName && /version/i.test(cleanFieldName)) continue;
    const prefix = getStrippedSameLinePrefix(text, start, 32, knownTypes);
    if (VERSION_PREFIX_RE.test(prefix)) continue;

    out.push({
      ruleId: 'RT-PII-IPV4',
      type: 'IPV4',
      category: 'pii',
      title: 'IPv4 Address',
      message: 'Detected IPv4 network address.',
      severity: 'low',
      standards: STD_PII_GENERAL,
      remediation: 'Mask or tokenize client/internal IPv4 addresses before sharing logs externally.',
      start,
      end,
      rawValue: full,
      priorityTier: DETECTOR_PRIORITY.PII,
      specificity: 3,
      confidence: 0.9,
    });
  }
}

function scanIpv6(text: string, out: RawCandidate[]): void {
  if (text.length < 3 || !text.includes(':')) return;
  IPV6_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IPV6_CANDIDATE_RE.exec(text)) !== null) {
    const full = m[0];
    if (!isValidIpv6(full)) continue;
    out.push({
      ruleId: 'RT-PII-IPV6',
      type: 'IPV6',
      category: 'pii',
      title: 'IPv6 Address',
      message: 'Detected IPv6 network address.',
      severity: 'low',
      standards: STD_PII_GENERAL,
      remediation: 'Mask or tokenize IPv6 addresses before sharing telemetry or logs.',
      start: m.index,
      end: m.index + full.length,
      rawValue: full,
      priorityTier: DETECTOR_PRIORITY.PII,
      specificity: 4,
      confidence: 0.92,
    });
  }
}

function scanCreditCards(text: string, out: RawCandidate[]): void {
  if (text.length < 13) return;
  CREDIT_CARD_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CREDIT_CARD_CANDIDATE_RE.exec(text)) !== null) {
    let full = m[0];
    const start = m.index;

    // Reject mixed separators (space AND hyphen in same candidate)
    if (full.includes(' ') && full.includes('-')) continue;

    let digits = full.replace(/\D/g, '');
    let valid = isValidCardIinAndLength(digits) && isValidLuhn(digits);

    // Space-separated card + trailing 1..3 digit CVC rescue (e.g. "4532 0151 1283 0366 123")
    if (!valid && full.includes(' ') && !full.includes('-')) {
      const trimmedMatch = /^(\d{4} \d{4} \d{4} \d{4}) \d{1,3}$/.exec(full);
      if (trimmedMatch?.[1]) {
        const candidateCard = trimmedMatch[1];
        const candidateDigits = candidateCard.replace(/\D/g, '');
        if (isValidCardIinAndLength(candidateDigits) && isValidLuhn(candidateDigits)) {
          full = candidateCard;
          digits = candidateDigits;
          valid = true;
        }
      }
    }

    if (!valid) continue;

    out.push({
      ruleId: 'RT-PII-CREDIT-CARD',
      type: 'CREDIT_CARD',
      category: 'pii',
      title: 'Payment Card Number (Luhn Verified)',
      message: 'Detected Luhn-verified payment card number (PAN).',
      severity: 'high',
      standards: STD_PII_CARD,
      remediation: 'Remove raw payment card numbers immediately to comply with PCI-DSS and data-protection rules.',
      start,
      end: start + full.length,
      rawValue: full,
      priorityTier: DETECTOR_PRIORITY.PII,
      specificity: 4,
      confidence: 0.98,
    });
  }
}

function isUpperAlnum(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90);
}

function isAsciiAlnum(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122)
  );
}

function scanIbans(text: string, out: RawCandidate[]): void {
  if (text.length < 15) return;
  const re = IBAN_HEAD_RE;
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const country = m[1] ?? '';
    const checkStr = m[2] ?? '';
    const expectedLen = IBAN_COUNTRY_LENGTHS[country];
    if (expectedLen === undefined) continue;
    const checkNum = Number(checkStr);
    if (checkNum < 2 || checkNum > 98) continue;

    const start = m.index;
    const remainingNeeded = expectedLen - 4;
    let pos = start + 4;
    let consumed = 0;

    if (pos < text.length && text.charCodeAt(pos) === 0x20 /* ' ' */) {
      // ISO 13616 §6.2 paper format: groups of 4 separated by single space + trailing 1..4 chars
      let validPaper = true;
      while (consumed < remainingNeeded) {
        if (pos >= text.length || text.charCodeAt(pos) !== 0x20) {
          validPaper = false;
          break;
        }
        pos += 1;
        const groupLen = Math.min(4, remainingNeeded - consumed);
        for (let k = 0; k < groupLen; k += 1) {
          if (pos >= text.length || !isUpperAlnum(text.charCodeAt(pos))) {
            validPaper = false;
            break;
          }
          pos += 1;
          consumed += 1;
        }
        if (!validPaper) break;
      }
      if (!validPaper || consumed !== remainingNeeded) continue;
    } else {
      // Electronic format (contiguous uppercase alphanumerics)
      let validElectronic = true;
      while (consumed < remainingNeeded) {
        if (pos >= text.length || !isUpperAlnum(text.charCodeAt(pos))) {
          validElectronic = false;
          break;
        }
        pos += 1;
        consumed += 1;
      }
      if (!validElectronic || consumed !== remainingNeeded) continue;
    }

    // Verify right boundary is not immediately followed by alphanumeric
    if (pos < text.length && isAsciiAlnum(text.charCodeAt(pos))) {
      continue;
    }

    const raw = text.slice(start, pos);
    if (!isValidIban(raw)) continue;

    out.push({
      ruleId: 'RT-PII-IBAN',
      type: 'IBAN',
      category: 'pii',
      title: 'International Bank Account Number (IBAN)',
      message: 'Detected ISO 7064 Mod-97 validated IBAN.',
      severity: 'high',
      standards: STD_PII_GENERAL,
      remediation: 'Mask or tokenize IBAN bank account identifiers before sharing or archiving.',
      start,
      end: pos,
      rawValue: raw,
      priorityTier: DETECTOR_PRIORITY.PII,
      specificity: 4,
      confidence: 0.98,
    });

    re.lastIndex = pos;
  }
}

function scanSsns(
  text: string,
  cleanFieldName: string | undefined,
  out: RawCandidate[],
  knownTypes?: ReadonlySet<string>,
): void {
  if (text.length < 9) return;
  const pushSsn = (start: number, end: number, raw: string, confidence: number) => {
    out.push({
      ruleId: 'RT-PII-SSN',
      type: 'SSN',
      category: 'pii',
      title: 'US Social Security Number',
      message: 'Detected SSA-validated US Social Security Number.',
      severity: 'high',
      standards: STD_PII_GENERAL,
      remediation: 'Redact or tokenize Social Security Numbers before storage or transmission.',
      start,
      end,
      rawValue: raw,
      priorityTier: DETECTOR_PRIORITY.PII,
      specificity: 3,
      confidence,
    });
  };

  // 7A. Standalone hyphenated XXX-XX-XXXX
  if (text.includes('-')) {
    SSN_HYPHEN_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = SSN_HYPHEN_RE.exec(text)) !== null) {
      const full = m[0];
      if (!isValidUsSsn(full)) continue;
      pushSsn(m.index, m.index + full.length, full, 0.94);
    }
  }

  // 7B. Contextual spaced/compact (requires SSN context in placeholder-stripped fieldName or preceding 48 chars)
  {
    SSN_CONTEXTUAL_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = SSN_CONTEXTUAL_RE.exec(text)) !== null) {
      const full = m[0];
      if (!isValidUsSsn(full)) continue;
      const { afterLastPlaceholder: cleanPrefix } =
        getStrippedSameLinePrefixWithAfterPlaceholder(text, m.index, 48, knownTypes);
      const hasContext =
        (cleanFieldName !== undefined && SSN_CONTEXT_KEY_RE.test(cleanFieldName)) ||
        SSN_CONTEXT_KEY_RE.test(cleanPrefix);
      if (!hasContext) continue;
      pushSsn(m.index, m.index + full.length, full, 0.9);
    }
  }
}

function scanMacAddresses(text: string, out: RawCandidate[]): void {
  if (text.length < 14) return;
  const pushMac = (start: number, end: number, raw: string) => {
    out.push({
      ruleId: 'RT-PII-MAC',
      type: 'MAC_ADDRESS',
      category: 'pii',
      title: 'Hardware MAC Address',
      message: 'Detected network interface MAC address.',
      severity: 'low',
      standards: STD_PII_GENERAL,
      remediation: 'Mask or tokenize device MAC addresses when sharing diagnostic logs.',
      start,
      end,
      rawValue: raw,
      priorityTier: DETECTOR_PRIORITY.PII,
      specificity: 2,
      confidence: 0.9,
    });
  };

  // IEEE 802 colon or hyphen (uniform separator)
  if (text.includes(':') || text.includes('-')) {
    MAC_IEEE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = MAC_IEEE_RE.exec(text)) !== null) {
      const full = m[0];
      if (full.includes(':') && full.includes('-')) continue;
      pushMac(m.index, m.index + full.length, full);
    }
  }

  // Cisco dotted 3-hextet
  if (text.includes('.')) {
    MAC_CISCO_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = MAC_CISCO_RE.exec(text)) !== null) {
      const full = m[0];
      pushMac(m.index, m.index + full.length, full);
    }
  }
}

/**
 * Runs all 8 RT-03 checksum-validated and structurally-validated PII detectors in linear O(N) time.
 */
export function scanPii(ctx: PiiScanContext): RawCandidate[] {
  const out: RawCandidate[] = [];
  if (ctx.text.length === 0) return out;
  const cleanFieldName =
    ctx.fieldName !== undefined
      ? stripProtectedPlaceholders(ctx.fieldName, ctx.knownTypes)
      : undefined;
  scanPhones(ctx.text, cleanFieldName, out, ctx.knownTypes);
  scanIpv4(
    ctx.text,
    cleanFieldName,
    out,
    ctx.knownTypes,
    ctx.secretSpanStarts,
    ctx.protectedSpanStarts,
    ctx.entropyConfig,
  );
  scanIpv6(ctx.text, out);
  scanCreditCards(ctx.text, out);
  scanIbans(ctx.text, out);
  scanSsns(ctx.text, cleanFieldName, out, ctx.knownTypes);
  scanMacAddresses(ctx.text, out);

  let piiSpanStarts: Set<number> | undefined;
  if (out.length > 0 && ctx.text.includes('@')) {
    piiSpanStarts = new Set<number>();
    for (let i = 0; i < out.length; i += 1) {
      const c = out[i];
      if (c) piiSpanStarts.add(c.start);
    }
  }
  scanEmails(
    ctx.text,
    out,
    ctx.knownTypes,
    ctx.secretSpanStarts,
    ctx.secretSpanEnds,
    piiSpanStarts,
    ctx.protectedSpanStarts,
    ctx.protectedSpanEnds,
    cleanFieldName,
    ctx.entropyConfig,
  );
  return out;
}
