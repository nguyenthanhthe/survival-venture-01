import {
  findProtectedPlaceholderRanges,
  getCollapsedSameLinePrefix,
  getStrippedSameLinePrefix,
  isRedactedPlaceholder,
  stripProtectedPlaceholders,
  type ProtectedRange,
} from '../redaction/placeholders.js';
import { DETECTOR_PRIORITY, type RawCandidate } from '../types.js';
import { isAlreadyMaskedOrBenign, shannonEntropy } from './validators.js';

export interface EntropyScanConfig {
  enabled: boolean;
  threshold: number;
  minLength: number;
  contextualBoost: number;
}

export const DEFAULT_ENTROPY_CONFIG: Readonly<EntropyScanConfig> = Object.freeze({
  enabled: true,
  threshold: 4.2,
  minLength: 20,
  contextualBoost: 0.7,
});

const STD_ENTROPY: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'NIST-800-53-IA-5',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
]);

// Pass A: opaque token candidates (restrict `=` strictly to optional trailing base64 padding)
const OPAQUE_TOKEN_RE =
  /(?<![A-Za-z0-9_+/\-])[A-Za-z0-9_+/\-]{12,510}={0,2}(?![A-Za-z0-9_+/=\-])/g;
// Pass B: quoted secret assignment values (disjoint double & single quote, zero backreferences)
const QUOTED_DOUBLE_ASSIGN_RE = /[:=][ \t]{0,8}"([^"\r\n]{6,512})"/g;
const QUOTED_SINGLE_ASSIGN_RE = /[:=][ \t]{0,8}'([^'\r\n]{6,512})'/g;
// Pass C: Authorization header / scheme token
const AUTH_SCHEME_TOKEN_RE =
  /\b(?:Bearer|Basic|Token)[ \t]+([A-Za-z0-9._~+/=-]{6,512})(?![A-Za-z0-9._~+/=-])/gi;

// Password-characteristic punctuation (excludes benign identifier separators `-`, `_`, `.`, `/`, `:`, `&`, `=`, `,`, `;`)
const PASSWORD_PUNCT_RE = /[#@!$%^*+?~]/;

const SECRET_KEY_NAME_RE =
  /(?:^|[\s"'`.,;({[/?&-])(?:[a-z0-9_.-]*(?:secret|token|password|passwd|pwd|apikey|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|signing[_-]?key|webhook[_-]?secret|encryption[_-]?key|master[_-]?key|dsn|auth|authorization|bearer|credential|credentials|db[_-]?pass|passphrase|session[_-]?key|hmac|x-api-key|x-auth-token))[a-z0-9_.-]*(?=["']?[ \t]*[:=]?[ \t]*$)/i;

const SECRET_FIELD_RE =
  /(?:secret|token|password|passwd|pwd|apikey|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|signing[_-]?key|webhook[_-]?secret|encryption[_-]?key|master[_-]?key|dsn|auth|authorization|bearer|credential|credentials|db[_-]?pass|passphrase|session[_-]?key|hmac|x-api-key|x-auth-token)/i;

const NON_SECRET_KEY_IDENT_RE =
  /(?:^|[_\-.])(?:sha256|sha512|sha384|sha1|md5|checksum|digest|integrity|etag|commit|revision|git[_\-.]?sha|hash|fingerprint|uuid|guid|trace[_\-.]?id|span[_\-.]?id|request[_\-.]?id|correlation[_\-.]?id|event[_\-.]?id|build[_\-.]?id|image[_\-.]?digest|sri)(?:$|[_\-.])/;

// eslint-disable-next-line no-control-regex
const PRECEDING_ASSIGN_KEY_RE =
  /(?:^|[\s,;{("'\[])([A-Za-z0-9_.\-\u001f]{1,128})["']?[ \t]*[:=][ \t]*["']?$/;

function isAntiSecretKeyIdentifier(ident: string): boolean {
  const trimmed = ident.trim();
  if (trimmed.length === 0) return false;
  const normalized = trimmed.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  return NON_SECRET_KEY_IDENT_RE.test(normalized);
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PURE_HEX_HASH_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i;
const ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$/;
const CODE_ASSET_EXT_RE =
  /\.(?:js|mjs|cjs|ts|tsx|jsx|json|yml|yaml|png|jpe?g|gif|webp|svg|ico|css|scss|html|htm|map|md|txt|woff2?|ttf|eot|pdf|zip|gz|tar|wasm)$/i;
const SRI_PREFIX_RE = /sha(?:256|384|512)-$/i;
const SRI_VALUE_RE = /^sha(?:256|384|512)-[A-Za-z0-9+/]{32,}={0,2}$/i;
const HASH_PREFIX_RE = /(?:sha256|sha512|sha384|sha1|md5):$/i;
const DATA_URI_PREFIX_RE = /data:[a-z0-9.+-]+\/[a-z0-9.+-]+;base64,$/i;
const NON_CRED_URL_PREFIX_RE = /https?:\/\/[^\s"'<>@]*$/i;
const IDENT_KEY_WITH_EQ_RE = /^(?:[A-Z]+(?:_[A-Z]+)+|[a-z]+(?:_[a-z]+)+)=$/;
const IDENT_KEY_PLAIN_RE = /^(?:[A-Z]+(?:_[A-Z]+)+|[a-z]+(?:_[a-z]+)+)$/;

function countCharClasses(str: string): {
  classes: number;
  hasLower: boolean;
  hasUpper: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
} {
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;

  for (let i = 0; i < str.length; i += 1) {
    const c = str.charCodeAt(i);
    if (c >= 97 && c <= 122) hasLower = true;
    else if (c >= 65 && c <= 90) hasUpper = true;
    else if (c >= 48 && c <= 57) hasDigit = true;
    else hasSymbol = true;
  }

  const classes =
    (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
  return { classes, hasLower, hasUpper, hasDigit, hasSymbol };
}

function hasExcessiveRepetitionOrSequence(str: string): boolean {
  const len = str.length;
  if (len === 0) return true;

  // Reject >= 6 identical consecutive chars or >= 10 ascending/descending alphanumeric run
  let sameRun = 1;
  let ascRun = 1;
  let descRun = 1;
  const counts = new Map<number, number>();
  let maxCharCount = 0;

  for (let i = 0; i < len; i += 1) {
    const c = str.charCodeAt(i);
    const cnt = (counts.get(c) ?? 0) + 1;
    counts.set(c, cnt);
    if (cnt > maxCharCount) maxCharCount = cnt;

    if (i > 0) {
      const prev = str.charCodeAt(i - 1);
      if (c === prev) {
        sameRun += 1;
        if (sameRun >= 6) return true;
      } else {
        sameRun = 1;
      }
      if (c === prev + 1 && ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122))) {
        ascRun += 1;
        if (ascRun >= 10) return true;
      } else {
        ascRun = 1;
      }
      if (c === prev - 1 && ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122))) {
        descRun += 1;
        if (descRun >= 10) return true;
      } else {
        descRun = 1;
      }
    }
  }

  if (maxCharCount >= 3 && maxCharCount / len >= 0.4) return true;
  return false;
}

function hasNonCredUrlPrefix(text: string, start: number): boolean {
  if (start < 8 || !text.includes('://')) return false;
  const minPos = Math.max(0, start - 1024);
  let pos = start;
  while (pos > minPos) {
    const c = text.charCodeAt(pos - 1);
    if (
      c === 0x20 || // ' '
      c === 0x09 || // '\t'
      c === 0x0a || // '\n'
      c === 0x0d || // '\r'
      c === 0x22 || // '"'
      c === 0x27 || // "'"
      c === 0x3c || // '<'
      c === 0x3e || // '>'
      c === 0x40 // '@'
    ) {
      break;
    }
    pos -= 1;
  }
  if (start - pos < 8) return false;
  return NON_CRED_URL_PREFIX_RE.test(text.slice(pos, start));
}

function detectContextFlags(
  text: string,
  tokenStart: number,
  fieldName: string | undefined,
  forceSecretContext: boolean,
  knownTypes?: ReadonlySet<string>,
): { hasSecretContext: boolean; hasAntiSecretContext: boolean; keyLabel?: string } {
  const prefix = getStrippedSameLinePrefix(text, tokenStart, 80, knownTypes);
  const cleanFieldName =
    fieldName !== undefined ? stripProtectedPlaceholders(fieldName, knownTypes) : undefined;

  let hasSecretContext = forceSecretContext;
  let hasAntiSecretContext = false;
  let keyLabel: string | undefined;

  if (cleanFieldName !== undefined && cleanFieldName.length > 0) {
    if (SECRET_FIELD_RE.test(cleanFieldName)) {
      hasSecretContext = true;
      keyLabel = fieldName;
    } else if (isAntiSecretKeyIdentifier(cleanFieldName)) {
      hasAntiSecretContext = true;
    }
  }

  // Inspect preceding key before `:` or `=` on the same line
  const assignPrefix = prefix.replace(/["'`\s]+$/, '');
  const trimmedAssign = assignPrefix.endsWith(':') || assignPrefix.endsWith('=')
    ? assignPrefix.slice(0, -1).replace(/["'`\s]+$/, '')
    : assignPrefix;

  if (!hasSecretContext && trimmedAssign.length > 0) {
    if (SECRET_KEY_NAME_RE.test(trimmedAssign)) {
      hasSecretContext = true;
      const keyMatch = /([A-Za-z0-9_.-]+)$/.exec(trimmedAssign);
      keyLabel = keyMatch?.[1] ?? keyLabel;
    }
  }

  // Anchor anti-secret key suppression strictly to an immediately preceding assignment key identifier
  if (!hasSecretContext) {
    const keyMatch = PRECEDING_ASSIGN_KEY_RE.exec(prefix);
    const precedingKey = keyMatch?.[1];
    if (precedingKey && isAntiSecretKeyIdentifier(precedingKey.replace(/\u001f+/g, '_'))) {
      hasAntiSecretContext = true;
    }
  }

  return {
    hasSecretContext,
    hasAntiSecretContext,
    ...(keyLabel !== undefined ? { keyLabel } : {}),
  };
}

function isBenignEntropyCandidate(
  val: string,
  text: string,
  start: number,
  end: number,
  hasSecretContext: boolean,
  hasAntiSecretContext: boolean,
  knownTypes?: ReadonlySet<string>,
): boolean {
  if (isRedactedPlaceholder(val) || isAlreadyMaskedOrBenign(val)) return true;

  // Inside RedacTrail brackets `[...]` or immediately after `REDACTED:` / `sha256:`
  if (start > 0 && text.charCodeAt(start - 1) === 0x5b /* '[' */ && end < text.length && text.charCodeAt(end) === 0x5d /* ']' */) {
    return true;
  }
  const immediateBefore = text.slice(Math.max(0, start - 32), start);
  if (immediateBefore.endsWith('REDACTED:')) return true;
  if (HASH_PREFIX_RE.test(immediateBefore)) return true;
  if (SRI_PREFIX_RE.test(immediateBefore)) return true;
  if (SRI_VALUE_RE.test(val)) return true;
  if (DATA_URI_PREFIX_RE.test(immediateBefore)) return true;

  // Reject unquoted LHS assignment keys (e.g. `POSTMARK_SERVER_TOKEN=[REDACTED:...]` or `AWS_SECRET_ACCESS_KEY=sha256:...`)
  const prevCh = start > 0 ? text.charAt(start - 1) : '';
  const nextCh = end < text.length ? text.charAt(end) : '';
  if (prevCh !== '"' && prevCh !== "'") {
    if (
      IDENT_KEY_WITH_EQ_RE.test(val) &&
      (nextCh === '[' || nextCh === '"' || nextCh === "'" || nextCh === '{' || nextCh === '(')
    ) {
      return true;
    }
    if (nextCh === '=' && IDENT_KEY_PLAIN_RE.test(val)) {
      return true;
    }
  }

  // Non-credential URL path segment (e.g. https://cdn.example.com/assets/chunk-a1b2c3d4.js)
  if (!hasSecretContext && hasNonCredUrlPrefix(text, start)) {
    return true;
  }

  // File paths / code assets
  if (!hasSecretContext) {
    const slashCount = (val.match(/\//g) ?? []).length;
    if (slashCount >= 2 && /^[A-Za-z0-9_./-]+$/.test(val) && !val.includes('+') && !val.includes('=')) {
      return true;
    }
    if (CODE_ASSET_EXT_RE.test(val)) return true;
  }

  if (ISO_TS_RE.test(val)) return true;

  // UUIDs (including prefixed request IDs like `req-9f8e7d6c-5b4a-4210-8edc-ba9876543210`)
  const strippedPrefixUuid = val.replace(/^[a-z]{2,8}-/i, '');
  if ((UUID_RE.test(val) || UUID_RE.test(strippedPrefixUuid)) && (!hasSecretContext || hasAntiSecretContext)) {
    return true;
  }

  // Pure hex MD5/SHA-1/SHA-256/SHA-512 hashes when not explicitly a secret
  if (PURE_HEX_HASH_RE.test(val)) {
    if (!hasSecretContext || hasAntiSecretContext) return true;
    const prefixLower = getCollapsedSameLinePrefix(text, start, 60, 512, knownTypes).toLowerCase();
    // eslint-disable-next-line no-control-regex
    if (/(?:^|[\s_.\-:"'=\u001f])(?:git|commit|sha\d*|etag|integrity|digest|checksum)(?:$|[\s_.\-:"'=\u001f])/.test(prefixLower)) {
      return true;
    }
  }

  // Pure alphabetic CamelCase / snake_case identifiers without secret context
  const { hasDigit, hasSymbol } = countCharClasses(val);
  if (!hasSecretContext && !hasDigit && !hasSymbol) {
    return true;
  }
  // snake_case or kebab-case pure lowercase words with no digits
  if (!hasSecretContext && !hasDigit && /^[a-z]+(?:[_-][a-z]+)+$/i.test(val)) {
    return true;
  }

  if (hasExcessiveRepetitionOrSequence(val)) {
    // Do not let literal unprotected `****` runs embedded inside a contextual password
    // (e.g. `****Ab9$Xy2!#****`, `****X9$kL2!pQ****mN4vR8#zT****`) mask a genuinely
    // high-entropy / punctuated non-asterisk core.
    if (hasSecretContext && !hasAntiSecretContext && val.includes('****')) {
      const core = val.replace(/\*+/g, '');
      if (
        core.length >= 8 &&
        !isAlreadyMaskedOrBenign(core) &&
        !hasExcessiveRepetitionOrSequence(core)
      ) {
        return false;
      }
    }
    return true;
  }

  return false;
}

function isAsciiAlnumCode(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isBoundarySeparatorCode(code: number): boolean {
  return (
    code === 0x20 || // ' '
    code === 0x09 || // '\t'
    code === 0x3a || // ':'
    code === 0x2d || // '-'
    code === 0x5f || // '_'
    code === 0x7c || // '|'
    code === 0x2f || // '/'
    code === 0x2e || // '.'
    code === 0x2c || // ','
    code === 0x3b // ';'
  );
}

/**
 * Splits `[start, end)` around any overlapping sorted merged `ProtectedRange`s so bytes inside
 * Stage-1 winning spans or RedacTrail placeholders (across all 4 modes) NEVER contribute length
 * or entropy to surrounding prefix/composite values, while preserving a 1-char ASCII non-alnum
 * connector at excluded-range boundaries so replacements never fuse into adjacent spans.
 */
function splitOutsideProtectedRanges(
  text: string,
  start: number,
  end: number,
  ranges: readonly ProtectedRange[],
): { spans: Array<{ start: number; end: number }>; overlapped: boolean } {
  if (ranges.length === 0) {
    return { spans: [{ start, end }], overlapped: false };
  }

  // Binary search for first range with r.end > start
  let lo = 0;
  let hi = ranges.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const r = ranges[mid];
    if (r !== undefined && r.end <= start) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }

  const first = ranges[lo];
  if (!first || first.start >= end) {
    return { spans: [{ start, end }], overlapped: false };
  }

  const rawPieces: Array<{ start: number; end: number; leftAdj: boolean; rightAdj: boolean }> = [];
  let cursor = start;
  let cursorTouchedRange = false;
  for (let i = lo; i < ranges.length; i += 1) {
    const r = ranges[i];
    if (!r || r.start >= end) break;
    if (r.start > cursor) {
      rawPieces.push({
        start: cursor,
        end: r.start,
        leftAdj: cursorTouchedRange,
        rightAdj: true,
      });
    }
    cursor = Math.max(cursor, r.end);
    cursorTouchedRange = true;
    if (cursor >= end) break;
  }
  if (cursor < end) {
    rawPieces.push({
      start: cursor,
      end,
      leftAdj: cursorTouchedRange,
      rightAdj: false,
    });
  }

  const trimmedSpans: Array<{ start: number; end: number }> = [];
  for (let i = 0; i < rawPieces.length; i += 1) {
    const p = rawPieces[i];
    if (!p) continue;
    let s = p.start;
    let e = p.end;
    if (p.leftAdj && s < e) {
      const c = text.charCodeAt(s);
      if (c < 128 && !isAsciiAlnumCode(c) && c !== 0x2a) s += 1;
    }
    if (p.rightAdj && e > s) {
      const c = text.charCodeAt(e - 1);
      if (c < 128 && !isAsciiAlnumCode(c) && c !== 0x2a) e -= 1;
    }
    while (s < e && isBoundarySeparatorCode(text.charCodeAt(s))) s += 1;
    while (e > s && isBoundarySeparatorCode(text.charCodeAt(e - 1))) e -= 1;
    if (e > s) {
      trimmedSpans.push({ start: s, end: e });
    }
  }

  return { spans: trimmedSpans, overlapped: true };
}

function isRejectedPassDSpan(s: string): boolean {
  return (
    s.length > 512 ||
    /[\r\n]/.test(s) ||
    /\s/.test(s) ||
    /^https?:\/\/[^@\s]+$/i.test(s) ||
    /^\/(?:[A-Za-z0-9._-]+\/)+[A-Za-z0-9._-]+$/.test(s) ||
    /^[A-Za-z]:\\/.test(s)
  );
}

/**
 * Runs RT-05 Shannon entropy + contextual key-name heuristic detection in strictly linear time.
 */
export function scanEntropyHeuristics(
  text: string,
  fieldName?: string,
  config?: Partial<EntropyScanConfig>,
  protectedRanges?: readonly ProtectedRange[],
  knownTypes?: ReadonlySet<string>,
): RawCandidate[] {
  const cfg: EntropyScanConfig = {
    enabled: config?.enabled ?? DEFAULT_ENTROPY_CONFIG.enabled,
    threshold: config?.threshold ?? DEFAULT_ENTROPY_CONFIG.threshold,
    minLength: config?.minLength ?? DEFAULT_ENTROPY_CONFIG.minLength,
    contextualBoost: config?.contextualBoost ?? DEFAULT_ENTROPY_CONFIG.contextualBoost,
  };

  const ctxMinLen = Math.min(cfg.minLength, 12);
  if (!cfg.enabled || text.length < 5) return [];

  const ranges = protectedRanges ?? findProtectedPlaceholderRanges(text, knownTypes);
  if (ranges.length === 0 && text.length < ctxMinLen) return [];

  const cleanFieldName =
    fieldName !== undefined ? stripProtectedPlaceholders(fieldName, knownTypes) : undefined;

  const out: RawCandidate[] = [];
  const seenSpans = new Set<string>();

  const evaluateRawSpan = (
    val: string,
    start: number,
    end: number,
    forceSecretContext: boolean,
    contextualSpecificity: number,
    fromSplit: boolean,
  ): void => {
    if (val.length === 0 || val.length > 512) return;
    const spanKey = `${start}:${end}`;
    if (seenSpans.has(spanKey)) return;

    const ctxFlags = detectContextFlags(text, start, fieldName, forceSecretContext, knownTypes);
    if (
      isBenignEntropyCandidate(
        val,
        text,
        start,
        end,
        ctxFlags.hasSecretContext,
        ctxFlags.hasAntiSecretContext,
        knownTypes,
      )
    ) {
      return;
    }

    const entropy = shannonEntropy(val);
    const { classes, hasLower, hasUpper, hasDigit } = countCharClasses(val);

    if (ctxFlags.hasSecretContext && !ctxFlags.hasAntiSecretContext) {
      const ctxThreshold = Math.max(3.0, cfg.threshold - cfg.contextualBoost);
      const standardContextual =
        val.length >= ctxMinLen && entropy >= ctxThreshold && classes >= 2;
      const thresholdDelta = Math.max(0, cfg.threshold - DEFAULT_ENTROPY_CONFIG.threshold);
      const hasPasswordPunct = PASSWORD_PUNCT_RE.test(val);
      const compositeSecretPiece =
        fromSplit &&
        ((val.length >= 8 &&
          hasLower &&
          hasUpper &&
          hasDigit &&
          entropy >= 2.75 + thresholdDelta) ||
          (val.length >= 5 &&
            hasPasswordPunct &&
            classes >= 3 &&
            entropy >= (val.length >= 8 ? 2.75 : 1.9) + thresholdDelta));

      // When unprotected literal `****` runs appear inside a secret-field value, repeated '*'
      // characters dilute overall Shannon entropy; evaluate the non-asterisk core as well.
      let starInterleavedSecret = false;
      if (!standardContextual && !compositeSecretPiece && val.includes('****')) {
        const core = val.replace(/\*+/g, '');
        if (
          core.length >= 8 &&
          !isAlreadyMaskedOrBenign(core) &&
          !hasExcessiveRepetitionOrSequence(core)
        ) {
          const coreEntropy = shannonEntropy(core);
          const coreCls = countCharClasses(core);
          const coreHasPwdPunct = PASSWORD_PUNCT_RE.test(core);
          starInterleavedSecret =
            (core.length >= ctxMinLen && coreEntropy >= ctxThreshold && coreCls.classes >= 2) ||
            (coreCls.classes >= 3 &&
              (coreHasPwdPunct || (coreCls.hasLower && coreCls.hasUpper && coreCls.hasDigit)) &&
              coreEntropy >= 2.75 + thresholdDelta);
        }
      }

      if (standardContextual || compositeSecretPiece || starInterleavedSecret) {
        seenSpans.add(spanKey);
        out.push({
          ruleId: 'RT-ENT-CONTEXTUAL-SECRET',
          type: 'CONTEXTUAL_SECRET',
          category: 'entropy',
          title: 'Contextual High-Entropy Secret',
          message: `Detected high-entropy value assigned to secret-like key (H=${entropy.toFixed(2)} bits/char).`,
          severity: 'high',
          standards: STD_ENTROPY,
          remediation:
            'Verify whether this high-entropy credential is sensitive, rotate it if exposed, and store secrets in a vault.',
          start,
          end,
          rawValue: val,
          priorityTier: DETECTOR_PRIORITY.ENTROPY,
          specificity: contextualSpecificity,
          confidence: Math.min(0.92, 0.72 + Math.max(0, entropy - ctxThreshold) * 0.1),
          entropy: Number(entropy.toFixed(3)),
          ...(ctxFlags.keyLabel !== undefined ? { contextKey: ctxFlags.keyLabel } : {}),
        });
      }
      return;
    }

    if (!ctxFlags.hasAntiSecretContext) {
      const passesStandalone =
        val.length >= cfg.minLength &&
        entropy >= cfg.threshold &&
        (classes >= 3 || (val.length >= 28 && entropy >= cfg.threshold + 0.3 && classes >= 2));

      if (passesStandalone) {
        seenSpans.add(spanKey);
        out.push({
          ruleId: 'RT-ENT-HIGH-ENTROPY',
          type: 'HIGH_ENTROPY',
          category: 'entropy',
          title: 'High-Entropy Secret Candidate',
          message: `Detected high-entropy token (H=${entropy.toFixed(2)} bits/char, len=${val.length}).`,
          severity: 'medium',
          standards: STD_ENTROPY,
          remediation:
            'Inspect and redact high-entropy strings or add benign identifiers to the RedacTrail allowlist.',
          start,
          end,
          rawValue: val,
          priorityTier: DETECTOR_PRIORITY.ENTROPY,
          specificity: 4,
          confidence: Math.min(0.85, 0.6 + (entropy - cfg.threshold) * 0.15),
          entropy: Number(entropy.toFixed(3)),
        });
      }
    }
  };

  const evaluateCandidate = (
    val: string,
    start: number,
    end: number,
    forceSecretContext: boolean,
    contextualSpecificity = 8,
    isPassD = false,
  ): void => {
    const split = splitOutsideProtectedRanges(text, start, end, ranges);
    if (!split.overlapped) {
      if (isPassD && isRejectedPassDSpan(val)) return;
      evaluateRawSpan(val, start, end, forceSecretContext, contextualSpecificity, false);
      return;
    }
    const parentCtx =
      forceSecretContext ||
      detectContextFlags(text, start, fieldName, false, knownTypes).hasSecretContext;
    const pieceSpecificity = contextualSpecificity === 9 ? 8 : contextualSpecificity;
    for (let i = 0; i < split.spans.length; i += 1) {
      const sp = split.spans[i];
      if (!sp) continue;
      const piece = text.slice(sp.start, sp.end);
      if (isPassD && isRejectedPassDSpan(piece)) continue;
      evaluateRawSpan(piece, sp.start, sp.end, parentCtx, pieceSpecificity, true);
    }
  };

  // Pass D: Whole-segment contextual evaluation for structured formats (JSON/ENV/CSV/SQL/HAR).
  // Aligns strictly with detectContextFlags(): SECRET_FIELD_RE ALWAYS takes precedence over
  // isAntiSecretKeyIdentifier() so compound keys like `commit_secret`, `digest_password`,
  // `git_sha_token`, `secret_hash`, `token_digest` run Pass D cleanly.
  // Per-piece whitespace/path/length checks run AFTER splitOutsideProtectedRanges() so spaces
  // or length changes inside embedded Stage-1 spans cannot create Pass-1 vs Rescan asymmetry.
  if (cleanFieldName !== undefined && SECRET_FIELD_RE.test(cleanFieldName)) {
    const trimmed = text.trim();
    if (
      trimmed.length >= 5 &&
      trimmed.length <= 4096 &&
      !/[\r\n]/.test(trimmed) &&
      !/^https?:\/\/[^@\s]+$/i.test(trimmed)
    ) {
      const leadWs = text.length - text.trimStart().length;
      evaluateCandidate(trimmed, leadWs, leadWs + trimmed.length, true, 9, true);
    }
  }

  // Pass C (Authorization: Bearer/Basic/Token)
  {
    AUTH_SCHEME_TOKEN_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = AUTH_SCHEME_TOKEN_RE.exec(text)) !== null) {
      const val = m[1];
      if (!val) continue;
      const offset = m.index + m[0].lastIndexOf(val);
      evaluateCandidate(val, offset, offset + val.length, true);
    }
  }

  // Pass B (Quoted secret assignment values — catches passwords with spaces/punctuation)
  if (text.includes('"') || text.includes("'")) {
    for (const re of [QUOTED_DOUBLE_ASSIGN_RE, QUOTED_SINGLE_ASSIGN_RE]) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const val = m[1];
        if (!val) continue;
        const valStart = m.index + m[0].indexOf(val);
        const ctxFlags = detectContextFlags(text, m.index, fieldName, false, knownTypes);
        if (ctxFlags.hasSecretContext && !ctxFlags.hasAntiSecretContext) {
          evaluateCandidate(val, valStart, valStart + val.length, true);
        }
      }
    }
  }

  // Pass B2 (Unquoted secret assignment values containing password punctuation e.g. `- POSTGRES_PASSWORD=Z8#kM4!...`)
  {
    const UNQUOTED_PUNCT_ASSIGN_RE = /[:=][ \t]*([^\s"'`<>]{8,256})/g;
    let m: RegExpExecArray | null;
    while ((m = UNQUOTED_PUNCT_ASSIGN_RE.exec(text)) !== null) {
      const val = m[1];
      if (!val || !PASSWORD_PUNCT_RE.test(val)) continue;
      if (
        val.startsWith('[') ||
        val.startsWith('${') ||
        val.startsWith('http://') ||
        val.startsWith('https://')
      ) {
        continue;
      }
      const valStart = m.index + m[0].length - val.length;
      const ctxFlags = detectContextFlags(text, valStart, fieldName, false, knownTypes);
      if (ctxFlags.hasSecretContext && !ctxFlags.hasAntiSecretContext) {
        evaluateCandidate(val, valStart, valStart + val.length, true);
      }
    }
  }

  // Pass A (Opaque tokens)
  {
    OPAQUE_TOKEN_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = OPAQUE_TOKEN_RE.exec(text)) !== null) {
      const val = m[0];
      evaluateCandidate(val, m.index, m.index + val.length, false);
    }
  }

  return out;
}
