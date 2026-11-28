import { scrubRawSecrets } from '@suite/reporters';
import { isBinaryContent } from '../batch/binaryDetect.js';
import { decodeBase64, decodeBase64UrlJwt, encodeBase64, utf8ToBytes } from '../crypto/bytes.js';
import { sha256Hex } from '../crypto/sha256.js';
import { runDetectorsOnText, shannonEntropy } from '../detectors/index.js';
import type { EntropyScanConfig } from '../detectors/entropy.js';
import { scanProviderSecrets } from '../detectors/secretsCatalog.js';
import { scanCredentialedUris } from '../detectors/uris.js';
import { LineIndex } from '../engine/lineIndex.js';
import { applyTextEdits } from '../engine/textEdits.js';
import { scanJsonStringTokens } from '../formats/jsonLexer.js';
import { applySeverityOverride, isCandidateAllowlisted } from '../policy/engine.js';
import { scrubMetadataText } from '../redaction/metadataScrub.js';
import { isUnkeyedCookieSegment } from '../redaction/partial.js';
import { isRedactedPlaceholder, normalizeTypeLabel } from '../redaction/placeholders.js';
import {
  buildSafeExcerptFromShadow,
  computeFindingId,
  computeReplacement,
  isFindingEnabled,
  normalizeToggles,
} from '../redaction/redactor.js';
import { VaultSession } from '../vault/vault.js';
import {
  DETECTOR_PRIORITY,
  type CompiledPolicy,
  type FindingMetadata,
  type HarEntrySummary,
  type HarInspectionResult,
  type HarSanitizeOptions,
  type LocalTextEdit,
  type RawCandidate,
  type RedactionFinding,
  type RedactionMode,
  type RedactionToggleOptions,
  type SuppressedFindingProjection,
  type TextSegment,
} from '../types.js';
import { isHarErrorStatus } from './inspector.js';

const TEXT_DECODER_FATAL = new TextDecoder('utf-8', { fatal: true });

const STD_HAR_SECRET: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'NIST-800-53-IA-5',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
  'ISO-27001-A.5.17',
]);

const DEFAULT_SENSITIVE_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
  'x-session-token',
  'x-access-token',
  'x-xsrf-token',
  'x-secret-key',
  'x-api-secret',
  'x-amz-security-token',
  'x-goog-api-key',
  'api-key',
  'apikey',
  'x-token',
  'x-session-id',
  'x-authorization',
]);

const DEFAULT_SENSITIVE_PARAMS: ReadonlySet<string> = new Set([
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'auth',
  'auth_token',
  'api_key',
  'apikey',
  'api-key',
  'key',
  'secret',
  'client_secret',
  'password',
  'passwd',
  'pwd',
  'session',
  'session_id',
  'sessionid',
  'sid',
  'jwt',
  'bearer',
  'code',
  'oauth_token',
  'sig',
  'signature',
  'x-amz-signature',
  'x-amz-credential',
  'x-amz-security-token',
  'private_key',
  'ssn',
  'email',
  'phone',
  'credit_card',
  'card_number',
  'cvv',
]);

const AUTH_SCHEME_PREFIX_RE = /^(Bearer|Basic|Digest|Token|ApiKey|AWS4-HMAC-SHA256)(\s+)(.+)$/i;

const SAFE_SET_COOKIE_ATTRS: ReadonlySet<string> = new Set([
  'path',
  'httponly',
  'secure',
  'samesite',
  'max-age',
  'expires',
  'domain',
  'priority',
  'partitioned',
]);

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isAlreadyRedactedHarValue(val: string): boolean {
  const trimmed = val.trim();
  if (trimmed.length === 0) return true;
  if (isRedactedPlaceholder(trimmed)) return true;
  if (/^\*{3,}$/.test(trimmed)) return true;
  return false;
}

const BARE_PADDED_BASE64_PARAM_RE = /^[A-Za-z0-9_+/\-]+={1,2}$/;
const SIGNED_BASE64_PARAM_LEFT_RE = /^[A-Za-z0-9_+/\-]{12,}$/;
const SIGNED_BASE64_PARAM_SEP_RE = /^(?:[.:|~]|--)/;
const SIGNED_BASE64_TOKEN_RE =
  /^[A-Za-z0-9_+/\-]{12,}={1,2}(?:[.:|~]|--)[A-Za-z0-9_+/\-]{8,}={0,2}$/;
const UNPADDED_SIGNED_JSON_B64_RE =
  /^(eyJ[A-Za-z0-9_+/\-]{7,}={0,2})(?:\.[A-Za-z0-9_-]{4,16})?(?:[.:|~]|--)([A-Za-z0-9_+/\-]{8,}={0,2})$/;
const AUTH_SCHEME_KEY_PREFIX_RE = /^(?:Bearer|Basic|Digest|Token|ApiKey)\s+/i;
const BENIGN_ROUTE_PREFIX_RE =
  /^(?:[a-z]{1,12}(?:[_-][a-z0-9]{1,8})?|[a-z]{1,8}\d{1,2}|v\d+(?:\.\d+)*)$/;

function isBenignRoutePrefixPart(part: string): boolean {
  return part.length === 0 || BENIGN_ROUTE_PREFIX_RE.test(part);
}

const TRAILING_QUERY_OR_FRAG_RE = /[?#]|%(?:3f|23)/i;

function splitTrailingQueryOrFragment(rawTok: string): { head: string; suffix: string } {
  const m = TRAILING_QUERY_OR_FRAG_RE.exec(rawTok);
  if (!m) return { head: rawTok, suffix: '' };
  return { head: rawTok.slice(0, m.index), suffix: rawTok.slice(m.index) };
}

function hasPathOrQuerySuffixDelimiter(raw: string, decoded: string): boolean {
  return (
    raw.includes('/') ||
    raw.includes('?') ||
    raw.includes('#') ||
    /%(?:2f|3f|23)/i.test(raw) ||
    decoded.includes('/') ||
    decoded.includes('?') ||
    decoded.includes('#')
  );
}

function countTokenCharClasses(s: string): number {
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasB64Sym = false;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 97 && c <= 122) hasLower = true;
    else if (c >= 65 && c <= 90) hasUpper = true;
    else if (c >= 48 && c <= 57) hasDigit = true;
    else if (c === 0x2b /* '+' */ || c === 0x2f /* '/' */) hasB64Sym = true;
  }
  return (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasB64Sym ? 1 : 0);
}

/**
 * Recognizes an unmistakable signed base64 credential — either padded (`<b64>={1,2}<sep><sig>={0,2}`)
 * OR unpadded `eyJ`-prefixed signed base64url JSON payload (2-part `eyJ...<sep><sig>` or 3-part
 * Flask/ItsDangerous `eyJ...<timestamp>.<sig>` whose left payload decodes via `decodeBase64UrlJwt()`
 * into a valid UTF-8 JSON object `{...}`) — across URL `?query`, `#fragment`, URL paths,
 * `x-www-form-urlencoded`, `Set-Cookie`, `cookies[]`, and Chrome-split `queryString[]`/`params[]`.
 */
function isSignedBase64Token(decoded: string): boolean {
  if (decoded.length < 19 || decoded.length > 2048) return false;
  if (SIGNED_BASE64_TOKEN_RE.test(decoded)) {
    const eqIdx = decoded.indexOf('=');
    const left = decoded.slice(0, eqIdx);
    const afterEq = decoded.slice(eqIdx + 1);
    const sig = afterEq.replace(/^=?(?:[.:|~]|--)/, '').replace(/={1,2}$/, '');
    if (
      countTokenCharClasses(left) >= 2 &&
      countTokenCharClasses(sig) >= 2 &&
      shannonEntropy(decoded) >= 4.0
    ) {
      return true;
    }
  }
  if (decoded.startsWith('eyJ')) {
    const m = UNPADDED_SIGNED_JSON_B64_RE.exec(decoded);
    if (m && m[1] && m[2]) {
      const sigRaw = m[2].replace(/={1,2}$/, '');
      if (countTokenCharClasses(sigRaw) >= 2) {
        const leftUrl = m[1].replace(/={1,2}$/, '').replace(/\+/g, '-').replace(/\//g, '_');
        const bytes = decodeBase64UrlJwt(leftUrl);
        if (bytes && bytes.byteLength >= 2) {
          try {
            const jsonText = TEXT_DECODER_FATAL.decode(bytes);
            const parsed: unknown = JSON.parse(jsonText);
            if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
              return true;
            }
          } catch {
            // Not valid UTF-8 JSON object
          }
        }
      }
    }
  }
  return false;
}

/**
 * Single-source-of-truth classifier determining whether an `&`-delimited URL `?query`,
 * `#fragment`, or `x-www-form-urlencoded` segment is an unkeyed opaque token rather than a
 * keyed `key=value` parameter.
 */
function isUnkeyedParamPair(
  rawPair: string,
  sensitiveParams: ReadonlySet<string>,
  isFragment = false,
): boolean {
  const eqIdx = rawPair.indexOf('=');
  if (eqIdx < 0) return true;

  const rawLeft = rawPair.slice(0, eqIdx);
  const rawAfterEq = rawPair.slice(eqIdx + 1);
  const trimmedLeft = rawLeft.trim();
  const trimmedAfterEq = rawAfterEq.trim();

  // Leading `=` or trailing empty value (`AKIA...=`, `foo=`)
  if (trimmedLeft.length === 0 || trimmedAfterEq.length === 0) {
    return true;
  }

  // Bare standard/URL-safe base64 token ending in `=` or `==` (`k9P2...==`, `AKIA...=`)
  if (BARE_PADDED_BASE64_PARAM_RE.test(rawPair.trim())) {
    return true;
  }

  const decodedLeft = decodeParamComponent(rawLeft, isFragment);
  const decodedLeftTrimmed = decodedLeft.trim();
  const decodedLeftLower = decodedLeftTrimmed.toLowerCase();

  // Never misclassify an explicit sensitive parameter name (e.g. `access_token=.secret`,
  // `token==val`, `x-amz-security-token=.sig`) as unkeyed.
  if (sensitiveParams.has(decodedLeftLower)) {
    return false;
  }

  // Auth-scheme-prefixed opaque token (`Bearer secret_payload_12345=xyz987654`)
  if (AUTH_SCHEME_KEY_PREFIX_RE.test(decodedLeftTrimmed)) {
    return true;
  }

  const decodedAfterEqTrimmed = decodeParamComponent(rawAfterEq, isFragment).trim();
  const decodedPairTrimmed = decodeParamComponent(rawPair, isFragment).trim();

  // Percent-encoded bare padded base64 token (`k9P2%2BmX7q...==`)
  if (BARE_PADDED_BASE64_PARAM_RE.test(decodedPairTrimmed)) {
    return true;
  }

  // Double-`==` signed/padded token (raw or percent-encoded, e.g. `eyJ...==.sig`, `eyJ...=%3D.sig`)
  if (trimmedAfterEq.startsWith('=') || decodedAfterEqTrimmed.startsWith('=')) {
    return true;
  }

  // Single-`=` signed base64 token (raw, percent-encoded, or trailing `/`-path segment,
  // e.g. `eyJ...=%3Asig`, `eyJ...%2B...=.sig`, `/v1.0/cb/eyJ...=.sig`)
  const lastSlash = decodedLeftTrimmed.lastIndexOf('/');
  const leftTailSeg = lastSlash >= 0 ? decodedLeftTrimmed.slice(lastSlash + 1) : decodedLeftTrimmed;
  if (
    (SIGNED_BASE64_PARAM_LEFT_RE.test(leftTailSeg) &&
      SIGNED_BASE64_PARAM_SEP_RE.test(decodedAfterEqTrimmed)) ||
    isSignedBase64Token(decodedPairTrimmed)
  ) {
    return true;
  }

  return false;
}

function safeDecodeUriComponent(val: string): string {
  if (!val.includes('%') && !val.includes('+')) return val;
  try {
    return decodeURIComponent(val.replace(/\+/g, ' '));
  } catch {
    return val;
  }
}

function safeDecodePathSegment(seg: string): string {
  if (!seg.includes('%')) return seg;
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}

function decodeParamComponent(val: string, isFragment: boolean): string {
  // RFC 3986 §3.5: '+' in URL #fragment is a literal '+' (standard Base64), NOT a space.
  return isFragment ? safeDecodePathSegment(val) : safeDecodeUriComponent(val);
}

function encodeQuerySafeReplacement(replacement: string): string {
  // Preserve `[` `]` `:` `*` readable in URL query strings; escape query/form-breaking chars incl. `+` & `%`
  return replacement.replace(/[&#=%+\s]/g, (ch) => encodeURIComponent(ch));
}

function encodeParamOutput(replacement: string, isFragment: boolean): string {
  // Preserve literal '+' in RFC-3986 #fragment so round-trip decoding via safeDecodePathSegment() is symmetric.
  return isFragment
    ? replacement.replace(/[&#=%\s]/g, (ch) => encodeURIComponent(ch))
    : encodeQuerySafeReplacement(replacement);
}

function encodeParamValueSafe(replacement: string): string {
  // Used for JSON `request.queryString[]` and `request.postData.params[]` name/value fields.
  // Escapes `%` -> `%25` and `+` -> `%2B` so `safeDecodeUriComponent()` is a strict left-inverse
  // (preventing double-decoding of `%2520`/`%2522`/`%252B` and `+` -> space corruption on rescan).
  return replacement.replace(/[%+]/g, (ch) => (ch === '%' ? '%25' : '%2B'));
}

function encodePathSafeReplacement(replacement: string): string {
  // Preserve `[` `]` `:` `*` readable in URL path segments; escape only path/URL-breaking chars
  return replacement.replace(/[/?#%\s]/g, (ch) => encodeURIComponent(ch));
}

function encodeCookieAttrSafe(replacement: string, escapeEquals = false): string {
  const re = escapeEquals ? /[;%\r\n=]/g : /[;%\r\n]/g;
  return replacement.replace(re, (ch) => encodeURIComponent(ch));
}

function detectJsonIndent(source: string): number {
  const m = /\r?\n([ ]{2,8})["{[]/.exec(source);
  if (m?.[1]) return m[1].length;
  return 2;
}

export interface HarSanitizePipelineInput {
  originalSource: string;
  fileName: string;
  mode: RedactionMode;
  vaultSession: VaultSession;
  toggles?: RedactionToggleOptions;
  compiledPolicy?: CompiledPolicy;
  entropyConfig?: Partial<EntropyScanConfig>;
  harOptions?: HarSanitizeOptions;
}

export interface HarSanitizePipelineOutput {
  sanitized: string;
  findings: RedactionFinding[];
  suppressedProjections: SuppressedFindingProjection[];
  harInspection: HarInspectionResult;
  parseWarnings: string[];
}

/**
 * Deep HAR 1.2 inspector & selective sanitizer (RT-02):
 * - Scrubs sensitive headers (Authorization preserving scheme, Cookie preserving names,
 *   Set-Cookie preserving attributes, X-API-Key, X-CSRF-Token, etc.), cookies[], queryString[],
 *   URL query tokens & userinfo, postData, and response bodies (including text base64 bodies
 *   while skipping binary PNG/PDF/WOFF base64 payloads).
 * - Preserves debug metadata (status, method, timings, MIME, non-secret debug headers).
 * - Supports `errorsOnly` (4xx/5xx filtering) while preserving valid HAR 1.2 output.
 * - Guarantees `JSON.parse(sanitized)` succeeds and 0 enabled residual findings across all 4 modes.
 */
export function sanitizeHarDocument(input: HarSanitizePipelineInput): HarSanitizePipelineOutput {
  const {
    originalSource,
    fileName,
    mode,
    vaultSession,
    toggles,
    compiledPolicy,
    entropyConfig,
    harOptions,
  } = input;

  const hasBom = originalSource.charCodeAt(0) === 0xfeff;
  const contentWithoutBom = hasBom ? originalSource.slice(1) : originalSource;
  const bomOffset = hasBom ? 1 : 0;
  const lineIndex = new LineIndex(originalSource);
  const parseWarnings: string[] = [];

  const parsed: unknown = JSON.parse(contentWithoutBom);
  if (!isPlainRecord(parsed) || !isPlainRecord(parsed['log']) || !Array.isArray(parsed['log']['entries'])) {
    throw new Error('Invalid HAR 1.2 envelope.');
  }

  // Index original HAR JSON string tokens by jsonPathKey for exact 1-indexed line/column attribution
  const tokenMap = new Map<string, TextSegment>();
  const jsonSegments = scanJsonStringTokens(contentWithoutBom, bomOffset, 0);
  for (let i = 0; i < jsonSegments.length; i += 1) {
    const seg = jsonSegments[i];
    const pathKey = seg?.meta?.jsonPathKey;
    if (seg && pathKey && seg.kind === 'json-string') {
      tokenMap.set(pathKey, seg);
    }
  }

  const sensitiveHeaders = new Set<string>(DEFAULT_SENSITIVE_HEADERS);
  if (harOptions?.extraSensitiveHeaders) {
    for (const h of harOptions.extraSensitiveHeaders) {
      sensitiveHeaders.add(h.trim().toLowerCase());
    }
  }

  const sensitiveParams = new Set<string>(DEFAULT_SENSITIVE_PARAMS);
  if (harOptions?.extraSensitiveParams) {
    for (const p of harOptions.extraSensitiveParams) {
      sensitiveParams.add(p.trim().toLowerCase());
    }
  }

  const errorsOnly = harOptions?.errorsOnly === true;
  const logObj = parsed['log'];
  const rawEntries = logObj['entries'] as unknown[];

  const normalizedToggles = normalizeToggles(toggles);
  const retainedFindings: RedactionFinding[] = [];
  const retainedProjections: SuppressedFindingProjection[] = [];
  const allEntrySummaries: HarEntrySummary[] = [];
  const retainedRawEntries: unknown[] = [];

  const metaScrubCache = new Map<string, string>();
  const scrubMeta = (s: string): string => {
    const cached = metaScrubCache.get(s);
    if (cached !== undefined) return cached;
    const cleaned = scrubMetadataText(s, compiledPolicy?.customRules);
    if (metaScrubCache.size < 2048) metaScrubCache.set(s, cleaned);
    return cleaned;
  };

  const recordCandidate = (params: {
    candidate: RawCandidate;
    jsonPathKey: string;
    localInSegment: boolean;
    entryRetained: boolean;
    entryFindingCounter: { count: number };
    subPathSuffix: string;
    shadowContextPrefix?: string;
    shadowContextSuffix?: string;
  }): { enabled: boolean; replacement: string; shadowReplacement: string } => {
    const {
      candidate,
      jsonPathKey,
      localInSegment,
      entryRetained,
      entryFindingCounter,
      subPathSuffix,
      shadowContextPrefix,
      shadowContextSuffix,
    } = params;

    const seg = tokenMap.get(jsonPathKey);
    let rawStart = 0;
    let rawEnd = 0;
    if (seg) {
      if (localInSegment && seg.decodedToRaw) {
        const dStart = Math.max(0, Math.min(seg.text.length, candidate.start));
        const dEnd = Math.max(dStart, Math.min(seg.text.length, candidate.end));
        rawStart = seg.decodedToRaw[dStart] ?? seg.rawStart;
        rawEnd = seg.decodedToRaw[dEnd] ?? seg.rawEnd;
      } else {
        rawStart = seg.rawStart;
        rawEnd = seg.rawEnd;
      }
    }

    const normType = normalizeTypeLabel(candidate.type);
    const fullPath = subPathSuffix ? `${jsonPathKey}:${subPathSuffix}` : jsonPathKey;
    const findingId = computeFindingId({
      ruleId: candidate.ruleId,
      type: normType,
      startOffset: rawStart,
      endOffset: rawEnd,
      path: fullPath,
    });

    const enabled = isFindingEnabled(findingId, candidate.category, normType, normalizedToggles);
    const replacement = computeReplacement(
      candidate,
      mode,
      enabled && entryRetained,
      entryRetained ? vaultSession : undefined,
    );
    const shadowReplacement = enabled ? replacement : `[REDACTED:${normType}]`;
    const valueSha256 = sha256Hex(candidate.rawValue);

    entryFindingCounter.count += 1;

    if (entryRetained) {
      const loc = lineIndex.spanToLocation(rawStart, rawEnd);
      const shadowStr = `${shadowContextPrefix ?? ''}${shadowReplacement}${shadowContextSuffix ?? ''}`;
      const maskedExcerpt = buildSafeExcerptFromShadow(shadowStr, (shadowContextPrefix ?? '').length, 120);

      const metadata: FindingMetadata = {};
      if (candidate.jwtMetadata) metadata.jwt = candidate.jwtMetadata;
      if (candidate.entropy !== undefined) metadata.entropy = candidate.entropy;
      if (candidate.provider) metadata.provider = candidate.provider;
      if (candidate.harEntryIndex !== undefined) metadata.harEntryIndex = candidate.harEntryIndex;
      if (candidate.harLocation) metadata.harLocation = scrubMeta(candidate.harLocation);
      if (candidate.contextKey) metadata.contextKey = scrubMeta(candidate.contextKey);

      const finding: RedactionFinding = {
        findingId,
        id: candidate.ruleId,
        ruleId: candidate.ruleId,
        tool: 'redactrail',
        type: normType,
        category: candidate.category,
        title: scrubRawSecrets(candidate.title),
        message: scrubMeta(
          candidate.message || `Detected ${candidate.title} (${normType}) in HAR archive.`,
        ),
        severity: candidate.severity,
        standards: candidate.standards.map((s) => scrubRawSecrets(s)),
        remediation: scrubRawSecrets(candidate.remediation),
        fixable: true,
        file: fileName,
        line: loc.line,
        column: loc.column,
        endLine: loc.endLine,
        endColumn: loc.endColumn,
        start: loc.start,
        end: loc.end,
        byteStart: loc.byteStart,
        byteEnd: loc.byteEnd,
        confidence: candidate.confidence,
        enabled,
        replacement,
        valueSha256,
        maskedExcerpt,
        path: scrubMeta(fullPath),
      };

      if (candidate.provider !== undefined) finding.provider = candidate.provider;
      if (candidate.entropy !== undefined) finding.entropy = candidate.entropy;
      if (candidate.jwtMetadata !== undefined) finding.jwtMetadata = candidate.jwtMetadata;
      if (Object.keys(metadata).length > 0) finding.metadata = metadata;

      retainedFindings.push(finding);
      if (!enabled) {
        retainedProjections.push({
          originalFindingId: findingId,
          ruleId: candidate.ruleId,
          type: normType,
          category: candidate.category,
          valueSha256,
        });
      }
    }

    return { enabled, replacement, shadowReplacement };
  };

  /**
   * Runs built-in + custom detectors on an arbitrary string value, applying toggles and returning
   * the sanitized value while recording findings.
   */
  const sanitizeFreeString = (params: {
    text: string;
    jsonPathKey: string;
    entryIndex?: number;
    harLocation: string;
    entryRetained: boolean;
    entryCounter: { count: number };
    fieldName?: string;
    localInSegment?: boolean;
    subPrefix?: string;
    offsetDeltaInSeg?: number;
  }): { text: string; shadowText: string; redactedCount: number } => {
    const {
      text,
      jsonPathKey,
      entryIndex,
      harLocation,
      entryRetained,
      entryCounter,
      fieldName,
      localInSegment = true,
      subPrefix = '',
      offsetDeltaInSeg = 0,
    } = params;

    if (text.length === 0) return { text, shadowText: text, redactedCount: 0 };

    const candidates = runDetectorsOnText({
      text,
      ...(fieldName !== undefined ? { fieldName } : {}),
      ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
      ...(entropyConfig !== undefined ? { entropyConfig } : {}),
    });
    if (candidates.length === 0) return { text, shadowText: text, redactedCount: 0 };

    const edits: LocalTextEdit[] = [];
    const shadowEdits: LocalTextEdit[] = [];
    let redactedCount = 0;

    for (let i = 0; i < candidates.length; i += 1) {
      const c = candidates[i];
      if (!c) continue;
      const adjusted: RawCandidate = {
        ...c,
        start: c.start + offsetDeltaInSeg,
        end: c.end + offsetDeltaInSeg,
        ...(entryIndex !== undefined ? { harEntryIndex: entryIndex } : {}),
        harLocation,
        ...(fieldName !== undefined ? { contextKey: fieldName } : {}),
      };
      const rec = recordCandidate({
        candidate: adjusted,
        jsonPathKey,
        localInSegment,
        entryRetained,
        entryFindingCounter: entryCounter,
        subPathSuffix: subPrefix ? `${subPrefix}#${i}` : `m${i}`,
        shadowContextPrefix: `${harLocation}: `,
        shadowContextSuffix: '',
      });
      shadowEdits.push({
        start: c.start,
        end: c.end,
        replacement: rec.shadowReplacement,
      });
      if (rec.enabled) {
        redactedCount += 1;
        edits.push({
          start: c.start,
          end: c.end,
          replacement: rec.replacement,
        });
      }
    }

    const shadowText = shadowEdits.length === 0 ? text : applyTextEdits(text, shadowEdits);
    if (edits.length === 0) return { text, shadowText, redactedCount: 0 };
    return { text: applyTextEdits(text, edits), shadowText, redactedCount };
  };

  /**
   * Scrubs a sensitive HAR value (header, cookie, query param, form param):
   * Runs specific detectors FIRST (so JWTs/Stripe/AWS get accurate ruleIds + JWT metadata),
   * falling back to the structural HAR rule (`RT-HAR-001..004`) if no specific detector covered it.
   * Returns both the toggle-respecting `text` and the toggle-independent `shadowText`.
   */
  const sanitizeSensitiveHarValueDetailed = (params: {
    value: string;
    fallbackRuleId: string;
    fallbackType: string;
    fallbackTitle: string;
    jsonPathKey: string;
    entryIndex?: number;
    harLocation: string;
    entryRetained: boolean;
    entryCounter: { count: number };
    fieldName?: string;
    localInSegment?: boolean;
    offsetDeltaInSeg?: number;
    subPrefix?: string;
  }): { text: string; shadowText: string } => {
    const {
      value,
      fallbackRuleId,
      fallbackType,
      fallbackTitle,
      jsonPathKey,
      entryIndex,
      harLocation,
      entryRetained,
      entryCounter,
      fieldName,
      localInSegment = true,
      offsetDeltaInSeg = 0,
      subPrefix = 'har',
    } = params;

    if (isAlreadyRedactedHarValue(value)) {
      return { text: value, shadowText: value };
    }

    // Try specific higher-priority detectors first (provider secrets 500, JWT 400, PII 300, custom 200),
    // delegating ONLY when the specific match covers the ENTIRE trimmed sensitive value.
    // Partial substring matches (e.g. an email embedded inside a composite API key or session token)
    // fall through to the structural HAR rule so the entire credential is scrubbed cleanly.
    const specific = runDetectorsOnText({
      text: value,
      ...(fieldName !== undefined ? { fieldName } : {}),
      ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
      ...(entropyConfig !== undefined ? { entropyConfig } : {}),
    }).filter((c) => c.priorityTier > DETECTOR_PRIORITY.HAR_STRUCTURAL);

    const coversEntireTrimmedValue =
      specific.length === 1 &&
      specific[0] !== undefined &&
      value.slice(0, specific[0].start).trim() === '' &&
      value.slice(specific[0].end).trim() === '';

    if (coversEntireTrimmedValue) {
      const res = sanitizeFreeString({
        text: value,
        jsonPathKey,
        ...(entryIndex !== undefined ? { entryIndex } : {}),
        harLocation,
        entryRetained,
        entryCounter,
        ...(fieldName !== undefined ? { fieldName } : {}),
        localInSegment,
        subPrefix,
        offsetDeltaInSeg,
      });
      return { text: res.text, shadowText: res.shadowText };
    }

    // Emit HAR structural candidate through policy allowlist + severity override
    if (compiledPolicy?.disabledCategories.has('har')) {
      return { text: value, shadowText: value };
    }

    let harCandidate: RawCandidate = {
      ruleId: fallbackRuleId,
      type: fallbackType,
      category: 'har',
      title: fallbackTitle,
      message: `Detected sensitive HAR ${fallbackTitle.toLowerCase()} in ${harLocation}.`,
      severity: 'high',
      standards: STD_HAR_SECRET,
      remediation:
        'Scrub authentication headers, session cookies, and credential query parameters before sharing HAR captures.',
      start: offsetDeltaInSeg,
      end: offsetDeltaInSeg + value.length,
      rawValue: value,
      priorityTier: DETECTOR_PRIORITY.HAR_STRUCTURAL,
      specificity: 5,
      confidence: 0.95,
      ...(entryIndex !== undefined ? { harEntryIndex: entryIndex } : {}),
      harLocation,
      ...(fieldName !== undefined ? { contextKey: fieldName } : {}),
    };

    if (isCandidateAllowlisted(harCandidate, compiledPolicy)) {
      return { text: value, shadowText: value };
    }
    harCandidate = applySeverityOverride(harCandidate, compiledPolicy);

    const rec = recordCandidate({
      candidate: harCandidate,
      jsonPathKey,
      localInSegment,
      entryRetained,
      entryFindingCounter: entryCounter,
      subPathSuffix: subPrefix,
      shadowContextPrefix: `${harLocation}: `,
    });

    return {
      text: rec.enabled ? rec.replacement : value,
      shadowText: rec.shadowReplacement,
    };
  };

  const sanitizeSensitiveHarValue = (
    params: Parameters<typeof sanitizeSensitiveHarValueDetailed>[0],
  ): string => sanitizeSensitiveHarValueDetailed(params).text;

  /**
   * Pre-scrubs `/`-delimited (and `%2F`-delimited) signed base64 segments inside URL paths,
   * SPA `#/` routes, `Set-Cookie Path=`, and HAR `cookies[].path` BEFORE `sanitizeFreeString()`
   * runs so Stage-2 entropy never splits signed base64 tokens at `.`/`:`/`|` or destroys benign
   * route prefixes like `/callback/`.
   */
  const scrubSignedBase64InPathString = (params: {
    pathPortion: string;
    pathOffset: number;
    fallbackRuleId: string;
    fallbackType: string;
    fallbackTitle: string;
    jsonPathKey: string;
    entryIndex?: number;
    harLocation: string;
    subPrefix: string;
    entryRetained: boolean;
    entryCounter: { count: number };
    encodeOutput: (s: string) => string;
  }): {
    text: string;
    shadowText: string;
    freeScanText: string;
    disabledRestores: Array<{ marker: string; raw: string; shadow: string }>;
    changed: boolean;
  } => {
    const {
      pathPortion,
      pathOffset,
      fallbackRuleId,
      fallbackType,
      fallbackTitle,
      jsonPathKey,
      entryIndex,
      harLocation,
      subPrefix,
      entryRetained,
      entryCounter,
      encodeOutput,
    } = params;

    const rawSegs = pathPortion.split('/');
    const outSegs: string[] = [];
    const shadowSegs: string[] = [];
    const freeScanSegs: string[] = [];
    const disabledRestores: Array<{ marker: string; raw: string; shadow: string }> = [];
    let changed = false;
    let segOffset = pathOffset;

    const scrubAtomicToken = (
      rawTok: string,
      tokOffset: number,
      tokSubId: string,
    ): { out: string; shadow: string; freeScan: string; tokenChanged: boolean } | null => {
      if (rawTok.length === 0) return null;
      const { head: rawHead, suffix: trailingSuffix } = splitTrailingQueryOrFragment(rawTok);
      if (rawHead.length === 0) return null;
      const decHead = rawHead.includes('%') ? safeDecodePathSegment(rawHead) : rawHead;
      if (
        !isSignedBase64Token(rawHead) &&
        (decHead === rawHead || !isSignedBase64Token(decHead))
      ) {
        return null;
      }
      const scrubbed = sanitizeSensitiveHarValueDetailed({
        value: decHead,
        fallbackRuleId,
        fallbackType,
        fallbackTitle,
        jsonPathKey,
        ...(entryIndex !== undefined ? { entryIndex } : {}),
        harLocation,
        entryRetained,
        entryCounter,
        localInSegment: decHead === rawHead,
        subPrefix: tokSubId,
        offsetDeltaInSeg: tokOffset,
      });
      const encodedShadow = encodeOutput(scrubbed.shadowText);
      if (scrubbed.text !== decHead) {
        const encodedOut = encodeOutput(scrubbed.text);
        return {
          out: `${encodedOut}${trailingSuffix}`,
          shadow: `${encodedShadow}${trailingSuffix}`,
          freeScan: `${encodedOut}${trailingSuffix}`,
          tokenChanged: true,
        };
      }
      const marker = `[REDACTED:HARSIGNED${disabledRestores.length}]`;
      if (!pathPortion.includes(marker)) {
        disabledRestores.push({ marker, raw: rawHead, shadow: encodedShadow });
        return {
          out: `${rawHead}${trailingSuffix}`,
          shadow: `${encodedShadow}${trailingSuffix}`,
          freeScan: `${marker}${trailingSuffix}`,
          tokenChanged: false,
        };
      }
      return {
        out: `${rawHead}${trailingSuffix}`,
        shadow: `${encodedShadow}${trailingSuffix}`,
        freeScan: `${rawHead}${trailingSuffix}`,
        tokenChanged: false,
      };
    };

    for (let s = 0; s < rawSegs.length; s += 1) {
      const rawSeg = rawSegs[s] ?? '';
      if (rawSeg.length > 0 && /%2f/i.test(rawSeg)) {
        const rawTokens = rawSeg.split(/(%2f)/i);
        const partCount = Math.ceil(rawTokens.length / 2);
        const outSubs: string[] = [];
        const shadowSubs: string[] = [];
        const freeSubs: string[] = [];

        if (partCount <= 64) {
          const partOffsets: number[] = new Array<number>(partCount);
          let off = segOffset;
          for (let p = 0; p < partCount; p += 1) {
            partOffsets[p] = off;
            off += (rawTokens[2 * p] ?? '').length + (rawTokens[2 * p + 1]?.length ?? 0);
          }

          let i = 0;
          while (i < partCount) {
            const maxJ = Math.min(partCount - 1, i + 7);
            let matchedWindow = false;
            const partI = rawTokens[2 * i] ?? '';
            const prefixLooksBenign = isBenignRoutePrefixPart(partI);

            for (let j = maxJ; j >= i; j -= 1) {
              const rawWindow = rawTokens.slice(2 * i, 2 * j + 1).join('');
              if (rawWindow.length === 0) continue;
              const { head: headWindow, suffix: suffixWindow } =
                splitTrailingQueryOrFragment(rawWindow);
              // Do not span past an earlier part that already entered a ?/#/%3F/%23 suffix
              if (j > i && suffixWindow.length > (rawTokens[2 * j] ?? '').length) {
                continue;
              }
              if (headWindow.length === 0) continue;
              const decWindow = headWindow.includes('%')
                ? safeDecodePathSegment(headWindow)
                : headWindow;
              if (
                !isSignedBase64Token(headWindow) &&
                (decWindow === headWindow || !isSignedBase64Token(decWindow))
              ) {
                continue;
              }
              // Preserve benign route prefix (e.g. `api%2F`, `v1.0%2F`, `tok%2F`, leading `%2F`)
              // whenever the strictly shorter window `[i+1..j]` is itself a valid signed base64 token.
              if (j > i && prefixLooksBenign) {
                const shorterRaw = rawTokens.slice(2 * (i + 1), 2 * j + 1).join('');
                const shorterHead = splitTrailingQueryOrFragment(shorterRaw).head;
                const shorterDec = shorterHead.includes('%')
                  ? safeDecodePathSegment(shorterHead)
                  : shorterHead;
                if (
                  isSignedBase64Token(shorterHead) ||
                  (shorterDec !== shorterHead && isSignedBase64Token(shorterDec))
                ) {
                  break;
                }
              }

              const res = scrubAtomicToken(
                rawWindow,
                partOffsets[i] ?? segOffset,
                `${subPrefix}-${s}-${i}-${j}`,
              );
              if (res) {
                outSubs.push(res.out);
                shadowSubs.push(res.shadow);
                freeSubs.push(res.freeScan);
                if (res.tokenChanged) changed = true;
                if (j < partCount - 1) {
                  const sepJ = rawTokens[2 * j + 1] ?? '';
                  outSubs.push(sepJ);
                  shadowSubs.push(sepJ);
                  freeSubs.push(sepJ);
                }
                i = j + 1;
                matchedWindow = true;
                break;
              }
            }

            if (!matchedWindow) {
              outSubs.push(partI);
              shadowSubs.push(partI);
              freeSubs.push(partI);
              if (i < partCount - 1) {
                const sepI = rawTokens[2 * i + 1] ?? '';
                outSubs.push(sepI);
                shadowSubs.push(sepI);
                freeSubs.push(sepI);
              }
              i += 1;
            }
          }
        } else {
          let subOffset = segOffset;
          for (let k = 0; k < rawTokens.length; k += 1) {
            const part = rawTokens[k] ?? '';
            if (k % 2 === 1) {
              outSubs.push(part);
              shadowSubs.push(part);
              freeSubs.push(part);
            } else {
              const res = scrubAtomicToken(part, subOffset, `${subPrefix}-${s}-${k}`);
              if (res) {
                outSubs.push(res.out);
                shadowSubs.push(res.shadow);
                freeSubs.push(res.freeScan);
                if (res.tokenChanged) changed = true;
              } else {
                outSubs.push(part);
                shadowSubs.push(part);
                freeSubs.push(part);
              }
            }
            subOffset += part.length;
          }
        }

        outSegs.push(outSubs.join(''));
        shadowSegs.push(shadowSubs.join(''));
        freeScanSegs.push(freeSubs.join(''));
      } else {
        const res = scrubAtomicToken(rawSeg, segOffset, `${subPrefix}-${s}`);
        if (res) {
          outSegs.push(res.out);
          shadowSegs.push(res.shadow);
          freeScanSegs.push(res.freeScan);
          if (res.tokenChanged) changed = true;
        } else {
          outSegs.push(rawSeg);
          shadowSegs.push(rawSeg);
          freeScanSegs.push(rawSeg);
        }
      }
      segOffset += rawSeg.length + 1;
    }

    return {
      text: outSegs.join('/'),
      shadowText: shadowSegs.join('/'),
      freeScanText: freeScanSegs.join('/'),
      disabledRestores,
      changed,
    };
  };

  const hasDetectedSensitiveContent = (text: string): boolean => {
    if (text.length === 0) return false;
    return (
      runDetectorsOnText({
        text,
        ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
        ...(entropyConfig !== undefined ? { entropyConfig } : {}),
      }).length > 0
    );
  };

  const hasDetectedSensitiveCookieName = (rawName: string): boolean => {
    if (hasDetectedSensitiveContent(rawName)) return true;
    if (rawName.includes('%')) {
      const decoded = safeDecodeUriComponent(rawName);
      if (decoded !== rawName && hasDetectedSensitiveContent(decoded)) {
        return true;
      }
    }
    return false;
  };

  /**
   * Sanitizes a URL base/path portion: preserves whole-URL explicit secrets (credentialed URIs,
   * Slack/Discord/Cloudinary webhooks), pre-scrubs `/`-delimited and `%2F`-delimited signed base64
   * segments BEFORE Stage-2 entropy runs, then runs free-string & percent-decoded path scanning.
   */
  const sanitizeUrlBaseAndPath = (params: {
    basePart: string;
    baseOffset: number;
    jsonPathKey: string;
    entryIndex?: number;
    harLocation: string;
    subPrefix: string;
    entryRetained: boolean;
    entryCounter: { count: number };
  }): { text: string; shadowText: string } => {
    const {
      basePart,
      baseOffset,
      jsonPathKey,
      entryIndex,
      harLocation,
      subPrefix,
      entryRetained,
      entryCounter,
    } = params;
    if (basePart.length === 0) return { text: basePart, shadowText: basePart };

    const schemeSep = basePart.indexOf('://');
    let firstSlash = -1;
    let hasWholeUrlExplicitSecret = false;
    if (schemeSep >= 0) {
      firstSlash = basePart.indexOf('/', schemeSep + 3);
      if (scanCredentialedUris(basePart).length > 0) {
        hasWholeUrlExplicitSecret = true;
      } else if (firstSlash >= 0) {
        const provMatches = scanProviderSecrets(basePart);
        for (let p = 0; p < provMatches.length; p += 1) {
          const pm = provMatches[p];
          if (pm && pm.start <= firstSlash && pm.end > firstSlash) {
            hasWholeUrlExplicitSecret = true;
            break;
          }
        }
      }
    }

    if (hasWholeUrlExplicitSecret) {
      const wholeRes = sanitizeFreeString({
        text: basePart,
        jsonPathKey,
        ...(entryIndex !== undefined ? { entryIndex } : {}),
        harLocation,
        entryRetained,
        entryCounter,
        localInSegment: true,
        subPrefix,
        offsetDeltaInSeg: baseOffset,
      });
      return { text: wholeRes.text, shadowText: wholeRes.shadowText };
    }

    const pathStart = schemeSep >= 0 ? (firstSlash >= 0 ? firstSlash : basePart.length) : 0;
    const originPrefix = basePart.slice(0, pathStart);
    const rawPathPortion = basePart.slice(pathStart);

    const signedPass =
      rawPathPortion.length > 0
        ? scrubSignedBase64InPathString({
            pathPortion: rawPathPortion,
            pathOffset: baseOffset + pathStart,
            fallbackRuleId: 'RT-HAR-003',
            fallbackType: 'QUERY_SECRET',
            fallbackTitle: 'Sensitive URL Path Token',
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} path`,
            subPrefix: `${subPrefix}-signed`,
            entryRetained,
            entryCounter,
            encodeOutput: encodePathSafeReplacement,
          })
        : {
            text: rawPathPortion,
            shadowText: rawPathPortion,
            freeScanText: rawPathPortion,
            disabledRestores: [],
            changed: false,
          };

    const freeInput = originPrefix + signedPass.freeScanText;
    const baseRes = sanitizeFreeString({
      text: freeInput,
      jsonPathKey,
      ...(entryIndex !== undefined ? { entryIndex } : {}),
      harLocation,
      entryRetained,
      entryCounter,
      localInSegment: !signedPass.changed && signedPass.disabledRestores.length === 0,
      subPrefix,
      offsetDeltaInSeg: baseOffset,
    });

    let outBase = baseRes.text;
    let shadowBase = baseRes.shadowText;
    for (let d = 0; d < signedPass.disabledRestores.length; d += 1) {
      const dr = signedPass.disabledRestores[d];
      if (!dr) continue;
      outBase = outBase.replace(dr.marker, dr.raw);
      shadowBase = shadowBase.replace(dr.marker, dr.shadow);
    }

    const outSchemeSep = outBase.indexOf('://');
    let outPathStart = 0;
    if (outSchemeSep >= 0) {
      const slash = outBase.indexOf('/', outSchemeSep + 3);
      if (slash < 0) return { text: outBase, shadowText: shadowBase };
      outPathStart = slash;
    }

    const outOrigin = outBase.slice(0, outPathStart);
    const outPathPortion = outBase.slice(outPathStart);
    if (!outPathPortion.includes('%')) {
      return { text: outBase, shadowText: shadowBase };
    }

    const pathSegs = outPathPortion.split('/');
    const shadowSchemeSep = shadowBase.indexOf('://');
    const shadowPathStart =
      shadowSchemeSep >= 0 ? shadowBase.indexOf('/', shadowSchemeSep + 3) : 0;
    const shadowOrigin = shadowPathStart >= 0 ? shadowBase.slice(0, shadowPathStart) : shadowBase;
    const shadowSegs = shadowPathStart >= 0 ? shadowBase.slice(shadowPathStart).split('/') : [];
    const shadowAligned = shadowPathStart >= 0 && shadowSegs.length === pathSegs.length;

    let pctChanged = false;
    let shadowPctChanged = false;
    let segOffset = baseOffset + outPathStart;

    for (let s = 0; s < pathSegs.length; s += 1) {
      const rawSeg = pathSegs[s] ?? '';
      if (rawSeg.length > 0 && rawSeg.includes('%')) {
        const decodedSeg = safeDecodePathSegment(rawSeg);
        if (decodedSeg !== rawSeg) {
          const segRes = sanitizeFreeString({
            text: decodedSeg,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} path`,
            entryRetained,
            entryCounter,
            localInSegment: false,
            subPrefix: `${subPrefix}-path-${s}`,
            offsetDeltaInSeg: segOffset,
          });
          if (segRes.text !== decodedSeg) {
            pathSegs[s] = encodePathSafeReplacement(segRes.text);
            pctChanged = true;
          }
          if (shadowAligned && segRes.shadowText !== decodedSeg) {
            shadowSegs[s] = encodePathSafeReplacement(segRes.shadowText);
            shadowPctChanged = true;
          }
        }
      }
      segOffset += rawSeg.length + 1;
    }

    if (pctChanged) {
      outBase = outOrigin + pathSegs.join('/');
    }
    if (shadowPctChanged && shadowAligned) {
      shadowBase = shadowOrigin + shadowSegs.join('/');
    }
    return { text: outBase, shadowText: shadowBase };
  };

  /**
   * Unified sanitizer for `&`-delimited URL `?query`, URL `#fragment`, and
   * `application/x-www-form-urlencoded` parameter lists.
   *
   * Guarantees:
   * 1. Unkeyed tokens (bare secrets, base64 `=`/`==`, signed base64 `=.sig`/`==.sig`/`==:sig`,
   *    leading/trailing `=`, `Bearer ...=xyz`, and SPA `#verify/...` / `#/verify/...&...` routes)
   *    are never split into an unscanned `rawKey`.
   * 2. Unmistakable signed base64 tokens (`isSignedBase64Token`) are atomically redacted via
   *    `sanitizeSensitiveHarValueDetailed()` so neither payload nor signature leaks.
   * 3. On keyed `key=value` pairs, BOTH `decodedKey` (via `sanitizeFreeString`) AND `decodedVal`
   *    (via `sanitizeSensitiveHarValueDetailed` or `sanitizeFreeString`) are scanned — using the
   *    already-sanitized `safeKeyLabel` for downstream finding metadata so no raw key leaks!
   */
  const sanitizeEncodedParamPairs = (params: {
    paramStr: string;
    baseOffset: number;
    jsonPathKey: string;
    entryIndex?: number;
    harLocation: string;
    partKind: 'query' | 'fragment' | 'form';
    subPrefixBase: string;
    localInSegment: boolean;
    entryRetained: boolean;
    entryCounter: { count: number };
  }): { text: string; shadowText: string; redactedCount: number } => {
    const {
      paramStr,
      baseOffset,
      jsonPathKey,
      entryIndex,
      harLocation,
      partKind,
      subPrefixBase,
      localInSegment,
      entryRetained,
      entryCounter,
    } = params;

    const pairs = paramStr.split('&');
    let runningOffset = baseOffset;
    let totalRedacted = 0;
    const sanitizedPairs: string[] = [];
    const shadowPairs: string[] = [];

    const fallbackRuleId = partKind === 'form' ? 'RT-HAR-004' : 'RT-HAR-003';
    const fallbackTitle =
      partKind === 'fragment'
        ? 'Sensitive URL Fragment Parameter'
        : partKind === 'form'
          ? 'Sensitive Form Parameter'
          : 'Sensitive Query Parameter';

    const isFragment = partKind === 'fragment';
    for (let i = 0; i < pairs.length; i += 1) {
      const pair = pairs[i] ?? '';

      let isFragmentRoute = false;
      if (isFragment && pair.length > 0) {
        const startsWithSlash = pair.startsWith('/') || /^%2f/i.test(pair);
        if (startsWithSlash) {
          isFragmentRoute = true;
        } else {
          const eqIdxCheck = pair.indexOf('=');
          const beforeEq = eqIdxCheck >= 0 ? pair.slice(0, eqIdxCheck) : pair;
          if (beforeEq.includes('/') || /%2f/i.test(beforeEq)) {
            const decodedPairCheck = decodeParamComponent(pair, true);
            const firstSlashPart = beforeEq.split(/\/|%2f/i)[0] ?? '';
            isFragmentRoute = !(
              isSignedBase64Token(decodedPairCheck) &&
              !isBenignRoutePrefixPart(firstSlashPart)
            );
          }
        }
      }

      if (isFragmentRoute) {
        const routeRes = sanitizeUrlBaseAndPath({
          basePart: pair,
          baseOffset: runningOffset,
          jsonPathKey,
          ...(entryIndex !== undefined ? { entryIndex } : {}),
          harLocation: `${harLocation} fragment`,
          subPrefix: `${subPrefixBase}r${i}`,
          entryRetained,
          entryCounter,
        });
        if (routeRes.text !== pair) totalRedacted += 1;
        sanitizedPairs.push(routeRes.text);
        shadowPairs.push(routeRes.shadowText);
      } else if (isUnkeyedParamPair(pair, sensitiveParams, isFragment)) {
        const decodedPair = decodeParamComponent(pair, isFragment);
        if (isSignedBase64Token(decodedPair)) {
          const scrubbed = sanitizeSensitiveHarValueDetailed({
            value: decodedPair,
            fallbackRuleId,
            fallbackType: partKind === 'form' ? 'FORM_SECRET' : 'QUERY_SECRET',
            fallbackTitle,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind}`,
            entryRetained,
            entryCounter,
            localInSegment,
            offsetDeltaInSeg: runningOffset,
            subPrefix: `${subPrefixBase}${i}`,
          });
          if (scrubbed.text !== decodedPair) {
            totalRedacted += 1;
            sanitizedPairs.push(encodeParamOutput(scrubbed.text, isFragment));
          } else {
            sanitizedPairs.push(pair);
          }
          shadowPairs.push(
            scrubbed.shadowText === decodedPair
              ? pair
              : encodeParamOutput(scrubbed.shadowText, isFragment),
          );
        } else if (hasPathOrQuerySuffixDelimiter(pair, decodedPair)) {
          const signedPathPass = scrubSignedBase64InPathString({
            pathPortion: pair,
            pathOffset: runningOffset,
            fallbackRuleId,
            fallbackType: partKind === 'form' ? 'FORM_SECRET' : 'QUERY_SECRET',
            fallbackTitle,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind}`,
            subPrefix: `${subPrefixBase}${i}-s`,
            entryRetained,
            entryCounter,
            encodeOutput: (s) => encodeParamOutput(s, isFragment),
          });
          if (signedPathPass.changed) totalRedacted += 1;
          const freeInput = signedPathPass.freeScanText;
          const freeDecoded = decodeParamComponent(freeInput, isFragment);
          const res = sanitizeFreeString({
            text: freeDecoded,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind}`,
            entryRetained,
            entryCounter,
            localInSegment:
              localInSegment &&
              freeDecoded === freeInput &&
              !signedPathPass.changed &&
              signedPathPass.disabledRestores.length === 0,
            subPrefix: `${subPrefixBase}${i}`,
            offsetDeltaInSeg: runningOffset,
          });
          totalRedacted += res.redactedCount;
          let outPair =
            res.text === freeDecoded
              ? signedPathPass.text
              : encodeParamOutput(res.text, isFragment);
          let shadowPair =
            res.shadowText === freeDecoded
              ? signedPathPass.shadowText
              : encodeParamOutput(res.shadowText, isFragment);
          for (let d = 0; d < signedPathPass.disabledRestores.length; d += 1) {
            const dr = signedPathPass.disabledRestores[d];
            if (!dr) continue;
            outPair = outPair.replace(dr.marker, dr.raw);
            shadowPair = shadowPair.replace(dr.marker, dr.shadow);
          }
          sanitizedPairs.push(outPair);
          shadowPairs.push(shadowPair);
        } else {
          const res = sanitizeFreeString({
            text: decodedPair,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind}`,
            entryRetained,
            entryCounter,
            localInSegment,
            subPrefix: `${subPrefixBase}${i}`,
            offsetDeltaInSeg: runningOffset,
          });
          totalRedacted += res.redactedCount;
          sanitizedPairs.push(
            res.text === decodedPair ? pair : encodeParamOutput(res.text, isFragment),
          );
          shadowPairs.push(
            res.shadowText === decodedPair ? pair : encodeParamOutput(res.shadowText, isFragment),
          );
        }
      } else {
        const eqIdx = pair.indexOf('=');
        const rawKey = pair.slice(0, eqIdx);
        const rawVal = pair.slice(eqIdx + 1);
        const decodedKey = decodeParamComponent(rawKey, isFragment);
        const decodedVal = decodeParamComponent(rawVal, isFragment);
        const keyLower = decodedKey.trim().toLowerCase();
        const valOffset = runningOffset + eqIdx + 1;

        // Defense-in-depth: ALWAYS scan `decodedKey` so no AWS key, provider secret, JWT,
        // email, IPv4, SSN, CC, or high-entropy token can hide on the left side of `=`.
        const keyRes = sanitizeFreeString({
          text: decodedKey,
          jsonPathKey,
          ...(entryIndex !== undefined ? { entryIndex } : {}),
          harLocation: `${harLocation} ${partKind} key`,
          entryRetained,
          entryCounter,
          localInSegment,
          subPrefix: `${subPrefixBase}k${i}`,
          offsetDeltaInSeg: runningOffset,
        });
        totalRedacted += keyRes.redactedCount;
        const outKey =
          keyRes.text === decodedKey ? rawKey : encodeParamOutput(keyRes.text, isFragment);
        const shadowKey =
          keyRes.shadowText === decodedKey
            ? rawKey
            : encodeParamOutput(keyRes.shadowText, isFragment);
        // Use shadow-redacted + scrubMeta key label so disabled key toggles never leak into value metadata.
        const safeKeyLabel = scrubMeta(keyRes.shadowText);

        if (sensitiveParams.has(keyLower)) {
          const scrubbedVal = sanitizeSensitiveHarValueDetailed({
            value: decodedVal,
            fallbackRuleId,
            fallbackType:
              partKind === 'form'
                ? 'FORM_SECRET'
                : keyLower.includes('key')
                  ? 'API_KEY'
                  : 'QUERY_SECRET',
            fallbackTitle,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind} "${safeKeyLabel}"`,
            entryRetained,
            entryCounter,
            fieldName: safeKeyLabel,
            localInSegment,
            offsetDeltaInSeg: valOffset,
            subPrefix: `${subPrefixBase}p${i}`,
          });
          if (scrubbedVal.text !== decodedVal) totalRedacted += 1;
          const outVal =
            scrubbedVal.text === decodedVal
              ? rawVal
              : encodeParamOutput(scrubbedVal.text, isFragment);
          const shadowVal =
            scrubbedVal.shadowText === decodedVal
              ? rawVal
              : encodeParamOutput(scrubbedVal.shadowText, isFragment);
          sanitizedPairs.push(`${outKey}=${outVal}`);
          shadowPairs.push(`${shadowKey}=${shadowVal}`);
        } else if (isSignedBase64Token(decodedVal)) {
          const scrubbedVal = sanitizeSensitiveHarValueDetailed({
            value: decodedVal,
            fallbackRuleId,
            fallbackType: partKind === 'form' ? 'FORM_SECRET' : 'QUERY_SECRET',
            fallbackTitle,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind} "${safeKeyLabel}"`,
            entryRetained,
            entryCounter,
            fieldName: safeKeyLabel,
            localInSegment,
            offsetDeltaInSeg: valOffset,
            subPrefix: `${subPrefixBase}p${i}`,
          });
          if (scrubbedVal.text !== decodedVal) totalRedacted += 1;
          const outVal =
            scrubbedVal.text === decodedVal
              ? rawVal
              : encodeParamOutput(scrubbedVal.text, isFragment);
          const shadowVal =
            scrubbedVal.shadowText === decodedVal
              ? rawVal
              : encodeParamOutput(scrubbedVal.shadowText, isFragment);
          sanitizedPairs.push(`${outKey}=${outVal}`);
          shadowPairs.push(`${shadowKey}=${shadowVal}`);
        } else if (hasPathOrQuerySuffixDelimiter(rawVal, decodedVal)) {
          const signedPathPass = scrubSignedBase64InPathString({
            pathPortion: rawVal,
            pathOffset: valOffset,
            fallbackRuleId,
            fallbackType: partKind === 'form' ? 'FORM_SECRET' : 'QUERY_SECRET',
            fallbackTitle,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind} "${safeKeyLabel}"`,
            subPrefix: `${subPrefixBase}p${i}-s`,
            entryRetained,
            entryCounter,
            encodeOutput: (s) => encodeParamOutput(s, isFragment),
          });
          if (signedPathPass.changed) totalRedacted += 1;
          const freeInput = signedPathPass.freeScanText;
          const freeDecoded = decodeParamComponent(freeInput, isFragment);
          const valRes = sanitizeFreeString({
            text: freeDecoded,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind} "${safeKeyLabel}"`,
            entryRetained,
            entryCounter,
            fieldName: safeKeyLabel,
            localInSegment:
              localInSegment &&
              freeDecoded === freeInput &&
              !signedPathPass.changed &&
              signedPathPass.disabledRestores.length === 0,
            subPrefix: `${subPrefixBase}p${i}`,
            offsetDeltaInSeg: valOffset,
          });
          totalRedacted += valRes.redactedCount;
          let outVal =
            valRes.text === freeDecoded
              ? signedPathPass.text
              : encodeParamOutput(valRes.text, isFragment);
          let shadowVal =
            valRes.shadowText === freeDecoded
              ? signedPathPass.shadowText
              : encodeParamOutput(valRes.shadowText, isFragment);
          for (let d = 0; d < signedPathPass.disabledRestores.length; d += 1) {
            const dr = signedPathPass.disabledRestores[d];
            if (!dr) continue;
            outVal = outVal.replace(dr.marker, dr.raw);
            shadowVal = shadowVal.replace(dr.marker, dr.shadow);
          }
          sanitizedPairs.push(`${outKey}=${outVal}`);
          shadowPairs.push(`${shadowKey}=${shadowVal}`);
        } else {
          const valRes = sanitizeFreeString({
            text: decodedVal,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} ${partKind} "${safeKeyLabel}"`,
            entryRetained,
            entryCounter,
            fieldName: safeKeyLabel,
            localInSegment,
            subPrefix: `${subPrefixBase}p${i}`,
            offsetDeltaInSeg: valOffset,
          });
          totalRedacted += valRes.redactedCount;
          const outVal =
            valRes.text === decodedVal ? rawVal : encodeParamOutput(valRes.text, isFragment);
          const shadowVal =
            valRes.shadowText === decodedVal
              ? rawVal
              : encodeParamOutput(valRes.shadowText, isFragment);
          sanitizedPairs.push(`${outKey}=${outVal}`);
          shadowPairs.push(`${shadowKey}=${shadowVal}`);
        }
      }
      runningOffset += pair.length + 1;
    }

    return {
      text: sanitizedPairs.join('&'),
      shadowText: shadowPairs.join('&'),
      redactedCount: totalRedacted,
    };
  };

  /**
   * Sanitizes a URL string (userinfo + percent-decoded path + query params + `#fragment`)
   * WITHOUT percent-encoding `[REDACTED:...]` or `[TOKEN_01]`, returning both toggle-respecting
   * `text` and toggle-independent `shadowText` for `harInspection.entries[].url`.
   */
  const sanitizeHarUrl = (params: {
    url: string;
    jsonPathKey: string;
    entryIndex?: number;
    harLocation: string;
    entryRetained: boolean;
    entryCounter: { count: number };
  }): { text: string; shadowText: string } => {
    const { url, jsonPathKey, entryIndex, harLocation, entryRetained, entryCounter } = params;
    if (url.length === 0) return { text: url, shadowText: url };

    // Separate fragment `#...`
    const hashIdx = url.indexOf('#');
    const beforeHash = hashIdx >= 0 ? url.slice(0, hashIdx) : url;
    const rawFragment = hashIdx >= 0 ? url.slice(hashIdx + 1) : null;

    // Separate query `?...`
    const qIdx = beforeHash.indexOf('?');
    const rawBasePart = qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash;
    const queryPart = qIdx >= 0 ? beforeHash.slice(qIdx + 1) : null;

    // 1. Scrub URL authority/userinfo + path (including signed b64 & percent-encoded segments)
    const baseRes = sanitizeUrlBaseAndPath({
      basePart: rawBasePart,
      baseOffset: 0,
      jsonPathKey,
      ...(entryIndex !== undefined ? { entryIndex } : {}),
      harLocation,
      subPrefix: 'url-base',
      entryRetained,
      entryCounter,
    });

    // 2. Scrub query parameters directly in place
    const queryRes =
      queryPart !== null
        ? sanitizeEncodedParamPairs({
            paramStr: queryPart,
            baseOffset: qIdx + 1,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation,
            partKind: 'query',
            subPrefixBase: 'q',
            localInSegment: true,
            entryRetained,
            entryCounter,
          })
        : null;

    // 3. Scrub URL `#fragment` (OAuth key=value fragments, SPA hash routes, or opaque/signed tokens)
    let sanitizedFragment = '';
    let shadowFragment = '';
    if (rawFragment !== null) {
      if (rawFragment.length === 0) {
        sanitizedFragment = '#';
        shadowFragment = '#';
      } else {
        const fragQIdx = rawFragment.indexOf('?');
        const fragPrefix = fragQIdx >= 0 ? rawFragment.slice(0, fragQIdx) : '';
        const isSpaRouteFragment =
          fragQIdx >= 0 &&
          (fragPrefix.startsWith('/') || /^%2f/i.test(fragPrefix) || !fragPrefix.includes('='));
        if (isSpaRouteFragment) {
          const fBase = sanitizeUrlBaseAndPath({
            basePart: fragPrefix,
            baseOffset: hashIdx + 1,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} fragment`,
            subPrefix: 'frag-base',
            entryRetained,
            entryCounter,
          });
          const fQuery = sanitizeEncodedParamPairs({
            paramStr: rawFragment.slice(fragQIdx + 1),
            baseOffset: hashIdx + 1 + fragQIdx + 1,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation,
            partKind: 'fragment',
            subPrefixBase: 'fq',
            localInSegment: true,
            entryRetained,
            entryCounter,
          });
          sanitizedFragment = `#${fBase.text}?${fQuery.text}`;
          shadowFragment = `#${fBase.shadowText}?${fQuery.shadowText}`;
        } else if (rawFragment.startsWith('/') && !rawFragment.includes('&')) {
          const fPath = sanitizeUrlBaseAndPath({
            basePart: rawFragment,
            baseOffset: hashIdx + 1,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation: `${harLocation} fragment`,
            subPrefix: 'frag-path',
            entryRetained,
            entryCounter,
          });
          sanitizedFragment = `#${fPath.text}`;
          shadowFragment = `#${fPath.shadowText}`;
        } else {
          const fParams = sanitizeEncodedParamPairs({
            paramStr: rawFragment,
            baseOffset: hashIdx + 1,
            jsonPathKey,
            ...(entryIndex !== undefined ? { entryIndex } : {}),
            harLocation,
            partKind: 'fragment',
            subPrefixBase: 'f',
            localInSegment: true,
            entryRetained,
            entryCounter,
          });
          sanitizedFragment = `#${fParams.text}`;
          shadowFragment = `#${fParams.shadowText}`;
        }
      }
    }

    return {
      text: `${baseRes.text}${queryRes !== null ? `?${queryRes.text}` : ''}${sanitizedFragment}`,
      shadowText: `${baseRes.shadowText}${queryRes !== null ? `?${queryRes.shadowText}` : ''}${shadowFragment}`,
    };
  };

  /**
   * Format-preserving body sanitizer for HAR `postData.text` & `response.content.text`.
   * Preserves nested JSON validity (`JSON.parse()` succeeds on redacted body!) and handles
   * `x-www-form-urlencoded` and plain text bodies.
   */
  const sanitizeHarBodyText = (params: {
    bodyText: string;
    mimeType: string;
    jsonPathKey: string;
    entryIndex: number;
    harLocation: string;
    entryRetained: boolean;
    entryCounter: { count: number };
  }): { text: string; redactedCount: number } => {
    const { bodyText, mimeType, jsonPathKey, entryIndex, harLocation, entryRetained, entryCounter } = params;
    if (bodyText.length === 0) return { text: bodyText, redactedCount: 0 };

    const trimmed = bodyText.trim();
    const looksJson =
      mimeType.toLowerCase().includes('json') ||
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'));

    if (looksJson) {
      let validJson = false;
      try {
        const parsedBody: unknown = JSON.parse(bodyText);
        validJson = typeof parsedBody === 'object' && parsedBody !== null;
      } catch {
        validJson = false;
      }

      if (validJson) {
        const innerSegs = scanJsonStringTokens(bodyText, 0, 0);
        const segmentPatches: Array<{ replaceStart: number; replaceEnd: number; text: string }> = [];
        const shadowKeyMap = new Map<string, string>();
        const scrubJsonPathParts = (
          parts?: ReadonlyArray<string | number>,
          fallbackKey?: string,
        ): string => {
          if (parts && parts.length > 0) {
            const safeParts: string[] = [];
            for (let p = 0; p < parts.length; p += 1) {
              const rawPart = String(parts[p]);
              const mapped = shadowKeyMap.get(rawPart);
              safeParts.push(mapped !== undefined ? scrubMeta(mapped) : scrubMeta(rawPart));
            }
            return safeParts.join('.');
          }
          if (fallbackKey) {
            const mapped = shadowKeyMap.get(fallbackKey);
            return mapped !== undefined ? scrubMeta(mapped) : scrubMeta(fallbackKey);
          }
          return '';
        };
        let totalRedacted = 0;

        for (let s = 0; s < innerSegs.length; s += 1) {
          const innerSeg = innerSegs[s];
          if (!innerSeg || innerSeg.text.length === 0) continue;

          const cands = runDetectorsOnText({
            text: innerSeg.text,
            ...(innerSeg.contextKey !== undefined ? { fieldName: innerSeg.contextKey } : {}),
            ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
            ...(entropyConfig !== undefined ? { entropyConfig } : {}),
          });
          if (cands.length === 0) continue;

          // Register a pre-shadow key replacement BEFORE building safeInnerPath/harLocation
          // so the key's OWN finding never leaks raw PII, entropy, custom, or provider secrets!
          if (innerSeg.kind === 'json-key') {
            const preShadowEdits: LocalTextEdit[] = [];
            for (let k = 0; k < cands.length; k += 1) {
              const c = cands[k];
              if (!c) continue;
              preShadowEdits.push({
                start: c.start,
                end: c.end,
                replacement: `[REDACTED:${normalizeTypeLabel(c.type)}]`,
              });
            }
            if (preShadowEdits.length > 0) {
              shadowKeyMap.set(innerSeg.text, applyTextEdits(innerSeg.text, preShadowEdits));
            }
          }

          const localEdits: LocalTextEdit[] = [];
          const shadowEdits: LocalTextEdit[] = [];
          const safeContextKey =
            innerSeg.contextKey !== undefined
              ? scrubMeta(shadowKeyMap.get(innerSeg.contextKey) ?? innerSeg.contextKey)
              : undefined;
          const safeInnerPath = scrubJsonPathParts(
            innerSeg.meta?.jsonPath,
            innerSeg.meta?.jsonPathKey,
          );

          for (let k = 0; k < cands.length; k += 1) {
            const c = cands[k];
            if (!c) continue;
            const rec = recordCandidate({
              candidate: {
                ...c,
                harEntryIndex: entryIndex,
                harLocation: `${harLocation}${safeInnerPath ? `.${safeInnerPath}` : ''}`,
                ...(safeContextKey !== undefined ? { contextKey: safeContextKey } : {}),
              },
              jsonPathKey,
              localInSegment: false,
              entryRetained,
              entryFindingCounter: entryCounter,
              subPathSuffix: `body-json-${s}-${k}`,
              shadowContextPrefix: `${safeContextKey ?? 'body'}: `,
            });
            shadowEdits.push({
              start: c.start,
              end: c.end,
              replacement: rec.shadowReplacement,
            });
            if (rec.enabled) {
              totalRedacted += 1;
              localEdits.push({
                start: c.start,
                end: c.end,
                replacement: rec.replacement,
              });
            }
          }

          if (innerSeg.kind === 'json-key' && shadowEdits.length > 0) {
            shadowKeyMap.set(innerSeg.text, applyTextEdits(innerSeg.text, shadowEdits));
          }

          if (localEdits.length > 0) {
            segmentPatches.push(innerSeg.applyEdits(bodyText, localEdits));
          }
        }

        if (segmentPatches.length === 0) {
          return { text: bodyText, redactedCount: 0 };
        }
        const outBody = applyTextEdits(
          bodyText,
          segmentPatches.map((p) => ({
            start: p.replaceStart,
            end: p.replaceEnd,
            replacement: p.text,
          })),
        );
        return { text: outBody, redactedCount: totalRedacted };
      }
    }

    if (mimeType.toLowerCase().includes('x-www-form-urlencoded')) {
      return sanitizeEncodedParamPairs({
        paramStr: bodyText,
        baseOffset: 0,
        jsonPathKey,
        entryIndex,
        harLocation,
        partKind: 'form',
        subPrefixBase: 'form',
        localInSegment: false,
        entryRetained,
        entryCounter,
      });
    }

    return sanitizeFreeString({
      text: bodyText,
      jsonPathKey,
      entryIndex,
      harLocation,
      entryRetained,
      entryCounter,
      localInSegment: false,
      subPrefix: 'body-text',
    });
  };

  /**
   * Sanitizes a HAR headers[] array (request.headers or response.headers).
   */
  const sanitizeHeadersArray = (
    headers: unknown,
    basePath: string,
    entryIndex: number,
    entryRetained: boolean,
    entryCounter: { count: number },
  ): void => {
    if (!Array.isArray(headers)) return;
    for (let h = 0; h < headers.length; h += 1) {
      const hdr = headers[h];
      if (!isPlainRecord(hdr)) continue;
      const rawName = typeof hdr['name'] === 'string' ? hdr['name'] : '';
      const val = typeof hdr['value'] === 'string' ? hdr['value'] : '';
      const nameLower = rawName.trim().toLowerCase();

      // Defense-in-depth: scan non-standard header names (e.g. X-AKIA...) so secrets embedded
      // in custom header names are redacted in HAR output and never leak into value metadata.
      let safeHeaderName = rawName;
      if (rawName.length > 0 && !DEFAULT_SENSITIVE_HEADERS.has(nameLower)) {
        const nameRes = sanitizeFreeString({
          text: rawName,
          jsonPathKey: `${basePath}.${h}.name`,
          entryIndex,
          harLocation: 'header name',
          entryRetained,
          entryCounter,
          localInSegment: true,
          subPrefix: `hdr-${h}-name`,
        });
        if (nameRes.text !== rawName) {
          hdr['name'] = nameRes.text;
        }
        safeHeaderName = nameRes.shadowText;
      }
      safeHeaderName = scrubMeta(safeHeaderName);

      // Official HAR 1.2 optional `headers[].comment` (always scanned even when value is empty)
      if (typeof hdr['comment'] === 'string' && hdr['comment'].length > 0) {
        const cRes = sanitizeFreeString({
          text: hdr['comment'],
          jsonPathKey: `${basePath}.${h}.comment`,
          entryIndex,
          harLocation: `header "${safeHeaderName}" comment`,
          entryRetained,
          entryCounter,
          localInSegment: true,
          subPrefix: `hdr-${h}-comment`,
        });
        hdr['comment'] = cRes.text;
      }

      if (val.length === 0) continue;

      const valPath = `${basePath}.${h}.value`;
      const locLabel = `header "${safeHeaderName}"`;

      if (nameLower === 'authorization' || nameLower === 'proxy-authorization') {
        const schemeMatch = AUTH_SCHEME_PREFIX_RE.exec(val);
        if (schemeMatch && schemeMatch[1] && schemeMatch[2] && schemeMatch[3]) {
          const scheme = schemeMatch[1];
          const ws = schemeMatch[2];
          const cred = schemeMatch[3];
          const scrubbedCred = sanitizeSensitiveHarValue({
            value: cred,
            fallbackRuleId: 'RT-HAR-001',
            fallbackType: 'AUTH_HEADER',
            fallbackTitle: 'Sensitive Authorization Header',
            jsonPathKey: valPath,
            entryIndex,
            harLocation: locLabel,
            entryRetained,
            entryCounter,
            fieldName: safeHeaderName,
            localInSegment: true,
            offsetDeltaInSeg: scheme.length + ws.length,
            subPrefix: `hdr-auth-${h}`,
          });
          hdr['value'] = `${scheme}${ws}${scrubbedCred}`;
        } else {
          hdr['value'] = sanitizeSensitiveHarValue({
            value: val,
            fallbackRuleId: 'RT-HAR-001',
            fallbackType: 'AUTH_HEADER',
            fallbackTitle: 'Sensitive Authorization Header',
            jsonPathKey: valPath,
            entryIndex,
            harLocation: locLabel,
            entryRetained,
            entryCounter,
            fieldName: safeHeaderName,
            localInSegment: true,
            subPrefix: `hdr-auth-${h}`,
          });
        }
        continue;
      }

      if (nameLower === 'cookie') {
        const parts = val.split(';');
        const outParts: string[] = [];
        let running = 0;
        const harDisabledInPolicy = compiledPolicy?.disabledCategories.has('har') === true;

        for (let cIdx = 0; cIdx < parts.length; cIdx += 1) {
          const part = parts[cIdx] ?? '';
          const structUnkeyed = isUnkeyedCookieSegment(part);
          let treatAsUnkeyed = structUnkeyed;

          if (!structUnkeyed && !harDisabledInPolicy) {
            const eqIdx = part.indexOf('=');
            const leftTrimmed = part.slice(0, eqIdx).trim();
            if (hasDetectedSensitiveCookieName(leftTrimmed)) {
              treatAsUnkeyed = true;
            }
          }

          if (treatAsUnkeyed) {
            const trimmedPart = part.trim();
            if (trimmedPart.length === 0) {
              outParts.push(part);
            } else {
              const leadWsLen = part.length - part.trimStart().length;
              const trailWsLen = part.length - part.trimEnd().length;
              const leadWs = part.slice(0, leadWsLen);
              const trailWs = trailWsLen > 0 ? part.slice(part.length - trailWsLen) : '';
              const scrubbedPart = sanitizeSensitiveHarValue({
                value: trimmedPart,
                fallbackRuleId: 'RT-HAR-002',
                fallbackType: 'COOKIE',
                fallbackTitle: 'Sensitive Cookie Value',
                jsonPathKey: valPath,
                entryIndex,
                harLocation: 'Cookie',
                entryRetained,
                entryCounter,
                localInSegment: true,
                offsetDeltaInSeg: running + leadWsLen,
                subPrefix: `cookie-${h}-${cIdx}`,
              });
              outParts.push(`${leadWs}${scrubbedPart}${trailWs}`);
            }
          } else {
            const eqIdx = part.indexOf('=');
            const left = part.slice(0, eqIdx);
            const rawCookieVal = part.slice(eqIdx + 1);
            const trimmedCookieVal = rawCookieVal.trim();
            const leadWsLen = rawCookieVal.length - rawCookieVal.trimStart().length;

            // When policy disables category 'har', still scrub explicit secrets (incl. percent-encoded) in cookie name
            let safeLeft = left;
            let safeLeftShadow = left;
            if (harDisabledInPolicy) {
              const decodedLeft = left.includes('%') ? safeDecodeUriComponent(left) : left;
              const leftRes = sanitizeFreeString({
                text: decodedLeft,
                jsonPathKey: valPath,
                entryIndex,
                harLocation: 'Cookie name',
                entryRetained,
                entryCounter,
                localInSegment: decodedLeft === left,
                offsetDeltaInSeg: running,
                subPrefix: `cookie-${h}-${cIdx}-name`,
              });
              if (leftRes.text !== decodedLeft) {
                safeLeft = decodedLeft === left ? leftRes.text : encodeParamValueSafe(leftRes.text);
              }
              safeLeftShadow = leftRes.shadowText;
            }

            const safeLeftLabel = scrubMeta(safeLeftShadow.trim());
            const scrubbedVal = sanitizeSensitiveHarValue({
              value: trimmedCookieVal,
              fallbackRuleId: 'RT-HAR-002',
              fallbackType: 'COOKIE',
              fallbackTitle: 'Sensitive Cookie Value',
              jsonPathKey: valPath,
              entryIndex,
              harLocation: `Cookie "${safeLeftLabel}"`,
              entryRetained,
              entryCounter,
              fieldName: safeLeftLabel,
              localInSegment: true,
              offsetDeltaInSeg: running + eqIdx + 1 + leadWsLen,
              subPrefix: `cookie-${h}-${cIdx}`,
            });
            const leadWs = rawCookieVal.slice(0, leadWsLen);
            outParts.push(`${safeLeft}=${leadWs}${scrubbedVal}`);
          }
          running += part.length + 1;
        }
        hdr['value'] = outParts.join(';');
        continue;
      }

      if (nameLower === 'set-cookie') {
        // Scrub the first cookie pair (or keyless/secret-named cookie value) AND scan trailing attributes
        // (preserving safe attributes like Path, Domain, HttpOnly, Secure, SameSite, Max-Age, Expires).
        const semiIdx = val.indexOf(';');
        const firstPair = semiIdx >= 0 ? val.slice(0, semiIdx) : val;
        let sanitizedFirst = firstPair;
        const harDisabledInPolicy = compiledPolicy?.disabledCategories.has('har') === true;
        const firstStructUnkeyed = isUnkeyedCookieSegment(firstPair);
        let treatFirstAsUnkeyed = firstStructUnkeyed;

        if (!firstStructUnkeyed && !harDisabledInPolicy) {
          const eqIdx = firstPair.indexOf('=');
          const leftTrimmed = firstPair.slice(0, eqIdx).trim();
          if (hasDetectedSensitiveCookieName(leftTrimmed)) {
            treatFirstAsUnkeyed = true;
          }
        }

        if (!treatFirstAsUnkeyed) {
          const eqIdx = firstPair.indexOf('=');
          const left = firstPair.slice(0, eqIdx);
          const rawCookieVal = firstPair.slice(eqIdx + 1);
          const leadWsLen = rawCookieVal.length - rawCookieVal.trimStart().length;
          const leadWs = rawCookieVal.slice(0, leadWsLen);
          const cookieVal = rawCookieVal.trim();
          let safeLeft = left;
          let safeLeftShadow = left;
          if (harDisabledInPolicy) {
            const decodedLeft = left.includes('%') ? safeDecodeUriComponent(left) : left;
            const leftRes = sanitizeFreeString({
              text: decodedLeft,
              jsonPathKey: valPath,
              entryIndex,
              harLocation: 'Set-Cookie name',
              entryRetained,
              entryCounter,
              localInSegment: decodedLeft === left,
              offsetDeltaInSeg: 0,
              subPrefix: `setcookie-${h}-name`,
            });
            if (leftRes.text !== decodedLeft) {
              safeLeft = decodedLeft === left ? leftRes.text : encodeParamValueSafe(leftRes.text);
            }
            safeLeftShadow = leftRes.shadowText;
          }
          const safeLeftLabel = scrubMeta(safeLeftShadow.trim());
          const scrubbedVal = sanitizeSensitiveHarValue({
            value: cookieVal,
            fallbackRuleId: 'RT-HAR-002',
            fallbackType: 'COOKIE',
            fallbackTitle: 'Sensitive Set-Cookie Value',
            jsonPathKey: valPath,
            entryIndex,
            harLocation: `Set-Cookie "${safeLeftLabel}"`,
            entryRetained,
            entryCounter,
            fieldName: safeLeftLabel,
            localInSegment: true,
            offsetDeltaInSeg: eqIdx + 1 + leadWsLen,
            subPrefix: `setcookie-${h}`,
          });
          sanitizedFirst = `${safeLeft}=${leadWs}${scrubbedVal}`;
        } else {
          const trimmedFirst = firstPair.trim();
          if (trimmedFirst.length > 0) {
            const leadWsLen = firstPair.length - firstPair.trimStart().length;
            const trailWsLen = firstPair.length - firstPair.trimEnd().length;
            const leadWs = firstPair.slice(0, leadWsLen);
            const trailWs = trailWsLen > 0 ? firstPair.slice(firstPair.length - trailWsLen) : '';
            const scrubbedVal = sanitizeSensitiveHarValue({
              value: trimmedFirst,
              fallbackRuleId: 'RT-HAR-002',
              fallbackType: 'COOKIE',
              fallbackTitle: 'Sensitive Set-Cookie Value',
              jsonPathKey: valPath,
              entryIndex,
              harLocation: 'Set-Cookie',
              entryRetained,
              entryCounter,
              localInSegment: true,
              offsetDeltaInSeg: leadWsLen,
              subPrefix: `setcookie-${h}`,
            });
            sanitizedFirst = `${leadWs}${scrubbedVal}${trailWs}`;
          }
        }

        if (semiIdx < 0) {
          hdr['value'] = sanitizedFirst;
          continue;
        }

        const attrStr = val.slice(semiIdx + 1);
        const attrParts = attrStr.split(';');
        const sanitizedAttrs: string[] = [];
        let attrRunning = semiIdx + 1;

        for (let aIdx = 0; aIdx < attrParts.length; aIdx += 1) {
          const attrPart = attrParts[aIdx] ?? '';
          if (isUnkeyedCookieSegment(attrPart)) {
            const attrTrimmed = attrPart.trim();
            const decodedAttrTrimmed = attrTrimmed.includes('%')
              ? safeDecodePathSegment(attrTrimmed)
              : attrTrimmed;
            if (attrTrimmed.length === 0 || SAFE_SET_COOKIE_ATTRS.has(attrTrimmed.toLowerCase())) {
              sanitizedAttrs.push(attrPart);
            } else if (
              isSignedBase64Token(attrTrimmed) ||
              (decodedAttrTrimmed !== attrTrimmed && isSignedBase64Token(decodedAttrTrimmed))
            ) {
              const leadWsLen = attrPart.length - attrPart.trimStart().length;
              const trailWsLen = attrPart.length - attrPart.trimEnd().length;
              const leadWs = attrPart.slice(0, leadWsLen);
              const trailWs = trailWsLen > 0 ? attrPart.slice(attrPart.length - trailWsLen) : '';
              const scrubbedAttr = sanitizeSensitiveHarValue({
                value: attrTrimmed,
                fallbackRuleId: 'RT-HAR-002',
                fallbackType: 'COOKIE',
                fallbackTitle: 'Sensitive Set-Cookie Attribute',
                jsonPathKey: valPath,
                entryIndex,
                harLocation: 'Set-Cookie attribute',
                entryRetained,
                entryCounter,
                localInSegment: true,
                offsetDeltaInSeg: attrRunning + leadWsLen,
                subPrefix: `setcookie-${h}-a${aIdx}`,
              });
              sanitizedAttrs.push(`${leadWs}${scrubbedAttr}${trailWs}`);
            } else if (hasPathOrQuerySuffixDelimiter(attrTrimmed, decodedAttrTrimmed)) {
              const leadWsLen = attrPart.length - attrPart.trimStart().length;
              const trailWsLen = attrPart.length - attrPart.trimEnd().length;
              const leadWs = attrPart.slice(0, leadWsLen);
              const trailWs = trailWsLen > 0 ? attrPart.slice(attrPart.length - trailWsLen) : '';
              const signedPathPass = scrubSignedBase64InPathString({
                pathPortion: attrTrimmed,
                pathOffset: attrRunning + leadWsLen,
                fallbackRuleId: 'RT-HAR-002',
                fallbackType: 'COOKIE',
                fallbackTitle: 'Sensitive Set-Cookie Attribute',
                jsonPathKey: valPath,
                entryIndex,
                harLocation: 'Set-Cookie attribute',
                subPrefix: `setcookie-${h}-a${aIdx}-p`,
                entryRetained,
                entryCounter,
                encodeOutput: encodePathSafeReplacement,
              });
              const freeAttrInput = signedPathPass.freeScanText;
              const decodedFreeAttr = freeAttrInput.includes('%')
                ? safeDecodePathSegment(freeAttrInput)
                : freeAttrInput;
              const res = sanitizeFreeString({
                text: decodedFreeAttr,
                jsonPathKey: valPath,
                entryIndex,
                harLocation: 'Set-Cookie attribute',
                entryRetained,
                entryCounter,
                localInSegment:
                  decodedFreeAttr === freeAttrInput &&
                  !signedPathPass.changed &&
                  signedPathPass.disabledRestores.length === 0,
                offsetDeltaInSeg: attrRunning + leadWsLen,
                subPrefix: `setcookie-${h}-a${aIdx}`,
              });
              let outAttr =
                res.text === decodedFreeAttr
                  ? freeAttrInput
                  : decodedFreeAttr === freeAttrInput
                    ? res.text
                    : encodeCookieAttrSafe(res.text, false);
              for (let d = 0; d < signedPathPass.disabledRestores.length; d += 1) {
                const dr = signedPathPass.disabledRestores[d];
                if (!dr) continue;
                outAttr = outAttr.replace(dr.marker, dr.raw);
              }
              sanitizedAttrs.push(`${leadWs}${outAttr}${trailWs}`);
            } else {
              const decodedAttrPart = attrPart.includes('%')
                ? safeDecodePathSegment(attrPart)
                : attrPart;
              const res = sanitizeFreeString({
                text: decodedAttrPart,
                jsonPathKey: valPath,
                entryIndex,
                harLocation: 'Set-Cookie attribute',
                entryRetained,
                entryCounter,
                localInSegment: decodedAttrPart === attrPart,
                offsetDeltaInSeg: attrRunning,
                subPrefix: `setcookie-${h}-a${aIdx}`,
              });
              const outAttr =
                res.text === decodedAttrPart
                  ? attrPart
                  : decodedAttrPart === attrPart
                    ? res.text
                    : encodeCookieAttrSafe(res.text, false);
              sanitizedAttrs.push(outAttr);
            }
          } else {
            const attrEq = attrPart.indexOf('=');
            const attrLeft = attrPart.slice(0, attrEq);
            const attrKey = attrLeft.trim().toLowerCase();
            const decodedAttrKey = (
              attrLeft.includes('%') ? safeDecodePathSegment(attrLeft) : attrLeft
            )
              .trim()
              .toLowerCase();
            const attrRawVal = attrPart.slice(attrEq + 1);
            const isSafeAttr =
              SAFE_SET_COOKIE_ATTRS.has(attrKey) || SAFE_SET_COOKIE_ATTRS.has(decodedAttrKey);
            const isPathAttr = attrKey === 'path' || decodedAttrKey === 'path';
            const isSensitiveAttrName =
              !isSafeAttr && (sensitiveParams.has(attrKey) || sensitiveParams.has(decodedAttrKey));
            let safeAttrLeft = attrLeft;
            let safeAttrShadow = attrLeft;
            if (!isSafeAttr) {
              const decodedAttrLeft = attrLeft.includes('%')
                ? safeDecodePathSegment(attrLeft)
                : attrLeft;
              const keyRes = sanitizeFreeString({
                text: decodedAttrLeft,
                jsonPathKey: valPath,
                entryIndex,
                harLocation: 'Set-Cookie attribute name',
                entryRetained,
                entryCounter,
                localInSegment: decodedAttrLeft === attrLeft,
                offsetDeltaInSeg: attrRunning,
                subPrefix: `setcookie-${h}-ak${aIdx}`,
              });
              safeAttrLeft =
                keyRes.text === decodedAttrLeft
                  ? attrLeft
                  : decodedAttrLeft === attrLeft
                    ? keyRes.text
                    : encodeCookieAttrSafe(keyRes.text, true);
              safeAttrShadow = keyRes.shadowText;
            }
            const safeAttrLabel = scrubMeta(safeAttrShadow.trim());
            const trimmedAttrVal = attrRawVal.trim();
            const decodedAttrValTrimmed = trimmedAttrVal.includes('%')
              ? safeDecodePathSegment(trimmedAttrVal)
              : trimmedAttrVal;
            const hasAttrPathOrSuffix = hasPathOrQuerySuffixDelimiter(
              trimmedAttrVal,
              decodedAttrValTrimmed,
            );
            const isSignedAttrVal =
              !hasAttrPathOrSuffix &&
              (isSignedBase64Token(trimmedAttrVal) ||
                (decodedAttrValTrimmed !== trimmedAttrVal &&
                  isSignedBase64Token(decodedAttrValTrimmed)));

            if (isSensitiveAttrName || isSignedAttrVal) {
              const leadWsLen = attrRawVal.length - attrRawVal.trimStart().length;
              const leadWs = attrRawVal.slice(0, leadWsLen);
              const scrubbedAttr = sanitizeSensitiveHarValue({
                value: trimmedAttrVal,
                fallbackRuleId: 'RT-HAR-002',
                fallbackType: 'COOKIE',
                fallbackTitle: 'Sensitive Set-Cookie Attribute',
                jsonPathKey: valPath,
                entryIndex,
                harLocation: `Set-Cookie "${safeAttrLabel}"`,
                entryRetained,
                entryCounter,
                fieldName: safeAttrLabel,
                localInSegment: true,
                offsetDeltaInSeg: attrRunning + attrEq + 1 + leadWsLen,
                subPrefix: `setcookie-${h}-a${aIdx}`,
              });
              sanitizedAttrs.push(`${safeAttrLeft}=${leadWs}${scrubbedAttr}`);
            } else if (hasAttrPathOrSuffix) {
              // Scrub `/`-delimited (and `%2F`-delimited) signed base64 segments BEFORE sanitizeFreeString()
              const signedPathPass = scrubSignedBase64InPathString({
                pathPortion: attrRawVal,
                pathOffset: attrRunning + attrEq + 1,
                fallbackRuleId: 'RT-HAR-002',
                fallbackType: 'COOKIE',
                fallbackTitle: isPathAttr
                  ? 'Sensitive Set-Cookie Path Token'
                  : 'Sensitive Set-Cookie Attribute',
                jsonPathKey: valPath,
                entryIndex,
                harLocation: `Set-Cookie "${safeAttrLabel}"`,
                subPrefix: `setcookie-${h}-a${aIdx}-p`,
                entryRetained,
                entryCounter,
                encodeOutput: encodePathSafeReplacement,
              });
              const freePathInput = signedPathPass.freeScanText;
              const decodedFreePath = freePathInput.includes('%')
                ? safeDecodePathSegment(freePathInput)
                : freePathInput;
              const res = sanitizeFreeString({
                text: decodedFreePath,
                jsonPathKey: valPath,
                entryIndex,
                harLocation: `Set-Cookie "${safeAttrLabel}"`,
                entryRetained,
                entryCounter,
                ...(isSafeAttr ? {} : { fieldName: safeAttrLabel }),
                localInSegment:
                  decodedFreePath === freePathInput &&
                  !signedPathPass.changed &&
                  signedPathPass.disabledRestores.length === 0,
                offsetDeltaInSeg: attrRunning + attrEq + 1,
                subPrefix: `setcookie-${h}-a${aIdx}`,
              });
              let outAttrVal =
                res.text === decodedFreePath
                  ? freePathInput
                  : decodedFreePath === freePathInput
                    ? res.text
                    : encodeCookieAttrSafe(res.text, false);
              for (let d = 0; d < signedPathPass.disabledRestores.length; d += 1) {
                const dr = signedPathPass.disabledRestores[d];
                if (!dr) continue;
                outAttrVal = outAttrVal.replace(dr.marker, dr.raw);
              }
              sanitizedAttrs.push(`${safeAttrLeft}=${outAttrVal}`);
            } else {
              const decodedAttrRawVal = attrRawVal.includes('%')
                ? safeDecodePathSegment(attrRawVal)
                : attrRawVal;
              const res = sanitizeFreeString({
                text: decodedAttrRawVal,
                jsonPathKey: valPath,
                entryIndex,
                harLocation: `Set-Cookie "${safeAttrLabel}"`,
                entryRetained,
                entryCounter,
                ...(isSafeAttr ? {} : { fieldName: safeAttrLabel }),
                localInSegment: decodedAttrRawVal === attrRawVal,
                offsetDeltaInSeg: attrRunning + attrEq + 1,
                subPrefix: `setcookie-${h}-a${aIdx}`,
              });
              const outAttrVal =
                res.text === decodedAttrRawVal
                  ? attrRawVal
                  : decodedAttrRawVal === attrRawVal
                    ? res.text
                    : encodeCookieAttrSafe(res.text, false);

              sanitizedAttrs.push(`${safeAttrLeft}=${outAttrVal}`);
            }
          }
          attrRunning += attrPart.length + 1;
        }

        hdr['value'] = `${sanitizedFirst};${sanitizedAttrs.join(';')}`;
        continue;
      }

      if (sensitiveHeaders.has(nameLower)) {
        hdr['value'] = sanitizeSensitiveHarValue({
          value: val,
          fallbackRuleId: 'RT-HAR-001',
          fallbackType: nameLower.includes('key') ? 'API_KEY' : 'AUTH_HEADER',
          fallbackTitle: `Sensitive HTTP Header (${safeHeaderName})`,
          jsonPathKey: valPath,
          entryIndex,
          harLocation: locLabel,
          entryRetained,
          entryCounter,
          fieldName: safeHeaderName,
          localInSegment: true,
          subPrefix: `hdr-${h}`,
        });
        continue;
      }

      if (nameLower === 'referer' || nameLower === 'location') {
        hdr['value'] = sanitizeHarUrl({
          url: val,
          jsonPathKey: valPath,
          entryIndex,
          harLocation: locLabel,
          entryRetained,
          entryCounter,
        }).text;
        continue;
      }

      // Non-secret debug header (Content-Type, Accept, User-Agent, Cache-Control, X-Request-Id, etc.):
      // Preserve untouched unless an explicit secret/PII detector matches inside its value.
      const res = sanitizeFreeString({
        text: val,
        jsonPathKey: valPath,
        entryIndex,
        harLocation: locLabel,
        entryRetained,
        entryCounter,
        fieldName: safeHeaderName,
        localInSegment: true,
        subPrefix: `hdr-gen-${h}`,
      });
      hdr['value'] = res.text;
    }
  };

  const sanitizeCookiesArray = (
    cookies: unknown,
    basePath: string,
    entryIndex: number,
    entryRetained: boolean,
    entryCounter: { count: number },
  ): void => {
    if (!Array.isArray(cookies)) return;
    for (let c = 0; c < cookies.length; c += 1) {
      const cookie = cookies[c];
      if (!isPlainRecord(cookie)) continue;
      const rawName = typeof cookie['name'] === 'string' ? cookie['name'] : '';
      let safeName = rawName || 'cookie';
      if (rawName.length > 0) {
        const decodedName = rawName.includes('%') ? safeDecodeUriComponent(rawName) : rawName;
        const nameRes = sanitizeFreeString({
          text: decodedName,
          jsonPathKey: `${basePath}.${c}.name`,
          entryIndex,
          harLocation: 'cookie name',
          entryRetained,
          entryCounter,
          localInSegment: decodedName === rawName,
          subPrefix: `ck-${c}-name`,
        });
        if (nameRes.text !== decodedName) {
          cookie['name'] =
            decodedName === rawName ? nameRes.text : encodeParamValueSafe(nameRes.text);
        }
        safeName = scrubMeta(nameRes.shadowText);
      }

      const val = typeof cookie['value'] === 'string' ? cookie['value'] : '';
      if (val.length > 0) {
        cookie['value'] = sanitizeSensitiveHarValue({
          value: val,
          fallbackRuleId: 'RT-HAR-002',
          fallbackType: 'COOKIE',
          fallbackTitle: 'HAR Cookie Value',
          jsonPathKey: `${basePath}.${c}.value`,
          entryIndex,
          harLocation: `cookie "${safeName}"`,
          entryRetained,
          entryCounter,
          fieldName: safeName,
          localInSegment: true,
          subPrefix: `ck-${c}`,
        });
      }

      // Official HAR 1.2 optional `cookies[].path`, `cookies[].domain`, `cookies[].comment`
      if (typeof cookie['path'] === 'string' && cookie['path'].length > 0) {
        const rawPath = cookie['path'];
        const pathKey = `${basePath}.${c}.path`;
        const signedPath = scrubSignedBase64InPathString({
          pathPortion: rawPath,
          pathOffset: 0,
          fallbackRuleId: 'RT-HAR-002',
          fallbackType: 'COOKIE',
          fallbackTitle: 'Sensitive Cookie Path Token',
          jsonPathKey: pathKey,
          entryIndex,
          harLocation: `cookie "${safeName}" path`,
          subPrefix: `ck-${c}-path-s`,
          entryRetained,
          entryCounter,
          encodeOutput: encodePathSafeReplacement,
        });
        const freeInput = signedPath.freeScanText;
        const decFree = freeInput.includes('%') ? safeDecodePathSegment(freeInput) : freeInput;
        const pathRes = sanitizeFreeString({
          text: decFree,
          jsonPathKey: pathKey,
          entryIndex,
          harLocation: `cookie "${safeName}" path`,
          entryRetained,
          entryCounter,
          localInSegment:
            decFree === freeInput &&
            !signedPath.changed &&
            signedPath.disabledRestores.length === 0,
          subPrefix: `ck-${c}-path`,
        });
        let outPath =
          pathRes.text === decFree
            ? freeInput
            : decFree === freeInput
              ? pathRes.text
              : encodeCookieAttrSafe(pathRes.text, false);
        for (let d = 0; d < signedPath.disabledRestores.length; d += 1) {
          const dr = signedPath.disabledRestores[d];
          if (!dr) continue;
          outPath = outPath.replace(dr.marker, dr.raw);
        }
        cookie['path'] = outPath;
      }

      if (typeof cookie['domain'] === 'string' && cookie['domain'].length > 0) {
        const rawDomain = cookie['domain'];
        const trimmedDom = rawDomain.trim();
        const decDom = trimmedDom.includes('%') ? safeDecodePathSegment(trimmedDom) : trimmedDom;
        const domKey = `${basePath}.${c}.domain`;
        if (
          isSignedBase64Token(trimmedDom) ||
          (decDom !== trimmedDom && isSignedBase64Token(decDom))
        ) {
          const scrubbedDom = sanitizeSensitiveHarValue({
            value: decDom,
            fallbackRuleId: 'RT-HAR-002',
            fallbackType: 'COOKIE',
            fallbackTitle: 'Sensitive Cookie Domain',
            jsonPathKey: domKey,
            entryIndex,
            harLocation: `cookie "${safeName}" domain`,
            entryRetained,
            entryCounter,
            localInSegment: decDom === trimmedDom,
            subPrefix: `ck-${c}-domain`,
          });
          cookie['domain'] =
            scrubbedDom === decDom
              ? rawDomain
              : decDom === trimmedDom
                ? scrubbedDom
                : encodeCookieAttrSafe(scrubbedDom, false);
        } else {
          const decodedDomain = rawDomain.includes('%')
            ? safeDecodePathSegment(rawDomain)
            : rawDomain;
          const domRes = sanitizeFreeString({
            text: decodedDomain,
            jsonPathKey: domKey,
            entryIndex,
            harLocation: `cookie "${safeName}" domain`,
            entryRetained,
            entryCounter,
            localInSegment: decodedDomain === rawDomain,
            subPrefix: `ck-${c}-domain`,
          });
          cookie['domain'] =
            domRes.text === decodedDomain
              ? rawDomain
              : decodedDomain === rawDomain
                ? domRes.text
                : encodeCookieAttrSafe(domRes.text, false);
        }
      }

      if (typeof cookie['comment'] === 'string' && cookie['comment'].length > 0) {
        const cRes = sanitizeFreeString({
          text: cookie['comment'],
          jsonPathKey: `${basePath}.${c}.comment`,
          entryIndex,
          harLocation: `cookie "${safeName}" comment`,
          entryRetained,
          entryCounter,
          localInSegment: true,
          subPrefix: `ck-${c}-comment`,
        });
        cookie['comment'] = cRes.text;
      }
    }
  };

  /**
   * Unified sanitizer for HAR `request.queryString[]` and `request.postData.params[]` object arrays.
   * Scans `.name` (even when `.value === ""`), detects browser-split signed base64 entries, and
   * writes modified values through `encodeParamValueSafe()` (`/[%+]/g` -> `%25` / `%2B`).
   */
  const sanitizeParamObjectsArray = (params: {
    items: unknown;
    basePath: string;
    entryIndex: number;
    kind: 'queryString' | 'postData.params';
    subPrefixBase: 'qs' | 'pd';
    fallbackRuleId: 'RT-HAR-003' | 'RT-HAR-004';
    fallbackTitle: string;
    entryRetained: boolean;
    entryCounter: { count: number };
  }): void => {
    const {
      items,
      basePath,
      entryIndex,
      kind,
      subPrefixBase,
      fallbackRuleId,
      fallbackTitle,
      entryRetained,
      entryCounter,
    } = params;
    if (!Array.isArray(items)) return;

    for (let idx = 0; idx < items.length; idx += 1) {
      const item = items[idx];
      if (!isPlainRecord(item)) continue;
      const pName = typeof item['name'] === 'string' ? item['name'] : '';
      const pVal = typeof item['value'] === 'string' ? item['value'] : '';
      const decodedName = pName.length > 0 ? safeDecodeUriComponent(pName) : '';
      const pLower = decodedName.trim().toLowerCase();
      const decodedVal = pVal.length > 0 ? safeDecodeUriComponent(pVal) : '';
      const namePath = `${basePath}.${idx}.name`;
      const valPath = `${basePath}.${idx}.value`;

      let safeNameLabel = scrubMeta(decodedName);
      // Handle browser HAR splits of unkeyed signed base64 tokens — both bare
      // (`?eyJ...=.hmacsig` -> `{ name: "eyJ...", value: ".hmacsig" }`) and path-prefixed
      // (`?/v1.0/cb/eyJ...=.hmacsig` -> `{ name: "/v1.0/cb/eyJ...", value: ".hmacsig" }`,
      // including `%2F`-encoded routes & base64 payloads).
      const findSplitPathSignedBase64 = (): {
        rawPrefix: string;
        rawPayload: string;
        decPayload: string;
        valHead: string;
        decValHead: string;
        valSuffix: string;
      } | null => {
        if (pName.length === 0 || pVal.length === 0 || sensitiveParams.has(pLower)) return null;
        const valSplit = splitTrailingQueryOrFragment(pVal);
        if (valSplit.head.length === 0) return null;
        const decValHead = safeDecodeUriComponent(valSplit.head);
        const hasSlash = pName.includes('/') || /%2f/i.test(pName) || decodedName.includes('/');
        if (!hasSlash) {
          if (isSignedBase64Token(`${decodedName}=${decValHead}`)) {
            return {
              rawPrefix: '',
              rawPayload: pName,
              decPayload: decodedName,
              valHead: valSplit.head,
              decValHead,
              valSuffix: valSplit.suffix,
            };
          }
          return null;
        }
        const rawTokens = pName.split(/(\/|%2f)/i);
        const partCount = Math.ceil(rawTokens.length / 2);
        const minStart = Math.max(0, partCount - 8);
        for (let startPart = minStart; startPart < partCount; startPart += 1) {
          const rawTail = rawTokens.slice(2 * startPart).join('');
          if (rawTail.length === 0) continue;
          const decTail = safeDecodeUriComponent(rawTail);
          if (!isSignedBase64Token(`${decTail}=${decValHead}`)) continue;
          if (startPart < partCount - 1) {
            const firstPart = rawTokens[2 * startPart] ?? '';
            const firstSep = rawTokens[2 * startPart + 1] ?? '';
            const shorterRaw = rawTokens.slice(2 * (startPart + 1)).join('');
            const shorterDec = safeDecodeUriComponent(shorterRaw);
            if (
              isSignedBase64Token(`${shorterDec}=${decValHead}`) &&
              (firstSep === '/' || isBenignRoutePrefixPart(firstPart))
            ) {
              continue;
            }
          }
          return {
            rawPrefix: rawTokens.slice(0, 2 * startPart).join(''),
            rawPayload: rawTail,
            decPayload: decTail,
            valHead: valSplit.head,
            decValHead,
            valSuffix: valSplit.suffix,
          };
        }
        return null;
      };

      const splitSigned = findSplitPathSignedBase64();
      if (splitSigned !== null) {
        let outPrefix = splitSigned.rawPrefix;
        let shadowPrefix = splitSigned.rawPrefix;
        if (splitSigned.rawPrefix.length > 0) {
          const prefixPathPass = scrubSignedBase64InPathString({
            pathPortion: splitSigned.rawPrefix,
            pathOffset: 0,
            fallbackRuleId,
            fallbackType: kind === 'postData.params' ? 'FORM_SECRET' : 'QUERY_SECRET',
            fallbackTitle,
            jsonPathKey: namePath,
            entryIndex,
            harLocation: `${kind} name`,
            subPrefix: `${subPrefixBase}-${idx}-np`,
            entryRetained,
            entryCounter,
            encodeOutput: encodeParamValueSafe,
          });
          const freePrefixInput = prefixPathPass.freeScanText;
          const freePrefixDec =
            freePrefixInput.length > 0 ? safeDecodeUriComponent(freePrefixInput) : '';
          const prefixRes = sanitizeFreeString({
            text: freePrefixDec,
            jsonPathKey: namePath,
            entryIndex,
            harLocation: `${kind} name`,
            entryRetained,
            entryCounter,
            localInSegment:
              freePrefixDec === freePrefixInput &&
              !prefixPathPass.changed &&
              prefixPathPass.disabledRestores.length === 0,
            subPrefix: `${subPrefixBase}-${idx}-npf`,
          });
          outPrefix =
            prefixRes.text === freePrefixDec
              ? prefixPathPass.text
              : encodeParamValueSafe(prefixRes.text);
          shadowPrefix =
            prefixRes.shadowText === freePrefixDec
              ? prefixPathPass.shadowText
              : encodeParamValueSafe(prefixRes.shadowText);
          for (let d = 0; d < prefixPathPass.disabledRestores.length; d += 1) {
            const dr = prefixPathPass.disabledRestores[d];
            if (!dr) continue;
            outPrefix = outPrefix.replace(dr.marker, dr.raw);
            shadowPrefix = shadowPrefix.replace(dr.marker, dr.shadow);
          }
        }

        const scrubbedNameDet = sanitizeSensitiveHarValueDetailed({
          value: splitSigned.decPayload,
          fallbackRuleId,
          fallbackType: kind === 'postData.params' ? 'FORM_SECRET' : 'QUERY_SECRET',
          fallbackTitle,
          jsonPathKey: namePath,
          entryIndex,
          harLocation: `${kind} name`,
          entryRetained,
          entryCounter,
          localInSegment: splitSigned.decPayload === splitSigned.rawPayload,
          offsetDeltaInSeg: splitSigned.rawPrefix.length,
          subPrefix: `${subPrefixBase}-${idx}-name`,
        });
        const outPayload =
          scrubbedNameDet.text === splitSigned.decPayload
            ? splitSigned.rawPayload
            : encodeParamValueSafe(scrubbedNameDet.text);
        const shadowPayload =
          scrubbedNameDet.shadowText === splitSigned.decPayload
            ? '[REDACTED:SECRET]'
            : encodeParamValueSafe(scrubbedNameDet.shadowText);
        item['name'] = `${outPrefix}${outPayload}`;
        safeNameLabel = scrubMeta(`${shadowPrefix}${shadowPayload}`);

        const scrubbedValHead = sanitizeSensitiveHarValue({
          value: splitSigned.decValHead,
          fallbackRuleId,
          fallbackType: kind === 'postData.params' ? 'FORM_SECRET' : 'QUERY_SECRET',
          fallbackTitle,
          jsonPathKey: valPath,
          entryIndex,
          harLocation: `${kind} value`,
          entryRetained,
          entryCounter,
          localInSegment: splitSigned.decValHead === splitSigned.valHead,
          subPrefix: `${subPrefixBase}-${idx}`,
        });
        const outValHead =
          scrubbedValHead === splitSigned.decValHead
            ? splitSigned.valHead
            : encodeParamValueSafe(scrubbedValHead);
        let outValSuffix = splitSigned.valSuffix;
        if (splitSigned.valSuffix.length > 0) {
          const decValSuffix = safeDecodeUriComponent(splitSigned.valSuffix);
          const sufRes = sanitizeFreeString({
            text: decValSuffix,
            jsonPathKey: valPath,
            entryIndex,
            harLocation: `${kind} value`,
            entryRetained,
            entryCounter,
            localInSegment: decValSuffix === splitSigned.valSuffix,
            offsetDeltaInSeg: splitSigned.valHead.length,
            subPrefix: `${subPrefixBase}-${idx}-vs`,
          });
          outValSuffix =
            sufRes.text === decValSuffix
              ? splitSigned.valSuffix
              : encodeParamValueSafe(sufRes.text);
        }
        item['value'] = `${outValHead}${outValSuffix}`;
      } else {
        // 1. Always scan `param.name` (even when `param.value === ""`, catching `?AKIA...=`, `?k9P2...==`,
        //    path-embedded signed base64 tokens, and Chrome-split unpadded signed base64 `?eyJ...=.sig=`)
        if (pName.length > 0) {
          if (
            isSignedBase64Token(decodedName) ||
            (pVal.length === 0 && isSignedBase64Token(`${decodedName}=`))
          ) {
            const scrubbedName = sanitizeSensitiveHarValue({
              value: decodedName,
              fallbackRuleId,
              fallbackType: kind === 'postData.params' ? 'FORM_SECRET' : 'QUERY_SECRET',
              fallbackTitle,
              jsonPathKey: namePath,
              entryIndex,
              harLocation: `${kind} name`,
              entryRetained,
              entryCounter,
              localInSegment: true,
              subPrefix: `${subPrefixBase}-${idx}-name`,
            });
            if (scrubbedName !== decodedName) {
              item['name'] = encodeParamValueSafe(scrubbedName);
            }
            safeNameLabel = scrubMeta(
              scrubbedName === decodedName ? '[REDACTED:SECRET]' : scrubbedName,
            );
          } else if (hasPathOrQuerySuffixDelimiter(pName, decodedName)) {
            const signedPathPass = scrubSignedBase64InPathString({
              pathPortion: pName,
              pathOffset: 0,
              fallbackRuleId,
              fallbackType: kind === 'postData.params' ? 'FORM_SECRET' : 'QUERY_SECRET',
              fallbackTitle,
              jsonPathKey: namePath,
              entryIndex,
              harLocation: `${kind} name`,
              subPrefix: `${subPrefixBase}-${idx}-ns`,
              entryRetained,
              entryCounter,
              encodeOutput: encodeParamValueSafe,
            });
            const freeInput = signedPathPass.freeScanText;
            const freeDecoded = freeInput.length > 0 ? safeDecodeUriComponent(freeInput) : '';
            const nameRes = sanitizeFreeString({
              text: freeDecoded,
              jsonPathKey: namePath,
              entryIndex,
              harLocation: `${kind} name`,
              entryRetained,
              entryCounter,
              localInSegment:
                freeDecoded === freeInput &&
                !signedPathPass.changed &&
                signedPathPass.disabledRestores.length === 0,
              subPrefix: `${subPrefixBase}-${idx}-name`,
            });
            let outName =
              nameRes.text === freeDecoded
                ? signedPathPass.text
                : encodeParamValueSafe(nameRes.text);
            let shadowName =
              nameRes.shadowText === freeDecoded
                ? signedPathPass.shadowText
                : encodeParamValueSafe(nameRes.shadowText);
            for (let d = 0; d < signedPathPass.disabledRestores.length; d += 1) {
              const dr = signedPathPass.disabledRestores[d];
              if (!dr) continue;
              outName = outName.replace(dr.marker, dr.raw);
              shadowName = shadowName.replace(dr.marker, dr.shadow);
            }
            if (outName !== pName) {
              item['name'] = outName;
            }
            safeNameLabel = scrubMeta(shadowName);
          } else {
            const nameRes = sanitizeFreeString({
              text: decodedName,
              jsonPathKey: namePath,
              entryIndex,
              harLocation: `${kind} name`,
              entryRetained,
              entryCounter,
              localInSegment: true,
              subPrefix: `${subPrefixBase}-${idx}-name`,
            });
            if (nameRes.text !== decodedName) {
              item['name'] = encodeParamValueSafe(nameRes.text);
            }
            safeNameLabel = scrubMeta(nameRes.shadowText);
          }
        }

        // 2. Scan `param.value` (with pre-decode already-redacted guard & `/[%+]/g` write-back escaping)
        if (pVal.length > 0 && !(sensitiveParams.has(pLower) && isAlreadyRedactedHarValue(pVal))) {
          if (sensitiveParams.has(pLower)) {
            const scrubbed = sanitizeSensitiveHarValue({
              value: decodedVal,
              fallbackRuleId,
              fallbackType:
                kind === 'postData.params'
                  ? 'FORM_SECRET'
                  : pLower.includes('key')
                    ? 'API_KEY'
                    : 'QUERY_SECRET',
              fallbackTitle,
              jsonPathKey: valPath,
              entryIndex,
              harLocation: `${kind} "${safeNameLabel}"`,
              entryRetained,
              entryCounter,
              fieldName: safeNameLabel,
              localInSegment: true,
              subPrefix: `${subPrefixBase}-${idx}`,
            });
            item['value'] = scrubbed === decodedVal ? pVal : encodeParamValueSafe(scrubbed);
          } else if (isSignedBase64Token(decodedVal)) {
            const scrubbed = sanitizeSensitiveHarValue({
              value: decodedVal,
              fallbackRuleId,
              fallbackType: kind === 'postData.params' ? 'FORM_SECRET' : 'QUERY_SECRET',
              fallbackTitle,
              jsonPathKey: valPath,
              entryIndex,
              harLocation: `${kind} "${safeNameLabel}"`,
              entryRetained,
              entryCounter,
              fieldName: safeNameLabel,
              localInSegment: true,
              subPrefix: `${subPrefixBase}-${idx}`,
            });
            item['value'] = scrubbed === decodedVal ? pVal : encodeParamValueSafe(scrubbed);
          } else if (hasPathOrQuerySuffixDelimiter(pVal, decodedVal)) {
            const signedPathPass = scrubSignedBase64InPathString({
              pathPortion: pVal,
              pathOffset: 0,
              fallbackRuleId,
              fallbackType: kind === 'postData.params' ? 'FORM_SECRET' : 'QUERY_SECRET',
              fallbackTitle,
              jsonPathKey: valPath,
              entryIndex,
              harLocation: `${kind} "${safeNameLabel}"`,
              subPrefix: `${subPrefixBase}-${idx}-s`,
              entryRetained,
              entryCounter,
              encodeOutput: encodeParamValueSafe,
            });
            const freeInput = signedPathPass.freeScanText;
            const freeDecoded = freeInput.length > 0 ? safeDecodeUriComponent(freeInput) : '';
            const r = sanitizeFreeString({
              text: freeDecoded,
              jsonPathKey: valPath,
              entryIndex,
              harLocation: `${kind} "${safeNameLabel}"`,
              entryRetained,
              entryCounter,
              fieldName: safeNameLabel,
              localInSegment:
                freeDecoded === freeInput &&
                !signedPathPass.changed &&
                signedPathPass.disabledRestores.length === 0,
              subPrefix: `${subPrefixBase}-${idx}`,
            });
            let outVal =
              r.text === freeDecoded ? signedPathPass.text : encodeParamValueSafe(r.text);
            for (let d = 0; d < signedPathPass.disabledRestores.length; d += 1) {
              const dr = signedPathPass.disabledRestores[d];
              if (!dr) continue;
              outVal = outVal.replace(dr.marker, dr.raw);
            }
            item['value'] = outVal;
          } else {
            const r = sanitizeFreeString({
              text: decodedVal,
              jsonPathKey: valPath,
              entryIndex,
              harLocation: `${kind} "${safeNameLabel}"`,
              entryRetained,
              entryCounter,
              fieldName: safeNameLabel,
              localInSegment: true,
              subPrefix: `${subPrefixBase}-${idx}`,
            });
            item['value'] = r.text === decodedVal ? pVal : encodeParamValueSafe(r.text);
          }
        }
      }

      // 3. Official HAR 1.2 optional `postData.params[].fileName` & `params[].comment` / `queryString[].comment`
      if (
        kind === 'postData.params' &&
        typeof item['fileName'] === 'string' &&
        item['fileName'].length > 0
      ) {
        const fRes = sanitizeFreeString({
          text: item['fileName'],
          jsonPathKey: `${basePath}.${idx}.fileName`,
          entryIndex,
          harLocation: `${kind} "${safeNameLabel}" fileName`,
          entryRetained,
          entryCounter,
          localInSegment: true,
          subPrefix: `${subPrefixBase}-${idx}-fileName`,
        });
        item['fileName'] = fRes.text;
      }

      if (typeof item['comment'] === 'string' && item['comment'].length > 0) {
        const cRes = sanitizeFreeString({
          text: item['comment'],
          jsonPathKey: `${basePath}.${idx}.comment`,
          entryIndex,
          harLocation: `${kind} "${safeNameLabel}" comment`,
          entryRetained,
          entryCounter,
          localInSegment: true,
          subPrefix: `${subPrefixBase}-${idx}-comment`,
        });
        item['comment'] = cRes.text;
      }
    }
  };

  // Walk top-level log.comment, log.creator.comment, log.browser.comment, and log.pages[] (always retained)
  const metaCounter = { count: 0 };
  if (typeof logObj['comment'] === 'string' && logObj['comment'].length > 0) {
    const r = sanitizeFreeString({
      text: logObj['comment'],
      jsonPathKey: 'log.comment',
      harLocation: 'log.comment',
      entryRetained: true,
      entryCounter: metaCounter,
      localInSegment: true,
      subPrefix: 'log-comment',
    });
    logObj['comment'] = r.text;
  }

  if (isPlainRecord(logObj['creator']) && typeof logObj['creator']['comment'] === 'string' && logObj['creator']['comment'].length > 0) {
    const r = sanitizeFreeString({
      text: logObj['creator']['comment'],
      jsonPathKey: 'log.creator.comment',
      harLocation: 'log.creator.comment',
      entryRetained: true,
      entryCounter: metaCounter,
      localInSegment: true,
      subPrefix: 'creator-comment',
    });
    logObj['creator']['comment'] = r.text;
  }

  if (isPlainRecord(logObj['browser']) && typeof logObj['browser']['comment'] === 'string' && logObj['browser']['comment'].length > 0) {
    const r = sanitizeFreeString({
      text: logObj['browser']['comment'],
      jsonPathKey: 'log.browser.comment',
      harLocation: 'log.browser.comment',
      entryRetained: true,
      entryCounter: metaCounter,
      localInSegment: true,
      subPrefix: 'browser-comment',
    });
    logObj['browser']['comment'] = r.text;
  }

  if (Array.isArray(logObj['pages'])) {
    const pagesArr = logObj['pages'] as unknown[];
    for (let p = 0; p < pagesArr.length; p += 1) {
      const page = pagesArr[p];
      if (!isPlainRecord(page)) continue;
      if (typeof page['title'] === 'string' && page['title'].length > 0) {
        const title = page['title'];
        const titlePath = `log.pages.${p}.title`;
        if (/^https?:\/\//i.test(title.trim())) {
          page['title'] = sanitizeHarUrl({
            url: title,
            jsonPathKey: titlePath,
            harLocation: `log.pages[${p}].title`,
            entryRetained: true,
            entryCounter: metaCounter,
          }).text;
        } else {
          const r = sanitizeFreeString({
            text: title,
            jsonPathKey: titlePath,
            harLocation: `log.pages[${p}].title`,
            entryRetained: true,
            entryCounter: metaCounter,
            localInSegment: true,
            subPrefix: `page-${p}-title`,
          });
          page['title'] = r.text;
        }
      }
      if (typeof page['comment'] === 'string' && page['comment'].length > 0) {
        const r = sanitizeFreeString({
          text: page['comment'],
          jsonPathKey: `log.pages.${p}.comment`,
          harLocation: `log.pages[${p}].comment`,
          entryRetained: true,
          entryCounter: metaCounter,
          localInSegment: true,
          subPrefix: `page-${p}-comment`,
        });
        page['comment'] = r.text;
      }
      if (
        isPlainRecord(page['pageTimings']) &&
        typeof page['pageTimings']['comment'] === 'string' &&
        page['pageTimings']['comment'].length > 0
      ) {
        const r = sanitizeFreeString({
          text: page['pageTimings']['comment'],
          jsonPathKey: `log.pages.${p}.pageTimings.comment`,
          harLocation: `log.pages[${p}].pageTimings.comment`,
          entryRetained: true,
          entryCounter: metaCounter,
          localInSegment: true,
          subPrefix: `page-${p}-timings-comment`,
        });
        page['pageTimings']['comment'] = r.text;
      }
    }
  }

  // Walk all HAR entries
  for (let i = 0; i < rawEntries.length; i += 1) {
    const entry = rawEntries[i];
    if (!isPlainRecord(entry)) continue;

    const req = isPlainRecord(entry['request']) ? entry['request'] : {};
    const res = isPlainRecord(entry['response']) ? entry['response'] : {};
    const content = isPlainRecord(res['content']) ? res['content'] : {};

    const method = typeof req['method'] === 'string' ? req['method'] : 'UNKNOWN';
    const statusRaw = res['status'];
    const status = typeof statusRaw === 'number' && Number.isFinite(statusRaw) ? statusRaw : 0;
    const statusText = typeof res['statusText'] === 'string' ? res['statusText'] : '';
    const timeRaw = entry['time'];
    const timeMs = typeof timeRaw === 'number' && Number.isFinite(timeRaw) && timeRaw >= 0 ? timeRaw : 0;
    const startedDateTime = typeof entry['startedDateTime'] === 'string' ? entry['startedDateTime'] : '';
    const mimeType = typeof content['mimeType'] === 'string' ? content['mimeType'] : '';
    const isError = isHarErrorStatus(status);
    const entryRetained = !errorsOnly || isError;
    const entryCounter = { count: 0 };
    const entryBase = `log.entries.${i}`;

    // 1. request.url
    let sanitizedUrl = typeof req['url'] === 'string' ? req['url'] : '';
    let shadowUrl = sanitizedUrl;
    if (typeof req['url'] === 'string' && req['url'].length > 0) {
      const urlRes = sanitizeHarUrl({
        url: req['url'],
        jsonPathKey: `${entryBase}.request.url`,
        entryIndex: i,
        harLocation: `entry[${i}].request.url`,
        entryRetained,
        entryCounter,
      });
      sanitizedUrl = urlRes.text;
      shadowUrl = urlRes.shadowText;
      req['url'] = sanitizedUrl;
    }

    // 2. request.headers & response.headers
    sanitizeHeadersArray(req['headers'], `${entryBase}.request.headers`, i, entryRetained, entryCounter);
    sanitizeHeadersArray(res['headers'], `${entryBase}.response.headers`, i, entryRetained, entryCounter);

    // 3. request.cookies & response.cookies
    sanitizeCookiesArray(req['cookies'], `${entryBase}.request.cookies`, i, entryRetained, entryCounter);
    sanitizeCookiesArray(res['cookies'], `${entryBase}.response.cookies`, i, entryRetained, entryCounter);

    // 4. request.queryString[]
    sanitizeParamObjectsArray({
      items: req['queryString'],
      basePath: `${entryBase}.request.queryString`,
      entryIndex: i,
      kind: 'queryString',
      subPrefixBase: 'qs',
      fallbackRuleId: 'RT-HAR-003',
      fallbackTitle: 'Sensitive Query Parameter',
      entryRetained,
      entryCounter,
    });

    // 5. request.postData
    if (isPlainRecord(req['postData'])) {
      const postData = req['postData'];
      const postMime = typeof postData['mimeType'] === 'string' ? postData['mimeType'] : '';

      sanitizeParamObjectsArray({
        items: postData['params'],
        basePath: `${entryBase}.request.postData.params`,
        entryIndex: i,
        kind: 'postData.params',
        subPrefixBase: 'pd',
        fallbackRuleId: 'RT-HAR-004',
        fallbackTitle: 'Sensitive Form Parameter',
        entryRetained,
        entryCounter,
      });

      if (typeof postData['text'] === 'string' && postData['text'].length > 0) {
        const r = sanitizeHarBodyText({
          bodyText: postData['text'],
          mimeType: postMime,
          jsonPathKey: `${entryBase}.request.postData.text`,
          entryIndex: i,
          harLocation: `entry[${i}].request.postData`,
          entryRetained,
          entryCounter,
        });
        postData['text'] = r.text;
      }

      if (typeof postData['comment'] === 'string' && postData['comment'].length > 0) {
        const r = sanitizeFreeString({
          text: postData['comment'],
          jsonPathKey: `${entryBase}.request.postData.comment`,
          entryIndex: i,
          harLocation: `entry[${i}].request.postData.comment`,
          entryRetained,
          entryCounter,
          localInSegment: true,
          subPrefix: 'postdata-comment',
        });
        postData['comment'] = r.text;
      }
    }

    if (typeof req['comment'] === 'string' && req['comment'].length > 0) {
      const r = sanitizeFreeString({
        text: req['comment'],
        jsonPathKey: `${entryBase}.request.comment`,
        entryIndex: i,
        harLocation: `entry[${i}].request.comment`,
        entryRetained,
        entryCounter,
        localInSegment: true,
        subPrefix: 'req-comment',
      });
      req['comment'] = r.text;
    }

    // 6. response.content (including safe base64 handling)
    if (typeof content['text'] === 'string' && content['text'].length > 0) {
      const encoding = typeof content['encoding'] === 'string' ? content['encoding'].toLowerCase() : '';
      const contentPath = `${entryBase}.response.content.text`;
      if (encoding === 'base64') {
        const decodedBytes = decodeBase64(content['text']);
        if (!decodedBytes) {
          parseWarnings.push(`Entry ${i} response.content has invalid base64 payload; skipped body decode.`);
        } else if (!isBinaryContent(decodedBytes, mimeType)) {
          try {
            const decodedText = TEXT_DECODER_FATAL.decode(decodedBytes);
            const r = sanitizeHarBodyText({
              bodyText: decodedText,
              mimeType,
              jsonPathKey: contentPath,
              entryIndex: i,
              harLocation: `entry[${i}].response.content (base64)`,
              entryRetained,
              entryCounter,
            });
            if (r.redactedCount > 0) {
              const reencodedBytes = utf8ToBytes(r.text);
              content['text'] = encodeBase64(reencodedBytes);
              if (typeof content['size'] === 'number') {
                content['size'] = reencodedBytes.byteLength;
              }
            }
          } catch {
            // Non-UTF-8 binary payload; skip safely
          }
        }
      } else {
        const r = sanitizeHarBodyText({
          bodyText: content['text'],
          mimeType,
          jsonPathKey: contentPath,
          entryIndex: i,
          harLocation: `entry[${i}].response.content`,
          entryRetained,
          entryCounter,
        });
        content['text'] = r.text;
      }
    }

    if (typeof content['comment'] === 'string' && content['comment'].length > 0) {
      const r = sanitizeFreeString({
        text: content['comment'],
        jsonPathKey: `${entryBase}.response.content.comment`,
        entryIndex: i,
        harLocation: `entry[${i}].response.content.comment`,
        entryRetained,
        entryCounter,
        localInSegment: true,
        subPrefix: 'content-comment',
      });
      content['comment'] = r.text;
    }

    // 7. response.redirectURL & response.comment
    if (typeof res['redirectURL'] === 'string' && res['redirectURL'].length > 0) {
      res['redirectURL'] = sanitizeHarUrl({
        url: res['redirectURL'],
        jsonPathKey: `${entryBase}.response.redirectURL`,
        entryIndex: i,
        harLocation: `entry[${i}].response.redirectURL`,
        entryRetained,
        entryCounter,
      }).text;
    }

    if (typeof res['comment'] === 'string' && res['comment'].length > 0) {
      const r = sanitizeFreeString({
        text: res['comment'],
        jsonPathKey: `${entryBase}.response.comment`,
        entryIndex: i,
        harLocation: `entry[${i}].response.comment`,
        entryRetained,
        entryCounter,
        localInSegment: true,
        subPrefix: 'res-comment',
      });
      res['comment'] = r.text;
    }

    // 8. entry.serverIPAddress, entry.comment, entry.cache.*comment & entry.timings.comment
    if (typeof entry['serverIPAddress'] === 'string' && entry['serverIPAddress'].length > 0) {
      const r = sanitizeFreeString({
        text: entry['serverIPAddress'],
        jsonPathKey: `${entryBase}.serverIPAddress`,
        entryIndex: i,
        harLocation: `entry[${i}].serverIPAddress`,
        entryRetained,
        entryCounter,
        fieldName: 'serverIPAddress',
        localInSegment: true,
        subPrefix: 'ip',
      });
      entry['serverIPAddress'] = r.text;
    }

    if (typeof entry['comment'] === 'string' && entry['comment'].length > 0) {
      const r = sanitizeFreeString({
        text: entry['comment'],
        jsonPathKey: `${entryBase}.comment`,
        entryIndex: i,
        harLocation: `entry[${i}].comment`,
        entryRetained,
        entryCounter,
        localInSegment: true,
        subPrefix: 'comment',
      });
      entry['comment'] = r.text;
    }

    if (isPlainRecord(entry['cache'])) {
      const cacheObj = entry['cache'];
      if (typeof cacheObj['comment'] === 'string' && cacheObj['comment'].length > 0) {
        const r = sanitizeFreeString({
          text: cacheObj['comment'],
          jsonPathKey: `${entryBase}.cache.comment`,
          entryIndex: i,
          harLocation: `entry[${i}].cache.comment`,
          entryRetained,
          entryCounter,
          localInSegment: true,
          subPrefix: 'cache-comment',
        });
        cacheObj['comment'] = r.text;
      }
      for (const cacheSlot of ['beforeRequest', 'afterRequest'] as const) {
        const slot = cacheObj[cacheSlot];
        if (isPlainRecord(slot) && typeof slot['comment'] === 'string' && slot['comment'].length > 0) {
          const r = sanitizeFreeString({
            text: slot['comment'],
            jsonPathKey: `${entryBase}.cache.${cacheSlot}.comment`,
            entryIndex: i,
            harLocation: `entry[${i}].cache.${cacheSlot}.comment`,
            entryRetained,
            entryCounter,
            localInSegment: true,
            subPrefix: `cache-${cacheSlot}-comment`,
          });
          slot['comment'] = r.text;
        }
      }
    }

    if (
      isPlainRecord(entry['timings']) &&
      typeof entry['timings']['comment'] === 'string' &&
      entry['timings']['comment'].length > 0
    ) {
      const r = sanitizeFreeString({
        text: entry['timings']['comment'],
        jsonPathKey: `${entryBase}.timings.comment`,
        entryIndex: i,
        harLocation: `entry[${i}].timings.comment`,
        entryRetained,
        entryCounter,
        localInSegment: true,
        subPrefix: 'timings-comment',
      });
      entry['timings']['comment'] = r.text;
    }

    allEntrySummaries.push({
      index: i,
      method,
      url: scrubMeta(shadowUrl),
      status,
      statusText,
      timeMs,
      startedDateTime,
      mimeType,
      findingCount: entryCounter.count,
      isError,
    });

    if (entryRetained) {
      retainedRawEntries.push(entry);
    }
  }

  // Apply errorsOnly filtering cleanly on output HAR
  if (errorsOnly) {
    logObj['entries'] = retainedRawEntries;
  }

  const version = typeof logObj['version'] === 'string' ? logObj['version'] : '1.2';
  const creator = isPlainRecord(logObj['creator']) ? logObj['creator'] : undefined;
  const creatorName = typeof creator?.['name'] === 'string' ? creator['name'] : undefined;
  const creatorVersion = typeof creator?.['version'] === 'string' ? creator['version'] : undefined;
  const retainedSummaries = errorsOnly
    ? allEntrySummaries.filter((e) => e.isError)
    : [...allEntrySummaries];
  const errorEntries = allEntrySummaries.filter((e) => e.isError).length;

  const indent = detectJsonIndent(contentWithoutBom);
  const trailingNewline = originalSource.endsWith('\n') ? '\n' : '';
  const sanitized = `${hasBom ? '\uFEFF' : ''}${JSON.stringify(parsed, null, indent)}${trailingNewline}`;

  return {
    sanitized,
    findings: retainedFindings,
    suppressedProjections: retainedProjections,
    harInspection: {
      version,
      ...(creatorName !== undefined ? { creatorName } : {}),
      ...(creatorVersion !== undefined ? { creatorVersion } : {}),
      totalEntries: allEntrySummaries.length,
      errorEntries,
      filteredOutCount: allEntrySummaries.length - retainedSummaries.length,
      errorsOnly,
      entries: retainedSummaries,
      allEntries: allEntrySummaries,
    },
    parseWarnings,
  };
}
