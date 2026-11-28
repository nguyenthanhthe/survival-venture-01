export const BUILTIN_FINDING_TYPES: ReadonlySet<string> = new Set<string>([
  'EMAIL',
  'PHONE',
  'IPV4',
  'IPV6',
  'CREDIT_CARD',
  'IBAN',
  'SSN',
  'US_SSN',
  'MAC_ADDRESS',
  'JWT',
  'PRIVATE_KEY',
  'OPENSSH_PRIVATE_KEY',
  'PGP_PRIVATE_KEY',
  'AGE_SECRET_KEY',
  'DB_URI',
  'HTTP_AUTH_URI',
  'AUTH_HEADER',
  'BEARER_TOKEN',
  'COOKIE',
  'QUERY_SECRET',
  'FORM_SECRET',
  'API_KEY',
  'HIGH_ENTROPY',
  'CONTEXTUAL_SECRET',
  'GENERIC_SECRET',
  'SECRET',
  'AWS_ACCESS_KEY',
  'AWS_SECRET_KEY',
  'AWS_SESSION_TOKEN',
  'GOOGLE_API_KEY',
  'GOOGLE_OAUTH_TOKEN',
  'AZURE_STORAGE_KEY',
  'AZURE_SAS_TOKEN',
  'DIGITALOCEAN_TOKEN',
  'CLOUDFLARE_ORIGIN_CA_KEY',
  'ALIBABA_ACCESS_KEY',
  'SCALEWAY_ACCESS_KEY',
  'FLYIO_TOKEN',
  'RENDER_API_KEY',
  'VERCEL_TOKEN',
  'NETLIFY_TOKEN',
  'HEROKU_API_KEY',
  'HASHICORP_VAULT_TOKEN',
  'TERRAFORM_CLOUD_TOKEN',
  'PULUMI_ACCESS_TOKEN',
  'DOPPLER_TOKEN',
  'ONEPASSWORD_SERVICE_TOKEN',
  'TAILSCALE_API_KEY',
  'GITHUB_TOKEN',
  'GITHUB_FINE_GRAINED_PAT',
  'GITLAB_TOKEN',
  'BITBUCKET_ACCESS_TOKEN',
  'ATLASSIAN_API_TOKEN',
  'NPM_TOKEN',
  'PYPI_TOKEN',
  'RUBYGEMS_API_KEY',
  'CRATESIO_TOKEN',
  'NUGET_API_KEY',
  'DOCKERHUB_PAT',
  'CLOJARS_DEPLOY_TOKEN',
  'CIRCLECI_TOKEN',
  'BUILDKITE_TOKEN',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'HUGGINGFACE_TOKEN',
  'REPLICATE_API_TOKEN',
  'GROQ_API_KEY',
  'PERPLEXITY_API_KEY',
  'XAI_API_KEY',
  'OPENROUTER_API_KEY',
  'FIREWORKS_API_KEY',
  'COHERE_API_KEY',
  'STRIPE_API_KEY',
  'STRIPE_WEBHOOK_SECRET',
  'SQUARE_ACCESS_TOKEN',
  'SHOPIFY_ACCESS_TOKEN',
  'PAYPAL_ACCESS_TOKEN',
  'PLAID_ACCESS_TOKEN',
  'PADDLE_API_KEY',
  'POLAR_ACCESS_TOKEN',
  'FLUTTERWAVE_SECRET_KEY',
  'SLACK_TOKEN',
  'SLACK_WEBHOOK_URL',
  'DISCORD_WEBHOOK_URL',
  'TELEGRAM_BOT_TOKEN',
  'TWILIO_API_KEY',
  'SENDGRID_API_KEY',
  'MAILGUN_API_KEY',
  'MAILCHIMP_API_KEY',
  'RESEND_API_KEY',
  'POSTMARK_SERVER_TOKEN',
  'SUPABASE_SECRET_KEY',
  'PLANETSCALE_TOKEN',
  'NEON_API_KEY',
  'DATADOG_API_KEY',
  'SENTRY_AUTH_TOKEN',
  'NEWRELIC_API_KEY',
  'GRAFANA_API_TOKEN',
  'POSTHOG_API_KEY',
  'LINEAR_API_KEY',
  'NOTION_API_TOKEN',
  'AIRTABLE_PAT',
  'FIGMA_PAT',
  'HUBSPOT_PAT',
  'MAPBOX_SECRET_TOKEN',
  'DROPBOX_ACCESS_TOKEN',
  'ALGOLIA_ADMIN_KEY',
  'POSTMAN_API_KEY',
  'DATABRICKS_PAT',
  'LAUNCHDARKLY_SDK_KEY',
  'CONTENTFUL_CMA_TOKEN',
  'TYPEFORM_PAT',
  'ASANA_PAT',
  'CLOUDINARY_URL',
  'SNYK_TOKEN',
]);

/**
 * Normalizes a finding type label into a strict uppercase token identifier `[A-Z0-9_]{1,40}`.
 */
export function normalizeTypeLabel(rawType: string): string {
  const cleaned = String(rawType ?? '')
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 40);
  return cleaned.length > 0 ? cleaned : 'SECRET';
}

/**
 * Exact, bounded, ReDoS-safe anchored grammar matching RedacTrail's own redaction outputs
 * across all 4 modes (mask, tokenize, partial, pseudonym).
 */
export const EXACT_REDACTED_PATTERNS: readonly RegExp[] = Object.freeze([
  /^\[REDACTED:[A-Z0-9_]{1,40}\]$/,
  /^\[[A-Z0-9_]{1,40}_\d{2,}\]$/,
  /^sha256:[0-9a-f]{8}$/,
  /^[^\s"'\\,<>&*\u0000-\u001F\u007F]{0,4}\*{4}[^\s"'\\,<>&*\u0000-\u001F\u007F]{0,4}$/u,
  /^(?:Bearer|Basic|Token|ApiKey|Digest) (?:[^\s"'\\,<>&*\u0000-\u001F\u007F]{0,4}\*{4}[^\s"'\\,<>&*\u0000-\u001F\u007F]{0,4}|eyJ\*{4}\.\*{4}\.\*{4})$/iu,
  /^(?:[A-Za-z0-9._%+-]\*{4}|\*{4})@(?:\*{4}|[A-Za-z0-9-]\*{4}\.[A-Za-z]{2,24}|\*{4}\.[A-Za-z]{2,24})$/,
  /^\*{4}(?:-\d{2,4})?$/,
  /^(?:\d{1,3}\.)?\*{4}\.\*{4}$/,
  /^(?:[0-9a-fA-F]{1,4}:)?\*{4}:\*{4}$/,
  /^\*{4}-\*{4}-\*{4}-\d{4}$/,
  /^[A-Z]{2}\*{4}[A-Z0-9]{0,4}$/,
  /^\*{3}-\*{2}-\*{2}(?:\d{2}|\*{2})$/,
  /^[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-]\*{4}[:-]\*{4}$/,
  /^[0-9a-fA-F]{4}\.\*{4}\.\*{4}$/,
  /^eyJ\*{4}\.\*{4}\.\*{4}$/,
  /^PRIVATE_KEY(?:\([A-Z0-9_]{1,16}\))?:\*{4}$/,
  /^[a-z][a-z0-9+.-]{0,20}:\/\/\*{4}:\*{4}@\*{4}$/,
]);

export function isRedactedPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) return false;
  for (let i = 0; i < EXACT_REDACTED_PATTERNS.length; i += 1) {
    const re = EXACT_REDACTED_PATTERNS[i];
    if (re && re.test(trimmed)) return true;
  }
  return false;
}

const MASK_RANGE_RE = /\[REDACTED:[A-Z0-9_]{1,40}\]/g;
const TOKEN_RANGE_RE = /\[([A-Z0-9_]{1,40})_\d{2,}\]/g;
const PSEUDONYM_RANGE_RE = /(?<![A-Za-z0-9])(?:sha256:[0-9a-f]{8})+(?![A-Za-z0-9])/g;
const PARTIAL_URI_RANGE_RE =
  /(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,20}:\/\/\*{4}:\*{4}@\*{4}(?![A-Za-z0-9*])/g;
const PARTIAL_PEM_RANGE_RE =
  /(?<![A-Za-z0-9_])PRIVATE_KEY(?:\([A-Z0-9_]{1,16}\))?:\*{4}(?![A-Za-z0-9*])/g;
const PARTIAL_JWT_RANGE_RE =
  /(?<![A-Za-z0-9_-])eyJ\*{4}\.\*{4}\.\*{4}(?![A-Za-z0-9_*-])/g;
const PARTIAL_EMAIL_RANGE_RE =
  /(?<![A-Za-z0-9._%+-])(?:[A-Za-z0-9._%+-]\*{4}|\*{4})@(?:\*{4}\.[A-Za-z]{2,24}|[A-Za-z0-9-]\*{4}\.[A-Za-z]{2,24}|\*{4})(?![A-Za-z0-9*-]|\.[A-Za-z0-9])/g;
const PARTIAL_CC_RANGE_RE = /(?<![A-Za-z0-9*-])\*{4}-\*{4}-\*{4}-\d{4}(?![A-Za-z0-9*-])/g;
const PARTIAL_SSN_RANGE_RE = /(?<![A-Za-z0-9*-])\*{3}-\*{2}-\*{2}(?:\d{2}|\*{2})(?![A-Za-z0-9*-])/g;
const PARTIAL_MAC_RANGE_RE =
  /(?<![A-Za-z0-9:.*-])(?:[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-]\*{4}[:-]\*{4}|[0-9a-fA-F]{4}\.\*{4}\.\*{4})(?![A-Za-z0-9:*-]|\.[A-Za-z0-9])/g;
const PARTIAL_IPV4_RANGE_RE =
  /(?<![A-Za-z0-9.*])(?:\d{1,3}\.)?\*{4}\.\*{4}(?![A-Za-z0-9_*])/g;
const PARTIAL_IPV6_RANGE_RE =
  /(?<![A-Za-z0-9:*])(?:[0-9a-fA-F]{1,4}:)?\*{4}:\*{4}(?![A-Za-z0-9:*])/g;
const PARTIAL_PHONE_RANGE_RE = /(?<![A-Za-z0-9*-])\*{4}-\d{2,4}(?![A-Za-z0-9_*]|-\d)/g;

const STRUCTURED_PHASE1_RANGE_RES: readonly RegExp[] = [
  MASK_RANGE_RE,
  PSEUDONYM_RANGE_RE,
  PARTIAL_URI_RANGE_RE,
  PARTIAL_PEM_RANGE_RE,
  PARTIAL_JWT_RANGE_RE,
  PARTIAL_EMAIL_RANGE_RE,
  PARTIAL_CC_RANGE_RE,
  PARTIAL_SSN_RANGE_RE,
  PARTIAL_MAC_RANGE_RE,
  PARTIAL_IPV4_RANGE_RE,
  PARTIAL_IPV6_RANGE_RE,
  PARTIAL_PHONE_RANGE_RE,
];

const IBAN_PARTIAL_HEAD_RE = /^[A-Z]{2}$/;
const IBAN_PARTIAL_TAIL_RE = /^[A-Z0-9]{0,4}$/;
export const PURE_TOKEN_HEAD_RE = /^[A-Za-z0-9_][A-Za-z0-9_.:+\/-]{0,3}$/;
export const PURE_TOKEN_TAIL_RE =
  /^(?:[A-Za-z0-9_][A-Za-z0-9_.:+\/=-]{0,3}|[.:+\/=-][A-Za-z0-9_][A-Za-z0-9_.:+\/=-]{0,2}|[.:+\/=-]{2}[A-Za-z0-9_][A-Za-z0-9_.:+\/=-]?|[.:+\/=-]{3}[A-Za-z0-9_]|[.:+\/=-]{4}|==|===)$/;
const PARTIAL_EMAIL_DOT_CHAIN_RE =
  /(?<![A-Za-z0-9_%+-])(?:[A-Za-z0-9_%+-]\*{4}|\*{4})@(?:\*{4}\.[A-Za-z]{2,24}|[A-Za-z0-9-]\*{4}\.[A-Za-z]{2,24}|\*{4})(?![A-Za-z0-9*-])/g;

export interface ProtectedRange {
  start: number;
  end: number;
}

/**
 * Merges arbitrary [start, end) ranges into a canonical sorted list of disjoint intervals.
 */
export function mergeProtectedRanges(rawRanges: readonly ProtectedRange[]): ProtectedRange[] {
  if (rawRanges.length === 0) return [];
  if (rawRanges.length === 1) {
    const only = rawRanges[0];
    return only ? [{ start: only.start, end: only.end }] : [];
  }
  const sorted = rawRanges.slice().sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: ProtectedRange[] = [];
  for (let i = 0; i < sorted.length; i += 1) {
    const curr = sorted[i];
    if (!curr) continue;
    const last = merged[merged.length - 1];
    if (!last || curr.start > last.end) {
      merged.push({ start: curr.start, end: curr.end });
    } else if (curr.end > last.end) {
      last.end = curr.end;
    }
  }
  return merged;
}

function isAsciiAlnumCode(c: number): boolean {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function isStructuralBreakerCode(c: number): boolean {
  return (
    c <= 0x20 ||
    c === 0x7f ||
    c === 0x22 || // '"'
    c === 0x27 || // "'"
    c === 0x5c || // '\\'
    c === 0x2c || // ','
    c === 0x3c || // '<'
    c === 0x3e || // '>'
    c === 0x26 || // '&'
    c === 0x00a0 ||
    c === 0xfeff
  );
}

function isSubContainerDelimiterCode(c: number): boolean {
  return (
    c === 0x3b || // ';'
    c === 0x28 || // '('
    c === 0x29 || // ')'
    c === 0x5b || // '['
    c === 0x5d || // ']'
    c === 0x7b || // '{'
    c === 0x7d || // '}'
    c === 0x60 // '`'
  );
}

function codePointLen(str: string, start: number, end: number): number {
  let count = 0;
  for (let i = start; i < end; i += 1) {
    const c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < end) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i += 1;
    }
    count += 1;
  }
  return count;
}

/**
 * Exact length-balance invariant of `maskGenericCodePoints()` and `maskIbanPartial()`.
 */
function isValidPartialHeadTail(
  text: string,
  headStart: number,
  headEnd: number,
  tailStart: number,
  tailEnd: number,
): boolean {
  const h = codePointLen(text, headStart, headEnd);
  const t = codePointLen(text, tailStart, tailEnd);
  if (h === 0 && t === 0) return true;
  if (h >= 1 && h <= 4 && t >= h && t <= Math.min(4, h + 1)) return true;
  if (h === 2 && t <= 4) {
    const headStr = text.slice(headStart, headEnd);
    const tailStr = text.slice(tailStart, tailEnd);
    if (IBAN_PARTIAL_HEAD_RE.test(headStr) && IBAN_PARTIAL_TAIL_RE.test(tailStr)) {
      return true;
    }
  }
  return false;
}

interface StarRun {
  start: number;
  end: number;
}

function collectStarRuns(text: string, start: number, end: number): StarRun[] {
  const runs: StarRun[] = [];
  let i = start;
  while (i < end) {
    if (text.charCodeAt(i) === 0x2a /* '*' */) {
      const rs = i;
      while (i < end && text.charCodeAt(i) === 0x2a) i += 1;
      runs.push({ start: rs, end: i });
    } else {
      i += 1;
    }
  }
  return runs;
}

function isGapBoundarySeparatorCode(c: number): boolean {
  return (
    c === 0x20 || // ' '
    c === 0x09 || // '\t'
    c === 0x3a || // ':'
    c === 0x2d || // '-'
    c === 0x5f || // '_'
    c === 0x7c || // '|'
    c === 0x2f || // '/'
    c === 0x2e || // '.'
    c === 0x2c || // ','
    c === 0x3b || // ';'
    c === 0x23 // '#'
  );
}

function isDoubleCompositeSepCode(c: number): boolean {
  return (
    c === 0x23 || // '#'
    c === 0x3a || // ':'
    c === 0x7c || // '|'
    c === 0x2f || // '/'
    c === 0x2e || // '.'
    c === 0x2d || // '-'
    c === 0x5f || // '_'
    c === 0x3d || // '='
    c === 0x20 || // ' '
    c === 0x09 // '\t'
  );
}

function isCompositeNeighborSep(text: string, from: number, to: number): boolean {
  const len = to - from;
  if (len === 1) {
    const c = text.charCodeAt(from);
    return c < 128 && !isAsciiAlnumCode(c) && c !== 0x2a;
  }
  if (len === 2) {
    return (
      isDoubleCompositeSepCode(text.charCodeAt(from)) &&
      isDoubleCompositeSepCode(text.charCodeAt(from + 1))
    );
  }
  return false;
}

function isPureTokenInteriorPunctSepCode(c: number): boolean {
  return (
    c === 0x23 || // '#'
    c === 0x40 || // '@'
    c === 0x2b || // '+'
    c === 0x3f || // '?'
    c === 0x21 || // '!'
    c === 0x24 || // '$'
    c === 0x25 || // '%'
    c === 0x5e || // '^'
    c === 0x7e // '~'
  );
}

function isPureTokenCompositeBoundaryAt(
  text: string,
  delimPos: number,
  segStart: number,
  segEnd: number,
  allowEquals: boolean,
): boolean {
  const c = text.charCodeAt(delimPos);
  if (c > 0x7f) return true; // non-ASCII / emoji boundary (e.g. 🔒🔑AKIA****3T2S)
  if (isSubContainerDelimiterCode(c)) return true;
  if (allowEquals && c === 0x3d /* '=' */) return true;
  if (
    c === 0x3a || // ':'
    c === 0x2d || // '-'
    c === 0x2f || // '/'
    c === 0x7c || // '|'
    c === 0x2e || // '.'
    c === 0x5f // '_'
  ) {
    return true;
  }
  // Password/URL punctuation delimiters (`#`, `@`, `+`, `?`, `!`, `$`, `%`, `^`, `~`) only qualify
  // as composite separators when strictly interior (non-empty prefix before and suffix after),
  // never as leading/trailing password punctuation like `Ab9$****Xy2!#Kq8****Zn7@`!
  if (isPureTokenInteriorPunctSepCode(c)) {
    return delimPos > segStart && delimPos + 1 < segEnd;
  }
  return false;
}

function isPasswordPunctCode(c: number): boolean {
  return (
    c === 0x23 || // '#'
    c === 0x40 || // '@'
    c === 0x21 || // '!'
    c === 0x24 || // '$'
    c === 0x25 || // '%'
    c === 0x5e || // '^'
    c === 0x3f || // '?'
    c === 0x7e // '~'
  );
}

function isStandaloneBenignSepCode(c: number): boolean {
  return (
    c === 0x3a || // ':'
    c === 0x2f || // '/'
    c === 0x7c || // '|'
    c === 0x2e || // '.'
    c === 0x2d // '-'
  );
}

function stepCodePointBackward(text: string, pos: number, minPos: number): number {
  let next = pos - 1;
  if (
    next > minPos &&
    text.charCodeAt(next) >= 0xdc00 &&
    text.charCodeAt(next) <= 0xdfff &&
    text.charCodeAt(next - 1) >= 0xd800 &&
    text.charCodeAt(next - 1) <= 0xdbff
  ) {
    next -= 1;
  }
  return next;
}

function stepCodePointForward(text: string, pos: number, maxPos: number): number {
  const c = text.charCodeAt(pos);
  if (
    c >= 0xd800 &&
    c <= 0xdbff &&
    pos + 1 < maxPos &&
    text.charCodeAt(pos + 1) >= 0xdc00 &&
    text.charCodeAt(pos + 1) <= 0xdfff
  ) {
    return pos + 2;
  }
  return pos + 1;
}

/**
 * Per-segment O(N) recognizer for individual `head****tail` / `****` partial placeholders.
 * Recognizes each partial token strictly on its own (max <= 12 code points, zero unbounded
 * chaining) using 3 strictly linear passes:
 * - Pass 1: Pure-token partials (`[A-Za-z0-9_...]` without password punctuation) on flexible
 *           composite boundaries (`= : - / | . # @ + ? _`, sub-containers, or non-ASCII/emoji;
 *           never `=` on the right).
 * - Pass 2: Strict-outer-boundary partials (punctuated passwords, emoji heads, IBANs, standalone
 *           `****`) anchored on segment boundaries, sub-containers, or left `=`.
 * - Pass 3: Single forward + backward propagation for punctuated partials or standalone `****`
 *           separated by 1..2 composite delimiters from an already-validated protected span.
 */
function scanSegmentForPartialGenerics(
  text: string,
  segStart: number,
  segEnd: number,
  out: ProtectedRange[],
): void {
  const runs = collectStarRuns(text, segStart, segEnd);
  if (runs.length === 0) return;

  // Fast O(1) exact check when the entire structural segment contains a single `****` run
  if (runs.length === 1) {
    const only = runs[0];
    if (
      only &&
      only.end - only.start === 4 &&
      isValidPartialHeadTail(text, segStart, only.start, only.end, segEnd)
    ) {
      out.push({ start: segStart, end: segEnd });
      return;
    }
  }

  const nRuns = runs.length;
  const matched: Array<ProtectedRange | null> = new Array<ProtectedRange | null>(nRuns).fill(null);

  // Precompute whether the segment contains any password punctuation (O(segLen) once)
  let segHasPasswordPunct = false;
  for (let idx = segStart; idx < segEnd; idx += 1) {
    if (isPasswordPunctCode(text.charCodeAt(idx))) {
      segHasPasswordPunct = true;
      break;
    }
  }

  // Pass 1: Pure-token `head****tail` (1..4 head & 1..4 tail, NO password punctuation)
  for (let k = 0; k < nRuns; k += 1) {
    const rk = runs[k];
    if (!rk || rk.end - rk.start !== 4) continue;
    const prevRun = k > 0 ? runs[k - 1] : undefined;
    const nextRun = k + 1 < nRuns ? runs[k + 1] : undefined;
    const prevEnd = k > 0 && matched[k - 1] ? matched[k - 1]!.end + 1 : segStart;
    const leftLimit = Math.max(prevRun ? prevRun.end : segStart, prevEnd);
    const rightLimit = nextRun ? nextRun.start : segEnd;

    const lCands: number[] = [];
    for (let d = 4; d >= 1; d -= 1) {
      const L = rk.start - d;
      if (L < leftLimit) continue;
      if (L === segStart || isPureTokenCompositeBoundaryAt(text, L - 1, segStart, segEnd, true)) {
        lCands.push(L);
      }
    }
    if (lCands.length === 0) continue;

    const rCands: number[] = [];
    for (let d = 4; d >= 1; d -= 1) {
      const R = rk.end + d;
      if (R > rightLimit) continue;
      if (R === segEnd || isPureTokenCompositeBoundaryAt(text, R, segStart, segEnd, d === 4)) {
        rCands.push(R);
      }
    }
    if (rCands.length === 0) continue;

    let found: ProtectedRange | null = null;
    for (let li = 0; li < lCands.length && found === null; li += 1) {
      const L = lCands[li]!;
      const headStr = text.slice(L, rk.start);
      if (!PURE_TOKEN_HEAD_RE.test(headStr)) continue;
      const leftIsPwdPunct = L > segStart && isPasswordPunctCode(text.charCodeAt(L - 1));
      const leftIsStrictPwdPunct =
        leftIsPwdPunct &&
        text.charCodeAt(L - 1) !== 0x23 &&
        text.charCodeAt(L - 1) !== 0x40 &&
        text.charCodeAt(L - 1) !== 0x3f;
      for (let ri = 0; ri < rCands.length; ri += 1) {
        const R = rCands[ri]!;
        const tailStr = text.slice(rk.end, R);
        if (!PURE_TOKEN_TAIL_RE.test(tailStr)) continue;
        const hLen = rk.start - L;
        const tLen = R - rk.end;
        // Allow `=` as a right boundary ONLY for full-width 4+4 pure-token partial masks
        // (e.g. `AKIA****3T2S=bar`, `v1#ghp_****6789=bar`) or exact 2+4 IBAN partial masks
        // (`DE****3000=`), excluding short `a****b=...` negative controls and leaving any secret
        // after `=` completely uncovered.
        const allowedRightEquals =
          (hLen === 4 && tLen === 4) ||
          (hLen === 2 &&
            tLen === 4 &&
            IBAN_PARTIAL_HEAD_RE.test(headStr) &&
            /^[A-Z0-9]{4}$/.test(tailStr));
        if (R < segEnd && text.charCodeAt(R) === 0x3d /* '=' */ && !allowedRightEquals) {
          continue;
        }
        const rightIsPwdPunct = R < segEnd && isPasswordPunctCode(text.charCodeAt(R));
        const rightIsStrictPwdPunct =
          rightIsPwdPunct &&
          text.charCodeAt(R) !== 0x23 &&
          text.charCodeAt(R) !== 0x40 &&
          text.charCodeAt(R) !== 0x3f;
        if ((leftIsStrictPwdPunct || rightIsStrictPwdPunct) && hLen < 2) continue;
        if (leftIsPwdPunct && rightIsPwdPunct && (hLen < 4 || tLen < 4)) continue;
        if (isValidPartialHeadTail(text, L, rk.start, rk.end, R)) {
          found = { start: L, end: R };
          break;
        }
      }
    }
    if (found !== null) {
      matched[k] = found;
    }
  }

  // Pass 2: Strict-outer-boundary partials (punctuated `head****tail`, emoji heads, IBANs, standalone `****`)
  const collectStrictLeft = (
    rk: StarRun,
    leftLimit: number,
    allowStandaloneBenign: boolean,
  ): number[] => {
    const outCands: number[] = [];
    let cp = 0;
    let pos = rk.start;
    while (cp <= 4) {
      if (pos === segStart) {
        outCands.push(pos);
      } else if (pos > leftLimit) {
        const prev = text.charCodeAt(pos - 1);
        if (
          isSubContainerDelimiterCode(prev) ||
          prev === 0x3d /* '=' */ ||
          (cp === 0 && allowStandaloneBenign && isStandaloneBenignSepCode(prev))
        ) {
          outCands.push(pos);
        }
      }
      if (pos <= leftLimit || cp === 4) break;
      pos = stepCodePointBackward(text, pos, leftLimit);
      cp += 1;
    }
    outCands.sort((a, b) => a - b); // longest head first
    return outCands;
  };

  const collectStrictRight = (
    rk: StarRun,
    rightLimit: number,
    allowStandaloneBenign: boolean,
  ): number[] => {
    const outCands: number[] = [];
    let cp = 0;
    let pos = rk.end;
    while (cp <= 4) {
      if (pos === segEnd) {
        outCands.push(pos);
      } else if (pos < rightLimit) {
        const next = text.charCodeAt(pos);
        if (
          isSubContainerDelimiterCode(next) ||
          (cp === 0 && allowStandaloneBenign && isStandaloneBenignSepCode(next))
        ) {
          outCands.push(pos);
        }
      }
      if (pos >= rightLimit || cp === 4) break;
      pos = stepCodePointForward(text, pos, rightLimit);
      cp += 1;
    }
    outCands.sort((a, b) => b - a); // longest tail first
    return outCands;
  };

  for (let k = 0; k < nRuns; k += 1) {
    if (matched[k] !== null) continue;
    const rk = runs[k];
    if (!rk || rk.end - rk.start !== 4) continue;
    const prevRun = k > 0 ? runs[k - 1] : undefined;
    const nextRun = k + 1 < nRuns ? runs[k + 1] : undefined;
    const prevMatchedLimit = k > 0 && matched[k - 1] ? matched[k - 1]!.end + 1 : segStart;
    const nextMatchedLimit = k + 1 < nRuns && matched[k + 1] ? matched[k + 1]!.start - 1 : segEnd;
    const leftLimit = Math.max(prevRun ? prevRun.end : segStart, prevMatchedLimit);
    const rightLimit = Math.min(nextRun ? nextRun.start : segEnd, nextMatchedLimit);

    const allowBenignStandalone = !segHasPasswordPunct;
    const lCands = collectStrictLeft(rk, leftLimit, allowBenignStandalone);
    if (lCands.length === 0) continue;
    const rCands = collectStrictRight(rk, rightLimit, allowBenignStandalone);
    if (rCands.length === 0) continue;

    let found: ProtectedRange | null = null;
    for (let li = 0; li < lCands.length && found === null; li += 1) {
      const L = lCands[li]!;
      for (let ri = 0; ri < rCands.length; ri += 1) {
        const R = rCands[ri]!;
        const isStandalone = L === rk.start && R === rk.end;
        if (isStandalone) {
          found = { start: L, end: R };
          break;
        }
        // Non-standalone matches cannot use standalone-only benign delimiters at L/R
        const leftOk =
          L === segStart ||
          isSubContainerDelimiterCode(text.charCodeAt(L - 1)) ||
          text.charCodeAt(L - 1) === 0x3d;
        const rightOk = R === segEnd || isSubContainerDelimiterCode(text.charCodeAt(R));
        if (leftOk && rightOk && isValidPartialHeadTail(text, L, rk.start, rk.end, R)) {
          found = { start: L, end: R };
          break;
        }
      }
    }
    if (found !== null) {
      matched[k] = found;
    }
  }

  // Pass 3: Single forward + backward composite-neighbor propagation (punctuated partials &
  // standalone `****` immediately adjacent via 1..2 composite separators to an already-validated range)
  const tryMatchWithNeighbors = (k: number): void => {
    if (matched[k] !== null) return;
    const rk = runs[k];
    if (!rk || rk.end - rk.start !== 4) return;
    const prevM = k > 0 ? matched[k - 1] ?? null : null;
    const nextM = k + 1 < nRuns ? matched[k + 1] ?? null : null;
    if (prevM === null && nextM === null) return;

    const prevRun = k > 0 ? runs[k - 1] : undefined;
    const nextRun = k + 1 < nRuns ? runs[k + 1] : undefined;
    const leftLimit = Math.max(prevRun ? prevRun.end : segStart, prevM ? prevM.end : segStart);
    const rightLimit = Math.min(nextRun ? nextRun.start : segEnd, nextM ? nextM.start : segEnd);

    const lCands: number[] = [];
    let cp = 0;
    let pos = rk.start;
    while (cp <= 4) {
      const strictLeft =
        pos === segStart ||
        (pos > leftLimit &&
          (isSubContainerDelimiterCode(text.charCodeAt(pos - 1)) ||
            text.charCodeAt(pos - 1) === 0x3d));
      const neighborLeft = prevM !== null && isCompositeNeighborSep(text, prevM.end, pos);
      if (strictLeft || neighborLeft) {
        lCands.push(pos);
      }
      if (pos <= leftLimit || cp === 4) break;
      pos = stepCodePointBackward(text, pos, leftLimit);
      cp += 1;
    }
    if (lCands.length === 0) return;

    const rCands: number[] = [];
    cp = 0;
    pos = rk.end;
    while (cp <= 4) {
      const strictRight =
        pos === segEnd ||
        (pos < rightLimit && isSubContainerDelimiterCode(text.charCodeAt(pos)));
      const neighborRight = nextM !== null && isCompositeNeighborSep(text, pos, nextM.start);
      if (strictRight || neighborRight) {
        rCands.push(pos);
      }
      if (pos >= rightLimit || cp === 4) break;
      pos = stepCodePointForward(text, pos, rightLimit);
      cp += 1;
    }
    if (rCands.length === 0) return;

    lCands.sort((a, b) => a - b);
    rCands.sort((a, b) => b - a);
    for (let li = 0; li < lCands.length; li += 1) {
      const L = lCands[li]!;
      for (let ri = 0; ri < rCands.length; ri += 1) {
        const R = rCands[ri]!;
        if (isValidPartialHeadTail(text, L, rk.start, rk.end, R)) {
          matched[k] = { start: L, end: R };
          return;
        }
      }
    }
  };

  for (let k = 0; k < nRuns; k += 1) {
    tryMatchWithNeighbors(k);
  }
  for (let k = nRuns - 1; k >= 0; k -= 1) {
    tryMatchWithNeighbors(k);
  }

  for (let k = 0; k < nRuns; k += 1) {
    const m = matched[k];
    if (m !== null && m !== undefined) {
      out.push(m);
    }
  }
}

function findPartialGenericRanges(
  text: string,
  structuredRanges: readonly ProtectedRange[],
): ProtectedRange[] {
  if (!text.includes('****')) return [];
  const out: ProtectedRange[] = [];

  const scanGap = (
    gapStart: number,
    gapEnd: number,
    leftTouchesStructured: boolean,
    rightTouchesStructured: boolean,
  ): void => {
    let effStart = gapStart;
    let effEnd = gapEnd;
    if (leftTouchesStructured && effStart < effEnd) {
      const c = text.charCodeAt(effStart);
      if (!isAsciiAlnumCode(c) && c !== 0x2a && c < 128) effStart += 1;
      while (effStart < effEnd && isGapBoundarySeparatorCode(text.charCodeAt(effStart))) {
        effStart += 1;
      }
    }
    if (rightTouchesStructured && effEnd > effStart) {
      const c = text.charCodeAt(effEnd - 1);
      if (!isAsciiAlnumCode(c) && c !== 0x2a && c < 128) effEnd -= 1;
      while (effEnd > effStart && isGapBoundarySeparatorCode(text.charCodeAt(effEnd - 1))) {
        effEnd -= 1;
      }
    }
    if (effEnd - effStart < 4) return;

    let i = effStart;
    while (i < effEnd) {
      while (i < effEnd && isStructuralBreakerCode(text.charCodeAt(i))) i += 1;
      const segStart = i;
      while (i < effEnd && !isStructuralBreakerCode(text.charCodeAt(i))) i += 1;
      const segEnd = i;
      if (segEnd - segStart < 4) continue;
      const starIdx = text.indexOf('****', segStart);
      if (starIdx === -1 || starIdx >= segEnd) continue;

      scanSegmentForPartialGenerics(text, segStart, segEnd, out);
    }
  };

  let cursor = 0;
  let leftTouches = false;
  for (let i = 0; i < structuredRanges.length; i += 1) {
    const r = structuredRanges[i];
    if (!r) continue;
    if (r.start > cursor) {
      scanGap(cursor, r.start, leftTouches, true);
    }
    cursor = Math.max(cursor, r.end);
    leftTouches = true;
  }
  if (cursor < text.length) {
    scanGap(cursor, text.length, leftTouches, false);
  }
  return out;
}

/**
 * Two-Phase O(N) finder for all non-overlapping merged [start, end) ranges in `text` that
 * represent exact RedacTrail redaction markers across all 4 modes.
 * Restricts `[TYPE_NN]` recognition to `knownTypes` (defaults to BUILTIN_FINDING_TYPES)
 * and enforces strict structural delimiter boundaries on partial generic `****` outputs so
 * punctuated raw secrets containing `****` can never be falsely suppressed.
 */
export function findProtectedPlaceholderRanges(
  text: string,
  knownTypes?: ReadonlySet<string>,
): ProtectedRange[] {
  if (text.length === 0) return [];
  if (!text.includes('[') && !text.includes('*') && !text.includes('sha256:')) {
    return [];
  }
  const types = knownTypes ?? BUILTIN_FINDING_TYPES;
  const phase1: ProtectedRange[] = [];

  for (let i = 0; i < STRUCTURED_PHASE1_RANGE_RES.length; i += 1) {
    const re = STRUCTURED_PHASE1_RANGE_RES[i];
    if (!re) continue;
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      phase1.push({ start: m.index, end: m.index + m[0].length });
    }
  }

  if (text.includes('[')) {
    TOKEN_RANGE_RE.lastIndex = 0;
    let tm: RegExpExecArray | null;
    while ((tm = TOKEN_RANGE_RE.exec(text)) !== null) {
      const label = tm[1];
      if (label && types.has(label)) {
        phase1.push({ start: tm.index, end: tm.index + tm[0].length });
      }
    }
  }

  const structuredMerged = mergeProtectedRanges(phase1);
  const genericRanges = findPartialGenericRanges(text, structuredMerged);
  let allMerged =
    genericRanges.length === 0
      ? structuredMerged
      : mergeProtectedRanges([...structuredMerged, ...genericRanges]);

  // Recognize dot-chained partial email masks adjacent to placeholders or other partial emails
  // (e.g. `a****@****.com.AKIA****3T2S`, `eyJ****.****.****.a****@****.com`, `a****@****.com.b****@****.com`).
  if (text.includes('@') && text.includes('****') && text.includes('.')) {
    const rangeStarts = new Set<number>();
    const rangeEnds = new Set<number>();
    for (let i = 0; i < allMerged.length; i += 1) {
      const r = allMerged[i];
      if (r) {
        rangeStarts.add(r.start);
        rangeEnds.add(r.end);
      }
    }
    const emailCands: ProtectedRange[] = [];
    PARTIAL_EMAIL_DOT_CHAIN_RE.lastIndex = 0;
    let em: RegExpExecArray | null;
    while ((em = PARTIAL_EMAIL_DOT_CHAIN_RE.exec(text)) !== null) {
      emailCands.push({ start: em.index, end: em.index + em[0].length });
    }
    if (emailCands.length > 0) {
      const leftOk = new Uint8Array(emailCands.length);
      const candEndToIdx = new Map<number, number>();
      for (let i = 0; i < emailCands.length; i += 1) {
        const c = emailCands[i]!;
        const leftIsDot = c.start > 0 && text.charCodeAt(c.start - 1) === 0x2e /* '.' */;
        if (!leftIsDot) {
          leftOk[i] = 1;
        } else if (rangeEnds.has(c.start - 1)) {
          leftOk[i] = 1;
        } else {
          const prevIdx = candEndToIdx.get(c.start - 1);
          if (prevIdx !== undefined && leftOk[prevIdx] === 1) {
            leftOk[i] = 1;
          }
        }
        candEndToIdx.set(c.end, i);
      }
      const rightOk = new Uint8Array(emailCands.length);
      const candStartToIdx = new Map<number, number>();
      for (let i = emailCands.length - 1; i >= 0; i -= 1) {
        const c = emailCands[i]!;
        const rightIsDotAlnum =
          c.end + 1 < text.length &&
          text.charCodeAt(c.end) === 0x2e /* '.' */ &&
          isAsciiAlnumCode(text.charCodeAt(c.end + 1));
        if (!rightIsDotAlnum) {
          rightOk[i] = 1;
        } else if (rangeStarts.has(c.end + 1)) {
          rightOk[i] = 1;
        } else {
          const nextIdx = candStartToIdx.get(c.end + 1);
          if (nextIdx !== undefined && rightOk[nextIdx] === 1) {
            rightOk[i] = 1;
          }
        }
        candStartToIdx.set(c.start, i);
      }
      const extraEmailRanges: ProtectedRange[] = [];
      for (let i = 0; i < emailCands.length; i += 1) {
        if (leftOk[i] === 1 && rightOk[i] === 1) {
          extraEmailRanges.push(emailCands[i]!);
        }
      }
      if (extraEmailRanges.length > 0) {
        allMerged = mergeProtectedRanges([...allMerged, ...extraEmailRanges]);
      }
    }
  }

  return allMerged;
}

/**
 * Strips all RedacTrail redaction placeholders (`[REDACTED:...]`, `[TYPE_NN]`, `sha256:...`,
 * and partial masks) from `text`, replacing each protected span with a single space so redacted
 * type names (e.g. `[REDACTED:AWS_ACCESS_KEY]`, `[REDACTED:SSN]`, `[REDACTED:PHONE]`) never
 * synthesize contextual keywords on Rescan.
 */
export function stripProtectedPlaceholders(
  text: string,
  knownTypes?: ReadonlySet<string>,
): string {
  if (text.length === 0) return text;
  if (!text.includes('[') && !text.includes('*') && !text.includes('sha256:')) {
    return text;
  }
  const ranges = findProtectedPlaceholderRanges(text, knownTypes);
  if (ranges.length === 0) return text;
  const parts: string[] = [];
  let cursor = 0;
  for (let i = 0; i < ranges.length; i += 1) {
    const r = ranges[i];
    if (!r) continue;
    if (r.start > cursor) {
      parts.push(text.slice(cursor, r.start));
    }
    parts.push(' ');
    cursor = Math.max(cursor, r.end);
  }
  if (cursor < text.length) {
    parts.push(text.slice(cursor));
  }
  return parts.join('');
}

const MAX_PLACEHOLDER_LOOKBACK_PAD = 64;

export interface StrippedSameLinePrefixResult {
  prefix: string;
  afterLastPlaceholder: string;
}

/**
 * Returns the trailing `maxChars` of same-line text preceding `index`, replacing any RedacTrail
 * placeholders (including placeholders straddling the left boundary of the `maxChars` window)
 * in-place with same-length inert non-whitespace sentinels (`\u001f`), together with the exact
 * out-of-band suffix strictly after the last actual protected placeholder range (immune to
 * literal `\u001f` characters in raw user input).
 */
export function getStrippedSameLinePrefixWithAfterPlaceholder(
  text: string,
  index: number,
  maxChars: number,
  knownTypes?: ReadonlySet<string>,
): StrippedSameLinePrefixResult {
  if (index <= 0 || maxChars <= 0) {
    return { prefix: '', afterLastPlaceholder: '' };
  }
  const clampedIndex = Math.min(index, text.length);
  const wideStart = Math.max(0, clampedIndex - maxChars - MAX_PLACEHOLDER_LOOKBACK_PAD);
  const wideRaw = text.slice(wideStart, clampedIndex);
  const nl = Math.max(wideRaw.lastIndexOf('\n'), wideRaw.lastIndexOf('\r'));
  const lineWide = nl >= 0 ? wideRaw.slice(nl + 1) : wideRaw;
  if (lineWide.length === 0) {
    return { prefix: '', afterLastPlaceholder: '' };
  }

  if (
    !lineWide.includes('[') &&
    !lineWide.includes('*') &&
    !lineWide.includes('sha256:')
  ) {
    const sliced = lineWide.length > maxChars ? lineWide.slice(-maxChars) : lineWide;
    return { prefix: sliced, afterLastPlaceholder: sliced };
  }

  const ranges = findProtectedPlaceholderRanges(lineWide, knownTypes);
  if (ranges.length === 0) {
    const sliced = lineWide.length > maxChars ? lineWide.slice(-maxChars) : lineWide;
    return { prefix: sliced, afterLastPlaceholder: sliced };
  }

  const parts: string[] = [];
  let cursor = 0;
  let lastPlaceholderEnd = 0;
  for (let i = 0; i < ranges.length; i += 1) {
    const r = ranges[i];
    if (!r) continue;
    if (r.start > cursor) {
      parts.push(lineWide.slice(cursor, r.start));
    }
    const segStart = Math.max(cursor, r.start);
    const segEnd = Math.max(segStart, r.end);
    parts.push('\u001f'.repeat(segEnd - segStart));
    cursor = segEnd;
    if (segEnd > lastPlaceholderEnd) {
      lastPlaceholderEnd = segEnd;
    }
  }
  if (cursor < lineWide.length) {
    parts.push(lineWide.slice(cursor));
  }
  const stripped = parts.join('');
  const windowStart = stripped.length > maxChars ? stripped.length - maxChars : 0;
  const prefix = windowStart > 0 ? stripped.slice(windowStart) : stripped;
  const afterStart = Math.max(windowStart, lastPlaceholderEnd);
  return {
    prefix,
    afterLastPlaceholder: stripped.slice(afterStart),
  };
}

/**
 * Returns the trailing `maxChars` of same-line text preceding `index`, replacing any RedacTrail
 * placeholders in-place with same-length inert non-whitespace sentinels (`\u001f`).
 */
export function getStrippedSameLinePrefix(
  text: string,
  index: number,
  maxChars: number,
  knownTypes?: ReadonlySet<string>,
): string {
  return getStrippedSameLinePrefixWithAfterPlaceholder(text, index, maxChars, knownTypes).prefix;
}

/**
 * Returns the trailing `maxCollapsedChars` of same-line text preceding `index` (scanning up to
 * `rawLookbackCap` raw characters back) with every protected placeholder collapsed to a single
 * inert `\u001f` marker so expanding short PII (e.g. `::1` -> `[REDACTED:IPV6]`) can never
 * push preceding context tokens (e.g. `git`, `commit`, `sha256`) out of the lookback window.
 */
export function getCollapsedSameLinePrefix(
  text: string,
  index: number,
  maxCollapsedChars: number,
  rawLookbackCap = 512,
  knownTypes?: ReadonlySet<string>,
): string {
  if (index <= 0 || maxCollapsedChars <= 0) return '';
  const clampedIndex = Math.min(index, text.length);
  const wideStart = Math.max(0, clampedIndex - Math.max(maxCollapsedChars, rawLookbackCap));
  const wideRaw = text.slice(wideStart, clampedIndex);
  const nl = Math.max(wideRaw.lastIndexOf('\n'), wideRaw.lastIndexOf('\r'));
  const lineWide = nl >= 0 ? wideRaw.slice(nl + 1) : wideRaw;
  if (lineWide.length === 0) return '';

  if (
    !lineWide.includes('[') &&
    !lineWide.includes('*') &&
    !lineWide.includes('sha256:')
  ) {
    return lineWide.length > maxCollapsedChars ? lineWide.slice(-maxCollapsedChars) : lineWide;
  }

  const ranges = findProtectedPlaceholderRanges(lineWide, knownTypes);
  if (ranges.length === 0) {
    return lineWide.length > maxCollapsedChars ? lineWide.slice(-maxCollapsedChars) : lineWide;
  }

  const parts: string[] = [];
  let cursor = 0;
  for (let i = 0; i < ranges.length; i += 1) {
    const r = ranges[i];
    if (!r) continue;
    if (r.start > cursor) {
      parts.push(lineWide.slice(cursor, r.start));
    }
    parts.push('\u001f');
    cursor = Math.max(cursor, r.end);
  }
  if (cursor < lineWide.length) {
    parts.push(lineWide.slice(cursor));
  }
  const collapsed = parts.join('');
  return collapsed.length > maxCollapsedChars ? collapsed.slice(-maxCollapsedChars) : collapsed;
}

/**
 * Checks whether span [start, end) is strictly contained within any sorted merged ProtectedRange.
 */
export function isSpanWithinProtectedRange(
  start: number,
  end: number,
  ranges: readonly ProtectedRange[],
): boolean {
  if (ranges.length === 0) return false;
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const r = ranges[mid];
    if (!r) break;
    if (end <= r.start) {
      hi = mid - 1;
    } else if (start >= r.end) {
      lo = mid + 1;
    } else {
      return start >= r.start && end <= r.end;
    }
  }
  return false;
}

/**
 * Checks whether span [start, end) completely encloses at least one sorted disjoint ProtectedRange
 * (start <= r.start && r.end <= end). Used to preserve Pass-1 <-> Rescan symmetry for custom rules
 * whose capture span encloses a higher-priority Stage-1 match or partial-mode COOKIE value.
 */
export function doesSpanContainProtectedRange(
  start: number,
  end: number,
  ranges: readonly ProtectedRange[],
): boolean {
  if (ranges.length === 0 || end <= start) return false;
  let lo = 0;
  let hi = ranges.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const r = ranges[mid];
    if (!r || r.start < start) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  const candidate = ranges[lo];
  return candidate !== undefined && candidate.start >= start && candidate.end <= end;
}
