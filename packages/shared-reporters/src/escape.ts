const HTML_ESCAPE_MAP: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

const XML_ESCAPE_MAP: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&apos;',
};

// eslint-disable-next-line no-control-regex
const XML_ILLEGAL_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g;
const SURROGATE_PAIR_OR_LONE_RE = /[\uD800-\uDBFF][\uDC00-\uDFFF]|[\uD800-\uDFFF]/g;
// eslint-disable-next-line no-control-regex
const PATH_CONTROL_RE = /[\u0000-\u001F\u007F]/g;

function coerceString(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  return String(value);
}

/**
 * Single-pass OWASP HTML entity escaper for text nodes and quoted attributes.
 */
export function escapeHtml(str: string): string {
  const input = coerceString(str);
  return input.replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

/**
 * Strict XML 1.0 (5th Ed.) §2.2 escaper:
 * - Strips illegal C0 control characters (preserving \t, \n, \r) and U+FFFE / U+FFFF.
 * - Strips unpaired UTF-16 surrogates while preserving valid astral surrogate pairs (emojis).
 * - Escapes &, <, >, ", ' (&apos;) in a single pass (neutralizing "]]>").
 */
export function escapeXml(str: string): string {
  const input = coerceString(str);
  const cleaned = input
    .replace(XML_ILLEGAL_CONTROL_RE, '')
    .replace(SURROGATE_PAIR_OR_LONE_RE, (match) => (match.length === 2 ? match : ''));
  return cleaned.replace(/[&<>"']/g, (ch) => XML_ESCAPE_MAP[ch] ?? ch);
}

const MASKED_ASTERISK_RUN_RE = /\*{2,}/;
const MASKED_TOKEN_RE = /^\[[A-Z0-9_:-]+\]$/;
const SHA256_PSEUDONYM_RE = /^sha256:[0-9a-f]{8,64}$/i;
const BENIGN_PLACEHOLDER_RE =
  /^(?:example|sample|dummy|placeholder|changeme|change_me|your[_-]?key(?:[_-]?here)?|your[_-]?secret(?:[_-]?here)?|your[_-]?token(?:[_-]?here)?|your[_-]?password(?:[_-]?here)?|<redacted>|redacted|none|null|undefined|test[_-]?value)$/i;

function isAlreadyMaskedOrBenign(val: string): boolean {
  const trimmed = val.trim();
  if (trimmed.length === 0) return true;
  if (MASKED_ASTERISK_RUN_RE.test(trimmed)) return true;
  if (MASKED_TOKEN_RE.test(trimmed)) return true;
  if (SHA256_PSEUDONYM_RE.test(trimmed)) return true;
  if (BENIGN_PLACEHOLDER_RE.test(trimmed)) return true;
  return false;
}

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----|(?=$))/g;
const AWS_ACCESS_KEY_RE = /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g;
const GITHUB_CLASSIC_RE = /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/g;
const GITHUB_PAT_RE = /\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g;
const STRIPE_KEY_RE = /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g;
const STRIPE_WEBHOOK_RE = /\bwhsec_[A-Za-z0-9]{20,}\b/g;
const ANTHROPIC_KEY_RE = /\bsk-ant-(?:api03-)?[A-Za-z0-9_-]{20,}\b/g;
const OPENAI_KEY_RE = /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g;
const GOOGLE_API_KEY_RE = /\bAIza[0-9A-Za-z_-]{35}\b/g;
const SLACK_TOKEN_RE = /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g;
const SENDGRID_KEY_RE = /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g;
const NPM_TOKEN_RE = /\bnpm_[A-Za-z0-9]{30,}\b/g;
const PYPI_TOKEN_RE = /\bpypi-[A-Za-z0-9_-]{30,}\b/g;
const HF_TOKEN_RE = /\bhf_[A-Za-z0-9]{25,}\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{10,}\b/g;
const CREDENTIALED_URI_RE =
  /(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?):\/\/[^\s:@/]{0,128}:)([^\s/"'`,;<>)\]}]{1,512})(@)/gi;
const BEARER_TOKEN_RE = /(\bBearer\s+)([A-Za-z0-9._~+/=-]{16,})/gi;
// Disjoint, bounded secret-assignment patterns (strictly linear / ReDoS-safe):
// 1. HAR backslash-escaped JSON/string quoted assignments (e.g., \"password\":\"...\")
const SECRET_ESCAPED_DOUBLE_QUOTED_RE =
  /(\b(?:aws_secret_access_key|secret_key|private_key|api_key|apikey|access_token|auth_token|client_secret|db_password|password)(?:\\["'])?[ \t]{0,16}[:=][ \t]{0,16}\\")((?:[^\\"\r\n]|\\\\(?:\\\\|\\"|[^\\"\r\n])|\\[^\\"\r\n]){8,512})(\\")/gi;
const SECRET_ESCAPED_SINGLE_QUOTED_RE =
  /(\b(?:aws_secret_access_key|secret_key|private_key|api_key|apikey|access_token|auth_token|client_secret|db_password|password)(?:\\["'])?[ \t]{0,16}[:=][ \t]{0,16}\\')((?:[^\\'\r\n]|\\\\(?:\\\\|\\'|[^\\'\r\n])|\\[^\\'\r\n]){8,512})(\\')/gi;
// 2. Standard quoted assignments allowing commas, semicolons, and spaces inside matching quotes
const SECRET_DOUBLE_QUOTED_RE =
  /(\b(?:aws_secret_access_key|secret_key|private_key|api_key|apikey|access_token|auth_token|client_secret|db_password|password)["']?[ \t]{0,16}[:=][ \t]{0,16}")((?:[^"\\\r\n]|\\[^\r\n]){8,512})(")/gi;
const SECRET_SINGLE_QUOTED_RE =
  /(\b(?:aws_secret_access_key|secret_key|private_key|api_key|apikey|access_token|auth_token|client_secret|db_password|password)["']?[ \t]{0,16}[:=][ \t]{0,16}')((?:[^'\\\r\n]|\\[^\r\n]){8,512})(')/gi;
// 3. Unquoted (and truncated unclosed-quote fallback) assignments
const SECRET_UNQUOTED_RE =
  /(\b(?:aws_secret_access_key|secret_key|private_key|api_key|apikey|access_token|auth_token|client_secret|db_password|password)(?:\\?["'])?[ \t]{0,16}[:=][ \t]{0,16}(?:\\?["'])?)([^\s"'`\\;,]{8,})((?:\\?["'])?)/gi;

/**
 * Defense-in-depth, ReDoS-safe, idempotent secret scrubber applied to report text & snippets.
 * Prevents raw secrets from leaking into SARIF, JUnit XML, or HTML compliance receipts while
 * preserving SHA-256 digests, 40-hex Git commit SHAs, already-masked excerpts, and tokens.
 */
export function scrubRawSecrets(text: string): string {
  let out = coerceString(text);
  if (out.length === 0) return out;

  out = out.replace(PEM_PRIVATE_KEY_RE, '[REDACTED:PRIVATE_KEY]');
  out = out.replace(AWS_ACCESS_KEY_RE, '[REDACTED:AWS_KEY]');
  out = out.replace(GITHUB_CLASSIC_RE, '[REDACTED:GITHUB_TOKEN]');
  out = out.replace(GITHUB_PAT_RE, '[REDACTED:GITHUB_TOKEN]');
  out = out.replace(STRIPE_KEY_RE, '[REDACTED:STRIPE_KEY]');
  out = out.replace(STRIPE_WEBHOOK_RE, '[REDACTED:WEBHOOK_SECRET]');
  out = out.replace(ANTHROPIC_KEY_RE, '[REDACTED:ANTHROPIC_KEY]');
  out = out.replace(OPENAI_KEY_RE, '[REDACTED:OPENAI_KEY]');
  out = out.replace(GOOGLE_API_KEY_RE, '[REDACTED:GOOGLE_API_KEY]');
  out = out.replace(SLACK_TOKEN_RE, '[REDACTED:SLACK_TOKEN]');
  out = out.replace(SENDGRID_KEY_RE, '[REDACTED:SENDGRID_KEY]');
  out = out.replace(NPM_TOKEN_RE, '[REDACTED:NPM_TOKEN]');
  out = out.replace(PYPI_TOKEN_RE, '[REDACTED:PYPI_TOKEN]');
  out = out.replace(HF_TOKEN_RE, '[REDACTED:HUGGINGFACE_TOKEN]');
  out = out.replace(JWT_RE, '[REDACTED:JWT]');

  out = out.replace(
    CREDENTIALED_URI_RE,
    (full: string, prefix: string, secret: string, atSign: string) =>
      isAlreadyMaskedOrBenign(secret) ? full : `${prefix}[REDACTED]${atSign}`,
  );

  out = out.replace(BEARER_TOKEN_RE, (full: string, prefix: string, token: string) =>
    isAlreadyMaskedOrBenign(token) ? full : `${prefix}[REDACTED]`,
  );

  const scrubAssignment = (
    full: string,
    prefix: string,
    secret: string,
    suffix: string,
  ): string => (isAlreadyMaskedOrBenign(secret) ? full : `${prefix}[REDACTED]${suffix}`);

  out = out.replace(SECRET_ESCAPED_DOUBLE_QUOTED_RE, scrubAssignment);
  out = out.replace(SECRET_ESCAPED_SINGLE_QUOTED_RE, scrubAssignment);
  out = out.replace(SECRET_DOUBLE_QUOTED_RE, scrubAssignment);
  out = out.replace(SECRET_SINGLE_QUOTED_RE, scrubAssignment);
  out = out.replace(SECRET_UNQUOTED_RE, scrubAssignment);

  return out;
}

/**
 * Scrubs, normalizes whitespace, and truncates an optional masked excerpt for single-line display.
 */
export function formatMaskedExcerpt(
  excerpt: string | undefined,
  maxLen = 120,
): string | undefined {
  if (typeof excerpt !== 'string') return undefined;
  const trimmed = excerpt.trim();
  if (trimmed.length === 0) return undefined;
  const scrubbed = scrubRawSecrets(trimmed).replace(/\r?\n/g, ' ');
  if (scrubbed.length <= maxLen) return scrubbed;
  return `${scrubbed.slice(0, Math.max(1, maxLen - 1))}…`;
}

/**
 * Normalizes a file path to a safe repo-relative POSIX path without drive letters,
 * control characters, unpaired UTF-16 surrogates, leading slashes, or "." / ".." traversal segments.
 */
export function normalizeRepoPath(file: string, fallback = 'input'): string {
  const cleaned = coerceString(file)
    .replace(PATH_CONTROL_RE, '')
    .replace(SURROGATE_PAIR_OR_LONE_RE, (match) => (match.length === 2 ? match : ''))
    .replace(/\\/g, '/')
    .trim()
    .replace(/^\/+/, '')
    .replace(/^[A-Za-z]:/, '');
  const segments = cleaned
    .split('/')
    .map((seg) => seg.trim())
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
  return segments.length > 0 ? segments.join('/') : fallback;
}

/**
 * Encodes a normalized repo path as a valid RFC 3986 relative SARIF artifact URI.
 */
export function toSarifArtifactUri(file: string): string {
  const normalized = normalizeRepoPath(file, 'input');
  return normalized
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}

/**
 * Clamps a numeric line/column value to a 1-indexed positive integer.
 */
export function clampPositiveInt(value: number | undefined, fallback = 1): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(1, Math.floor(value));
}

/**
 * Deterministic, zero-ICU cent-exact USD currency formatter.
 */
export function formatUsd(amount: number): string {
  if (typeof amount !== 'number' || !Number.isFinite(amount)) {
    return '$0.00';
  }
  const absCents = Math.round(Math.abs(amount) * 100);
  if (absCents === 0) {
    return '$0.00';
  }
  const sign = amount < 0 ? '-' : '';
  const dollars = Math.floor(absCents / 100);
  const cents = absCents % 100;
  const dollarStr = String(dollars).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const centStr = cents < 10 ? `0${cents}` : String(cents);
  return `${sign}$${dollarStr}.${centStr}`;
}
