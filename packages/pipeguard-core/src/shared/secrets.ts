import { scrubRawSecrets } from '@suite/reporters';

export interface ProviderSecretMatch {
  provider: string;
  index: number;
  length: number;
}

export interface SecretDetectionMatch {
  kind: 'provider' | 'credentialed-uri' | 'sensitive-key';
  provider?: string;
  reason: string;
}

export interface CredentialedUriMatch {
  index: number;
  end: number;
  passwordStart: number;
  passwordEnd: number;
  password: string;
  isSafe: boolean;
}

interface ProviderPattern {
  provider: string;
  hint: string;
  regex: RegExp;
}

// All patterns are linear-time / ReDoS-safe without nested quantifiers.
// Each `hint` is an exact case-sensitive literal substring present in every match of `regex`.
const PROVIDER_PATTERNS: readonly ProviderPattern[] = [
  {
    provider: 'PEM Private Key',
    hint: '-----BEGIN ',
    regex: /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----/,
  },
  {
    provider: 'AWS Access Key',
    hint: 'A',
    regex: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/,
  },
  {
    provider: 'GitHub Token',
    hint: 'gh',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b/,
  },
  {
    provider: 'GitHub Fine-Grained PAT',
    hint: 'github_pat_',
    regex: /\bgithub_pat_[A-Za-z0-9_]{20,255}\b/,
  },
  {
    provider: 'Stripe Key',
    hint: 'k_',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}\b/,
  },
  {
    provider: 'Stripe Webhook Secret',
    hint: 'whsec_',
    regex: /\bwhsec_[A-Za-z0-9]{20,128}\b/,
  },
  {
    provider: 'OpenAI / Anthropic API Key',
    hint: 'sk-',
    regex: /\bsk-(?:ant-(?:api03-)?|proj-|svcacct-)?[A-Za-z0-9_-]{20,200}\b/,
  },
  {
    provider: 'Google API Key',
    hint: 'AIza',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/,
  },
  {
    provider: 'Slack Token',
    hint: 'xox',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,128}\b/,
  },
  {
    provider: 'SendGrid API Key',
    hint: 'SG.',
    regex: /\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,128}\b/,
  },
  {
    provider: 'npm Access Token',
    hint: 'npm_',
    regex: /\bnpm_[A-Za-z0-9]{30,100}\b/,
  },
  {
    provider: 'PyPI API Token',
    hint: 'pypi-',
    regex: /\bpypi-[A-Za-z0-9_-]{30,200}\b/,
  },
  {
    provider: 'HuggingFace Token',
    hint: 'hf_',
    regex: /\bhf_[A-Za-z0-9]{25,100}\b/,
  },
  {
    provider: 'JSON Web Token',
    hint: 'eyJ',
    regex: /\beyJ[A-Za-z0-9_-]{6,512}\.eyJ[A-Za-z0-9_-]{6,512}\.[A-Za-z0-9_-]{10,512}\b/,
  },
];

const URI_SCHEME_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?):\/\//gi;
const MAX_URI_USERNAME_LEN = 128;
const MAX_URI_PASSWORD_LEN = 512;
const MAX_URI_SPAN_BACK = MAX_URI_USERNAME_LEN + MAX_URI_PASSWORD_LEN + 16;

const SAFE_KEY_SUFFIX_RE =
  /_(?:FILE|PATH|DIR|FOLDER|HEADER|TTL|TIMEOUT|EXPIRY|EXPIRES|EXPIRES_IN|LENGTH|MIN_LENGTH|MAX_LENGTH|ALGO|ALGORITHM|ENABLED|ENABLE|DISABLE|DISABLED|REQUIRED|MODE|TYPE|NAME|PREFIX|SUFFIX|FORMAT|ENDPOINT|ISSUER|AUDIENCE|SCOPE|SCOPES|PROVIDER|STRATEGY|DRIVER|HOST|HOSTNAME|PORT|USER|USERNAME|EMAIL|REGION|VERSION|COUNT|RETRIES|INTERVAL|CHECK|POLICY|LEVEL|LOG|DEBUG|FLAG|BOOL|METHOD|SCHEME)$/;

const SENSITIVE_KEY_RE =
  /(?:^|_)(?:PASSWORD|PASSWD|SECRET|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|REFRESH_?TOKEN|BEARER_?TOKEN|CLIENT_?SECRET|SIGNING_?KEY|ENCRYPTION_?KEY|MASTER_?KEY|SESSION_?SECRET|JWT_?SECRET|JWT_?KEY|TOKEN|CREDENTIAL|CREDENTIALS|AUTH_?KEY|WEBHOOK_?SECRET|APP_?KEY|LICENSE_?KEY)(?:$|_)|(?:PASSWORD|PASSWD|SECRET)$/;

const PREFIXED_SHORT_PASS_RE =
  /^(?:(?:DB|PG|POSTGRES|MYSQL|MARIADB|REDIS|MONGO|SMTP|MAIL|LDAP|FTP|SSH|API|APP|ADMIN|ROOT|AUTH|USER|PROXY|BASIC|REGISTRY|VAULT)_?(?:PASS|PWD)|(?:REDISCLI|REDIS)_?AUTH)$/;

const SIMPLE_ENV_VAR_RE = /^\$[A-Za-z_][A-Za-z0-9_]*$/;
const PURE_BRACED_ENV_VAR_RE = /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/;
const REQUIRED_BRACED_ENV_VAR_RE = /^\$\{[A-Za-z_][A-Za-z0-9_]*:?[?][^}\r\n]*\}$/;
const VAR_FALLBACK_BRACED_ENV_VAR_RE =
  /^\$\{[A-Za-z_][A-Za-z0-9_]*:?[-+=](?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})?\}$/;
const K8S_ENV_VAR_RE = /^\$\([A-Za-z_][A-Za-z0-9_]*\)$/;
const MOUNTED_SECRET_PATH_RE = /^\/(?:run|var\/run|etc)\/secrets\//;
const BOOLEAN_LITERAL_RE = /^(?:true|false|null|none|nil)$/i;
const ALREADY_MASKED_RE = /^(?:\[[A-Z0-9_:-]{2,32}\]|\*{3,}|<redacted>|<secret>)$/i;

function isUriPasswordDelimiterCode(cc: number): boolean {
  return (
    cc === 32 || // ' '
    cc === 9 || // '\t'
    cc === 10 || // '\n'
    cc === 13 || // '\r'
    cc === 12 || // '\f'
    cc === 11 || // '\v'
    cc === 47 || // '/'
    cc === 34 || // '"'
    cc === 96 || // '`'
    cc === 44 || // ','
    cc === 59 || // ';'
    cc === 60 || // '<'
    cc === 62 || // '>'
    cc === 41 || // ')'
    cc === 93 || // ']'
    cc === 125 // '}'
  );
}

function isClosingSingleQuoteAt(
  text: string,
  pos: number,
  effEnd: number,
  hasLeadingSqOnLine: boolean,
): boolean {
  const nextIdx = pos + 1;
  if (nextIdx >= effEnd) return true;
  const next = text.charCodeAt(nextIdx);
  if (isUriPasswordDelimiterCode(next)) return true;

  if (hasLeadingSqOnLine) {
    if (
      next === 61 || // '=' (`'=='`, `'='`, `'==='`)
      next === 43 || // '+' (`'+'`, `'+fn(...)`)
      next === 38 || // '&' (`'&&'`, `'&'`)
      next === 124 || // '|' (`'||'`, `'|'`)
      next === 58 || // ':' (`':'`, `'::'`)
      next === 63 || // '?' (`'?'`)
      next === 46 || // '.' (`'.method(...)`, `'.'`)
      next === 91 || // '[' (`'[...]'`)
      next === 40 || // '(' (`'(...)'`)
      next === 123 || // '{' (`'{...}'`)
      next === 35 || // '#' (`'#comment'`)
      next === 37 || // '%' (`'%'`, `'%('`)
      next === 126 // '~' (`'~='`)
    ) {
      return true;
    }
    if (next === 33 /* '!' */ && nextIdx + 1 < effEnd && text.charCodeAt(nextIdx + 1) === 61 /* '=' */) {
      return true; // `'!='`, `'!=='`
    }
    return false;
  }

  // No same-line opening `'` before `scheme://` (e.g. multiline single-quoted literal
  // opened on an earlier line, or outer `'...'` stripped by ENV/Compose list parsing):
  // stop only on unambiguous 2-char closing-quote expression boundaries so unquoted
  // passwords like `postgres://app:p'=123@db/app` are still caught.
  if (nextIdx + 1 < effEnd) {
    const next2 = text.charCodeAt(nextIdx + 1);
    if (
      (next === 61 && (next2 === 61 || next2 === 39)) || // `'==`, `'='`
      (next === 33 && next2 === 61) || // `'!=`
      (next === 38 && (next2 === 38 || next2 === 39)) || // `'&&`, `'&'`
      (next === 124 && (next2 === 124 || next2 === 39)) || // `'||`, `'|'`
      (next === 43 && next2 === 39) || // `'+'`
      (next === 58 && next2 === 39) || // `':'`
      (next === 63 && next2 === 39) || // `'?'`
      (next === 46 && next2 === 39) || // `'.'`
      (next === 37 && (next2 === 39 || next2 === 40)) || // `'%'`, `'%('`
      (next === 91 && next2 === 39) || // `'['`
      (next === 40 && next2 === 39) // `'('`
    ) {
      return true;
    }
  }

  return false;
}

function isAsciiAlphaOrUnderscore(cc: number): boolean {
  return (cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || cc === 95;
}

function isAsciiIdentChar(cc: number): boolean {
  return isAsciiAlphaOrUnderscore(cc) || (cc >= 48 && cc <= 57);
}

function isErrorOpBracedExpansion(text: string, openBraceIdx: number, limit: number): boolean {
  let k = openBraceIdx + 1;
  if (k >= limit) return false;
  if (!isAsciiAlphaOrUnderscore(text.charCodeAt(k))) return false;
  k += 1;
  while (k < limit && isAsciiIdentChar(text.charCodeAt(k))) {
    k += 1;
  }
  if (k >= limit) return false;
  const c1 = text.charCodeAt(k);
  if (c1 === 63) return true; // '?'
  return c1 === 58 && k + 1 < limit && text.charCodeAt(k + 1) === 63; // ':?'
}

function isSafeUriPasswordShallow(pwd: string): boolean {
  if (pwd.length === 0) return true;
  if (ALREADY_MASKED_RE.test(pwd)) return true;
  if (SIMPLE_ENV_VAR_RE.test(pwd)) return true;
  if (K8S_ENV_VAR_RE.test(pwd)) return true;
  if (
    PURE_BRACED_ENV_VAR_RE.test(pwd) ||
    REQUIRED_BRACED_ENV_VAR_RE.test(pwd) ||
    VAR_FALLBACK_BRACED_ENV_VAR_RE.test(pwd)
  ) {
    return true;
  }
  if (pwd.includes('{{')) {
    const { stripped, hadExpression } = stripTemplateExpressions(pwd);
    if (hadExpression && stripped.trim().length === 0) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true ONLY when a URI password component is a verified non-hardcoded
 * variable/template reference or already-masked token (NEVER allows literal
 * booleans like `true`/`false`, POSIX literal fallbacks like `${P:-Hardcoded}`,
 * or nested credentialed URIs embedded inside `${P:?http://u:pass@h}` / `${{ ... }}`).
 */
export function isSafeUriPassword(rawPassword: string): boolean {
  const pwd = rawPassword.trim();
  if (!isSafeUriPasswordShallow(pwd)) return false;
  if (pwd.includes('://') && pwd.includes('@')) {
    for (const uri of findCredentialedUris(pwd)) {
      if (!uri.isSafe) return false;
    }
  }
  return true;
}

// Compact integer frame tags for buildUriWindowSpanEnds (avoids per-frame heap object allocation).
const URI_FRAME_BRACE = 1;
const URI_FRAME_BRACE_ERROP = 2;
const URI_FRAME_CMDSUB = 3;
const URI_FRAME_PAREN = 4;
const URI_FRAME_DOUBLE = 5;

interface UriSpanCache {
  start: number;
  limit: number;
  effEnd: number;
  lastTarget: number;
  nextTargetAfter: number; // -2 = uncomputed, -1 = none
  isPure: boolean;
}

/**
 * Single-pass strictly O(W) (W <= 512) stack-based balanced-span pre-scanner for a URI
 * username (`targetCode = 58` `':'`) or password (`targetCode = 64` `'@'`) window `[winStart, limit)`.
 *
 * Writes `spanEnds[openIdx - winStart] = closeEnd` (exclusive index right after closing `}}`, `}`, or `)`)
 * for every balanced `${{ ... }}`, `${ ... }`, and `$( ... )` that closes strictly before the last
 * `targetCode` on the same line within `limit`.
 *
 * Returns the line-clamped window end `effEnd`, or `-1` if no `targetCode` exists on the same line
 * before `limit` (allowing immediate O(1) caller abort).
 */
function buildUriWindowSpanEnds(
  text: string,
  winStart: number,
  limit: number,
  targetCode: number,
  spanEnds: Int32Array,
  stackKind: number[],
  stackStart: number[],
  outMeta: UriSpanCache,
): number {
  if (limit <= winStart) {
    outMeta.start = -1;
    outMeta.isPure = false;
    return -1;
  }

  // 1. Single linear pre-pass (<= 512 chars): clamp at first \r/\n and locate the last `targetCode`
  //    plus the last `}`, `)`, and `}}` strictly preceding it, and detect whether any complex
  //    delimiters (`'`, `"`, `\`, `(`, `)`, `${{`) appear before `lastTarget`.
  let effEnd = winStart;
  let lastTarget = -1;
  let lastBraceBeforeTarget = -1;
  let lastParenBeforeTarget = -1;
  let lastDoubleBraceBeforeTarget = -1;
  let curLastBrace = -1;
  let curLastParen = -1;
  let curLastDoubleBrace = -1;
  let curHasComplex = false;
  let hasComplexBeforeTarget = false;

  for (let k = winStart; k < limit; k += 1) {
    const c = text.charCodeAt(k);
    if (c === 10 || c === 13) break;
    effEnd = k + 1;
    if (c === targetCode) {
      lastTarget = k;
      lastBraceBeforeTarget = curLastBrace;
      lastParenBeforeTarget = curLastParen;
      lastDoubleBraceBeforeTarget = curLastDoubleBrace;
      hasComplexBeforeTarget = curHasComplex;
    } else if (c === 125) {
      curLastBrace = k;
      if (k > winStart && text.charCodeAt(k - 1) === 125) {
        curLastDoubleBrace = k - 1;
      }
    } else if (c === 41) {
      curLastParen = k;
      curHasComplex = true;
    } else if (
      c === 39 ||
      c === 34 ||
      c === 92 ||
      c === 40 ||
      (c === 123 && k > winStart && text.charCodeAt(k - 1) === 123)
    ) {
      curHasComplex = true;
    }
  }

  if (lastTarget < 0) {
    outMeta.start = -1;
    outMeta.isPure = false;
    return -1;
  }

  const effLen = effEnd - winStart;
  spanEnds.fill(0, 0, effLen);

  const scanEnd = Math.max(lastBraceBeforeTarget + 1, lastParenBeforeTarget + 1);
  if (scanEnd <= winStart) {
    outMeta.start = winStart;
    outMeta.limit = limit;
    outMeta.effEnd = effEnd;
    outMeta.lastTarget = lastTarget;
    outMeta.nextTargetAfter = -2;
    outMeta.isPure = true;
    return effEnd;
  }

  // 1b. Ultra-fast pure `${...}` path (zero quotes, escapes, parens, or `${{` before `lastTarget`).
  if (!hasComplexBeforeTarget) {
    stackStart.length = 0;
    for (let j = winStart; j < scanEnd; j += 1) {
      const c = text.charCodeAt(j);
      if (c === 36 && j + 1 < lastBraceBeforeTarget && text.charCodeAt(j + 1) === 123) {
        stackStart.push(j);
        j += 1;
      } else if (c === 125 && stackStart.length > 0) {
        const openIdx = stackStart.pop();
        if (openIdx !== undefined) {
          spanEnds[openIdx - winStart] = j + 1;
        }
      }
    }
    stackStart.length = 0;
    outMeta.start = winStart;
    outMeta.limit = limit;
    outMeta.effEnd = effEnd;
    outMeta.lastTarget = lastTarget;
    outMeta.nextTargetAfter = -2;
    outMeta.isPure = true;
    return effEnd;
  }

  // 2. Single-pass stack scan over `[winStart, scanEnd)` (<= 512 chars).
  stackKind.length = 0;
  stackStart.length = 0;
  let braceDepth = 0;
  let parenDepth = 0;
  let pure = true;
  let sawCrossPop = false;
  let nextSq = -2; // -2 = uninitialized, -1 = none left in [winStart, scanEnd)
  let nextDq = -2; // -2 = uninitialized, -1 = none left in [winStart, scanEnd)
  let sqParity = 0; // (count of `'` in [winStart, j)) & 1
  let ghaFailEven = false;
  let ghaFailOdd = false;

  for (let j = winStart; j < scanEnd; ) {
    const c = text.charCodeAt(j);
    const topKind = stackKind.length > 0 ? (stackKind[stackKind.length - 1] ?? 0) : 0;
    const inDouble = topKind === URI_FRAME_DOUBLE;

    // Backslash escape inside `${...}` or `$(...)` (both inside and outside `"..."`).
    if (c === 92) {
      pure = false;
      if (topKind !== 0 && j + 1 < scanEnd) {
        if (text.charCodeAt(j + 1) === 39) sqParity ^= 1;
        j += 2;
        continue;
      }
      j += 1;
      continue;
    }

    // 2a. GitHub Actions `${{ ... }}` (valid both outside and inside `"..."`; parity-memoized <= 2 failed scans).
    if (
      c === 36 &&
      j + 2 < scanEnd &&
      text.charCodeAt(j + 1) === 123 &&
      text.charCodeAt(j + 2) === 123
    ) {
      pure = false;
      if (
        j + 3 <= lastDoubleBraceBeforeTarget &&
        !(sqParity === 0 ? ghaFailEven : ghaFailOdd)
      ) {
        let k = j + 3;
        let ghaInSingle = false;
        let closedEnd = -1;
        while (k < scanEnd) {
          const kc = text.charCodeAt(k);
          if (ghaInSingle) {
            if (kc === 39) {
              if (k + 1 < scanEnd && text.charCodeAt(k + 1) === 39) {
                k += 2;
                continue;
              }
              ghaInSingle = false;
            }
            k += 1;
            continue;
          }
          if (kc === 39) {
            ghaInSingle = true;
            k += 1;
            continue;
          }
          if (kc === 125 && k + 1 < scanEnd && text.charCodeAt(k + 1) === 125) {
            closedEnd = k + 2;
            break;
          }
          k += 1;
        }
        if (closedEnd >= 0) {
          spanEnds[j - winStart] = closedEnd;
          j = closedEnd;
          // Closed `${{ ... }}` spans an even number of `'`, so `sqParity` is unchanged.
          continue;
        }
        if (sqParity === 0) ghaFailEven = true;
        else ghaFailOdd = true;
      }
      j += 1;
      continue;
    }

    // 2b. Single quote inside `${...}` (non-error-op) or `$(...)`: only skip when legitimately paired
    //     before the closing delimiter without crossing an intervening `}@` / `)@` URI boundary.
    if (c === 39) {
      pure = false;
      if (!inDouble && topKind !== 0 && topKind !== URI_FRAME_BRACE_ERROP) {
        const isBraceTop = topKind === URI_FRAME_BRACE;
        const requiredLimit = isBraceTop ? lastBraceBeforeTarget : lastParenBeforeTarget;
        const closeDelimCode = isBraceTop ? 125 : 41;
        if (nextSq === -2 || (nextSq >= 0 && nextSq <= j)) {
          nextSq = -1;
          for (let k = j + 1; k < scanEnd; k += 1) {
            if (text.charCodeAt(k) === 39) {
              nextSq = k;
              break;
            }
          }
        }
        if (nextSq > j && nextSq < requiredLimit) {
          let sawDelimTarget = false;
          for (let k = j + 1; k < nextSq; k += 1) {
            if (
              text.charCodeAt(k) === closeDelimCode &&
              k + 1 < effEnd &&
              text.charCodeAt(k + 1) === targetCode
            ) {
              sawDelimTarget = true;
              break;
            }
          }
          const closesDirectly =
            nextSq + 2 < effEnd &&
            text.charCodeAt(nextSq + 1) === closeDelimCode &&
            text.charCodeAt(nextSq + 2) === targetCode;
          if (!sawDelimTarget || closesDirectly) {
            // Skips both opening and closing `'` (2 quotes), leaving `sqParity` unchanged.
            j = nextSq + 1;
            continue;
          }
        }
      }
      sqParity ^= 1;
      j += 1;
      continue;
    }

    // 2c. Double quote inside `${...}` or `$(...)`: track paired `"..."` on the stack so nested
    //     `$(...)` / `${...}` inside `"..."` still resolve cleanly while unpaired `"` stays literal.
    if (c === 34) {
      pure = false;
      if (topKind === 0) {
        j += 1;
        continue;
      }
      if (inDouble) {
        stackKind.pop();
        stackStart.pop();
        j += 1;
        continue;
      }
      const isBraceTop = topKind === URI_FRAME_BRACE || topKind === URI_FRAME_BRACE_ERROP;
      const requiredLimit = isBraceTop ? lastBraceBeforeTarget : lastParenBeforeTarget;
      const closeDelimCode = isBraceTop ? 125 : 41;
      if (nextDq === -2 || (nextDq >= 0 && nextDq <= j)) {
        nextDq = -1;
        for (let k = j + 1; k < scanEnd; k += 1) {
          const kc = text.charCodeAt(k);
          if (kc === 92 && k + 1 < scanEnd) {
            k += 1;
            continue;
          }
          if (kc === 34) {
            nextDq = k;
            break;
          }
        }
      }
      if (nextDq > j && nextDq < requiredLimit) {
        let sawDelimTarget = false;
        for (let k = j + 1; k < nextDq; k += 1) {
          if (
            text.charCodeAt(k) === closeDelimCode &&
            k + 1 < effEnd &&
            text.charCodeAt(k + 1) === targetCode
          ) {
            sawDelimTarget = true;
            break;
          }
        }
        const closesDirectly =
          nextDq + 2 < effEnd &&
          text.charCodeAt(nextDq + 1) === closeDelimCode &&
          text.charCodeAt(nextDq + 2) === targetCode;
        if (!sawDelimTarget || closesDirectly) {
          stackKind.push(URI_FRAME_DOUBLE);
          stackStart.push(j);
          j += 1;
          continue;
        }
      }
      j += 1;
      continue;
    }

    // 2d. Open `${` or `$(` (valid at top-level and inside nested `"..."`).
    if (c === 36 && j + 1 < scanEnd) {
      const next = text.charCodeAt(j + 1);
      if (next === 123 && j + 1 < lastBraceBeforeTarget) {
        stackKind.push(
          isErrorOpBracedExpansion(text, j + 1, scanEnd) ? URI_FRAME_BRACE_ERROP : URI_FRAME_BRACE,
        );
        stackStart.push(j);
        braceDepth += 1;
        j += 2;
        continue;
      }
      if (next === 40 && j + 1 < lastParenBeforeTarget) {
        stackKind.push(URI_FRAME_CMDSUB);
        stackStart.push(j);
        parenDepth += 1;
        j += 2;
        continue;
      }
    }

    // 2e. Bare `(` / `)` / `}` outside `"..."`.
    if (!inDouble) {
      if (c === 40) {
        pure = false;
        if (parenDepth > 0 && j < lastParenBeforeTarget) {
          stackKind.push(URI_FRAME_PAREN);
          stackStart.push(j);
          parenDepth += 1;
        }
        j += 1;
        continue;
      }
      if (c === 41 && parenDepth > 0) {
        while (stackKind.length > 0) {
          const pk = stackKind.pop();
          const ps = stackStart.pop();
          if (pk === undefined || ps === undefined) break;
          if (pk === URI_FRAME_PAREN) {
            parenDepth -= 1;
            break;
          }
          if (pk === URI_FRAME_CMDSUB) {
            parenDepth -= 1;
            spanEnds[ps - winStart] = j + 1;
            break;
          }
          if (pk === URI_FRAME_BRACE || pk === URI_FRAME_BRACE_ERROP) {
            braceDepth -= 1;
            sawCrossPop = true;
          }
        }
        j += 1;
        continue;
      }
      if (c === 125 && braceDepth > 0) {
        while (stackKind.length > 0) {
          const pk = stackKind.pop();
          const ps = stackStart.pop();
          if (pk === undefined || ps === undefined) break;
          if (pk === URI_FRAME_BRACE || pk === URI_FRAME_BRACE_ERROP) {
            braceDepth -= 1;
            spanEnds[ps - winStart] = j + 1;
            break;
          }
          if (pk === URI_FRAME_CMDSUB || pk === URI_FRAME_PAREN) {
            parenDepth -= 1;
            sawCrossPop = true;
          }
        }
        j += 1;
        continue;
      }
    }

    j += 1;
  }

  stackKind.length = 0;
  stackStart.length = 0;
  outMeta.start = winStart;
  outMeta.limit = limit;
  outMeta.effEnd = effEnd;
  outMeta.lastTarget = lastTarget;
  outMeta.nextTargetAfter = -2;
  outMeta.isPure = pure && !sawCrossPop;
  return effEnd;
}

/**
 * Strictly 1x linear O(N), ReDoS-proof scanner for credentialed URIs (`scheme://user:pass@host`)
 * supporting balanced `${...}` (including nested `${PGPASS:-${ALT}}`, `${PGPASS:?it's required}`,
 * unpaired apostrophes/quotes like `${PGPASS:-o'reilly99}`, and paired quoted `}`), `${{ ... }}`,
 * and quote-aware `$(...)` in BOTH username and password components, plus unclosed literal `${`/`$(`.
 */
export function findCredentialedUris(text: string): CredentialedUriMatch[] {
  if (!text.includes('://') || !text.includes('@')) return [];

  const results: CredentialedUriMatch[] = [];
  const schemeRe = new RegExp(URI_SCHEME_RE.source, 'gi');
  let nextColon = text.indexOf(':');
  let nextAt = text.indexOf('@');
  const firstSq = text.indexOf("'");
  let nextSq = firstSq;
  let lastSq = -1;
  let nextNl = firstSq >= 0 ? text.indexOf('\n') : -1;
  let nextCr = firstSq >= 0 ? text.indexOf('\r') : -1;
  let lastLineBreak = -1;
  let userSpanBuf: Int32Array | null = null;
  let passSpanBuf: Int32Array | null = null;
  const stackKind: number[] = [];
  const stackStart: number[] = [];
  const userCache: UriSpanCache = {
    start: -1,
    limit: 0,
    effEnd: 0,
    lastTarget: -1,
    nextTargetAfter: -2,
    isPure: false,
  };
  const passCache: UriSpanCache = {
    start: -1,
    limit: 0,
    effEnd: 0,
    lastTarget: -1,
    nextTargetAfter: -2,
    isPure: false,
  };
  let lastPasswordStart = -1;
  let needsSort = false;

  if (nextAt > MAX_URI_SPAN_BACK) {
    schemeRe.lastIndex = nextAt - MAX_URI_SPAN_BACK;
  }

  let match: RegExpExecArray | null;
  while ((match = schemeRe.exec(text)) !== null) {
    const userStart = match.index + match[0].length;
    const userLimit = Math.min(text.length, userStart + MAX_URI_USERNAME_LEN + 1);

    // O(1) monotonic pre-checks: a valid URI needs `:` within MAX_URI_USERNAME_LEN and `@` after it.
    if (nextColon >= 0 && nextColon < userStart) {
      nextColon = text.indexOf(':', userStart);
    }
    const nc = nextColon;
    if (nc < 0) break;
    if (nc >= userLimit) continue;
    if (nextAt >= 0 && nextAt < nc + 1) {
      nextAt = text.indexOf('@', nc + 1);
    }
    const na = nextAt;
    if (na < 0) break;
    if (na >= userStart + MAX_URI_USERNAME_LEN + 1 + MAX_URI_PASSWORD_LEN) {
      const jumpTo = na - MAX_URI_SPAN_BACK;
      if (jumpTo > schemeRe.lastIndex) {
        schemeRe.lastIndex = jumpTo;
      }
      continue;
    }

    if (firstSq >= 0) {
      while (nextSq >= 0 && nextSq < match.index) {
        lastSq = nextSq;
        nextSq = text.indexOf("'", nextSq + 1);
      }
      if (lastSq > lastLineBreak) {
        if (nextNl >= 0 && nextNl <= lastSq) {
          nextNl = text.indexOf('\n', lastSq + 1);
        }
        while (nextNl >= 0 && nextNl < match.index) {
          if (nextNl > lastLineBreak) lastLineBreak = nextNl;
          nextNl = text.indexOf('\n', nextNl + 1);
        }
        if (nextCr >= 0 && nextCr <= lastSq) {
          nextCr = text.indexOf('\r', lastSq + 1);
        }
        while (nextCr >= 0 && nextCr < match.index) {
          if (nextCr > lastLineBreak) lastLineBreak = nextCr;
          nextCr = text.indexOf('\r', nextCr + 1);
        }
      }
    }
    const hasLeadingSqOnLine = lastSq > lastLineBreak;

    // 1. Scan username `[userStart, userLimit)` up to `:` (allowing balanced `${{...}}`, `${...}`, `$(...)`).
    let u = userStart;
    let colonIdx = -1;
    let userSpanBase = -1;
    let userEffEnd = userLimit;
    let userHadSpan = false;

    while (u < userEffEnd) {
      const uc = text.charCodeAt(u);
      if (uc === 58) {
        // ':'
        colonIdx = u;
        break;
      }
      if (uc === 36 && u + 1 < userEffEnd) {
        const next = text.charCodeAt(u + 1);
        if (next === 123 || next === 40) {
          if (userSpanBase < 0) {
            if (
              userSpanBuf !== null &&
              userCache.isPure &&
              userCache.start >= 0 &&
              u >= userCache.start &&
              u <= userCache.lastTarget &&
              userCache.lastTarget < userLimit
            ) {
              let canReuse = userCache.effEnd < userCache.limit || userLimit <= userCache.effEnd;
              if (!canReuse) {
                if (userCache.nextTargetAfter === -2) {
                  userCache.nextTargetAfter = text.indexOf(':', userCache.effEnd);
                }
                canReuse = userCache.nextTargetAfter < 0 || userCache.nextTargetAfter >= userLimit;
              }
              if (canReuse) {
                userSpanBase = userCache.start;
                userEffEnd = Math.min(userCache.effEnd, userLimit);
              }
            }
            if (userSpanBase < 0) {
              userSpanBuf ??= new Int32Array(MAX_URI_USERNAME_LEN + 2);
              const eff = buildUriWindowSpanEnds(
                text,
                u,
                userLimit,
                58,
                userSpanBuf,
                stackKind,
                stackStart,
                userCache,
              );
              if (eff < 0) {
                colonIdx = -1;
                break;
              }
              userSpanBase = u;
              userEffEnd = eff;
            }
          }
          const spanEnd = userSpanBuf !== null ? (userSpanBuf[u - userSpanBase] ?? 0) : 0;
          if (spanEnd > u) {
            userHadSpan = true;
            u = spanEnd;
            continue;
          }
          u += 1;
          continue;
        }
      }
      if (uc === 39) {
        if (u + 1 < userEffEnd && text.charCodeAt(u + 1) === 39) {
          u += 2;
          continue;
        }
        if (isClosingSingleQuoteAt(text, u, userEffEnd, hasLeadingSqOnLine)) {
          break;
        }
      }
      if (uc === 64 || isUriPasswordDelimiterCode(uc)) {
        break;
      }
      u += 1;
    }

    if (colonIdx < 0) continue;

    const passStart = colonIdx + 1;
    const passLimit = Math.min(text.length, passStart + MAX_URI_PASSWORD_LEN);
    // When `colonIdx === nc`, `passStart === nc + 1`, so `na` is already exact for `passStart`.
    if (colonIdx === nc && na >= passLimit) continue;

    // 2. Scan password `[passStart, passLimit)` up to `@`.
    let i = passStart;
    let passEnd = -1;
    let passSpanBase = -1;
    let passEffEnd = passLimit;

    while (i < passEffEnd) {
      const chCode = text.charCodeAt(i);
      if (chCode === 64) {
        // '@'
        passEnd = i;
        break;
      }
      if (chCode === 36 && i + 1 < passEffEnd) {
        const next = text.charCodeAt(i + 1);
        if (next === 123 || next === 40) {
          if (passSpanBase < 0) {
            if (
              passSpanBuf !== null &&
              passCache.isPure &&
              passCache.start >= 0 &&
              i >= passCache.start &&
              i <= passCache.lastTarget &&
              passCache.lastTarget < passLimit
            ) {
              let canReuse = passCache.effEnd < passCache.limit || passLimit <= passCache.effEnd;
              if (!canReuse) {
                if (passCache.nextTargetAfter === -2) {
                  passCache.nextTargetAfter = text.indexOf('@', passCache.effEnd);
                }
                canReuse = passCache.nextTargetAfter < 0 || passCache.nextTargetAfter >= passLimit;
              }
              if (canReuse) {
                passSpanBase = passCache.start;
                passEffEnd = Math.min(passCache.effEnd, passLimit);
              }
            }
            if (passSpanBase < 0) {
              passSpanBuf ??= new Int32Array(MAX_URI_PASSWORD_LEN + 1);
              const eff = buildUriWindowSpanEnds(
                text,
                i,
                passLimit,
                64,
                passSpanBuf,
                stackKind,
                stackStart,
                passCache,
              );
              if (eff < 0) {
                passEnd = -1;
                break;
              }
              passSpanBase = i;
              passEffEnd = eff;
            }
          }
          const spanEnd = passSpanBuf !== null ? (passSpanBuf[i - passSpanBase] ?? 0) : 0;
          if (spanEnd > i) {
            i = spanEnd;
            continue;
          }
          i += 1;
          continue;
        }
      }
      if (chCode === 39) {
        if (i + 1 < passEffEnd && text.charCodeAt(i + 1) === 39) {
          i += 2;
          continue;
        }
        if (isClosingSingleQuoteAt(text, i, passEffEnd, hasLeadingSqOnLine)) {
          break;
        }
      }
      if (isUriPasswordDelimiterCode(chCode)) {
        break;
      }
      i += 1;
    }

    if (passEnd <= passStart) continue;

    const password = text.slice(passStart, passEnd);
    const isSafe = isSafeUriPasswordShallow(password.trim());
    if (passStart < lastPasswordStart) {
      needsSort = true;
    } else {
      lastPasswordStart = passStart;
    }
    results.push({
      index: match.index,
      end: passEnd + 1,
      passwordStart: passStart,
      passwordEnd: passEnd,
      password,
      isSafe,
    });

    // Only fast-forward `schemeRe.lastIndex` past the URI when neither a balanced username nor
    // a safe-classified password (e.g. `${PGPASS:?http://u:Secret@h}` or `${{ secrets.X || 'http://u:Secret@h' }}`)
    // wraps a nested `://` scheme that must still be inspected.
    const userHasScheme = userHadSpan && text.slice(userStart, colonIdx).includes('://');
    const safePassHasScheme = isSafe && password.includes('://');
    if (!userHasScheme && !safePassHasScheme) {
      schemeRe.lastIndex = passEnd + 1;
    }
  }

  if (needsSort) {
    results.sort((a, b) =>
      a.passwordStart !== b.passwordStart
        ? a.passwordStart - b.passwordStart
        : b.passwordEnd - a.passwordEnd,
    );
    const deduped: CredentialedUriMatch[] = [];
    let coveredUntil = -1;
    for (const m of results) {
      if (m.passwordStart < coveredUntil) continue;
      deduped.push(m);
      if (!m.isSafe && m.passwordEnd > coveredUntil) {
        coveredUntil = m.passwordEnd;
      }
    }
    return deduped;
  }

  return results;
}

/**
 * Replaces hardcoded (unsafe) credentialed URI passwords with `[REDACTED]` in a single O(N) pass
 * while preserving safe env/template references (`$PGPASS`, `${PGPASS}`, `${PGPASS:?must_set}`,
 * `${PGPASS:-$ALT}`, `${{ secrets.PASS }}`, `$(PGPASS)`) verbatim.
 */
export function scrubCredentialedUris(text: string): string {
  const matches = findCredentialedUris(text);
  if (matches.length === 0) return text;
  let out = '';
  let cursor = 0;
  let changed = false;
  for (const m of matches) {
    if (m.isSafe || m.passwordStart < cursor) continue;
    out += `${text.slice(cursor, m.passwordStart)}[REDACTED]`;
    cursor = m.passwordEnd;
    changed = true;
  }
  if (!changed) return text;
  return `${out}${text.slice(cursor)}`;
}

export function detectProviderSecretInText(text: string): ProviderSecretMatch | null {
  if (text.length === 0) return null;

  for (const { provider, hint, regex } of PROVIDER_PATTERNS) {
    if (!text.includes(hint)) continue;
    const match = regex.exec(text);
    if (match && match.index !== undefined) {
      return {
        provider,
        index: match.index,
        length: match[0].length,
      };
    }
  }

  for (const uri of findCredentialedUris(text)) {
    if (!uri.isSafe) {
      return {
        provider: 'Credentialed URI',
        index: uri.index,
        length: uri.end - uri.index,
      };
    }
  }

  return null;
}

export function isSensitiveEnvKey(key: string): boolean {
  const upper = key.trim().toUpperCase().replace(/-/g, '_');
  if (upper.length === 0) return false;
  if (upper === 'PWD') return false;
  if (upper.includes('PUBLIC_KEY') || upper.includes('PUB_KEY') || upper.includes('PUBKEY')) {
    return false;
  }
  if (SAFE_KEY_SUFFIX_RE.test(upper)) {
    return false;
  }
  return SENSITIVE_KEY_RE.test(upper) || PREFIXED_SHORT_PASS_RE.test(upper);
}

/**
 * Linear O(N) non-greedy stripper for `${{ ... }}` (single-quote aware) and `{{ ... }}`
 * template expressions. Never spans across `}}`, so literal secrets sandwiched between
 * two template expressions (e.g. `${{ env.PREFIX }}MyRealSecret99${{ env.SUFFIX }}`)
 * remain intact in `stripped` and are never mistaken for safe references.
 */
export function stripTemplateExpressions(value: string): { stripped: string; hadExpression: boolean } {
  if (!value.includes('{{')) {
    return { stripped: value, hadExpression: false };
  }

  let out = '';
  let hadExpression = false;
  let i = 0;

  while (i < value.length) {
    // 1. GitHub Actions `${{ ... }}` (single-quote aware, matching GHA syntax)
    if (value.startsWith('${{', i)) {
      let j = i + 3;
      let inSingle = false;
      let end = -1;

      while (j < value.length) {
        const c = value[j];
        if (inSingle) {
          if (c === "'") {
            if (value[j + 1] === "'") {
              j += 2;
              continue;
            }
            inSingle = false;
          }
          j += 1;
          continue;
        }
        if (c === "'") {
          inSingle = true;
          j += 1;
          continue;
        }
        if (c === '}' && value[j + 1] === '}') {
          end = j;
          break;
        }
        j += 1;
      }

      if (end < 0) {
        out += value.slice(i);
        break;
      }

      if (value.slice(i + 3, end).trim().length > 0) {
        hadExpression = true;
        i = end + 2;
        continue;
      }
      out += value.slice(i, end + 2);
      i = end + 2;
      continue;
    }

    // 2. Generic / Helm / Jinja `{{ ... }}` (nearest `}}`, never spanning across `}}`)
    if (value.startsWith('{{', i)) {
      const end = value.indexOf('}}', i + 2);
      if (end < 0) {
        out += value.slice(i);
        break;
      }
      if (value.slice(i + 2, end).trim().length > 0) {
        hadExpression = true;
        i = end + 2;
        continue;
      }
      out += value.slice(i, end + 2);
      i = end + 2;
      continue;
    }

    out += value[i] ?? '';
    i += 1;
  }

  return { stripped: out, hadExpression };
}

export function isSafeNonHardcodedValue(rawValue: string): boolean {
  const value = rawValue.trim();
  if (value.length === 0) return true;
  if (BOOLEAN_LITERAL_RE.test(value)) return true;
  if (ALREADY_MASKED_RE.test(value)) return true;
  if (MOUNTED_SECRET_PATH_RE.test(value)) return true;

  // Allow optional auth scheme prefix strictly BEFORE a safe env/template reference
  // (e.g. `Bearer ${{ secrets.TOKEN }}`, `Bearer $TOKEN`), while rejecting literal words
  // sandwiched between two template expressions (e.g. `${{ a }}Bearer${{ b }}`).
  const authPrefixMatch = /^(?:bearer|token|basic|bot)[ \t]+/i.exec(value);
  const candidate = authPrefixMatch ? value.slice(authPrefixMatch[0].length).trim() : value;
  if (candidate.length === 0) return false;

  if (SIMPLE_ENV_VAR_RE.test(candidate)) return true;
  if (K8S_ENV_VAR_RE.test(candidate)) return true;
  if (
    PURE_BRACED_ENV_VAR_RE.test(candidate) ||
    REQUIRED_BRACED_ENV_VAR_RE.test(candidate) ||
    VAR_FALLBACK_BRACED_ENV_VAR_RE.test(candidate)
  ) {
    return true;
  }

  const { stripped, hadExpression } = stripTemplateExpressions(candidate);
  if (hadExpression && stripped.trim().length === 0) {
    return true;
  }
  return false;
}

export function detectHardcodedSecret(
  key: string,
  rawValue: string,
  options?: { minSensitiveValueLength?: number; skipPathLikeValues?: boolean },
): SecretDetectionMatch | null {
  const value = rawValue.trim();
  if (value.length === 0) return null;

  // 1. Real provider tokens & credentialed URIs ALWAYS fire regardless of key name or wrappers.
  const providerMatch = detectProviderSecretInText(value);
  if (providerMatch !== null) {
    return {
      kind: providerMatch.provider === 'Credentialed URI' ? 'credentialed-uri' : 'provider',
      provider: providerMatch.provider,
      reason: `Hardcoded ${providerMatch.provider} detected in "${key}".`,
    };
  }

  // 2. Key-name heuristic with strict safe-value exclusions.
  if (!isSensitiveEnvKey(key)) return null;
  if (isSafeNonHardcodedValue(value)) return null;

  const minLen = options?.minSensitiveValueLength ?? 1;
  if (value.length < minLen) return null;

  if (options?.skipPathLikeValues && /^(?:\/|\.\.?\/)[A-Za-z0-9._/-]+$/.test(value)) {
    return null;
  }

  return {
    kind: 'sensitive-key',
    reason: `Hardcoded literal secret assigned to sensitive key "${key}".`,
  };
}

/**
 * Leak-free excerpt builder: unconditionally replaces values with [REDACTED]
 * before also passing through @suite/reporters scrubRawSecrets() as defense-in-depth.
 */
export function buildMaskedSecretExcerpt(contextPrefix: string, keyName: string): string {
  const cleanKey = keyName.trim().slice(0, 120);
  return scrubRawSecrets(`${contextPrefix} ${cleanKey}=[REDACTED]`);
}
