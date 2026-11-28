import { scrubRawSecrets, type AuditFinding, type Severity } from '@suite/reporters';
import { clampLocation } from '../parsers/yaml-ast.js';
import {
  detectProviderSecretInText,
  findCredentialedUris,
  isSensitiveEnvKey,
  stripTemplateExpressions,
} from '../shared/secrets.js';
import type { PipeGuardCategory, SourceLocation } from '../types.js';

export interface CreateFindingInput {
  id: string;
  severity: Severity;
  category: PipeGuardCategory;
  title: string;
  message: string;
  file: string;
  location: SourceLocation;
  standards: readonly string[];
  remediation: string;
  fixable: boolean;
  maskedExcerpt?: string;
}

type QuoteContext = '"' | "'" | "$'" | null;
type PieceKind = 'unquoted' | 'single' | 'double' | 'ansic' | 'gha' | 'cmdsub' | 'brace' | 'backtick';

interface EmbeddedSubSpan {
  kind: 'cmdsub' | 'backtick' | 'brace';
  rawStart: number;
  rawEnd: number;
  innerStart: number;
  innerEnd: number;
}

interface ShellPiece {
  kind: PieceKind;
  rawStart: number;
  rawEnd: number;
  raw: string;
  decoded: string;
  unclosed: boolean;
  hadEscape: boolean;
  prefixDollar?: boolean;
  embeddedSubs?: EmbeddedSubSpan[];
}

interface ShellWord {
  rawStart: number;
  rawEnd: number;
  pieces: ShellPiece[];
  decoded: string;
  unclosed: boolean;
}

interface ScriptRunnerTarget {
  wordIdx: number;
  prefixLen: number;
  isEnvSplit?: boolean;
}

interface PendingFlagTarget {
  wordIdx: number;
  kind: 'password' | 'user' | 'long-secret';
}

interface SegmentContext {
  cmdIdx: number;
  cmdHead: string;
  subCmd: string;
  isDockerLike: boolean;
  sawContainerExec: boolean;
  isContainerEnvCtx: boolean;
  isRedisCli: boolean;
  isPasswordPContext: boolean;
  isHeuristicPasswordP: boolean;
  envSplitString: ScriptRunnerTarget | null;
  extraScriptTargets: ScriptRunnerTarget[];
  fromVirtualExpansion: boolean;
  pendingFlagTarget: PendingFlagTarget | null;
  pendingEnvAssignWordIdx: number;
  evalOperandsStart: number;
  evalPrefixText: string;
}

interface TextEdit {
  start: number;
  end: number;
  replacement: string;
}

interface ScrubBudget {
  remainingChars: number;
}

interface LexCursor {
  pos: number;
  noMoreSingleQuote: boolean;
  noMoreUnescapedSingleQuote: boolean;
  noMoreUnescapedDoubleQuote: boolean;
  nextCtrlOpCache: number;
  segHasEqOrColon: boolean;
  segHasDash: boolean;
  segHasSubOrQuote: boolean;
}

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const MAX_SCAN_DEPTH = 10;
const EMPTY_NUM_MAP: ReadonlyMap<number, number> = new Map<number, number>();

const UNQUOTED_STOP_ASCII = (() => {
  const t = new Uint8Array(128);
  for (const ch of [' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '<', '>', '"', "'", '`', '$', '\\']) {
    t[ch.charCodeAt(0)] = 1;
  }
  return t;
})();

const SEGMENT_SYNTAX_WORDS = new Set([
  'run', 'exec', 'command', 'if', 'then', 'do', 'else', 'elif', 'while', 'until', '!', '{', '}',
]);
const SHELL_INTERPRETERS = new Set(['sh', 'bash', 'ash', 'dash', 'zsh', 'ksh', 'mksh']);
const HTTP_CLIENT_COMMANDS = new Set(['curl', 'wget', 'http', 'httpie', 'xh']);
const CREDENTIALED_P_COMMANDS = new Set(['mysql', 'mariadb', 'sqlcmd', 'sshpass']);
const EXTRA_SENSITIVE_CLI_LONG_FLAGS = new Set(['pass', 'oauth2_bearer', 'bearer', 'auth']);

const NON_PASSWORD_P_COMMANDS = new Set([
  'mkdir', 'cp', 'rm', 'ls', 'tar', 'git', 'chmod', 'chown', 'ln', 'grep', 'sed', 'awk',
  'python', 'python3', 'node', 'npm', 'pnpm', 'yarn', 'ssh', 'scp', 'nc', 'netcat', 'ping',
  'curl', 'wget', 'ps', 'kill', 'lsof', 'ss', 'netstat', 'xargs', 'find', 'echo', 'printf',
  'cat', 'psql', 'redis-cli',
]);

const CURL_BOOLEAN_SHORT_FLAGS = new Set(
  'fsSLkviIOgnN012346#qGJaBjlMpRVZ'.split(''),
);

const DOCKER_GLOBAL_ARG_SHORT_FLAGS = new Set(['-H', '-c', '-l', '-n', '-a', '-r']);
const DOCKER_GLOBAL_ARG_LONG_FLAGS = new Set([
  '--host', '--context', '--config', '--log-level', '--tlscacert', '--tlscert', '--tlskey',
  '--namespace', '--address', '--data-root', '--cgroup-manager', '--storage-driver',
  '--storage-opt', '--connection', '--identity', '--url', '--root', '--runroot', '--tmpdir',
  '--runtime', '--snapshotter',
]);
const DOCKER_EXEC_LONG_FLAGS = new Set([
  '--env', '--env-file', '--user', '--workdir', '--detach-keys',
]);
const DOCKER_EXEC_SHORT_CHARS = new Set(['e', 'u', 'w']);

const KUBECTL_VALUE_LONG_FLAGS = new Set([
  '--namespace', '--context', '--kubeconfig', '--cluster', '--user', '--container',
  '--server', '--token', '--certificate-authority', '--client-certificate', '--client-key',
  '--as', '--as-group', '--as-uid', '--request-timeout', '--pod-running-timeout', '--filename',
]);
const KUBECTL_VALUE_SHORT_CHARS = new Set(['n', 'c', 'f']);

const SU_VALUE_LONG_FLAGS = new Set([
  '--shell', '--group', '--supp-group', '--whitelist-environment',
]);
const SU_VALUE_SHORT_CHARS = new Set(['s', 'g', 'G', 'w']);

interface WrapperSpec {
  longFlags: ReadonlySet<string>;
  shortChars: ReadonlySet<string>;
  allowsEnvAssign?: boolean;
  skipPositional?: boolean;
}

const WRAPPER_SPECS: Readonly<Record<string, WrapperSpec>> = {
  sudo: {
    longFlags: new Set([
      '--user', '--group', '--close-from', '--chdir', '--host', '--prompt',
      '--role', '--type', '--command-timeout', '--other-user',
    ]),
    shortChars: new Set(['u', 'g', 'C', 'D', 'h', 'p', 'r', 't', 'T', 'U']),
    allowsEnvAssign: true,
  },
  env: {
    longFlags: new Set(['--unset', '--chdir']),
    shortChars: new Set(['u', 'C']),
    allowsEnvAssign: true,
  },
  time: { longFlags: new Set(['--format', '--output']), shortChars: new Set(['f', 'o']) },
  timeout: {
    longFlags: new Set(['--signal', '--kill-after']),
    shortChars: new Set(['s', 'k']),
    skipPositional: true,
  },
  nice: { longFlags: new Set(['--adjustment']), shortChars: new Set(['n']) },
  ionice: { longFlags: new Set(['--class', '--classdata']), shortChars: new Set(['c', 'n', 'p', 'P', 'u']) },
  nohup: { longFlags: new Set(), shortChars: new Set() },
  busybox: { longFlags: new Set(), shortChars: new Set() },
  gosu: { longFlags: new Set(), shortChars: new Set(), skipPositional: true },
  'su-exec': { longFlags: new Set(), shortChars: new Set(), skipPositional: true },
  chroot: { longFlags: new Set(['--userspec', '--groups']), shortChars: new Set(), skipPositional: true },
};

const ENV_ASSIGN_PREFIX_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;
const IDENT_KEY_RE = /^[A-Za-z_][A-Za-z0-9_-]{1,63}$/;
const FLAG_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const HEADER_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{1,63}$/;
const UNQUOTED_TIGHT_HEADER_NAME_RE =
  /^(?:X-[A-Za-z0-9_-]+|Api-?Key|Auth-?Token|Access-?Token|Secret-?Key|Client-?Secret|Session-?Token|Private-?Token)$/i;
const AUTH_SCHEME_PREFIX_RE = /^(?:Bearer|Basic|Token|Digest|Bot|ApiKey|OAuth|AWS4-HMAC-SHA256)[ \t]+/i;
const AUTH_SCHEME_WORD_RE = /^(?:Bearer|Basic|Token|Digest|Bot|ApiKey|OAuth|AWS4-HMAC-SHA256)$/i;
const KNOWN_URI_SCHEME_RE =
  /^(?:https?|ftps?|ssh|git|tcp|udp|unix|file|wss?|postgres(?:ql)?|mysql|mariadb|rediss?|mongodb(?:\+srv)?|amqps?)$/i;
const PORT_MAPPING_RE =
  /^(?:\d{1,5}(?:-\d{1,5})?:\d{1,5}(?:-\d{1,5})?(?:\/(?:tcp|udp|sctp))?|\d{1,5}(?:-\d{1,5})?\/(?:tcp|udp|sctp)|\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}(?:-\d{1,5})?:\d{1,5}(?:-\d{1,5})?(?:\/(?:tcp|udp|sctp))?|\[[^\]]*\]:\d{1,5}(?:-\d{1,5})?:\d{1,5}(?:-\d{1,5})?(?:\/(?:tcp|udp|sctp))?)$/i;

const RAW_SIMPLE_ENV_VAR_RE = /^\$[A-Za-z_][A-Za-z0-9_]*$/;
const RAW_K8S_ENV_VAR_RE = /^\$\([A-Za-z_][A-Za-z0-9_]*\)$/;
const RAW_PURE_BRACED_VAR_RE = /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/;
const RAW_REQUIRED_BRACED_VAR_RE = /^\$\{[A-Za-z_][A-Za-z0-9_]*:?[?][^}\r\n]*\}$/;
const RAW_VAR_FALLBACK_BRACED_RE =
  /^\$\{[A-Za-z_][A-Za-z0-9_]*:?[-+=](?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})?\}$/;
const RAW_BOOLEAN_LITERAL_RE = /^(?:true|false|null|none|nil)$/i;
const RAW_ALREADY_MASKED_RE = /^(?:\[[A-Z0-9_:-]{2,32}\]|\*{3,}|<redacted>|<secret>)$/i;
const RAW_MOUNTED_SECRET_PATH_RE = /^\/(?:run|var\/run|etc)\/secrets\/[A-Za-z0-9._/-]+$/;

const CONTAINER_SHORT_ENV_FLAG_RE = /^-[itdPT]{0,7}e$/;

function isStandaloneContainerEnvFlag(tok: string, isContainerEnvCtx: boolean): boolean {
  if (tok === '--build-arg') return true;
  if (!isContainerEnvCtx) return false;
  return (
    tok === '--env' ||
    (tok.length >= 2 &&
      tok.length <= 9 &&
      tok.charCodeAt(0) === 45 &&
      tok.charCodeAt(tok.length - 1) === 101 &&
      CONTAINER_SHORT_ENV_FLAG_RE.test(tok))
  );
}

const QUOTED_FALLBACK_TRIGGER_RE =
  /(?:(?:^|[^A-Za-z0-9_-])[A-Za-z_][A-Za-z0-9_-]{0,63}[ \t]{0,16}[=:][ \t]{0,16}\S|["'][A-Za-z_][A-Za-z0-9_]{1,63}["'][ \t]{0,16}=|\$\{[A-Za-z0-9_@*#?$!-]{1,64}\+|(?:^|[\s;|&('"\\])-(?:[fsSLkviIOgnN012346#qGJaBjlMpRVZ]{0,12}(?:[uU]|H[ \t]{0,4}[A-Za-z][A-Za-z0-9_-]{1,63}:)|[itdPT]{0,6}e=?[A-Za-z_][A-Za-z0-9_-]{1,63}=|[BsNrvfiqtHXEG]{1,12}["'\\]?p|p|P|a|-user|-proxy-user|-[A-Za-z0-9_-]{0,63}(?:pass|pwd|secret|token|key|auth|bearer|cred)))/i;

// ---------------------------------------------------------------------------
// 1. Strict Raw-Syntax Safe-Reference Classification
// ---------------------------------------------------------------------------

function isPureSafeTemplateExpr(raw: string): boolean {
  if (!raw.includes('{{')) return false;
  const { stripped, hadExpression } = stripTemplateExpressions(raw);
  return hadExpression && stripped.trim().length === 0 && detectProviderSecretInText(raw) === null;
}

function isPureSafeShellVarExpansion(raw: string): boolean {
  if (
    RAW_SIMPLE_ENV_VAR_RE.test(raw) ||
    RAW_K8S_ENV_VAR_RE.test(raw) ||
    RAW_PURE_BRACED_VAR_RE.test(raw) ||
    RAW_VAR_FALLBACK_BRACED_RE.test(raw)
  ) {
    return true;
  }
  return RAW_REQUIRED_BRACED_VAR_RE.test(raw) && detectProviderSecretInText(raw) === null;
}

function isSafeRawInnerValue(rawInner: string, quoteContext: QuoteContext, allowAuthPrefix: boolean): boolean {
  const trimmed = rawInner.trim();
  if (trimmed.length === 0) return true;
  if (RAW_ALREADY_MASKED_RE.test(trimmed) || RAW_BOOLEAN_LITERAL_RE.test(trimmed)) return true;
  if (
    RAW_MOUNTED_SECRET_PATH_RE.test(trimmed) &&
    (trimmed.length < 16 || detectProviderSecretInText(trimmed) === null)
  ) {
    return true;
  }
  let candidate = trimmed;
  if (allowAuthPrefix) {
    const authMatch = AUTH_SCHEME_PREFIX_RE.exec(trimmed);
    if (authMatch) {
      candidate = trimmed.slice(authMatch[0].length).trim();
      if (candidate.length === 0) return false;
      if (RAW_ALREADY_MASKED_RE.test(candidate)) return true;
    }
  }
  const ok =
    quoteContext === "'" || quoteContext === "$'"
      ? isPureSafeTemplateExpr(candidate)
      : isPureSafeShellVarExpansion(candidate) || isPureSafeTemplateExpr(candidate);
  return ok && (trimmed.length < 12 || detectProviderSecretInText(trimmed) === null);
}

function hasUnescapedCharInSlice(str: string, target: string): boolean {
  for (let i = 0; i < str.length; i += 1) {
    if (str[i] === '\\') { i += 1; continue; }
    if (str[i] === target) return true;
  }
  return false;
}

function countTrailingBackslashes(str: string): number {
  let n = 0;
  for (let i = str.length - 1; i >= 0 && str[i] === '\\'; i -= 1) n += 1;
  return n;
}

/**
 * Evaluates strictly raw, uncollapsed shell value syntax to determine whether
 * a token is a genuine non-hardcoded variable/template reference.
 */
export function isRawShellSafeVariableRef(
  raw: string,
  enclosingQuote: QuoteContext = null,
  allowAuthPrefix = true,
): boolean {
  if (raw.length === 0) return false;
  if (raw.startsWith("$'") && raw.endsWith("'") && raw.length >= 3) {
    const inner = raw.slice(2, -1);
    return countTrailingBackslashes(inner) % 2 === 0 && !hasUnescapedCharInSlice(inner, "'") && isSafeRawInnerValue(inner, "$'", allowAuthPrefix);
  }
  if (raw.startsWith('$"') && raw.endsWith('"') && raw.length >= 3) return false;
  if (raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2) {
    const inner = raw.slice(1, -1);
    return countTrailingBackslashes(inner) % 2 === 0 && !hasUnescapedCharInSlice(inner, '"') && isSafeRawInnerValue(inner, '"', allowAuthPrefix);
  }
  if (raw.startsWith("'") && raw.endsWith("'") && raw.length >= 2) {
    const inner = raw.slice(1, -1);
    return !stripTemplateExpressions(inner).stripped.includes("'") && isSafeRawInnerValue(inner, "'", allowAuthPrefix);
  }
  return isSafeRawInnerValue(raw, enclosingQuote, allowAuthPrefix);
}

function isPiecesSafeRef(pieces: readonly ShellPiece[], allowAuthPrefix: boolean): boolean {
  if (pieces.length === 0) return true;
  for (const p of pieces) if (p.unclosed) return false;
  if (pieces.length > 1) {
    return pieces.every((p) => p.kind === 'gha' && detectProviderSecretInText(p.raw) === null);
  }
  const p = pieces[0];
  if (!p) return true;
  switch (p.kind) {
    case 'gha': return detectProviderSecretInText(p.raw) === null;
    case 'brace': return isSafeRawInnerValue(p.raw, null, false);
    case 'cmdsub': return RAW_K8S_ENV_VAR_RE.test(p.raw);
    case 'backtick': return false;
    case 'ansic': return isSafeRawInnerValue(p.raw.slice(2, -1), "$'", allowAuthPrefix);
    case 'single': return isSafeRawInnerValue(p.raw.slice(1, -1), "'", allowAuthPrefix);
    case 'double': return !p.prefixDollar && isSafeRawInnerValue(p.raw.slice(1, -1), '"', allowAuthPrefix);
    case 'unquoted': return !p.hadEscape && isSafeRawInnerValue(p.raw, null, allowAuthPrefix);
  }
}

function formatRedactedPieces(pieces: readonly ShellPiece[]): string {
  if (pieces.length === 1) {
    const p = pieces[0];
    if (p?.kind === 'double' && !p.prefixDollar) return p.unclosed ? '"[REDACTED]' : '"[REDACTED]"';
    if (p?.kind === 'single') return p.unclosed ? "'[REDACTED]" : "'[REDACTED]'";
  }
  return '[REDACTED]';
}

// ---------------------------------------------------------------------------
// 2. Strictly O(N) Pre-Scanners (Zero Int32Array Allocations)
// ---------------------------------------------------------------------------

function buildGhaExprEndMap(text: string): ReadonlyMap<number, number> {
  if (!text.includes('${{') || !text.includes('}}')) return EMPTY_NUM_MAP;
  const map = new Map<number, number>();
  let cursor = 0;
  const len = text.length;
  while (cursor < len) {
    const start = text.indexOf('${{', cursor);
    if (start < 0) break;
    let i = start + 3;
    let inSingle = false;
    let end = -1;
    while (i < len) {
      const ch = text[i];
      if (inSingle) {
        if (ch === "'") {
          if (text[i + 1] === "'") { i += 2; continue; }
          inSingle = false;
        }
        i += 1;
        continue;
      }
      if (ch === "'") { inSingle = true; i += 1; continue; }
      if (ch === '}' && text[i + 1] === '}') { end = i + 2; break; }
      i += 1;
    }
    if (end < 0) break;
    map.set(start, end);
    cursor = end;
  }
  return map;
}

function isShellCommentStartAt(text: string, i: number, minIdx = 0): boolean {
  if (text.charCodeAt(i) !== 35 /* # */) return false;
  if (i <= minIdx) return true;
  const prev = text.charCodeAt(i - 1);
  return (
    prev === 32 ||
    prev === 9 ||
    prev === 10 ||
    prev === 13 ||
    prev === 59 ||
    prev === 38 ||
    prev === 124 ||
    prev === 40 ||
    prev === 41
  );
}

function isErrorOpAtOpenBrace(text: string, openBraceIdx: number, len: number): boolean {
  let k = openBraceIdx + 1;
  if (k >= len) return false;
  const c0 = text.charCodeAt(k);
  if ((c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122) || c0 === 95) {
    k += 1;
    while (k < len) {
      const c = text.charCodeAt(k);
      if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95) k += 1;
      else break;
    }
  } else if (c0 >= 48 && c0 <= 57) {
    k += 1;
    while (k < len) {
      const c = text.charCodeAt(k);
      if (c >= 48 && c <= 57) k += 1;
      else break;
    }
  } else if (c0 === 33 /* ! */) {
    // POSIX `$!` (`${!?:...}`) OR Bash indirect expansion (`${!REF:?...}`, `${!1:?...}`)
    k += 1;
    if (k < len) {
      const c1 = text.charCodeAt(k);
      if ((c1 >= 65 && c1 <= 90) || (c1 >= 97 && c1 <= 122) || c1 === 95) {
        k += 1;
        while (k < len) {
          const c = text.charCodeAt(k);
          if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95) k += 1;
          else break;
        }
      } else if (c1 >= 48 && c1 <= 57) {
        k += 1;
        while (k < len) {
          const c = text.charCodeAt(k);
          if (c >= 48 && c <= 57) k += 1;
          else break;
        }
      }
    }
  } else if (
    c0 === 64 ||
    c0 === 42 ||
    c0 === 35 ||
    c0 === 63 ||
    c0 === 45 ||
    c0 === 36
  ) {
    k += 1;
  } else {
    return false;
  }
  const ch = text[k];
  return ch === '?' || (ch === ':' && text[k + 1] === '?');
}

function hasNonGhaBracedVar(text: string): boolean {
  if (!text.includes('}')) return false;
  let pos = 0;
  while (pos < text.length) {
    const idx = text.indexOf('${', pos);
    if (idx < 0) return false;
    if (text.charCodeAt(idx + 2) !== 123 /* { */) return true;
    pos = idx + 3;
  }
  return false;
}

// Bit layout for `buildBracketEndMap()` Smi stack frames (zero per-frame object allocations):
// - bits 0..2: kind (0=CMDSUB, 1=PAREN, 2=BRACE, 3=DOUBLE, 4=CASE)
// - bit  3:    IN_DOUBLE_BIT (8: true for DOUBLE and inherited by BRACE inside double quotes)
// - bit  4:    ERR_OP_BIT (16, for BRACE) / CMDPOS_BIT (16, for CMDSUB & PAREN)
// - bit  5:    PAREN_NONWS_BIT (32, for PAREN: 0 until non-ws seen -> detects empty `()` in `f() { case ... }`)
// - bits 4..6: caseSubState for CASE (0..6, shifted by 4)
const BM_KIND_MASK = 7;
const BM_CMDSUB = 0;
const BM_PAREN = 1;
const BM_BRACE = 2;
const BM_DOUBLE = 3;
const BM_CASE = 4;

const BM_IN_DOUBLE_BIT = 8;
const BM_ERR_OP_BIT = 16;
const BM_CMDPOS_BIT = 16;
const BM_PAREN_NONWS_BIT = 32;

const BM_CASE_SHIFT = 4;
const BM_CASE_WORD = 0;
const BM_CASE_WORD_STARTED = 1;
const BM_CASE_IN = 2;
const BM_CASE_PAT_START = 3;
const BM_CASE_PAT = 4;
const BM_CASE_BODY = 5;
const BM_CASE_BODY_CMDPOS = 6;

function isBmWsOrEof(text: string, idx: number, len: number): boolean {
  if (idx >= len) return true;
  const ch = text.charCodeAt(idx);
  return ch === 32 || ch === 9 || ch === 13 || ch === 10;
}

function isBmCaseInEndDelim(text: string, idx: number, len: number): boolean {
  if (idx >= len) return true;
  const ch = text.charCodeAt(idx);
  return ch === 32 || ch === 9 || ch === 13 || ch === 10 || ch === 40 /* ( */;
}

function isBmEsacEndDelim(text: string, idx: number, len: number): boolean {
  if (idx >= len) return true;
  const ch = text.charCodeAt(idx);
  return (
    ch === 32 || ch === 9 || ch === 13 || ch === 10 ||
    ch === 59 /* ; */ || ch === 41 /* ) */ || ch === 38 /* & */ || ch === 124 /* | */
  );
}

function isBmWordBoundaryBefore(text: string, idx: number): boolean {
  if (idx <= 0) return true;
  const prev = text.charCodeAt(idx - 1);
  return prev === 32 || prev === 9 || prev === 13 || prev === 10;
}

function buildBracketEndMap(text: string, ghaEndMap: ReadonlyMap<number, number>): ReadonlyMap<number, number> {
  const canParen = text.includes('$(') && text.includes(')');
  const canBrace = hasNonGhaBracedVar(text);
  if (!canParen && !canBrace) return EMPTY_NUM_MAP;

  const len = text.length;
  const hasGha = ghaEndMap.size > 0;
  const hasCase = canParen && text.includes('case');
  const hasBacktick = text.includes('`');
  const map = new Map<number, number>();
  const frames: number[] = [];
  const frameStarts: number[] = [];
  let parenDepth = 0;
  let braceDepth = 0;

  let nextSqCache = -2;
  let nextUnescSqCache = -2;
  let nextUnescDqCache = -2;
  let nextUnescBtCache = -2;

  const findNextSq = (from: number): number => {
    if (nextSqCache === -1 || nextSqCache >= from) return nextSqCache;
    nextSqCache = text.indexOf("'", from);
    return nextSqCache;
  };
  const findNextUnescQuote = (from: number, targetCode: number): number => {
    const isSq = targetCode === 39;
    const cached = isSq ? nextUnescSqCache : nextUnescDqCache;
    if (cached === -1 || cached >= from) return cached;
    let found = -1;
    for (let k = from; k < len; k += 1) {
      const cc = text.charCodeAt(k);
      if (cc === 92) { k += 1; continue; }
      if (cc === targetCode) { found = k; break; }
    }
    if (isSq) nextUnescSqCache = found;
    else nextUnescDqCache = found;
    return found;
  };
  const findNextUnescBacktick = (from: number): number => {
    if (nextUnescBtCache === -1 || nextUnescBtCache >= from) return nextUnescBtCache;
    let found = -1;
    for (let k = from; k < len; k += 1) {
      const cc = text.charCodeAt(k);
      if (cc === 92) { k += 1; continue; }
      if (cc === 96) { found = k; break; }
    }
    nextUnescBtCache = found;
    return found;
  };

  const markTokenStarted = (): void => {
    if (!hasCase || frames.length === 0) return;
    const topIdx = frames.length - 1;
    const top = frames[topIdx] ?? 0;
    const kind = top & BM_KIND_MASK;
    if (kind === BM_CMDSUB) {
      frames[topIdx] = top & ~BM_CMDPOS_BIT;
    } else if (kind === BM_PAREN) {
      frames[topIdx] = (top & ~BM_CMDPOS_BIT) | BM_PAREN_NONWS_BIT;
    } else if (kind === BM_CASE) {
      const st = top >> BM_CASE_SHIFT;
      if (st === BM_CASE_WORD) frames[topIdx] = BM_CASE | (BM_CASE_WORD_STARTED << BM_CASE_SHIFT);
      else if (st === BM_CASE_PAT_START) frames[topIdx] = BM_CASE | (BM_CASE_PAT << BM_CASE_SHIFT);
      else if (st === BM_CASE_BODY_CMDPOS) frames[topIdx] = BM_CASE | (BM_CASE_BODY << BM_CASE_SHIFT);
    }
  };

  const onNewline = (): void => {
    if (!hasCase || frames.length === 0) return;
    const topIdx = frames.length - 1;
    const top = frames[topIdx] ?? 0;
    const kind = top & BM_KIND_MASK;
    if (kind === BM_CMDSUB || kind === BM_PAREN) {
      frames[topIdx] = top | BM_CMDPOS_BIT;
    } else if (kind === BM_CASE) {
      const st = top >> BM_CASE_SHIFT;
      if (st === BM_CASE_WORD_STARTED) frames[topIdx] = BM_CASE | (BM_CASE_IN << BM_CASE_SHIFT);
      else if (st === BM_CASE_BODY) frames[topIdx] = BM_CASE | (BM_CASE_BODY_CMDPOS << BM_CASE_SHIFT);
    }
  };

  const restoreCmdPosOnTop = (): void => {
    if (!hasCase || frames.length === 0) return;
    const topIdx = frames.length - 1;
    const top = frames[topIdx] ?? 0;
    const kind = top & BM_KIND_MASK;
    if (kind === BM_CMDSUB || kind === BM_PAREN) {
      frames[topIdx] = top | BM_CMDPOS_BIT;
    } else if (kind === BM_CASE && (top >> BM_CASE_SHIFT) === BM_CASE_BODY) {
      frames[topIdx] = BM_CASE | (BM_CASE_BODY_CMDPOS << BM_CASE_SHIFT);
    }
  };

  for (let i = 0; i < len; ) {
    const c = text.charCodeAt(i);
    const topIdx = frames.length - 1;
    const top = topIdx >= 0 ? (frames[topIdx] ?? 0) : -1;
    const topKind = top >= 0 ? (top & BM_KIND_MASK) : -1;
    const topIsDouble = topKind === BM_DOUBLE;
    const topIsBrace = topKind === BM_BRACE;
    const inDoubleContext = top >= 0 && (top & BM_IN_DOUBLE_BIT) !== 0;

    if (c === 36 && hasGha) {
      const gEnd = ghaEndMap.get(i);
      if (gEnd !== undefined) {
        if (hasCase && parenDepth > 0 && !topIsDouble && !topIsBrace) markTokenStarted();
        i = gEnd;
        continue;
      }
    }
    if (c === 92) {
      const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
      if (next === 10) {
        i += 2;
      } else if (next === 13 && i + 2 < len && text.charCodeAt(i + 2) === 10) {
        i += 3;
      } else {
        if (hasCase && parenDepth > 0 && !topIsDouble && !topIsBrace) markTokenStarted();
        i += 2;
      }
      continue;
    }

    if (c === 35 /* # */ && !inDoubleContext && !topIsBrace && isShellCommentStartAt(text, i, 0)) {
      const nl = text.indexOf('\n', i + 1);
      if (nl >= 0) {
        if (hasCase && parenDepth > 0) onNewline();
        i = nl + 1;
      } else {
        i = len;
      }
      continue;
    }

    if (!inDoubleContext && c === 36 && i + 1 < len && text.charCodeAt(i + 1) === 39) {
      if (hasCase && parenDepth > 0 && !topIsBrace) markTokenStarted();
      const closeIdx = findNextUnescQuote(i + 2, 39);
      i = closeIdx >= 0 ? closeIdx + 1 : i + 2;
      continue;
    }
    if (!inDoubleContext && c === 39 && !(topIsBrace && (top & BM_ERR_OP_BIT) !== 0)) {
      if (hasCase && parenDepth > 0 && !topIsBrace) markTokenStarted();
      const closeIdx = findNextSq(i + 1);
      i = closeIdx >= 0 ? closeIdx + 1 : i + 1;
      continue;
    }
    if (hasBacktick && c === 96) {
      if (hasCase && parenDepth > 0 && !topIsDouble && !topIsBrace) markTokenStarted();
      const closeBt = findNextUnescBacktick(i + 1);
      i = closeBt >= 0 ? closeBt + 1 : i + 1;
      continue;
    }
    if (c === 34) {
      if (topIsDouble) {
        frames.pop();
        frameStarts.pop();
      } else {
        if (hasCase && parenDepth > 0 && !topIsBrace) markTokenStarted();
        if (findNextUnescQuote(i + 1, 34) >= 0) {
          frames.push(BM_DOUBLE | BM_IN_DOUBLE_BIT);
          frameStarts.push(i);
        }
      }
      i += 1;
      continue;
    }
    if (c === 36 && i + 1 < len) {
      const next = text.charCodeAt(i + 1);
      if (next === 40 && canParen) {
        if (hasCase && parenDepth > 0 && !topIsDouble && !topIsBrace) markTokenStarted();
        frames.push(BM_CMDSUB | BM_CMDPOS_BIT);
        frameStarts.push(i);
        parenDepth += 1;
        i += 2;
        continue;
      }
      if (next === 123 && canBrace && text.charCodeAt(i + 2) !== 123) {
        if (hasCase && parenDepth > 0 && !topIsDouble && !topIsBrace) markTokenStarted();
        const errBit = isErrorOpAtOpenBrace(text, i + 1, len) ? BM_ERR_OP_BIT : 0;
        const dqBit = inDoubleContext ? BM_IN_DOUBLE_BIT : 0;
        frames.push(BM_BRACE | dqBit | errBit);
        frameStarts.push(i);
        braceDepth += 1;
        i += 2;
        continue;
      }
    }

    if (!topIsDouble) {
      if (topIsBrace) {
        if (c === 125 && braceDepth > 0) {
          frames.pop();
          const start = frameStarts.pop() ?? 0;
          braceDepth -= 1;
          map.set(start, i + 1);
        }
        i += 1;
        continue;
      }

      if (parenDepth > 0) {
        if (c === 40 /* ( */) {
          if (topKind === BM_CASE) {
            const st = top >> BM_CASE_SHIFT;
            if (st === BM_CASE_PAT_START) {
              // Optional POSIX leading `(` before case pattern: `case a in (a)`
              frames[topIdx] = BM_CASE | (BM_CASE_PAT << BM_CASE_SHIFT);
            } else if (st === BM_CASE_PAT) {
              // Nested `(` inside pattern (e.g. bash extglob `@(a|b)`)
              frames.push(BM_PAREN | BM_CMDPOS_BIT);
              frameStarts.push(i);
              parenDepth += 1;
            } else if (st === BM_CASE_BODY || st === BM_CASE_BODY_CMDPOS) {
              frames[topIdx] = BM_CASE | (BM_CASE_BODY << BM_CASE_SHIFT);
              frames.push(BM_PAREN | BM_CMDPOS_BIT);
              frameStarts.push(i);
              parenDepth += 1;
            }
          } else {
            if (hasCase) markTokenStarted();
            frames.push(BM_PAREN | BM_CMDPOS_BIT);
            frameStarts.push(i);
            parenDepth += 1;
          }
          i += 1;
          continue;
        }
        if (c === 41 /* ) */) {
          if (topKind === BM_CASE) {
            if ((top >> BM_CASE_SHIFT) === BM_CASE_PAT) {
              frames[topIdx] = BM_CASE | (BM_CASE_BODY_CMDPOS << BM_CASE_SHIFT);
            }
          } else if (topKind === BM_PAREN || topKind === BM_CMDSUB) {
            frames.pop();
            const start = frameStarts.pop() ?? 0;
            parenDepth -= 1;
            if (topKind === BM_CMDSUB) {
              map.set(start, i + 1);
            } else if (hasCase && (top & BM_PAREN_NONWS_BIT) === 0) {
              // Empty `()` (function definition `f() { case ... }`): restore cmdPos on enclosing scope
              restoreCmdPosOnTop();
            }
          }
          i += 1;
          continue;
        }

        if (hasCase) {
          if (c === 32 || c === 9 || c === 13) {
            if (topKind === BM_CASE && (top >> BM_CASE_SHIFT) === BM_CASE_WORD_STARTED) {
              frames[topIdx] = BM_CASE | (BM_CASE_IN << BM_CASE_SHIFT);
            }
            i += 1;
            continue;
          }
          if (c === 10 /* \n */) {
            onNewline();
            i += 1;
            continue;
          }
          if (c === 59 /* ; */) {
            const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
            if (topKind === BM_CASE) {
              const st = top >> BM_CASE_SHIFT;
              if (st === BM_CASE_BODY || st === BM_CASE_BODY_CMDPOS) {
                if (next === 59) {
                  frames[topIdx] = BM_CASE | (BM_CASE_PAT_START << BM_CASE_SHIFT);
                  i += i + 2 < len && text.charCodeAt(i + 2) === 38 ? 3 : 2;
                  continue;
                }
                if (next === 38) {
                  frames[topIdx] = BM_CASE | (BM_CASE_PAT_START << BM_CASE_SHIFT);
                  i += 2;
                  continue;
                }
                frames[topIdx] = BM_CASE | (BM_CASE_BODY_CMDPOS << BM_CASE_SHIFT);
              }
            } else {
              frames[topIdx] = top | BM_CMDPOS_BIT | (topKind === BM_PAREN ? BM_PAREN_NONWS_BIT : 0);
            }
            i += 1;
            continue;
          }
          if (c === 124 /* | */ || c === 38 /* & */) {
            if (c === 38 && i > 0) {
              const prev = text.charCodeAt(i - 1);
              if (prev === 62 || prev === 60) { i += 1; continue; }
            }
            if (topKind === BM_CASE) {
              const st = top >> BM_CASE_SHIFT;
              if (st === BM_CASE_BODY || st === BM_CASE_BODY_CMDPOS) {
                frames[topIdx] = BM_CASE | (BM_CASE_BODY_CMDPOS << BM_CASE_SHIFT);
                i += i + 1 < len && text.charCodeAt(i + 1) === c ? 2 : 1;
                continue;
              }
              i += 1;
              continue;
            }
            frames[topIdx] = top | BM_CMDPOS_BIT | (topKind === BM_PAREN ? BM_PAREN_NONWS_BIT : 0);
            i += i + 1 < len && text.charCodeAt(i + 1) === c ? 2 : 1;
            continue;
          }

          // Case-state & command-word keyword transitions (zero allocations)
          if (topKind === BM_CASE) {
            const st = top >> BM_CASE_SHIFT;
            if (st === BM_CASE_WORD) {
              frames[topIdx] = BM_CASE | (BM_CASE_WORD_STARTED << BM_CASE_SHIFT);
              i += 1;
              continue;
            }
            if (st === BM_CASE_IN) {
              if (
                c === 105 /* i */ &&
                i + 1 < len &&
                text.charCodeAt(i + 1) === 110 /* n */ &&
                isBmWordBoundaryBefore(text, i) &&
                isBmCaseInEndDelim(text, i + 2, len)
              ) {
                frames[topIdx] = BM_CASE | (BM_CASE_PAT_START << BM_CASE_SHIFT);
                i += 2;
                continue;
              }
              i += 1;
              continue;
            }
            if (st === BM_CASE_PAT_START) {
              if (
                c === 101 /* e */ &&
                i + 3 < len &&
                text.charCodeAt(i + 1) === 115 /* s */ &&
                text.charCodeAt(i + 2) === 97 /* a */ &&
                text.charCodeAt(i + 3) === 99 /* c */ &&
                isBmEsacEndDelim(text, i + 4, len)
              ) {
                frames.pop();
                frameStarts.pop();
                i += 4;
                continue;
              }
              frames[topIdx] = BM_CASE | (BM_CASE_PAT << BM_CASE_SHIFT);
              i += 1;
              continue;
            }
            if (st !== BM_CASE_BODY_CMDPOS) {
              i += 1;
              continue;
            }
          } else if ((top & BM_CMDPOS_BIT) === 0) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            i += 1;
            continue;
          }

          // At command-word position (`CMDSUB`/`PAREN` cmdPos=1, or `BM_CASE_BODY_CMDPOS`):
          if (
            c === 99 /* c */ &&
            i + 3 < len &&
            text.charCodeAt(i + 1) === 97 /* a */ &&
            text.charCodeAt(i + 2) === 115 /* s */ &&
            text.charCodeAt(i + 3) === 101 /* e */ &&
            isBmWsOrEof(text, i + 4, len)
          ) {
            markTokenStarted();
            frames.push(BM_CASE | (BM_CASE_WORD << BM_CASE_SHIFT));
            frameStarts.push(i);
            i += 4;
            continue;
          }
          if (
            topKind === BM_CASE &&
            c === 101 /* e */ &&
            i + 3 < len &&
            text.charCodeAt(i + 1) === 115 /* s */ &&
            text.charCodeAt(i + 2) === 97 /* a */ &&
            text.charCodeAt(i + 3) === 99 /* c */ &&
            isBmEsacEndDelim(text, i + 4, len)
          ) {
            frames.pop();
            frameStarts.pop();
            i += 4;
            continue;
          }

          // Compound introducers that keep cmdPos = 1: `{`, `!`, `if`, `do`, `then`, `else`, `elif`, `while`, `until`, `time [-p|--]`, `function <name>`
          if ((c === 123 /* { */ || c === 33 /* ! */) && isBmWsOrEof(text, i + 1, len)) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            i += 1;
            continue;
          }
          if (c === 105 /* i */ && i + 1 < len && text.charCodeAt(i + 1) === 102 /* f */ && isBmWsOrEof(text, i + 2, len)) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            i += 2;
            continue;
          }
          if (c === 100 /* d */ && i + 1 < len && text.charCodeAt(i + 1) === 111 /* o */ && isBmWsOrEof(text, i + 2, len)) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            i += 2;
            continue;
          }
          if (
            c === 116 /* t */ &&
            i + 3 < len &&
            text.charCodeAt(i + 1) === 104 /* h */ &&
            text.charCodeAt(i + 2) === 101 /* e */ &&
            text.charCodeAt(i + 3) === 110 /* n */ &&
            isBmWsOrEof(text, i + 4, len)
          ) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            i += 4;
            continue;
          }
          if (
            c === 116 /* t */ &&
            i + 3 < len &&
            text.charCodeAt(i + 1) === 105 /* i */ &&
            text.charCodeAt(i + 2) === 109 /* m */ &&
            text.charCodeAt(i + 3) === 101 /* e */ &&
            isBmWsOrEof(text, i + 4, len)
          ) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            let j = i + 4;
            while (j < len) {
              const jc = text.charCodeAt(j);
              if (jc === 32 || jc === 9) {
                j += 1;
                continue;
              }
              if (
                jc === 45 /* - */ &&
                j + 1 < len &&
                (text.charCodeAt(j + 1) === 112 /* p */ || text.charCodeAt(j + 1) === 45 /* - */) &&
                isBmWsOrEof(text, j + 2, len)
              ) {
                const isDoubleDash = text.charCodeAt(j + 1) === 45;
                j += 2;
                if (isDoubleDash) break;
                continue;
              }
              break;
            }
            i = j;
            continue;
          }
          if (
            c === 101 /* e */ &&
            i + 3 < len &&
            text.charCodeAt(i + 1) === 108 /* l */ &&
            ((text.charCodeAt(i + 2) === 115 /* s */ && text.charCodeAt(i + 3) === 101 /* e */) ||
              (text.charCodeAt(i + 2) === 105 /* i */ && text.charCodeAt(i + 3) === 102 /* f */)) &&
            isBmWsOrEof(text, i + 4, len)
          ) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            i += 4;
            continue;
          }
          if (
            c === 119 /* w */ &&
            i + 4 < len &&
            text.charCodeAt(i + 1) === 104 /* h */ &&
            text.charCodeAt(i + 2) === 105 /* i */ &&
            text.charCodeAt(i + 3) === 108 /* l */ &&
            text.charCodeAt(i + 4) === 101 /* e */ &&
            isBmWsOrEof(text, i + 5, len)
          ) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            i += 5;
            continue;
          }
          if (
            c === 117 /* u */ &&
            i + 4 < len &&
            text.charCodeAt(i + 1) === 110 /* n */ &&
            text.charCodeAt(i + 2) === 116 /* t */ &&
            text.charCodeAt(i + 3) === 105 /* i */ &&
            text.charCodeAt(i + 4) === 108 /* l */ &&
            isBmWsOrEof(text, i + 5, len)
          ) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            i += 5;
            continue;
          }
          if (
            c === 102 /* f */ &&
            i + 7 < len &&
            text.charCodeAt(i + 1) === 117 /* u */ &&
            text.charCodeAt(i + 2) === 110 /* n */ &&
            text.charCodeAt(i + 3) === 99 /* c */ &&
            text.charCodeAt(i + 4) === 116 /* t */ &&
            text.charCodeAt(i + 5) === 105 /* i */ &&
            text.charCodeAt(i + 6) === 111 /* o */ &&
            text.charCodeAt(i + 7) === 110 /* n */ &&
            isBmWsOrEof(text, i + 8, len)
          ) {
            if (topKind === BM_PAREN) frames[topIdx] = top | BM_PAREN_NONWS_BIT;
            let j = i + 8;
            while (j < len && (text.charCodeAt(j) === 32 || text.charCodeAt(j) === 9)) j += 1;
            while (j < len) {
              const fc = text.charCodeAt(j);
              if (
                fc === 32 || fc === 9 || fc === 10 || fc === 13 ||
                fc === 59 || fc === 124 || fc === 38 || fc === 40 || fc === 41 ||
                fc === 123 || fc === 125 || fc === 34 || fc === 39 || fc === 96 ||
                fc === 36 || fc === 92 || fc === 35
              ) {
                break;
              }
              j += 1;
            }
            i = j;
            continue;
          }

          markTokenStarted();
        }
      }
    }
    i += 1;
  }
  return map;
}

function buildBacktickEndMap(
  text: string,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
): ReadonlyMap<number, number> {
  if (!text.includes('`')) return EMPTY_NUM_MAP;
  const len = text.length;
  const hasGha = ghaEndMap.size > 0;
  const hasBrackets = bracketEndMap.size > 0;
  const map = new Map<number, number>();
  let openIdx = -1;
  let inDouble = false;
  const scopeStack: Array<{
    endIdx: number;
    savedInDouble: boolean;
    savedOpenIdx: number;
    isBrace: boolean;
    isErrOp: boolean;
    outerDouble: boolean;
  }> = [];
  let nextSqCache = -2;
  let nextUnescSqCache = -2;
  let nextUnescDqCache = -2;

  const findNextUnescDq = (from: number): number => {
    if (nextUnescDqCache === -1 || nextUnescDqCache >= from) return nextUnescDqCache;
    let found = -1;
    for (let k = from; k < len; k += 1) {
      const cc = text.charCodeAt(k);
      if (cc === 92) { k += 1; continue; }
      if (cc === 34) { found = k; break; }
    }
    nextUnescDqCache = found;
    return found;
  };

  for (let i = 0; i < len; ) {
    let closedScope = false;
    while (scopeStack.length > 0) {
      const topScope = scopeStack[scopeStack.length - 1];
      if (!topScope || i < topScope.endIdx) break;
      scopeStack.pop();
      inDouble = topScope.savedInDouble;
      openIdx = topScope.savedOpenIdx;
      if (i === topScope.endIdx) {
        i += 1;
        closedScope = true;
        break;
      }
    }
    if (closedScope) continue;

    const c = text.charCodeAt(i);
    if (c === 36 && hasGha) {
      const gEnd = ghaEndMap.get(i);
      if (gEnd !== undefined) { i = gEnd; continue; }
    }
    if (c === 92) { i += 2; continue; }
    if (openIdx < 0) {
      const topScope = scopeStack[scopeStack.length - 1];
      const topIsBrace = topScope?.isBrace === true;
      const topIsErrOp = topScope?.isErrOp === true;
      const effectiveInDouble = inDouble || (topIsBrace && topScope.outerDouble);

      if (c === 35 /* # */ && !effectiveInDouble && !topIsBrace && isShellCommentStartAt(text, i, 0)) {
        const nl = text.indexOf('\n', i + 1);
        i = nl < 0 ? len : nl + 1;
        continue;
      }
      if (c === 36 && hasBrackets && i + 1 < len) {
        const next = text.charCodeAt(i + 1);
        if (next === 40 /* ( */) {
          const bEnd = bracketEndMap.get(i);
          if (bEnd !== undefined && bEnd > i + 2) {
            scopeStack.push({
              endIdx: bEnd - 1,
              savedInDouble: inDouble,
              savedOpenIdx: openIdx,
              isBrace: false,
              isErrOp: false,
              outerDouble: false,
            });
            inDouble = false;
            openIdx = -1;
            i += 2;
            continue;
          }
        } else if (next === 123 /* { */ && text.charCodeAt(i + 2) !== 123) {
          const bEnd = bracketEndMap.get(i);
          if (bEnd !== undefined && bEnd > i + 2) {
            scopeStack.push({
              endIdx: bEnd - 1,
              savedInDouble: inDouble,
              savedOpenIdx: openIdx,
              isBrace: true,
              isErrOp: isErrorOpAtOpenBrace(text, i + 1, len),
              outerDouble: effectiveInDouble,
            });
            inDouble = false;
            i += 2;
            continue;
          }
        }
      }
      if (c === 34) {
        if (inDouble) {
          inDouble = false;
        } else if (findNextUnescDq(i + 1) >= 0) {
          inDouble = true;
        }
        i += 1;
        continue;
      }
      if (!effectiveInDouble && !topIsErrOp) {
        if (c === 36 && i + 1 < len && text.charCodeAt(i + 1) === 39) {
          if (nextUnescSqCache !== -1 && nextUnescSqCache < i + 2) {
            let found = -1;
            for (let k = i + 2; k < len; k += 1) {
              const cc = text.charCodeAt(k);
              if (cc === 92) { k += 1; continue; }
              if (cc === 39) { found = k; break; }
            }
            nextUnescSqCache = found;
          }
          i = nextUnescSqCache >= 0 ? nextUnescSqCache + 1 : i + 2;
          continue;
        }
        if (c === 39) {
          if (nextSqCache !== -1 && nextSqCache < i + 1) nextSqCache = text.indexOf("'", i + 1);
          i = nextSqCache >= 0 ? nextSqCache + 1 : i + 1;
          continue;
        }
      }
    }
    if (c === 96) {
      if (openIdx < 0) openIdx = i;
      else { map.set(openIdx, i + 1); openIdx = -1; }
    }
    i += 1;
  }
  return map;
}

// ---------------------------------------------------------------------------
// 3. POSIX Unescape & Streaming Single-Pass Shell Segment Lexer
// ---------------------------------------------------------------------------

function unescapeDouble(rawInner: string): string {
  let out = '';
  let flushStart = 0;
  const len = rawInner.length;
  for (let i = 0; i < len; i += 1) {
    if (rawInner.charCodeAt(i) === 92 && i + 1 < len) {
      const next = rawInner.charCodeAt(i + 1);
      if (next === 34 || next === 92 || next === 36 || next === 96) {
        if (i > flushStart) out += rawInner.slice(flushStart, i);
        flushStart = i + 1;
        i += 1;
      } else if (next === 10) {
        if (i > flushStart) out += rawInner.slice(flushStart, i);
        flushStart = i + 2;
        i += 1;
      } else if (next === 13 && i + 2 < len && rawInner.charCodeAt(i + 2) === 10) {
        if (i > flushStart) out += rawInner.slice(flushStart, i);
        flushStart = i + 3;
        i += 2;
      } else {
        i += 1;
      }
    }
  }
  return flushStart === 0 ? rawInner : out + rawInner.slice(flushStart);
}

function unescapeAnsiC(rawInner: string): string {
  let out = '';
  let flushStart = 0;
  const len = rawInner.length;
  for (let i = 0; i < len; i += 1) {
    if (rawInner.charCodeAt(i) === 92 && i + 1 < len) {
      const next = rawInner.charCodeAt(i + 1);
      if (next === 39 || next === 34 || next === 92) {
        if (i > flushStart) out += rawInner.slice(flushStart, i);
        flushStart = i + 1;
        i += 1;
      } else if (next === 110 || next === 114 || next === 116) {
        if (i > flushStart) out += rawInner.slice(flushStart, i);
        out += next === 110 ? '\n' : next === 114 ? '\r' : '\t';
        flushStart = i + 2;
        i += 1;
      } else {
        i += 1;
      }
    }
  }
  return flushStart === 0 ? rawInner : out + rawInner.slice(flushStart);
}

function isStandaloneAmpersandAt(text: string, i: number, len: number): boolean {
  if (text.charCodeAt(i) !== 38) return false;
  const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
  if (next === 38 || next === 62) return false;
  const prev = i > 0 ? text.charCodeAt(i - 1) : 0;
  return prev !== 62 && prev !== 60 && prev !== 38;
}

function isControlOpAt(text: string, i: number, len: number): boolean {
  const c = text.charCodeAt(i);
  if (c === 10 || c === 13 || c === 59 || c === 124) return true;
  if (c === 38) return (i + 1 < len && text.charCodeAt(i + 1) === 38) || isStandaloneAmpersandAt(text, i, len);
  return false;
}

function braceMayContainSecret(text: string, start: number, end: number): boolean {
  let hasScheme = false;
  let hasAt = false;
  let slashCount = 0;
  for (let i = start; i < end; i += 1) {
    const c = text.charCodeAt(i);
    if (c === 45 /* - */ || c === 61 /* = */ || c === 43 /* + */ || c === 96 /* ` */) return true;
    if (c === 36 /* $ */ && i + 1 < end) {
      const n = text.charCodeAt(i + 1);
      if (n === 40 || n === 123) return true;
    }
    if (c === 47 /* / */) {
      slashCount += 1;
    } else if (c === 58 /* : */) {
      if (slashCount >= 2) return true;
      if (i + 2 < end && text.charCodeAt(i + 1) === 47 && text.charCodeAt(i + 2) === 47) {
        hasScheme = true;
        if (hasAt) return true;
      }
    } else if (c === 64 /* @ */ && i > start) {
      hasAt = true;
      if (hasScheme) return true;
    }
  }
  return false;
}

function isSegmentSeparatorAt(
  text: string,
  i: number,
  rangeEnd: number,
  backtickEndMap: ReadonlyMap<number, number>,
): boolean {
  const c = text.charCodeAt(i);
  if (c === 10 || c === 13 || c === 59 || c === 124 || c === 40 || c === 41) return true;
  if (c === 38) return (i + 1 < rangeEnd && text.charCodeAt(i + 1) === 38) || isStandaloneAmpersandAt(text, i, rangeEnd);
  if (c === 96) {
    const btEnd = backtickEndMap.get(i);
    return btEnd === undefined || btEnd > rangeEnd;
  }
  return false;
}

function isRedirStartAt(text: string, i: number, len: number): boolean {
  const c = text.charCodeAt(i);
  return c === 62 || c === 60 || (c === 38 && i + 1 < len && text.charCodeAt(i + 1) === 62);
}

function trimTrailingHorizWs(text: string, minIdx: number, endIdx: number): number {
  let e = endIdx;
  while (e > minIdx) {
    const c = text.charCodeAt(e - 1);
    if (c === 32 || c === 9) e -= 1;
    else break;
  }
  return e;
}

function findNextCtrlOp(text: string, cursor: LexCursor, from: number, len: number): number {
  if (cursor.nextCtrlOpCache === -1 || cursor.nextCtrlOpCache >= from) return cursor.nextCtrlOpCache;
  let found = -1;
  for (let k = from; k < len; k += 1) {
    if (isControlOpAt(text, k, len)) { found = k; break; }
  }
  cursor.nextCtrlOpCache = found;
  return found;
}

function lexSimpleQuotePiece(
  text: string,
  startIdx: number,
  rangeEnd: number,
  isAnsiC: boolean,
  cursor: LexCursor,
  ghaEndMap: ReadonlyMap<number, number>,
): ShellPiece {
  const len = rangeEnd;
  const innerStart = isAnsiC ? startIdx + 2 : startIdx + 1;
  let closeIdx = -1;
  let firstCtrl = -1;

  if (isAnsiC ? cursor.noMoreUnescapedSingleQuote : cursor.noMoreSingleQuote) {
    firstCtrl = findNextCtrlOp(text, cursor, innerStart, len);
  } else if (!isAnsiC && ghaEndMap.size === 0) {
    const rawClose = text.indexOf("'", innerStart);
    closeIdx = rawClose >= 0 && rawClose < rangeEnd ? rawClose : -1;
    if (closeIdx < 0) {
      cursor.noMoreSingleQuote = true;
      firstCtrl = findNextCtrlOp(text, cursor, innerStart, len);
    }
  } else {
    let j = innerStart;
    while (j < len) {
      if (ghaEndMap.size > 0 && text.charCodeAt(j) === 36) {
        const gSkip = ghaEndMap.get(j);
        if (gSkip !== undefined && gSkip <= rangeEnd) { j = gSkip; continue; }
      }
      const jc = text.charCodeAt(j);
      if (isAnsiC && jc === 92 && j + 1 < len) { j += 2; continue; }
      if (jc === 39) { closeIdx = j; break; }
      if (firstCtrl < 0 && isControlOpAt(text, j, len)) firstCtrl = j;
      j += 1;
    }
    if (closeIdx < 0) {
      if (isAnsiC) cursor.noMoreUnescapedSingleQuote = true;
      else cursor.noMoreSingleQuote = true;
    }
  }

  const unclosed = closeIdx < 0;
  const rawEnd = unclosed
    ? trimTrailingHorizWs(text, innerStart, firstCtrl >= 0 ? firstCtrl : len)
    : closeIdx + 1;
  const rawInner = text.slice(innerStart, unclosed ? rawEnd : closeIdx);
  const hadEscape = isAnsiC && rawInner.includes('\\');
  return {
    kind: isAnsiC ? 'ansic' : 'single',
    rawStart: startIdx,
    rawEnd,
    raw: text.slice(startIdx, rawEnd),
    decoded: hadEscape ? unescapeAnsiC(rawInner) : rawInner,
    unclosed,
    hadEscape,
  };
}

function lexDoublePiece(
  text: string,
  startIdx: number,
  rangeEnd: number,
  prefixDollar: boolean,
  cursor: LexCursor,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
  backtickEndMap: ReadonlyMap<number, number>,
): ShellPiece {
  const len = rangeEnd;
  const innerStart = (prefixDollar ? startIdx + 1 : startIdx) + 1;
  let closeIdx = -1;
  let firstCtrl = -1;
  let embeddedSubs: EmbeddedSubSpan[] | undefined;

  if (cursor.noMoreUnescapedDoubleQuote) {
    firstCtrl = findNextCtrlOp(text, cursor, innerStart, len);
  } else {
    let j = innerStart;
    while (j < len) {
      const jc = text.charCodeAt(j);
      if (jc === 36) {
        if (ghaEndMap.size > 0) {
          const gSkip = ghaEndMap.get(j);
          if (gSkip !== undefined && gSkip <= rangeEnd) { j = gSkip; continue; }
        }
        const next = j + 1 < len ? text.charCodeAt(j + 1) : 0;
        if (next === 40 || next === 123) {
          const bEnd = bracketEndMap.get(j);
          if (bEnd !== undefined && bEnd <= rangeEnd) {
            if (next === 40) {
              (embeddedSubs ??= []).push({ kind: 'cmdsub', rawStart: j, rawEnd: bEnd, innerStart: j + 2, innerEnd: bEnd - 1 });
            } else if (braceMayContainSecret(text, j + 2, bEnd - 1)) {
              (embeddedSubs ??= []).push({ kind: 'brace', rawStart: j, rawEnd: bEnd, innerStart: j + 2, innerEnd: bEnd - 1 });
            }
            j = bEnd;
            continue;
          }
        }
      } else if (jc === 96) {
        const btEnd = backtickEndMap.get(j);
        if (btEnd !== undefined && btEnd <= rangeEnd) {
          (embeddedSubs ??= []).push({ kind: 'backtick', rawStart: j, rawEnd: btEnd, innerStart: j + 1, innerEnd: btEnd - 1 });
          j = btEnd;
          continue;
        }
      } else if (jc === 92 && j + 1 < len) {
        j += 2;
        continue;
      } else if (jc === 34) {
        closeIdx = j;
        break;
      }
      if (firstCtrl < 0 && isControlOpAt(text, j, len)) firstCtrl = j;
      j += 1;
    }
    if (closeIdx < 0) cursor.noMoreUnescapedDoubleQuote = true;
  }

  const unclosed = closeIdx < 0;
  const rawEnd = unclosed
    ? trimTrailingHorizWs(text, innerStart, firstCtrl >= 0 ? firstCtrl : len)
    : closeIdx + 1;
  const rawInner = text.slice(innerStart, unclosed ? rawEnd : closeIdx);
  const hadEscape = rawInner.includes('\\');
  const clampedSubs = unclosed && embeddedSubs ? embeddedSubs.filter((s) => s.rawEnd <= rawEnd) : embeddedSubs;
  return {
    kind: 'double',
    rawStart: startIdx,
    rawEnd,
    raw: text.slice(startIdx, rawEnd),
    decoded: hadEscape ? unescapeDouble(rawInner) : rawInner,
    unclosed,
    hadEscape,
    ...(prefixDollar ? { prefixDollar: true } : {}),
    ...(clampedSubs && clampedSubs.length > 0 ? { embeddedSubs: clampedSubs } : {}),
  };
}

/**
 * Sound zero-allocation fast-skip over consecutive trivial shell segments:
 * skips any segment containing zero `=`, `:`, quotes, `$`, or `` ` `` that ALSO either
 * contains zero `-` OR consists of at most 1 word (e.g. `(-u `, `\\";`).
 */
function skipTrivialSegments(
  text: string,
  startPos: number,
  rangeEnd: number,
  backtickEndMap: ReadonlyMap<number, number>,
  allowComments = true,
  allowSingleQuotes = true,
): number {
  const len = rangeEnd;
  let i = startPos;
  while (i < len) {
    while (i < len) {
      const c = text.charCodeAt(i);
      if (c === 32 || c === 9 || c === 59 || c === 10 || c === 13 || c === 40 || c === 41) {
        i += 1;
        continue;
      }
      if (allowComments && c === 35 /* # */ && isShellCommentStartAt(text, i, 0)) {
        const nl = text.indexOf('\n', i + 1);
        i = nl < 0 || nl >= len ? len : nl + 1;
        continue;
      }
      if (c === 92 /* \ */ && i + 1 < len) {
        const n = text.charCodeAt(i + 1);
        if (n === 10) { i += 2; continue; }
        if (n === 13 && i + 2 < len && text.charCodeAt(i + 2) === 10) { i += 3; continue; }
      }
      if (c === 124) {
        const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
        i += next === 124 || next === 38 ? 2 : 1;
        continue;
      }
      if (c === 38 && isSegmentSeparatorAt(text, i, len, backtickEndMap)) {
        const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
        i += next === 38 ? 2 : 1;
        continue;
      }
      if (c === 96) {
        const btEnd = backtickEndMap.get(i);
        if (btEnd === undefined || btEnd > len) {
          i += 1;
          continue;
        }
      }
      break;
    }
    if (i >= len) return len;

    let hasCredDash = false;
    let inWord = false;
    let wordCount = 0;
    let trivial = true;
    let k = i;
    while (k < len) {
      const c = text.charCodeAt(k);
      if (c === 59 || c === 10 || c === 13 || c === 124 || c === 40 || c === 41) break;
      if (allowComments && c === 35 /* # */ && isShellCommentStartAt(text, k, 0)) {
        const nl = text.indexOf('\n', k + 1);
        k = nl < 0 || nl >= len ? len : nl;
        break;
      }
      if (c === 38 && isSegmentSeparatorAt(text, k, len, backtickEndMap)) break;
      if (c === 32 || c === 9 || c === 60 || c === 62) {
        inWord = false;
        k += 1;
        continue;
      }
      if (c === 61 || c === 58 || c === 36 || c === 96 || c === 92) {
        trivial = false;
        break;
      }
      if (!inWord) {
        inWord = true;
        wordCount += 1;
        if (hasCredDash && wordCount >= 2) {
          trivial = false;
          break;
        }
      }
      if (c === 34 || (allowSingleQuotes && c === 39)) {
        let q = k + 1;
        let closed = false;
        while (q < len) {
          const qc = text.charCodeAt(q);
          if (qc === c) {
            closed = true;
            break;
          }
          if (qc === 61 || qc === 58 || qc === 36 || qc === 96 || qc === 92 || qc === 45) {
            break;
          }
          q += 1;
        }
        if (!closed) {
          trivial = false;
          break;
        }
        k = q + 1;
        continue;
      }
      if (c === 45 /* - */) {
        const n = k + 1 < len ? text.charCodeAt(k + 1) : 0;
        let isCredDash =
          n === 45 /* - */ ||
          n === 112 /* p */ ||
          n === 80 /* P */ ||
          n === 97 /* a */ ||
          n === 34 /* " */ ||
          n === 39 /* ' */ ||
          n === 92 /* \ */;
        if (!isCredDash && isMysqlBoolShortCode(n) && (k === i || text.charCodeAt(k - 1) <= 32)) {
          const lim = Math.min(len, k + 15);
          for (let b = k + 2; b < lim; b += 1) {
            const bc = text.charCodeAt(b);
            if (bc === 112 /* p */ || bc === 34 || bc === 39 || bc === 92) {
              isCredDash = true;
              break;
            }
            if (!isMysqlBoolShortCode(bc)) break;
          }
        }
        if (isCredDash) {
          hasCredDash = true;
          if (wordCount >= 2) {
            trivial = false;
            break;
          }
        }
      }
      k += 1;
    }

    if (!trivial) return i;
    i = k;
  }
  return len;
}

function lexNextSegment(
  text: string,
  rangeEnd: number,
  cursor: LexCursor,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
  backtickEndMap: ReadonlyMap<number, number>,
  wordsBuf: ShellWord[],
  allowComments = true,
  allowSingleQuotes = true,
): void {
  wordsBuf.length = 0;
  cursor.segHasEqOrColon = false;
  cursor.segHasDash = false;
  cursor.segHasSubOrQuote = false;

  const len = rangeEnd;
  let i = skipTrivialSegments(text, cursor.pos, len, backtickEndMap, allowComments, allowSingleQuotes);
  if (i >= len) { cursor.pos = len; return; }

  while (i < len) {
    while (i < len) {
      const c = text.charCodeAt(i);
      if (c === 32 || c === 9) { i += 1; continue; }
      if (c === 92 /* \ */ && i + 1 < len) {
        const n = text.charCodeAt(i + 1);
        if (n === 10) { i += 2; continue; }
        if (n === 13 && i + 2 < len && text.charCodeAt(i + 2) === 10) { i += 3; continue; }
      }
      if (allowComments && c === 35 /* # */ && isShellCommentStartAt(text, i, 0)) {
        const nl = text.indexOf('\n', i + 1);
        i = nl < 0 || nl >= len ? len : nl;
        break;
      }
      if (isRedirStartAt(text, i, len)) {
        const n = i + 1 < len ? text.charCodeAt(i + 1) : 0;
        if (c === 38) i += i + 2 < len && text.charCodeAt(i + 2) === 62 ? 3 : 2;
        else if (c === 62) i += n === 62 || n === 38 ? 2 : 1;
        else if (n === 60) i += i + 2 < len && text.charCodeAt(i + 2) === 60 ? 3 : 2;
        else i += n === 38 || n === 62 ? 2 : 1;
        continue;
      }
      break;
    }
    if (i >= len || isSegmentSeparatorAt(text, i, len, backtickEndMap)) break;

    const wordStart = i;
    const pieces: ShellPiece[] = [];
    let wordUnclosed = false;

    while (i < len) {
      const c = text.charCodeAt(i);
      if (c === 32 || c === 9 || isSegmentSeparatorAt(text, i, len, backtickEndMap) || isRedirStartAt(text, i, len)) {
        break;
      }

      if (c === 36 /* $ */) {
        const gEnd = ghaEndMap.get(i);
        if (gEnd !== undefined && gEnd <= len) {
          const raw = text.slice(i, gEnd);
          pieces.push({ kind: 'gha', rawStart: i, rawEnd: gEnd, raw, decoded: raw, unclosed: false, hadEscape: false });
          i = gEnd;
          continue;
        }
        const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
        if (next === 40) {
          const bEnd = bracketEndMap.get(i);
          if (bEnd !== undefined && bEnd <= len) {
            const raw = text.slice(i, bEnd);
            pieces.push({ kind: 'cmdsub', rawStart: i, rawEnd: bEnd, raw, decoded: raw, unclosed: false, hadEscape: false });
            cursor.segHasSubOrQuote = true;
            i = bEnd;
            continue;
          }
          pieces.push({ kind: 'unquoted', rawStart: i, rawEnd: i + 1, raw: '$', decoded: '$', unclosed: false, hadEscape: false });
          i += 1;
          break;
        }
        if (next === 123) {
          const bEnd = bracketEndMap.get(i);
          if (bEnd !== undefined && bEnd <= len) {
            const raw = text.slice(i, bEnd);
            pieces.push({ kind: 'brace', rawStart: i, rawEnd: bEnd, raw, decoded: raw, unclosed: false, hadEscape: false });
            if (braceMayContainSecret(text, i + 2, bEnd - 1)) cursor.segHasSubOrQuote = true;
            if (raw.includes(':') || raw.includes('=')) cursor.segHasEqOrColon = true;
            i = bEnd;
            continue;
          }
        }
        if (next === 34 || (allowSingleQuotes && next === 39)) {
          const piece = next === 39
            ? lexSimpleQuotePiece(text, i, len, true, cursor, ghaEndMap)
            : lexDoublePiece(text, i, len, true, cursor, ghaEndMap, bracketEndMap, backtickEndMap);
          const hasEqOrColon = piece.decoded.includes('=') || piece.decoded.includes(':');
          const hasDash = piece.decoded.includes('-');
          if (hasEqOrColon) cursor.segHasEqOrColon = true;
          if (hasDash) cursor.segHasDash = true;
          if (
            (piece.embeddedSubs !== undefined && piece.embeddedSubs.length > 0) ||
            piece.decoded.includes('${') ||
            (hasDash && (piece.decoded.includes(' ') || piece.decoded.includes('\t') || piece.decoded.includes('\n')))
          ) {
            cursor.segHasSubOrQuote = true;
          }
          pieces.push(piece);
          i = piece.rawEnd;
          if (piece.unclosed) { wordUnclosed = true; break; }
          continue;
        }
      }

      if (c === 96) {
        const btEnd = backtickEndMap.get(i);
        if (btEnd !== undefined && btEnd <= len) {
          const raw = text.slice(i, btEnd);
          pieces.push({ kind: 'backtick', rawStart: i, rawEnd: btEnd, raw, decoded: raw, unclosed: false, hadEscape: false });
          cursor.segHasSubOrQuote = true;
          i = btEnd;
          continue;
        }
        break;
      }

      if (c === 34 || (allowSingleQuotes && c === 39)) {
        const piece = c === 39
          ? lexSimpleQuotePiece(text, i, len, false, cursor, ghaEndMap)
          : lexDoublePiece(text, i, len, false, cursor, ghaEndMap, bracketEndMap, backtickEndMap);
        const hasEqOrColon = piece.decoded.includes('=') || piece.decoded.includes(':');
        const hasDash = piece.decoded.includes('-');
        if (hasEqOrColon) cursor.segHasEqOrColon = true;
        if (hasDash) cursor.segHasDash = true;
        if (
          (piece.embeddedSubs !== undefined && piece.embeddedSubs.length > 0) ||
          piece.decoded.includes('${') ||
          (hasDash && (piece.decoded.includes(' ') || piece.decoded.includes('\t') || piece.decoded.includes('\n')))
        ) {
          cursor.segHasSubOrQuote = true;
        }
        pieces.push(piece);
        i = piece.rawEnd;
        if (piece.unclosed) { wordUnclosed = true; break; }
        continue;
      }

      // Fast ASCII-table-driven unquoted chunk
      const pieceStart = i;
      let hadEsc = false;
      let decodedOut = '';
      let flushStart = i;
      while (i < len) {
        const uc = text.charCodeAt(i);
        if (uc < 128 && UNQUOTED_STOP_ASCII[uc] === 1) {
          if (uc === 92) {
            if (i + 1 < len) {
              hadEsc = true;
              const next = text.charCodeAt(i + 1);
              if (i > flushStart) decodedOut += text.slice(flushStart, i);
              if (next === 10) { flushStart = i + 2; i += 2; }
              else if (next === 13 && i + 2 < len && text.charCodeAt(i + 2) === 10) { flushStart = i + 3; i += 3; }
              else {
                flushStart = i + 1;
                if (next === 61 || next === 58) cursor.segHasEqOrColon = true;
                else if (next === 45) cursor.segHasDash = true;
                else if (
                  next === 96 ||
                  (next === 36 &&
                    i + 2 < len &&
                    (text.charCodeAt(i + 2) === 123 || text.charCodeAt(i + 2) === 40))
                ) {
                  cursor.segHasSubOrQuote = true;
                }
                i += 2;
              }
              continue;
            }
            // Trailing lone `\` at end of scanned range: emit literally and terminate cleanly in O(1).
            i += 1;
            break;
          }
          if (uc === 39 && !allowSingleQuotes) {
            i += 1;
            continue;
          }
          if (uc === 36) {
            const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
            const gEnd = ghaEndMap.get(i);
            const bEnd = next === 123 ? bracketEndMap.get(i) : undefined;
            if (
              (gEnd !== undefined && gEnd <= len) ||
              next === 40 ||
              (allowSingleQuotes && next === 39) ||
              next === 34 ||
              (bEnd !== undefined && bEnd <= len)
            ) {
              break;
            }
            i += 1;
            continue;
          }
          if (uc === 38 && !isSegmentSeparatorAt(text, i, len, backtickEndMap) && !isRedirStartAt(text, i, len)) {
            i += 1;
            continue;
          }
          break;
        }
        if (uc === 61 || uc === 58) cursor.segHasEqOrColon = true;
        else if (uc === 45) cursor.segHasDash = true;
        i += 1;
      }

      if (i > pieceStart) {
        const raw = text.slice(pieceStart, i);
        const decoded = hadEsc ? decodedOut + text.slice(flushStart, i) : raw;
        pieces.push({ kind: 'unquoted', rawStart: pieceStart, rawEnd: i, raw, decoded, unclosed: false, hadEscape: hadEsc });
      }
    }

    if (pieces.length > 0) {
      let wordDecoded = pieces.length === 1 ? (pieces[0]?.decoded ?? '') : '';
      if (pieces.length > 1) for (const p of pieces) wordDecoded += p.decoded;
      wordsBuf.push({ rawStart: wordStart, rawEnd: i, pieces, decoded: wordDecoded, unclosed: wordUnclosed });
    }
  }

  cursor.pos = i;
}

// ---------------------------------------------------------------------------
// 4. Shared Command-Context Resolver & Flag/Header/URI Classifiers
// ---------------------------------------------------------------------------

function extractBaseName(raw: string): string {
  if (raw.length === 0 || raw.length > 256) return '';
  const c0 = raw.charCodeAt(0);
  if (c0 === 36 || c0 === 96) return '';
  let s = raw;
  while (s.length > 0 && (s[0] === '(' || s[0] === '{' || s[0] === '!')) s = s.slice(1);
  const slash = s.lastIndexOf('/');
  return (slash >= 0 ? s.slice(slash + 1) : s).toLowerCase();
}

function isAsciiIdentStartCode(cc: number): boolean {
  return (cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || cc === 95;
}

function flagConsumesNextFromSets(
  tok: string,
  longFlags: ReadonlySet<string>,
  shortChars: ReadonlySet<string>,
): boolean {
  if (tok.startsWith('--')) return !tok.includes('=') && longFlags.has(tok.toLowerCase());
  if (tok.startsWith('-') && tok.length > 1) {
    for (let k = 1; k < tok.length; k += 1) {
      if (shortChars.has(tok[k] ?? '')) return k === tok.length - 1;
    }
  }
  return false;
}

function wrapperFlagConsumesNext(tok: string, spec: WrapperSpec): boolean {
  return flagConsumesNextFromSets(tok, spec.longFlags, spec.shortChars);
}

const MAX_VIRTUAL_EXPAND_DEPTH = 2;

function splitSimpleArgWords(str: string, envSplitMode = false): string[] {
  const out: string[] = [];
  const len = str.length;
  let i = 0;
  while (i < len) {
    while (i < len) {
      const c = str.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) { i += 1; continue; }
      if (envSplitMode && c === 92 /* \ */ && i + 1 < len && str.charCodeAt(i + 1) === 95 /* _ */) {
        i += 2;
        continue;
      }
      break;
    }
    if (i >= len) break;
    let word = '';
    while (i < len) {
      const c = str.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) break;
      if (envSplitMode && c === 92 /* \ */ && i + 1 < len && str.charCodeAt(i + 1) === 95 /* _ */) break;
      if (c === 39 /* ' */) {
        const close = str.indexOf("'", i + 1);
        if (close < 0) {
          word += str.slice(i + 1);
          i = len;
          break;
        }
        word += str.slice(i + 1, close);
        i = close + 1;
        continue;
      }
      if (c === 34 /* " */) {
        i += 1;
        let buf = '';
        let flush = i;
        while (i < len) {
          const dc = str.charCodeAt(i);
          if (dc === 92 && i + 1 < len) {
            const nxt = str.charCodeAt(i + 1);
            if (envSplitMode && nxt === 95 /* _ */) {
              buf += `${str.slice(flush, i)} `;
              flush = i + 2;
              i += 2;
              continue;
            }
            if (nxt === 34 || nxt === 92 || nxt === 36 || nxt === 96) {
              buf += str.slice(flush, i);
              flush = i + 1;
              i += 2;
              continue;
            }
            i += 2;
            continue;
          }
          if (dc === 34) break;
          i += 1;
        }
        word += buf + str.slice(flush, i);
        if (i < len) i += 1;
        continue;
      }
      if (c === 92 /* \ */) {
        if (i + 1 < len) {
          word += str[i + 1] ?? '';
          i += 2;
        } else {
          word += '\\';
          i += 1;
        }
        continue;
      }
      const chunkStart = i;
      while (i < len) {
        const uc = str.charCodeAt(i);
        if (uc === 32 || uc === 9 || uc === 10 || uc === 13 || uc === 39 || uc === 34 || uc === 92) break;
        i += 1;
      }
      word += str.slice(chunkStart, i);
    }
    out.push(word);
  }
  return out;
}

function resolveExpandedSubContext(
  virtualWords: string[],
  virtualOrigins: number[],
  payloadWordIdx: number,
  payloadEndVirtualIdx: number,
  trailingRealIdx: number,
  envSplitTarget: ScriptRunnerTarget | null,
  extraInitialTargets: readonly ScriptRunnerTarget[],
  expandDepth: number,
): SegmentContext {
  const subCtx = resolveSegmentContext(virtualWords, expandDepth + 1);
  const subScriptTargets = findScriptRunnerArgTargets(virtualWords, subCtx);

  let mappedEnvSplit: ScriptRunnerTarget | null = envSplitTarget;
  if (mappedEnvSplit === null && subCtx.envSplitString !== null) {
    const origEnvIdx = virtualOrigins[subCtx.envSplitString.wordIdx];
    if (origEnvIdx !== undefined && origEnvIdx !== payloadWordIdx) {
      mappedEnvSplit = {
        wordIdx: origEnvIdx,
        prefixLen: subCtx.envSplitString.prefixLen,
        ...(subCtx.envSplitString.isEnvSplit ? { isEnvSplit: true } : {}),
      };
    }
  }

  const mergedTargets: ScriptRunnerTarget[] = [];
  const seenWordIdx = new Set<number>();
  if (mappedEnvSplit !== null) {
    seenWordIdx.add(mappedEnvSplit.wordIdx);
  }
  for (const t of extraInitialTargets) {
    if (!seenWordIdx.has(t.wordIdx)) {
      seenWordIdx.add(t.wordIdx);
      mergedTargets.push(t);
    }
  }
  for (const t of subScriptTargets) {
    const origIdx = virtualOrigins[t.wordIdx];
    if (origIdx !== undefined && !seenWordIdx.has(origIdx)) {
      seenWordIdx.add(origIdx);
      mergedTargets.push({
        wordIdx: origIdx,
        prefixLen: origIdx === payloadWordIdx ? 0 : t.prefixLen,
        ...(t.isEnvSplit ? { isEnvSplit: true } : {}),
      });
    }
  }

  let pendingFlagTarget: PendingFlagTarget | null = null;
  let pendingEnvAssignWordIdx = -1;
  const lastPayloadVirtualIdx = payloadEndVirtualIdx - 1;
  if (
    trailingRealIdx >= 0 &&
    payloadEndVirtualIdx < virtualWords.length &&
    (lastPayloadVirtualIdx > subCtx.cmdIdx || (subCtx.sawContainerExec && lastPayloadVirtualIdx > 0))
  ) {
    const lastTok = virtualWords[lastPayloadVirtualIdx] ?? '';
    if (classifyPasswordFlag(lastTok, subCtx) === 'next') {
      pendingFlagTarget = { wordIdx: trailingRealIdx, kind: 'password' };
    } else if (classifyUserFlag(lastTok) === 'next') {
      pendingFlagTarget = { wordIdx: trailingRealIdx, kind: 'user' };
    } else if (classifyLongSecretFlag(lastTok) === 'next') {
      pendingFlagTarget = { wordIdx: trailingRealIdx, kind: 'long-secret' };
    } else if (isStandaloneContainerEnvFlag(lastTok, subCtx.isContainerEnvCtx)) {
      pendingEnvAssignWordIdx = trailingRealIdx;
    }
  }

  if (pendingFlagTarget === null && subCtx.pendingFlagTarget !== null) {
    const origPendingIdx = virtualOrigins[subCtx.pendingFlagTarget.wordIdx];
    if (origPendingIdx !== undefined && origPendingIdx !== payloadWordIdx) {
      pendingFlagTarget = {
        wordIdx: origPendingIdx,
        kind: subCtx.pendingFlagTarget.kind,
      };
    }
  }
  if (pendingEnvAssignWordIdx < 0 && subCtx.pendingEnvAssignWordIdx >= 0) {
    const origEnvAssignIdx = virtualOrigins[subCtx.pendingEnvAssignWordIdx];
    if (origEnvAssignIdx !== undefined && origEnvAssignIdx !== payloadWordIdx) {
      pendingEnvAssignWordIdx = origEnvAssignIdx;
    }
  }

  let mappedEvalOperandsStart = -1;
  let mappedEvalPrefixText = '';
  if (subCtx.evalOperandsStart >= 0) {
    const origEvalStart = virtualOrigins[subCtx.evalOperandsStart];
    if (origEvalStart !== undefined && origEvalStart !== payloadWordIdx) {
      mappedEvalOperandsStart = origEvalStart;
      mappedEvalPrefixText = subCtx.evalPrefixText;
    } else if (origEvalStart === payloadWordIdx && trailingRealIdx >= 0) {
      // `eval` operands span from inside `payloadWordIdx` into trailing real args:
      // preserve any nested `subCtx.evalPrefixText` + payload virtual operands as prefix,
      // and evaluate trailing real words starting at `trailingRealIdx` under full POSIX `eval` joining.
      const payloadEvalPrefix = virtualWords.slice(subCtx.evalOperandsStart, payloadEndVirtualIdx).join(' ');
      mappedEvalPrefixText =
        subCtx.evalPrefixText.length > 0 && payloadEvalPrefix.length > 0
          ? `${subCtx.evalPrefixText} ${payloadEvalPrefix}`
          : subCtx.evalPrefixText.length > 0
            ? subCtx.evalPrefixText
            : payloadEvalPrefix;
      mappedEvalOperandsStart = trailingRealIdx;
    }
  }

  const mappedCmdIdx = virtualOrigins[subCtx.cmdIdx] ?? payloadWordIdx;
  return {
    cmdIdx: mappedCmdIdx,
    cmdHead: subCtx.cmdHead,
    subCmd: subCtx.subCmd,
    isDockerLike: subCtx.isDockerLike,
    sawContainerExec: subCtx.sawContainerExec,
    isContainerEnvCtx: subCtx.isContainerEnvCtx,
    isRedisCli: subCtx.isRedisCli,
    isPasswordPContext: subCtx.isPasswordPContext,
    isHeuristicPasswordP: subCtx.isHeuristicPasswordP,
    envSplitString: mappedEnvSplit,
    extraScriptTargets: mergedTargets,
    fromVirtualExpansion: true,
    pendingFlagTarget,
    pendingEnvAssignWordIdx,
    evalOperandsStart: mappedEvalOperandsStart,
    evalPrefixText: mappedEvalPrefixText,
  };
}

function resolveSegmentContext(decodedWords: readonly string[], expandDepth = 0): SegmentContext {
  let idx = 0;
  let envSplitString: ScriptRunnerTarget | null = null;
  let sawContainerExec = false;
  let evalOperandsStart = -1;
  const n = decodedWords.length;

  while (idx < n) {
    const w = decodedWords[idx] ?? '';
    if (w.length === 0) { idx += 1; continue; }
    if (isAsciiIdentStartCode(w.charCodeAt(0)) && w.includes('=') && ENV_ASSIGN_PREFIX_RE.test(w)) {
      idx += 1;
      continue;
    }
    const lower = w.length <= 16 ? w.toLowerCase() : '';
    if (lower.length > 0 && SEGMENT_SYNTAX_WORDS.has(lower)) {
      idx += 1;
      if (lower === 'run') {
        while (idx < n && (decodedWords[idx] ?? '').startsWith('-')) idx += 1;
      } else if (lower === 'command' || lower === 'exec') {
        while (idx < n) {
          const fl = decodedWords[idx] ?? '';
          if (fl === '--') { idx += 1; break; }
          if (lower === 'command' && fl === '-p') { idx += 1; continue; }
          if (lower === 'exec' && fl === '-a') { idx += 2; continue; }
          if (lower === 'exec' && (fl === '-c' || fl === '-l')) { idx += 1; continue; }
          break;
        }
      }
      continue;
    }

    if (lower === 'eval') {
      // Skip consecutive leading `eval` wrappers and optional `--` in O(K) without extra recursion
      // (keeps `5000x eval + mysql` at ~2ms). All remaining operands are joined & scanned as one
      // POSIX script with exact edit-offset back-mapping in `scrubEvalOperands` / `scrubJsonEvalOperands`.
      let k = idx;
      while (k < n) {
        const kw = decodedWords[k] ?? '';
        if (kw.length === 4 && kw.toLowerCase() === 'eval') {
          k += 1;
          if (k < n && decodedWords[k] === '--') k += 1;
          continue;
        }
        break;
      }
      evalOperandsStart = k;
      break;
    }

    const base = extractBaseName(w);
    const spec = WRAPPER_SPECS[base];
    if (spec) {
      const wrapperWordIdx = idx;
      idx += 1;
      while (idx < n) {
        const tok = decodedWords[idx] ?? '';
        if (tok === '--') { idx += 1; break; }
        if (tok === '-' && base === 'env') { idx += 1; continue; }
        if (base === 'env') {
          const lowerTok = tok.length <= 32 ? tok.toLowerCase() : tok.slice(0, 16).toLowerCase();
          let splitPayload: string | null = null;
          let splitPayloadWordIdx = -1;
          let splitPrefixLen = 0;
          let trailingStartIdx = -1;

          if (lowerTok === '--split-string') {
            if (idx + 1 < n) {
              splitPayloadWordIdx = idx + 1;
              splitPayload = decodedWords[splitPayloadWordIdx] ?? '';
              splitPrefixLen = 0;
              trailingStartIdx = splitPayloadWordIdx + 1;
            }
            idx += 1;
          } else if (lowerTok.startsWith('--split-string=')) {
            splitPayloadWordIdx = idx;
            splitPayload = tok.slice(15);
            splitPrefixLen = 15;
            trailingStartIdx = idx + 1;
            idx += 1;
          } else if (tok.startsWith('-') && !tok.startsWith('--') && tok.length > 1) {
            for (let ci = 1; ci < tok.length; ci += 1) {
              const ch = tok[ci] ?? '';
              if (spec.shortChars.has(ch)) break; // e.g. `-uS` unsets `S`, NOT `-S`!
              if (ch === 'S') {
                if (ci === tok.length - 1) {
                  if (idx + 1 < n) {
                    splitPayloadWordIdx = idx + 1;
                    splitPayload = decodedWords[splitPayloadWordIdx] ?? '';
                    splitPrefixLen = 0;
                    trailingStartIdx = splitPayloadWordIdx + 1;
                  }
                  idx += 1;
                } else {
                  splitPayloadWordIdx = idx;
                  splitPayload = tok.slice(ci + 1);
                  splitPrefixLen = ci + 1;
                  trailingStartIdx = idx + 1;
                  idx += 1;
                }
                break;
              }
            }
          }

          if (splitPayload !== null) {
            const payloadHasScrubTrigger =
              splitPayload.length > 0 &&
              (/[ \t\r\n]/.test(splitPayload) ||
                splitPayload.includes('\\_') ||
                splitPayload.includes('=') ||
                splitPayload.includes(':') ||
                splitPayload.includes('-') ||
                splitPayload.includes('${'));
            const envTarget: ScriptRunnerTarget | null = payloadHasScrubTrigger
              ? { wordIdx: splitPayloadWordIdx, prefixLen: splitPrefixLen, isEnvSplit: true }
              : null;

            if (expandDepth < MAX_VIRTUAL_EXPAND_DEPTH && splitPayload.length > 0) {
              const splitTokens = splitSimpleArgWords(splitPayload, true);
              if (splitTokens.length > 0) {
                const virtualWords: string[] = ['env'];
                const virtualOrigins: number[] = [wrapperWordIdx];
                for (const st of splitTokens) {
                  virtualWords.push(st);
                  virtualOrigins.push(splitPayloadWordIdx);
                }
                const payloadEndVirtualIdx = virtualWords.length;
                const trailingRealIdx = trailingStartIdx >= 0 && trailingStartIdx < n ? trailingStartIdx : -1;
                if (trailingStartIdx >= 0) {
                  for (let t = trailingStartIdx; t < n; t += 1) {
                    virtualWords.push(decodedWords[t] ?? '');
                    virtualOrigins.push(t);
                  }
                }
                const expanded = resolveExpandedSubContext(
                  virtualWords,
                  virtualOrigins,
                  splitPayloadWordIdx,
                  payloadEndVirtualIdx,
                  trailingRealIdx,
                  envTarget,
                  [],
                  expandDepth,
                );
                if (sawContainerExec) {
                  expanded.sawContainerExec = true;
                  expanded.isContainerEnvCtx = true;
                }
                return expanded;
              }
            }
            envSplitString = envTarget;
            break;
          }
        }
        if (tok.startsWith('-') && tok.length > 1) {
          idx += 1;
          if (wrapperFlagConsumesNext(tok, spec) && idx < n) idx += 1;
          continue;
        }
        if (
          spec.allowsEnvAssign &&
          tok.length > 0 &&
          isAsciiIdentStartCode(tok.charCodeAt(0)) &&
          tok.includes('=') &&
          ENV_ASSIGN_PREFIX_RE.test(tok)
        ) {
          idx += 1;
          continue;
        }
        break;
      }
      if (spec.skipPositional && idx < n) idx += 1;
      continue;
    }

    if (base === 'docker' || base === 'podman' || base === 'nerdctl') {
      let k = idx + 1;
      while (k < n) {
        const tok = decodedWords[k] ?? '';
        if (tok === '--') { k += 1; break; }
        if (tok.startsWith('-')) {
          if (!tok.includes('=') && (DOCKER_GLOBAL_ARG_SHORT_FLAGS.has(tok) || DOCKER_GLOBAL_ARG_LONG_FLAGS.has(tok.toLowerCase()))) {
            k += 2;
          } else {
            k += 1;
          }
          continue;
        }
        break;
      }
      if (k < n && (decodedWords[k] ?? '').toLowerCase() === 'exec') {
        k += 1;
        while (k < n) {
          const tok = decodedWords[k] ?? '';
          if (tok === '--') { k += 1; break; }
          if (tok.startsWith('-') && tok.length > 1) {
            k += flagConsumesNextFromSets(tok, DOCKER_EXEC_LONG_FLAGS, DOCKER_EXEC_SHORT_CHARS) ? 2 : 1;
            continue;
          }
          break;
        }
        if (k < n) k += 1; // skip <container>
        if (k < n) {
          sawContainerExec = true;
          idx = k;
          continue;
        }
      }
      break;
    }

    if (base === 'kubectl') {
      let k = idx + 1;
      while (k < n) {
        const tok = decodedWords[k] ?? '';
        if (tok === '--') { k += 1; break; }
        if (tok.startsWith('-') && tok.length > 1) {
          k += flagConsumesNextFromSets(tok, KUBECTL_VALUE_LONG_FLAGS, KUBECTL_VALUE_SHORT_CHARS) ? 2 : 1;
          continue;
        }
        break;
      }
      if (k < n && (decodedWords[k] ?? '').toLowerCase() === 'exec') {
        k += 1;
        while (k < n) {
          const tok = decodedWords[k] ?? '';
          if (tok === '--') break;
          if (tok.startsWith('-') && tok.length > 1) {
            k += flagConsumesNextFromSets(tok, KUBECTL_VALUE_LONG_FLAGS, KUBECTL_VALUE_SHORT_CHARS) ? 2 : 1;
            continue;
          }
          break;
        }
        if (k < n && decodedWords[k] !== '--') k += 1; // skip <pod>
        while (k < n) {
          const tok = decodedWords[k] ?? '';
          if (tok === '--') { k += 1; break; }
          if (tok.startsWith('-') && tok.length > 1) {
            k += flagConsumesNextFromSets(tok, KUBECTL_VALUE_LONG_FLAGS, KUBECTL_VALUE_SHORT_CHARS) ? 2 : 1;
            continue;
          }
          break;
        }
        if (k < n) {
          idx = k;
          continue;
        }
      }
      break;
    }

    break;
  }

  const cmdIdx = idx;
  const cmdHead = extractBaseName(decodedWords[cmdIdx] ?? '');
  const isDockerLike = cmdHead === 'docker' || cmdHead === 'podman' || cmdHead === 'nerdctl';
  const isContainerEnvCtx =
    isDockerLike ||
    sawContainerExec ||
    cmdHead === 'buildah' ||
    cmdHead === 'kaniko' ||
    cmdHead === 'executor' ||
    cmdHead === 'docker-compose' ||
    cmdHead === 'podman-compose';
  const isRedisCli = cmdHead === 'redis-cli';
  let subCmd = '';
  let hasUserFlag = false;

  if (evalOperandsStart < 0) {
    for (let k = cmdIdx + 1; k < n; k += 1) {
      const tok = decodedWords[k] ?? '';
      if (tok.length === 0) continue;
      if (
        tok === '-u' || tok === '-U' || tok === '--user' || tok === '--username' ||
        tok.startsWith('--user=') || tok.startsWith('--username=') ||
        (tok.startsWith('-u') && !tok.startsWith('--') && tok.length > 2)
      ) {
        hasUserFlag = true;
      }
      if (subCmd.length === 0) {
        if (tok.startsWith('-')) {
          if (isDockerLike && !tok.includes('=') && (DOCKER_GLOBAL_ARG_SHORT_FLAGS.has(tok) || DOCKER_GLOBAL_ARG_LONG_FLAGS.has(tok.toLowerCase()))) {
            k += 1;
          }
        } else {
          subCmd = tok.toLowerCase();
        }
      }
    }
  }

  let isPasswordPContext = false;
  let isHeuristicPasswordP = false;
  if (isDockerLike) isPasswordPContext = subCmd === 'login';
  else if (CREDENTIALED_P_COMMANDS.has(cmdHead)) isPasswordPContext = true;
  else if (!NON_PASSWORD_P_COMMANDS.has(cmdHead) && hasUserFlag) {
    isPasswordPContext = true;
    isHeuristicPasswordP = true;
  }

  return {
    cmdIdx,
    cmdHead,
    subCmd,
    isDockerLike,
    sawContainerExec,
    isContainerEnvCtx,
    isRedisCli,
    isPasswordPContext,
    isHeuristicPasswordP,
    envSplitString,
    extraScriptTargets: [],
    fromVirtualExpansion: false,
    pendingFlagTarget: null,
    pendingEnvAssignWordIdx: -1,
    evalOperandsStart,
    evalPrefixText: '',
  };
}

function findScriptRunnerArgTargets(decodedWords: readonly string[], segCtx: SegmentContext): ScriptRunnerTarget[] {
  if (segCtx.fromVirtualExpansion) {
    const out: ScriptRunnerTarget[] = [];
    if (segCtx.envSplitString !== null) out.push(segCtx.envSplitString);
    for (const t of segCtx.extraScriptTargets) out.push(t);
    return out;
  }
  if (segCtx.envSplitString !== null) return [segCtx.envSplitString];
  const n = decodedWords.length;

  if (SHELL_INTERPRETERS.has(segCtx.cmdHead)) {
    let sawC = false;
    let k = segCtx.cmdIdx + 1;
    while (k < n) {
      const tok = decodedWords[k] ?? '';
      if (tok === '--' || tok === '-') { k += 1; break; }
      if (tok === '-o' || tok === '+o' || tok === '--rcfile' || tok === '--init-file') { k += 2; continue; }
      if (tok.startsWith('--')) { k += 1; continue; }
      if (tok.startsWith('+') && tok.length > 1) {
        const body = tok.slice(1);
        k += body.endsWith('o') || body.endsWith('O') ? 2 : 1;
        continue;
      }
      if (tok.startsWith('-') && tok.length > 1) {
        let consumesNext = false;
        for (let ci = 1; ci < tok.length; ci += 1) {
          const ch = tok[ci] ?? '';
          if (ch === 'o' || ch === 'O') { if (ci === tok.length - 1) consumesNext = true; break; }
          if (ch === 'c') sawC = true;
        }
        k += consumesNext ? 2 : 1;
        continue;
      }
      break;
    }
    return sawC && k < n ? [{ wordIdx: k, prefixLen: 0 }] : [];
  }

  if (segCtx.cmdHead === 'su') {
    for (let k = segCtx.cmdIdx + 1; k < n; k += 1) {
      const tok = decodedWords[k] ?? '';
      if (tok === '--') break;
      const lowerTok = tok.length <= 24 ? tok.toLowerCase() : tok.slice(0, 20).toLowerCase();
      if (lowerTok === '--command' || lowerTok === '--session-command') {
        return k + 1 < n ? [{ wordIdx: k + 1, prefixLen: 0 }] : [];
      }
      if (lowerTok.startsWith('--command=')) {
        return [{ wordIdx: k, prefixLen: 10 }];
      }
      if (lowerTok.startsWith('--session-command=')) {
        return [{ wordIdx: k, prefixLen: 18 }];
      }
      if (tok.startsWith('--')) {
        if (!tok.includes('=') && SU_VALUE_LONG_FLAGS.has(lowerTok)) k += 1;
        continue;
      }
      if (tok.startsWith('-') && tok.length > 1) {
        for (let ci = 1; ci < tok.length; ci += 1) {
          const ch = tok[ci] ?? '';
          if (ch === 'c') {
            if (ci === tok.length - 1) {
              return k + 1 < n ? [{ wordIdx: k + 1, prefixLen: 0 }] : [];
            }
            return [{ wordIdx: k, prefixLen: ci + 1 }];
          }
          if (SU_VALUE_SHORT_CHARS.has(ch)) {
            if (ci === tok.length - 1) k += 1;
            break;
          }
        }
      }
    }
  }
  return [];
}

function isSensitiveCliLongFlag(flagName: string): boolean {
  const norm = flagName.trim().toLowerCase().replace(/-/g, '_');
  if (
    norm.length === 0 || norm.endsWith('_stdin') || norm.endsWith('_prompt') ||
    norm === 'ask_pass' || norm === 'askpass' || norm === 'no_password' || norm === 'no_auth'
  ) {
    return false;
  }
  return EXTRA_SENSITIVE_CLI_LONG_FLAGS.has(norm) || norm.endsWith('_bearer') || isSensitiveEnvKey(flagName);
}

function classifyPasswordFlag(decoded: string, segCtx: SegmentContext): 'next' | { prefixLen: number } | null {
  if (segCtx.isPasswordPContext) {
    if (decoded === '-p' || decoded === '-P') return 'next';
    if (decoded.length > 2 && !decoded.startsWith('--')) {
      if (decoded.startsWith('-p') || decoded.startsWith('-P')) {
        return { prefixLen: decoded[2] === '=' ? 3 : 2 };
      }
      if (decoded.charCodeAt(0) === 45 /* - */) {
        if (segCtx.cmdHead === 'mysql' || segCtx.cmdHead === 'mariadb') {
          const maxScan = Math.min(decoded.length, 15);
          for (let k = 1; k < maxScan; k += 1) {
            const cc = decoded.charCodeAt(k);
            if (cc === 112 /* p */) {
              if (k === decoded.length - 1) return 'next';
              return { prefixLen: decoded.charCodeAt(k + 1) === 61 /* = */ ? k + 2 : k + 1 };
            }
            if (!isMysqlBoolShortCode(cc)) break;
          }
        } else if (segCtx.cmdHead === 'sshpass') {
          const maxScan = Math.min(decoded.length, 9);
          for (let k = 1; k < maxScan; k += 1) {
            const cc = decoded.charCodeAt(k);
            if (cc === 112 /* p */) {
              if (k === decoded.length - 1) return 'next';
              return { prefixLen: decoded.charCodeAt(k + 1) === 61 /* = */ ? k + 2 : k + 1 };
            }
            if (cc !== 118 /* v */) break;
          }
        }
      }
    }
  }
  if (segCtx.isRedisCli) {
    if (decoded === '-a') return 'next';
    if (decoded.length > 2 && !decoded.startsWith('--') && decoded.startsWith('-a')) {
      return { prefixLen: decoded[2] === '=' ? 3 : 2 };
    }
  }
  return null;
}

function classifyUserFlag(decoded: string): 'next' | { prefixLen: number } | null {
  if (decoded === '-u' || decoded === '-U' || decoded === '--user' || decoded === '--proxy-user') return 'next';
  if (decoded.startsWith('--user=')) return { prefixLen: 7 };
  if (decoded.startsWith('--proxy-user=')) return { prefixLen: 13 };
  if (decoded.startsWith('-') && !decoded.startsWith('--') && decoded.length >= 3) {
    for (let k = 1; k < decoded.length; k += 1) {
      const ch = decoded[k] ?? '';
      if (ch === 'u' || ch === 'U') return k === decoded.length - 1 ? 'next' : { prefixLen: k + 1 };
      if (!CURL_BOOLEAN_SHORT_FLAGS.has(ch)) return null;
    }
  }
  return null;
}

function classifyLongSecretFlag(decoded: string): 'next' | { eqIdx: number } | null {
  if (!decoded.startsWith('--') || decoded.length <= 2) return null;
  const eqIdx = decoded.indexOf('=');
  const flagName = eqIdx >= 0 ? decoded.slice(2, eqIdx) : decoded.slice(2);
  if (!FLAG_NAME_RE.test(flagName) || !isSensitiveCliLongFlag(flagName)) return null;
  return eqIdx >= 0 ? { eqIdx } : 'next';
}

function matchSensitiveHeader(
  decoded: string,
  cmdHead: string,
  hasQuoteOrSpaceAfterColon: boolean,
): { isAuthHeader: boolean; colonIdx: number } | null {
  if (cmdHead === 'from') return null;
  let offset = 0;
  if (decoded.charCodeAt(0) === 45 /* - */) {
    if (decoded.charCodeAt(1) === 45 /* - */ && decoded.length >= 10) {
      const lowerPrefix = decoded.slice(0, 15).toLowerCase();
      if (lowerPrefix.startsWith('--header=')) {
        offset = 9;
      } else if (lowerPrefix.startsWith('--proxy-header=')) {
        offset = 15;
      }
      while (offset > 0 && offset < decoded.length && (decoded[offset] === ' ' || decoded[offset] === '\t')) {
        offset += 1;
      }
    } else if (decoded.length > 3 && decoded.charCodeAt(1) !== 45) {
      for (let k = 1; k < decoded.length - 1; k += 1) {
        const ch = decoded[k] ?? '';
        if (ch === 'H') {
          let afterH = k + 1;
          while (afterH < decoded.length && (decoded[afterH] === ' ' || decoded[afterH] === '\t')) {
            afterH += 1;
          }
          if (afterH < decoded.length) {
            const nextCode = decoded.charCodeAt(afterH);
            if ((nextCode >= 65 && nextCode <= 90) || (nextCode >= 97 && nextCode <= 122)) {
              offset = afterH;
            }
          }
          break;
        }
        if (!CURL_BOOLEAN_SHORT_FLAGS.has(ch)) break;
      }
    }
  }
  const h0 = decoded.charCodeAt(offset);
  if (!((h0 >= 65 && h0 <= 90) || (h0 >= 97 && h0 <= 122))) return null;
  const colonIdx = decoded.indexOf(':', offset);
  if (colonIdx <= offset || decoded.startsWith('//', colonIdx + 1)) return null;
  const headerName = decoded.slice(offset, colonIdx);
  if (!HEADER_NAME_RE.test(headerName)) return null;
  if (/^(?:proxy-)?authorization$/i.test(headerName)) return { isAuthHeader: true, colonIdx };
  if (
    isSensitiveEnvKey(headerName) &&
    (offset > 0 || hasQuoteOrSpaceAfterColon || UNQUOTED_TIGHT_HEADER_NAME_RE.test(headerName) || HTTP_CLIENT_COMMANDS.has(cmdHead))
  ) {
    return { isAuthHeader: false, colonIdx };
  }
  return null;
}

function findHeaderValueOffset(decoded: string, hMatch: { isAuthHeader: boolean; colonIdx: number }): { valIdx: number; allowAuthPrefix: boolean } {
  let valIdx = hMatch.colonIdx + 1;
  while (valIdx < decoded.length && (decoded[valIdx] === ' ' || decoded[valIdx] === '\t')) valIdx += 1;
  let hadScheme = false;
  if (hMatch.isAuthHeader) {
    const sm = AUTH_SCHEME_PREFIX_RE.exec(decoded.slice(valIdx));
    if (sm) {
      valIdx += sm[0].length;
      hadScheme = true;
      while (valIdx < decoded.length && (decoded[valIdx] === ' ' || decoded[valIdx] === '\t')) valIdx += 1;
    }
  }
  return { valIdx, allowAuthPrefix: !hadScheme && !hMatch.isAuthHeader };
}

function isContainerBoolShortCode(cc: number): boolean {
  return (
    cc === 105 /* i */ ||
    cc === 116 /* t */ ||
    cc === 100 /* d */ ||
    cc === 80 /* P */ ||
    cc === 84 /* T */
  );
}

function isMysqlBoolShortCode(cc: number): boolean {
  return (
    cc === 66 /* B */ ||
    cc === 115 /* s */ ||
    cc === 78 /* N */ ||
    cc === 114 /* r */ ||
    cc === 118 /* v */ ||
    cc === 102 /* f */ ||
    cc === 105 /* i */ ||
    cc === 113 /* q */ ||
    cc === 116 /* t */ ||
    cc === 72 /* H */ ||
    cc === 88 /* X */ ||
    cc === 69 /* E */ ||
    cc === 71 /* G */
  );
}

function matchAttachedContainerEnvFlag(
  decoded: string,
  isContainerCtx: boolean,
): { key: string; valOffset: number } | null {
  if (decoded.charCodeAt(0) !== 45 /* - */) return null;
  let prefixLen = 0;
  if (decoded.charCodeAt(1) === 45 /* - */) {
    const lowerPrefix = decoded.slice(0, 12).toLowerCase();
    if (lowerPrefix.startsWith('--build-arg=')) {
      prefixLen = 12;
    } else if (isContainerCtx && lowerPrefix.startsWith('--env=')) {
      prefixLen = 6;
    } else {
      return null;
    }
  } else if (isContainerCtx && decoded.length > 4) {
    const maxScan = Math.min(decoded.length, 9);
    for (let k = 1; k < maxScan; k += 1) {
      const cc = decoded.charCodeAt(k);
      if (cc === 101 /* e */) {
        let afterE = k + 1;
        if (afterE < decoded.length && decoded.charCodeAt(afterE) === 61 /* = */) {
          afterE += 1;
        }
        if (afterE < decoded.length && isAsciiIdentStartCode(decoded.charCodeAt(afterE))) {
          prefixLen = afterE;
        }
        break;
      }
      if (!isContainerBoolShortCode(cc)) break;
    }
    if (prefixLen === 0) return null;
  } else {
    return null;
  }
  const eqIdx = decoded.indexOf('=', prefixLen);
  if (eqIdx <= prefixLen + 1 || eqIdx - prefixLen > 64) return null;
  const key = decoded.slice(prefixLen, eqIdx);
  if (!IDENT_KEY_RE.test(key) || !isSensitiveEnvKey(key)) return null;
  return { key, valOffset: eqIdx + 1 };
}

function scrubCredentialedUrisWithQuoteCtx(rawStr: string, qCtx: QuoteContext): string {
  if (!rawStr.includes('://') || !rawStr.includes('@')) return rawStr;
  const matches = findCredentialedUris(rawStr);
  if (matches.length === 0) return rawStr;
  let out = '';
  let cursor = 0;
  let changed = false;
  for (const m of matches) {
    if (m.passwordStart < cursor) continue;
    if (m.isSafe && isSafeRawInnerValue(m.password, qCtx, false)) continue;
    out += `${rawStr.slice(cursor, m.passwordStart)}[REDACTED]`;
    cursor = m.passwordEnd;
    changed = true;
  }
  return changed ? `${out}${rawStr.slice(cursor)}` : rawStr;
}

// ---------------------------------------------------------------------------
// 5. JSON Exec-Form Fast Path (`RUN [...]` / JSON string arrays)
// ---------------------------------------------------------------------------

function findTrailingContinuation(
  text: string,
  lineStart: number,
  lineEnd: number,
  escapeCode: number,
): number {
  let idx = lineEnd - 1;
  while (idx >= lineStart && (text.charCodeAt(idx) === 32 || text.charCodeAt(idx) === 9)) {
    idx -= 1;
  }
  if (idx >= lineStart && text.charCodeAt(idx) === escapeCode) {
    let count = 0;
    let p = idx;
    while (p >= lineStart && text.charCodeAt(p) === escapeCode) {
      count += 1;
      p -= 1;
    }
    if (count % 2 === 1) return idx;
  }
  return -1;
}

function matchBuildKitLineContinuation(
  text: string,
  pos: number,
  limit: number,
  allowedEscapeCode: number | null,
): { nextLineStart: number; escapeCode: number } | null {
  const c = text.charCodeAt(pos);
  if (c !== 92 /* \ */ && c !== 96 /* ` */) return null;
  if (allowedEscapeCode !== null && c !== allowedEscapeCode) return null;
  let k = pos + 1;
  while (k < limit && (text.charCodeAt(k) === 32 || text.charCodeAt(k) === 9)) k += 1;
  if (k < limit && text.charCodeAt(k) === 13) k += 1;
  if (k < limit && text.charCodeAt(k) === 10) {
    return { nextLineStart: k + 1, escapeCode: c };
  }
  return null;
}

/**
 * Strictly O(N) BuildKit-aware prefix scanner locating the opening `[` of a JSON exec-form
 * Dockerfile instruction (`RUN`, `CMD`, `ENTRYPOINT`, `SHELL`) or bare JSON string array.
 * Handles `\` and `` ` `` (`# escape=\``) continuations before `[`, intervening blank and `# comment`
 * lines, and quoted flag values containing spaces (e.g. `--mount=type=secret,id="my sec"`).
 */
function findJsonExecArrayStart(
  text: string,
  trimEnd: number,
): { arrStart: number; prefixEscapeCode: number | null } | null {
  let i = 0;
  while (i < trimEnd && (text.charCodeAt(i) === 32 || text.charCodeAt(i) === 9)) i += 1;
  if (i >= trimEnd) return null;
  if (text.charCodeAt(i) === 91 /* [ */) {
    return { arrStart: i, prefixEscapeCode: null };
  }

  // Match optional instruction keyword (`RUN`, `CMD`, `ENTRYPOINT`, `SHELL`).
  const kwStart = i;
  while (i < trimEnd) {
    const c = text.charCodeAt(i);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) i += 1;
    else break;
  }
  const kwLen = i - kwStart;
  if (kwLen !== 3 && kwLen !== 5 && kwLen !== 10) return null;
  const kw = text.slice(kwStart, i).toUpperCase();
  if (kw !== 'RUN' && kw !== 'CMD' && kw !== 'ENTRYPOINT' && kw !== 'SHELL') return null;

  // Must be followed by horizontal whitespace or a BuildKit line continuation.
  if (i >= trimEnd) return null;
  const afterKw = text.charCodeAt(i);
  if (afterKw !== 32 && afterKw !== 9 && afterKw !== 92 && afterKw !== 96) return null;

  let prefixEscapeCode: number | null = null;
  while (i < trimEnd) {
    while (i < trimEnd && (text.charCodeAt(i) === 32 || text.charCodeAt(i) === 9)) i += 1;
    if (i >= trimEnd) return null;

    const c = text.charCodeAt(i);
    if (c === 91 /* [ */) {
      return { arrStart: i, prefixEscapeCode };
    }

    const cont = matchBuildKitLineContinuation(text, i, trimEnd, prefixEscapeCode);
    if (cont !== null) {
      prefixEscapeCode = cont.escapeCode;
      i = cont.nextLineStart;
      // Skip any intervening blank lines and `# comment` lines inside the continued instruction.
      while (i < trimEnd) {
        let p = i;
        while (p < trimEnd && (text.charCodeAt(p) === 32 || text.charCodeAt(p) === 9)) p += 1;
        if (p < trimEnd && (text.charCodeAt(p) === 10 || text.charCodeAt(p) === 13)) {
          const nl = text.indexOf('\n', p);
          i = nl < 0 || nl >= trimEnd ? trimEnd : nl + 1;
          continue;
        }
        if (p < trimEnd && text.charCodeAt(p) === 35 /* # */) {
          const nl = text.indexOf('\n', p + 1);
          i = nl < 0 || nl >= trimEnd ? trimEnd : nl + 1;
          continue;
        }
        i = p;
        break;
      }
      continue;
    }

    // BuildKit instruction flag (`--flag` or `--flag=val`, supporting quoted values with spaces).
    if (c === 45 /* - */ && i + 1 < trimEnd && text.charCodeAt(i + 1) === 45 /* - */) {
      let k = i + 2;
      if (k >= trimEnd) return null;
      const f0 = text.charCodeAt(k);
      if (!((f0 >= 65 && f0 <= 90) || (f0 >= 97 && f0 <= 122))) return null;
      k += 1;
      while (k < trimEnd) {
        const fc = text.charCodeAt(k);
        if (
          (fc >= 65 && fc <= 90) ||
          (fc >= 97 && fc <= 122) ||
          (fc >= 48 && fc <= 57) ||
          fc === 95 ||
          fc === 45
        ) {
          k += 1;
        } else {
          break;
        }
      }
      if (k < trimEnd && text.charCodeAt(k) === 61 /* = */) {
        k += 1;
        let inDq = false;
        let inSq = false;
        while (k < trimEnd) {
          const vc = text.charCodeAt(k);
          if (inDq) {
            if (vc === 92 && k + 1 < trimEnd) { k += 2; continue; }
            if (vc === 34) inDq = false;
            k += 1;
            continue;
          }
          if (inSq) {
            if (vc === 39) inSq = false;
            k += 1;
            continue;
          }
          if (vc === 34) { inDq = true; k += 1; continue; }
          if (vc === 39) { inSq = true; k += 1; continue; }
          if (vc === 32 || vc === 9 || vc === 10 || vc === 13 || vc === 91) break;
          if (
            (vc === 92 || vc === 96) &&
            matchBuildKitLineContinuation(text, k, trimEnd, prefixEscapeCode) !== null
          ) {
            break;
          }
          k += 1;
        }
        if (inDq || inSq) return null;
      }
      if (k === i + 2) return null;
      if (k < trimEnd) {
        const delim = text.charCodeAt(k);
        if (delim !== 32 && delim !== 9 && delim !== 91 && delim !== 92 && delim !== 96) {
          return null;
        }
      }
      i = k;
      continue;
    }

    return null;
  }

  return null;
}

function prepareJsonExecArray(
  arrSlice: string,
  escapeCode: number,
): {
  cleanJson: string;
  segments: Array<{ start: number; end: number }>;
} {
  if (!arrSlice.includes('\n')) {
    return { cleanJson: arrSlice, segments: [{ start: 0, end: arrSlice.length }] };
  }
  const segments: Array<{ start: number; end: number }> = [];
  const cleanParts: string[] = [];
  const len = arrSlice.length;
  let lineStart = 0;

  while (lineStart < len) {
    let nl = arrSlice.indexOf('\n', lineStart);
    const hasMore = nl >= 0;
    if (nl < 0) nl = len;
    const lineContentEnd = nl > lineStart && arrSlice.charCodeAt(nl - 1) === 13 ? nl - 1 : nl;
    let firstNonWs = lineStart;
    while (firstNonWs < lineContentEnd) {
      const ch = arrSlice.charCodeAt(firstNonWs);
      if (ch === 32 || ch === 9) firstNonWs += 1;
      else break;
    }
    if (firstNonWs < lineContentEnd && arrSlice.charCodeAt(firstNonWs) !== 35 /* # */) {
      const contIdx = findTrailingContinuation(arrSlice, lineStart, lineContentEnd, escapeCode);
      const segEnd = contIdx >= 0 ? contIdx : lineContentEnd;
      segments.push({ start: lineStart, end: segEnd });
      cleanParts.push(arrSlice.slice(lineStart, segEnd));
      if (contIdx < 0 && hasMore) cleanParts.push('\n');
    }
    lineStart = hasMore ? nl + 1 : len;
  }

  return { cleanJson: cleanParts.join(''), segments };
}

function extractJsonStringSpans(
  arrSlice: string,
  segments: ReadonlyArray<{ start: number; end: number }>,
): Array<{ start: number; end: number }> {
  const spans: Array<{ start: number; end: number }> = [];
  let inString = false;
  let spanStart = -1;

  for (const seg of segments) {
    for (let i = seg.start; i < seg.end; i += 1) {
      const c = arrSlice.charCodeAt(i);
      if (inString) {
        if (c === 92 /* \ */) {
          if (i + 1 < seg.end) i += 1;
          continue;
        }
        if (c === 34 /* " */) {
          inString = false;
          spans.push({ start: spanStart, end: i + 1 });
        }
      } else if (c === 34 /* " */) {
        inString = true;
        spanStart = i;
      }
    }
  }
  return spans;
}

function scrubJsonUserCredArg(arg: string, prefixLen: number, isDockerUidGidCtx: boolean): string {
  const payload = arg.slice(prefixLen);
  const colonIdx = payload.indexOf(':');
  if (colonIdx < 0) return arg;
  const userPart = payload.slice(0, colonIdx);
  const passPart = payload.slice(colonIdx + 1);
  if (passPart.length === 0) return arg;
  if (KNOWN_URI_SCHEME_RE.test(userPart) && passPart.startsWith('//')) return arg;
  if (isDockerUidGidCtx && /^\d+:\d+$/.test(payload)) return arg;
  return isSafeRawInnerValue(passPart, "'", false) ? arg : `${arg.slice(0, prefixLen + colonIdx + 1)}[REDACTED]`;
}

function hasJsonEmbeddedSub(arg: string): boolean {
  return arg.includes('$(') || arg.includes('${') || arg.includes('`');
}

function tryScrubJsonExecForm(text: string, depth: number, budget: ScrubBudget): string | null {
  let trimEnd = text.length;
  while (trimEnd > 0) {
    const c = text.charCodeAt(trimEnd - 1);
    if (c === 32 || c === 9 || c === 10 || c === 13) trimEnd -= 1;
    else break;
  }
  if (trimEnd === 0 || text.charCodeAt(trimEnd - 1) !== 93 || !text.includes('[') || !text.includes('"')) return null;

  const prefixInfo = findJsonExecArrayStart(text, trimEnd);
  if (prefixInfo === null) return null;
  const arrStart = prefixInfo.arrStart;
  const arrSlice = text.slice(arrStart, trimEnd);

  const primaryEscape = prefixInfo.prefixEscapeCode ?? 92;
  let prepared = prepareJsonExecArray(arrSlice, primaryEscape);
  let parsed: unknown;
  try {
    parsed = JSON.parse(prepared.cleanJson);
  } catch {
    if (primaryEscape === 92 && arrSlice.includes('\n') && arrSlice.includes('`')) {
      prepared = prepareJsonExecArray(arrSlice, 96);
      try {
        parsed = JSON.parse(prepared.cleanJson);
      } catch {
        return null;
      }
    } else {
      return null;
    }
  }
  if (!Array.isArray(parsed) || parsed.length === 0 || !parsed.every((el) => typeof el === 'string')) return null;

  const origArgv = parsed as string[];
  const newArgv = [...origArgv];
  const segCtx = resolveSegmentContext(origArgv);
  const scriptTargetByIdx = new Map<number, ScriptRunnerTarget>();
  for (const t of findScriptRunnerArgTargets(origArgv, segCtx)) {
    scriptTargetByIdx.set(t.wordIdx, t);
  }
  let changed = false;

  for (let k = 0; k < newArgv.length; k += 1) {
    const arg = newArgv[k] ?? '';
    if (arg.length === 0) continue;

    const scriptTarget = scriptTargetByIdx.get(k);
    if (scriptTarget !== undefined) {
      const scriptPrefixLen = scriptTarget.prefixLen;
      if (scriptPrefixLen === 0) {
        const scrubbed =
          scriptTarget.isEnvSplit && arg.includes('\\_')
            ? scrubEnvSplitPayload(arg, depth, budget)
            : scrubInlineSecretsInternal(arg, depth + 1, budget);
        if (scrubbed !== arg) { newArgv[k] = scrubbed; changed = true; }
      } else {
        const suffix = arg.slice(scriptPrefixLen);
        const scrubbed =
          scriptTarget.isEnvSplit && suffix.includes('\\_')
            ? scrubEnvSplitPayload(suffix, depth, budget)
            : scrubInlineSecretsInternal(suffix, depth + 1, budget);
        if (scrubbed !== suffix) { newArgv[k] = arg.slice(0, scriptPrefixLen) + scrubbed; changed = true; }
      }
      if (segCtx.evalOperandsStart > k && k >= segCtx.cmdIdx) {
        if (scrubJsonEvalOperands(newArgv, segCtx.evalOperandsStart, depth, budget, segCtx.evalPrefixText)) changed = true;
        break;
      }
      continue;
    }

    if (segCtx.evalOperandsStart >= 0 && k >= segCtx.cmdIdx) {
      if (segCtx.evalOperandsStart < newArgv.length) {
        if (scrubJsonEvalOperands(newArgv, segCtx.evalOperandsStart, depth, budget, segCtx.evalPrefixText)) changed = true;
      }
      break;
    }

    const isDockerUidGidCtx =
      (segCtx.isDockerLike && segCtx.subCmd !== 'login') ||
      (segCtx.sawContainerExec && k < segCtx.cmdIdx);

    if (segCtx.pendingFlagTarget !== null && segCtx.pendingFlagTarget.wordIdx === k) {
      const kind = segCtx.pendingFlagTarget.kind;
      if (kind === 'user') {
        let cur = scrubJsonUserCredArg(arg, 0, isDockerUidGidCtx);
        if (hasJsonEmbeddedSub(cur)) {
          cur = scrubInlineSecretsInternal(cur, depth + 1, budget);
        }
        if (cur !== arg) { newArgv[k] = cur; changed = true; }
      } else {
        const allowAuth = kind === 'long-secret';
        if (!(kind === 'password' && segCtx.isHeuristicPasswordP && PORT_MAPPING_RE.test(arg))) {
          if (!isSafeRawInnerValue(arg, "'", allowAuth)) {
            newArgv[k] = '[REDACTED]';
            changed = true;
          } else if (hasJsonEmbeddedSub(arg)) {
            const scrubbed = scrubInlineSecretsInternal(arg, depth + 1, budget);
            if (scrubbed !== arg) { newArgv[k] = scrubbed; changed = true; }
          }
        }
      }
      continue;
    }

    const pMatch = classifyPasswordFlag(arg, segCtx);
    if (pMatch === 'next' && k + 1 < newArgv.length) {
      const nv = newArgv[k + 1] ?? '';
      if (nv.length > 0 && !(segCtx.isHeuristicPasswordP && PORT_MAPPING_RE.test(nv))) {
        if (!isSafeRawInnerValue(nv, "'", false)) {
          newArgv[k + 1] = '[REDACTED]'; changed = true;
        } else if (hasJsonEmbeddedSub(nv)) {
          const scrubbed = scrubInlineSecretsInternal(nv, depth + 1, budget);
          if (scrubbed !== nv) { newArgv[k + 1] = scrubbed; changed = true; }
        }
      }
      k += 1; continue;
    }
    if (pMatch !== null && pMatch !== 'next') {
      const val = arg.slice(pMatch.prefixLen);
      if (val.length > 0 && !(segCtx.isHeuristicPasswordP && PORT_MAPPING_RE.test(val))) {
        if (!isSafeRawInnerValue(val, "'", false)) {
          newArgv[k] = `${arg.slice(0, pMatch.prefixLen)}[REDACTED]`; changed = true;
        } else if (hasJsonEmbeddedSub(val)) {
          const scrubbed = scrubInlineSecretsInternal(val, depth + 1, budget);
          if (scrubbed !== val) { newArgv[k] = arg.slice(0, pMatch.prefixLen) + scrubbed; changed = true; }
        }
      }
      continue;
    }

    const uMatch = classifyUserFlag(arg);
    if (uMatch === 'next' && k + 1 < newArgv.length) {
      const nv = newArgv[k + 1] ?? '';
      let cur = scrubJsonUserCredArg(nv, 0, isDockerUidGidCtx);
      if (hasJsonEmbeddedSub(cur)) {
        cur = scrubInlineSecretsInternal(cur, depth + 1, budget);
      }
      if (cur !== nv) { newArgv[k + 1] = cur; changed = true; }
      k += 1; continue;
    }
    if (uMatch !== null && uMatch !== 'next') {
      let cur = scrubJsonUserCredArg(arg, uMatch.prefixLen, isDockerUidGidCtx);
      if (hasJsonEmbeddedSub(cur)) {
        const suffix = cur.slice(uMatch.prefixLen);
        const scrubbed = scrubInlineSecretsInternal(suffix, depth + 1, budget);
        if (scrubbed !== suffix) cur = cur.slice(0, uMatch.prefixLen) + scrubbed;
      }
      if (cur !== arg) { newArgv[k] = cur; changed = true; }
      continue;
    }

    const lMatch = classifyLongSecretFlag(arg);
    if (lMatch === 'next' && k + 1 < newArgv.length) {
      const nv = newArgv[k + 1] ?? '';
      if (nv.length > 0) {
        if (!isSafeRawInnerValue(nv, "'", true)) {
          newArgv[k + 1] = '[REDACTED]'; changed = true;
        } else if (hasJsonEmbeddedSub(nv)) {
          const scrubbed = scrubInlineSecretsInternal(nv, depth + 1, budget);
          if (scrubbed !== nv) { newArgv[k + 1] = scrubbed; changed = true; }
        }
      }
      k += 1; continue;
    }
    if (lMatch !== null && lMatch !== 'next') {
      const val = arg.slice(lMatch.eqIdx + 1);
      if (val.length > 0) {
        if (!isSafeRawInnerValue(val, "'", true)) {
          newArgv[k] = `${arg.slice(0, lMatch.eqIdx + 1)}[REDACTED]`; changed = true;
        } else if (hasJsonEmbeddedSub(val)) {
          const scrubbed = scrubInlineSecretsInternal(val, depth + 1, budget);
          if (scrubbed !== val) { newArgv[k] = arg.slice(0, lMatch.eqIdx + 1) + scrubbed; changed = true; }
        }
      }
      continue;
    }

    const envFlagMatch = matchAttachedContainerEnvFlag(arg, segCtx.isContainerEnvCtx);
    if (envFlagMatch !== null) {
      const val = arg.slice(envFlagMatch.valOffset);
      if (val.length > 0) {
        if (!isSafeRawInnerValue(val, "'", true)) {
          newArgv[k] = `${arg.slice(0, envFlagMatch.valOffset)}[REDACTED]`;
          changed = true;
        } else if (hasJsonEmbeddedSub(val)) {
          const scrubbed = scrubInlineSecretsInternal(val, depth + 1, budget);
          if (scrubbed !== val) {
            newArgv[k] = arg.slice(0, envFlagMatch.valOffset) + scrubbed;
            changed = true;
          }
        }
      }
      continue;
    }

    const eqIdx = arg.indexOf('=');
    if (eqIdx > 1 && eqIdx <= 64) {
      const key = arg.slice(0, eqIdx);
      const val = arg.slice(eqIdx + 1);
      if (IDENT_KEY_RE.test(key) && isSensitiveEnvKey(key)) {
        if (val.length > 0) {
          if (!isSafeRawInnerValue(val, "'", true)) {
            newArgv[k] = `${key}=[REDACTED]`; changed = true;
          } else if (hasJsonEmbeddedSub(val)) {
            const scrubbed = scrubInlineSecretsInternal(val, depth + 1, budget);
            if (scrubbed !== val) { newArgv[k] = `${key}=${scrubbed}`; changed = true; }
          }
        }
        continue;
      }
    }

    const hMatch = matchSensitiveHeader(arg, segCtx.cmdHead, true);
    if (hMatch !== null) {
      const { valIdx, allowAuthPrefix } = findHeaderValueOffset(arg, hMatch);
      const val = arg.slice(valIdx);
      if (val.length > 0) {
        if (!isSafeRawInnerValue(val, "'", allowAuthPrefix)) {
          newArgv[k] = `${arg.slice(0, valIdx)}[REDACTED]`; changed = true;
        } else if (hasJsonEmbeddedSub(val)) {
          const scrubbed = scrubInlineSecretsInternal(val, depth + 1, budget);
          if (scrubbed !== val) { newArgv[k] = arg.slice(0, valIdx) + scrubbed; changed = true; }
        }
      }
      continue;
    }

    let argCur = arg;
    if (argCur.includes('://') && argCur.includes('@')) {
      const up = scrubCredentialedUrisWithQuoteCtx(argCur, "'");
      if (up !== argCur) { argCur = up; newArgv[k] = argCur; changed = true; }
    }
    const hasSub = hasJsonEmbeddedSub(argCur);
    if (
      (hasSub || argCur.includes(' ') || argCur.includes('\t') || argCur.includes('\n')) &&
      (hasSub || QUOTED_FALLBACK_TRIGGER_RE.test(argCur))
    ) {
      const scrubbed = scrubInlineSecretsInternal(argCur, depth + 1, budget);
      if (scrubbed !== argCur) {
        newArgv[k] = scrubbed;
        changed = true;
      }
    }
  }

  if (!changed) return text;
  const spans = extractJsonStringSpans(arrSlice, prepared.segments);
  if (spans.length === newArgv.length) {
    let out = text.slice(0, arrStart);
    let cursor = 0;
    for (let k = 0; k < newArgv.length; k += 1) {
      if (newArgv[k] !== origArgv[k]) {
        const sp = spans[k];
        if (sp) { out += arrSlice.slice(cursor, sp.start) + JSON.stringify(newArgv[k]); cursor = sp.end; }
      }
    }
    return out + arrSlice.slice(cursor) + text.slice(trimEnd);
  }
  return text.slice(0, arrStart) + JSON.stringify(newArgv) + text.slice(trimEnd);
}

// ---------------------------------------------------------------------------
// 6. Decoded-Offset Mapping & Canonical Shell-Segment Scrubber
// ---------------------------------------------------------------------------

type WordSliceResult =
  | { kind: 'empty' }
  | { kind: 'pieces'; rawStart: number; rawEnd: number; pieces: ShellPiece[] }
  | { kind: 'inside-quote'; piece: ShellPiece; rawValStart: number; rawValEnd: number; quoteContext: '"' | "'" | "$'" }
  | { kind: 'unquoted-tail'; piece: ShellPiece; rawValStart: number; rawValEnd: number }
  | { kind: 'mixed-tail'; firstPiece: ShellPiece; rawValStart: number; firstPieceInnerEnd: number; tailPieces: ShellPiece[] };

function mapDecodedOffsetToRawInPiece(piece: ShellPiece, localDecoded: number): number {
  const innerOffset = piece.kind === 'ansic' || piece.prefixDollar ? 2 : piece.kind === 'double' || piece.kind === 'single' ? 1 : 0;
  const innerBase = piece.rawStart + innerOffset;
  if (!piece.hadEscape) return innerBase + localDecoded;

  const isQuoted = piece.kind === 'double' || piece.kind === 'single' || piece.kind === 'ansic';
  const rawInner = piece.raw.slice(innerOffset, (isQuoted && !piece.unclosed ? piece.rawEnd - 1 : piece.rawEnd) - piece.rawStart);
  let decIdx = 0;
  let rIdx = 0;
  while (rIdx < rawInner.length && decIdx < localDecoded) {
    if (rawInner.charCodeAt(rIdx) === 92 && rIdx + 1 < rawInner.length) {
      const next = rawInner.charCodeAt(rIdx + 1);
      if (piece.kind === 'unquoted' || piece.kind === 'double') {
        if (next === 10) { rIdx += 2; continue; }
        if (next === 13 && rIdx + 2 < rawInner.length && rawInner.charCodeAt(rIdx + 2) === 10) { rIdx += 3; continue; }
        if (piece.kind === 'unquoted' || next === 34 || next === 92 || next === 36 || next === 96) {
          rIdx += 2; decIdx += 1; continue;
        }
        rIdx += 2; decIdx += 2; continue;
      }
      if (piece.kind === 'ansic') {
        const singleOut = next === 39 || next === 34 || next === 92 || next === 110 || next === 114 || next === 116;
        rIdx += 2; decIdx += singleOut ? 1 : 2; continue;
      }
    }
    rIdx += 1;
    decIdx += 1;
  }
  return innerBase + rIdx;
}

interface WordBoundaryCursor {
  pieceIdx: number;
  accDec: number;
  localDec: number;
  localRaw: number;
}

function advanceWordBoundaryCursor(
  word: ShellWord,
  state: WordBoundaryCursor,
  targetDec: number,
): number {
  const pieces = word.pieces;
  while (state.pieceIdx < pieces.length) {
    const p = pieces[state.pieceIdx];
    if (!p) break;
    const pLen = p.decoded.length;
    if (targetDec === state.accDec) {
      return p.rawStart;
    }
    if (targetDec < state.accDec + pLen) {
      const localTarget = targetDec - state.accDec;
      const innerOffset =
        p.kind === 'ansic' || p.prefixDollar ? 2 : p.kind === 'double' || p.kind === 'single' ? 1 : 0;
      if (!p.hadEscape) {
        return p.rawStart + innerOffset + localTarget;
      }
      if (localTarget < state.localDec) {
        state.localDec = 0;
        state.localRaw = 0;
      }
      const isQuoted = p.kind === 'double' || p.kind === 'single' || p.kind === 'ansic';
      const rawInnerEnd = (isQuoted && !p.unclosed ? p.rawEnd - 1 : p.rawEnd) - p.rawStart;
      const raw = p.raw;
      let rIdx = innerOffset + state.localRaw;
      let decIdx = state.localDec;
      while (rIdx < rawInnerEnd && decIdx < localTarget) {
        if (raw.charCodeAt(rIdx) === 92 && rIdx + 1 < rawInnerEnd) {
          const next = raw.charCodeAt(rIdx + 1);
          if (p.kind === 'unquoted' || p.kind === 'double') {
            if (next === 10) { rIdx += 2; continue; }
            if (next === 13 && rIdx + 2 < rawInnerEnd && raw.charCodeAt(rIdx + 2) === 10) { rIdx += 3; continue; }
            if (p.kind === 'unquoted' || next === 34 || next === 92 || next === 36 || next === 96) {
              rIdx += 2; decIdx += 1; continue;
            }
            rIdx += 2; decIdx += 2; continue;
          }
          if (p.kind === 'ansic') {
            const singleOut = next === 39 || next === 34 || next === 92 || next === 110 || next === 114 || next === 116;
            rIdx += 2; decIdx += singleOut ? 1 : 2; continue;
          }
        }
        rIdx += 1;
        decIdx += 1;
      }
      state.localRaw = rIdx - innerOffset;
      state.localDec = decIdx;
      return p.rawStart + rIdx;
    }
    state.accDec += pLen;
    state.pieceIdx += 1;
    state.localDec = 0;
    state.localRaw = 0;
  }
  return word.rawEnd;
}

function sliceWordFromDecodedOffset(word: ShellWord, decodedOffset: number): WordSliceResult {
  if (decodedOffset >= word.decoded.length) return { kind: 'empty' };
  let acc = 0;
  for (let idx = 0; idx < word.pieces.length; idx += 1) {
    const p = word.pieces[idx];
    if (!p) continue;
    if (acc === decodedOffset) {
      return { kind: 'pieces', rawStart: p.rawStart, rawEnd: word.rawEnd, pieces: word.pieces.slice(idx) };
    }
    const nextAcc = acc + p.decoded.length;
    if (decodedOffset < nextAcc) {
      const rawValStart = mapDecodedOffsetToRawInPiece(p, decodedOffset - acc);
      const isQuoted = p.kind === 'double' || p.kind === 'single' || p.kind === 'ansic';
      const innerEnd = isQuoted && !p.unclosed ? p.rawEnd - 1 : p.rawEnd;
      if (idx === word.pieces.length - 1) {
        if (isQuoted) {
          const quoteContext: '"' | "'" | "$'" = p.kind === 'ansic' ? "$'" : p.kind === 'single' ? "'" : '"';
          return { kind: 'inside-quote', piece: p, rawValStart, rawValEnd: innerEnd, quoteContext };
        }
        return { kind: 'unquoted-tail', piece: p, rawValStart, rawValEnd: p.rawEnd };
      }
      return { kind: 'mixed-tail', firstPiece: p, rawValStart, firstPieceInnerEnd: innerEnd, tailPieces: word.pieces.slice(idx + 1) };
    }
    acc = nextAcc;
  }
  return { kind: 'empty' };
}

function scrubSlicedWordValue(
  text: string,
  word: ShellWord,
  slice: WordSliceResult,
  allowAuthPrefix: boolean,
  edits: TextEdit[],
): boolean {
  if (slice.kind === 'empty') return false;
  if (slice.kind === 'pieces') {
    if (!isPiecesSafeRef(slice.pieces, allowAuthPrefix)) {
      edits.push({ start: slice.rawStart, end: slice.rawEnd, replacement: formatRedactedPieces(slice.pieces) });
      return true;
    }
    return false;
  }
  if (slice.kind === 'inside-quote') {
    if (slice.rawValEnd <= slice.rawValStart) return false;
    const rawVal = text.slice(slice.rawValStart, slice.rawValEnd);
    if (slice.piece.unclosed || slice.piece.prefixDollar || !isSafeRawInnerValue(rawVal, slice.quoteContext, allowAuthPrefix)) {
      edits.push({ start: slice.rawValStart, end: slice.rawValEnd, replacement: '[REDACTED]' });
      return true;
    }
    return false;
  }
  if (slice.kind === 'unquoted-tail') {
    if (slice.rawValEnd <= slice.rawValStart) return false;
    const rawVal = text.slice(slice.rawValStart, slice.rawValEnd);
    if (rawVal.includes('\\') || !isSafeRawInnerValue(rawVal, null, allowAuthPrefix)) {
      edits.push({ start: slice.rawValStart, end: slice.rawValEnd, replacement: '[REDACTED]' });
      return true;
    }
    return false;
  }
  const fp = slice.firstPiece;
  let edited = false;
  if (fp.kind === 'double' || fp.kind === 'single' || fp.kind === 'ansic') {
    if (slice.firstPieceInnerEnd > slice.rawValStart) {
      edits.push({ start: slice.rawValStart, end: slice.firstPieceInnerEnd, replacement: '[REDACTED]' });
      edited = true;
    }
    const firstTail = slice.tailPieces[0];
    if (firstTail) {
      edits.push({ start: firstTail.rawStart, end: word.rawEnd, replacement: '[REDACTED]' });
      edited = true;
    }
  } else {
    edits.push({ start: slice.rawValStart, end: word.rawEnd, replacement: '[REDACTED]' });
    edited = true;
  }
  return edited;
}

function reEncodeShellWord(word: ShellWord, scrubbed: string): string {
  if (word.pieces.length === 1) {
    const p = word.pieces[0];
    if (p?.kind === 'double' && !p.prefixDollar) {
      const esc = scrubbed.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      return word.unclosed ? `"${esc}` : `"${esc}"`;
    }
    if (p?.kind === 'ansic') {
      const esc = scrubbed.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');
      return word.unclosed ? `$'${esc}` : `$'${esc}'`;
    }
    if (p?.kind === 'single') {
      const esc = scrubbed.replace(/'/g, "'\\''");
      return word.unclosed ? `'${esc}` : `'${esc}'`;
    }
    if (p?.kind === 'unquoted' && !p.hadEscape) return scrubbed;
  }
  if (word.pieces.every((p) => p.kind === 'single' || (p.kind === 'unquoted' && p.decoded === "'"))) {
    const esc = scrubbed.replace(/'/g, "'\\''");
    return word.unclosed ? `'${esc}` : `'${esc}'`;
  }
  if (word.pieces.some((p) => p.kind === 'double')) {
    return `"${scrubbed.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  return `'${scrubbed.replace(/'/g, "'\\''")}'`;
}

function scrubUserCredWord(
  text: string,
  word: ShellWord,
  prefixLen: number,
  isDockerUidGidCtx: boolean,
  edits: TextEdit[],
): boolean {
  const payload = prefixLen === 0 ? word.decoded : word.decoded.slice(prefixLen);
  const relColon = payload.indexOf(':');
  if (relColon < 0) return false;
  const userPart = payload.slice(0, relColon);
  const passPart = payload.slice(relColon + 1);
  if (passPart.length === 0) return false;
  if (KNOWN_URI_SCHEME_RE.test(userPart) && passPart.startsWith('//')) return false;
  if (isDockerUidGidCtx && /^\d+:\d+$/.test(payload)) return false;
  return scrubSlicedWordValue(text, word, sliceWordFromDecodedOffset(word, prefixLen + relColon + 1), false, edits);
}

function scrubUriWord(text: string, w: ShellWord, edits: TextEdit[]): boolean {
  const quotedUriRanges: Array<{ start: number; end: number }> = [];
  let uriEdited = false;

  // 1. Single-piece quoted URIs: emit exact password-span edits so embedded `$(...)` outside
  //    the password span (e.g. username or URL path) remain 100% disjoint and un-clobbered.
  for (const p of w.pieces) {
    if ((p.kind === 'double' || p.kind === 'single' || p.kind === 'ansic') && p.decoded.includes('://') && p.decoded.includes('@')) {
      const openLen = p.kind === 'ansic' || p.prefixDollar ? 2 : 1;
      const innerStart = p.rawStart + openLen;
      const innerEnd = p.unclosed ? p.rawEnd : p.rawEnd - 1;
      const rawInner = text.slice(innerStart, innerEnd);
      const qCtx: QuoteContext = p.kind === 'ansic' ? "$'" : p.kind === 'single' ? "'" : p.prefixDollar ? "'" : '"';
      for (const m of findCredentialedUris(rawInner)) {
        if (m.isSafe && isSafeRawInnerValue(m.password, qCtx, false)) continue;
        const start = innerStart + m.passwordStart;
        const end = innerStart + m.passwordEnd;
        edits.push({ start, end, replacement: '[REDACTED]' });
        quotedUriRanges.push({ start, end });
        uriEdited = true;
      }
    }
  }

  // 2. Single-piece unquoted URIs: emit exact password-span edits.
  if (w.pieces.length === 1) {
    const p0 = w.pieces[0];
    if (p0?.kind === 'unquoted') {
      const wordRaw = text.slice(w.rawStart, w.rawEnd);
      for (const m of findCredentialedUris(wordRaw)) {
        if (m.isSafe && isSafeRawInnerValue(m.password, null, false)) continue;
        edits.push({ start: w.rawStart + m.passwordStart, end: w.rawStart + m.passwordEnd, replacement: '[REDACTED]' });
        uriEdited = true;
      }
      return uriEdited;
    }
    // Single-piece escaped double-quoted URI fallback (e.g. `"postgres://app:$(echo \"a)Pass99\")@db/app"`).
    if (!(p0?.kind === 'double' && p0.hadEscape)) {
      return uriEdited;
    }
  }

  // 3. Multi-piece words (or escaped single double-quoted piece): strictly O(N) monotonic cursor
  //    over `w.decoded` skipping spans already covered by Loop 1.
  const matches = findCredentialedUris(w.decoded);
  if (matches.length === 0) return uriEdited;

  const cursorState: WordBoundaryCursor = { pieceIdx: 0, accDec: 0, localDec: 0, localRaw: 0 };
  let startPieceIdx = 0;
  let startPieceAcc = 0;
  let qRangeIdx = 0;
  const singleEscDouble = w.pieces.length === 1 && w.pieces[0]?.kind === 'double' ? w.pieces[0] : null;
  const singleEscQCtx: QuoteContext = singleEscDouble?.prefixDollar ? "'" : '"';

  for (const m of matches) {
    const rawStart = advanceWordBoundaryCursor(w, cursorState, m.passwordStart);
    const rawEnd = advanceWordBoundaryCursor(w, cursorState, m.passwordEnd);
    if (rawEnd <= rawStart) continue;
    if (w.pieces.length > 1) {
      if (m.index < startPieceAcc) {
        startPieceIdx = 0;
        startPieceAcc = 0;
      }
      while (startPieceIdx < w.pieces.length) {
        const sp = w.pieces[startPieceIdx];
        if (!sp || m.index < startPieceAcc + sp.decoded.length) break;
        startPieceAcc += sp.decoded.length;
        startPieceIdx += 1;
      }
      const pStart = w.pieces[startPieceIdx];
      let crossedExprBoundary = false;
      if (
        pStart !== undefined &&
        (pStart.kind === 'single' || pStart.kind === 'double') &&
        !pStart.unclosed &&
        m.passwordEnd > startPieceAcc + pStart.decoded.length &&
        pStart.rawEnd < w.rawEnd
      ) {
        const nextChar = text.charCodeAt(pStart.rawEnd);
        const next2Char = pStart.rawEnd + 1 < w.rawEnd ? text.charCodeAt(pStart.rawEnd + 1) : 0;
        crossedExprBoundary =
          nextChar === 61 /* = */ ||
          nextChar === 43 /* + */ ||
          nextChar === 46 /* . */ ||
          nextChar === 91 /* [ */ ||
          nextChar === 40 /* ( */ ||
          nextChar === 123 /* { */ ||
          nextChar === 63 /* ? */ ||
          nextChar === 35 /* # */ ||
          nextChar === 37 /* % */ ||
          nextChar === 126 /* ~ */ ||
          (nextChar === 33 /* ! */ && next2Char === 61 /* = */) ||
          (nextChar === 58 /* : */ && m.index > startPieceAcc);
      }
      if (!crossedExprBoundary) {
        for (let pi = startPieceIdx + 1; pi < w.pieces.length; pi += 1) {
          const ip = w.pieces[pi];
          if (!ip || ip.rawStart >= rawEnd) break;
          if (
            ip.kind === 'single' &&
            !ip.unclosed &&
            ((ip.rawStart > rawStart && ip.rawEnd <= rawEnd) || ip.rawEnd < rawEnd) &&
            (ip.decoded === '==' ||
              ip.decoded === '=' ||
              ip.decoded === '!=' ||
              ip.decoded === '+' ||
              ip.decoded === ':' ||
              ip.decoded === '?' ||
              ip.decoded === '.' ||
              ip.decoded === '&&' ||
              ip.decoded === '||' ||
              ip.decoded === '%' ||
              ip.decoded === '[' ||
              ip.decoded === '(')
          ) {
            crossedExprBoundary = true;
            break;
          }
        }
      }
      if (crossedExprBoundary) {
        continue;
      }
    }
    while (qRangeIdx < quotedUriRanges.length && (quotedUriRanges[qRangeIdx]?.end ?? 0) <= rawStart) {
      qRangeIdx += 1;
    }
    if (qRangeIdx < quotedUriRanges.length && (quotedUriRanges[qRangeIdx]?.start ?? Number.MAX_SAFE_INTEGER) < rawEnd) {
      continue;
    }
    const rawPass = text.slice(rawStart, rawEnd);
    if (m.isSafe) {
      if (singleEscDouble !== null) {
        if (isSafeRawInnerValue(rawPass, singleEscQCtx, false)) continue;
      } else if (isRawShellSafeVariableRef(rawPass, null, false)) {
        continue;
      }
    }
    edits.push({ start: rawStart, end: rawEnd, replacement: '[REDACTED]' });
    uriEdited = true;
  }
  return uriEdited;
}

function scrubWholeWordIfUnsafe(word: ShellWord | undefined, allowAuthPrefix: boolean, edits: TextEdit[]): boolean {
  if (word && word.decoded.length > 0 && !isPiecesSafeRef(word.pieces, allowAuthPrefix)) {
    edits.push({ start: word.rawStart, end: word.rawEnd, replacement: formatRedactedPieces(word.pieces) });
    return true;
  }
  return false;
}

function scrubBraceExpansion(
  text: string,
  braceStart: number,
  braceEnd: number,
  inDouble: boolean,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
  backtickEndMap: ReadonlyMap<number, number>,
  depth: number,
  budget: ScrubBudget,
  edits: TextEdit[],
): void {
  const innerStart = braceStart + 2;
  const innerEnd = braceEnd - 1;
  if (innerStart >= innerEnd || depth > MAX_SCAN_DEPTH) return;
  if (!braceMayContainSecret(text, innerStart, innerEnd)) return;

  let k = innerStart;
  const c0 = text.charCodeAt(k);
  let varName = '';
  if ((c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122) || c0 === 95) {
    k += 1;
    while (k < innerEnd) {
      const c = text.charCodeAt(k);
      if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95) k += 1;
      else break;
    }
    varName = text.slice(innerStart, k);
  } else if (c0 >= 48 && c0 <= 57) {
    // POSIX positional parameter (`${0:-...}`, `${1:-...}`, `${10:-...}`)
    k += 1;
    while (k < innerEnd) {
      const c = text.charCodeAt(k);
      if (c >= 48 && c <= 57) k += 1;
      else break;
    }
  } else if (c0 === 33 /* ! */) {
    // POSIX `$!` (`${!:-...}`) OR Bash indirect expansion (`${!REF:-...}`, `${!1:-...}`)
    k += 1;
    if (k < innerEnd) {
      const c1 = text.charCodeAt(k);
      if ((c1 >= 65 && c1 <= 90) || (c1 >= 97 && c1 <= 122) || c1 === 95) {
        k += 1;
        while (k < innerEnd) {
          const c = text.charCodeAt(k);
          if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95) k += 1;
          else break;
        }
      } else if (c1 >= 48 && c1 <= 57) {
        k += 1;
        while (k < innerEnd) {
          const c = text.charCodeAt(k);
          if (c >= 48 && c <= 57) k += 1;
          else break;
        }
      }
    }
  } else if (
    c0 === 64 /* @ */ ||
    c0 === 42 /* * */ ||
    c0 === 35 /* # */ ||
    c0 === 63 /* ? */ ||
    c0 === 45 /* - */ ||
    c0 === 36 /* $ */
  ) {
    // POSIX single-char special parameter (`${@:-...}`, `${*:-...}`, etc.)
    k += 1;
  }
  if (k >= innerEnd) return;

  const op1 = text.charCodeAt(k);
  const op2 = k + 1 < innerEnd ? text.charCodeAt(k + 1) : 0;
  let isFallbackOrAssignOp = false;
  let isErrorOp = false;
  let wordStart = k;
  if (op1 === 58 /* : */ && (op2 === 45 /* - */ || op2 === 61 /* = */ || op2 === 43 /* + */)) {
    isFallbackOrAssignOp = true;
    wordStart = k + 2;
  } else if (op1 === 45 /* - */ || op1 === 61 /* = */ || op1 === 43 /* + */) {
    isFallbackOrAssignOp = true;
    wordStart = k + 1;
  } else if (op1 === 58 /* : */ && op2 === 63 /* ? */) {
    isErrorOp = true;
    wordStart = k + 2;
  } else if (op1 === 63 /* ? */) {
    isErrorOp = true;
    wordStart = k + 1;
  } else if (op1 === 47 /* / */) {
    // Bash pattern substitution: `${VAR/pat/rep}`, `${VAR//pat/rep}`, `${VAR/#pat/rep}`, `${VAR/%pat/rep}`
    let patStart = k + 1;
    if (op2 === 47 /* / */ || op2 === 35 /* # */ || op2 === 37 /* % */) {
      patStart = k + 2;
    }
    let sepIdx = -1;
    let p = patStart;
    let patHasSub = false;
    while (p < innerEnd) {
      const pc = text.charCodeAt(p);
      if (pc === 92 /* \ */ && p + 1 < innerEnd) {
        p += 2;
        continue;
      }
      if (pc === 36 /* $ */ && p + 1 < innerEnd) {
        const pn = text.charCodeAt(p + 1);
        if (pn === 40 || pn === 123) {
          patHasSub = true;
          const bEnd = bracketEndMap.get(p);
          if (bEnd !== undefined && bEnd <= innerEnd) { p = bEnd; continue; }
        }
      }
      if (pc === 96 /* ` */) {
        patHasSub = true;
        const btEnd = backtickEndMap.get(p);
        if (btEnd !== undefined && btEnd <= innerEnd) { p = btEnd; continue; }
      }
      if (pc === 34 /* " */) {
        p += 1;
        while (p < innerEnd) {
          const qc = text.charCodeAt(p);
          if (qc === 92 && p + 1 < innerEnd) { p += 2; continue; }
          if (qc === 34) { p += 1; break; }
          if (
            qc === 96 ||
            (qc === 36 && p + 1 < innerEnd && (text.charCodeAt(p + 1) === 40 || text.charCodeAt(p + 1) === 123))
          ) {
            patHasSub = true;
          }
          p += 1;
        }
        continue;
      }
      if (!inDouble && pc === 39 /* ' */) {
        const sqClose = text.indexOf("'", p + 1);
        p = sqClose >= 0 && sqClose < innerEnd ? sqClose + 1 : innerEnd;
        continue;
      }
      if (pc === 47 /* / */) {
        sepIdx = p;
        break;
      }
      p += 1;
    }
    if (sepIdx >= 0) {
      if (patHasSub && sepIdx > patStart) {
        scanShellRange(text, patStart, sepIdx, ghaEndMap, bracketEndMap, backtickEndMap, depth + 1, budget, edits, false, inDouble, !inDouble);
      }
      if (sepIdx + 1 < innerEnd) {
        scanShellRange(text, sepIdx + 1, innerEnd, ghaEndMap, bracketEndMap, backtickEndMap, depth + 1, budget, edits, false, inDouble, !inDouble);
      }
      return;
    }
    wordStart = patStart;
  }

  if (wordStart >= innerEnd) return;

  if (isFallbackOrAssignOp && varName.length > 0 && isSensitiveEnvKey(varName)) {
    const rawWord = text.slice(wordStart, innerEnd);
    if (!isRawShellSafeVariableRef(rawWord, inDouble ? '"' : null, true)) {
      edits.push({ start: wordStart, end: innerEnd, replacement: '[REDACTED]' });
      return;
    }
    if (rawWord.includes('$(') || rawWord.includes('${') || rawWord.includes('`')) {
      scanShellRange(text, wordStart, innerEnd, ghaEndMap, bracketEndMap, backtickEndMap, depth + 1, budget, edits, false, inDouble, !inDouble);
    }
    return;
  }

  if (isFallbackOrAssignOp) {
    scanShellRange(text, wordStart, innerEnd, ghaEndMap, bracketEndMap, backtickEndMap, depth + 1, budget, edits, false, inDouble, !inDouble);
    return;
  }

  // Non-fallback ops (`:?`, `?`, `#`, `%`, `/`, positional params): recurse on nested
  // `$(...)`, `` `...` ``, or `${...}`, AND scrub embedded unsafe credentialed URIs
  // (e.g. `${X:?http://u:Plain99@h}`, `"${X:?http://u:o'reilly99@h}"`) while preserving
  // benign error messages (`${PGPASSWORD:?must-set}`, `${X:?see https://docs.example.com}`) intact.
  let hasSub = false;
  let hasScheme = false;
  let hasAt = false;
  for (let i = wordStart; i < innerEnd; i += 1) {
    const c = text.charCodeAt(i);
    if (
      c === 96 ||
      (c === 36 && i + 1 < innerEnd && (text.charCodeAt(i + 1) === 40 || text.charCodeAt(i + 1) === 123))
    ) {
      hasSub = true;
      break;
    }
    if (c === 58 /* : */ && i + 2 < innerEnd && text.charCodeAt(i + 1) === 47 && text.charCodeAt(i + 2) === 47) {
      hasScheme = true;
    } else if (c === 64 /* @ */) {
      hasAt = true;
    }
  }
  if (hasSub) {
    scanShellRange(
      text,
      wordStart,
      innerEnd,
      ghaEndMap,
      bracketEndMap,
      backtickEndMap,
      depth + 1,
      budget,
      edits,
      false,
      inDouble,
      !inDouble && !isErrorOp,
    );
    return;
  }
  if (hasScheme && hasAt) {
    const rawWord = text.slice(wordStart, innerEnd);
    const qCtx: QuoteContext = inDouble ? '"' : null;
    let uriCursor = 0;
    for (const m of findCredentialedUris(rawWord)) {
      if (m.passwordStart < uriCursor) continue;
      if (m.isSafe && isSafeRawInnerValue(m.password, qCtx, false)) continue;
      edits.push({
        start: wordStart + m.passwordStart,
        end: wordStart + m.passwordEnd,
        replacement: '[REDACTED]',
      });
      uriCursor = m.passwordEnd;
    }
  }
}

function scrubPieceEmbeddedSubs(
  text: string,
  p: ShellPiece,
  depth: number,
  budget: ScrubBudget,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
  backtickEndMap: ReadonlyMap<number, number>,
  outEdits: TextEdit[],
  inDoubleBrace = false,
): void {
  if (p.kind === 'cmdsub') {
    scanShellRange(text, p.rawStart + 2, p.rawEnd - 1, ghaEndMap, bracketEndMap, backtickEndMap, depth + 1, budget, outEdits, true, false, true);
    return;
  }
  if (p.kind === 'brace') {
    scrubBraceExpansion(text, p.rawStart, p.rawEnd, inDoubleBrace, ghaEndMap, bracketEndMap, backtickEndMap, depth, budget, outEdits);
    return;
  }
  if (p.kind === 'backtick') {
    const rawInner = text.slice(p.rawStart + 1, p.rawEnd - 1);
    const inner = rawInner.includes('\\') ? rawInner.replace(/\\([\\$`])/g, '$1') : rawInner;
    const scrubbed = scrubInlineSecretsInternal(inner, depth + 1, budget);
    if (scrubbed !== inner) outEdits.push({ start: p.rawStart + 1, end: p.rawEnd - 1, replacement: scrubbed });
    return;
  }
  if (p.kind === 'double' && p.embeddedSubs && p.embeddedSubs.length > 0) {
    for (const sub of p.embeddedSubs) {
      if (sub.kind === 'cmdsub') {
        scanShellRange(text, sub.innerStart, sub.innerEnd, ghaEndMap, bracketEndMap, backtickEndMap, depth + 1, budget, outEdits, true, false, true);
      } else if (sub.kind === 'brace') {
        scrubBraceExpansion(text, sub.rawStart, sub.rawEnd, true, ghaEndMap, bracketEndMap, backtickEndMap, depth, budget, outEdits);
      } else {
        const rawInner = text.slice(sub.innerStart, sub.innerEnd);
        const inner = rawInner.includes('\\') ? rawInner.replace(/\\([\\$`])/g, '$1') : rawInner;
        const scrubbed = scrubInlineSecretsInternal(inner, depth + 1, budget);
        if (scrubbed !== inner) outEdits.push({ start: sub.innerStart, end: sub.innerEnd, replacement: scrubbed });
      }
    }
  }
}

function scrubWordEmbeddedSubs(
  text: string,
  word: ShellWord | undefined,
  depth: number,
  budget: ScrubBudget,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
  backtickEndMap: ReadonlyMap<number, number>,
  edits: TextEdit[],
  inDoubleBrace = false,
): void {
  if (!word) return;
  for (const p of word.pieces) {
    scrubPieceEmbeddedSubs(text, p, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
  }
}

function wordHasEmbeddedSub(w: ShellWord): boolean {
  for (let i = 0; i < w.pieces.length; i += 1) {
    const p = w.pieces[i];
    if (!p) continue;
    if (
      p.kind === 'cmdsub' ||
      p.kind === 'backtick' ||
      p.kind === 'brace' ||
      (p.kind === 'double' && p.embeddedSubs !== undefined && p.embeddedSubs.length > 0)
    ) {
      return true;
    }
  }
  return false;
}

function decodeWordWithRawEdits(text: string, w: ShellWord, rawEdits: readonly TextEdit[]): string {
  if (rawEdits.length === 0) return w.decoded;
  let out = '';
  for (const p of w.pieces) {
    let pEdits: TextEdit[] | null = null;
    for (const e of rawEdits) {
      if (e.start >= p.rawStart && e.end <= p.rawEnd) {
        (pEdits ??= []).push(e);
      }
    }
    if (pEdits === null) {
      out += p.decoded;
      continue;
    }
    if (p.kind === 'double') {
      const openLen = p.prefixDollar ? 2 : 1;
      const innerStart = p.rawStart + openLen;
      const innerEnd = p.unclosed ? p.rawEnd : p.rawEnd - 1;
      const shifted: TextEdit[] = [];
      for (const e of pEdits) {
        if (e.start >= innerStart && e.end <= innerEnd) {
          shifted.push({ start: e.start - innerStart, end: e.end - innerStart, replacement: e.replacement });
        }
      }
      const afterRaw = applyTextEdits(text.slice(innerStart, innerEnd), shifted);
      out += afterRaw.includes('\\') ? unescapeDouble(afterRaw) : afterRaw;
    } else {
      const shifted = pEdits.map((e) => ({
        start: e.start - p.rawStart,
        end: e.end - p.rawStart,
        replacement: e.replacement,
      }));
      out += applyTextEdits(p.raw, shifted);
    }
  }
  return out;
}

function isPlainSafeEvalReplacement(rep: string): boolean {
  if (rep.length === 0) return false;
  for (let i = 0; i < rep.length; i += 1) {
    const c = rep.charCodeAt(i);
    if (
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      (c >= 48 && c <= 57) ||
      c === 91 || c === 93 || c === 95 || c === 45 ||
      c === 58 || c === 61 || c === 46 || c === 47
    ) {
      continue;
    }
    return false;
  }
  return true;
}

function tryEmitInPieceWordEdits(
  w: ShellWord,
  localEdits: readonly TextEdit[],
  outEdits: TextEdit[],
): boolean {
  const pieces = w.pieces;
  const pCount = pieces.length;
  if (pCount === 0) return false;

  // Validate that every local edit has a plain safe replacement strictly inside a single editable piece.
  let pIdx = 0;
  let accDec = 0;
  for (let ei = 0; ei < localEdits.length; ei += 1) {
    const e = localEdits[ei];
    if (!e || e.end <= e.start || !isPlainSafeEvalReplacement(e.replacement)) return false;
    while (pIdx < pCount) {
      const p = pieces[pIdx];
      if (!p) return false;
      const pEnd = accDec + p.decoded.length;
      if (e.start >= pEnd) {
        accDec = pEnd;
        pIdx += 1;
        continue;
      }
      break;
    }
    if (pIdx >= pCount) return false;
    const p = pieces[pIdx];
    if (!p) return false;
    if (
      p.kind !== 'unquoted' &&
      p.kind !== 'single' &&
      p.kind !== 'double' &&
      p.kind !== 'ansic'
    ) {
      return false;
    }
    if (e.end > accDec + p.decoded.length) return false;
  }

  // Strictly O(|w.raw| + |localEdits|) monotonic cursor emission preserving outer quotes & escapes verbatim.
  pIdx = 0;
  accDec = 0;
  let localDec = 0;
  let localRaw = 0;

  for (let ei = 0; ei < localEdits.length; ei += 1) {
    const e = localEdits[ei];
    if (!e) continue;
    while (pIdx < pCount) {
      const p = pieces[pIdx];
      if (!p) return false;
      const pEnd = accDec + p.decoded.length;
      if (e.start >= pEnd) {
        accDec = pEnd;
        pIdx += 1;
        localDec = 0;
        localRaw = 0;
        continue;
      }
      break;
    }
    const p = pieces[pIdx];
    if (!p) return false;
    const isQuoted = p.kind === 'double' || p.kind === 'single' || p.kind === 'ansic';
    const innerOffset = p.kind === 'ansic' || p.prefixDollar ? 2 : isQuoted ? 1 : 0;
    const rawInnerEnd = (isQuoted && !p.unclosed ? p.rawEnd - 1 : p.rawEnd) - p.rawStart;
    const startTarget = e.start - accDec;
    const endTarget = e.end - accDec;

    let rawStart: number;
    let rawEnd: number;
    if (!p.hadEscape) {
      rawStart = p.rawStart + innerOffset + startTarget;
      rawEnd = endTarget === p.decoded.length ? p.rawStart + rawInnerEnd : p.rawStart + innerOffset + endTarget;
    } else {
      const raw = p.raw;
      const advanceTo = (target: number): number => {
        if (target === 0) return p.rawStart + innerOffset;
        if (target === p.decoded.length) return p.rawStart + rawInnerEnd;
        let rIdx = innerOffset + localRaw;
        let dIdx = localDec;
        while (rIdx < rawInnerEnd && dIdx < target) {
          if (raw.charCodeAt(rIdx) === 92 && rIdx + 1 < rawInnerEnd) {
            const next = raw.charCodeAt(rIdx + 1);
            if (p.kind === 'unquoted' || p.kind === 'double') {
              if (next === 10) { rIdx += 2; continue; }
              if (next === 13 && rIdx + 2 < rawInnerEnd && raw.charCodeAt(rIdx + 2) === 10) { rIdx += 3; continue; }
              if (p.kind === 'unquoted' || next === 34 || next === 92 || next === 36 || next === 96) {
                rIdx += 2; dIdx += 1; continue;
              }
              // Non-special `\x` in double quotes keeps both `\` and `x` literally; step 1 char so target is never overshot.
              rIdx += 1; dIdx += 1; continue;
            }
            if (p.kind === 'ansic') {
              const singleOut = next === 39 || next === 34 || next === 92 || next === 110 || next === 114 || next === 116;
              if (singleOut) { rIdx += 2; dIdx += 1; continue; }
              rIdx += 1; dIdx += 1; continue;
            }
          }
          rIdx += 1;
          dIdx += 1;
        }
        localRaw = rIdx - innerOffset;
        localDec = dIdx;
        return p.rawStart + rIdx;
      };
      rawStart = advanceTo(startTarget);
      rawEnd = advanceTo(endTarget);
    }
    outEdits.push({ start: rawStart, end: rawEnd, replacement: e.replacement });
  }
  return true;
}

function scrubEnvSplitPayload(payload: string, depth: number, budget: ScrubBudget): string {
  if (payload.length === 0 || depth + 1 > MAX_SCAN_DEPTH || budget.remainingChars <= 0) return payload;
  const len = payload.length;
  let norm = '';
  const normToOrig: number[] = [];
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < len; ) {
    const c = payload.charCodeAt(i);
    if (inSingle) {
      norm += payload[i] ?? '';
      normToOrig.push(i);
      if (c === 39) inSingle = false;
      i += 1;
    } else if (inDouble) {
      if (c === 92 && i + 1 < len) {
        if (payload.charCodeAt(i + 1) === 95 /* _ */) {
          norm += ' ';
          normToOrig.push(i);
          i += 2;
        } else {
          norm += payload.slice(i, i + 2);
          normToOrig.push(i, i + 1);
          i += 2;
        }
      } else {
        norm += payload[i] ?? '';
        normToOrig.push(i);
        if (c === 34) inDouble = false;
        i += 1;
      }
    } else if (c === 39) {
      inSingle = true;
      norm += "'";
      normToOrig.push(i);
      i += 1;
    } else if (c === 34) {
      inDouble = true;
      norm += '"';
      normToOrig.push(i);
      i += 1;
    } else if (c === 92 && i + 1 < len) {
      if (payload.charCodeAt(i + 1) === 95 /* _ */) {
        norm += ' ';
        normToOrig.push(i);
        i += 2;
      } else {
        norm += payload.slice(i, i + 2);
        normToOrig.push(i, i + 1);
        i += 2;
      }
    } else {
      norm += payload[i] ?? '';
      normToOrig.push(i);
      i += 1;
    }
  }
  normToOrig.push(len);

  if (!norm.includes('=') && !norm.includes(':') && !norm.includes('-') && !norm.includes('${')) {
    return payload;
  }
  budget.remainingChars -= norm.length;

  const ghaMap = buildGhaExprEndMap(norm);
  const bracketMap = buildBracketEndMap(norm, ghaMap);
  const backtickMap = buildBacktickEndMap(norm, ghaMap, bracketMap);
  const normEdits: TextEdit[] = [];
  scanShellRange(norm, 0, norm.length, ghaMap, bracketMap, backtickMap, depth + 1, budget, normEdits);
  if (normEdits.length === 0) return payload;

  const origEdits: TextEdit[] = [];
  for (const e of normEdits) {
    const origStart = normToOrig[e.start] ?? len;
    const origEnd = normToOrig[e.end] ?? len;
    if (origEnd > origStart) {
      origEdits.push({ start: origStart, end: origEnd, replacement: e.replacement });
    }
  }
  return origEdits.length > 0 ? applyTextEdits(payload, origEdits) : payload;
}

function collectEvalOperandEdits(
  operandDecoded: readonly string[],
  depth: number,
  budget: ScrubBudget,
  prefixText = '',
): Map<number, TextEdit[]> | null {
  const m = operandDecoded.length;
  if (m === 0 || depth + 1 > MAX_SCAN_DEPTH || budget.remainingChars <= 0) return null;

  const opJoined = m === 1 ? (operandDecoded[0] ?? '') : operandDecoded.join(' ');
  const joined = prefixText.length > 0 ? `${prefixText} ${opJoined}` : opJoined;
  if (
    joined.length === 0 ||
    (!joined.includes('=') && !joined.includes(':') && !joined.includes('-') && !joined.includes('${'))
  ) {
    return null;
  }
  budget.remainingChars -= joined.length;

  const jGhaMap = buildGhaExprEndMap(joined);
  const jBracketMap = buildBracketEndMap(joined, jGhaMap);
  const jBacktickMap = buildBacktickEndMap(joined, jGhaMap, jBracketMap);
  const innerEdits: TextEdit[] = [];
  scanShellRange(joined, 0, joined.length, jGhaMap, jBracketMap, jBacktickMap, depth + 1, budget, innerEdits);
  if (innerEdits.length === 0) return null;

  const spanStart = new Array<number>(m);
  const spanEnd = new Array<number>(m);
  let offset = prefixText.length > 0 ? prefixText.length + 1 : 0;
  for (let j = 0; j < m; j += 1) {
    const d = operandDecoded[j] ?? '';
    spanStart[j] = offset;
    offset += d.length;
    spanEnd[j] = offset;
    offset += 1; // joining space
  }

  const sorted =
    innerEdits.length === 1
      ? innerEdits
      : [...innerEdits].sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));

  const perOp = new Map<number, TextEdit[]>();
  let editCursor = 0;
  let opCursor = 0;

  for (const e of sorted) {
    if (e.start < editCursor) continue;
    editCursor = e.end;

    while (opCursor < m && (spanEnd[opCursor] ?? 0) <= e.start) {
      opCursor += 1;
    }
    if (opCursor >= m) break;
    const firstStart = spanStart[opCursor] ?? 0;
    if (e.end <= firstStart) continue;

    const firstOp = opCursor;
    let lastOp = firstOp;
    while (lastOp + 1 < m && (spanStart[lastOp + 1] ?? 0) < e.end) {
      lastOp += 1;
    }

    for (let j = firstOp; j <= lastOp; j += 1) {
      const sStart = spanStart[j] ?? 0;
      const sEnd = spanEnd[j] ?? 0;
      const localStart = Math.max(e.start, sStart) - sStart;
      const localEnd = Math.min(e.end, sEnd) - sStart;
      const rep = j === firstOp ? e.replacement : '';
      if (localEnd > localStart || rep.length > 0) {
        let list = perOp.get(j);
        if (list === undefined) {
          list = [];
          perOp.set(j, list);
        }
        list.push({ start: localStart, end: localEnd, replacement: rep });
      }
    }
    opCursor = lastOp;
  }

  return perOp.size > 0 ? perOp : null;
}

function scrubEvalOperands(
  text: string,
  words: readonly ShellWord[],
  evalOperandsStart: number,
  depth: number,
  budget: ScrubBudget,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
  backtickEndMap: ReadonlyMap<number, number>,
  edits: TextEdit[],
  inDoubleBrace = false,
  segHasEqOrColon = true,
  evalPrefixText = '',
): void {
  const m = words.length - evalOperandsStart;
  if (m <= 0 || depth + 1 > MAX_SCAN_DEPTH || budget.remainingChars <= 0) return;

  // Provably equivalent O(m) fast-path: when every operand is a single unescaped unquoted token
  // with no `$`, `#`, `&`, or `'` (and no virtual prefix), joining with spaces yields the exact same tokens.
  if (!inDoubleBrace && evalPrefixText.length === 0) {
    let allPlainUnquoted = true;
    for (let j = 0; j < m; j += 1) {
      const w = words[evalOperandsStart + j];
      const p0 = w?.pieces[0];
      if (
        !w ||
        w.pieces.length !== 1 ||
        p0 === undefined ||
        p0.kind !== 'unquoted' ||
        p0.hadEscape ||
        w.decoded.includes('$') ||
        w.decoded.includes('#') ||
        w.decoded.includes('&') ||
        w.decoded.includes("'")
      ) {
        allPlainUnquoted = false;
        break;
      }
    }
    if (allPlainUnquoted) {
      scrubShellSegment(
        text,
        words.slice(evalOperandsStart),
        depth + 1,
        budget,
        ghaEndMap,
        bracketEndMap,
        backtickEndMap,
        edits,
        false,
        segHasEqOrColon,
      );
      return;
    }
  }

  const operandDecoded = new Array<string>(m);
  let outerSubEditsByOp: Map<number, TextEdit[]> | null = null;

  for (let j = 0; j < m; j += 1) {
    const w = words[evalOperandsStart + j];
    if (!w) {
      operandDecoded[j] = '';
      continue;
    }
    if (wordHasEmbeddedSub(w)) {
      const subEdits: TextEdit[] = [];
      scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, subEdits, inDoubleBrace);
      if (subEdits.length > 0) {
        (outerSubEditsByOp ??= new Map<number, TextEdit[]>()).set(j, subEdits);
        operandDecoded[j] = decodeWordWithRawEdits(text, w, subEdits);
        continue;
      }
    }
    operandDecoded[j] = w.decoded;
  }

  const perOp = collectEvalOperandEdits(operandDecoded, depth, budget, evalPrefixText);

  if (outerSubEditsByOp !== null) {
    for (const [opIdx, subEdits] of outerSubEditsByOp) {
      if (perOp === null || !perOp.has(opIdx)) {
        for (const e of subEdits) edits.push(e);
      }
    }
  }

  if (perOp === null) return;

  for (const [opIdx, localEdits] of perOp) {
    const w = words[evalOperandsStart + opIdx];
    if (!w) continue;
    const effDec = operandDecoded[opIdx] ?? '';
    const hadOuterSub = outerSubEditsByOp !== null && outerSubEditsByOp.has(opIdx);
    const newDec = applyTextEdits(effDec, localEdits);
    if (newDec === effDec) {
      if (hadOuterSub) {
        const subEdits = outerSubEditsByOp?.get(opIdx);
        if (subEdits) for (const e of subEdits) edits.push(e);
      }
      continue;
    }
    if (!hadOuterSub && tryEmitInPieceWordEdits(w, localEdits, edits)) {
      continue;
    }
    edits.push({ start: w.rawStart, end: w.rawEnd, replacement: reEncodeShellWord(w, newDec) });
  }
}

function scrubJsonEvalOperands(
  newArgv: string[],
  evalOperandsStart: number,
  depth: number,
  budget: ScrubBudget,
  evalPrefixText = '',
): boolean {
  const operands = newArgv.slice(evalOperandsStart);
  const perOp = collectEvalOperandEdits(operands, depth, budget, evalPrefixText);
  if (perOp === null) return false;
  let changed = false;
  for (const [opIdx, localEdits] of perOp) {
    const orig = operands[opIdx] ?? '';
    const updated = applyTextEdits(orig, localEdits);
    if (updated !== orig) {
      newArgv[evalOperandsStart + opIdx] = updated;
      changed = true;
    }
  }
  return changed;
}

function scrubShellSegment(
  text: string,
  words: readonly ShellWord[],
  depth: number,
  budget: ScrubBudget,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
  backtickEndMap: ReadonlyMap<number, number>,
  edits: TextEdit[],
  inDoubleBrace = false,
  segHasEqOrColon = true,
): void {
  const decodedWords = words.map((w) => w.decoded);
  const segCtx = resolveSegmentContext(decodedWords);
  const scriptTargets = findScriptRunnerArgTargets(decodedWords, segCtx);
  const firstScriptTarget = scriptTargets[0];

  for (let wi = 0; wi < words.length; wi += 1) {
    const w = words[wi];
    if (!w) continue;
    const d = w.decoded;

    // Rule 7A: Script runner (`sh -c`, `bash -c`, `eval`, `su -c`/`--command=`, `env -S`/`--split-string=`)
    let scriptTarget: ScriptRunnerTarget | undefined;
    if (firstScriptTarget !== undefined && firstScriptTarget.wordIdx === wi) {
      scriptTarget = firstScriptTarget;
    } else if (scriptTargets.length > 1) {
      for (let ti = 1; ti < scriptTargets.length; ti += 1) {
        const t = scriptTargets[ti];
        if (t && t.wordIdx === wi) {
          scriptTarget = t;
          break;
        }
      }
    }
    if (scriptTarget !== undefined) {
      const scriptPrefixLen = scriptTarget.prefixLen;
      if (scriptPrefixLen === 0) {
        const scrubbed =
          scriptTarget.isEnvSplit && d.includes('\\_')
            ? scrubEnvSplitPayload(d, depth, budget)
            : scrubInlineSecretsInternal(d, depth + 1, budget);
        if (scrubbed !== d) edits.push({ start: w.rawStart, end: w.rawEnd, replacement: reEncodeShellWord(w, scrubbed) });
      } else {
        const suffix = d.slice(scriptPrefixLen);
        const scrubbed =
          scriptTarget.isEnvSplit && suffix.includes('\\_')
            ? scrubEnvSplitPayload(suffix, depth, budget)
            : scrubInlineSecretsInternal(suffix, depth + 1, budget);
        if (scrubbed !== suffix) {
          const tailSlice = sliceWordFromDecodedOffset(w, scriptPrefixLen);
          if (tailSlice.kind === 'pieces') {
            const tailWord: ShellWord = {
              rawStart: tailSlice.rawStart,
              rawEnd: tailSlice.rawEnd,
              pieces: tailSlice.pieces,
              decoded: suffix,
              unclosed: w.unclosed,
            };
            edits.push({ start: tailSlice.rawStart, end: tailSlice.rawEnd, replacement: reEncodeShellWord(tailWord, scrubbed) });
          } else if (tailSlice.kind === 'unquoted-tail') {
            const replacement = tailSlice.piece.hadEscape ? scrubbed.replace(/([ \t])/g, '\\$1') : scrubbed;
            edits.push({ start: tailSlice.rawValStart, end: tailSlice.rawValEnd, replacement });
          } else {
            edits.push({ start: w.rawStart, end: w.rawEnd, replacement: reEncodeShellWord(w, d.slice(0, scriptPrefixLen) + scrubbed) });
          }
        }
      }
      if (segCtx.evalOperandsStart > wi && wi >= segCtx.cmdIdx) {
        scrubEvalOperands(text, words, segCtx.evalOperandsStart, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace, segHasEqOrColon, segCtx.evalPrefixText);
        break;
      }
      continue;
    }

    // Rule 7A-eval: Complete structural POSIX `eval` joined-script + edit-offset back-mapping
    if (segCtx.evalOperandsStart >= 0 && wi >= segCtx.cmdIdx) {
      if (segCtx.evalOperandsStart < words.length) {
        scrubEvalOperands(text, words, segCtx.evalOperandsStart, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace, segHasEqOrColon, segCtx.evalPrefixText);
      }
      break;
    }

    const isDockerUidGidCtx =
      (segCtx.isDockerLike && segCtx.subCmd !== 'login') ||
      (segCtx.sawContainerExec && wi < segCtx.cmdIdx);

    // Pending credential flag carried across a split `eval` / GNU `env -S` payload boundary
    if (segCtx.pendingFlagTarget !== null && segCtx.pendingFlagTarget.wordIdx === wi) {
      const kind = segCtx.pendingFlagTarget.kind;
      if (kind === 'user') {
        if (d.includes(':')) scrubUserCredWord(text, w, 0, isDockerUidGidCtx, edits);
        scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
      } else {
        const allowAuth = kind === 'long-secret';
        if (!(kind === 'password' && segCtx.isHeuristicPasswordP && PORT_MAPPING_RE.test(d))) {
          const edited = scrubWholeWordIfUnsafe(w, allowAuth, edits);
          if (!edited) scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        } else {
          scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        }
      }
      continue;
    }

    // Fast-path for standalone single-piece `$(...)` / `` `...` `` / `${...}` words
    const p0 = w.pieces[0];
    if (w.pieces.length === 1 && p0 && (p0.kind === 'cmdsub' || p0.kind === 'backtick' || p0.kind === 'brace')) {
      scrubPieceEmbeddedSubs(text, p0, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
      continue;
    }

    const d0 = d.charCodeAt(0);
    if (d0 === 45 /* - */) {
      // Rule 4: Credentialed `-p`/`-P` & `redis-cli -a` (BEFORE curl bundles!)
      const pMatch = classifyPasswordFlag(d, segCtx);
      if (pMatch === 'next' && wi + 1 < words.length) {
        const nextWord = words[wi + 1];
        if (nextWord && !(segCtx.isHeuristicPasswordP && PORT_MAPPING_RE.test(nextWord.decoded))) {
          const edited = scrubWholeWordIfUnsafe(nextWord, false, edits);
          if (!edited) scrubWordEmbeddedSubs(text, nextWord, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        } else {
          scrubWordEmbeddedSubs(text, nextWord, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        }
        wi += 1; continue;
      }
      if (pMatch !== null && pMatch !== 'next') {
        const passDec = d.slice(pMatch.prefixLen);
        let edited = false;
        if (passDec.length > 0 && !(segCtx.isHeuristicPasswordP && PORT_MAPPING_RE.test(passDec))) {
          edited = scrubSlicedWordValue(text, w, sliceWordFromDecodedOffset(w, pMatch.prefixLen), false, edits);
        }
        if (!edited) scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        continue;
      }

      // Rule 2: `-u`/`-U`/`--user`/`--proxy-user`/curl short-option bundles
      const uMatch = classifyUserFlag(d);
      if (uMatch === 'next' && wi + 1 < words.length) {
        const nextWord = words[wi + 1];
        if (nextWord) {
          if (nextWord.decoded.includes(':')) scrubUserCredWord(text, nextWord, 0, isDockerUidGidCtx, edits);
          scrubWordEmbeddedSubs(text, nextWord, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        }
        wi += 1; continue;
      }
      if (uMatch !== null && uMatch !== 'next') {
        if (d.indexOf(':', uMatch.prefixLen) >= 0) scrubUserCredWord(text, w, uMatch.prefixLen, isDockerUidGidCtx, edits);
        scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        continue;
      }

      // Rule 3: Dynamic sensitive `--<flag>`
      const lMatch = classifyLongSecretFlag(d);
      if (lMatch === 'next' && wi + 1 < words.length) {
        const nextWord = words[wi + 1];
        const edited = scrubWholeWordIfUnsafe(nextWord, true, edits);
        if (!edited) scrubWordEmbeddedSubs(text, nextWord, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        wi += 1; continue;
      }
      if (lMatch !== null && lMatch !== 'next') {
        const edited = scrubSlicedWordValue(text, w, sliceWordFromDecodedOffset(w, lMatch.eqIdx + 1), true, edits);
        if (!edited) scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        continue;
      }

      // Rule 1A-container: Attached container env / build-arg flags (`-eKEY=VAL`, `--env=KEY=VAL`, `--build-arg=KEY=VAL`)
      const envFlagMatch = matchAttachedContainerEnvFlag(d, segCtx.isContainerEnvCtx);
      if (envFlagMatch !== null) {
        const edited = scrubSlicedWordValue(text, w, sliceWordFromDecodedOffset(w, envFlagMatch.valOffset), true, edits);
        if (!edited) scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        continue;
      }
    }

    if (!segHasEqOrColon && w.pieces.length === 1 && p0?.kind === 'unquoted') {
      continue;
    }

    // Rule 1A: Unified `KEY=VALUE` across unquoted, quoted-key, and multi-piece logical words
    if (isAsciiIdentStartCode(d0)) {
      const eqIdx = d.indexOf('=');
      if (eqIdx > 1 && eqIdx <= 64) {
        const prevDecoded = wi > 0 ? (words[wi - 1]?.decoded ?? '') : '';
        const isEnvAssignPosition =
          wi < segCtx.cmdIdx ||
          wi === segCtx.pendingEnvAssignWordIdx ||
          segCtx.cmdHead === 'env' ||
          segCtx.cmdHead === 'export' ||
          segCtx.cmdHead === 'declare' ||
          segCtx.cmdHead === 'local' ||
          segCtx.cmdHead === 'typeset' ||
          segCtx.cmdHead === 'readonly' ||
          isStandaloneContainerEnvFlag(prevDecoded, segCtx.isContainerEnvCtx);
        const isSingleQuotedMultiline =
          !isEnvAssignPosition &&
          w.pieces.length === 1 &&
          p0 !== undefined &&
          p0.kind !== 'unquoted' &&
          (d.includes('\n') || d.includes('\r'));
        if (!isSingleQuotedMultiline) {
          const key = d.slice(0, eqIdx);
          if (IDENT_KEY_RE.test(key) && isSensitiveEnvKey(key)) {
            const edited = scrubSlicedWordValue(text, w, sliceWordFromDecodedOffset(w, eqIdx + 1), true, edits);
            if (!edited) scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
            continue;
          }
        }
      }
    }

    // Rule 1B: Spaced `KEY: VALUE` / `Authorization: [Scheme] VALUE` / `KEY = VALUE`
    if (w.pieces.length === 1 && p0?.kind === 'unquoted') {
      if (d.endsWith(':') && d.length > 2) {
        const key = d.slice(0, -1);
        if (HEADER_NAME_RE.test(key) && wi + 1 < words.length) {
          if (/^(?:proxy-)?authorization$/i.test(key)) {
            const w1 = words[wi + 1];
            const w2 = words[wi + 2];
            if (w1 && AUTH_SCHEME_WORD_RE.test(w1.decoded) && w2) {
              const edited = scrubWholeWordIfUnsafe(w2, false, edits);
              if (!edited) scrubWordEmbeddedSubs(text, w2, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
              wi += 2; continue;
            }
            const edited = scrubWholeWordIfUnsafe(w1, true, edits);
            if (!edited) scrubWordEmbeddedSubs(text, w1, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
            wi += 1; continue;
          }
          if (isSensitiveEnvKey(key)) {
            const w1 = words[wi + 1];
            const edited = scrubWholeWordIfUnsafe(w1, true, edits);
            if (!edited) scrubWordEmbeddedSubs(text, w1, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
            wi += 1; continue;
          }
        }
      } else if (wi + 2 < words.length && words[wi + 1]?.decoded === '=' && IDENT_KEY_RE.test(d) && isSensitiveEnvKey(d)) {
        const w2 = words[wi + 2];
        const edited = scrubWholeWordIfUnsafe(w2, true, edits);
        if (!edited) scrubWordEmbeddedSubs(text, w2, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        wi += 2; continue;
      }
    }

    // Rule 5: HTTP Headers (`-H`, `-kH`/`-sH`/`-fsSLH`, `--header=`, `--proxy-header=`, bare headers)
    if (d.includes(':')) {
      const hasQuoteOrSpaceAfterColon = w.pieces.length > 1 || (p0 !== undefined && p0.kind !== 'unquoted') || d.includes(': ');
      const hMatch = matchSensitiveHeader(d, segCtx.cmdHead, hasQuoteOrSpaceAfterColon);
      if (hMatch !== null) {
        const { valIdx, allowAuthPrefix } = findHeaderValueOffset(d, hMatch);
        const edited = scrubSlicedWordValue(text, w, sliceWordFromDecodedOffset(w, valIdx), allowAuthPrefix, edits);
        if (!edited) scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        continue;
      }
    }

    // Rule 6: Credentialed URIs (targeted password-only edits + embedded subs + multi-command quoted fallback)
    if (d.includes('://') && d.includes('@')) {
      const uriEdits: TextEdit[] = [];
      if (scrubUriWord(text, w, uriEdits)) {
        for (const e of uriEdits) edits.push(e);
        const subEdits: TextEdit[] = [];
        scrubWordEmbeddedSubs(text, w, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, subEdits, inDoubleBrace);
        for (const e of subEdits) edits.push(e);
        for (const p of w.pieces) {
          if (
            (p.kind === 'double' || p.kind === 'single' || p.kind === 'ansic') &&
            (p.decoded.includes(' ') || p.decoded.includes('\t') || p.decoded.includes('\n')) &&
            QUOTED_FALLBACK_TRIGGER_RE.test(p.decoded)
          ) {
            const openLen = p.kind === 'ansic' || p.prefixDollar ? 2 : 1;
            const innerStart = p.rawStart + openLen;
            const innerEnd = p.unclosed ? p.rawEnd : p.rawEnd - 1;
            const localEdits: TextEdit[] = [];
            for (const e of uriEdits) {
              if (e.start >= innerStart && e.end <= innerEnd) {
                localEdits.push({ start: e.start - innerStart, end: e.end - innerStart, replacement: e.replacement });
              }
            }
            for (const e of subEdits) {
              if (e.start >= innerStart && e.end <= innerEnd) {
                localEdits.push({ start: e.start - innerStart, end: e.end - innerStart, replacement: e.replacement });
              }
            }
            const rawInner = text.slice(innerStart, innerEnd);
            const afterRaw = applyTextEdits(rawInner, localEdits);
            const afterDec =
              p.kind === 'double' && afterRaw.includes('\\')
                ? unescapeDouble(afterRaw)
                : p.kind === 'ansic' && afterRaw.includes('\\')
                  ? unescapeAnsiC(afterRaw)
                  : afterRaw;
            const scrubbedFull = scrubInlineSecretsInternal(afterDec, depth + 1, budget);
            if (scrubbedFull !== afterDec) {
              edits.push({
                start: p.rawStart,
                end: p.rawEnd,
                replacement: reEncodeShellWord(
                  { rawStart: p.rawStart, rawEnd: p.rawEnd, pieces: [p], decoded: p.decoded, unclosed: p.unclosed },
                  scrubbedFull,
                ),
              });
            }
          }
        }
        continue;
      }
    }

    // Rule 7B: Embedded command/brace substitutions & guarded fallback for non-script quoted pieces
    for (const p of w.pieces) {
      if (p.kind === 'cmdsub' || p.kind === 'backtick' || p.kind === 'brace') {
        scrubPieceEmbeddedSubs(text, p, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace);
        continue;
      }
      if (p.kind === 'double' && p.embeddedSubs && p.embeddedSubs.length > 0) {
        const subEdits: TextEdit[] = [];
        scrubPieceEmbeddedSubs(text, p, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, subEdits, inDoubleBrace);
        if (subEdits.length > 0) {
          if (QUOTED_FALLBACK_TRIGGER_RE.test(p.decoded)) {
            const openLen = p.prefixDollar ? 2 : 1;
            const innerStart = p.rawStart + openLen;
            const innerEnd = p.unclosed ? p.rawEnd : p.rawEnd - 1;
            const afterSubRaw = applyTextEdits(
              text.slice(innerStart, innerEnd),
              subEdits.map((e) => ({
                start: e.start - innerStart,
                end: e.end - innerStart,
                replacement: e.replacement,
              })),
            );
            const afterSubDec = afterSubRaw.includes('\\') ? unescapeDouble(afterSubRaw) : afterSubRaw;
            const scrubbedFull = scrubInlineSecretsInternal(afterSubDec, depth + 1, budget);
            if (scrubbedFull !== afterSubDec) {
              edits.push({
                start: p.rawStart,
                end: p.rawEnd,
                replacement: reEncodeShellWord(
                  { rawStart: p.rawStart, rawEnd: p.rawEnd, pieces: [p], decoded: p.decoded, unclosed: p.unclosed },
                  scrubbedFull,
                ),
              });
              continue;
            }
          }
          for (const e of subEdits) edits.push(e);
          continue;
        }
      }
      if ((p.kind === 'double' || p.kind === 'single' || p.kind === 'ansic') && QUOTED_FALLBACK_TRIGGER_RE.test(p.decoded)) {
        const scrubbed = scrubInlineSecretsInternal(p.decoded, depth + 1, budget);
        if (scrubbed !== p.decoded) {
          edits.push({
            start: p.rawStart,
            end: p.rawEnd,
            replacement: reEncodeShellWord({ rawStart: p.rawStart, rawEnd: p.rawEnd, pieces: [p], decoded: p.decoded, unclosed: p.unclosed }, scrubbed),
          });
        }
      }
    }
  }
}

function applyTextEdits(text: string, edits: readonly TextEdit[]): string {
  if (edits.length === 0) return text;
  const sorted = edits.length === 1 ? edits : [...edits].sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  let out = '';
  let cursor = 0;
  for (const e of sorted) {
    if (e.start < cursor) continue;
    out += text.slice(cursor, e.start) + e.replacement;
    cursor = e.end;
  }
  return out + text.slice(cursor);
}

function scanShellRange(
  text: string,
  rangeStart: number,
  rangeEnd: number,
  ghaEndMap: ReadonlyMap<number, number>,
  bracketEndMap: ReadonlyMap<number, number>,
  backtickEndMap: ReadonlyMap<number, number>,
  depth: number,
  budget: ScrubBudget,
  edits: TextEdit[],
  allowComments = true,
  inDoubleBrace = false,
  allowSingleQuotes = !inDoubleBrace,
): void {
  if (rangeStart >= rangeEnd || depth > MAX_SCAN_DEPTH) return;

  const cursor: LexCursor = {
    pos: rangeStart,
    noMoreSingleQuote: false,
    noMoreUnescapedSingleQuote: false,
    noMoreUnescapedDoubleQuote: false,
    nextCtrlOpCache: -2,
    segHasEqOrColon: false,
    segHasDash: false,
    segHasSubOrQuote: false,
  };
  const wordsBuf: ShellWord[] = [];

  while (cursor.pos < rangeEnd) {
    const prevPos = cursor.pos;
    lexNextSegment(text, rangeEnd, cursor, ghaEndMap, bracketEndMap, backtickEndMap, wordsBuf, allowComments, allowSingleQuotes);
    if (
      wordsBuf.length > 0 &&
      (cursor.segHasEqOrColon || cursor.segHasDash || cursor.segHasSubOrQuote) &&
      !(wordsBuf.length === 1 && !cursor.segHasEqOrColon && !cursor.segHasSubOrQuote)
    ) {
      scrubShellSegment(text, wordsBuf, depth, budget, ghaEndMap, bracketEndMap, backtickEndMap, edits, inDoubleBrace, cursor.segHasEqOrColon);
    }
    if (cursor.pos === prevPos) cursor.pos += 1;
  }
}

function scrubInlineSecretsInternal(text: string, depth: number, budget: ScrubBudget): string {
  if (text.length === 0 || depth > MAX_SCAN_DEPTH) return text;
  if (depth > 0 && budget.remainingChars <= 0) return text;
  if (!text.includes('=') && !text.includes(':') && !text.includes('-') && !text.includes('${')) return text;
  if (depth > 0) budget.remainingChars -= text.length;

  const jsonScrubbed = tryScrubJsonExecForm(text, depth, budget);
  if (jsonScrubbed !== null) return jsonScrubbed;

  const ghaEndMap = buildGhaExprEndMap(text);
  const bracketEndMap = buildBracketEndMap(text, ghaEndMap);
  const backtickEndMap = buildBacktickEndMap(text, ghaEndMap, bracketEndMap);

  const edits: TextEdit[] = [];
  scanShellRange(text, 0, text.length, ghaEndMap, bracketEndMap, backtickEndMap, depth, budget, edits);
  return applyTextEdits(text, edits);
}

/**
 * Provably O(N) word-level shell & JSON-exec defense-in-depth redactor for inline sensitive
 * assignments, CLI credentials, HTTP headers, credentialed URIs, and recursively decoded
 * shell/subshell scripts — preserving verified raw-syntax `${{ ... }}` and `$VAR`/`${VAR}` refs.
 */
export function scrubInlineSecrets(text: string): string {
  if (
    text.length === 0 ||
    (!text.includes('=') && !text.includes(':') && !text.includes('-') && !text.includes('${'))
  ) {
    return text;
  }
  return scrubInlineSecretsInternal(text, 0, { remainingChars: Math.max(text.length * 6, 65_536) });
}

// ---------------------------------------------------------------------------
// 7. Collision-Free Sentinel Shielding & Canonical Finding Factories
// ---------------------------------------------------------------------------

function chooseSentinelPrefix(text: string): string {
  if (!text.includes('[PGX')) return 'PGX';
  const used = new Set<number>();
  const re = /\[PGX(\d*)_/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const digits = m[1] ?? '';
    const num = digits.length === 0 ? 0 : Number(digits);
    if (Number.isSafeInteger(num) && num >= 0 && num <= text.length) used.add(num);
  }
  let n = 0;
  while (used.has(n)) n += 1;
  return n === 0 ? 'PGX' : `PGX${n}`;
}

function scrubAllSecrets(text: string): string {
  const inlineScrubbed = scrubInlineSecrets(text);
  const needsGhaShield = inlineScrubbed.includes('${{');
  const needsUriShield = inlineScrubbed.includes('://') && inlineScrubbed.includes('@');
  if (!needsGhaShield && !needsUriShield) return scrubRawSecrets(inlineScrubbed);

  const shieldIntervals: Array<{ start: number; end: number }> = [];
  if (needsGhaShield) {
    const ghaEndMap = buildGhaExprEndMap(inlineScrubbed);
    for (const [start, end] of ghaEndMap.entries()) {
      const expr = inlineScrubbed.slice(start, end);
      if (detectProviderSecretInText(expr) !== null) continue;
      let shieldStart = start;
      const before = inlineScrubbed.slice(Math.max(0, start - 16), start);
      const schemeBefore = /(?:Bearer|Basic|Token|ApiKey|OAuth|Digest|Bot)[ \t]+$/i.exec(before);
      if (schemeBefore) {
        const candStart = start - schemeBefore[0].length;
        if (candStart === 0 || '"\'=:'.includes(inlineScrubbed[candStart - 1] ?? '')) {
          shieldStart = candStart;
        }
      }
      shieldIntervals.push({ start: shieldStart, end });
    }
  }
  if (needsUriShield) {
    for (const m of findCredentialedUris(inlineScrubbed)) {
      if (m.isSafe && !m.password.includes('{{') && detectProviderSecretInText(m.password) === null) {
        shieldIntervals.push({ start: m.passwordStart, end: m.passwordEnd });
      }
    }
  }
  if (shieldIntervals.length === 0) return scrubRawSecrets(inlineScrubbed);

  shieldIntervals.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  const prefix = chooseSentinelPrefix(inlineScrubbed);
  const tokenMap = new Map<string, string>();
  let shielded = '';
  let cursor = 0;

  for (const { start, end } of shieldIntervals) {
    if (start < cursor) continue;
    const token = `[${prefix}_${tokenMap.size}]`;
    shielded += inlineScrubbed.slice(cursor, start) + token;
    tokenMap.set(token, inlineScrubbed.slice(start, end));
    cursor = end;
  }
  if (tokenMap.size === 0) return scrubRawSecrets(inlineScrubbed);

  shielded += inlineScrubbed.slice(cursor);
  const restoreRe = new RegExp(`\\[${prefix}_\\d+\\]`, 'g');
  return scrubRawSecrets(shielded).replace(restoreRe, (match) => tokenMap.get(match) ?? match);
}

/**
 * Truncates and scrubs an excerpt safely without ever leaking raw secrets.
 * Scrubs BEFORE collapsing newlines so multiline command boundaries remain intact.
 */
export function safeExcerpt(raw: string | undefined, maxLen = 180): string | undefined {
  if (raw === undefined || raw.trim().length === 0) return undefined;
  const scrubbed = scrubAllSecrets(raw);
  const singleLine = scrubbed.replace(/\r?\n/g, ' ').replace(/\s+/g, ' ').trim();
  if (singleLine.length === 0) return undefined;
  return singleLine.length > maxLen ? `${singleLine.slice(0, maxLen - 3)}...` : singleLine;
}

/**
 * Canonical finding factory guaranteeing 1-indexed clamped locations and
 * defense-in-depth secret scrubbing on message & maskedExcerpt.
 */
export function createFinding(input: CreateFindingInput): AuditFinding {
  const loc = clampLocation(input.location);
  const scrubbedMessage = scrubAllSecrets(input.message);
  const scrubbedExcerpt = input.maskedExcerpt !== undefined ? safeExcerpt(input.maskedExcerpt) : undefined;
  return {
    id: input.id,
    tool: 'pipeguard',
    severity: input.severity,
    category: input.category,
    title: input.title,
    message: scrubbedMessage,
    file: input.file,
    line: loc.line,
    column: loc.column,
    endLine: loc.endLine,
    endColumn: loc.endColumn,
    standards: [...input.standards],
    remediation: input.remediation,
    fixable: input.fixable,
    ...(scrubbedExcerpt !== undefined ? { maskedExcerpt: scrubbedExcerpt } : {}),
  };
}

/**
 * Deterministic canonical finding comparator: `(file, line, column, severity, id, message)`.
 */
export function sortFindingsDeterministically(findings: AuditFinding[]): AuditFinding[] {
  return [...findings].sort((a, b) => {
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    const rankDiff = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    if (rankDiff !== 0) return rankDiff;
    if (a.id !== b.id) return a.id < b.id ? -1 : 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });
}
