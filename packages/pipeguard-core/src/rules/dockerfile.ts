import type { AuditFinding } from '@suite/reporters';
import {
  baseCommandName,
  extractRunShellBody,
  extractShellDashC,
  isPipefailShell,
  parseEnvOrArgAssignments,
  parseShellOptionFlags,
  ShellScopeStack,
  skipShellPrefixes,
  splitShellSegments,
  stripLeadingGrouping,
  stripShellComments,
  stripShellQuotes,
  tokenizeDockerfileArgs,
  tokenizeShellWords,
  unwrapExecPrefixes,
  type DockerfileInstruction,
  type DockerfileStage,
  type ParsedDockerfile,
} from '../parsers/dockerfile.js';
import { buildMaskedSecretExcerpt, detectHardcodedSecret } from '../shared/secrets.js';
import {
  createFinding,
  safeExcerpt,
  sortFindingsDeterministically,
  type CreateFindingInput,
} from './helpers.js';

export { skipShellPrefixes, tokenizeShellWords };

const ARCHIVE_EXT_RE =
  /\.(?:tar|tar\.gz|tgz|tar\.bz2|tbz2|tar\.xz|txz|tar\.zst|tzst|tar\.lz|gz|bz2|xz|zst|lz4)$/i;
const REMOTE_URL_RE = /^(?:https?|ftp):\/\//i;
const GIT_URL_RE = /^(?:git@|git:\/\/|ssh:\/\/)|\.git(?:#.*)?$/i;

const APT_NO_RECOMMENDS_RE = /--no-install-recommends\b|APT::Install-Recommends=["']?false["']?/i;
const PIP_INLINE_NOCACHE_RE = /\bPIP_NO_CACHE_DIR\s*=\s*["']?(?:1|true|yes|on)["']?/i;

const OCTAL_WORLD_WRITABLE_RE = /^0?[0-7]?[0-7]{2}[2367]$/;
const SYMBOLIC_WORLD_WRITABLE_RE = /(?:^|,)(?:[ugoa]*o|a|ugo)?[+=][rwxXst]*w/i;

const INTERPRETER_COMMANDS = new Set([
  'sh',
  'bash',
  'zsh',
  'ash',
  'dash',
  'ksh',
  'python',
  'python3',
  'perl',
  'ruby',
  'node',
  'php',
]);

// Complete set of curl short options taking an argument (verified against `curl --help all`).
// Case-sensitive: e.g., `-o <file>` takes an argument whereas `-O` (`--remote-name`) is boolean!
const CURL_SHORT_VALUE_OPTIONS = new Set([
  'o', // --output
  'H', // --header
  'd', // --data
  'A', // --user-agent
  'u', // --user
  'U', // --proxy-user
  'e', // --referer
  'b', // --cookie
  'c', // --cookie-jar
  'D', // --dump-header
  'F', // --form
  'K', // --config
  'm', // --max-time
  'T', // --upload-file
  'w', // --write-out
  'x', // --proxy
  'X', // --request
  'E', // --cert
  'r', // --range
  'z', // --time-cond
  'y', // --speed-time
  'Y', // --speed-limit
  'C', // --continue-at
  'Q', // --quote
  't', // --telnet-option
  'P', // --ftp-port
]);

const CURL_LONG_VALUE_FLAGS = new Set([
  '--header',
  '--data',
  '--data-raw',
  '--data-binary',
  '--data-urlencode',
  '--data-ascii',
  '--json',
  '--user-agent',
  '--user',
  '--proxy-user',
  '--output',
  '--output-dir',
  '--referer',
  '--cookie',
  '--cookie-jar',
  '--dump-header',
  '--form',
  '--form-string',
  '--config',
  '--request',
  '--max-time',
  '--connect-timeout',
  '--proxy',
  '--write-out',
  '--upload-file',
  '--cert',
  '--key',
  '--cacert',
  '--capath',
  '--range',
  '--time-cond',
  '--speed-time',
  '--speed-limit',
  '--continue-at',
  '--quote',
  '--telnet-option',
  '--retry',
  '--retry-delay',
  '--retry-max-time',
  '--limit-rate',
  '--max-redirs',
  '--resolve',
  '--connect-to',
  '--interface',
  '--oauth2-bearer',
  '--unix-socket',
  '--url',
]);

function curlTokensDisableTls(tokens: readonly string[]): boolean {
  for (let tIdx = 1; tIdx < tokens.length; tIdx += 1) {
    const tok = tokens[tIdx] ?? '';
    if (tok === '--') break;
    if (tok === '--insecure' || tok === '--proxy-insecure') {
      return true;
    }
    if (tok.startsWith('--')) {
      if (!tok.includes('=') && CURL_LONG_VALUE_FLAGS.has(tok.toLowerCase())) {
        tIdx += 1;
      }
      continue;
    }
    if (tok.startsWith('-') && tok.length > 1) {
      let consumesNextToken = false;
      for (let cIdx = 1; cIdx < tok.length; cIdx += 1) {
        const ch = tok[cIdx] ?? '';
        if (ch === 'k') {
          return true;
        }
        if (CURL_SHORT_VALUE_OPTIONS.has(ch)) {
          // If this value-taking flag ends the bundle (`-o`, `-fsSLo`), its value is `tokens[tIdx + 1]`.
          // Otherwise (`-ooutk`, `-sooutk`, `-uadmin:k`), trailing chars are its attached value, NOT `-k`.
          if (cIdx === tok.length - 1) {
            consumesNextToken = true;
          }
          break;
        }
      }
      if (consumesNextToken) {
        tIdx += 1;
      }
    }
  }
  return false;
}

interface SplitWordMatcher {
  readonly literalRe: RegExp;
  readonly codes: Uint8Array;
  readonly lps: Uint8Array;
  readonly anchorLower: string;
  readonly anchorUpper: string;
  readonly anchor2Lower: string;
  readonly anchor2Upper: string;
}

function createSplitWordMatcher(
  wordLower: string,
  anchorLower: string,
  anchor2Lower = '',
): SplitWordMatcher {
  const m = wordLower.length;
  const codes = new Uint8Array(m);
  for (let i = 0; i < m; i += 1) {
    codes[i] = wordLower.charCodeAt(i);
  }
  const lps = new Uint8Array(m);
  let len = 0;
  for (let i = 1; i < m; i += 1) {
    while (len > 0 && codes[i] !== codes[len]) {
      len = lps[len - 1] ?? 0;
    }
    if (codes[i] === codes[len]) {
      len += 1;
      lps[i] = len;
    }
  }
  const escaped = wordLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return {
    literalRe: new RegExp(escaped, 'i'),
    codes,
    lps,
    anchorLower,
    anchorUpper: anchorLower.toUpperCase(),
    anchor2Lower,
    anchor2Upper: anchor2Lower.toUpperCase(),
  };
}

/**
 * Strictly O(N), zero-backtracking, zero-allocation KMP matcher for `wordLower` appearing either
 * verbatim or split across shell quotes / backslash escapes / ANSI-C `$'...'` markers
 * (e.g., `"ch""mod"`, `ch\mod`, `ch$'m'od`, `c\url`, `"cu""rl"`, `c"u"rl`, `s$'u'do`).
 */
function hasRawOrSplitWord(text: string, matcher: SplitWordMatcher): boolean {
  if (!text.includes(matcher.anchorLower) && !text.includes(matcher.anchorUpper)) {
    return false;
  }
  if (
    matcher.anchor2Lower.length > 0 &&
    !text.includes(matcher.anchor2Lower) &&
    !text.includes(matcher.anchor2Upper)
  ) {
    return false;
  }
  if (matcher.literalRe.test(text)) {
    return true;
  }
  if (!text.includes('"') && !text.includes("'") && !text.includes('\\')) {
    return false;
  }
  const codes = matcher.codes;
  const lps = matcher.lps;
  const m = codes.length;
  let matched = 0;
  const n = text.length;

  for (let i = 0; i < n; i += 1) {
    let c = text.charCodeAt(i);
    if (c <= 92) {
      if (c === 34 /* " */ || c === 39 /* ' */ || c === 92 /* \ */ || c === 36 /* $ */) {
        continue;
      }
      if (c >= 65 && c <= 90) {
        c += 32;
      }
    }
    while (matched > 0 && c !== codes[matched]) {
      matched = lps[matched - 1] ?? 0;
    }
    if (c === codes[matched]) {
      matched += 1;
      if (matched === m) {
        return true;
      }
    }
  }
  return false;
}

const SUDO_MATCHER = createSplitWordMatcher('sudo', 'd');
const CHMOD_MATCHER = createSplitWordMatcher('chmod', 'd', 'm');
const CURL_MATCHER = createSplitWordMatcher('curl', 'r');
const WGET_MATCHER = createSplitWordMatcher('wget', 'w');
const NODE_TLS_MATCHER = createSplitWordMatcher('node_tls_reject_unauthorized', 'z');
const GIT_SSL_MATCHER = createSplitWordMatcher('git_ssl_no_verify', 'v');
const PYTHON_HTTPS_MATCHER = createSplitWordMatcher('pythonhttpsverify', 'y');
const SET_MATCHER = createSplitWordMatcher('set', 't');

const TLS_DISABLE_ENV_RE =
  /^(?:NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=(?:true|1)|PYTHONHTTPSVERIFY=0)$/i;

function hasDownloaderKeyword(text: string): boolean {
  return hasRawOrSplitWord(text, CURL_MATCHER) || hasRawOrSplitWord(text, WGET_MATCHER);
}

function hasTlsEnvKeyword(text: string): boolean {
  return (
    hasRawOrSplitWord(text, NODE_TLS_MATCHER) ||
    hasRawOrSplitWord(text, GIT_SSL_MATCHER) ||
    hasRawOrSplitWord(text, PYTHON_HTTPS_MATCHER)
  );
}

const HEAVY_BASE_IMAGES = new Set([
  'node',
  'python',
  'golang',
  'go',
  'rust',
  'maven',
  'gradle',
  'openjdk',
  'eclipse-temurin',
  'ruby',
  'php',
  'ubuntu',
  'debian',
  'centos',
  'fedora',
  'gcc',
  'buildpack-deps',
]);
const MINIMAL_IMAGE_TAG_RE = /(?:slim|alpine|distroless|minimal|micro|chiseled|jre|runtime|aspnet)/i;
const BUILD_COMMAND_RE =
  /\b(?:npm\s+(?:run\s+build|ci|install)|yarn\s+build|pnpm\s+build|tsc\b|vite\s+build|webpack\b|go\s+build|cargo\s+build|mvn\s+|gradle\b|gcc\b|g\+\+|make\b|cmake\b|build-essential|pip3?\s+install|composer\s+install|bundle\s+install|dotnet\s+(?:build|publish))\b/i;

const NPM_VALUE_FLAGS = new Set([
  '--registry',
  '--prefix',
  '--cache',
  '--loglevel',
  '--omit',
  '--include',
  '--only',
  '--workspace',
  '-w',
  '--os',
  '--cpu',
  '--libc',
  '--userconfig',
  '--location',
  '--tag',
]);



function commandTokensOfSegment(seg: string): string[] {
  const rawTokens = seg.trim().split(/\s+/).filter((t) => t.length > 0);
  const { nextIdx } = skipShellPrefixes(rawTokens, 0);
  const result: string[] = [];
  for (let k = nextIdx; k < rawTokens.length; k += 1) {
    const t = stripLeadingGrouping(rawTokens[k] ?? '');
    if (t.length > 0) result.push(t);
  }
  return result;
}

const APT_VALUE_FLAGS = new Set([
  '-o',
  '--option',
  '-c',
  '--config-file',
  '-t',
  '--target-release',
  '--default-release',
  '-a',
  '--host-architecture',
]);

const APK_VALUE_FLAGS = new Set([
  '-p',
  '--root',
  '-X',
  '--repository',
  '--repositories-file',
  '--keys-dir',
  '--cache-dir',
  '--arch',
  '--wait',
  '--timeout',
]);

/**
 * Finds the index of the FIRST non-flag subcommand token after `cmdIdx` for `apt`/`apt-get`
 * or `apk`, properly skipping boolean flags and option-taking flag values (e.g. `-o Opt=Val`,
 * `-t release`, `-c file`, `-p root`, `--root dir`, `-X repo`).
 * Immediately stops on the first non-flag token so `apt-get remove -y install` and `apk del add`
 * are never mistaken for `install` / `add`.
 */
export function findPackageManagerSubcommandIndex(
  tokens: readonly string[],
  cmdIdx: number,
  manager: 'apt' | 'apk',
): number {
  const valueFlags = manager === 'apt' ? APT_VALUE_FLAGS : APK_VALUE_FLAGS;
  for (let i = cmdIdx + 1; i < tokens.length; i += 1) {
    const raw = tokens[i] ?? '';
    if (raw.length === 0) continue;
    if (raw === '--') {
      return i + 1 < tokens.length ? i + 1 : -1;
    }
    if (raw.startsWith('-')) {
      const flagKey = raw.startsWith('--') ? raw.toLowerCase() : raw;
      if (!raw.includes('=') && valueFlags.has(flagKey)) {
        i += 1;
        // If quote interiors were replaced by spaces, skip matching closing bare quote token too
        const valTok = tokens[i];
        if ((valTok === '"' || valTok === "'") && tokens[i + 1] === valTok) {
          i += 1;
        }
      }
      continue;
    }
    return i;
  }
  return -1;
}

function extractCommandTokens(rawSegment: string): {
  envAssignments: string[];
  tokens: string[];
  usedSudo: boolean;
} {
  const words = tokenizeShellWords(rawSegment);
  const { remaining, envAssignments, usedSudo } = unwrapExecPrefixes(words);
  const tokens: string[] = [];
  for (let k = 0; k < remaining.length; k += 1) {
    const t = k === 0 ? stripLeadingGrouping(remaining[k] ?? '') : (remaining[k] ?? '');
    if (t.length > 0) tokens.push(t);
  }
  return { envAssignments, tokens, usedSudo };
}

function pushTrimmedSlice(out: string[], text: string, start: number, end: number): void {
  const trimmed = text.slice(start, end).trim();
  if (trimmed.length > 0) out.push(trimmed);
}

function splitShellCommandLists(script: string): string[] {
  if (
    !script.includes('&') &&
    !script.includes(';') &&
    !script.includes('\n') &&
    !script.includes('||') &&
    !script.includes('case')
  ) {
    const trimmed = script.trim();
    return trimmed.length > 0 ? [trimmed] : [];
  }
  const lists: string[] = [];
  let listStart = 0;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  if (script.includes('case')) {
    scope = new ShellScopeStack();
    scope.pushTop();
  }
  const len = script.length;

  for (let i = 0; i < len; i += 1) {
    const c = script.charCodeAt(i);
    if (inAnsiC) {
      if (c === 92 /* \ */ && i + 1 < len) i += 1;
      else if (c === 39 /* ' */) inAnsiC = false;
      continue;
    }
    if (inDouble) {
      if (c === 92 /* \ */ && i + 1 < len) i += 1;
      else if (c === 36 /* $ */ && i + 1 < len) {
        const next = script.charCodeAt(i + 1);
        if (next === 40 /* ( */) {
          (scope ??= new ShellScopeStack()).pushCmdSub(true);
          inDouble = false;
          i += 1;
        } else if (next === 123 /* { */) {
          (scope ??= new ShellScopeStack()).pushBrace(true, true);
          inDouble = false;
          i += 1;
        }
      } else if (c === 96 /* ` */) {
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        inDouble = false;
      } else if (c === 34 /* " */) inDouble = false;
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      if (scope.opaqueDepth === 0) {
        if (scope.isCasePatternTop() && c === 41 /* ) */) {
          i = scope.step(script, i, len);
          inDouble = scope.nextInDouble;
          inAnsiC = scope.nextInAnsiC;
          listStart = i + 1;
          continue;
        }
        if (scope.isSplitCommandLevel()) {
          if (c === 38 /* & */) {
            const next = i + 1 < len ? script.charCodeAt(i + 1) : 0;
            const prev = i > 0 ? script.charCodeAt(i - 1) : 0;
            const isSplitAmp =
              next === 38 /* && */ ||
              (prev !== 62 /* > */ && prev !== 60 /* < */ && prev !== 124 /* | */ && next !== 62 /* > */);
            if (isSplitAmp) {
              pushTrimmedSlice(lists, script, listStart, i);
              i = scope.step(script, i, len);
              inDouble = scope.nextInDouble;
              inAnsiC = scope.nextInAnsiC;
              listStart = i + 1;
              continue;
            }
          } else if (c === 124 /* | */ && i + 1 < len && script.charCodeAt(i + 1) === 124 /* | */) {
            pushTrimmedSlice(lists, script, listStart, i);
            i = scope.step(script, i, len);
            inDouble = scope.nextInDouble;
            inAnsiC = scope.nextInAnsiC;
            listStart = i + 1;
            continue;
          } else if (c === 59 /* ; */ || c === 10 /* \n */) {
            pushTrimmedSlice(lists, script, listStart, i);
            i = scope.step(script, i, len);
            inDouble = scope.nextInDouble;
            inAnsiC = scope.nextInAnsiC;
            listStart = i + 1;
            continue;
          }
        }
      }
      const prevDepth = scope.frames.length;
      const start = i;
      i = scope.step(script, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      // Preserve leading subshell `(` before `case` (e.g. `( case a in a) set -o pipefail;; esac ); echo a | cat`)
      // so `hasUnprotectedPipe()` does not leak subshell `pipefail` state when the `case` pattern header is skipped.
      if (scope.opaqueDepth === 0 && scope.frames.length > prevDepth && scope.isCaseTop()) {
        const beforeCase = script.slice(listStart, start).trim();
        if (beforeCase.startsWith('(')) {
          lists.push(beforeCase);
          listStart = start;
        }
      }
      continue;
    }
    if (c === 92 /* \ */ && i + 1 < len) {
      i += 1;
      continue;
    }
    if (c === 36 /* $ */ && i + 1 < len) {
      const next = script.charCodeAt(i + 1);
      if (next === 39 /* ' */) {
        inAnsiC = true;
        i += 1;
        continue;
      }
      if (next === 123 /* { */) {
        (scope ??= new ShellScopeStack()).pushBrace(false, false);
        i += 1;
        continue;
      }
    }
    if (c === 39 /* ' */) {
      const closeIdx = script.indexOf("'", i + 1);
      if (closeIdx < 0) break;
      i = closeIdx;
      continue;
    }
    if (c === 34 /* " */) {
      inDouble = true;
      continue;
    }
    if (c === 38 /* & */) {
      const next = i + 1 < len ? script.charCodeAt(i + 1) : 0;
      if (next === 38 /* & */) {
        pushTrimmedSlice(lists, script, listStart, i);
        i += 1;
        listStart = i + 1;
        continue;
      }
      const prev = i > 0 ? script.charCodeAt(i - 1) : 0;
      if (prev !== 62 /* > */ && prev !== 60 /* < */ && prev !== 124 /* | */ && next !== 62 /* > */) {
        pushTrimmedSlice(lists, script, listStart, i);
        listStart = i + 1;
        continue;
      }
      continue;
    }
    if (c === 124 /* | */ && i + 1 < len && script.charCodeAt(i + 1) === 124 /* | */) {
      pushTrimmedSlice(lists, script, listStart, i);
      i += 1;
      listStart = i + 1;
      continue;
    }
    if (c === 59 /* ; */ || c === 10 /* \n */) {
      pushTrimmedSlice(lists, script, listStart, i);
      listStart = i + 1;
      continue;
    }
  }
  pushTrimmedSlice(lists, script, listStart, len);
  return lists;
}

function splitUnquotedPipes(listCmd: string): string[] {
  if (!listCmd.includes('|')) {
    const trimmed = listCmd.trim();
    return trimmed.length > 0 ? [trimmed] : [];
  }
  const stages: string[] = [];
  let stageStart = 0;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  if (listCmd.includes('case')) {
    scope = new ShellScopeStack();
    scope.pushTop();
  }
  const len = listCmd.length;

  for (let i = 0; i < len; i += 1) {
    const c = listCmd.charCodeAt(i);
    if (inAnsiC) {
      if (c === 92 /* \ */ && i + 1 < len) i += 1;
      else if (c === 39 /* ' */) inAnsiC = false;
      continue;
    }
    if (inDouble) {
      if (c === 92 /* \ */ && i + 1 < len) i += 1;
      else if (c === 36 /* $ */ && i + 1 < len) {
        const next = listCmd.charCodeAt(i + 1);
        if (next === 40 /* ( */) {
          (scope ??= new ShellScopeStack()).pushCmdSub(true);
          inDouble = false;
          i += 1;
        } else if (next === 123 /* { */) {
          (scope ??= new ShellScopeStack()).pushBrace(true, true);
          inDouble = false;
          i += 1;
        }
      } else if (c === 96 /* ` */) {
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        inDouble = false;
      } else if (c === 34 /* " */) inDouble = false;
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      if (scope.isSplitCommandLevel() && c === 124 /* | */) {
        const next = i + 1 < len ? listCmd.charCodeAt(i + 1) : 0;
        if (next !== 124 /* || */) {
          pushTrimmedSlice(stages, listCmd, stageStart, i);
          i = scope.step(listCmd, i, len); // advances past `|` or `|&`
          inDouble = scope.nextInDouble;
          inAnsiC = scope.nextInAnsiC;
          stageStart = i + 1;
          continue;
        }
      }
      i = scope.step(listCmd, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      continue;
    }
    if (c === 92 /* \ */ && i + 1 < len) {
      i += 1;
      continue;
    }
    if (c === 36 /* $ */ && i + 1 < len) {
      const next = listCmd.charCodeAt(i + 1);
      if (next === 39 /* ' */) {
        inAnsiC = true;
        i += 1;
        continue;
      }
      if (next === 40 /* ( */) {
        (scope ??= new ShellScopeStack()).pushCmdSub(false);
        i += 1;
        continue;
      }
      if (next === 123 /* { */) {
        (scope ??= new ShellScopeStack()).pushBrace(false, false);
        i += 1;
        continue;
      }
    }
    if (c === 39 /* ' */) {
      const closeIdx = listCmd.indexOf("'", i + 1);
      if (closeIdx < 0) break;
      i = closeIdx;
      continue;
    }
    if (c === 34 /* " */) {
      inDouble = true;
      continue;
    }
    if (c === 124 /* | */) {
      const next = i + 1 < len ? listCmd.charCodeAt(i + 1) : 0;
      if (next === 124 /* | */) {
        i += 1; // keep logical OR `||` inside the current stage slice
        continue;
      }
      pushTrimmedSlice(stages, listCmd, stageStart, i);
      if (next === 38 /* & */) {
        i += 1; // Bash `|&` pipe (stdout+stderr)
      }
      stageStart = i + 1;
      continue;
    }
  }
  pushTrimmedSlice(stages, listCmd, stageStart, len);
  return stages;
}

function isInterpreterCmd(cmd: string): boolean {
  return INTERPRETER_COMMANDS.has(cmd) || /^python(?:3(?:\.\d+)?)?$/.test(cmd);
}

const MAX_SHELL_C_UNWRAP_DEPTH = 2;

function substStartsWithDownloader(stage: string, startIdx: number): boolean {
  const maxEnd = Math.min(stage.length, startIdx + 96);
  let end = startIdx;
  while (end < maxEnd) {
    const ch = stage[end] ?? '';
    if (ch === ')' || ch === '`' || ch === ';' || ch === '|' || ch === '&' || ch === '\n') {
      break;
    }
    end += 1;
  }
  const snippet = stage.slice(startIdx, end);
  const { tokens } = extractCommandTokens(snippet);
  const cmd = baseCommandName(tokens[0]);
  return cmd === 'curl' || cmd === 'wget';
}

/**
 * O(N) detector for `curl`/`wget` executed via process substitution (`bash <(curl ...)`,
 * `source <(curl ...)`, `. <(curl ...)`) or command substitution (`sh -c "$(curl ...)"`,
 * `eval "$(wget ...)"`, `eval '$(curl ...)'`).
 * Single-quoted / ANSI-C interiors are scanned strictly for `eval` (since POSIX shells do not
 * expand `$(...)` inside `'...'`, and `hasUnsafeCurlPipeOrSubst()` unwraps `sh -c '...'` recursively).
 */
function stageHasCurlSubstitution(stage: string, tokens: readonly string[]): boolean {
  const head = baseCommandName(tokens[0]);
  const isScriptExecHead =
    isInterpreterCmd(head) ||
    head === 'eval' ||
    head === 'source' ||
    tokens[0] === '.'; // POSIX dot builtin MUST be bare `.`, NOT `/path/.`
  if (!isScriptExecHead) {
    return false;
  }
  if (!stage.includes('$(') && !stage.includes('<(') && !stage.includes('`')) {
    return false;
  }

  let inSingle = false;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  const len = stage.length;
  for (let i = 0; i < len; i += 1) {
    const ch = stage[i] ?? '';
    const next = stage[i + 1] ?? '';

    if (inAnsiC) {
      if (ch === '\\' && i + 1 < len) {
        i += 1;
        continue;
      }
      if (ch === "'") {
        inAnsiC = false;
      } else if (head === 'eval' && ((ch === '$' && next === '(') || ch === '`')) {
        const after = ch === '`' ? i + 1 : i + 2;
        if (substStartsWithDownloader(stage, after)) {
          return true;
        }
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else if (head === 'eval' && ((ch === '$' && next === '(') || ch === '`')) {
        const after = ch === '`' ? i + 1 : i + 2;
        if (substStartsWithDownloader(stage, after)) {
          return true;
        }
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\' && i + 1 < len) {
        i += 1;
        continue;
      }
      if (ch === '"') {
        inDouble = false;
        continue;
      }
      if (ch === '$' && next === '(') {
        if (substStartsWithDownloader(stage, i + 2)) {
          return true;
        }
        (scope ??= new ShellScopeStack()).pushCmdSub(true);
        inDouble = false;
        i += 1;
        continue;
      }
      if (ch === '$' && next === '{') {
        (scope ??= new ShellScopeStack()).pushBrace(true, true);
        inDouble = false;
        i += 1;
        continue;
      }
      if (ch === '`') {
        if (substStartsWithDownloader(stage, i + 1)) {
          return true;
        }
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        inDouble = false;
        continue;
      }
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      if (!scope.isBacktickTop()) {
        if (ch === '$' && next === '(') {
          if (substStartsWithDownloader(stage, i + 2)) {
            return true;
          }
        } else if ((ch === '<' && next === '(') || ch === '`') {
          const after = ch === '`' ? i + 1 : i + 2;
          if (substStartsWithDownloader(stage, after)) {
            return true;
          }
        } else if (head === 'eval' && ch === "'" && !scope.isBraceDq()) {
          scope.markTokenStarted();
          inSingle = true;
          continue;
        }
      }
      i = scope.step(stage, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      continue;
    }

    if (ch === '\\' && i + 1 < len) {
      i += 1;
      continue;
    }
    if (ch === '$' && next === "'") {
      inAnsiC = true;
      i += 1;
      continue;
    }
    if (ch === '$' && next === '{') {
      (scope ??= new ShellScopeStack()).pushBrace(false, false);
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '$' && next === '(') {
      if (substStartsWithDownloader(stage, i + 2)) {
        return true;
      }
    } else if ((ch === '<' && next === '(') || ch === '`') {
      const after = ch === '`' ? i + 1 : i + 2;
      if (substStartsWithDownloader(stage, after)) {
        return true;
      }
    }
  }
  return false;
}

function scriptContainsDownloaderCommand(cleanScript: string, depth: number): boolean {
  if (!hasDownloaderKeyword(cleanScript)) {
    return false;
  }
  for (const listCmd of splitShellCommandLists(cleanScript)) {
    if (!hasDownloaderKeyword(listCmd)) {
      continue;
    }
    for (const st of splitUnquotedPipes(listCmd)) {
      if (!hasDownloaderKeyword(st)) {
        continue;
      }
      const { tokens } = extractCommandTokens(st);
      const head = baseCommandName(tokens[0]);
      if (head === 'curl' || head === 'wget') {
        return true;
      }
      if (depth < MAX_SHELL_C_UNWRAP_DEPTH) {
        const subScript = extractShellDashC(tokens)?.script ?? null;
        if (
          subScript !== null &&
          subScript.length > 0 &&
          scriptContainsDownloaderCommand(stripShellComments(subScript), depth + 1)
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

function hasUnsafeCurlPipeOrSubst(cleanBody: string, depth = 0): boolean {
  // Exact zero-FN fast-skip: PG-DF-015 requires a pipe (`|`), backtick substitution (`` ` ``),
  // or command/process substitution (`$(` / `<(`, both containing `(`). Neither stripShellComments()
  // nor tokenizeShellWords() can synthesize `|`, `` ` ``, or `(` from other characters, so if
  // none appear anywhere in `cleanBody`, no unwrap depth can ever match PG-DF-015.
  if (!cleanBody.includes('|') && !cleanBody.includes('`') && !cleanBody.includes('(')) {
    return false;
  }
  if (!hasDownloaderKeyword(cleanBody)) {
    return false;
  }
  for (const listCmd of splitShellCommandLists(cleanBody)) {
    if (!listCmd.includes('|') && !listCmd.includes('`') && !listCmd.includes('(')) {
      continue;
    }
    if (!hasDownloaderKeyword(listCmd)) {
      continue;
    }

    const stages = splitUnquotedPipes(listCmd);
    if (stages.length === 1) {
      const st = stages[0] ?? '';
      const { tokens } = extractCommandTokens(st);
      if (stageHasCurlSubstitution(st, tokens)) {
        return true;
      }
      if (depth < MAX_SHELL_C_UNWRAP_DEPTH) {
        const subScript = extractShellDashC(tokens)?.script ?? null;
        if (subScript !== null && subScript.length > 0) {
          if (hasUnsafeCurlPipeOrSubst(stripShellComments(subScript), depth + 1)) {
            return true;
          }
        }
      }
      continue;
    }

    const stageTokens = stages.map((st) => extractCommandTokens(st).tokens);
    let lastInterpIdx = -1;
    for (let sIdx = 1; sIdx < stages.length; sIdx += 1) {
      if (isInterpreterCmd(baseCommandName(stageTokens[sIdx]?.[0]))) {
        lastInterpIdx = sIdx;
      }
    }

    if (lastInterpIdx > 0) {
      let seenDownloader = false;
      for (let sIdx = 0; sIdx <= lastInterpIdx; sIdx += 1) {
        const tokens = stageTokens[sIdx] ?? [];
        const head = baseCommandName(tokens[0]);
        if (head === 'curl' || head === 'wget') {
          seenDownloader = true;
        } else if (seenDownloader && isInterpreterCmd(head)) {
          return true;
        } else if (!seenDownloader && depth < MAX_SHELL_C_UNWRAP_DEPTH) {
          const subScript = extractShellDashC(tokens)?.script ?? null;
          if (
            subScript !== null &&
            subScript.length > 0 &&
            scriptContainsDownloaderCommand(stripShellComments(subScript), depth + 1)
          ) {
            seenDownloader = true;
          }
        }
      }
    }

    for (let sIdx = 0; sIdx < stages.length; sIdx += 1) {
      const st = stages[sIdx] ?? '';
      const tokens = stageTokens[sIdx] ?? [];
      if (stageHasCurlSubstitution(st, tokens)) {
        return true;
      }
      if (depth < MAX_SHELL_C_UNWRAP_DEPTH) {
        const subScript = extractShellDashC(tokens)?.script ?? null;
        if (subScript !== null && subScript.length > 0) {
          if (hasUnsafeCurlPipeOrSubst(stripShellComments(subScript), depth + 1)) {
            return true;
          }
        }
      }
    }
  }
  return false;
}

/**
 * O(N) zero-backtracking subcommand-aware detector for `apt-get install` / `apt install` segments.
 */
export function isAptInstallSegment(seg: string): boolean {
  const tokens = commandTokensOfSegment(seg);
  const cmd = baseCommandName(tokens[0]);
  if (cmd !== 'apt-get' && cmd !== 'apt') return false;
  const subIdx = findPackageManagerSubcommandIndex(tokens, 0, 'apt');
  return subIdx >= 0 && (tokens[subIdx] ?? '').toLowerCase() === 'install';
}

/**
 * O(N) zero-backtracking subcommand-aware detector for `apt-get upgrade` / `dist-upgrade` / `full-upgrade`.
 */
export function isAptUpgradeSegment(seg: string): boolean {
  const tokens = commandTokensOfSegment(seg);
  const cmd = baseCommandName(tokens[0]);
  if (cmd !== 'apt-get' && cmd !== 'apt') return false;
  const subIdx = findPackageManagerSubcommandIndex(tokens, 0, 'apt');
  if (subIdx < 0) return false;
  const sub = (tokens[subIdx] ?? '').toLowerCase();
  return sub === 'upgrade' || sub === 'dist-upgrade' || sub === 'full-upgrade';
}

/**
 * O(N) zero-backtracking subcommand-aware detector for `apk add` segments.
 */
export function isApkAddSegment(seg: string): boolean {
  const tokens = commandTokensOfSegment(seg);
  const cmd = baseCommandName(tokens[0]);
  if (cmd !== 'apk') return false;
  const subIdx = findPackageManagerSubcommandIndex(tokens, 0, 'apk');
  return subIdx >= 0 && (tokens[subIdx] ?? '').toLowerCase() === 'add';
}

/**
 * O(N) zero-backtracking detector for `pip install` / `pip3 install` / `python -m pip install`.
 */
export function isPipInstallSegment(seg: string): boolean {
  const tokens = commandTokensOfSegment(seg);
  const cmd = baseCommandName(tokens[0]);
  if (/^pip(?:3(?:\.\d+)?)?$/.test(cmd)) {
    for (let i = 1; i < tokens.length; i += 1) {
      const tok = tokens[i] ?? '';
      if (tok.startsWith('-')) continue;
      return tok.toLowerCase() === 'install';
    }
    return false;
  }
  if (/^python(?:3(?:\.\d+)?)?$/.test(cmd)) {
    for (let i = 1; i < tokens.length - 1; i += 1) {
      if (tokens[i] === '-m' && (tokens[i + 1] ?? '').toLowerCase() === 'pip') {
        for (let j = i + 2; j < tokens.length; j += 1) {
          const tok = tokens[j] ?? '';
          if (tok.startsWith('-')) continue;
          return tok.toLowerCase() === 'install';
        }
        return false;
      }
    }
  }
  return false;
}

/**
 * O(N) zero-backtracking detector for `rm -rf <targetSubstr>` (supporting `-rf`, `-fr`,
 * `-r -f`, `--recursive --force`, combined short flags like `-vrf`, etc.).
 */
export function hasRmCacheCleanup(segments: readonly string[], targetSubstr: string): boolean {
  const needle = targetSubstr.toLowerCase();
  for (const seg of segments) {
    if (!seg.toLowerCase().includes(needle)) continue;
    const { tokens } = extractCommandTokens(seg);
    if (baseCommandName(tokens[0]) !== 'rm') continue;

    let hasRecursive = false;
    let hasForce = false;
    let hasTarget = false;
    let endOfFlags = false;

    for (let i = 1; i < tokens.length; i += 1) {
      const tok = tokens[i] ?? '';
      if (!endOfFlags && tok === '--') {
        endOfFlags = true;
        continue;
      }
      if (!endOfFlags && tok.startsWith('--')) {
        const lower = tok.toLowerCase();
        if (lower === '--recursive') hasRecursive = true;
        else if (lower === '--force') hasForce = true;
        continue;
      }
      if (!endOfFlags && tok.startsWith('-') && tok.length > 1) {
        const flagBody = tok.slice(1);
        if (flagBody.includes('r') || flagBody.includes('R')) hasRecursive = true;
        if (flagBody.includes('f')) hasForce = true;
        continue;
      }
      if (tok.toLowerCase().includes(needle)) {
        hasTarget = true;
      }
    }

    if (hasRecursive && hasForce && hasTarget) {
      return true;
    }
  }
  return false;
}

/**
 * O(N) zero-backtracking detector for project dependency installation segments (`PG-DF-012`).
 */
export function isDepInstallSegment(seg: string): boolean {
  const tokens = commandTokensOfSegment(seg);
  if (tokens.length === 0) return false;
  const cmd = baseCommandName(tokens[0]);
  const sub = (tokens[1] ?? '').toLowerCase();

  if (cmd === 'npm') {
    if (sub !== 'ci' && sub !== 'install' && sub !== 'i') return false;
    for (let i = 2; i < tokens.length; i += 1) {
      const t = tokens[i] ?? '';
      if (t === '-g' || t === '--global' || t === '--location=global') return false;
    }
    return true;
  }
  if (cmd === 'pnpm') {
    return sub === 'i' || sub === 'install';
  }
  if (cmd === 'yarn') {
    return tokens.length === 1 || sub === 'install' || sub === '--frozen-lockfile';
  }
  if (isPipInstallSegment(seg)) {
    return tokens.some(
      (t) =>
        t === '-r' ||
        t === '--requirement' ||
        t.startsWith('--requirement=') ||
        (t.startsWith('-r') && t.length > 2),
    );
  }
  if (cmd === 'poetry') return sub === 'install';
  if (cmd === 'uv') return sub === 'sync';
  if (cmd === 'go') return sub === 'mod' && (tokens[2] ?? '').toLowerCase() === 'download';
  if (cmd === 'bundle') return sub === 'install';
  if (cmd === 'cargo') return sub === 'build' || sub === 'fetch';
  if (cmd === 'composer') return sub === 'install';
  return false;
}

function stripMatchingOuterQuotes(value: string): string {
  const t = value.trim();
  if (
    t.length >= 2 &&
    ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))
  ) {
    return t.slice(1, -1).trim();
  }
  return t;
}

export function isRootUserSpec(userValue: string): boolean {
  const unquoted = stripMatchingOuterQuotes(userValue);
  if (unquoted.length === 0) return true;
  const colonIdx = unquoted.indexOf(':');
  const rawUid = colonIdx >= 0 ? unquoted.slice(0, colonIdx) : unquoted;
  const uidPart = stripMatchingOuterQuotes(rawUid).toLowerCase();
  if (uidPart === 'root') return true;
  if (/^\d+$/.test(uidPart) && Number(uidPart) === 0) return true;
  return false;
}

export function isWorldWritableMode(modeToken: string): boolean {
  const clean = modeToken.trim();
  if (clean.length === 0) return false;
  return OCTAL_WORLD_WRITABLE_RE.test(clean) || SYMBOLIC_WORLD_WRITABLE_RE.test(clean);
}

/**
 * Shared predicate between PG-DF-006 and PG-07 (`autofix/dockerfile.ts`).
 * Returns whether an `ADD` instruction is a local non-archive file copy that can
 * safely be rewritten to `COPY` (excluding remote URLs, git URLs, archives, heredocs,
 * and `ADD`-only flags like `--checksum` / `--keep-git-dir`).
 */
export function classifyAddInstruction(instr: DockerfileInstruction): {
  isRemoteHttpOrFtp: boolean;
  hasSafeHttpsChecksum: boolean;
  isLocalNonArchive: boolean;
  hasAddOnlyFlags: boolean;
  sources: string[];
} {
  const hasChecksum = instr.flags.some(
    (f) => f.name === 'checksum' && /^sha256:[0-9a-f]{64}$/i.test(f.value),
  );
  const hasAddOnlyFlags = instr.flags.some(
    (f) => f.name === 'checksum' || f.name === 'keep-git-dir',
  );

  let tokens: string[];
  if (instr.form === 'exec' && instr.execArgs) {
    tokens = instr.execArgs;
  } else {
    tokens = tokenizeDockerfileArgs(instr.argsAfterFlags);
  }

  const sources = tokens.length >= 2 ? tokens.slice(0, -1) : tokens;
  const remoteSources = sources.filter((s) => REMOTE_URL_RE.test(s));
  const isRemoteHttpOrFtp = remoteSources.length > 0;
  const allHttps =
    isRemoteHttpOrFtp && remoteSources.every((s) => s.toLowerCase().startsWith('https://'));
  const hasSafeHttpsChecksum = allHttps && hasChecksum;

  const isGitUrl = sources.some((s) => GIT_URL_RE.test(s));
  const isArchive = sources.some((s) => ARCHIVE_EXT_RE.test(s));
  const isHeredoc = instr.heredocs.length > 0;

  const isLocalNonArchive =
    sources.length > 0 &&
    !isRemoteHttpOrFtp &&
    !isGitUrl &&
    !isArchive &&
    !isHeredoc;

  return {
    isRemoteHttpOrFtp,
    hasSafeHttpsChecksum,
    isLocalNonArchive,
    hasAddOnlyFlags,
    sources,
  };
}

/**
 * Shared predicate between PG-DF-023 and PG-07 (`autofix/dockerfile.ts`).
 * Returns true iff a shell segment is a project-level `npm install` / `npm i`
 * (NOT global `-g`/`--global` and NOT installing explicit positional packages).
 */
export function isProjectNpmInstallSegment(segment: string): boolean {
  const tokens = commandTokensOfSegment(segment);
  if (tokens.length < 2) return false;

  const cmd = baseCommandName(tokens[0]);
  const sub = (tokens[1] ?? '').toLowerCase();
  if (cmd !== 'npm' || (sub !== 'install' && sub !== 'i')) {
    return false;
  }

  // Inspect arguments after `npm install`
  for (let i = 2; i < tokens.length; i += 1) {
    const tok = tokens[i] ?? '';
    if (tok === '-g' || tok === '--global' || tok === '--location=global') {
      return false;
    }
    if (tok.startsWith('-')) {
      if (!tok.includes('=') && NPM_VALUE_FLAGS.has(tok.toLowerCase())) {
        i += 1; // skip flag value token
      }
      continue;
    }
    // Positional package argument (e.g. `eslint@9`, `typescript`, `./pkg.tgz`) -> npm ci invalid!
    return false;
  }

  return true;
}

function hasBuildKitCacheMount(instr: DockerfileInstruction, targetSubstr: string): boolean {
  return instr.flags.some(
    (f) =>
      f.name === 'mount' &&
      /type=cache/i.test(f.value) &&
      f.value.toLowerCase().includes(targetSubstr.toLowerCase()),
  );
}

function parseExposePorts(argsAfterFlags: string): number[] {
  const ports: number[] = [];
  const tokens = tokenizeDockerfileArgs(argsAfterFlags);

  for (const rawTok of tokens) {
    const clean = rawTok.replace(/\/(?:tcp|udp|sctp)$/i, '').trim();
    if (clean.length === 0 || clean.includes('$')) continue;

    if (/^\d{1,5}$/.test(clean)) {
      const p = Number.parseInt(clean, 10);
      if (p >= 1 && p <= 65535) ports.push(p);
      continue;
    }

    const rangeMatch = /^(\d{1,5})-(\d{1,5})$/.exec(clean);
    if (rangeMatch?.[1] !== undefined && rangeMatch[2] !== undefined) {
      const start = Number.parseInt(rangeMatch[1], 10);
      const end = Number.parseInt(rangeMatch[2], 10);
      if (start >= 1 && end <= 65535 && start <= end) {
        if (start <= 22 && end >= 22) ports.push(22);
        if (start < 1024 && start !== 22) ports.push(start);
        else if (start === 22 && end > 22 && end < 1024) ports.push(23);
        else if (start === 22 && end >= 1024) ports.push(23);
      }
    }
  }
  return ports;
}

function getInheritedStageChain(
  stage: DockerfileStage,
  stages: readonly DockerfileStage[],
): DockerfileStage[] {
  const chain: DockerfileStage[] = [];
  const seen = new Set<number>();
  let curr: DockerfileStage | undefined = stage;
  while (curr && !seen.has(curr.index)) {
    seen.add(curr.index);
    chain.push(curr);
    curr = curr.parentStageIndex !== undefined ? stages[curr.parentStageIndex] : undefined;
  }
  return chain;
}

function hasSinglePipeInUnquoted(noQuotes: string): boolean {
  if (!noQuotes.includes('|')) return false;
  const len = noQuotes.length;
  if (!noQuotes.includes('${') && !noQuotes.includes('case')) {
    for (let i = 0; i < len; i += 1) {
      const ch = noQuotes.charCodeAt(i);
      if (ch === 92 /* \ */) {
        i += 1; // skip escaped char (`\|` or `\\`) with exact parity
        continue;
      }
      if (ch === 124 /* | */) {
        if (noQuotes.charCodeAt(i + 1) === 124 /* | */) {
          i += 1; // skip logical OR `||`
          continue;
        }
        return true;
      }
    }
    return false;
  }

  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  if (noQuotes.includes('case')) {
    scope = new ShellScopeStack();
    scope.pushTop();
  }
  for (let i = 0; i < len; i += 1) {
    const ch = noQuotes.charCodeAt(i);
    if (inAnsiC) {
      if (ch === 92 /* \ */ && i + 1 < len) i += 1;
      else if (ch === 39 /* ' */) inAnsiC = false;
      continue;
    }
    if (inDouble) {
      if (ch === 92 /* \ */ && i + 1 < len) i += 1;
      else if (ch === 36 /* $ */ && i + 1 < len) {
        const next = noQuotes.charCodeAt(i + 1);
        if (next === 40 /* ( */) {
          (scope ??= new ShellScopeStack()).pushCmdSub(true);
          inDouble = false;
          i += 1;
        } else if (next === 123 /* { */) {
          (scope ??= new ShellScopeStack()).pushBrace(true, true);
          inDouble = false;
          i += 1;
        }
      } else if (ch === 96 /* ` */) {
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        inDouble = false;
      } else if (ch === 34 /* " */) inDouble = false;
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      if (ch === 124 /* | */ && !scope.isBraceTop() && !scope.isCasePatternTop()) {
        if (noQuotes.charCodeAt(i + 1) !== 124 /* | */) {
          return true;
        }
      }
      i = scope.step(noQuotes, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      continue;
    }
    if (ch === 92 /* \ */) {
      i += 1;
      continue;
    }
    if (ch === 36 /* $ */ && i + 1 < len) {
      const next = noQuotes.charCodeAt(i + 1);
      if (next === 39 /* ' */) {
        inAnsiC = true;
        i += 1;
        continue;
      }
      if (next === 123 /* { */) {
        (scope ??= new ShellScopeStack()).pushBrace(false, false);
        i += 1;
        continue;
      }
    }
    if (ch === 39 /* ' */) {
      const closeIdx = noQuotes.indexOf("'", i + 1);
      if (closeIdx < 0) break;
      i = closeIdx;
      continue;
    }
    if (ch === 34 /* " */) {
      inDouble = true;
      continue;
    }
    if (ch === 124 /* | */) {
      if (noQuotes.charCodeAt(i + 1) === 124 /* | */) {
        i += 1;
        continue;
      }
      return true;
    }
  }
  return false;
}

function stripTrailingGrouping(token: string): string {
  let s = token;
  while (s.endsWith(')') || s.endsWith('}')) s = s.slice(0, -1);
  return s;
}

function countSubshellGroupingParens(listCmd: string): {
  leadingOpens: number;
  unmatchedTrailingCloses: number;
} {
  const trimmed = listCmd.trim();
  let leadingOpens = 0;
  while (leadingOpens < trimmed.length && trimmed.charCodeAt(leadingOpens) === 40 /* ( */) {
    leadingOpens += 1;
  }

  let localDepth = 0;
  let unmatchedTrailingCloses = 0;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  const len = trimmed.length;
  for (let i = leadingOpens; i < len; i += 1) {
    const c = trimmed.charCodeAt(i);
    if (inAnsiC) {
      if (c === 92 /* \ */ && i + 1 < len) i += 1;
      else if (c === 39 /* ' */) inAnsiC = false;
      continue;
    }
    if (inDouble) {
      if (c === 92 /* \ */ && i + 1 < len) i += 1;
      else if (c === 36 /* $ */ && i + 1 < len) {
        const next = trimmed.charCodeAt(i + 1);
        if (next === 40 /* ( */) {
          (scope ??= new ShellScopeStack()).pushCmdSub(true);
          inDouble = false;
          i += 1;
        } else if (next === 123 /* { */) {
          (scope ??= new ShellScopeStack()).pushBrace(true, true);
          inDouble = false;
          i += 1;
        }
      } else if (c === 96 /* ` */) {
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        inDouble = false;
      } else if (c === 34 /* " */) inDouble = false;
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      i = scope.step(trimmed, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      continue;
    }
    if (c === 92 /* \ */ && i + 1 < len) {
      i += 1;
      continue;
    }
    if (c === 36 /* $ */ && i + 1 < len) {
      const next = trimmed.charCodeAt(i + 1);
      if (next === 39 /* ' */) {
        inAnsiC = true;
        i += 1;
        continue;
      }
      if (next === 40 /* ( */) {
        (scope ??= new ShellScopeStack()).pushCmdSub(false);
        i += 1;
        continue;
      }
      if (next === 123 /* { */) {
        (scope ??= new ShellScopeStack()).pushBrace(false, false);
        i += 1;
        continue;
      }
    }
    if (c === 39 /* ' */) {
      const closeIdx = trimmed.indexOf("'", i + 1);
      if (closeIdx < 0) break;
      i = closeIdx;
      continue;
    }
    if (c === 34 /* " */) {
      inDouble = true;
      continue;
    }
    if (c === 96 /* ` */) {
      (scope ??= new ShellScopeStack()).pushBacktick(false);
      continue;
    }
    if (c === 40 /* ( */) {
      localDepth += 1;
    } else if (c === 41 /* ) */) {
      if (localDepth > 0) {
        localDepth -= 1;
      } else {
        unmatchedTrailingCloses += 1;
      }
    }
  }
  return { leadingOpens, unmatchedTrailingCloses };
}

const SET_CONTROL_PREFIXES = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!']);

/**
 * Strictly O(N) detector for any shell pipeline executed while `pipefail` is disabled.
 * Tracks left-to-right `set -o pipefail` / `set +o pipefail` toggles (reusing
 * `parseShellOptionFlags`), `--` / `-` option terminators, sequential `set` invocations,
 * subshell `( ... )` state isolation, and inline `set +o pipefail` overriding `SHELL` or
 * `bash -o pipefail`.
 */
function hasUnprotectedPipe(
  cleanBody: string,
  unquotedBody: string,
  initialPipefail: boolean,
): boolean {
  if (!hasSinglePipeInUnquoted(unquotedBody)) {
    return false;
  }
  if (!hasRawOrSplitWord(cleanBody, SET_MATCHER)) {
    return !initialPipefail;
  }
  if (initialPipefail && !cleanBody.includes('+')) {
    return false;
  }

  let pipefail = initialPipefail;
  const savedSubshellPipefail: boolean[] = [];

  for (const listCmd of splitShellCommandLists(cleanBody)) {
    const hasParens = listCmd.includes('(') || listCmd.includes(')');
    const { leadingOpens, unmatchedTrailingCloses } = hasParens
      ? countSubshellGroupingParens(listCmd)
      : { leadingOpens: 0, unmatchedTrailingCloses: 0 };

    for (let p = 0; p < leadingOpens; p += 1) {
      savedSubshellPipefail.push(pipefail);
    }

    const stages = splitUnquotedPipes(listCmd);
    if (stages.length > 1) {
      if (!pipefail) {
        return true;
      }
      // Any `set` inside a pipeline runs in a subshell in POSIX sh/bash and does not mutate
      // the parent shell's `pipefail` state.
    } else {
      const seg = stages[0] ?? '';
      if (hasRawOrSplitWord(seg, SET_MATCHER)) {
        const words = tokenizeShellWords(seg);
        let idx = 0;
        while (idx < words.length) {
          const w = stripLeadingGrouping(words[idx] ?? '');
          if (w.length === 0) {
            idx += 1;
            continue;
          }
          if (SET_CONTROL_PREFIXES.has(w.toLowerCase())) {
            idx += 1;
            continue;
          }
          if (w === 'set') {
            const setArgs = words.slice(idx + 1).map((tok, tIdx, arr) =>
              tIdx === arr.length - 1 ? stripTrailingGrouping(tok) : tok,
            );
            pipefail = parseShellOptionFlags(setArgs, 0, pipefail).hasPipefail;
          }
          break;
        }
      }
    }

    for (let p = 0; p < unmatchedTrailingCloses; p += 1) {
      if (savedSubshellPipefail.length > 0) {
        pipefail = savedSubshellPipefail.pop() ?? pipefail;
      }
    }
  }

  return false;
}

/**
 * Analyzes a parsed Dockerfile against all 24 CIS & layer-cache rules (`PG-DF-001`..`PG-DF-024`).
 */
export function analyzeDockerfile(parsed: ParsedDockerfile, file: string): AuditFinding[] {
  const findings: AuditFinding[] = [];

  // -------------------------------------------------------------------------
  // Global ARG secret checks (PG-DF-004)
  // -------------------------------------------------------------------------
  for (const argInstr of parsed.globalArgs) {
    for (const kv of parseEnvOrArgAssignments(argInstr)) {
      if (kv.value === undefined) continue;
      const secretMatch = detectHardcodedSecret(kv.key, kv.value);
      if (!secretMatch) continue;
      findings.push(
        createFinding({
          id: 'PG-DF-004',
          severity: 'critical',
          category: 'security',
          title: 'Hardcoded Secret or Credential in ENV or ARG',
          message: secretMatch.reason,
          file,
          location: argInstr.location,
          standards: ['CIS-DOCKER-4.10', 'OWASP-CICD-6', 'SOC2-CC6.1'],
          remediation:
            'Remove hardcoded secrets from `ARG`/`ENV`. Use BuildKit `--mount=type=secret` at build time and inject runtime secrets via orchestrator secret stores.',
          fixable: false,
          maskedExcerpt: buildMaskedSecretExcerpt(argInstr.keyword, kv.key),
        }),
      );
    }
  }

  // -------------------------------------------------------------------------
  // Per-Stage Traversal
  // -------------------------------------------------------------------------
  for (const stage of parsed.stages) {
    const fromInstr = stage.fromInstruction;

    // PG-DF-002: Base image uses :latest or mutable untagged reference
    if (
      !stage.isStageAlias &&
      !stage.effectiveIsScratch &&
      !stage.imageRef.isDynamic &&
      stage.imageRef.isLatestOrUntagged
    ) {
      findings.push(
        createFinding({
          id: 'PG-DF-002',
          severity: 'high',
          category: 'security',
          title: 'Base Image Uses :latest or Mutable Untagged Reference',
          message: `Base image "${stage.resolvedBaseImage}" uses a mutable \`:latest\` or implicit untagged reference.`,
          file,
          location: fromInstr.location,
          standards: ['CIS-DOCKER-4.1', 'OWASP-CICD-3'],
          remediation: 'Pin base images to an explicit semantic version tag and immutable `@sha256:` digest.',
          fixable: false,
          maskedExcerpt: `FROM ${stage.resolvedBaseImage}`,
        }),
      );
    }

    // PG-DF-003: External base image not pinned to SHA-256 digest
    if (
      !stage.isStageAlias &&
      !stage.effectiveIsScratch &&
      !stage.imageRef.isDynamic &&
      !stage.imageRef.hasValidDigest
    ) {
      findings.push(
        createFinding({
          id: 'PG-DF-003',
          severity: 'medium',
          category: 'security',
          title: 'External Base Image Not Pinned to SHA-256 Digest',
          message: `Base image "${stage.resolvedBaseImage}" is not pinned to an immutable \`@sha256:...\` digest.`,
          file,
          location: fromInstr.location,
          standards: ['CIS-DOCKER-4.2', 'OWASP-CICD-3'],
          remediation:
            'Pin the base image with its immutable SHA-256 digest (`FROM image:tag@sha256:<64-hex>`) to guarantee reproducible builds.',
          fixable: false,
          maskedExcerpt: `FROM ${stage.resolvedBaseImage}`,
        }),
      );
    }

    // Track per-stage state for PG-DF-012 (broad COPY before dep install) & PG-DF-024 (duplicate CMD/ENTRYPOINT)
    let firstCmdLine: number | undefined;
    let firstEntrypointLine: number | undefined;
    let stageHasBuildCommand = false;

    // Find downstream dependency install RUN lines for PG-DF-012 and cache preprocessed RUN bodies
    const depInstallRunLines: number[] = [];
    const runPreprocessed = new Map<
      DockerfileInstruction,
      {
        extracted: ReturnType<typeof extractRunShellBody>;
        cleanBody: string;
        unquotedBody: string;
        unquotedSegments?: string[];
      }
    >();
    for (const instr of stage.instructions) {
      if (instr.keyword !== 'RUN') continue;
      const extracted = extractRunShellBody(instr);
      const cleanBody = stripShellComments(extracted.shellBody);
      const unquotedBody = stripShellQuotes(cleanBody);
      let unquotedSegments: string[] | undefined;
      if (BUILD_COMMAND_RE.test(unquotedBody)) {
        stageHasBuildCommand = true;
      }
      if (/\b(?:npm|pnpm|yarn|pip|python|poetry|uv|go|bundle|cargo|composer)/i.test(unquotedBody)) {
        unquotedSegments = splitShellSegments(unquotedBody);
        const hasDepInstall = unquotedSegments.some((seg) => isDepInstallSegment(seg));
        if (hasDepInstall) {
          depInstallRunLines.push(instr.location.line);
        }
      }
      runPreprocessed.set(instr, {
        extracted,
        cleanBody,
        unquotedBody,
        ...(unquotedSegments !== undefined ? { unquotedSegments } : {}),
      });
    }

    // Track dynamic stage-level PIP_NO_CACHE_DIR & pipefail sequentially during instruction pass
    let currentPipefail =
      stage.parentStageIndex !== undefined
        ? (parsed.stages[stage.parentStageIndex]?.effectivePipefailShell ?? false)
        : false;
    let currentPipNoCache =
      stage.parentStageIndex !== undefined
        ? (parsed.stages[stage.parentStageIndex]?.effectivePipNoCacheEnv ?? false)
        : false;

    for (const instr of stage.instructions) {
      if (instr.keyword === 'SHELL' && instr.form === 'exec' && instr.execArgs) {
        currentPipefail = isPipefailShell(instr.execArgs);
      }

      // PG-DF-004 & PG-DF-016 on ENV / ARG
      if (instr.keyword === 'ENV' || instr.keyword === 'ARG') {
        for (const kv of parseEnvOrArgAssignments(instr)) {
          if (instr.keyword === 'ENV' && kv.key === 'PIP_NO_CACHE_DIR' && kv.value !== undefined) {
            const v = kv.value.trim().toLowerCase();
            currentPipNoCache = v === '1' || v === 'true' || v === 'yes' || v === 'on';
          }

          if (kv.value !== undefined) {
            const secretMatch = detectHardcodedSecret(kv.key, kv.value);
            if (secretMatch) {
              findings.push(
                createFinding({
                  id: 'PG-DF-004',
                  severity: 'critical',
                  category: 'security',
                  title: 'Hardcoded Secret or Credential in ENV or ARG',
                  message: secretMatch.reason,
                  file,
                  location: instr.location,
                  standards: ['CIS-DOCKER-4.10', 'OWASP-CICD-6', 'SOC2-CC6.1'],
                  remediation:
                    'Never bake secrets into `ENV` or `ARG` layers. Use BuildKit `--mount=type=secret` during build or inject credentials at runtime.',
                  fixable: false,
                  maskedExcerpt: buildMaskedSecretExcerpt(instr.keyword, kv.key),
                }),
              );
            }

            if (instr.keyword === 'ENV') {
              const pairStr = `${kv.key}=${kv.value}`;
              if (TLS_DISABLE_ENV_RE.test(pairStr)) {
                findings.push(
                  createFinding({
                    id: 'PG-DF-016',
                    severity: 'high',
                    category: 'security',
                    title: 'TLS Certificate Verification Disabled',
                    message: `ENV disables TLS certificate verification via \`${kv.key}=${kv.value}\`.`,
                    file,
                    location: instr.location,
                    standards: ['CIS-DOCKER-4.9', 'OWASP-CICD-3'],
                    remediation:
                      'Remove TLS verification bypasses and install the required trusted CA certificate bundle instead.',
                    fixable: false,
                    maskedExcerpt: `ENV ${kv.key}=${kv.value}`,
                  }),
                );
              }
            }
          }
        }
      }

      // PG-DF-005 & PG-DF-006 on ADD
      if (instr.keyword === 'ADD') {
        const addInfo = classifyAddInstruction(instr);
        if (addInfo.isRemoteHttpOrFtp && !addInfo.hasSafeHttpsChecksum) {
          findings.push(
            createFinding({
              id: 'PG-DF-005',
              severity: 'high',
              category: 'security',
              title: 'ADD Instruction Fetches Remote URL',
              message: `\`ADD\` fetches remote URL (${addInfo.sources.join(', ')}) without verified HTTPS checksum protection.`,
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.9', 'OWASP-CICD-3'],
              remediation:
                'Use `RUN curl -fsSL <https-url>` with SHA-256 verification (or `ADD --checksum=sha256:...` over HTTPS) instead of unverified `ADD`.',
              fixable: false,
              maskedExcerpt: instr.rawText,
            }),
          );
        } else if (addInfo.isLocalNonArchive) {
          findings.push(
            createFinding({
              id: 'PG-DF-006',
              severity: 'medium',
              category: 'security',
              title: 'ADD Used Instead of COPY for Local Non-Archive File',
              message: `\`ADD\` is used for local non-archive path(s) (${addInfo.sources.join(', ')}); prefer explicit \`COPY\`.`,
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.9'],
              remediation: 'Replace `ADD` with `COPY` for local files that do not require tar auto-extraction.',
              fixable: !addInfo.hasAddOnlyFlags,
              maskedExcerpt: instr.rawText,
            }),
          );
        }
      }

      // PG-DF-014 (COPY/ADD --chmod=...) & PG-DF-012 (broad COPY . . before dep install)
      if (instr.keyword === 'COPY' || instr.keyword === 'ADD') {
        const chmodFlag = instr.flags.find((f) => f.name === 'chmod');
        if (chmodFlag && isWorldWritableMode(chmodFlag.value)) {
          findings.push(
            createFinding({
              id: 'PG-DF-014',
              severity: 'high',
              category: 'security',
              title: 'World-Writable Permissions (chmod 777 / a+rwx / o+w)',
              message: `${instr.keyword} sets world-writable mode \`--chmod=${chmodFlag.value}\`.`,
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.8', 'OWASP-CICD-7'],
              remediation: 'Use least-privilege file modes such as `755` for executables or `644` for regular files.',
              fixable: false,
              maskedExcerpt: `${instr.keyword} --chmod=${chmodFlag.value}`,
            }),
          );
        }

        const hasFromFlag = instr.flags.some((f) => f.name === 'from');
        if (!hasFromFlag && instr.heredocs.length === 0) {
          const tokens =
            instr.form === 'exec' && instr.execArgs
              ? instr.execArgs
              : tokenizeDockerfileArgs(instr.argsAfterFlags);
          const sources = tokens.length >= 2 ? tokens.slice(0, -1) : [];
          const isBroadCopy = sources.some(
            (s) => s === '.' || s === './' || s === './*' || s === '*',
          );
          if (isBroadCopy) {
            const nextDepInstallLine = depInstallRunLines.find((l) => l > instr.location.line);
            if (nextDepInstallLine !== undefined) {
              findings.push(
                createFinding({
                  id: 'PG-DF-012',
                  severity: 'medium',
                  category: 'cost',
                  title: 'Broad COPY . . / ADD . . Before Dependency Install Busts Layer Cache',
                  message: `Broad \`${instr.keyword}\` of the entire build context precedes dependency installation on line ${nextDepInstallLine}, invalidating cache on every source edit.`,
                  file,
                  location: instr.location,
                  standards: ['FINOPS-CACHE-01'],
                  remediation:
                    'Copy only lockfiles/manifests (`package*.json`, `requirements.txt`, `go.mod`) first, run dependency installation, then `COPY . .` afterwards.',
                  fixable: false,
                  maskedExcerpt: instr.rawText,
                }),
              );
            }
          }
        }
      }

      // PG-DF-021: Relative WORKDIR
      if (instr.keyword === 'WORKDIR') {
        const rawDir = instr.argsAfterFlags.trim().replace(/^(['"])(.*)\1$/, '$2').trim();
        if (
          rawDir.length > 0 &&
          !rawDir.startsWith('/') &&
          !rawDir.startsWith('$') &&
          !/^[A-Za-z]:[\\/]/.test(rawDir)
        ) {
          findings.push(
            createFinding({
              id: 'PG-DF-021',
              severity: 'low',
              category: 'reliability',
              title: 'Relative WORKDIR Path Used',
              message: `\`WORKDIR ${rawDir}\` uses a relative path instead of an absolute directory.`,
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.1'],
              remediation: 'Always specify an absolute path for `WORKDIR` (e.g., `WORKDIR /app`).',
              fixable: false,
              maskedExcerpt: `WORKDIR ${rawDir}`,
            }),
          );
        }
      }

      // PG-DF-024: Duplicate CMD or duplicate ENTRYPOINT in same stage
      if (instr.keyword === 'CMD') {
        if (firstCmdLine !== undefined) {
          findings.push(
            createFinding({
              id: 'PG-DF-024',
              severity: 'medium',
              category: 'reliability',
              title: 'Multiple CMD or Multiple ENTRYPOINT Instructions in Same Stage',
              message: `Duplicate \`CMD\` instruction shadows the earlier \`CMD\` on line ${firstCmdLine}; only the last \`CMD\` takes effect.`,
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.1'],
              remediation: 'Keep only one `CMD` instruction per build stage.',
              fixable: false,
              maskedExcerpt: instr.rawText,
            }),
          );
        } else {
          firstCmdLine = instr.location.line;
        }
      }
      if (instr.keyword === 'ENTRYPOINT') {
        if (firstEntrypointLine !== undefined) {
          findings.push(
            createFinding({
              id: 'PG-DF-024',
              severity: 'medium',
              category: 'reliability',
              title: 'Multiple CMD or Multiple ENTRYPOINT Instructions in Same Stage',
              message: `Duplicate \`ENTRYPOINT\` instruction shadows the earlier \`ENTRYPOINT\` on line ${firstEntrypointLine}.`,
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.1'],
              remediation: 'Keep only one `ENTRYPOINT` instruction per build stage.',
              fixable: false,
              maskedExcerpt: instr.rawText,
            }),
          );
        } else {
          firstEntrypointLine = instr.location.line;
        }
      }

      // ---------------------------------------------------------------------
      // RUN instruction checks: PG-DF-007, 008, 009, 010, 011, 013, 014, 015, 016, 022, 023
      // ---------------------------------------------------------------------
      if (instr.keyword === 'RUN') {
        const cached = runPreprocessed.get(instr);
        const {
          shellBody,
          isShellExecuted,
          usedSudo: execUsedSudo,
          hasPipefailFlag,
          execEnvAssignments,
        } = cached?.extracted ?? extractRunShellBody(instr);
        const cleanBody = cached?.cleanBody ?? stripShellComments(shellBody);
        const unquotedBody = cached?.unquotedBody ?? stripShellQuotes(cleanBody);
        const hasAptKeyword = /\bapt(?:-get)?\b/i.test(unquotedBody);
        const hasApkKeyword = /\bapk\b/i.test(unquotedBody);
        const hasPipKeyword = /\b(?:pip|python)/i.test(unquotedBody);
        const hasNpmKeyword = /\bnpm\b/i.test(unquotedBody);
        const unquotedSegments =
          hasAptKeyword || hasApkKeyword || hasPipKeyword || hasNpmKeyword
            ? (cached?.unquotedSegments ?? splitShellSegments(unquotedBody))
            : [];
        let segments: string[] | undefined;
        const canAutofixRun = instr.form !== 'exec';
        let cachedRunExcerpt: string | undefined;
        let hasComputedRunExcerpt = false;
        const pushRunFinding = (input: Omit<CreateFindingInput, 'maskedExcerpt'>): void => {
          if (!hasComputedRunExcerpt) {
            cachedRunExcerpt = safeExcerpt(instr.rawText);
            hasComputedRunExcerpt = true;
          }
          const finding = createFinding(input);
          if (cachedRunExcerpt !== undefined) {
            finding.maskedExcerpt = cachedRunExcerpt;
          }
          findings.push(finding);
        };

        // PG-DF-007 & PG-DF-008: apt-get / apt install (quote-stripped & O(N))
        const aptInstallIndices: number[] = [];
        if (hasAptKeyword) {
          for (let idx = 0; idx < unquotedSegments.length; idx += 1) {
            if (isAptInstallSegment(unquotedSegments[idx] ?? '')) {
              aptInstallIndices.push(idx);
            }
          }
        }
        if (aptInstallIndices.length > 0) {
          const rawSegments = (segments ??= splitShellSegments(cleanBody));
          const missingNoRecommends = aptInstallIndices.some((idx) => {
            const rawSeg = rawSegments[idx] ?? '';
            const unqSeg = unquotedSegments[idx] ?? '';
            return !APT_NO_RECOMMENDS_RE.test(unqSeg) && !APT_NO_RECOMMENDS_RE.test(rawSeg);
          });
          if (missingNoRecommends) {
            pushRunFinding({
              id: 'PG-DF-007',
              severity: 'medium',
              category: 'cost',
              title: 'apt-get install Missing --no-install-recommends',
              message:
                '`apt-get install` omits `--no-install-recommends`, pulling unnecessary recommended packages and inflating image size.',
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.3', 'FINOPS-IMG-01'],
              remediation: 'Pass `--no-install-recommends` to every `apt-get install` command.',
              fixable: canAutofixRun,
            });
          }

          const hasAptListsCleanup =
            hasRmCacheCleanup(rawSegments, '/var/lib/apt/lists') ||
            hasBuildKitCacheMount(instr, '/var/lib/apt/lists');
          if (!hasAptListsCleanup) {
            pushRunFinding({
              id: 'PG-DF-008',
              severity: 'medium',
              category: 'cost',
              title: 'apt-get install Missing /var/lib/apt/lists/* Cache Cleanup',
              message:
                '`apt-get install` does not remove `/var/lib/apt/lists/*` in the same layer, leaving stale package index cache in the image.',
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.3', 'FINOPS-IMG-01'],
              remediation:
                'Append `&& rm -rf /var/lib/apt/lists/*` to the same `RUN` instruction (or use BuildKit `--mount=type=cache,target=/var/lib/apt/lists`).',
              fixable: canAutofixRun,
            });
          }
        }

        // PG-DF-009: apt-get upgrade / dist-upgrade
        if (hasAptKeyword && unquotedSegments.some((seg) => isAptUpgradeSegment(seg))) {
          pushRunFinding({
            id: 'PG-DF-009',
            severity: 'medium',
            category: 'reliability',
            title: 'apt-get upgrade or dist-upgrade Breaks Reproducibility',
            message:
              'Running `apt-get upgrade`/`dist-upgrade` inside a Dockerfile breaks build reproducibility and expands image layers.',
            file,
            location: instr.location,
            standards: ['CIS-DOCKER-4.3'],
            remediation:
              'Remove `apt-get upgrade`/`dist-upgrade` and instead update to a newer pinned base image digest.',
            fixable: false,
          });
        }

        // PG-DF-010: apk add missing --no-cache or cache cleanup
        const apkAddSegments = hasApkKeyword
          ? unquotedSegments.filter((seg) => isApkAddSegment(seg))
          : [];
        if (apkAddSegments.length > 0) {
          const rawSegments = (segments ??= splitShellSegments(cleanBody));
          const hasApkCleanup =
            hasRmCacheCleanup(rawSegments, '/var/cache/apk') ||
            hasBuildKitCacheMount(instr, '/var/cache/apk');
          const missingNoCache =
            !hasApkCleanup && apkAddSegments.some((seg) => !/--no-cache\b/i.test(seg));
          if (missingNoCache) {
            pushRunFinding({
              id: 'PG-DF-010',
              severity: 'medium',
              category: 'cost',
              title: 'apk add Missing --no-cache or Cache Cleanup',
              message: '`apk add` omits `--no-cache` and does not clean `/var/cache/apk/*`, bloating Alpine layers.',
              file,
              location: instr.location,
              standards: ['CIS-DOCKER-4.3', 'FINOPS-IMG-01'],
              remediation: 'Use `apk add --no-cache ...` to avoid persisting APK index caches in the layer.',
              fixable: canAutofixRun,
            });
          }
        }

        // PG-DF-011: pip install missing --no-cache-dir
        const pipSegments = hasPipKeyword
          ? unquotedSegments.filter((seg) => isPipInstallSegment(seg))
          : [];
        if (pipSegments.length > 0) {
          const hasPipCacheGuard =
            currentPipNoCache ||
            PIP_INLINE_NOCACHE_RE.test(cleanBody) ||
            hasBuildKitCacheMount(instr, 'pip');
          const missingNoCacheDir =
            !hasPipCacheGuard && pipSegments.some((seg) => !/--no-cache-dir\b/i.test(seg));
          if (missingNoCacheDir) {
            pushRunFinding({
              id: 'PG-DF-011',
              severity: 'low',
              category: 'cost',
              title: 'pip install Missing --no-cache-dir',
              message: '`pip install` omits `--no-cache-dir`, retaining downloaded wheel caches inside image layers.',
              file,
              location: instr.location,
              standards: ['FINOPS-IMG-01'],
              remediation:
                'Pass `--no-cache-dir` to `pip install` (or set `ENV PIP_NO_CACHE_DIR=1` / use BuildKit cache mounts).',
              fixable: canAutofixRun,
            });
          }
        }

        // PG-DF-013: sudo inside RUN (handles bare sudo, /usr/bin/sudo, /usr/local/bin/sudo, env sudo, pipelines, exec-form)
        if (
          execUsedSudo === true ||
          (hasRawOrSplitWord(cleanBody, SUDO_MATCHER) &&
            (segments ??= splitShellSegments(cleanBody)).some(
              (seg) => hasRawOrSplitWord(seg, SUDO_MATCHER) && extractCommandTokens(seg).usedSudo,
            ))
        ) {
          pushRunFinding({
            id: 'PG-DF-013',
            severity: 'medium',
            category: 'security',
            title: 'sudo Used Inside Container RUN Instruction',
            message: '`sudo` is invoked inside a container `RUN` instruction; container builds should manage privileges via `USER` instead.',
            file,
            location: instr.location,
            standards: ['CIS-DOCKER-4.1', 'OWASP-CICD-7'],
            remediation: 'Remove `sudo` and run privileged build steps before switching to a non-root `USER`.',
            fixable: false,
          });
        }

        // PG-DF-014: chmod 777 / a+rwx / o+w in RUN (quote-unquoting shell word tokenizer)
        let flaggedChmod = false;
        if (hasRawOrSplitWord(cleanBody, CHMOD_MATCHER)) {
          for (const seg of (segments ??= splitShellSegments(cleanBody))) {
            if (!hasRawOrSplitWord(seg, CHMOD_MATCHER)) continue;
            const { tokens } = extractCommandTokens(seg);
            if (baseCommandName(tokens[0]) !== 'chmod') continue;
            let endOfFlags = false;
            for (let tIdx = 1; tIdx < tokens.length; tIdx += 1) {
              const tok = tokens[tIdx] ?? '';
              if (!endOfFlags && tok === '--') {
                endOfFlags = true;
                continue;
              }
              if (!endOfFlags && tok.startsWith('-')) continue;
              if (isWorldWritableMode(tok)) {
                flaggedChmod = true;
              }
              break; // First non-flag token after chmod is the mode
            }
            if (flaggedChmod) break;
          }
        }
        if (flaggedChmod) {
          pushRunFinding({
            id: 'PG-DF-014',
            severity: 'high',
            category: 'security',
            title: 'World-Writable Permissions (chmod 777 / a+rwx / o+w)',
            message: '`RUN` grants world-writable permissions via `chmod`, allowing any user inside the container to tamper with files.',
            file,
            location: instr.location,
            standards: ['CIS-DOCKER-4.8', 'OWASP-CICD-7'],
            remediation: 'Replace world-writable modes (`777`/`666`/`a+w`/`o+w`) with least-privilege permissions (`755`/`644`) and explicit ownership.',
            fixable: false,
          });
        }

        // PG-DF-015: Unsafe remote script execution (unquoted pipe to interpreter or process/cmd subst)
        if (hasUnsafeCurlPipeOrSubst(cleanBody)) {
          pushRunFinding({
            id: 'PG-DF-015',
            severity: 'critical',
            category: 'security',
            title: 'Unsafe Remote Script Execution (curl/wget Piped to Interpreter)',
            message: '`RUN` downloads and directly executes an unverified remote script via shell pipeline or command substitution.',
            file,
            location: instr.location,
            standards: ['CIS-DOCKER-4.9', 'OWASP-CICD-3', 'OWASP-CICD-9'],
            remediation:
              'Download the artifact to disk, verify its expected SHA-256 checksum, and then execute or install it.',
            fixable: false,
          });
        }

        // PG-DF-016: TLS certificate verification disabled in RUN (quote-unquoting shell tokenizer)
        let disablesTls =
          execEnvAssignments !== undefined &&
          execEnvAssignments.some((a) => TLS_DISABLE_ENV_RE.test(a));
        const bodyHasTlsEnv = !disablesTls && cleanBody.includes('=') && hasTlsEnvKeyword(cleanBody);
        const bodyHasDownloader =
          !disablesTls && cleanBody.includes('-') && hasDownloaderKeyword(cleanBody);
        if (bodyHasTlsEnv || bodyHasDownloader) {
          const rawSegments = (segments ??= splitShellSegments(cleanBody));
          for (const seg of rawSegments) {
            const segHasTlsEnv = bodyHasTlsEnv && seg.includes('=') && hasTlsEnvKeyword(seg);
            const segHasDownloader =
              bodyHasDownloader && seg.includes('-') && hasDownloaderKeyword(seg);
            if (!segHasTlsEnv && !segHasDownloader) {
              continue;
            }
            const { envAssignments, tokens } = extractCommandTokens(seg);
            if (envAssignments.some((a) => TLS_DISABLE_ENV_RE.test(a))) {
              disablesTls = true;
              break;
            }
            const cmd = baseCommandName(tokens[0]);
            if (cmd === 'export') {
              if (tokens.slice(1).some((t) => TLS_DISABLE_ENV_RE.test(t))) {
                disablesTls = true;
                break;
              }
            } else if (cmd === 'curl') {
              if (curlTokensDisableTls(tokens)) {
                disablesTls = true;
                break;
              }
            } else if (cmd === 'wget') {
              for (let tIdx = 1; tIdx < tokens.length; tIdx += 1) {
                const tok = tokens[tIdx] ?? '';
                if (tok === '--') break;
                if (tok === '--no-check-certificate') {
                  disablesTls = true;
                  break;
                }
              }
              if (disablesTls) break;
            }
          }
        }
        if (disablesTls) {
          pushRunFinding({
            id: 'PG-DF-016',
            severity: 'high',
            category: 'security',
            title: 'TLS Certificate Verification Disabled',
            message: '`RUN` disables TLS certificate verification (`curl -k`/`--insecure`, `wget --no-check-certificate`, or insecure TLS env var).',
            file,
            location: instr.location,
            standards: ['CIS-DOCKER-4.9', 'OWASP-CICD-3'],
            remediation:
              'Remove `-k`/`--insecure`/`--no-check-certificate` and install trusted CA certificates (`ca-certificates`) instead.',
            fixable: false,
          });
        }

        // PG-DF-022: Piped RUN command missing pipefail shell option
        if (
          isShellExecuted &&
          hasUnprotectedPipe(cleanBody, unquotedBody, currentPipefail || hasPipefailFlag === true)
        ) {
          pushRunFinding({
            id: 'PG-DF-022',
            severity: 'medium',
            category: 'reliability',
            title: 'Piped RUN Command Missing pipefail Shell Option',
            message:
              '`RUN` contains a shell pipeline (`|`) without `SHELL ["/bin/bash", "-o", "pipefail", "-c"]` or inline `set -o pipefail`; upstream failures will be masked.',
            file,
            location: instr.location,
            standards: ['CIS-DOCKER-4.1'],
            remediation:
              'Add `SHELL ["/bin/bash", "-o", "pipefail", "-c"]` prior to piped `RUN` instructions or prefix the script with `set -o pipefail`.',
            fixable: false,
          });
        }

        // PG-DF-023: Non-deterministic npm install used instead of npm ci (quote-stripped)
        if (hasNpmKeyword && unquotedSegments.some((seg) => isProjectNpmInstallSegment(seg))) {
          pushRunFinding({
            id: 'PG-DF-023',
            severity: 'low',
            category: 'reliability',
            title: 'Non-Deterministic npm install Used Instead of npm ci',
            message:
              '`npm install` mutates lockfiles and yields non-deterministic builds; use `npm ci` for reproducible lockfile-pinned installs.',
            file,
            location: instr.location,
            standards: ['OWASP-CICD-3'],
            remediation: 'Replace `npm install` with `npm ci` (ensuring `package-lock.json` is copied into the build context).',
            fixable: canAutofixRun,
          });
        }
      }
    }

    // -----------------------------------------------------------------------
    // Final-Stage-Only Rules: PG-DF-001, PG-DF-017, PG-DF-018, PG-DF-019
    // -----------------------------------------------------------------------
    if (stage.isFinalStage) {
      // PG-DF-001: Container runs as root
      if (!stage.effectiveIsScratch) {
        const userState = stage.effectiveUser;
        if (userState === undefined || isRootUserSpec(userState.value)) {
          const targetLoc =
            userState?.instruction && !userState.inherited
              ? userState.instruction.location
              : fromInstr.location;
          findings.push(
            createFinding({
              id: 'PG-DF-001',
              severity: 'high',
              category: 'security',
              title: 'Container Runs as Root (USER Missing or Root in Final Stage)',
              message:
                userState === undefined
                  ? 'Final stage omits a non-root `USER` instruction; the container will execute as UID 0 (root).'
                  : `Final stage ends with root \`USER ${userState.value}\`; the container will execute as UID 0 (root).`,
              file,
              location: targetLoc,
              standards: ['CIS-DOCKER-4.1', 'OWASP-CICD-7'],
              remediation:
                'Add a non-root `USER 10001:10001` (or dedicated app user) before `CMD`/`ENTRYPOINT` in the final stage.',
              fixable: true,
              maskedExcerpt:
                userState !== undefined ? `USER ${userState.value}` : `FROM ${stage.resolvedBaseImage}`,
            }),
          );
        }
      }

      // PG-DF-017 & PG-DF-018: EXPOSE 22 / EXPOSE < 1024 on final stage + inherited parents
      const chain = getInheritedStageChain(stage, parsed.stages);
      for (const s of chain) {
        for (const instr of s.instructions) {
          if (instr.keyword !== 'EXPOSE') continue;
          const ports = parseExposePorts(instr.argsAfterFlags);
          if (ports.includes(22)) {
            findings.push(
              createFinding({
                id: 'PG-DF-017',
                severity: 'high',
                category: 'security',
                title: 'SSH Port 22 Exposed (EXPOSE 22)',
                message: 'Dockerfile exposes SSH port 22 (`EXPOSE 22`), increasing container attack surface.',
                file,
                location: instr.location,
                standards: ['CIS-DOCKER-4.1', 'CIS-DOCKER-5.7'],
                remediation:
                  'Remove `EXPOSE 22` and avoid running SSH daemons inside containers; use `docker exec` or `kubectl exec` for diagnostics.',
                fixable: false,
                maskedExcerpt: instr.rawText,
              }),
            );
          }

          const privPorts = ports.filter((p) => p < 1024 && p !== 22);
          if (privPorts.length > 0) {
            findings.push(
              createFinding({
                id: 'PG-DF-018',
                severity: 'medium',
                category: 'security',
                title: 'Privileged Port (< 1024) Exposed (EXPOSE)',
                message: `Dockerfile exposes privileged port(s) < 1024 (${privPorts.join(', ')}), which require root or NET_BIND_SERVICE capabilities.`,
                file,
                location: instr.location,
                standards: ['CIS-DOCKER-5.7'],
                remediation: 'Bind the container service to an unprivileged port (>= 1024, e.g. 8080) and map ports at the ingress/orchestrator layer.',
                fixable: false,
                maskedExcerpt: instr.rawText,
              }),
            );
          }
        }
      }

      // PG-DF-019: Missing HEALTHCHECK in final stage (fixable: false — never inject fake `exit 0`!)
      if (!stage.effectiveIsScratch && !stage.effectiveHasHealthcheck) {
        findings.push(
          createFinding({
            id: 'PG-DF-019',
            severity: 'low',
            category: 'reliability',
            title: 'Missing HEALTHCHECK Instruction in Final Stage',
            message: 'Final stage omits a `HEALTHCHECK` instruction to verify container liveness.',
            file,
            location: fromInstr.location,
            standards: ['CIS-DOCKER-4.6'],
            remediation:
              'Define a real application-specific `HEALTHCHECK CMD ...` (e.g., probing your `/healthz` endpoint) or configure Kubernetes liveness/readiness probes.',
            fixable: false,
            maskedExcerpt: `FROM ${stage.resolvedBaseImage}`,
          }),
        );
      }
    }

    // PG-DF-020: Single-stage build using heavy base image
    if (
      parsed.stages.length === 1 &&
      !stage.effectiveIsScratch &&
      !stage.imageRef.isDynamic &&
      stageHasBuildCommand
    ) {
      const repoLower = stage.imageRef.repository.toLowerCase();
      const isHeavyBase =
        HEAVY_BASE_IMAGES.has(stage.imageRef.baseName) || repoLower.endsWith('dotnet/sdk');
      const isMinimalTag =
        stage.imageRef.tag !== undefined && MINIMAL_IMAGE_TAG_RE.test(stage.imageRef.tag);

      if (isHeavyBase && !isMinimalTag) {
        findings.push(
          createFinding({
            id: 'PG-DF-020',
            severity: 'medium',
            category: 'cost',
            title: 'Single-Stage Build Using Heavy Base Image',
            message: `Single-stage Dockerfile builds inside heavy base image "${stage.resolvedBaseImage}", shipping compilers and build toolchains into production.`,
            file,
            location: fromInstr.location,
            standards: ['CIS-DOCKER-4.3', 'FINOPS-IMG-02'],
            remediation:
              'Use a multi-stage build (`FROM ... AS builder`) and copy only runtime artifacts into a minimal `distroless`, `alpine`, or `-slim` final stage.',
            fixable: false,
            maskedExcerpt: `FROM ${stage.resolvedBaseImage}`,
          }),
        );
      }
    }
  }

  return sortFindingsDeterministically(findings);
}
