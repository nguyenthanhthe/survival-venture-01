import { parseImageRef, type ParsedImageRef } from '../shared/imageRef.js';
import type { ParseDiagnostic, ParseError, SourceLocation } from '../types.js';
import { clampLocation, stripBom } from './yaml-ast.js';

export interface DockerfileDirective {
  name: 'syntax' | 'escape' | 'check';
  value: string;
  location: SourceLocation;
}

export interface DockerfileHeredoc {
  delimiter: string;
  stripTabs: boolean;
  quoted: boolean;
  body: string;
  headerLocation: SourceLocation;
  bodyLocation: SourceLocation;
  closingLine: number; // 1-indexed closing delimiter line (or last line if unterminated)
}

export interface DockerfileFlag {
  name: string;
  value: string;
  raw: string;
}

export type DockerfileArgForm = 'shell' | 'exec' | 'heredoc';

export interface DockerfileInstruction {
  keyword: string;
  rawKeyword: string;
  rawText: string;
  argumentsRaw: string;
  flags: DockerfileFlag[];
  argsAfterFlags: string;
  form: DockerfileArgForm;
  execArgs?: string[];
  heredocs: DockerfileHeredoc[];
  stageIndex: number;
  stageAlias?: string;
  location: SourceLocation;
}

export interface EffectiveUserState {
  value: string;
  inherited: boolean;
  instruction?: DockerfileInstruction;
}

export interface DockerfileStage {
  index: number;
  fromInstruction: DockerfileInstruction;
  baseImage: string;
  resolvedBaseImage: string;
  imageRef: ParsedImageRef;
  imageName: string;
  imageTag?: string;
  imageDigest?: string;
  platform?: string;
  alias?: string;
  aliasRaw?: string;
  isStageAlias: boolean;
  parentStageIndex?: number;
  instructions: DockerfileInstruction[];
  startLine: number;
  endLine: number;
  isFinalStage: boolean;
  referencedByCopyFrom: boolean;
  effectiveIsScratch: boolean;
  effectiveUser?: EffectiveUserState;
  effectiveHasHealthcheck: boolean;
  effectivePipefailShell: boolean;
  effectivePipNoCacheEnv: boolean;
}

export interface ParsedDockerfile {
  source: string;
  escapeChar: '\\' | '`';
  directives: DockerfileDirective[];
  globalArgs: DockerfileInstruction[];
  globalArgDefaults: Map<string, string>;
  instructions: DockerfileInstruction[];
  stages: DockerfileStage[];
  diagnostics: ParseDiagnostic[];
  errors: ParseError[];
}

interface PhysicalLine {
  lineNum: number; // 1-indexed
  text: string;    // line text without trailing \r/\n
}

interface HeredocDescriptor {
  delimiter: string;
  stripTabs: boolean;
  quoted: boolean;
  headerLocation: SourceLocation;
}

const DIRECTIVE_RE = /^#[ \t]*(syntax|escape|check)[ \t]*=[ \t]*(.+?)[ \t]*$/i;
const INSTRUCTION_HEAD_RE = /^([ \t]*)([A-Za-z][A-Za-z0-9_-]*)(?:[ \t]+(.*))?$/;
const KNOWN_INSTRUCTIONS = new Set([
  'ADD',
  'ARG',
  'CMD',
  'COPY',
  'ENTRYPOINT',
  'ENV',
  'EXPOSE',
  'FROM',
  'HEALTHCHECK',
  'LABEL',
  'MAINTAINER',
  'ONBUILD',
  'RUN',
  'SHELL',
  'STOPSIGNAL',
  'USER',
  'VOLUME',
  'WORKDIR',
]);

const EXEC_ELIGIBLE_INSTRUCTIONS = new Set([
  'RUN',
  'CMD',
  'ENTRYPOINT',
  'COPY',
  'ADD',
  'VOLUME',
  'SHELL',
]);

const FLAG_ELIGIBLE_INSTRUCTIONS = new Set([
  'FROM',
  'RUN',
  'COPY',
  'ADD',
  'HEALTHCHECK',
]);

const HEREDOC_ELIGIBLE_INSTRUCTIONS = new Set(['RUN', 'COPY', 'ADD']);

function splitPhysicalLines(source: string): PhysicalLine[] {
  const lines: PhysicalLine[] = [];
  let lineStart = 0;
  let lineNum = 1;
  const len = source.length;

  if (!source.includes('\r')) {
    while (lineStart <= len) {
      const nl = source.indexOf('\n', lineStart);
      if (nl < 0) {
        lines.push({ lineNum, text: source.slice(lineStart) });
        break;
      }
      lines.push({ lineNum, text: source.slice(lineStart, nl) });
      lineStart = nl + 1;
      lineNum += 1;
    }
    return lines;
  }

  for (let i = 0; i < len; i += 1) {
    const ch = source.charCodeAt(i);
    if (ch === 13 /* \r */ || ch === 10 /* \n */) {
      lines.push({ lineNum, text: source.slice(lineStart, i) });
      if (ch === 13 && i + 1 < len && source.charCodeAt(i + 1) === 10) {
        i += 1;
      }
      lineStart = i + 1;
      lineNum += 1;
    }
  }
  if (lineStart <= len) {
    lines.push({ lineNum, text: source.slice(lineStart) });
  }
  return lines;
}

function endsWithContinuation(line: string, escapeChar: '\\' | '`'): number {
  let idx = line.length - 1;
  while (idx >= 0 && (line[idx] === ' ' || line[idx] === '\t')) {
    idx -= 1;
  }
  if (idx >= 0 && line[idx] === escapeChar) {
    // Count consecutive escape chars to ensure odd count (not escaped escape)
    let count = 0;
    let p = idx;
    while (p >= 0 && line[p] === escapeChar) {
      count += 1;
      p -= 1;
    }
    if (count % 2 === 1) {
      return idx;
    }
  }
  return -1;
}

/**
 * Quote-aware scanner extracting BuildKit heredoc operators (`<<EOF`, `<<-EOF`,
 * `<<'EOF'`, `<<"EOF"`, `<<\EOF`, `<<-\EOF`) in left-to-right order while ignoring
 * quoted strings, inline `#` shell comments on `RUN` lines, and Bash here-strings (`<<<`).
 */
function extractHeredocDescriptors(
  argsText: string,
  headerLocation: SourceLocation,
  ignoreShellComments = false,
): HeredocDescriptor[] {
  const descriptors: HeredocDescriptor[] = [];
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  const len = argsText.length;

  for (let i = 0; i < len; i += 1) {
    const c = argsText.charCodeAt(i);

    if (inAnsiC) {
      if (c === 92 /* \ */ && i + 1 < len) {
        i += 1;
      } else if (c === 39 /* ' */) {
        inAnsiC = false;
      }
      continue;
    }
    if (inDouble) {
      if (c === 92 /* \ */ && i + 1 < len) {
        i += 1;
      } else if (c === 36 /* $ */ && i + 1 < len) {
        const next = argsText.charCodeAt(i + 1);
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
      } else if (c === 34 /* " */) {
        inDouble = false;
      }
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      if (ignoreShellComments && c === 35 /* # */ && scope.allowsShellComments()) {
        const prev = i === 0 ? 32 : argsText.charCodeAt(i - 1);
        if (
          prev === 32 /* space */ ||
          prev === 9 /* \t */ ||
          prev === 59 /* ; */ ||
          prev === 38 /* & */ ||
          prev === 124 /* | */ ||
          prev === 40 /* ( */ ||
          prev === 41 /* ) */ ||
          prev === 10 /* \n */
        ) {
          break;
        }
      }
      i = scope.step(argsText, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      continue;
    }

    if (c === 92 /* \ */ && i + 1 < len) {
      i += 1;
      continue;
    }
    if (c === 36 /* $ */ && i + 1 < len) {
      const next = argsText.charCodeAt(i + 1);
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
      const closeIdx = argsText.indexOf("'", i + 1);
      if (closeIdx < 0) break;
      i = closeIdx;
      continue;
    }
    if (c === 34 /* " */) {
      inDouble = true;
      continue;
    }

    if (ignoreShellComments && c === 35 /* # */) {
      const prev = i === 0 ? 32 : argsText.charCodeAt(i - 1);
      if (
        prev === 32 /* space */ ||
        prev === 9 /* \t */ ||
        prev === 59 /* ; */ ||
        prev === 38 /* & */ ||
        prev === 124 /* | */ ||
        prev === 40 /* ( */ ||
        prev === 41 /* ) */ ||
        prev === 10 /* \n */
      ) {
        break;
      }
    }

    if (c === 60 /* < */ && i + 1 < len && argsText.charCodeAt(i + 1) === 60 /* < */) {
      // Ignore Bash here-string `<<<`
      if (i + 2 < len && argsText.charCodeAt(i + 2) === 60 /* < */) {
        i += 2;
        continue;
      }

      let cursor = i + 2;
      let stripTabs = false;
      if (argsText[cursor] === '-') {
        stripTabs = true;
        cursor += 1;
      }

      // Skip optional horizontal whitespace after << or <<-
      while (cursor < argsText.length && (argsText[cursor] === ' ' || argsText[cursor] === '\t')) {
        cursor += 1;
      }

      let quoted = false;
      let delimiter = '';
      const q = argsText[cursor];
      if (q === "'" || q === '"') {
        quoted = true;
        cursor += 1;
        const start = cursor;
        while (cursor < argsText.length && argsText[cursor] !== q) {
          cursor += 1;
        }
        if (cursor < argsText.length && argsText[cursor] === q) {
          delimiter = argsText.slice(start, cursor);
          cursor += 1;
        }
      } else if (q === '\\') {
        quoted = true;
        cursor += 1;
        const start = cursor;
        if (start < argsText.length && /[A-Za-z_]/.test(argsText[start] ?? '')) {
          cursor += 1;
          while (cursor < argsText.length && /[A-Za-z0-9_.-]/.test(argsText[cursor] ?? '')) {
            cursor += 1;
          }
          delimiter = argsText.slice(start, cursor);
        }
      } else {
        const start = cursor;
        if (start < argsText.length && /[A-Za-z_]/.test(argsText[start] ?? '')) {
          cursor += 1;
          while (cursor < argsText.length && /[A-Za-z0-9_.-]/.test(argsText[cursor] ?? '')) {
            cursor += 1;
          }
          delimiter = argsText.slice(start, cursor);
        }
      }

      if (delimiter.length > 0 && !/\s/.test(delimiter)) {
        descriptors.push({
          delimiter,
          stripTabs,
          quoted,
          headerLocation,
        });
        i = cursor - 1;
      }
    }
  }

  return descriptors;
}

/**
 * Peels leading `--flag=value` or `--flag` tokens from instruction arguments.
 */
function parseLeadingFlags(argsText: string): {
  flags: DockerfileFlag[];
  rest: string;
} {
  const flags: DockerfileFlag[] = [];
  let cursor = 0;

  while (cursor < argsText.length) {
    while (cursor < argsText.length && (argsText[cursor] === ' ' || argsText[cursor] === '\t')) {
      cursor += 1;
    }
    if (!argsText.startsWith('--', cursor)) {
      break;
    }
    // Bare `--` terminates flag parsing
    const afterDashes = argsText[cursor + 2];
    if (afterDashes === undefined || afterDashes === ' ' || afterDashes === '\t') {
      break;
    }

    const tokenStart = cursor;
    let inSingle = false;
    let inDouble = false;
    while (cursor < argsText.length) {
      const ch = argsText[cursor] ?? '';
      if (inSingle) {
        if (ch === "'") inSingle = false;
      } else if (inDouble) {
        if (ch === '\\') {
          cursor += 1;
        } else if (ch === '"') {
          inDouble = false;
        }
      } else {
        if (ch === ' ' || ch === '\t') break;
        if (ch === "'") inSingle = true;
        else if (ch === '"') inDouble = true;
      }
      cursor += 1;
    }

    const rawToken = argsText.slice(tokenStart, cursor);
    const withoutPrefix = rawToken.slice(2);
    const eqIdx = withoutPrefix.indexOf('=');
    let name: string;
    let value: string;
    if (eqIdx >= 0) {
      name = withoutPrefix.slice(0, eqIdx).toLowerCase();
      value = stripOuterQuotes(withoutPrefix.slice(eqIdx + 1));
    } else {
      name = withoutPrefix.toLowerCase();
      value = '';
    }
    flags.push({ name, value, raw: rawToken });
  }

  while (cursor < argsText.length && (argsText[cursor] === ' ' || argsText[cursor] === '\t')) {
    cursor += 1;
  }

  return {
    flags,
    rest: argsText.slice(cursor),
  };
}

function stripOuterQuotes(value: string): string {
  if (
    value.length >= 2 &&
    ((value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'")))
  ) {
    return value.slice(1, -1);
  }
  return value;
}

export function tokenizeDockerfileArgs(argsText: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  let hasToken = false;

  for (let i = 0; i < argsText.length; i += 1) {
    const ch = argsText[i] ?? '';
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }
    if (inDouble) {
      if (ch === '\\' && i + 1 < argsText.length) {
        current += argsText[i + 1] ?? '';
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }
    if (ch === ' ' || ch === '\t') {
      if (hasToken) {
        tokens.push(current);
        current = '';
        hasToken = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      hasToken = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      hasToken = true;
      continue;
    }
    if (ch === '\\' && i + 1 < argsText.length) {
      current += argsText[i + 1] ?? '';
      i += 1;
      hasToken = true;
      continue;
    }
    current += ch;
    hasToken = true;
  }

  if (hasToken) {
    tokens.push(current);
  }
  return tokens;
}

export interface KeyValueAssignment {
  key: string;
  value?: string;
}

/**
 * Parses `ENV` (both `ENV K=V K2="a b"` and legacy `ENV K VALUE`) and `ARG` (`ARG K=V` or `ARG K`).
 */
export function parseEnvOrArgAssignments(instr: DockerfileInstruction): KeyValueAssignment[] {
  const text = instr.argsAfterFlags.trim();
  if (text.length === 0) return [];

  if (instr.keyword === 'ARG') {
    const results: KeyValueAssignment[] = [];
    const tokens = tokenizeKeyValuePairs(text);
    for (const token of tokens) {
      const eqIdx = token.indexOf('=');
      if (eqIdx >= 0) {
        const key = token.slice(0, eqIdx).trim();
        const value = stripOuterQuotes(token.slice(eqIdx + 1));
        if (key.length > 0) results.push({ key, value });
      } else if (token.trim().length > 0) {
        results.push({ key: token.trim() });
      }
    }
    return results;
  }

  // ENV: check if first whitespace-delimited token contains `=`
  const firstTokenEnd = text.search(/[ \t]/);
  const firstToken = firstTokenEnd >= 0 ? text.slice(0, firstTokenEnd) : text;
  if (!firstToken.includes('=')) {
    // Legacy syntax: ENV KEY VALUE (everything after first whitespace is the value)
    if (firstTokenEnd < 0) {
      return [{ key: firstToken }];
    }
    const val = stripOuterQuotes(text.slice(firstTokenEnd).trim());
    return [{ key: firstToken, value: val }];
  }

  const results: KeyValueAssignment[] = [];
  const tokens = tokenizeKeyValuePairs(text);
  for (const token of tokens) {
    const eqIdx = token.indexOf('=');
    if (eqIdx > 0) {
      const key = token.slice(0, eqIdx).trim();
      const value = stripOuterQuotes(token.slice(eqIdx + 1));
      if (key.length > 0) {
        results.push({ key, value });
      }
    }
  }
  return results;
}

function tokenizeKeyValuePairs(text: string): string[] {
  const tokens: string[] = [];
  const len = text.length;
  let current = '';
  let inSingle = false;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  let parenDepth = 0;
  let braceDepth = 0;
  const lastCloseParen = text.lastIndexOf(')');
  const lastCloseBrace = text.lastIndexOf('}');
  const lastBacktick = text.lastIndexOf('`');
  let nextSqCache = -2;
  let nextDqCache = -2;

  const findNextSq = (from: number): number => {
    if (nextSqCache === -1 || nextSqCache >= from) return nextSqCache;
    nextSqCache = text.indexOf("'", from);
    return nextSqCache;
  };
  const findNextDq = (from: number): number => {
    if (nextDqCache === -1 || nextDqCache >= from) return nextDqCache;
    nextDqCache = text.indexOf('"', from);
    return nextDqCache;
  };

  for (let i = 0; i < len; i += 1) {
    const ch = text[i] ?? '';
    if (inAnsiC) {
      current += ch;
      if (ch === '\\' && i + 1 < len) {
        current += text[i + 1] ?? '';
        i += 1;
      } else if (ch === "'") {
        inAnsiC = false;
      }
      continue;
    }
    if (inSingle) {
      current += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      current += ch;
      if (ch === '\\' && i + 1 < len) {
        current += text[i + 1] ?? '';
        i += 1;
      } else if (ch === '$' && i + 1 < len) {
        const next = text[i + 1];
        if (next === '(' && i < lastCloseParen) {
          (scope ??= new ShellScopeStack()).pushCmdSub(true);
          inDouble = false;
          current += '(';
          i += 1;
        } else if (next === '{' && i < lastCloseBrace) {
          (scope ??= new ShellScopeStack()).pushBrace(true, true);
          inDouble = false;
          current += '{';
          i += 1;
        }
      } else if (ch === '`' && i < lastBacktick) {
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        inDouble = false;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      const start = i;
      const nextI = scope.step(text, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      current += text.slice(start, Math.min(nextI + 1, len));
      i = nextI;
      continue;
    }
    if ((ch === ' ' || ch === '\t') && parenDepth === 0 && braceDepth === 0) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    if (ch === '$' && i + 1 < len) {
      const next = text[i + 1];
      if (next === '(' && i < lastCloseParen) {
        parenDepth += 1;
        current += '$(';
        i += 1;
        continue;
      }
      if (next === '{' && i < lastCloseBrace) {
        braceDepth += 1;
        current += '${';
        i += 1;
        continue;
      }
    }
    if (ch === '(' && parenDepth > 0 && i < lastCloseParen) {
      parenDepth += 1;
      current += ch;
      continue;
    }
    if (ch === ')' && parenDepth > 0) {
      parenDepth -= 1;
      current += ch;
      continue;
    }
    if (ch === '{' && braceDepth > 0 && i < lastCloseBrace) {
      braceDepth += 1;
      current += ch;
      continue;
    }
    if (ch === '}' && braceDepth > 0) {
      braceDepth -= 1;
      current += ch;
      continue;
    }
    if (ch === "'") {
      if (braceDepth > 0) {
        const nextSq = findNextSq(i + 1);
        if (nextSq > i && nextSq < lastCloseBrace) {
          let sawBraceBoundary = false;
          for (let k = i + 1; k < nextSq; k += 1) {
            if (text.charCodeAt(k) === 125 /* } */ && k + 1 < len) {
              const after = text.charCodeAt(k + 1);
              if (after === 64 /* @ */ || after === 32 /* space */ || after === 9 /* \t */) {
                sawBraceBoundary = true;
                break;
              }
            }
          }
          const closesDirectly = nextSq + 1 < len && text.charCodeAt(nextSq + 1) === 125 /* } */;
          if (!sawBraceBoundary || closesDirectly) {
            inSingle = true;
          }
        }
      } else if (parenDepth > 0) {
        const nextSq = findNextSq(i + 1);
        if (nextSq > i && nextSq < lastCloseParen) {
          inSingle = true;
        }
      } else if (current.endsWith('=') && findNextSq(i + 1) > i) {
        inSingle = true;
      }
      current += ch;
      continue;
    }
    if (ch === '"') {
      if (findNextDq(i + 1) > i) {
        inDouble = true;
      }
      current += ch;
      continue;
    }
    if (ch === '\\' && i + 1 < len) {
      current += text[i + 1] ?? '';
      i += 1;
      continue;
    }
    current += ch;
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function resolveArgRefs(rawImage: string, globalArgs: Map<string, string>): string {
  return rawImage.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (
    match,
    bracedName: string | undefined,
    fallbackVal: string | undefined,
    simpleName: string | undefined,
  ) => {
    const name = bracedName ?? simpleName ?? '';
    const known = globalArgs.get(name);
    if (known !== undefined && known.length > 0) return known;
    if (fallbackVal !== undefined && fallbackVal.length > 0) return fallbackVal;
    return match;
  });
}

// Bare shell syntax keywords / builtins — NEVER path-qualified (e.g., `/app/do` is a binary, not `do`)
const SHELL_SYNTAX_PREFIX_WORDS = new Set([
  'then',
  'do',
  'else',
  'elif',
  'if',
  'while',
  'until',
  '!',
  'exec',
  'command',
]);

// External wrapper commands — normalized via `baseCommandName()` so
// `/usr/bin/sudo`, `/usr/local/bin/sudo`, `/usr/bin/env`, `/bin/env`, `/bin/nice`, etc. match
const SHELL_WRAPPER_COMMANDS = new Set([
  'sudo',
  'env',
  'nohup',
  'nice',
  'time',
]);

// Value-taking flags for wrapper commands (long flags checked without `=`; short chars checked sequentially)
const SUDO_LONG_VALUE_FLAGS = new Set([
  '--user',
  '--group',
  '--close-from',
  '--chdir',
  '--host',
  '--prompt',
  '--role',
  '--type',
  '--command-timeout',
  '--other-user',
]);
const SUDO_SHORT_VALUE_CHARS = new Set(['u', 'g', 'C', 'D', 'h', 'p', 'r', 't', 'T', 'U']);

// Note: `-S` / `--split-string` is intentionally NOT in ENV_VALUE_FLAGS because its argument IS the command!
const ENV_LONG_VALUE_FLAGS = new Set(['--unset', '--chdir']);
const ENV_SHORT_VALUE_CHARS = new Set(['u', 'C']);

const NICE_LONG_VALUE_FLAGS = new Set(['--adjustment']);
const NICE_SHORT_VALUE_CHARS = new Set(['n']);

const TIME_LONG_VALUE_FLAGS = new Set(['--format', '--output']);
const TIME_SHORT_VALUE_CHARS = new Set(['f', 'o']);

const SHELL_INTERPRETER_COMMANDS = new Set(['sh', 'bash', 'ash', 'dash', 'zsh', 'ksh']);
const SHELL_LONG_VALUE_FLAGS = new Set(['--rcfile', '--init-file']);

export function stripLeadingGrouping(token: string): string {
  let s = token;
  while (s.startsWith('(') || s.startsWith('{')) s = s.slice(1);
  while (s.endsWith(')') || s.endsWith('}')) s = s.slice(0, -1);
  return s;
}

export function baseCommandName(token: string | undefined): string {
  if (!token) return '';
  const slashIdx = token.lastIndexOf('/');
  return (slashIdx >= 0 ? token.slice(slashIdx + 1) : token).toLowerCase();
}

function wrapperFlagConsumesNext(
  tok: string,
  longValueFlags: ReadonlySet<string>,
  shortValueChars: ReadonlySet<string>,
): boolean {
  if (tok.startsWith('--')) {
    return !tok.includes('=') && longValueFlags.has(tok.toLowerCase());
  }
  if (tok.startsWith('-') && tok.length > 1) {
    for (let i = 1; i < tok.length; i += 1) {
      const ch = tok[i] ?? '';
      if (shortValueChars.has(ch)) {
        return i === tok.length - 1;
      }
    }
  }
  return false;
}

function hasOddCharCount(str: string, target: string): boolean {
  let count = 0;
  for (let i = 0; i < str.length; i += 1) {
    if (str[i] === target) count += 1;
  }
  return count % 2 === 1;
}

function skipBareQuotePair(tokens: readonly string[], idx: number): number {
  const tok = tokens[idx];
  if ((tok === '"' || tok === "'") && tokens[idx + 1] === tok) {
    return idx + 2;
  }
  return idx + 1;
}

const MAX_ENV_SPLIT_DEPTH = 2;

function skipOneShellPrefix(
  tokens: readonly string[],
  idx: number,
  envAssignments: string[],
): { nextIdx: number; usedSudo: boolean } | null {
  const raw = tokens[idx] ?? '';
  const cleaned = stripLeadingGrouping(raw);
  if (cleaned.length === 0) {
    return { nextIdx: idx + 1, usedSudo: false };
  }
  if (cleaned.includes('=') && /^[A-Za-z_][A-Za-z0-9_]*=/.test(cleaned)) {
    envAssignments.push(cleaned);
    let nextIdx = idx + 1;
    if (
      (hasOddCharCount(cleaned, '"') && tokens[nextIdx] === '"') ||
      (hasOddCharCount(cleaned, "'") && tokens[nextIdx] === "'")
    ) {
      nextIdx += 1;
    }
    return { nextIdx, usedSudo: false };
  }

  const lower = cleaned.toLowerCase();
  // 1. Bare shell syntax prefixes (never path-qualified)
  if (SHELL_SYNTAX_PREFIX_WORDS.has(lower)) {
    let nextIdx = idx + 1;
    if (lower === 'command') {
      // Only skip `-p` and `--`; do NOT skip `-v`/`-V` (those query PATH without executing)
      while (nextIdx < tokens.length) {
        const flag = tokens[nextIdx] ?? '';
        if (flag === '--') {
          nextIdx += 1;
          break;
        }
        if (flag === '-p') {
          nextIdx += 1;
          continue;
        }
        break;
      }
    } else if (lower === 'exec') {
      while (nextIdx < tokens.length) {
        const flag = tokens[nextIdx] ?? '';
        if (flag === '--') {
          nextIdx += 1;
          break;
        }
        if (flag === '-a') {
          nextIdx += 1;
          if (nextIdx < tokens.length) nextIdx = skipBareQuotePair(tokens, nextIdx);
          continue;
        }
        if (flag === '-c' || flag === '-l') {
          nextIdx += 1;
          continue;
        }
        break;
      }
    }
    return { nextIdx, usedSudo: false };
  }

  // 2. External command wrappers (normalized via `baseCommandName` to handle `/usr/bin/sudo`, `/usr/bin/env`, `/bin/nice`, etc.)
  const base = baseCommandName(cleaned);
  if (SHELL_WRAPPER_COMMANDS.has(base)) {
    const usedSudo = base === 'sudo';
    let nextIdx = idx + 1;

    if (base === 'sudo' || base === 'env' || base === 'nice' || base === 'time') {
      const longFlags =
        base === 'sudo'
          ? SUDO_LONG_VALUE_FLAGS
          : base === 'env'
            ? ENV_LONG_VALUE_FLAGS
            : base === 'nice'
              ? NICE_LONG_VALUE_FLAGS
              : TIME_LONG_VALUE_FLAGS;
      const shortChars =
        base === 'sudo'
          ? SUDO_SHORT_VALUE_CHARS
          : base === 'env'
            ? ENV_SHORT_VALUE_CHARS
            : base === 'nice'
              ? NICE_SHORT_VALUE_CHARS
              : TIME_SHORT_VALUE_CHARS;

      while (nextIdx < tokens.length) {
        const nextW = tokens[nextIdx] ?? '';
        if (nextW === '--') {
          nextIdx += 1;
          break;
        }
        if (nextW === '-' && base === 'env') {
          nextIdx += 1;
          continue;
        }
        if (nextW.startsWith('-') && nextW.length > 1) {
          nextIdx += 1;
          if (wrapperFlagConsumesNext(nextW, longFlags, shortChars) && nextIdx < tokens.length) {
            nextIdx = skipBareQuotePair(tokens, nextIdx);
          }
          continue;
        }
        if (
          (base === 'env' || base === 'sudo') &&
          nextW.includes('=') &&
          /^[A-Za-z_][A-Za-z0-9_]*=/.test(nextW)
        ) {
          envAssignments.push(nextW);
          nextIdx += 1;
          if (
            (hasOddCharCount(nextW, '"') && tokens[nextIdx] === '"') ||
            (hasOddCharCount(nextW, "'") && tokens[nextIdx] === "'")
          ) {
            nextIdx += 1;
          }
          continue;
        }
        break;
      }
    }
    return { nextIdx, usedSudo };
  }

  return null;
}

/**
 * Skips leading environment assignments, bare shell syntax prefixes, and (possibly path-qualified)
 * command wrappers (`sudo`, `env`, `nohup`, `nice`, `time`) along with their flags and flag arguments.
 * Shared 1:1 across `parsers/dockerfile.ts`, `rules/dockerfile.ts`, and `autofix/dockerfile.ts`.
 */
export function skipShellPrefixes(
  tokens: readonly string[],
  startIdx = 0,
): {
  nextIdx: number;
  envAssignments: string[];
  usedSudo: boolean;
} {
  const envAssignments: string[] = [];
  let usedSudo = false;
  let idx = startIdx;

  while (idx < tokens.length) {
    const step = skipOneShellPrefix(tokens, idx, envAssignments);
    if (step === null) break;
    if (step.usedSudo) usedSudo = true;
    idx = step.nextIdx;
  }

  return { nextIdx: idx, envAssignments, usedSudo };
}

/**
 * Inspects `env` option tokens starting at `envFlagsStartIdx` (immediately after `env`)
 * for GNU `env -S` / `-iS` / `-S<payload>` / `--split-string` / `--split-string=<payload>`.
 */
function extractEnvSplitStringArg(
  tokens: readonly string[],
  envFlagsStartIdx: number,
): { splitPayload: string; trailingArgs: string[] } | null {
  let idx = envFlagsStartIdx;
  while (idx < tokens.length) {
    const tok = tokens[idx] ?? '';
    if (tok === '--' || tok === '-') {
      return null;
    }
    if (tok === '--split-string') {
      if (idx + 1 >= tokens.length) return null;
      return {
        splitPayload: tokens[idx + 1] ?? '',
        trailingArgs: tokens.slice(idx + 2),
      };
    }
    if (tok.startsWith('--split-string=')) {
      return {
        splitPayload: tok.slice('--split-string='.length),
        trailingArgs: tokens.slice(idx + 1),
      };
    }
    if (tok.startsWith('--')) {
      idx += 1;
      if (!tok.includes('=') && ENV_LONG_VALUE_FLAGS.has(tok.toLowerCase()) && idx < tokens.length) {
        idx += 1;
      }
      continue;
    }
    if (tok.startsWith('-') && tok.length > 1) {
      let consumesNext = false;
      for (let k = 1; k < tok.length; k += 1) {
        const ch = tok[k] ?? '';
        if (ENV_SHORT_VALUE_CHARS.has(ch)) {
          if (k === tok.length - 1) {
            consumesNext = true;
          }
          break;
        }
        if (ch === 'S') {
          if (k < tok.length - 1) {
            return {
              splitPayload: tok.slice(k + 1),
              trailingArgs: tokens.slice(idx + 1),
            };
          }
          if (idx + 1 >= tokens.length) return null;
          return {
            splitPayload: tokens[idx + 1] ?? '',
            trailingArgs: tokens.slice(idx + 2),
          };
        }
      }
      idx += consumesNext ? 2 : 1;
      continue;
    }
    return null;
  }
  return null;
}

/**
 * Unwraps leading prefixes, wrappers (`sudo`, `env`, `nice`, `time`, `nohup`), and GNU `env -S` /
 * `--split-string` payloads (bounded to `MAX_ENV_SPLIT_DEPTH = 2`), returning the effective
 * command argv, collected env assignments, and `usedSudo` flag.
 */
export function unwrapExecPrefixes(
  execArgs: readonly string[],
  depth = 0,
): {
  remaining: readonly string[];
  envAssignments: string[];
  usedSudo: boolean;
  didExpandEnvSplit: boolean;
} {
  const envAssignments: string[] = [];
  let usedSudo = false;
  let idx = 0;

  while (idx < execArgs.length) {
    const raw = execArgs[idx] ?? '';
    const cleaned = stripLeadingGrouping(raw);
    if (cleaned.length > 0 && baseCommandName(cleaned) === 'env' && depth < MAX_ENV_SPLIT_DEPTH) {
      const splitInfo = extractEnvSplitStringArg(execArgs, idx + 1);
      if (splitInfo !== null) {
        const splitTokens = tokenizeShellWords(stripShellComments(splitInfo.splitPayload));
        // Prepend `'env'` so options/assignments inside the split payload (e.g., `-i`, `-u FOO`,
        // `NODE_TLS_REJECT_UNAUTHORIZED=0`, or nested `-S`) follow exact GNU `env` semantics.
        const sub = unwrapExecPrefixes(
          ['env', ...splitTokens, ...splitInfo.trailingArgs],
          depth + 1,
        );
        return {
          remaining: sub.remaining,
          envAssignments: [...envAssignments, ...sub.envAssignments],
          usedSudo: usedSudo || sub.usedSudo,
          didExpandEnvSplit: true,
        };
      }
    }

    const step = skipOneShellPrefix(execArgs, idx, envAssignments);
    if (step === null) break;
    if (step.usedSudo) usedSudo = true;
    idx = step.nextIdx;
  }

  return {
    remaining: idx === 0 ? execArgs : execArgs.slice(idx),
    envAssignments,
    usedSudo,
    didExpandEnvSplit: false,
  };
}

export function parseShellOptionFlags(
  tokens: readonly string[],
  startIdx = 1,
  initialPipefail = false,
): {
  nextIdx: number;
  hasCFlag: boolean;
  hasPipefail: boolean;
} {
  let hasCFlag = false;
  let hasPipefail = initialPipefail;
  let i = startIdx;

  while (i < tokens.length) {
    const tok = tokens[i] ?? '';
    if (tok === '--' || tok === '-') {
      i += 1;
      break;
    }
    if (tok.startsWith('--')) {
      if (!tok.includes('=') && SHELL_LONG_VALUE_FLAGS.has(tok.toLowerCase())) {
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }
    if ((tok.startsWith('-') || tok.startsWith('+')) && tok.length > 1) {
      const isEnable = tok.startsWith('-');
      const body = tok.slice(1);
      let consumesNext = false;
      for (let k = 0; k < body.length; k += 1) {
        const ch = body[k] ?? '';
        if (ch === 'o' || ch === 'O') {
          if (k === body.length - 1) {
            consumesNext = true;
            if (ch === 'o' && (tokens[i + 1] ?? '').toLowerCase() === 'pipefail') {
              hasPipefail = isEnable;
            }
          } else if (ch === 'o' && body.slice(k + 1).toLowerCase() === 'pipefail') {
            hasPipefail = isEnable;
          }
          // Remaining chars (e.g. `-opipefail`, `+opipefail`, `-onoclobber`) are option names, NOT short flags!
          break;
        }
        if (isEnable && ch === 'c') {
          hasCFlag = true;
        }
      }
      i += consumesNext ? 2 : 1;
      continue;
    }
    break;
  }

  return { nextIdx: i, hasCFlag, hasPipefail };
}

/**
 * If `tokens` invokes a POSIX/Bourne shell (`sh`, `bash`, `ash`, `dash`, `zsh`, `ksh`)
 * with a `-c` flag (including combined short flags such as `-ec`, `-ce`, `-ceu`, `-lc`, `-xeuc`,
 * and preceding `-o <opt>` / `-opipefail` / `+o pipefail` / `--rcfile <file>` / `--` options),
 * returns its `command_string` operand and whether `pipefail` remained enabled in the shell option flags.
 */
export function extractShellDashC(
  tokens: readonly string[],
): { script: string; hasPipefail: boolean } | null {
  const head = baseCommandName(tokens[0]);
  if (!SHELL_INTERPRETER_COMMANDS.has(head)) {
    return null;
  }
  const { nextIdx, hasCFlag, hasPipefail } = parseShellOptionFlags(tokens, 1);
  if (!hasCFlag || nextIdx >= tokens.length) {
    return null;
  }
  const script = tokens[nextIdx];
  return script !== undefined ? { script, hasPipefail } : null;
}

export function isPipefailShell(execArgs: readonly string[]): boolean {
  if (execArgs.length === 0) return false;
  const { remaining: cmdArgs } = unwrapExecPrefixes(execArgs);
  if (cmdArgs.length === 0) return false;
  const bin = (cmdArgs[0] ?? '').toLowerCase();
  if (bin.endsWith('pwsh') || bin.endsWith('powershell') || bin.endsWith('powershell.exe')) {
    return cmdArgs.some((a) => /\$ErrorActionPreference\s*=\s*['"]?Stop['"]?/i.test(a));
  }
  return parseShellOptionFlags(cmdArgs, 1).hasPipefail;
}

function formatExecArgForShell(arg: string): string {
  if (arg.length === 0) return "''";
  if (!/[ \t\r\n;|&<>()`'"\\#$]/.test(arg)) {
    return arg;
  }
  const envMatch = /^([A-Za-z_][A-Za-z0-9_]*=)([\s\S]*)$/.exec(arg);
  if (envMatch?.[1] !== undefined && envMatch[2] !== undefined) {
    return `${envMatch[1]}'${envMatch[2].replace(/'/g, "'\\''")}'`;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

/**
 * Extracts shell command body from a `RUN` instruction (shell form, heredoc, or exec `sh -c`
 * including combined POSIX flags like `-ce`/`-ceu`, `--`, `-o pipefail`, and wrappers such as
 * `/usr/bin/env` and `/usr/bin/sudo`).
 */
export function extractRunShellBody(instr: DockerfileInstruction): {
  shellBody: string;
  isShellExecuted: boolean;
  usedSudo?: boolean;
  hasPipefailFlag?: boolean;
  execEnvAssignments?: string[];
} {
  if (instr.form === 'heredoc') {
    const heredocText = instr.heredocs.map((h) => h.body).join('\n');
    const headerWithoutRedir = instr.argsAfterFlags
      .replace(/<<-?(?:'[^'\s]+'|"[^"\s]+"|\\?[A-Za-z_][A-Za-z0-9_.-]*)/g, '')
      .trim();
    const combined = headerWithoutRedir.length > 0
      ? `${headerWithoutRedir}\n${heredocText}`
      : heredocText;
    return { shellBody: combined, isShellExecuted: true };
  }

  if (instr.form === 'exec' && instr.execArgs && instr.execArgs.length > 0) {
    const { remaining, envAssignments, usedSudo, didExpandEnvSplit } = unwrapExecPrefixes(
      instr.execArgs,
    );
    const dashC = extractShellDashC(remaining);
    if (dashC !== null) {
      return {
        shellBody: dashC.script,
        isShellExecuted: true,
        ...(usedSudo ? { usedSudo: true } : {}),
        ...(dashC.hasPipefail ? { hasPipefailFlag: true } : {}),
        ...(envAssignments.length > 0 ? { execEnvAssignments: envAssignments } : {}),
      };
    }
    const effectiveArgs = didExpandEnvSplit ? remaining : instr.execArgs;
    return {
      shellBody: effectiveArgs.map(formatExecArgForShell).join(' '),
      isShellExecuted: false,
      ...(usedSudo ? { usedSudo: true } : {}),
      ...(envAssignments.length > 0 ? { execEnvAssignments: envAssignments } : {}),
    };
  }

  return { shellBody: instr.argsAfterFlags, isShellExecuted: true };
}

// Bit-packed POSIX shell nesting frame layout (fits in 7 bits: 0..127 V8 Smi):
// - bits 0..2: kind (0=CMDSUB, 1=SUBSHELL, 2=BRACE_UNQUOTED, 3=BRACE_DQ, 4=CASE, 5=BACKTICK, 6=TOP, 7=PAT_GROUP)
// - bit  3:    savedInDouble (8 if outer `inDouble` was true when frame was pushed)
// - bit  4:    cmdPos for CMDSUB / SUBSHELL / TOP (16 when at command-word start)
// - bits 4..6: caseSubState for CASE (0..6, shifted by 4)
const SCOPE_KIND_MASK = 7;
const SCOPE_CMDSUB = 0;
const SCOPE_SUBSHELL = 1;
const SCOPE_BRACE_UNQUOTED = 2;
const SCOPE_BRACE_DQ = 3;
const SCOPE_CASE = 4;
const SCOPE_BACKTICK = 5;
const SCOPE_TOP = 6;
const SCOPE_PAT_GROUP = 7;

const SCOPE_SAVED_DQ_BIT = 8;
const SCOPE_CMDPOS_BIT = 16;

const CASE_STATE_SHIFT = 4;
const CASE_WORD = 0;
const CASE_WORD_STARTED = 1;
const CASE_IN = 2;
const CASE_PAT_START = 3;
const CASE_PAT = 4;
const CASE_BODY = 5;
const CASE_BODY_CMDPOS = 6;

function isShellWsOrEof(text: string, idx: number, len: number): boolean {
  if (idx >= len) return true;
  const ch = text.charCodeAt(idx);
  return ch === 32 /* space */ || ch === 9 /* \t */ || ch === 13 /* \r */ || ch === 10 /* \n */;
}

function isCaseInEndDelim(text: string, idx: number, len: number): boolean {
  if (idx >= len) return true;
  const ch = text.charCodeAt(idx);
  return (
    ch === 32 /* space */ ||
    ch === 9 /* \t */ ||
    ch === 13 /* \r */ ||
    ch === 10 /* \n */ ||
    ch === 40 /* ( */
  );
}

function isEsacEndDelim(text: string, idx: number, len: number): boolean {
  if (idx >= len) return true;
  const ch = text.charCodeAt(idx);
  return (
    ch === 32 /* space */ ||
    ch === 9 /* \t */ ||
    ch === 13 /* \r */ ||
    ch === 10 /* \n */ ||
    ch === 59 /* ; */ ||
    ch === 41 /* ) */ ||
    ch === 38 /* & */ ||
    ch === 124 /* | */
  );
}

function isWordBoundaryBefore(text: string, idx: number): boolean {
  if (idx <= 0) return true;
  const prev = text.charCodeAt(idx - 1);
  return (
    prev === 32 /* space */ ||
    prev === 9 /* \t */ ||
    prev === 13 /* \r */ ||
    prev === 10 /* \n */
  );
}

/**
 * Lazily allocated, strictly O(N), zero-per-frame-allocation POSIX shell nesting stack
 * tracking `$(...)`, `(...)`, unquoted `${...}`, double-quoted `"${...}"`, backticks `` `...` ``,
 * extglob pattern groups, and top-level / nested `case ... in ... esac` scopes.
 * Shared across `parsers/dockerfile.ts`, `rules/dockerfile.ts`, and `autofix/dockerfile.ts`.
 */
export class ShellScopeStack {
  readonly frames: number[] = [];
  opaqueDepth = 0;
  private savedDqCount = 0;
  nextInDouble = false;
  nextInAnsiC = false;

  private pushFrame(frame: number): void {
    const kind = frame & SCOPE_KIND_MASK;
    if (
      kind === SCOPE_CMDSUB ||
      kind === SCOPE_BRACE_UNQUOTED ||
      kind === SCOPE_BRACE_DQ ||
      kind === SCOPE_BACKTICK ||
      kind === SCOPE_PAT_GROUP
    ) {
      this.opaqueDepth += 1;
    }
    if ((frame & SCOPE_SAVED_DQ_BIT) !== 0) {
      this.savedDqCount += 1;
    }
    this.frames.push(frame);
  }

  private popFrame(): number {
    const top = this.frames.pop() ?? 0;
    const kind = top & SCOPE_KIND_MASK;
    if (
      kind === SCOPE_CMDSUB ||
      kind === SCOPE_BRACE_UNQUOTED ||
      kind === SCOPE_BRACE_DQ ||
      kind === SCOPE_BACKTICK ||
      kind === SCOPE_PAT_GROUP
    ) {
      this.opaqueDepth -= 1;
    }
    if ((top & SCOPE_SAVED_DQ_BIT) !== 0) {
      this.savedDqCount -= 1;
    }
    return top;
  }

  pushTop(): void {
    this.pushFrame(SCOPE_TOP | SCOPE_CMDPOS_BIT);
  }

  pushCmdSub(savedInDouble: boolean): void {
    if (!savedInDouble && this.frames.length > 0) {
      this.markTokenStarted();
    }
    this.pushFrame(SCOPE_CMDSUB | SCOPE_CMDPOS_BIT | (savedInDouble ? SCOPE_SAVED_DQ_BIT : 0));
  }

  pushBrace(isDoubleQuoted: boolean, savedInDouble: boolean): void {
    if (!isDoubleQuoted && !savedInDouble && this.frames.length > 0) {
      this.markTokenStarted();
    }
    const kind = isDoubleQuoted ? SCOPE_BRACE_DQ : SCOPE_BRACE_UNQUOTED;
    this.pushFrame(kind | (savedInDouble ? SCOPE_SAVED_DQ_BIT : 0));
  }

  pushBacktick(savedInDouble: boolean): void {
    if (!savedInDouble && this.frames.length > 0) {
      this.markTokenStarted();
    }
    this.pushFrame(SCOPE_BACKTICK | (savedInDouble ? SCOPE_SAVED_DQ_BIT : 0));
  }

  isBraceTop(): boolean {
    const n = this.frames.length;
    if (n === 0) return false;
    const kind = (this.frames[n - 1] ?? 0) & SCOPE_KIND_MASK;
    return kind === SCOPE_BRACE_UNQUOTED || kind === SCOPE_BRACE_DQ;
  }

  isBraceDq(): boolean {
    const n = this.frames.length;
    if (n === 0) return false;
    return ((this.frames[n - 1] ?? 0) & SCOPE_KIND_MASK) === SCOPE_BRACE_DQ;
  }

  isBacktickTop(): boolean {
    const n = this.frames.length;
    if (n === 0) return false;
    return ((this.frames[n - 1] ?? 0) & SCOPE_KIND_MASK) === SCOPE_BACKTICK;
  }

  isCaseTop(): boolean {
    const n = this.frames.length;
    if (n === 0) return false;
    return ((this.frames[n - 1] ?? 0) & SCOPE_KIND_MASK) === SCOPE_CASE;
  }

  allowsShellComments(): boolean {
    const n = this.frames.length;
    if (n === 0) return true;
    const kind = (this.frames[n - 1] ?? 0) & SCOPE_KIND_MASK;
    return (
      kind !== SCOPE_BRACE_UNQUOTED &&
      kind !== SCOPE_BRACE_DQ &&
      kind !== SCOPE_BACKTICK &&
      kind !== SCOPE_PAT_GROUP
    );
  }

  isCasePatternTop(): boolean {
    const n = this.frames.length;
    if (n === 0) return false;
    const top = this.frames[n - 1] ?? 0;
    const kind = top & SCOPE_KIND_MASK;
    if (kind === SCOPE_PAT_GROUP) return true;
    if (kind !== SCOPE_CASE) return false;
    const st = top >> CASE_STATE_SHIFT;
    return st === CASE_PAT_START || st === CASE_PAT;
  }

  isSplitCommandLevel(): boolean {
    if (this.opaqueDepth !== 0) return false;
    const n = this.frames.length;
    if (n === 0) return true;
    const top = this.frames[n - 1] ?? 0;
    const kind = top & SCOPE_KIND_MASK;
    if (kind === SCOPE_CASE) {
      const st = top >> CASE_STATE_SHIFT;
      return st === CASE_BODY || st === CASE_BODY_CMDPOS;
    }
    return kind === SCOPE_TOP || kind === SCOPE_SUBSHELL;
  }

  isOuterDoubleQuoted(): boolean {
    return this.savedDqCount > 0;
  }

  isOuterBrace(): boolean {
    return this.frames.length > 0 && ((this.frames[0] ?? 0) & SCOPE_KIND_MASK) === SCOPE_BRACE_UNQUOTED;
  }

  onNewline(): void {
    const n = this.frames.length;
    if (n === 0) return;
    const topIdx = n - 1;
    const top = this.frames[topIdx] ?? 0;
    const kind = top & SCOPE_KIND_MASK;
    if (kind === SCOPE_CMDSUB || kind === SCOPE_SUBSHELL || kind === SCOPE_TOP) {
      this.frames[topIdx] = top | SCOPE_CMDPOS_BIT;
    } else if (kind === SCOPE_CASE) {
      const st = top >> CASE_STATE_SHIFT;
      if (st === CASE_WORD_STARTED) {
        this.frames[topIdx] = SCOPE_CASE | (CASE_IN << CASE_STATE_SHIFT);
      } else if (st === CASE_BODY) {
        this.frames[topIdx] = SCOPE_CASE | (CASE_BODY_CMDPOS << CASE_STATE_SHIFT);
      }
    }
  }

  markTokenStarted(): void {
    const n = this.frames.length;
    if (n === 0) return;
    const topIdx = n - 1;
    const top = this.frames[topIdx] ?? 0;
    const kind = top & SCOPE_KIND_MASK;
    if (kind === SCOPE_CMDSUB || kind === SCOPE_SUBSHELL || kind === SCOPE_TOP) {
      this.frames[topIdx] = top & ~SCOPE_CMDPOS_BIT;
    } else if (kind === SCOPE_CASE) {
      const st = top >> CASE_STATE_SHIFT;
      if (st === CASE_WORD) {
        this.frames[topIdx] = SCOPE_CASE | (CASE_WORD_STARTED << CASE_STATE_SHIFT);
      } else if (st === CASE_PAT_START) {
        this.frames[topIdx] = SCOPE_CASE | (CASE_PAT << CASE_STATE_SHIFT);
      } else if (st === CASE_BODY_CMDPOS) {
        this.frames[topIdx] = SCOPE_CASE | (CASE_BODY << CASE_STATE_SHIFT);
      }
    }
  }

  /**
   * Advances the active scope starting at `text[i]` (precondition: `this.frames.length > 0`,
   * caller is NOT in `inDouble` and NOT in `inAnsiC`).
   * Returns the index of the LAST consumed character (or `len` on unterminated `'`), and sets
   * `this.nextInDouble` / `this.nextInAnsiC` for the caller's scalar state.
   */
  step(text: string, i: number, len: number): number {
    this.nextInDouble = false;
    this.nextInAnsiC = false;
    const c = text.charCodeAt(i);
    const topIdx = this.frames.length - 1;
    const top = this.frames[topIdx] ?? 0;
    const kind = top & SCOPE_KIND_MASK;

    // 0a. Backtick command substitution `` `...` `` (`SCOPE_BACKTICK`, POSIX §2.6.3):
    //     ONLY `\` escapes `` ` ``; `#`, `"`, `'`, `)`, `}` cannot terminate or mask closing `` ` ``.
    if (kind === SCOPE_BACKTICK) {
      if (c === 92 /* \ */ && i + 1 < len) {
        return i + 1;
      }
      if (c === 96 /* ` */) {
        this.popFrame();
        this.nextInDouble = (top & SCOPE_SAVED_DQ_BIT) !== 0;
        return i;
      }
      return i;
    }

    // 0b. Bash extglob pattern group inside `CASE_PAT`, e.g. `@(a|b)` (`SCOPE_PAT_GROUP`):
    if (kind === SCOPE_PAT_GROUP) {
      if (c === 92 /* \ */ && i + 1 < len) return i + 1;
      if (c === 36 /* $ */ && i + 1 < len) {
        const next = text.charCodeAt(i + 1);
        if (next === 39 /* ' */) {
          this.nextInAnsiC = true;
          return i + 1;
        }
        if (next === 40 /* ( */) {
          this.pushFrame(SCOPE_CMDSUB | SCOPE_CMDPOS_BIT);
          return i + 1;
        }
        if (next === 123 /* { */) {
          this.pushFrame(SCOPE_BRACE_UNQUOTED);
          return i + 1;
        }
      }
      if (c === 96 /* ` */) {
        this.pushFrame(SCOPE_BACKTICK);
        return i;
      }
      if (c === 39 /* ' */) {
        const closeIdx = text.indexOf("'", i + 1);
        return closeIdx < 0 ? len : closeIdx;
      }
      if (c === 34 /* " */) {
        this.nextInDouble = true;
        return i;
      }
      if (c === 40 /* ( */) {
        this.pushFrame(SCOPE_PAT_GROUP);
        return i;
      }
      if (c === 41 /* ) */) {
        this.popFrame();
        return i;
      }
      return i;
    }

    // 1. Double-quoted `"${...}"` (`SCOPE_BRACE_DQ`):
    //    `'` and `$'` are LITERAL; `"` opens nested double quotes; `` ` `` pushes backtick; `}` pops.
    if (kind === SCOPE_BRACE_DQ) {
      if (c === 92 /* \ */ && i + 1 < len) {
        return i + 1;
      }
      if (c === 34 /* " */) {
        this.nextInDouble = true;
        return i;
      }
      if (c === 96 /* ` */) {
        this.pushFrame(SCOPE_BACKTICK);
        return i;
      }
      if (c === 36 /* $ */ && i + 1 < len) {
        const next = text.charCodeAt(i + 1);
        if (next === 123 /* { */) {
          this.pushFrame(SCOPE_BRACE_DQ);
          return i + 1;
        }
        if (next === 40 /* ( */) {
          this.pushFrame(SCOPE_CMDSUB | SCOPE_CMDPOS_BIT);
          return i + 1;
        }
      }
      if (c === 125 /* } */) {
        this.popFrame();
        this.nextInDouble = (top & SCOPE_SAVED_DQ_BIT) !== 0;
        return i;
      }
      return i;
    }

    // 2. Unquoted `${...}` (`SCOPE_BRACE_UNQUOTED`):
    //    `'...'`, `$'...'`, `"..."`, and `` `...` `` quote `}`; bare `{` does NOT push; `}` pops.
    if (kind === SCOPE_BRACE_UNQUOTED) {
      if (c === 92 /* \ */ && i + 1 < len) {
        return i + 1;
      }
      if (c === 36 /* $ */ && i + 1 < len) {
        const next = text.charCodeAt(i + 1);
        if (next === 39 /* ' */) {
          this.nextInAnsiC = true;
          return i + 1;
        }
        if (next === 123 /* { */) {
          this.pushFrame(SCOPE_BRACE_UNQUOTED);
          return i + 1;
        }
        if (next === 40 /* ( */) {
          this.pushFrame(SCOPE_CMDSUB | SCOPE_CMDPOS_BIT);
          return i + 1;
        }
      }
      if (c === 96 /* ` */) {
        this.pushFrame(SCOPE_BACKTICK);
        return i;
      }
      if (c === 39 /* ' */) {
        const closeIdx = text.indexOf("'", i + 1);
        return closeIdx < 0 ? len : closeIdx;
      }
      if (c === 34 /* " */) {
        this.nextInDouble = true;
        return i;
      }
      if (c === 125 /* } */) {
        this.popFrame();
        this.nextInDouble = (top & SCOPE_SAVED_DQ_BIT) !== 0;
        return i;
      }
      return i;
    }

    // 3. Command execution (`SCOPE_CMDSUB`, `SCOPE_SUBSHELL`, `SCOPE_CASE`, `SCOPE_TOP`)
    if (c === 92 /* \ */ && i + 1 < len) {
      this.markTokenStarted();
      return i + 1;
    }
    if (c === 36 /* $ */ && i + 1 < len) {
      const next = text.charCodeAt(i + 1);
      if (next === 39 /* ' */) {
        this.markTokenStarted();
        this.nextInAnsiC = true;
        return i + 1;
      }
      if (next === 40 /* ( */) {
        this.markTokenStarted();
        this.pushFrame(SCOPE_CMDSUB | SCOPE_CMDPOS_BIT);
        return i + 1;
      }
      if (next === 123 /* { */) {
        this.markTokenStarted();
        this.pushFrame(SCOPE_BRACE_UNQUOTED);
        return i + 1;
      }
      this.markTokenStarted();
      return i;
    }
    if (c === 39 /* ' */) {
      this.markTokenStarted();
      const closeIdx = text.indexOf("'", i + 1);
      return closeIdx < 0 ? len : closeIdx;
    }
    if (c === 34 /* " */) {
      this.markTokenStarted();
      this.nextInDouble = true;
      return i;
    }
    if (c === 96 /* ` */) {
      this.markTokenStarted();
      this.pushFrame(SCOPE_BACKTICK);
      return i;
    }
    if (c === 32 /* space */ || c === 9 /* \t */ || c === 13 /* \r */) {
      if (kind === SCOPE_CASE && (top >> CASE_STATE_SHIFT) === CASE_WORD_STARTED) {
        this.frames[topIdx] = SCOPE_CASE | (CASE_IN << CASE_STATE_SHIFT);
      }
      return i;
    }
    if (c === 10 /* \n */) {
      this.onNewline();
      return i;
    }
    if (c === 40 /* ( */) {
      if (kind === SCOPE_CASE) {
        const st = top >> CASE_STATE_SHIFT;
        if (st === CASE_PAT_START) {
          // Optional POSIX leading `(` before case pattern: `case a in (a) ...`
          this.frames[topIdx] = SCOPE_CASE | (CASE_PAT << CASE_STATE_SHIFT);
        } else if (st === CASE_PAT) {
          // Nested `(` inside case pattern (e.g. bash extglob `@(a|b)`)
          this.pushFrame(SCOPE_PAT_GROUP);
        } else if (st === CASE_BODY || st === CASE_BODY_CMDPOS) {
          this.frames[topIdx] = SCOPE_CASE | (CASE_BODY << CASE_STATE_SHIFT);
          this.pushFrame(SCOPE_SUBSHELL | SCOPE_CMDPOS_BIT);
        }
        return i;
      }
      this.frames[topIdx] = top & ~SCOPE_CMDPOS_BIT;
      this.pushFrame(SCOPE_SUBSHELL | SCOPE_CMDPOS_BIT);
      return i;
    }
    if (c === 41 /* ) */) {
      if (kind === SCOPE_CASE) {
        if ((top >> CASE_STATE_SHIFT) === CASE_PAT) {
          // POSIX case pattern terminator `)` -> enter arm body at command position
          this.frames[topIdx] = SCOPE_CASE | (CASE_BODY_CMDPOS << CASE_STATE_SHIFT);
        }
        return i;
      }
      if (kind === SCOPE_TOP) {
        return i;
      }
      this.popFrame();
      this.nextInDouble = (top & SCOPE_SAVED_DQ_BIT) !== 0;
      // POSIX function headers `f() { case ... }` / `f() case ...`:
      // Restore cmdPos=1 on the parent command frame ONLY when popping bare `(...)` (`SCOPE_SUBSHELL`),
      // NEVER when popping `$(...)` (`SCOPE_CMDSUB`, e.g., `echo $(foo) case`)!
      if (kind === SCOPE_SUBSHELL && this.frames.length > 0) {
        const parentIdx = this.frames.length - 1;
        const parent = this.frames[parentIdx] ?? 0;
        const parentKind = parent & SCOPE_KIND_MASK;
        if (
          parentKind === SCOPE_CMDSUB ||
          parentKind === SCOPE_SUBSHELL ||
          parentKind === SCOPE_TOP
        ) {
          this.frames[parentIdx] = parent | SCOPE_CMDPOS_BIT;
        } else if (
          parentKind === SCOPE_CASE &&
          (parent >> CASE_STATE_SHIFT) === CASE_BODY
        ) {
          this.frames[parentIdx] = SCOPE_CASE | (CASE_BODY_CMDPOS << CASE_STATE_SHIFT);
        }
      }
      return i;
    }
    if (c === 59 /* ; */) {
      const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
      if (kind === SCOPE_CASE) {
        const st = top >> CASE_STATE_SHIFT;
        if (st === CASE_BODY || st === CASE_BODY_CMDPOS) {
          if (next === 59 /* ; */) {
            // `;;` or bash `;;&` -> end of case arm, back to pattern/esac position
            this.frames[topIdx] = SCOPE_CASE | (CASE_PAT_START << CASE_STATE_SHIFT);
            return i + 2 < len && text.charCodeAt(i + 2) === 38 /* & */ ? i + 2 : i + 1;
          }
          if (next === 38 /* & */) {
            // bash `;&` fallthrough -> back to pattern/esac position
            this.frames[topIdx] = SCOPE_CASE | (CASE_PAT_START << CASE_STATE_SHIFT);
            return i + 1;
          }
          this.frames[topIdx] = SCOPE_CASE | (CASE_BODY_CMDPOS << CASE_STATE_SHIFT);
        }
        return i;
      }
      this.frames[topIdx] = top | SCOPE_CMDPOS_BIT;
      return i;
    }
    if (c === 124 /* | */ || c === 38 /* & */) {
      if (c === 38 /* & */) {
        if (i > 0) {
          const prev = text.charCodeAt(i - 1);
          if (prev === 62 /* > */ || prev === 60 /* < */) {
            return i; // `>&` / `<&` redirection, not background command separator
          }
        }
        if (i + 1 < len && text.charCodeAt(i + 1) === 62 /* > */) {
          return i + 1; // `&>` / `&>>` redirection, does NOT set cmdPos=1
        }
      }
      const next = i + 1 < len ? text.charCodeAt(i + 1) : 0;
      const adv = next === c || (c === 124 && next === 38) ? i + 1 : i;
      if (kind === SCOPE_CASE) {
        const st = top >> CASE_STATE_SHIFT;
        if (st === CASE_BODY || st === CASE_BODY_CMDPOS) {
          this.frames[topIdx] = SCOPE_CASE | (CASE_BODY_CMDPOS << CASE_STATE_SHIFT);
          return adv;
        }
        // Inside CASE_PAT, `|` separates alternatives (`a|b`) and stays in CASE_PAT
        return i;
      }
      this.frames[topIdx] = top | SCOPE_CMDPOS_BIT;
      return adv;
    }

    // 4. Case-state & command-word reserved keyword transitions (zero allocations)
    if (kind === SCOPE_CASE) {
      const st = top >> CASE_STATE_SHIFT;
      if (st === CASE_WORD) {
        this.frames[topIdx] = SCOPE_CASE | (CASE_WORD_STARTED << CASE_STATE_SHIFT);
        return i;
      }
      if (st === CASE_IN) {
        if (
          c === 105 /* i */ &&
          i + 1 < len &&
          text.charCodeAt(i + 1) === 110 /* n */ &&
          isWordBoundaryBefore(text, i) &&
          isCaseInEndDelim(text, i + 2, len)
        ) {
          this.frames[topIdx] = SCOPE_CASE | (CASE_PAT_START << CASE_STATE_SHIFT);
          return i + 1;
        }
        return i;
      }
      if (st === CASE_PAT_START) {
        if (
          c === 101 /* e */ &&
          i + 3 < len &&
          text.charCodeAt(i + 1) === 115 /* s */ &&
          text.charCodeAt(i + 2) === 97 /* a */ &&
          text.charCodeAt(i + 3) === 99 /* c */ &&
          isEsacEndDelim(text, i + 4, len)
        ) {
          this.popFrame();
          return i + 3;
        }
        this.frames[topIdx] = SCOPE_CASE | (CASE_PAT << CASE_STATE_SHIFT);
        return i;
      }
      if (st !== CASE_BODY_CMDPOS) {
        // CASE_WORD_STARTED, CASE_PAT, or CASE_BODY (cmdPos=0)
        return i;
      }
      // Fall through to command-word position checks for CASE_BODY_CMDPOS!
    } else if ((top & SCOPE_CMDPOS_BIT) === 0) {
      // SCOPE_CMDSUB, SCOPE_SUBSHELL, or SCOPE_TOP with cmdPos=0 (hot path)
      return i;
    }

    // At command-word start (`CMDSUB`/`SUBSHELL`/`TOP` cmdPos=1, or `CASE_BODY_CMDPOS`):
    if (
      c === 99 /* c */ &&
      i + 3 < len &&
      text.charCodeAt(i + 1) === 97 /* a */ &&
      text.charCodeAt(i + 2) === 115 /* s */ &&
      text.charCodeAt(i + 3) === 101 /* e */ &&
      isShellWsOrEof(text, i + 4, len)
    ) {
      if (kind === SCOPE_CASE) {
        this.frames[topIdx] = SCOPE_CASE | (CASE_BODY << CASE_STATE_SHIFT);
      } else {
        this.frames[topIdx] = top & ~SCOPE_CMDPOS_BIT;
      }
      this.pushFrame(SCOPE_CASE | (CASE_WORD << CASE_STATE_SHIFT));
      return i + 3;
    }
    if (
      kind === SCOPE_CASE &&
      c === 101 /* e */ &&
      i + 3 < len &&
      text.charCodeAt(i + 1) === 115 /* s */ &&
      text.charCodeAt(i + 2) === 97 /* a */ &&
      text.charCodeAt(i + 3) === 99 /* c */ &&
      isEsacEndDelim(text, i + 4, len)
    ) {
      this.popFrame();
      return i + 3;
    }

    // Compound command introducers that keep cmdPos=1:
    // `{`, `!`, `if`, `do`, `then`, `else`, `elif`, `while`, `until`, `time [-p|--]`, `function <name>`
    if ((c === 123 /* { */ || c === 33 /* ! */) && isShellWsOrEof(text, i + 1, len)) {
      return i;
    }
    if (c === 105 /* i */ && i + 1 < len && text.charCodeAt(i + 1) === 102 /* f */ && isShellWsOrEof(text, i + 2, len)) {
      return i + 1;
    }
    if (c === 100 /* d */ && i + 1 < len && text.charCodeAt(i + 1) === 111 /* o */ && isShellWsOrEof(text, i + 2, len)) {
      return i + 1;
    }
    if (
      c === 116 /* t */ &&
      i + 3 < len &&
      text.charCodeAt(i + 1) === 104 /* h */ &&
      text.charCodeAt(i + 2) === 101 /* e */ &&
      text.charCodeAt(i + 3) === 110 /* n */ &&
      isShellWsOrEof(text, i + 4, len)
    ) {
      return i + 3;
    }
    if (
      c === 116 /* t */ &&
      i + 3 < len &&
      text.charCodeAt(i + 1) === 105 /* i */ &&
      text.charCodeAt(i + 2) === 109 /* m */ &&
      text.charCodeAt(i + 3) === 101 /* e */ &&
      isShellWsOrEof(text, i + 4, len)
    ) {
      let endIdx = i + 3;
      let scan = i + 4;
      while (scan < len) {
        const sc = text.charCodeAt(scan);
        if (sc === 32 || sc === 9) {
          scan += 1;
          continue;
        }
        if (
          sc === 45 /* - */ &&
          scan + 1 < len &&
          (text.charCodeAt(scan + 1) === 112 /* p */ ||
            text.charCodeAt(scan + 1) === 45 /* - */) &&
          isShellWsOrEof(text, scan + 2, len)
        ) {
          const isDoubleDash = text.charCodeAt(scan + 1) === 45;
          endIdx = scan + 1;
          scan += 2;
          if (isDoubleDash) break;
          continue;
        }
        break;
      }
      return endIdx;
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
      isShellWsOrEof(text, i + 8, len)
    ) {
      let scan = i + 8;
      while (scan < len && (text.charCodeAt(scan) === 32 || text.charCodeAt(scan) === 9)) {
        scan += 1;
      }
      const nameStart = scan;
      while (scan < len) {
        const sc = text.charCodeAt(scan);
        if (
          sc === 32 || sc === 9 || sc === 10 || sc === 13 ||
          sc === 40 || sc === 41 || sc === 123 || sc === 125 ||
          sc === 59 || sc === 38 || sc === 124 || sc === 60 || sc === 62 ||
          sc === 34 || sc === 39 || sc === 96 || sc === 92 || sc === 36
        ) {
          break;
        }
        scan += 1;
      }
      return scan > nameStart ? scan - 1 : i + 7;
    }
    if (
      c === 101 /* e */ &&
      i + 3 < len &&
      text.charCodeAt(i + 1) === 108 /* l */ &&
      ((text.charCodeAt(i + 2) === 115 /* s */ && text.charCodeAt(i + 3) === 101 /* e */) ||
        (text.charCodeAt(i + 2) === 105 /* i */ && text.charCodeAt(i + 3) === 102 /* f */)) &&
      isShellWsOrEof(text, i + 4, len)
    ) {
      return i + 3;
    }
    if (
      c === 119 /* w */ &&
      i + 4 < len &&
      text.charCodeAt(i + 1) === 104 /* h */ &&
      text.charCodeAt(i + 2) === 105 /* i */ &&
      text.charCodeAt(i + 3) === 108 /* l */ &&
      text.charCodeAt(i + 4) === 101 /* e */ &&
      isShellWsOrEof(text, i + 5, len)
    ) {
      return i + 4;
    }
    if (
      c === 117 /* u */ &&
      i + 4 < len &&
      text.charCodeAt(i + 1) === 110 /* n */ &&
      text.charCodeAt(i + 2) === 116 /* t */ &&
      text.charCodeAt(i + 3) === 105 /* i */ &&
      text.charCodeAt(i + 4) === 108 /* l */ &&
      isShellWsOrEof(text, i + 5, len)
    ) {
      return i + 4;
    }

    // Any other token starts an ordinary command word -> clear cmdPos
    this.markTokenStarted();
    return i;
  }
}

/**
 * Strips shell `#` comments outside single/double/ANSI-C `$'...'` quotes, `${...}` parameter
 * expansions, and backslash escapes.
 */
export function stripShellComments(script: string): string {
  if (!script.includes('#')) return script;
  const parts: string[] = [];
  let plainStart = 0;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  const len = script.length;

  for (let i = 0; i < len; i += 1) {
    const c = script.charCodeAt(i);
    if (inAnsiC) {
      if (c === 92 /* \ */ && i + 1 < len) {
        i += 1;
      } else if (c === 39 /* ' */) {
        inAnsiC = false;
      }
      continue;
    }
    if (inDouble) {
      if (c === 92 /* \ */ && i + 1 < len) {
        i += 1;
      } else if (c === 36 /* $ */ && i + 1 < len) {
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
      } else if (c === 34 /* " */) {
        inDouble = false;
      }
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      if (c === 35 /* # */ && scope.allowsShellComments()) {
        const prev = i === 0 ? 10 : script.charCodeAt(i - 1);
        if (
          prev === 10 /* \n */ ||
          prev === 32 /* space */ ||
          prev === 9 /* \t */ ||
          prev === 59 /* ; */ ||
          prev === 38 /* & */ ||
          prev === 124 /* | */ ||
          prev === 40 /* ( */ ||
          prev === 41 /* ) */
        ) {
          if (i > plainStart) {
            parts.push(script.slice(plainStart, i));
          }
          while (i < len && script.charCodeAt(i) !== 10 /* \n */) {
            i += 1;
          }
          plainStart = i;
          if (i < len) {
            scope.onNewline();
          }
          continue;
        }
      }
      i = scope.step(script, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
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
    if (c === 35 /* # */) {
      const prev = i === 0 ? 10 : script.charCodeAt(i - 1);
      if (
        prev === 10 /* \n */ ||
        prev === 32 /* space */ ||
        prev === 9 /* \t */ ||
        prev === 59 /* ; */ ||
        prev === 38 /* & */ ||
        prev === 124 /* | */ ||
        prev === 40 /* ( */ ||
        prev === 41 /* ) */
      ) {
        if (i > plainStart) {
          parts.push(script.slice(plainStart, i));
        }
        while (i < len && script.charCodeAt(i) !== 10 /* \n */) {
          i += 1;
        }
        plainStart = i;
        continue;
      }
    }
  }

  if (plainStart === 0 && parts.length === 0) return script;
  if (plainStart < len) {
    parts.push(script.slice(plainStart));
  }
  return parts.join('');
}

const QUOTE_FILL_CHAR = '\x01';

function appendFilledSpan(parts: string[], start: number, end: number): void {
  if (end > start) {
    parts.push(QUOTE_FILL_CHAR.repeat(end - start));
  }
}

function pushTrimmedSlice(out: string[], text: string, start: number, end: number): void {
  const trimmed = text.slice(start, end).trim();
  if (trimmed.length > 0) out.push(trimmed);
}

/**
 * Replaces quoted string interiors (`'...'`, `"..."`, ANSI-C `$'...'`) and unquoted `${...}`
 * interiors with the non-whitespace, non-word sentinel `\x01` (exact 1:1 length, preserving
 * outer delimiters) so operators/flags inside quotes never trigger false positives while
 * partially-quoted words stay intact as single tokens.
 */
export function stripShellQuotes(script: string): string {
  if (!script.includes("'") && !script.includes('"') && !script.includes('${')) return script;
  const parts: string[] = [];
  let plainStart = 0;
  let i = 0;
  const len = script.length;

  while (i < len) {
    const c = script.charCodeAt(i);
    if (c === 92 /* \ */ && i + 1 < len) {
      i += 2;
      continue;
    }
    if (c === 36 /* $ */ && i + 1 < len) {
      const next = script.charCodeAt(i + 1);
      if (next === 39 /* ' */) {
        parts.push(script.slice(plainStart, i + 2));
        const innerStart = i + 2;
        let j = innerStart;
        while (j < len) {
          const jc = script.charCodeAt(j);
          if (jc === 92 /* \ */ && j + 1 < len) {
            j += 2;
            continue;
          }
          if (jc === 39 /* ' */) break;
          j += 1;
        }
        appendFilledSpan(parts, innerStart, j);
        if (j < len) {
          parts.push("'");
          i = j + 1;
        } else {
          i = len;
        }
        plainStart = i;
        continue;
      }
      if (next === 123 /* { */) {
        parts.push(script.slice(plainStart, i + 2));
        const innerStart = i + 2;
        let j = innerStart;
        let innerInDouble = false;
        let innerInAnsiC = false;
        const scope = new ShellScopeStack();
        scope.pushBrace(false, false);
        while (j < len && (scope.frames.length > 0 || innerInDouble || innerInAnsiC)) {
          const jc = script.charCodeAt(j);
          if (innerInAnsiC) {
            if (jc === 92 /* \ */ && j + 1 < len) {
              j += 2;
              continue;
            }
            if (jc === 39 /* ' */) innerInAnsiC = false;
            j += 1;
            continue;
          }
          if (innerInDouble) {
            if (jc === 92 /* \ */ && j + 1 < len) {
              j += 2;
              continue;
            }
            if (jc === 36 /* $ */ && j + 1 < len) {
              const jnext = script.charCodeAt(j + 1);
              if (jnext === 40 /* ( */) {
                scope.pushCmdSub(true);
                innerInDouble = false;
                j += 2;
                continue;
              }
              if (jnext === 123 /* { */) {
                scope.pushBrace(true, true);
                innerInDouble = false;
                j += 2;
                continue;
              }
            }
            if (jc === 96 /* ` */) {
              scope.pushBacktick(true);
              innerInDouble = false;
              j += 1;
              continue;
            }
            if (jc === 34 /* " */) {
              innerInDouble = false;
            }
            j += 1;
            continue;
          }
          if (jc === 35 /* # */ && scope.allowsShellComments()) {
            const prev = j === 0 ? 10 : script.charCodeAt(j - 1);
            if (
              prev === 10 || prev === 32 || prev === 9 || prev === 59 ||
              prev === 38 || prev === 124 || prev === 40 || prev === 41
            ) {
              while (j < len && script.charCodeAt(j) !== 10 /* \n */) j += 1;
              if (j < len) {
                scope.onNewline();
                j += 1;
              }
              continue;
            }
          }
          const nextJ = scope.step(script, j, len);
          innerInDouble = scope.nextInDouble;
          innerInAnsiC = scope.nextInAnsiC;
          if (nextJ >= len) {
            j = len;
            break;
          }
          if (scope.frames.length === 0 && !innerInDouble && !innerInAnsiC) {
            break; // `j` is the exact index of the matching closing `}`
          }
          j = nextJ + 1;
        }
        appendFilledSpan(parts, innerStart, j);
        if (j < len) {
          parts.push('}');
          i = j + 1;
        } else {
          i = len;
        }
        plainStart = i;
        continue;
      }
    }
    if (c === 39 /* ' */) {
      parts.push(script.slice(plainStart, i + 1));
      const innerStart = i + 1;
      const closeIdx = script.indexOf("'", innerStart);
      if (closeIdx >= 0) {
        appendFilledSpan(parts, innerStart, closeIdx);
        parts.push("'");
        i = closeIdx + 1;
      } else {
        appendFilledSpan(parts, innerStart, len);
        i = len;
      }
      plainStart = i;
      continue;
    }
    if (c === 34 /* " */) {
      parts.push(script.slice(plainStart, i + 1));
      const innerStart = i + 1;
      let j = innerStart;
      let innerInDouble = true;
      let innerInAnsiC = false;
      let scope: ShellScopeStack | null = null;
      while (j < len) {
        const jc = script.charCodeAt(j);
        if (innerInAnsiC) {
          if (jc === 92 /* \ */ && j + 1 < len) {
            j += 2;
            continue;
          }
          if (jc === 39 /* ' */) {
            innerInAnsiC = false;
          }
          j += 1;
          continue;
        }
        if (innerInDouble) {
          if (jc === 92 /* \ */ && j + 1 < len) {
            j += 2;
            continue;
          }
          if (jc === 36 /* $ */ && j + 1 < len) {
            const next = script.charCodeAt(j + 1);
            if (next === 40 /* ( */) {
              (scope ??= new ShellScopeStack()).pushCmdSub(true);
              innerInDouble = false;
              j += 2;
              continue;
            }
            if (next === 123 /* { */) {
              (scope ??= new ShellScopeStack()).pushBrace(true, true);
              innerInDouble = false;
              j += 2;
              continue;
            }
          }
          if (jc === 96 /* ` */) {
            (scope ??= new ShellScopeStack()).pushBacktick(true);
            innerInDouble = false;
            j += 1;
            continue;
          }
          if (jc === 34 /* " */) {
            if (scope === null || scope.frames.length === 0) break;
            innerInDouble = false;
            j += 1;
            continue;
          }
          j += 1;
          continue;
        }
        if (scope !== null && scope.frames.length > 0) {
          if (jc === 35 /* # */ && scope.allowsShellComments()) {
            const prev = j === 0 ? 10 : script.charCodeAt(j - 1);
            if (
              prev === 10 || prev === 32 || prev === 9 || prev === 59 ||
              prev === 38 || prev === 124 || prev === 40 || prev === 41
            ) {
              while (j < len && script.charCodeAt(j) !== 10 /* \n */) j += 1;
              if (j < len) {
                scope.onNewline();
                j += 1;
              }
              continue;
            }
          }
          const nextJ = scope.step(script, j, len);
          innerInDouble = scope.nextInDouble;
          innerInAnsiC = scope.nextInAnsiC;
          if (nextJ >= len) {
            j = len;
            break;
          }
          j = nextJ + 1;
          continue;
        }
        j += 1;
      }
      appendFilledSpan(parts, innerStart, j);
      if (j < len) {
        parts.push('"');
        i = j + 1;
      } else {
        i = len;
      }
      plainStart = i;
      continue;
    }
    i += 1;
  }

  if (plainStart < len) {
    parts.push(script.slice(plainStart));
  }
  return parts.join('');
}

/**
 * Splits a shell script into individual command segments on `&&`, `||`, `;`, `\n`, `|`, and
 * top-level `case` pattern boundaries outside single, double, ANSI-C `$'...'` quotes, and
 * `${...}` / `$(...)` / `` `...` `` scopes.
 */
export function splitShellSegments(script: string): string[] {
  if (
    !script.includes('&&') &&
    !script.includes('|') &&
    !script.includes(';') &&
    !script.includes('\n') &&
    !script.includes('case')
  ) {
    const trimmed = script.trim();
    return trimmed.length > 0 ? [trimmed] : [];
  }
  const segments: string[] = [];
  let segStart = 0;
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
      if (c === 92 /* \ */ && i + 1 < len) {
        i += 1;
      } else if (c === 39 /* ' */) {
        inAnsiC = false;
      }
      continue;
    }
    if (inDouble) {
      if (c === 92 /* \ */ && i + 1 < len) {
        i += 1;
      } else if (c === 36 /* $ */ && i + 1 < len) {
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
      } else if (c === 34 /* " */) {
        inDouble = false;
      }
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      if (scope.opaqueDepth === 0) {
        if (scope.isCasePatternTop() && c === 41 /* ) */) {
          i = scope.step(script, i, len);
          inDouble = scope.nextInDouble;
          inAnsiC = scope.nextInAnsiC;
          segStart = i + 1;
          continue;
        }
        if (scope.isSplitCommandLevel()) {
          if (
            (c === 38 /* & */ && i + 1 < len && script.charCodeAt(i + 1) === 38 /* & */) ||
            (c === 124 /* | */ &&
              i + 1 < len &&
              (script.charCodeAt(i + 1) === 124 /* | */ || script.charCodeAt(i + 1) === 38 /* & */))
          ) {
            pushTrimmedSlice(segments, script, segStart, i);
            i = scope.step(script, i, len);
            inDouble = scope.nextInDouble;
            inAnsiC = scope.nextInAnsiC;
            segStart = i + 1;
            continue;
          }
          if (c === 59 /* ; */ || c === 10 /* \n */ || c === 124 /* | */) {
            pushTrimmedSlice(segments, script, segStart, i);
            i = scope.step(script, i, len);
            inDouble = scope.nextInDouble;
            inAnsiC = scope.nextInAnsiC;
            segStart = i + 1;
            continue;
          }
        }
      }
      i = scope.step(script, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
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

    if (
      (c === 38 /* & */ && i + 1 < len && script.charCodeAt(i + 1) === 38 /* & */) ||
      (c === 124 /* | */ && i + 1 < len && script.charCodeAt(i + 1) === 124 /* | */)
    ) {
      pushTrimmedSlice(segments, script, segStart, i);
      i += 1;
      segStart = i + 1;
      continue;
    }
    if (c === 59 /* ; */ || c === 10 /* \n */ || c === 124 /* | */) {
      pushTrimmedSlice(segments, script, segStart, i);
      segStart = i + 1;
      continue;
    }
  }
  pushTrimmedSlice(segments, script, segStart, len);
  return segments;
}

/**
 * Linear O(N) POSIX shell word tokenizer that strips single/double/ANSI-C `$'...'` quotes
 * and backslash escapes on a raw (comment-stripped) command segment.
 */
export function tokenizeShellWords(segment: string): string[] {
  const words: string[] = [];
  const len = segment.length;
  let current = '';
  let hasWord = false;
  let spanStart = 0;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;

  for (let i = 0; i < len; i += 1) {
    const c = segment.charCodeAt(i);
    const inNestedScope = scope !== null && scope.frames.length > 0;
    if (inAnsiC) {
      if (inNestedScope) {
        if (c === 92 /* \ */ && i + 1 < len) i += 1;
        else if (c === 39 /* ' */) inAnsiC = false;
        hasWord = true;
        continue;
      }
      if (c === 92 /* \ */ && i + 1 < len) {
        const next = segment.charCodeAt(i + 1);
        if (next === 39 /* ' */ || next === 92 /* \ */ || next === 34 /* " */) {
          if (i > spanStart) {
            current =
              current.length === 0
                ? segment.slice(spanStart, i)
                : current + segment.slice(spanStart, i);
          }
          spanStart = i + 1;
          i += 1;
        } else if (next === 110 /* n */ || next === 116 /* t */) {
          if (i > spanStart) {
            current =
              current.length === 0
                ? segment.slice(spanStart, i)
                : current + segment.slice(spanStart, i);
          }
          current += next === 110 ? '\n' : '\t';
          spanStart = i + 2;
          i += 1;
        } else {
          i += 1;
        }
      } else if (c === 39 /* ' */) {
        if (i > spanStart) {
          current =
            current.length === 0
              ? segment.slice(spanStart, i)
              : current + segment.slice(spanStart, i);
        }
        inAnsiC = false;
        spanStart = i + 1;
      }
      hasWord = true;
      continue;
    }
    if (inDouble) {
      if (c === 92 /* \ */ && i + 1 < len) {
        if (inNestedScope) {
          i += 1;
          hasWord = true;
          continue;
        }
        const next = segment.charCodeAt(i + 1);
        if (
          next === 34 /* " */ ||
          next === 92 /* \ */ ||
          next === 36 /* $ */ ||
          next === 96 /* ` */
        ) {
          if (i > spanStart) {
            current =
              current.length === 0
                ? segment.slice(spanStart, i)
                : current + segment.slice(spanStart, i);
          }
          spanStart = i + 1;
          i += 1;
        } else {
          i += 1;
        }
      } else if (c === 36 /* $ */ && i + 1 < len) {
        const next = segment.charCodeAt(i + 1);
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
      } else if (c === 34 /* " */) {
        if (!inNestedScope) {
          if (i > spanStart) {
            current =
              current.length === 0
                ? segment.slice(spanStart, i)
                : current + segment.slice(spanStart, i);
          }
          spanStart = i + 1;
        }
        inDouble = false;
      }
      hasWord = true;
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      i = scope.step(segment, i, len);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      hasWord = true;
      continue;
    }

    if (c === 32 /* space */ || c === 9 /* \t */ || c === 13 /* \r */ || c === 10 /* \n */) {
      if (hasWord) {
        if (i > spanStart) {
          current =
            current.length === 0
              ? segment.slice(spanStart, i)
              : current + segment.slice(spanStart, i);
        }
        words.push(current);
        current = '';
        hasWord = false;
      }
      spanStart = i + 1;
      continue;
    }
    if (c === 36 /* $ */ && i + 1 < len) {
      const next = segment.charCodeAt(i + 1);
      if (next === 39 /* ' */) {
        if (i > spanStart) {
          current =
            current.length === 0
              ? segment.slice(spanStart, i)
              : current + segment.slice(spanStart, i);
        }
        inAnsiC = true;
        hasWord = true;
        spanStart = i + 2;
        i += 1;
        continue;
      }
      if (next === 123 /* { */) {
        (scope ??= new ShellScopeStack()).pushBrace(false, false);
        hasWord = true;
        i += 1;
        continue;
      }
    }
    if (c === 39 /* ' */) {
      if (i > spanStart) {
        current =
          current.length === 0
            ? segment.slice(spanStart, i)
            : current + segment.slice(spanStart, i);
      }
      const closeIdx = segment.indexOf("'", i + 1);
      hasWord = true;
      if (closeIdx >= 0) {
        if (closeIdx > i + 1) {
          const piece = segment.slice(i + 1, closeIdx);
          current = current.length === 0 ? piece : current + piece;
        }
        i = closeIdx;
        spanStart = closeIdx + 1;
      } else {
        if (len > i + 1) {
          const piece = segment.slice(i + 1, len);
          current = current.length === 0 ? piece : current + piece;
        }
        spanStart = len;
        i = len;
      }
      continue;
    }
    if (c === 34 /* " */) {
      if (i > spanStart) {
        current =
          current.length === 0
            ? segment.slice(spanStart, i)
            : current + segment.slice(spanStart, i);
      }
      inDouble = true;
      hasWord = true;
      spanStart = i + 1;
      continue;
    }
    if (c === 92 /* \ */ && i + 1 < len) {
      if (i > spanStart) {
        current =
          current.length === 0
            ? segment.slice(spanStart, i)
            : current + segment.slice(spanStart, i);
      }
      spanStart = i + 1;
      hasWord = true;
      i += 1;
      continue;
    }
    hasWord = true;
  }

  if (hasWord) {
    if (len > spanStart) {
      current =
        current.length === 0
          ? segment.slice(spanStart, len)
          : current + segment.slice(spanStart, len);
    }
    words.push(current);
  }
  return words;
}

/**
 * Authentic zero-dependency BuildKit-aware Dockerfile lexer & multi-stage AST parser.
 */
export function parseDockerfile(rawSource: string): ParsedDockerfile {
  const source = stripBom(rawSource);
  const lines = splitPhysicalLines(source);

  let escapeChar: '\\' | '`' = '\\';
  const directives: DockerfileDirective[] = [];
  const seenDirectives = new Set<string>();
  const globalArgs: DockerfileInstruction[] = [];
  const globalArgDefaults = new Map<string, string>();
  const instructions: DockerfileInstruction[] = [];
  const stages: DockerfileStage[] = [];
  const stageIndexByAlias = new Map<string, number>();
  const diagnostics: ParseDiagnostic[] = [];
  const errors: ParseError[] = [];

  let i = 0;

  // Phase 1: Top-of-file parser directives ONLY
  while (i < lines.length) {
    const phys = lines[i];
    if (!phys) break;
    const match = DIRECTIVE_RE.exec(phys.text);
    if (!match) break;

    const nameRaw = (match[1] ?? '').toLowerCase() as 'syntax' | 'escape' | 'check';
    const value = (match[2] ?? '').trim();
    if (seenDirectives.has(nameRaw)) break;
    seenDirectives.add(nameRaw);

    const loc = clampLocation({
      line: phys.lineNum,
      column: 1,
      endLine: phys.lineNum,
      endColumn: phys.text.length + 1,
    });

    directives.push({ name: nameRaw, value, location: loc });

    if (nameRaw === 'escape') {
      if (value === '\\' || value === '`') {
        escapeChar = value;
      } else {
        diagnostics.push({
          severity: 'warning',
          message: `Invalid escape parser directive value "${value}"; defaulting to "\\".`,
          location: loc,
        });
      }
    }
    i += 1;
  }

  // Phase 2: Instruction Assembly Loop
  let currentStage: DockerfileStage | undefined;

  while (i < lines.length) {
    const startPhys = lines[i];
    if (!startPhys) break;

    // Skip blank lines and full-line comments
    if (/^[ \t]*(?:#.*)?$/.test(startPhys.text)) {
      i += 1;
      continue;
    }

    const headMatch = INSTRUCTION_HEAD_RE.exec(startPhys.text);
    if (!headMatch) {
      const col = Math.max(1, startPhys.text.search(/\S/) + 1);
      const loc = clampLocation({
        line: startPhys.lineNum,
        column: col,
        endLine: startPhys.lineNum,
        endColumn: startPhys.text.length + 1,
      });
      const msg = `Invalid Dockerfile syntax on line ${startPhys.lineNum}: unexpected token.`;
      diagnostics.push({ severity: 'error', message: msg, location: loc });
      errors.push({ message: msg, line: loc.line, column: loc.column });
      i += 1;
      continue;
    }

    const leadingWs = headMatch[1] ?? '';
    const rawKeyword = headMatch[2] ?? '';
    const keyword = rawKeyword.toUpperCase();
    const startCol = leadingWs.length + 1;
    const startLine = startPhys.lineNum;

    if (!KNOWN_INSTRUCTIONS.has(keyword)) {
      const loc = clampLocation({
        line: startLine,
        column: startCol,
        endLine: startLine,
        endColumn: startCol + rawKeyword.length,
      });
      const msg = `Unknown Dockerfile instruction "${rawKeyword}" on line ${startLine}.`;
      diagnostics.push({ severity: 'error', message: msg, location: loc });
      errors.push({ message: msg, line: loc.line, column: loc.column });
      i += 1;
      continue;
    }

    // Collect logical arguments across continuation lines (BuildKit allows embedded # comments!)
    const startLineIndex = i;
    let endLineIndex = i;
    const argParts: string[] = [];
    let currentLineArg = headMatch[3] ?? '';

    while (true) {
      const contIdx = endsWithContinuation(currentLineArg, escapeChar);
      if (contIdx < 0) {
        argParts.push(currentLineArg);
        break;
      }
      argParts.push(currentLineArg.slice(0, contIdx));

      // Advance past continuation line, skipping blank lines & full-line # comments
      let nextIdx = i + 1;
      while (nextIdx < lines.length && /^[ \t]*(?:#.*)?$/.test(lines[nextIdx]?.text ?? '')) {
        nextIdx += 1;
      }
      if (nextIdx >= lines.length) {
        i = nextIdx - 1;
        endLineIndex = i;
        break;
      }
      i = nextIdx;
      endLineIndex = i;
      currentLineArg = lines[i]?.text ?? '';
    }

    const argumentsRaw = argParts.join('').trim();
    const headerEndPhys = lines[endLineIndex] ?? startPhys;
    const headerLoc = clampLocation({
      line: startLine,
      column: startCol,
      endLine: headerEndPhys.lineNum,
      endColumn: headerEndPhys.text.length + 1,
    });

    // Check for BuildKit heredocs on RUN, COPY, ADD
    const heredocs: DockerfileHeredoc[] = [];
    if (HEREDOC_ELIGIBLE_INSTRUCTIONS.has(keyword) && argumentsRaw.includes('<<')) {
      const descriptors = extractHeredocDescriptors(argumentsRaw, headerLoc, keyword === 'RUN');
      for (const desc of descriptors) {
        const bodyStartIdx = i + 1;
        const bodyLines: string[] = [];
        let terminated = false;
        let closingLineNum = lines[i]?.lineNum ?? startLine;

        let cursor = bodyStartIdx;
        while (cursor < lines.length) {
          const lineObj = lines[cursor];
          if (!lineObj) break;
          const candidate = desc.stripTabs
            ? lineObj.text.replace(/^\t+/, '')
            : lineObj.text;

          if (candidate === desc.delimiter) {
            terminated = true;
            closingLineNum = lineObj.lineNum;
            i = cursor;
            endLineIndex = cursor;
            break;
          }

          bodyLines.push(desc.stripTabs ? lineObj.text.replace(/^\t+/, '') : lineObj.text);
          closingLineNum = lineObj.lineNum;
          cursor += 1;
        }

        if (!terminated) {
          i = Math.max(i, lines.length - 1);
          endLineIndex = i;
          const msg = `Unterminated heredoc expecting "${desc.delimiter}" started on line ${startLine}.`;
          diagnostics.push({ severity: 'error', message: msg, location: desc.headerLocation });
          errors.push({
            message: msg,
            line: desc.headerLocation.line,
            column: desc.headerLocation.column,
          });
        }

        const firstBodyLineNum = lines[bodyStartIdx]?.lineNum ?? closingLineNum;
        const lastBodyLineText = bodyLines[bodyLines.length - 1] ?? '';
        heredocs.push({
          delimiter: desc.delimiter,
          stripTabs: desc.stripTabs,
          quoted: desc.quoted,
          body: bodyLines.join('\n'),
          headerLocation: desc.headerLocation,
          bodyLocation: clampLocation({
            line: firstBodyLineNum,
            column: 1,
            endLine: Math.max(firstBodyLineNum, closingLineNum),
            endColumn: lastBodyLineText.length + 1,
          }),
          closingLine: closingLineNum,
        });
      }
    }

    const endPhys = lines[endLineIndex] ?? headerEndPhys;
    const rawText = lines
      .slice(startLineIndex, endLineIndex + 1)
      .map((l) => l.text)
      .join('\n');

    const location = clampLocation({
      line: startLine,
      column: startCol,
      endLine: endPhys.lineNum,
      endColumn: endPhys.text.length + 1,
    });

    // Leading flags
    let flags: DockerfileFlag[] = [];
    let argsAfterFlags = argumentsRaw;
    if (FLAG_ELIGIBLE_INSTRUCTIONS.has(keyword)) {
      const parsedFlags = parseLeadingFlags(argumentsRaw);
      flags = parsedFlags.flags;
      argsAfterFlags = parsedFlags.rest;
    }

    // Determine form (heredoc | exec | shell)
    let form: DockerfileArgForm = 'shell';
    let execArgs: string[] | undefined;

    if (heredocs.length > 0) {
      form = 'heredoc';
    } else if (EXEC_ELIGIBLE_INSTRUCTIONS.has(keyword)) {
      const trimmedArgs = argsAfterFlags.trim();
      if (trimmedArgs.startsWith('[') && trimmedArgs.endsWith(']')) {
        try {
          const parsed: unknown = JSON.parse(trimmedArgs);
          if (Array.isArray(parsed) && parsed.every((item) => typeof item === 'string')) {
            form = 'exec';
            execArgs = parsed;
          } else {
            diagnostics.push({
              severity: 'warning',
              message: `Malformed JSON exec-form array in ${keyword} on line ${startLine}; falling back to shell form.`,
              location,
            });
          }
        } catch {
          diagnostics.push({
            severity: 'warning',
            message: `Invalid JSON exec-form array in ${keyword} on line ${startLine}; falling back to shell form.`,
            location,
          });
        }
      }
    } else if (keyword === 'HEALTHCHECK') {
      const cmdMatch = /^CMD[ \t]+([\s\S]+)$/i.exec(argsAfterFlags.trim());
      const payload = cmdMatch?.[1]?.trim() ?? '';
      if (payload.startsWith('[') && payload.endsWith(']')) {
        try {
          const parsed: unknown = JSON.parse(payload);
          if (Array.isArray(parsed) && parsed.every((item) => typeof item === 'string')) {
            form = 'exec';
            execArgs = parsed;
          }
        } catch {
          diagnostics.push({
            severity: 'warning',
            message: `Invalid JSON exec-form array in HEALTHCHECK CMD on line ${startLine}.`,
            location,
          });
        }
      }
    }

    // Handle FROM (new stage) vs global ARG vs in-stage instruction
    if (keyword === 'FROM') {
      const fromArgs = argsAfterFlags.trim();
      const asMatch = /^(\S+)(?:[ \t]+AS[ \t]+([A-Za-z0-9._-]+))?(?:[ \t]*)$/i.exec(fromArgs);
      const baseImage = asMatch?.[1] ?? fromArgs.split(/[ \t]+/)[0] ?? '';
      const aliasRaw = asMatch?.[2];
      const alias = aliasRaw?.toLowerCase();
      const resolvedBaseImage = resolveArgRefs(baseImage, globalArgDefaults);

      // Check stage alias BEFORE registering current alias (prevents self-match on `FROM node AS node`)
      const parentStageIndex = stageIndexByAlias.get(resolvedBaseImage.toLowerCase());
      const isStageAlias = parentStageIndex !== undefined;
      const parentStage = isStageAlias ? stages[parentStageIndex] : undefined;

      const imageRef = parseImageRef(resolvedBaseImage);
      const platformFlag = flags.find((f) => f.name === 'platform');
      const stageIndex = stages.length;

      const instruction: DockerfileInstruction = {
        keyword,
        rawKeyword,
        rawText,
        argumentsRaw,
        flags,
        argsAfterFlags,
        form,
        ...(execArgs !== undefined ? { execArgs } : {}),
        heredocs,
        stageIndex,
        ...(alias !== undefined ? { stageAlias: alias } : {}),
        location,
      };

      const effectiveIsScratch = isStageAlias
        ? (parentStage?.effectiveIsScratch ?? false)
        : imageRef.isScratch;

      let effectiveUser: EffectiveUserState | undefined = parentStage?.effectiveUser
        ? { ...parentStage.effectiveUser, inherited: true }
        : undefined;

      if (
        !isStageAlias &&
        effectiveUser === undefined &&
        imageRef.tag !== undefined &&
        /(?:^|[-_.])nonroot(?:$|[-_.])/i.test(imageRef.tag)
      ) {
        effectiveUser = { value: 'nonroot', inherited: true };
      }

      const stage: DockerfileStage = {
        index: stageIndex,
        fromInstruction: instruction,
        baseImage,
        resolvedBaseImage,
        imageRef,
        imageName: imageRef.repository,
        ...(imageRef.tag !== undefined ? { imageTag: imageRef.tag } : {}),
        ...(imageRef.digest !== undefined ? { imageDigest: imageRef.digest } : {}),
        ...(platformFlag !== undefined && platformFlag.value.length > 0
          ? { platform: platformFlag.value }
          : {}),
        ...(alias !== undefined ? { alias } : {}),
        ...(aliasRaw !== undefined ? { aliasRaw } : {}),
        isStageAlias,
        ...(parentStageIndex !== undefined ? { parentStageIndex } : {}),
        instructions: [instruction],
        startLine,
        endLine: location.endLine,
        isFinalStage: false,
        referencedByCopyFrom: false,
        effectiveIsScratch,
        ...(effectiveUser !== undefined ? { effectiveUser } : {}),
        effectiveHasHealthcheck: parentStage?.effectiveHasHealthcheck ?? false,
        effectivePipefailShell: parentStage?.effectivePipefailShell ?? false,
        effectivePipNoCacheEnv: parentStage?.effectivePipNoCacheEnv ?? false,
      };

      stages.push(stage);
      currentStage = stage;
      if (alias !== undefined) {
        stageIndexByAlias.set(alias, stageIndex);
      }
      instructions.push(instruction);
    } else {
      const stageIndex = currentStage ? currentStage.index : -1;
      const instruction: DockerfileInstruction = {
        keyword,
        rawKeyword,
        rawText,
        argumentsRaw,
        flags,
        argsAfterFlags,
        form,
        ...(execArgs !== undefined ? { execArgs } : {}),
        heredocs,
        stageIndex,
        ...(currentStage?.alias !== undefined ? { stageAlias: currentStage.alias } : {}),
        location,
      };
      instructions.push(instruction);

      if (!currentStage) {
        if (keyword === 'ARG') {
          globalArgs.push(instruction);
          for (const kv of parseEnvOrArgAssignments(instruction)) {
            if (kv.value !== undefined && kv.value.length > 0) {
              globalArgDefaults.set(kv.key, kv.value);
            }
          }
        }
      } else {
        currentStage.instructions.push(instruction);
        currentStage.endLine = location.endLine;

        // Track stage-level effective state
        if (keyword === 'USER') {
          const userVal = argsAfterFlags.trim();
          if (userVal.length > 0) {
            currentStage.effectiveUser = {
              value: userVal,
              inherited: false,
              instruction,
            };
          }
        } else if (keyword === 'HEALTHCHECK') {
          const trimmedHc = argsAfterFlags.trim();
          if (/^NONE(?:\s|$)/i.test(trimmedHc)) {
            currentStage.effectiveHasHealthcheck = false;
          } else if (trimmedHc.length > 0) {
            currentStage.effectiveHasHealthcheck = true;
          }
        } else if (keyword === 'SHELL' && form === 'exec' && execArgs) {
          currentStage.effectivePipefailShell = isPipefailShell(execArgs);
        } else if (keyword === 'ENV') {
          for (const kv of parseEnvOrArgAssignments(instruction)) {
            if (kv.key === 'PIP_NO_CACHE_DIR' && kv.value !== undefined) {
              const v = kv.value.trim().toLowerCase();
              currentStage.effectivePipNoCacheEnv =
                v === '1' || v === 'true' || v === 'yes' || v === 'on';
            }
          }
        } else if (keyword === 'COPY' || keyword === 'RUN') {
          // Track references to earlier stages via COPY --from=<alias|idx> or RUN --mount=...,from=<alias|idx>
          for (const flag of flags) {
            if (flag.name === 'from') {
              markStageReferenced(flag.value, stages, stageIndexByAlias, currentStage.index);
            } else if (flag.name === 'mount') {
              const mountFromMatch = /(?:^|,)from=([^,\s]+)/i.exec(flag.value);
              if (mountFromMatch?.[1] !== undefined) {
                markStageReferenced(mountFromMatch[1], stages, stageIndexByAlias, currentStage.index);
              }
            }
          }
        }
      }
    }

    i += 1;
  }

  // Mark final stage
  const lastStage = stages[stages.length - 1];
  if (lastStage) {
    lastStage.isFinalStage = true;
  }

  return {
    source,
    escapeChar,
    directives,
    globalArgs,
    globalArgDefaults,
    instructions,
    stages,
    diagnostics,
    errors,
  };
}

function markStageReferenced(
  ref: string,
  stages: DockerfileStage[],
  stageIndexByAlias: Map<string, number>,
  currentStageIdx: number,
): void {
  const clean = ref.trim().toLowerCase();
  if (clean.length === 0) return;

  const byAlias = stageIndexByAlias.get(clean);
  if (byAlias !== undefined && byAlias < currentStageIdx) {
    const target = stages[byAlias];
    if (target) target.referencedByCopyFrom = true;
    return;
  }
  if (/^\d+$/.test(clean)) {
    const idx = Number.parseInt(clean, 10);
    if (idx >= 0 && idx < currentStageIdx) {
      const target = stages[idx];
      if (target) target.referencedByCopyFrom = true;
    }
  }
}
