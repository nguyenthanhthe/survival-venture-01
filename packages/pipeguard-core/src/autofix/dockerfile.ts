import {
  extractRunShellBody,
  parseDockerfile,
  parseEnvOrArgAssignments,
  ShellScopeStack,
  splitShellSegments,
  stripShellComments,
  stripShellQuotes,
  type DockerfileInstruction,
} from '../parsers/dockerfile.js';
import {
  classifyAddInstruction,
  findPackageManagerSubcommandIndex,
  hasRmCacheCleanup,
  isApkAddSegment,
  isAptInstallSegment,
  isPipInstallSegment,
  isProjectNpmInstallSegment,
  isRootUserSpec,
  skipShellPrefixes,
} from '../rules/dockerfile.js';
import type { AppliedFix } from '../types.js';
import type { ArtifactAutofixOutcome } from './gha.js';

const APT_NO_RECOMMENDS_RE = /--no-install-recommends\b|APT::Install-Recommends=["']?false["']?/i;
const PIP_INLINE_NOCACHE_RE = /\bPIP_NO_CACHE_DIR\s*=\s*["']?(?:1|true|yes|on)["']?/i;

function hasBuildKitCacheMount(instr: DockerfileInstruction, targetSubstr: string): boolean {
  return instr.flags.some(
    (f) =>
      f.name === 'mount' &&
      /type=cache/i.test(f.value) &&
      f.value.toLowerCase().includes(targetSubstr.toLowerCase()),
  );
}

/**
 * Finds the start index of an unquoted inline `#` shell comment on a single line,
 * or `-1` if none exists.
 */
function findInlineShellCommentIndex(line: string): number {
  let inSingle = false;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (inAnsiC) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === "'") {
        inAnsiC = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '$' && line[i + 1] === '(') {
        (scope ??= new ShellScopeStack()).pushCmdSub(true);
        inDouble = false;
        i += 1;
      } else if (ch === '$' && line[i + 1] === '{') {
        (scope ??= new ShellScopeStack()).pushBrace(true, true);
        inDouble = false;
        i += 1;
      } else if (ch === '`') {
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        inDouble = false;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      if (ch === '#' && scope.allowsShellComments()) {
        const prev = i === 0 ? ' ' : (line[i - 1] ?? '');
        if (
          prev === ' ' ||
          prev === '\t' ||
          prev === ';' ||
          prev === '&' ||
          prev === '|' ||
          prev === '(' ||
          prev === ')'
        ) {
          return i;
        }
      }
      i = scope.step(line, i, line.length);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      continue;
    }
    if (ch === '\\') {
      i += 1;
      continue;
    }
    if (ch === '$' && line[i + 1] === "'") {
      inAnsiC = true;
      i += 1;
      continue;
    }
    if (ch === '$' && line[i + 1] === '{') {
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
    if (ch === '#') {
      const prev = i === 0 ? ' ' : (line[i - 1] ?? '');
      if (
        prev === ' ' ||
        prev === '\t' ||
        prev === ';' ||
        prev === '&' ||
        prev === '|' ||
        prev === '(' ||
        prev === ')'
      ) {
        return i;
      }
    }
  }
  return -1;
}

/**
 * Strips trailing unescaped `;` tokens from a shell line before appending ` && ...`,
 * avoiding invalid POSIX `; &&` while preserving escaped `\;` (e.g. `find ... -exec ... \;`).
 */
function stripTrailingUnescapedSemicolons(line: string): string {
  let s = line.trimEnd();
  while (s.endsWith(';')) {
    let bs = 0;
    for (let k = s.length - 2; k >= 0 && s[k] === '\\'; k -= 1) {
      bs += 1;
    }
    if (bs % 2 === 1) break;
    s = s.slice(0, -1).trimEnd();
  }
  return s;
}

/**
 * Returns true when `line` ends with an unescaped standalone background `&`
 * (excluding `&&`, `>&`, `<&`, `|&`, and escaped `\&`).
 */
function hasTrailingUnescapedBackgroundAmpersand(line: string): boolean {
  const s = line.trimEnd();
  if (!s.endsWith('&')) return false;
  const idx = s.length - 1;
  let bs = 0;
  for (let k = idx - 1; k >= 0 && s[k] === '\\'; k -= 1) {
    bs += 1;
  }
  if (bs % 2 === 1) return false;
  const prev = idx > 0 ? (s[idx - 1] ?? '') : '';
  if (prev === '&' || prev === '>' || prev === '<' || prev === '|') {
    return false;
  }
  return true;
}

/**
 * Checks if `text` starting at `idx` is a Dockerfile line continuation (`escapeChar[ \t]*\n`)
 * and returns the end index right after the `\n` (plus any immediately following blank or
 * full-line `#` comment lines), or `-1` if not a line continuation.
 */
function matchContinuationSpan(text: string, idx: number, escapeChar: '\\' | '`'): number {
  if (text[idx] !== escapeChar) return -1;
  let cursor = idx + 1;
  while (cursor < text.length && (text[cursor] === ' ' || text[cursor] === '\t')) {
    cursor += 1;
  }
  if (text[cursor] !== '\n') return -1;
  cursor += 1; // past `\n`

  // In BuildKit Dockerfiles, blank lines and `#` comment lines embedded inside a continuation
  // belong to the continuation gap and do NOT terminate the logical shell command.
  while (cursor < text.length) {
    let lineEnd = text.indexOf('\n', cursor);
    if (lineEnd < 0) lineEnd = text.length;
    const lineSlice = text.slice(cursor, lineEnd);
    if (/^[ \t]*(?:#.*)?$/.test(lineSlice) && lineEnd < text.length) {
      cursor = lineEnd + 1;
      continue;
    }
    break;
  }
  return cursor;
}

const QUOTE_FILL = '\x01';

/**
 * Builds a same-length code-only projection of a shell command segment where:
 * - Single/double/ANSI-C quoted interiors and unquoted `${...}` interiors are replaced
 *   with the intra-word `\x01` sentinel (preserving outer delimiters & keeping partially-quoted
 *   words intact as single tokens)
 * - Top-level full-line/inline `#` comments and Dockerfile continuations (`\` / `` ` `` + `\n`)
 *   are replaced with spaces (preserving inter-word separation)
 * Because `codeView.length === seg.length`, any token offset in `codeView` maps 1:1 to `seg`.
 */
function buildSameLengthCodeView(seg: string, escapeChar: '\\' | '`'): string {
  const chars = new Array<string>(seg.length);
  let inSingle = false;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;

  for (let i = 0; i < seg.length; i += 1) {
    const ch = seg[i] ?? '';

    if (inAnsiC) {
      const contEnd = matchContinuationSpan(seg, i, escapeChar);
      if (contEnd > i) {
        for (let k = i; k < contEnd; k += 1) chars[k] = QUOTE_FILL;
        i = contEnd - 1;
        continue;
      }
      if (ch === '\\' && i + 1 < seg.length) {
        chars[i] = QUOTE_FILL;
        chars[i + 1] = QUOTE_FILL;
        i += 1;
        continue;
      }
      if (ch === "'") {
        inAnsiC = false;
        chars[i] = scope !== null && scope.frames.length > 0 ? QUOTE_FILL : "'";
      } else {
        chars[i] = QUOTE_FILL;
      }
      continue;
    }

    if (inSingle) {
      const contEnd = matchContinuationSpan(seg, i, escapeChar);
      if (contEnd > i) {
        for (let k = i; k < contEnd; k += 1) chars[k] = QUOTE_FILL;
        i = contEnd - 1;
        continue;
      }
      if (ch === "'") {
        inSingle = false;
        chars[i] = "'";
      } else {
        chars[i] = QUOTE_FILL;
      }
      continue;
    }

    if (inDouble) {
      const contEnd = matchContinuationSpan(seg, i, escapeChar);
      if (contEnd > i) {
        for (let k = i; k < contEnd; k += 1) chars[k] = QUOTE_FILL;
        i = contEnd - 1;
        continue;
      }
      if (ch === '\\' && i + 1 < seg.length) {
        chars[i] = QUOTE_FILL;
        chars[i + 1] = QUOTE_FILL;
        i += 1;
        continue;
      }
      if (ch === '$' && seg[i + 1] === '(') {
        (scope ??= new ShellScopeStack()).pushCmdSub(true);
        chars[i] = QUOTE_FILL;
        chars[i + 1] = QUOTE_FILL;
        inDouble = false;
        i += 1;
        continue;
      }
      if (ch === '$' && seg[i + 1] === '{') {
        (scope ??= new ShellScopeStack()).pushBrace(true, true);
        chars[i] = QUOTE_FILL;
        chars[i + 1] = QUOTE_FILL;
        inDouble = false;
        i += 1;
        continue;
      }
      if (ch === '`') {
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        chars[i] = QUOTE_FILL;
        inDouble = false;
        continue;
      }
      if (ch === '"') {
        chars[i] = scope !== null && scope.frames.length > 0 ? QUOTE_FILL : '"';
        inDouble = false;
      } else {
        chars[i] = QUOTE_FILL;
      }
      continue;
    }

    if (scope !== null && scope.frames.length > 0) {
      const contEnd = matchContinuationSpan(seg, i, escapeChar);
      if (contEnd > i) {
        for (let k = i; k < contEnd; k += 1) chars[k] = QUOTE_FILL;
        i = contEnd - 1;
        continue;
      }
      // NOTE: No `!inOuterDouble` guard here — `#` comments inside `"$(...\n)"` MUST be skipped!
      if (ch === '#' && scope.allowsShellComments()) {
        const prev = i === 0 ? '\n' : (seg[i - 1] ?? '');
        if (
          prev === '\n' ||
          prev === ' ' ||
          prev === '\t' ||
          prev === ';' ||
          prev === '&' ||
          prev === '|' ||
          prev === '(' ||
          prev === ')'
        ) {
          while (i < seg.length && seg[i] !== '\n') {
            chars[i] = QUOTE_FILL;
            i += 1;
          }
          if (i < seg.length && seg[i] === '\n') {
            chars[i] = QUOTE_FILL;
            scope.onNewline();
          }
          continue;
        }
      }
      const wasOuterBrace = scope.isOuterBrace();
      const start = i;
      const nextI = scope.step(seg, i, seg.length);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      const end = Math.min(nextI, seg.length - 1);
      for (let k = start; k <= end; k += 1) {
        chars[k] = QUOTE_FILL;
      }
      if (
        wasOuterBrace &&
        scope.frames.length === 0 &&
        !inDouble &&
        !inAnsiC &&
        end < seg.length &&
        seg[end] === '}'
      ) {
        chars[end] = '}';
      }
      i = nextI;
      continue;
    }

    // Top-level Dockerfile line continuation (including embedded blank/# comment lines) -> SPACES
    const contEnd = matchContinuationSpan(seg, i, escapeChar);
    if (contEnd > i) {
      for (let k = i; k < contEnd; k += 1) chars[k] = ' ';
      i = contEnd - 1;
      continue;
    }

    if (ch === '\\' && i + 1 < seg.length) {
      chars[i] = ch;
      chars[i + 1] = seg[i + 1] ?? '';
      i += 1;
      continue;
    }

    if (ch === '$' && seg[i + 1] === "'") {
      inAnsiC = true;
      chars[i] = '$';
      chars[i + 1] = "'";
      i += 1;
      continue;
    }

    if (ch === '$' && seg[i + 1] === '{') {
      (scope ??= new ShellScopeStack()).pushBrace(false, false);
      chars[i] = '$';
      chars[i + 1] = '{';
      i += 1;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      chars[i] = "'";
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      chars[i] = '"';
      continue;
    }

    if (ch === '#') {
      const prev = i === 0 ? '\n' : (seg[i - 1] ?? '');
      if (
        prev === '\n' ||
        prev === ' ' ||
        prev === '\t' ||
        prev === ';' ||
        prev === '&' ||
        prev === '|' ||
        prev === '(' ||
        prev === ')'
      ) {
        while (i < seg.length && seg[i] !== '\n') {
          chars[i] = ' ';
          i += 1;
        }
        if (i < seg.length && seg[i] === '\n') {
          chars[i] = '\n';
        }
        continue;
      }
    }

    chars[i] = ch;
  }

  return chars.join('');
}

interface OffsetToken {
  text: string;
  start: number;
  end: number;
}

function extractOffsetTokens(codeView: string): OffsetToken[] {
  const tokens: OffsetToken[] = [];
  const re = /\S+/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(codeView)) !== null) {
    tokens.push({
      text: m[0],
      start: m.index,
      end: m.index + m[0].length,
    });
  }
  return tokens;
}

function stripGroupingChars(token: string): string {
  let s = token;
  while (s.startsWith('(') || s.startsWith('{')) s = s.slice(1);
  while (s.endsWith(')') || s.endsWith('}')) s = s.slice(0, -1);
  return s;
}

/**
 * Computes exact `[start, end)` offsets of `tok` after trimming leading `(`/`{` and trailing `)`/`}`
 * subshell/group delimiters so replacements and flag insertions stay strictly inside grouping delimiters.
 */
function trimTokenGroupingBounds(tok: OffsetToken): { start: number; end: number; inner: string } {
  let start = tok.start;
  let end = tok.end;
  let inner = tok.text;
  while (inner.startsWith('(') || inner.startsWith('{')) {
    inner = inner.slice(1);
    start += 1;
  }
  while (inner.endsWith(')') || inner.endsWith('}')) {
    inner = inner.slice(0, -1);
    end -= 1;
  }
  return { start, end, inner };
}

function baseCmd(token: string | undefined): string {
  if (!token) return '';
  const cleaned = stripGroupingChars(token);
  const slashIdx = cleaned.lastIndexOf('/');
  return (slashIdx >= 0 ? cleaned.slice(slashIdx + 1) : cleaned).toLowerCase();
}

function findRunShellBodyStartOffset(text: string, escapeChar: '\\' | '`'): number {
  let i = 0;
  const len = text.length;
  while (i < len && (text[i] === ' ' || text[i] === '\t')) i += 1;
  if (
    i + 3 <= len &&
    text.slice(i, i + 3).toUpperCase() === 'RUN' &&
    (i + 3 === len ||
      text[i + 3] === ' ' ||
      text[i + 3] === '\t' ||
      text[i + 3] === escapeChar)
  ) {
    i += 3;
  } else {
    return 0;
  }
  while (i < len) {
    const contEnd = matchContinuationSpan(text, i, escapeChar);
    if (contEnd > i) {
      i = contEnd;
      continue;
    }
    if (text[i] === ' ' || text[i] === '\t') {
      i += 1;
      continue;
    }
    if (text.startsWith('--', i)) {
      const afterDashes = text[i + 2];
      if (
        afterDashes === undefined ||
        afterDashes === ' ' ||
        afterDashes === '\t' ||
        afterDashes === '\n'
      ) {
        break;
      }
      let inS = false;
      let inD = false;
      while (i < len) {
        const ch = text[i] ?? '';
        if (inS) {
          if (ch === "'") inS = false;
        } else if (inD) {
          if (ch === '\\' && i + 1 < len) i += 1;
          else if (ch === '"') inD = false;
        } else {
          if (ch === ' ' || ch === '\t' || ch === '\n') break;
          if (ch === escapeChar && matchContinuationSpan(text, i, escapeChar) > i) break;
          if (ch === "'") inS = true;
          else if (ch === '"') inD = true;
        }
        i += 1;
      }
      continue;
    }
    break;
  }
  return i;
}

/**
 * Splits multi-line RUN text while preserving exact segment boundaries, Dockerfile
 * continuations (`\` or backtick) with embedded `#` comments, inline `#` comments,
 * top-level `case` pattern boundaries, and quoted string regions.
 */
function rewriteShellCommandSegments(
  text: string,
  escapeChar: '\\' | '`',
  transformSegment: (seg: string) => string,
): string {
  const parts: Array<{ text: string; isSep: boolean }> = [];
  let current = '';
  let inSingle = false;
  let inAnsiC = false;
  let inDouble = false;
  let scope: ShellScopeStack | null = null;

  const flush = (): void => {
    if (current.length > 0) {
      parts.push({ text: current, isSep: false });
      current = '';
    }
  };

  let startIdx = 0;
  if (text.includes('case')) {
    startIdx = findRunShellBodyStartOffset(text, escapeChar);
    if (startIdx > 0) {
      parts.push({ text: text.slice(0, startIdx), isSep: true });
    }
    scope = new ShellScopeStack();
    scope.pushTop();
  }

  for (let i = startIdx; i < text.length; i += 1) {
    const ch = text[i] ?? '';
    const next = text[i + 1] ?? '';

    if (inAnsiC) {
      const contEnd = matchContinuationSpan(text, i, escapeChar);
      if (contEnd > i) {
        current += text.slice(i, contEnd);
        i = contEnd - 1;
        continue;
      }
      current += ch;
      if (ch === '\\' && i + 1 < text.length) {
        current += next;
        i += 1;
      } else if (ch === "'") {
        inAnsiC = false;
      }
      continue;
    }
    if (inSingle) {
      const contEnd = matchContinuationSpan(text, i, escapeChar);
      if (contEnd > i) {
        current += text.slice(i, contEnd);
        i = contEnd - 1;
        continue;
      }
      current += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      const contEnd = matchContinuationSpan(text, i, escapeChar);
      if (contEnd > i) {
        current += text.slice(i, contEnd);
        i = contEnd - 1;
        continue;
      }
      if (ch === '\\' && i + 1 < text.length) {
        current += ch + next;
        i += 1;
      } else if (ch === '$' && next === '(') {
        (scope ??= new ShellScopeStack()).pushCmdSub(true);
        current += '$(';
        inDouble = false;
        i += 1;
      } else if (ch === '$' && next === '{') {
        (scope ??= new ShellScopeStack()).pushBrace(true, true);
        current += '${';
        inDouble = false;
        i += 1;
      } else if (ch === '`') {
        (scope ??= new ShellScopeStack()).pushBacktick(true);
        current += '`';
        inDouble = false;
      } else {
        current += ch;
        if (ch === '"') {
          inDouble = false;
        }
      }
      continue;
    }
    if (scope !== null && scope.frames.length > 0) {
      const contEnd = matchContinuationSpan(text, i, escapeChar);
      if (contEnd > i) {
        current += text.slice(i, contEnd);
        i = contEnd - 1;
        continue;
      }
      if (ch === '#' && scope.allowsShellComments()) {
        const prev = i === 0 ? '\n' : (text[i - 1] ?? '');
        if (
          prev === '\n' ||
          prev === ' ' ||
          prev === '\t' ||
          prev === ';' ||
          prev === '&' ||
          prev === '|' ||
          prev === '(' ||
          prev === ')'
        ) {
          const nlIdx = text.indexOf('\n', i);
          if (nlIdx < 0) {
            current += text.slice(i);
            i = text.length;
          } else {
            current += text.slice(i, nlIdx);
            i = nlIdx - 1;
          }
          continue;
        }
      }
      if (scope.opaqueDepth === 0) {
        if (scope.isCasePatternTop() && ch === ')') {
          current += ')';
          parts.push({ text: current, isSep: true });
          current = '';
          i = scope.step(text, i, text.length);
          inDouble = scope.nextInDouble;
          inAnsiC = scope.nextInAnsiC;
          continue;
        }
        if (scope.isSplitCommandLevel()) {
          if (
            (ch === '&' && next === '&') ||
            (ch === '|' && (next === '|' || next === '&'))
          ) {
            flush();
            const start = i;
            i = scope.step(text, i, text.length);
            inDouble = scope.nextInDouble;
            inAnsiC = scope.nextInAnsiC;
            parts.push({ text: text.slice(start, Math.min(i + 1, text.length)), isSep: true });
            continue;
          }
          if (ch === ';' || ch === '\n' || ch === '|') {
            flush();
            const start = i;
            i = scope.step(text, i, text.length);
            inDouble = scope.nextInDouble;
            inAnsiC = scope.nextInAnsiC;
            parts.push({ text: text.slice(start, Math.min(i + 1, text.length)), isSep: true });
            continue;
          }
        }
      }
      const start = i;
      const nextI = scope.step(text, i, text.length);
      inDouble = scope.nextInDouble;
      inAnsiC = scope.nextInAnsiC;
      current += text.slice(start, Math.min(nextI + 1, text.length));
      i = nextI;
      continue;
    }

    // Preserve Dockerfile line continuations (including embedded blank/# comment lines) in same segment
    const contEnd = matchContinuationSpan(text, i, escapeChar);
    if (contEnd > i) {
      current += text.slice(i, contEnd);
      i = contEnd - 1;
      continue;
    }

    if (ch === '\\' && i + 1 < text.length) {
      current += ch + next;
      i += 1;
      continue;
    }
    if (ch === '$' && next === "'") {
      inAnsiC = true;
      current += "$'";
      i += 1;
      continue;
    }
    if (ch === '$' && next === '{') {
      (scope ??= new ShellScopeStack()).pushBrace(false, false);
      current += '${';
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      current += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
      continue;
    }

    // Keep `#` comments intact until `\n` so operators inside comments never split segments
    if (ch === '#') {
      const prev = i === 0 ? '\n' : (text[i - 1] ?? '');
      if (
        prev === '\n' ||
        prev === ' ' ||
        prev === '\t' ||
        prev === ';' ||
        prev === '&' ||
        prev === '|' ||
        prev === '(' ||
        prev === ')'
      ) {
        const nlIdx = text.indexOf('\n', i);
        if (nlIdx < 0) {
          current += text.slice(i);
          i = text.length;
        } else {
          current += text.slice(i, nlIdx);
          i = nlIdx - 1;
        }
        continue;
      }
    }

    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      flush();
      parts.push({ text: ch + next, isSep: true });
      i += 1;
      continue;
    }
    if (ch === ';' || ch === '\n' || ch === '|') {
      flush();
      parts.push({ text: ch, isSep: true });
      continue;
    }
    current += ch;
  }
  flush();

  return parts
    .map((p) => (p.isSep ? p.text : transformSegment(p.text)))
    .join('');
}

interface LineEdit {
  startIdx: number; // 0-indexed inclusive
  endIdx: number;   // 0-indexed inclusive (if endIdx < startIdx, pure insertion before startIdx)
  replacementLines: string[];
}

/**
 * Deterministic Dockerfile surgical instruction rewriter synchronized 1:1 with PG-04 fixable rules:
 * - `PG-DF-001` (non-root `USER 10001:10001` in final stage)
 * - `PG-DF-006` (local non-archive `ADD` -> `COPY`)
 * - `PG-DF-007` (`apt-get install` -> `--no-install-recommends`)
 * - `PG-DF-008` (`apt-get install` -> `&& rm -rf /var/lib/apt/lists/*`)
 * - `PG-DF-010` (`apk add` -> `--no-cache`)
 * - `PG-DF-011` (`pip install` -> `--no-cache-dir`)
 * - `PG-DF-023` (project `npm install` / `npm i` -> `npm ci`)
 */
export function autofixDockerfile(original: string): ArtifactAutofixOutcome {
  const hasBom = original.startsWith('\uFEFF');
  const hasCrlf = original.includes('\r\n');
  const eol = hasCrlf ? '\r\n' : '\n';
  const cleaned = hasBom ? original.slice(1) : original;
  const hasTrailingNewline = cleaned.endsWith('\n') || cleaned.endsWith('\r');

  const parsed = parseDockerfile(cleaned);
  if (parsed.errors.length > 0 || parsed.stages.length === 0) {
    return {
      fixed: original,
      changed: false,
      appliedFixes: [],
      parseErrors: parsed.errors,
    };
  }

  // Split physical lines (strip final empty element caused by trailing newline)
  const rawSplit = cleaned.split(/\r\n|\n|\r/);
  const physLines = hasTrailingNewline ? rawSplit.slice(0, -1) : rawSplit;

  const edits: LineEdit[] = [];
  const appliedFixes: AppliedFix[] = [];

  for (const stage of parsed.stages) {
    let currentPipNoCache =
      stage.parentStageIndex !== undefined
        ? (parsed.stages[stage.parentStageIndex]?.effectivePipNoCacheEnv ?? false)
        : false;

    for (const instr of stage.instructions) {
      if (instr.keyword === 'ENV') {
        for (const kv of parseEnvOrArgAssignments(instr)) {
          if (kv.key === 'PIP_NO_CACHE_DIR' && kv.value !== undefined) {
            const v = kv.value.trim().toLowerCase();
            currentPipNoCache = v === '1' || v === 'true' || v === 'yes' || v === 'on';
          }
        }
        continue;
      }

      // PG-DF-006: Local non-archive ADD -> COPY
      if (instr.keyword === 'ADD') {
        const addInfo = classifyAddInstruction(instr);
        if (addInfo.isLocalNonArchive && !addInfo.hasAddOnlyFlags) {
          const lineIdx = instr.location.line - 1;
          const oldLine = physLines[lineIdx];
          if (oldLine !== undefined) {
            const newLine = oldLine.replace(/^([ \t]*)ADD(?=[ \t])/i, '$1COPY');
            if (newLine !== oldLine) {
              edits.push({
                startIdx: lineIdx,
                endIdx: lineIdx,
                replacementLines: [newLine],
              });
              appliedFixes.push({
                ruleId: 'PG-DF-006',
                description: `Replaced local non-archive \`ADD\` with \`COPY\` on line ${instr.location.line}.`,
                target: `stage:${stage.index}:line:${instr.location.line}`,
              });
            }
          }
        }
        continue;
      }

      // RUN instruction fixes (shell + heredoc only; exact 1:1 with canAutofixRun = instr.form !== 'exec')
      if (instr.keyword === 'RUN' && instr.form !== 'exec') {
        const startIdx = instr.location.line - 1;
        const endIdx = instr.location.endLine - 1;
        const sliceLines = physLines.slice(startIdx, endIdx + 1);
        let blockText = sliceLines.join('\n');

        const { shellBody } = extractRunShellBody(instr);
        const cleanBody = stripShellComments(shellBody);
        const unquotedBody = stripShellQuotes(cleanBody);
        const segments = splitShellSegments(cleanBody);
        const unquotedSegments = splitShellSegments(unquotedBody);
        let runChanged = false;

        // Track which edits apply to this RUN (1:1 synchronized with rules/dockerfile.ts!)
        const aptIndices: number[] = [];
        for (let idx = 0; idx < unquotedSegments.length; idx += 1) {
          if (isAptInstallSegment(unquotedSegments[idx] ?? '')) {
            aptIndices.push(idx);
          }
        }
        const needsAptNoRecommends =
          aptIndices.length > 0 &&
          aptIndices.some((idx) => {
            const rawSeg = segments[idx] ?? '';
            const unqSeg = unquotedSegments[idx] ?? '';
            return !APT_NO_RECOMMENDS_RE.test(unqSeg) && !APT_NO_RECOMMENDS_RE.test(rawSeg);
          });
        const needsAptCleanup =
          aptIndices.length > 0 &&
          !hasRmCacheCleanup(segments, '/var/lib/apt/lists') &&
          !hasBuildKitCacheMount(instr, '/var/lib/apt/lists');

        const apkSegments = unquotedSegments.filter((seg) => isApkAddSegment(seg));
        const needsApkNoCache =
          apkSegments.length > 0 &&
          !hasRmCacheCleanup(segments, '/var/cache/apk') &&
          !hasBuildKitCacheMount(instr, '/var/cache/apk') &&
          apkSegments.some((seg) => !/--no-cache\b/i.test(seg));

        const pipSegments = unquotedSegments.filter((seg) => isPipInstallSegment(seg));
        const needsPipNoCache =
          pipSegments.length > 0 &&
          !currentPipNoCache &&
          !PIP_INLINE_NOCACHE_RE.test(cleanBody) &&
          !hasBuildKitCacheMount(instr, 'pip') &&
          pipSegments.some((seg) => !/--no-cache-dir\b/i.test(seg));

        const needsNpmCi = unquotedSegments.some((seg) => isProjectNpmInstallSegment(seg));

        if (needsAptNoRecommends || needsApkNoCache || needsPipNoCache || needsNpmCi) {
          let appliedAptRec = false;
          let appliedApk = false;
          let appliedPip = false;
          let appliedNpm = false;

          const rewritten = rewriteShellCommandSegments(blockText, parsed.escapeChar, (seg) => {
            const codeView = buildSameLengthCodeView(seg, parsed.escapeChar);
            const tokens = extractOffsetTokens(codeView);
            if (tokens.length === 0) return seg;

            // Skip optional leading `RUN` + `--flag=...` tokens
            let idx = 0;
            if ((tokens[0]?.text ?? '').toUpperCase() === 'RUN') {
              idx = 1;
              while (idx < tokens.length) {
                const t = tokens[idx]?.text ?? '';
                if (!t.startsWith('--') || t === '--') break;
                idx += 1;
              }
            }

            // Skip leading env assignments & shell wrapper keywords (synchronized 1:1 with rules/dockerfile.ts)
            const rawTokenTexts = tokens.map((t) => t.text);
            idx = skipShellPrefixes(rawTokenTexts, idx).nextIdx;

            if (idx >= tokens.length) return seg;
            const cmd = baseCmd(tokens[idx]?.text);
            const logicalCmd = tokens
              .slice(idx)
              .map((t) => stripGroupingChars(t.text))
              .filter((t) => t.length > 0)
              .join(' ');

            // PG-DF-007: apt-get / apt install -> insert `--no-install-recommends` after actual `install` subcommand
            if (
              needsAptNoRecommends &&
              (cmd === 'apt-get' || cmd === 'apt') &&
              isAptInstallSegment(logicalCmd)
            ) {
              const segNoComments = stripShellComments(seg);
              const alreadyHasNoRec =
                APT_NO_RECOMMENDS_RE.test(codeView) || APT_NO_RECOMMENDS_RE.test(segNoComments);
              if (!alreadyHasNoRec) {
                const cleanedTokens = tokens.map((t) => stripGroupingChars(t.text));
                const subIdx = findPackageManagerSubcommandIndex(cleanedTokens, idx, 'apt');
                const subTok = subIdx >= 0 ? tokens[subIdx] : undefined;
                if (subTok) {
                  const bounds = trimTokenGroupingBounds(subTok);
                  if (bounds.inner.toLowerCase() === 'install') {
                    appliedAptRec = true;
                    return `${seg.slice(0, bounds.end)} --no-install-recommends${seg.slice(bounds.end)}`;
                  }
                }
              }
            }

            // PG-DF-010: apk add -> insert `--no-cache` after actual `add` subcommand
            if (
              needsApkNoCache &&
              cmd === 'apk' &&
              isApkAddSegment(logicalCmd) &&
              !/--no-cache\b/i.test(codeView)
            ) {
              const cleanedTokens = tokens.map((t) => stripGroupingChars(t.text));
              const subIdx = findPackageManagerSubcommandIndex(cleanedTokens, idx, 'apk');
              const subTok = subIdx >= 0 ? tokens[subIdx] : undefined;
              if (subTok) {
                const bounds = trimTokenGroupingBounds(subTok);
                if (bounds.inner.toLowerCase() === 'add') {
                  appliedApk = true;
                  return `${seg.slice(0, bounds.end)} --no-cache${seg.slice(bounds.end)}`;
                }
              }
            }

            // PG-DF-011: pip/pip3/python -m pip install -> insert `--no-cache-dir` after `install`
            if (needsPipNoCache && !/--no-cache-dir\b/i.test(codeView)) {
              if (/^pip(?:3(?:\.\d+)?)?$/.test(cmd)) {
                for (let k = idx + 1; k < tokens.length; k += 1) {
                  const tok = tokens[k];
                  if (!tok) continue;
                  const bounds = trimTokenGroupingBounds(tok);
                  if (bounds.inner.startsWith('-')) continue;
                  if (bounds.inner.toLowerCase() === 'install') {
                    appliedPip = true;
                    return `${seg.slice(0, bounds.end)} --no-cache-dir${seg.slice(bounds.end)}`;
                  }
                  break;
                }
              } else if (/^python(?:3(?:\.\d+)?)?$/.test(cmd)) {
                for (let k = idx + 1; k < tokens.length - 1; k += 1) {
                  if (
                    tokens[k]?.text === '-m' &&
                    stripGroupingChars(tokens[k + 1]?.text ?? '').toLowerCase() === 'pip'
                  ) {
                    for (let j = k + 2; j < tokens.length; j += 1) {
                      const tok = tokens[j];
                      if (!tok) continue;
                      const bounds = trimTokenGroupingBounds(tok);
                      if (bounds.inner.startsWith('-')) continue;
                      if (bounds.inner.toLowerCase() === 'install') {
                        appliedPip = true;
                        return `${seg.slice(0, bounds.end)} --no-cache-dir${seg.slice(bounds.end)}`;
                      }
                      break;
                    }
                    break;
                  }
                }
              }
            }

            // PG-DF-023: project `npm install` / `npm i` (case-insensitive & continuation-aware) -> `npm ci`
            if (needsNpmCi && cmd === 'npm') {
              if (isProjectNpmInstallSegment(logicalCmd)) {
                const subTok = tokens[idx + 1];
                if (subTok) {
                  const bounds = trimTokenGroupingBounds(subTok);
                  const subLower = bounds.inner.toLowerCase();
                  if (subLower === 'install' || subLower === 'i') {
                    appliedNpm = true;
                    return `${seg.slice(0, bounds.start)}ci${seg.slice(bounds.end)}`;
                  }
                }
              }
            }

            return seg;
          });

          if (rewritten !== blockText) {
            blockText = rewritten;
            runChanged = true;
          }

          if (appliedAptRec) {
            appliedFixes.push({
              ruleId: 'PG-DF-007',
              description: `Added \`--no-install-recommends\` to \`apt-get install\` on line ${instr.location.line}.`,
              target: `stage:${stage.index}:line:${instr.location.line}`,
            });
          }
          if (appliedApk) {
            appliedFixes.push({
              ruleId: 'PG-DF-010',
              description: `Added \`--no-cache\` to \`apk add\` on line ${instr.location.line}.`,
              target: `stage:${stage.index}:line:${instr.location.line}`,
            });
          }
          if (appliedPip) {
            appliedFixes.push({
              ruleId: 'PG-DF-011',
              description: `Added \`--no-cache-dir\` to \`pip install\` on line ${instr.location.line}.`,
              target: `stage:${stage.index}:line:${instr.location.line}`,
            });
          }
          if (appliedNpm) {
            appliedFixes.push({
              ruleId: 'PG-DF-023',
              description: `Replaced \`npm install\` with deterministic \`npm ci\` on line ${instr.location.line}.`,
              target: `stage:${stage.index}:line:${instr.location.line}`,
            });
          }
        }

        // PG-DF-008: Append /var/lib/apt/lists/* cleanup safely (heredoc-aware, comment-aware & semicolon-safe)
        if (needsAptCleanup) {
          const updatedLines = blockText.split('\n');
          if (instr.form === 'heredoc' && instr.heredocs.length > 0) {
            const lastHeredoc = instr.heredocs[instr.heredocs.length - 1];
            const closingOffset = lastHeredoc
              ? lastHeredoc.closingLine - instr.location.line
              : updatedLines.length - 1;
            const insertAt = Math.max(1, Math.min(closingOffset, updatedLines.length - 1));
            const prefix = lastHeredoc?.stripTabs ? '\t' : '';
            updatedLines.splice(insertAt, 0, `${prefix}rm -rf /var/lib/apt/lists/*`);
          } else {
            const lastIdx = updatedLines.length - 1;
            const lastLine = updatedLines[lastIdx] ?? '';
            const commentIdx = findInlineShellCommentIndex(lastLine);
            if (commentIdx >= 0) {
              const beforeComment = stripTrailingUnescapedSemicolons(lastLine.slice(0, commentIdx));
              const commentPart = lastLine.slice(commentIdx);
              const appendClause = hasTrailingUnescapedBackgroundAmpersand(beforeComment)
                ? ' wait && rm -rf /var/lib/apt/lists/* '
                : ' && rm -rf /var/lib/apt/lists/* ';
              updatedLines[lastIdx] = `${beforeComment}${appendClause}${commentPart}`;
            } else {
              const cleanedLast = stripTrailingUnescapedSemicolons(lastLine);
              const appendClause = hasTrailingUnescapedBackgroundAmpersand(cleanedLast)
                ? ' wait && rm -rf /var/lib/apt/lists/*'
                : ' && rm -rf /var/lib/apt/lists/*';
              updatedLines[lastIdx] = `${cleanedLast}${appendClause}`;
            }
          }
          blockText = updatedLines.join('\n');
          runChanged = true;
          appliedFixes.push({
            ruleId: 'PG-DF-008',
            description: `Added \`rm -rf /var/lib/apt/lists/*\` cleanup to \`RUN\` on line ${instr.location.line}.`,
            target: `stage:${stage.index}:line:${instr.location.line}`,
          });
        }

        if (runChanged) {
          edits.push({
            startIdx,
            endIdx,
            replacementLines: blockText.split('\n'),
          });
        }
      }
    }
  }

  // PG-DF-001: Ensure non-root USER in final stage (NEVER touch builder stages or scratch)
  const finalStage = parsed.stages[parsed.stages.length - 1];
  if (
    finalStage &&
    !finalStage.effectiveIsScratch &&
    (finalStage.effectiveUser === undefined || isRootUserSpec(finalStage.effectiveUser.value))
  ) {
    const userState = finalStage.effectiveUser;
    let replacedInPlace = false;

    if (userState?.instruction && !userState.inherited) {
      const userLine = userState.instruction.location.line;
      const hasRunAfterUser = finalStage.instructions.some(
        (inst) => inst.keyword === 'RUN' && inst.location.line > userLine,
      );
      if (!hasRunAfterUser) {
        const startIdx = userState.instruction.location.line - 1;
        const endIdx = userState.instruction.location.endLine - 1;
        edits.push({
          startIdx,
          endIdx,
          replacementLines: ['USER 10001:10001'],
        });
        replacedInPlace = true;
      }
    }

    if (!replacedInPlace) {
      // Find earliest trailing CMD or ENTRYPOINT (after the last build instruction)
      let insertBeforeIdx = finalStage.endLine; // 0-indexed index right after last line of final stage
      for (let k = finalStage.instructions.length - 1; k >= 0; k -= 1) {
        const inst = finalStage.instructions[k];
        if (!inst) continue;
        if (inst.keyword === 'CMD' || inst.keyword === 'ENTRYPOINT') {
          insertBeforeIdx = inst.location.line - 1;
          continue;
        }
        if (
          inst.keyword === 'EXPOSE' ||
          inst.keyword === 'HEALTHCHECK' ||
          inst.keyword === 'STOPSIGNAL' ||
          inst.keyword === 'LABEL'
        ) {
          continue;
        }
        break;
      }

      edits.push({
        startIdx: insertBeforeIdx,
        endIdx: insertBeforeIdx - 1, // pure insertion before insertBeforeIdx
        replacementLines: ['USER 10001:10001'],
      });
    }

    appliedFixes.push({
      ruleId: 'PG-DF-001',
      description: 'Added non-root `USER 10001:10001` to final stage.',
      target: `stage:${finalStage.index}`,
    });
  }

  if (appliedFixes.length === 0 || edits.length === 0) {
    return { fixed: original, changed: false, appliedFixes: [], parseErrors: [] };
  }

  // Apply disjoint line edits in reverse index order
  edits.sort((a, b) => {
    if (b.startIdx !== a.startIdx) return b.startIdx - a.startIdx;
    return b.endIdx - a.endIdx;
  });

  const nextLines = [...physLines];
  for (const edit of edits) {
    const deleteCount = Math.max(0, edit.endIdx - edit.startIdx + 1);
    nextLines.splice(edit.startIdx, deleteCount, ...edit.replacementLines);
  }

  let fixed = nextLines.join(eol) + (hasTrailingNewline ? eol : '');
  if (hasBom) {
    fixed = `\uFEFF${fixed}`;
  }

  return {
    fixed,
    changed: fixed !== original,
    appliedFixes,
    parseErrors: [],
  };
}
