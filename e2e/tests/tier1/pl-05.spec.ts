import { spawn } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { copyFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { expect, test } from '../../helpers/zero-egress';
import {
  CLI_BINS,
  REPO_ROOT,
  parseCliFindingsJson,
  runCli,
  runPipeguard,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  PG_GHA_VULNERABLE_RCE_COST,
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

interface StandaloneRunResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

interface YamlTopEntry {
  readonly key: string;
  readonly line: number;
  readonly inlineValue: string;
  readonly body: string;
}

interface ParsedYamlDoc {
  readonly raw: string;
  readonly topKeys: Map<string, YamlTopEntry>;
}

function runNodeFile(
  scriptPath: string,
  args: readonly string[],
  opts: { cwd: string; timeoutMs?: number },
): Promise<StandaloneRunResult> {
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const childEnv: Record<string, string | undefined> = {
    ...process.env,
    NO_COLOR: '1',
  };
  delete childEnv.ZEROEGRESS_LICENSE_KEY;

  return new Promise<StandaloneRunResult>((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: opts.cwd,
      env: childEnv as NodeJS.ProcessEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let timedOut = false;
    let killTimer: ReturnType<typeof setTimeout> | undefined;

    child.stdout.on('data', (chunk: Buffer | string) => {
      stdoutChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    child.stderr.on('data', (chunk: Buffer | string) => {
      stderrChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      killTimer = setTimeout(() => {
        child.kill('SIGKILL');
      }, 2_000);
      killTimer.unref();
    }, timeoutMs);

    child.once('error', (err) => {
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      reject(err);
    });

    child.once('close', (exitCode) => {
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve({
        exitCode,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        timedOut,
      });
    });
  });
}

type YamlValueState =
  | 'expect-nested-or-scalar'
  | 'plain-scalar'
  | 'closed-scalar'
  | 'has-child';

interface YamlBlockScope {
  readonly kind: 'mapping' | 'sequence';
  readonly indent: number;
  readonly keys: Set<string>;
  lastValueState: YamlValueState;
}

interface YamlFlowFrame {
  readonly kind: '[' | '{';
  readonly openLine: number;
  state: 'start' | 'after-comma' | 'in-item' | 'after-colon' | 'in-value';
  inPlainScalar: boolean;
  plainTrailingSpace: boolean;
  tokenClosed: boolean;
  wasQuotedKey: boolean;
  currentKey: string;
  readonly keys: Set<string>;
}

function stripYamlInlineComment(val: string): string {
  const trimmedStart = val.trimStart();
  if (trimmedStart.length === 0) return '';
  const first = trimmedStart[0];

  if (first === "'") {
    for (let i = 1; i < trimmedStart.length; i += 1) {
      if (trimmedStart[i] === "'") {
        if (trimmedStart[i + 1] === "'") {
          i += 1;
        } else {
          return trimmedStart.slice(0, i + 1).trim();
        }
      }
    }
    return trimmedStart.trim();
  }

  if (first === '"') {
    for (let i = 1; i < trimmedStart.length; i += 1) {
      const ch = trimmedStart[i];
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        return trimmedStart.slice(0, i + 1).trim();
      }
    }
    return trimmedStart.trim();
  }

  if (first === '[' || first === '{') {
    let quote: "'" | '"' | null = null;
    for (let i = 0; i < trimmedStart.length; i += 1) {
      const ch = trimmedStart[i];
      if (quote === "'") {
        if (ch === "'") {
          if (trimmedStart[i + 1] === "'") {
            i += 1;
          } else {
            quote = null;
          }
        }
      } else if (quote === '"') {
        if (ch === '\\') {
          i += 1;
        } else if (ch === '"') {
          quote = null;
        }
      } else if (ch === "'" || ch === '"') {
        const prev = i > 0 ? (trimmedStart[i - 1] ?? '') : '';
        if (i === 0 || /[\s,:\[{]/.test(prev)) {
          quote = ch;
        }
      } else if (
        ch === '#' &&
        (i === 0 || trimmedStart[i - 1] === ' ' || trimmedStart[i - 1] === '\t')
      ) {
        return trimmedStart.slice(0, i).trim();
      }
    }
    return trimmedStart.trim();
  }

  for (let i = 0; i < trimmedStart.length; i += 1) {
    if (
      trimmedStart[i] === '#' &&
      (i === 0 || trimmedStart[i - 1] === ' ' || trimmedStart[i - 1] === '\t')
    ) {
      return trimmedStart.slice(0, i).trim();
    }
  }
  return trimmedStart.trim();
}

function parseYamlMappingEntry(
  text: string,
): { key: string; rawVal: string } | null {
  if (text.length === 0) return null;
  const first = text[0];

  if (first === '"') {
    let key = '';
    let i = 1;
    let closed = false;
    while (i < text.length) {
      const ch = text[i];
      if (ch === '\\') {
        if (i + 1 >= text.length) return null;
        key += text[i + 1] ?? '';
        i += 2;
        continue;
      }
      if (ch === '"') {
        closed = true;
        i += 1;
        break;
      }
      key += ch ?? '';
      i += 1;
    }
    if (!closed) return null;
    while (i < text.length && (text[i] === ' ' || text[i] === '\t')) i += 1;
    if (text[i] !== ':') return null;
    return { key, rawVal: text.slice(i + 1).trim() };
  }

  if (first === "'") {
    let key = '';
    let i = 1;
    let closed = false;
    while (i < text.length) {
      const ch = text[i];
      if (ch === "'") {
        if (text[i + 1] === "'") {
          key += "'";
          i += 2;
          continue;
        }
        closed = true;
        i += 1;
        break;
      }
      key += ch ?? '';
      i += 1;
    }
    if (!closed) return null;
    while (i < text.length && (text[i] === ' ' || text[i] === '\t')) i += 1;
    if (text[i] !== ':') return null;
    return { key, rawVal: text.slice(i + 1).trim() };
  }

  if (
    first === '[' ||
    first === '{' ||
    first === ']' ||
    first === '}' ||
    first === ',' ||
    first === '|' ||
    first === '>' ||
    first === '#' ||
    first === '%' ||
    first === '@' ||
    first === '`' ||
    first === '&' ||
    first === '*' ||
    first === '!'
  ) {
    return null;
  }
  if (
    (first === '-' || first === '?' || first === ':') &&
    (text.length === 1 || text[1] === ' ' || text[1] === '\t')
  ) {
    return null;
  }

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '#' && i > 0 && (text[i - 1] === ' ' || text[i - 1] === '\t')) {
      return null;
    }
    if (
      ch === ':' &&
      (i + 1 === text.length || text[i + 1] === ' ' || text[i + 1] === '\t')
    ) {
      const key = text.slice(0, i).trim();
      if (key.length === 0) return null;
      return { key, rawVal: text.slice(i + 1).trim() };
    }
  }
  return null;
}

/**
 * Pure zero-dependency YAML 1.2 structural validator for GitHub Actions workflows,
 * action.yml, FUNDING.yml, and GitHub Issue Forms.
 */
function parseAndValidateYamlDocument(
  rawInput: string,
  label: string,
): ParsedYamlDoc {
  const normalized = rawInput.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  if (normalized.trim().length === 0) {
    throw new Error(`${label}: YAML document is empty.`);
  }

  const lines = normalized.split('\n');
  const topKeys = new Map<string, YamlTopEntry>();
  const blockStack: YamlBlockScope[] = [];
  const flowStack: YamlFlowFrame[] = [];

  let currentTopKey: string | null = null;
  let currentBodyLines: string[] = [];
  let seenDocStart = false;
  let seenDocEnd = false;

  let blockScalarParentIndent: number | null = null;
  let blockScalarContentIndent: number | null = null;

  let multilineQuote: "'" | '"' | null = null;
  let multilineQuoteOpenLine = 0;
  let multilineQuoteParentIndent = 0;

  let flowQuote: "'" | '"' | null = null;
  let flowQuoteOpenLine = 0;
  let flowQuotedBuf = '';
  let flowParentIndent = 0;

  const flushTop = (): void => {
    if (currentTopKey === null) return;
    const prev = topKeys.get(currentTopKey);
    if (prev) {
      topKeys.set(currentTopKey, {
        ...prev,
        body: currentBodyLines.join('\n'),
      });
    }
    currentTopKey = null;
    currentBodyLines = [];
  };

  const assertOnlyCommentOrWs = (
    tail: string,
    lineNo: number,
    context: string,
  ): void => {
    if (tail.length === 0) return;
    const firstNonWs = /\S/.exec(tail);
    if (!firstNonWs) return;
    if (firstNonWs[0] === '#' && firstNonWs.index > 0) return;
    throw new Error(
      `${label}:${lineNo}: Unexpected trailing content "${tail.trim().slice(0, 40)}" after ${context}.`,
    );
  };

  const scanQuotedLine = (
    text: string,
    startIdx: number,
    quote: "'" | '"',
    lineNo: number,
  ): boolean => {
    for (let i = startIdx; i < text.length; i += 1) {
      const ch = text[i];
      if (quote === "'") {
        if (ch === "'") {
          if (text[i + 1] === "'") {
            i += 1;
          } else {
            assertOnlyCommentOrWs(
              text.slice(i + 1),
              lineNo,
              'closing single quote',
            );
            return true;
          }
        }
      } else {
        if (ch === '\\') {
          if (i + 1 >= text.length) {
            return false;
          }
          i += 1;
        } else if (ch === '"') {
          assertOnlyCommentOrWs(
            text.slice(i + 1),
            lineNo,
            'closing double quote',
          );
          return true;
        }
      }
    }
    return false;
  };

  const isFlowBoundary = (ch: string | undefined): boolean =>
    ch === undefined ||
    ch === ' ' ||
    ch === '\t' ||
    ch === ',' ||
    ch === ']' ||
    ch === '}' ||
    ch === '[' ||
    ch === '{';

  const scanFlowLine = (text: string, lineNo: number): void => {
    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i] ?? '';

      if (flowQuote !== null) {
        if (flowQuote === "'") {
          if (ch === "'") {
            if (text[i + 1] === "'") {
              flowQuotedBuf += "'";
              i += 1;
            } else {
              flowQuote = null;
              const frame = flowStack[flowStack.length - 1];
              if (frame) {
                if (frame.state === 'start' || frame.state === 'after-comma') {
                  frame.state = 'in-item';
                  frame.tokenClosed = true;
                  frame.wasQuotedKey = true;
                  frame.currentKey = flowQuotedBuf;
                } else if (frame.state === 'after-colon') {
                  frame.state = 'in-value';
                  frame.tokenClosed = true;
                }
              }
            }
          } else {
            flowQuotedBuf += ch;
          }
        } else {
          if (ch === '\\') {
            if (i + 1 >= text.length) {
              return;
            }
            flowQuotedBuf += text[i + 1] ?? '';
            i += 1;
          } else if (ch === '"') {
            flowQuote = null;
            const frame = flowStack[flowStack.length - 1];
            if (frame) {
              if (frame.state === 'start' || frame.state === 'after-comma') {
                frame.state = 'in-item';
                frame.tokenClosed = true;
                frame.wasQuotedKey = true;
                frame.currentKey = flowQuotedBuf;
              } else if (frame.state === 'after-colon') {
                frame.state = 'in-value';
                frame.tokenClosed = true;
              }
            }
          } else {
            flowQuotedBuf += ch;
          }
        }
        continue;
      }

      if (ch === ' ' || ch === '\t') {
        const frame = flowStack[flowStack.length - 1];
        if (frame && frame.inPlainScalar) {
          frame.plainTrailingSpace = true;
        }
        continue;
      }

      if (
        ch === '#' &&
        (i === 0 || text[i - 1] === ' ' || text[i - 1] === '\t')
      ) {
        return;
      }

      if (flowStack.length === 0) {
        if (ch === '[' || ch === '{') {
          flowStack.push({
            kind: ch,
            openLine: lineNo,
            state: 'start',
            inPlainScalar: false,
            plainTrailingSpace: false,
            tokenClosed: false,
            wasQuotedKey: false,
            currentKey: '',
            keys: new Set<string>(),
          });
          continue;
        }
        throw new Error(
          `${label}:${lineNo}: Unexpected token "${ch}" outside YAML flow collection.`,
        );
      }

      const frame = flowStack[flowStack.length - 1];
      if (!frame) continue;

      if (ch === '[' || ch === '{') {
        if (frame.inPlainScalar || frame.tokenClosed) {
          throw new Error(
            `${label}:${lineNo}: Unexpected "${ch}" inside YAML flow collection (missing "," or ":").`,
          );
        }
        flowStack.push({
          kind: ch,
          openLine: lineNo,
          state: 'start',
          inPlainScalar: false,
          plainTrailingSpace: false,
          tokenClosed: false,
          wasQuotedKey: false,
          currentKey: '',
          keys: new Set<string>(),
        });
        continue;
      }

      if (ch === ']' || ch === '}') {
        const expected = ch === ']' ? '[' : '{';
        const closed = flowStack.pop();
        if (!closed || closed.kind !== expected) {
          throw new Error(
            `${label}:${lineNo}: Unmatched closing "${ch}" in YAML flow collection.`,
          );
        }
        if (closed.kind === '{' && closed.state === 'in-item') {
          const k = closed.currentKey;
          if (closed.keys.has(k)) {
            throw new Error(
              `${label}:${lineNo}: Duplicate YAML flow mapping key "${k}".`,
            );
          }
          closed.keys.add(k);
        }

        const parent = flowStack[flowStack.length - 1];
        if (parent) {
          if (parent.state === 'start' || parent.state === 'after-comma') {
            parent.state = 'in-item';
            parent.tokenClosed = true;
          } else if (parent.state === 'after-colon') {
            parent.state = 'in-value';
            parent.tokenClosed = true;
          }
        } else {
          assertOnlyCommentOrWs(
            text.slice(i + 1),
            lineNo,
            `YAML flow collection closing "${ch}"`,
          );
          return;
        }
        continue;
      }

      if (ch === ',') {
        if (frame.state === 'start' || frame.state === 'after-comma') {
          throw new Error(
            `${label}:${lineNo}: Empty element / unexpected "," in YAML flow collection.`,
          );
        }
        if (frame.kind === '{' && frame.state === 'in-item') {
          const k = frame.currentKey;
          if (frame.keys.has(k)) {
            throw new Error(
              `${label}:${lineNo}: Duplicate YAML flow mapping key "${k}".`,
            );
          }
          frame.keys.add(k);
        }
        frame.state = 'after-comma';
        frame.inPlainScalar = false;
        frame.plainTrailingSpace = false;
        frame.tokenClosed = false;
        frame.wasQuotedKey = false;
        frame.currentKey = '';
        continue;
      }

      if (ch === ':') {
        const nextCh = text[i + 1];
        const isColonIndicator =
          (frame.tokenClosed && frame.state === 'in-item') ||
          isFlowBoundary(nextCh);
        if (isColonIndicator) {
          if (frame.state === 'start' || frame.state === 'after-comma') {
            throw new Error(
              `${label}:${lineNo}: Missing key before ":" in YAML flow collection.`,
            );
          }
          if (frame.state === 'after-colon' || frame.state === 'in-value') {
            throw new Error(
              `${label}:${lineNo}: Unexpected ":" inside YAML flow value.`,
            );
          }
          if (frame.kind === '{') {
            const k = frame.currentKey;
            if (frame.keys.has(k)) {
              throw new Error(
                `${label}:${lineNo}: Duplicate YAML flow mapping key "${k}".`,
              );
            }
            frame.keys.add(k);
          }
          frame.state = 'after-colon';
          frame.inPlainScalar = false;
          frame.plainTrailingSpace = false;
          frame.tokenClosed = false;
          frame.wasQuotedKey = false;
          frame.currentKey = '';
          continue;
        }
      }

      if ((ch === "'" || ch === '"') && !frame.inPlainScalar) {
        if (frame.tokenClosed) {
          throw new Error(
            `${label}:${lineNo}: Missing "," or ":" before quoted string in YAML flow collection.`,
          );
        }
        flowQuote = ch;
        flowQuoteOpenLine = lineNo;
        flowQuotedBuf = '';
        continue;
      }

      if (frame.tokenClosed) {
        throw new Error(
          `${label}:${lineNo}: Unexpected token "${ch}" after closed element in YAML flow collection.`,
        );
      }

      if (!frame.inPlainScalar) {
        if (
          ch === '`' ||
          ch === '@' ||
          ch === '|' ||
          ch === '>' ||
          ch === '%' ||
          ((ch === '-' || ch === '?') && isFlowBoundary(text[i + 1]))
        ) {
          throw new Error(
            `${label}:${lineNo}: Forbidden indicator "${ch}" starting plain scalar in YAML flow collection.`,
          );
        }
        frame.inPlainScalar = true;
        frame.plainTrailingSpace = false;
        frame.currentKey = '';
        if (frame.state === 'start' || frame.state === 'after-comma') {
          frame.state = 'in-item';
        } else if (frame.state === 'after-colon') {
          frame.state = 'in-value';
        }
      }

      if (frame.state === 'in-item') {
        if (frame.plainTrailingSpace) {
          frame.currentKey += ' ';
          frame.plainTrailingSpace = false;
        }
        frame.currentKey += ch;
      } else {
        frame.plainTrailingSpace = false;
      }
    }
  };

  const BLOCK_SCALAR_HEADER_RE =
    /^[|>](?:([+-])([1-9])?|([1-9])([+-])?)?(?:\s+#.*)?$/;
  const ANCHOR_PREFIX_RE = /^&[^\s,\[\]{}#]+(?:\s+(.*))?$/;
  const TAG_PREFIX_RE = /^!(?:<[^>]+>|[^\s,\[\]{}#]*)(?:\s+(.*))?$/;
  const ALIAS_ONLY_RE = /^\*[^\s,\[\]{}#]+(?:\s+#.*)?$/;

  const validatePlainScalar = (
    rawText: string,
    lineNo: number,
    isContinuation: boolean,
  ): void => {
    const plain = stripYamlInlineComment(rawText);
    if (plain.length === 0) return;

    if (!isContinuation) {
      const first = plain[0];
      if (
        first === ',' ||
        first === ']' ||
        first === '}' ||
        first === '`' ||
        first === '@' ||
        first === '%' ||
        ((first === '-' || first === '?' || first === ':') &&
          (plain.length === 1 || plain[1] === ' ' || plain[1] === '\t'))
      ) {
        throw new Error(
          `${label}:${lineNo}: Invalid leading indicator "${first}" in YAML plain scalar.`,
        );
      }
    } else if (/^-(?:\s|$)/.test(plain)) {
      throw new Error(
        `${label}:${lineNo}: Unexpected sequence indicator "-" inside plain scalar continuation.`,
      );
    }

    if (/:(?:\s|$)/.test(plain)) {
      throw new Error(
        `${label}:${lineNo}: Unquoted ": " (or trailing ":") inside YAML plain scalar "${plain.slice(0, 60)}".`,
      );
    }
  };

  const validateValue = (
    rawInputVal: string,
    parentIndent: number,
    lineNo: number,
  ): YamlValueState => {
    let val = rawInputVal.trim();

    for (let guard = 0; guard < 4 && val.length > 0; guard += 1) {
      if (val[0] === '&') {
        const am = ANCHOR_PREFIX_RE.exec(val);
        if (!am) {
          throw new Error(
            `${label}:${lineNo}: Malformed YAML anchor "${val.slice(0, 40)}".`,
          );
        }
        val = (am[1] ?? '').trim();
        continue;
      }
      if (val[0] === '!') {
        const tm = TAG_PREFIX_RE.exec(val);
        if (!tm) {
          throw new Error(
            `${label}:${lineNo}: Malformed YAML tag "${val.slice(0, 40)}".`,
          );
        }
        val = (tm[1] ?? '').trim();
        continue;
      }
      break;
    }

    if (val.length === 0 || val.startsWith('#')) {
      return 'expect-nested-or-scalar';
    }

    const first = val[0];

    if (first === '*') {
      if (!ALIAS_ONLY_RE.test(val)) {
        throw new Error(
          `${label}:${lineNo}: Invalid YAML alias or unquoted leading "*": "${val.slice(0, 40)}".`,
        );
      }
      return 'closed-scalar';
    }

    if (first === '|' || first === '>') {
      const bm = BLOCK_SCALAR_HEADER_RE.exec(val);
      if (!bm) {
        throw new Error(
          `${label}:${lineNo}: Invalid YAML block scalar header "${val.slice(0, 40)}".`,
        );
      }
      const explicitStr = bm[2] ?? bm[3];
      blockScalarParentIndent = parentIndent;
      blockScalarContentIndent =
        explicitStr !== undefined
          ? parentIndent + Number.parseInt(explicitStr, 10)
          : null;
      return 'closed-scalar';
    }

    if (first === "'" || first === '"') {
      const closed = scanQuotedLine(val, 1, first, lineNo);
      if (!closed) {
        multilineQuote = first;
        multilineQuoteOpenLine = lineNo;
        multilineQuoteParentIndent = parentIndent;
      }
      return 'closed-scalar';
    }

    if (first === '[' || first === '{') {
      scanFlowLine(val, lineNo);
      if (flowStack.length > 0) {
        flowParentIndent = parentIndent;
      }
      return 'closed-scalar';
    }

    validatePlainScalar(val, lineNo, false);
    return 'plain-scalar';
  };

  const processSequenceItem = (
    seqScope: YamlBlockScope,
    seqIndent: number,
    rawRest: string,
    restColumn: number,
    lineNo: number,
  ): void => {
    let curSeqScope = seqScope;
    let curSeqIndent = seqIndent;
    let curRest = rawRest;
    let curCol = restColumn;

    while (curRest === '-' || /^-[ \t]/.test(curRest)) {
      curSeqScope.lastValueState = 'has-child';
      const nestedSeq: YamlBlockScope = {
        kind: 'sequence',
        indent: curCol,
        keys: new Set<string>(),
        lastValueState: 'expect-nested-or-scalar',
      };
      blockStack.push(nestedSeq);
      curSeqScope = nestedSeq;
      curSeqIndent = curCol;
      if (curRest === '-') {
        curRest = '';
        break;
      }
      const wsAfterDash = /^-( +)/.exec(curRest);
      if (!wsAfterDash) {
        throw new Error(
          `${label}:${lineNo}: Forbidden tab after YAML sequence indicator "-".`,
        );
      }
      curCol += wsAfterDash[0].length;
      curRest = curRest.slice(wsAfterDash[0].length);
    }

    if (curRest.length === 0 || curRest.startsWith('#')) {
      curSeqScope.lastValueState = 'expect-nested-or-scalar';
      return;
    }

    const entry = parseYamlMappingEntry(curRest);
    if (entry) {
      curSeqScope.lastValueState = 'has-child';
      const itemMap: YamlBlockScope = {
        kind: 'mapping',
        indent: curCol,
        keys: new Set<string>([entry.key]),
        lastValueState: 'expect-nested-or-scalar',
      };
      blockStack.push(itemMap);
      itemMap.lastValueState = validateValue(entry.rawVal, curCol, lineNo);
      return;
    }

    curSeqScope.lastValueState = validateValue(curRest, curSeqIndent, lineNo);
  };

  const DIRECTIVE_RE = /^%(?:YAML\s+\d+\.\d+|TAG\s+\S+\s+\S+)(?:\s+#.*)?$/;
  const DOC_START_RE = /^---(?:\s+#.*)?$/;
  const DOC_END_RE = /^\.\.\.(?:\s+#.*)?$/;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNo = idx + 1;
    const line = lines[idx] ?? '';
    const trimmed = line.trim();

    if (blockScalarParentIndent !== null) {
      if (trimmed.length === 0) {
        if (currentTopKey !== null) currentBodyLines.push(line);
        continue;
      }
      const leadingSpaces = /^ */.exec(line)?.[0].length ?? 0;
      if (blockScalarContentIndent === null) {
        if (leadingSpaces > blockScalarParentIndent) {
          blockScalarContentIndent = leadingSpaces;
          if (currentTopKey !== null) currentBodyLines.push(line);
          continue;
        }
      } else if (leadingSpaces >= blockScalarContentIndent) {
        if (currentTopKey !== null) currentBodyLines.push(line);
        continue;
      }
      blockScalarParentIndent = null;
      blockScalarContentIndent = null;
    }

    if (multilineQuote !== null) {
      if (currentTopKey !== null) currentBodyLines.push(line);
      if (trimmed.length === 0) continue;
      if (
        (DOC_START_RE.test(line) || DOC_END_RE.test(line)) &&
        !line.startsWith(' ')
      ) {
        throw new Error(
          `${label}:${lineNo}: Unterminated quoted string (opened on line ${multilineQuoteOpenLine}) before document marker.`,
        );
      }
      const leadingSpaces = /^ */.exec(line)?.[0].length ?? 0;
      if (leadingSpaces <= multilineQuoteParentIndent && /^ *\t/.test(line)) {
        throw new Error(
          `${label}:${lineNo}: Forbidden tab character in YAML indentation.`,
        );
      }
      if (leadingSpaces < multilineQuoteParentIndent) {
        throw new Error(
          `${label}:${lineNo}: Invalid indentation (${leadingSpaces} spaces < ${multilineQuoteParentIndent}) inside multi-line quoted string opened on line ${multilineQuoteOpenLine}.`,
        );
      }
      const closed = scanQuotedLine(line, leadingSpaces, multilineQuote, lineNo);
      if (closed) {
        multilineQuote = null;
      }
      continue;
    }

    if (flowStack.length > 0) {
      if (currentTopKey !== null) currentBodyLines.push(line);
      if (trimmed.length === 0) continue;
      if (
        flowQuote === null &&
        (DOC_START_RE.test(line) || DOC_END_RE.test(line)) &&
        !line.startsWith(' ')
      ) {
        throw new Error(
          `${label}:${lineNo}: Unclosed YAML flow collection before document marker.`,
        );
      }
      if (flowQuote === null && trimmed.startsWith('#')) {
        continue;
      }
      if (flowQuote === null && /^ *\t/.test(line)) {
        throw new Error(
          `${label}:${lineNo}: Forbidden tab character in YAML indentation.`,
        );
      }
      if (flowQuote === null) {
        const leadingSpaces = /^ */.exec(line)?.[0].length ?? 0;
        if (leadingSpaces < flowParentIndent) {
          throw new Error(
            `${label}:${lineNo}: Invalid indentation (${leadingSpaces} spaces < ${flowParentIndent}) inside multi-line YAML flow collection.`,
          );
        }
      }
      scanFlowLine(line, lineNo);
      continue;
    }

    if (trimmed.length === 0 || trimmed.startsWith('#')) {
      if (currentTopKey !== null && !seenDocEnd) currentBodyLines.push(line);
      continue;
    }

    if (/^ *\t/.test(line)) {
      throw new Error(
        `${label}:${lineNo}: Forbidden tab character in YAML indentation.`,
      );
    }

    const indent = /^ */.exec(line)?.[0].length ?? 0;

    if (indent === 0) {
      if (trimmed.startsWith('%')) {
        if (topKeys.size > 0 || seenDocStart || seenDocEnd) {
          throw new Error(
            `${label}:${lineNo}: YAML directive "${trimmed.slice(0, 40)}" is only allowed before document start.`,
          );
        }
        if (!DIRECTIVE_RE.test(trimmed)) {
          throw new Error(
            `${label}:${lineNo}: Invalid YAML directive "${trimmed.slice(0, 40)}".`,
          );
        }
        continue;
      }
      if (DOC_START_RE.test(trimmed)) {
        if (topKeys.size > 0 && !seenDocEnd) {
          throw new Error(
            `${label}:${lineNo}: Unexpected second YAML document marker "---".`,
          );
        }
        seenDocStart = true;
        continue;
      }
      if (DOC_END_RE.test(trimmed)) {
        flushTop();
        blockStack.length = 0;
        seenDocEnd = true;
        continue;
      }
    }

    if (seenDocEnd) {
      throw new Error(
        `${label}:${lineNo}: Unexpected content after YAML document end "...".`,
      );
    }

    const isSeqLine = trimmed === '-' || /^-[ \t]/.test(trimmed);

    if (indent === 0 && !(isSeqLine && blockStack.length > 0)) {
      const entry = parseYamlMappingEntry(trimmed);
      if (!entry) {
        throw new Error(
          `${label}:${lineNo}: Invalid top-level YAML mapping entry: "${trimmed.slice(0, 60)}".`,
        );
      }
      if (topKeys.has(entry.key)) {
        throw new Error(
          `${label}:${lineNo}: Duplicate top-level YAML key "${entry.key}".`,
        );
      }

      flushTop();
      blockStack.length = 0;
      const rootScope: YamlBlockScope = {
        kind: 'mapping',
        indent: 0,
        keys: new Set<string>(topKeys.keys()),
        lastValueState: 'expect-nested-or-scalar',
      };
      rootScope.keys.add(entry.key);
      blockStack.push(rootScope);

      currentTopKey = entry.key;
      currentBodyLines = [];
      const inlineValue = stripYamlInlineComment(entry.rawVal);
      topKeys.set(entry.key, {
        key: entry.key,
        line: lineNo,
        inlineValue,
        body: '',
      });

      rootScope.lastValueState = validateValue(entry.rawVal, 0, lineNo);
      continue;
    }

    if (blockStack.length === 0) {
      throw new Error(
        `${label}:${lineNo}: Unexpected indentation (${indent} spaces) before any top-level YAML key.`,
      );
    }

    if (currentTopKey !== null) {
      currentBodyLines.push(line);
    }

    while (blockStack.length > 0) {
      const top = blockStack[blockStack.length - 1];
      if (!top || top.indent <= indent) break;
      blockStack.pop();
    }

    let top = blockStack[blockStack.length - 1];
    if (!top) {
      throw new Error(
        `${label}:${lineNo}: Internal YAML indentation stack underflow.`,
      );
    }

    if (
      top.kind === 'sequence' &&
      top.indent === indent &&
      !isSeqLine &&
      blockStack.length >= 2
    ) {
      const parentScope = blockStack[blockStack.length - 2];
      if (
        parentScope &&
        parentScope.kind === 'mapping' &&
        parentScope.indent === indent
      ) {
        blockStack.pop();
        top = parentScope;
      }
    }

    if (indent > top.indent) {
      if (top.lastValueState === 'expect-nested-or-scalar') {
        if (isSeqLine) {
          top.lastValueState = 'has-child';
          const seqScope: YamlBlockScope = {
            kind: 'sequence',
            indent,
            keys: new Set<string>(),
            lastValueState: 'expect-nested-or-scalar',
          };
          blockStack.push(seqScope);
          if (trimmed === '-') {
            processSequenceItem(seqScope, indent, '', indent + 1, lineNo);
          } else {
            const wsAfterDash = /^-( +)/.exec(trimmed);
            if (!wsAfterDash) {
              throw new Error(
                `${label}:${lineNo}: Forbidden tab after YAML sequence indicator "-".`,
              );
            }
            processSequenceItem(
              seqScope,
              indent,
              trimmed.slice(wsAfterDash[0].length),
              indent + wsAfterDash[0].length,
              lineNo,
            );
          }
          continue;
        }

        const entry = parseYamlMappingEntry(trimmed);
        if (entry) {
          top.lastValueState = 'has-child';
          const mapScope: YamlBlockScope = {
            kind: 'mapping',
            indent,
            keys: new Set<string>([entry.key]),
            lastValueState: 'expect-nested-or-scalar',
          };
          blockStack.push(mapScope);
          mapScope.lastValueState = validateValue(entry.rawVal, indent, lineNo);
          continue;
        }

        top.lastValueState = validateValue(trimmed, top.indent, lineNo);
        continue;
      }

      if (top.lastValueState === 'plain-scalar') {
        validatePlainScalar(trimmed, lineNo, true);
        continue;
      }

      throw new Error(
        `${label}:${lineNo}: Invalid YAML indentation (${indent} spaces does not align with active block scope at indent ${top.indent}).`,
      );
    }

    if (top.kind === 'sequence') {
      if (!isSeqLine) {
        throw new Error(
          `${label}:${lineNo}: Expected YAML sequence entry ("-") at indent ${indent}, found "${trimmed.slice(0, 60)}".`,
        );
      }
      if (trimmed === '-') {
        processSequenceItem(top, indent, '', indent + 1, lineNo);
      } else {
        const wsAfterDash = /^-( +)/.exec(trimmed);
        if (!wsAfterDash) {
          throw new Error(
            `${label}:${lineNo}: Forbidden tab after YAML sequence indicator "-".`,
          );
        }
        processSequenceItem(
          top,
          indent,
          trimmed.slice(wsAfterDash[0].length),
          indent + wsAfterDash[0].length,
          lineNo,
        );
      }
      continue;
    }

    if (isSeqLine) {
      if (top.lastValueState !== 'expect-nested-or-scalar') {
        throw new Error(
          `${label}:${lineNo}: Unexpected YAML sequence entry ("-") inside mapping at indent ${indent}.`,
        );
      }
      top.lastValueState = 'has-child';
      const seqScope: YamlBlockScope = {
        kind: 'sequence',
        indent,
        keys: new Set<string>(),
        lastValueState: 'expect-nested-or-scalar',
      };
      blockStack.push(seqScope);
      if (trimmed === '-') {
        processSequenceItem(seqScope, indent, '', indent + 1, lineNo);
      } else {
        const wsAfterDash = /^-( +)/.exec(trimmed);
        if (!wsAfterDash) {
          throw new Error(
            `${label}:${lineNo}: Forbidden tab after YAML sequence indicator "-".`,
          );
        }
        processSequenceItem(
          seqScope,
          indent,
          trimmed.slice(wsAfterDash[0].length),
          indent + wsAfterDash[0].length,
          lineNo,
        );
      }
      continue;
    }

    const entry = parseYamlMappingEntry(trimmed);
    if (!entry) {
      throw new Error(
        `${label}:${lineNo}: Invalid YAML mapping entry at indent ${indent}: "${trimmed.slice(0, 60)}".`,
      );
    }
    if (top.keys.has(entry.key)) {
      throw new Error(
        `${label}:${lineNo}: Duplicate YAML mapping key "${entry.key}" at indent ${indent}.`,
      );
    }
    top.keys.add(entry.key);
    top.lastValueState = validateValue(entry.rawVal, indent, lineNo);
  }

  flushTop();

  if (multilineQuote !== null) {
    throw new Error(
      `${label}:${multilineQuoteOpenLine}: Unterminated ${multilineQuote === "'" ? 'single' : 'double'}-quoted string in YAML.`,
    );
  }
  if (flowQuote !== null) {
    throw new Error(
      `${label}:${flowQuoteOpenLine}: Unterminated quoted string inside YAML flow collection.`,
    );
  }
  if (flowStack.length > 0) {
    const openSummary = flowStack
      .map((f) => `${f.kind} (line ${f.openLine})`)
      .join(', ');
    throw new Error(
      `${label}: Unclosed YAML flow collection(s): ${openSummary}.`,
    );
  }
  if (topKeys.size === 0) {
    throw new Error(`${label}: YAML document has zero top-level mapping keys.`);
  }

  return { raw: normalized, topKeys };
}

function stripYamlComments(raw: string): string {
  const BLOCK_HEADER_RE =
    /^[|>](?:([+-])([1-9])?|([1-9])([+-])?)?(?:\s+#.*)?$/;
  const PROP_PREFIX_RE =
    /^(?:&[^\s,\[\]{}#]+|!(?:<[^>]+>|[^\s,\[\]{}#]*))(?:\s+(.*))?$/;

  const stripBlockHeaderProps = (val: string): string => {
    let cur = val.trim();
    for (let guard = 0; guard < 4 && cur.length > 0; guard += 1) {
      const m = PROP_PREFIX_RE.exec(cur);
      if (!m) break;
      cur = (m[1] ?? '').trim();
    }
    return cur;
  };

  const stripQuoteAwareHash = (
    line: string,
    escapeOutsideQuotes: boolean,
  ): string => {
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      if (inSingle) {
        if (ch === "'") inSingle = false;
      } else if (inDouble) {
        if (ch === '\\') {
          i += 1;
        } else if (ch === '"') {
          inDouble = false;
        }
      } else if (escapeOutsideQuotes && ch === '\\') {
        i += 1;
      } else if (ch === "'") {
        inSingle = true;
      } else if (ch === '"') {
        inDouble = true;
      } else if (
        ch === '#' &&
        (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')
      ) {
        return line.slice(0, i);
      }
    }
    return line;
  };

  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const out: string[] = [];
  let blockScalarParentIndent: number | null = null;
  let blockScalarContentIndent: number | null = null;

  for (const line of lines) {
    const trimmed = line.trim();

    if (blockScalarParentIndent !== null) {
      if (trimmed.length === 0) {
        out.push('');
        continue;
      }
      const leadingSpaces = /^ */.exec(line)?.[0].length ?? 0;
      let stillInBlock = false;
      if (blockScalarContentIndent === null) {
        if (leadingSpaces > blockScalarParentIndent) {
          blockScalarContentIndent = leadingSpaces;
          stillInBlock = true;
        }
      } else if (leadingSpaces >= blockScalarContentIndent) {
        stillInBlock = true;
      }
      if (stillInBlock) {
        if (!/^\s*#/.test(line)) {
          out.push(stripQuoteAwareHash(line, true));
        }
        continue;
      }
      blockScalarParentIndent = null;
      blockScalarContentIndent = null;
    }

    if (/^\s*#/.test(line)) {
      continue;
    }
    if (trimmed.length === 0) {
      out.push('');
      continue;
    }

    const leadingSpaces = /^ */.exec(line)?.[0].length ?? 0;
    let rest = trimmed;
    let col = leadingSpaces;
    let seqIndent = leadingSpaces;
    let dashPrefix = '';
    while (/^-( +)/.test(rest)) {
      const dm = /^-( +)/.exec(rest);
      if (!dm) break;
      seqIndent = col;
      dashPrefix += dm[0];
      col += dm[0].length;
      rest = rest.slice(dm[0].length);
    }

    const entry = parseYamlMappingEntry(rest);
    if (entry) {
      const valAfterProps = stripBlockHeaderProps(entry.rawVal);
      const bm = BLOCK_HEADER_RE.exec(valAfterProps);
      if (bm) {
        const explicitStr = bm[2] ?? bm[3];
        blockScalarParentIndent = col;
        blockScalarContentIndent =
          explicitStr !== undefined
            ? col + Number.parseInt(explicitStr, 10)
            : null;
      }
      if (entry.rawVal.length > 0) {
        out.push(
          `${' '.repeat(leadingSpaces)}${dashPrefix}${entry.key}: ${stripYamlInlineComment(entry.rawVal)}`,
        );
        continue;
      }
    } else if (dashPrefix.length > 0) {
      const valAfterProps = stripBlockHeaderProps(rest);
      const bm = BLOCK_HEADER_RE.exec(valAfterProps);
      if (bm) {
        const explicitStr = bm[2] ?? bm[3];
        blockScalarParentIndent = seqIndent;
        blockScalarContentIndent =
          explicitStr !== undefined
            ? seqIndent + Number.parseInt(explicitStr, 10)
            : null;
      }
    }

    out.push(stripQuoteAwareHash(line, false));
  }

  return out.join('\n');
}

test.describe('PL-05 Tier 1 — Unified Bundled ESM CLI, Reusable GitHub Action & CI/CD Pipelines', () => {
  test('[PL-05] T1-1 Unified cli.mjs and wrapper bins (redactrail.mjs, pipeguard.mjs) respond cleanly to --help with exit code 0', async () => {
    for (const [name, binPath] of Object.entries(CLI_BINS)) {
      expect(existsSync(binPath), `Missing CLI binary "${name}" at ${binPath}`).toBe(
        true,
      );
      expect(statSync(binPath).size, `Empty CLI binary "${name}"`).toBeGreaterThan(
        0,
      );
    }

    const crashRe = /TypeError:|ReferenceError:|ERR_MODULE_NOT_FOUND/i;

    const cliHelp = await runCli(['--help']);
    expect(cliHelp.timedOut).toBe(false);
    expect(cliHelp.exitCode).toBe(0);
    expect(cliHelp.stdout.trim().length).toBeGreaterThan(0);
    expect(cliHelp.stderr).not.toMatch(crashRe);
    expect(cliHelp.stdout).toMatch(/redactrail/i);
    expect(cliHelp.stdout).toMatch(/pipeguard/i);

    const rtHelp = await runRedactrail(['--help']);
    expect(rtHelp.timedOut).toBe(false);
    expect(rtHelp.exitCode).toBe(0);
    expect(rtHelp.stdout.trim().length).toBeGreaterThan(0);
    expect(rtHelp.stderr).not.toMatch(crashRe);
    expect(rtHelp.stdout).toMatch(/scan/i);
    expect(rtHelp.stdout).toMatch(/rehydrate/i);

    const pgHelp = await runPipeguard(['--help']);
    expect(pgHelp.timedOut).toBe(false);
    expect(pgHelp.exitCode).toBe(0);
    expect(pgHelp.stdout.trim().length).toBeGreaterThan(0);
    expect(pgHelp.stderr).not.toMatch(crashRe);
    expect(pgHelp.stdout).toMatch(/audit/i);
    expect(pgHelp.stdout).toMatch(/--autofix|--type|--format/i);

    const subRtHelp = await runCli(['redactrail', '--help']);
    expect(subRtHelp.timedOut).toBe(false);
    expect(subRtHelp.exitCode).toBe(0);
    expect(subRtHelp.stdout.trim().length).toBeGreaterThan(0);

    const subPgHelp = await runCli(['pipeguard', '--help']);
    expect(subPgHelp.timedOut).toBe(false);
    expect(subPgHelp.exitCode).toBe(0);
    expect(subPgHelp.stdout.trim().length).toBeGreaterThan(0);
  });

  test('[PL-05] T1-2 Bundled CLI executes from an isolated temp directory outside the monorepo (zero external node_modules dependency)', async () => {
    await withTempDir(async (ws) => {
      expect(
        ws.dir.startsWith(REPO_ROOT),
        `Temp workspace "${ws.dir}" must live outside REPO_ROOT "${REPO_ROOT}"`,
      ).toBe(false);

      const standaloneDir = ws.resolve('standalone');
      await mkdir(standaloneDir, { recursive: true });

      const copiedCli = path.join(standaloneDir, 'cli.mjs');
      const copiedRt = path.join(standaloneDir, 'redactrail.mjs');
      const copiedPg = path.join(standaloneDir, 'pipeguard.mjs');

      await copyFile(CLI_BINS.cli, copiedCli);
      await copyFile(CLI_BINS.redactrail, copiedRt);
      await copyFile(CLI_BINS.pipeguard, copiedPg);

      const sampleEnvPath = await ws.writeFile('sample.env', RT_MULTI_FORMAT.env);
      const cleanEnvPath = ws.resolve('clean.env');
      const ciYmlPath = await ws.writeFile('ci.yml', PG_GHA_VULNERABLE_RCE_COST);

      // Standalone redactrail scan
      const rtRes = await runNodeFile(
        copiedRt,
        [
          'scan',
          sampleEnvPath,
          '--out',
          cleanEnvPath,
          '--format',
          'json',
          '--fail-on',
          'high',
        ],
        { cwd: ws.dir },
      );
      expect(rtRes.timedOut).toBe(false);
      expect(rtRes.exitCode, `standalone redactrail stderr=${rtRes.stderr}`).toBe(1);
      const rtFindings = parseCliFindingsJson(rtRes.stdout);
      expect(rtFindings.length).toBeGreaterThanOrEqual(4);

      const cleanEnv = await ws.readFile('clean.env');
      expect(cleanEnv).toContain('APP_ENV=production');
      expect(cleanEnv).toContain('AWS_ACCESS_KEY_ID=');
      expect(cleanEnv).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId);
      expect(cleanEnv).not.toContain(SYNTHETIC_SECRETS.stripeLive);

      // Standalone pipeguard audit
      const pgRes = await runNodeFile(
        copiedPg,
        [
          'audit',
          ciYmlPath,
          '--type',
          'github-actions',
          '--format',
          'json',
          '--fail-on',
          'high',
        ],
        { cwd: ws.dir },
      );
      expect(pgRes.timedOut).toBe(false);
      expect(pgRes.exitCode, `standalone pipeguard stderr=${pgRes.stderr}`).toBe(1);
      const pgFindings = parseCliFindingsJson(pgRes.stdout);
      expect(pgFindings.length).toBeGreaterThanOrEqual(5);

      // Standalone unified cli.mjs pipeguard audit
      const cliRes = await runNodeFile(
        copiedCli,
        [
          'pipeguard',
          'audit',
          ciYmlPath,
          '--type',
          'github-actions',
          '--format',
          'json',
          '--fail-on',
          'none',
        ],
        { cwd: ws.dir },
      );
      expect(cliRes.timedOut).toBe(false);
      expect(cliRes.exitCode, `standalone cli.mjs stderr=${cliRes.stderr}`).toBe(0);
      const cliFindings = parseCliFindingsJson(cliRes.stdout);
      expect(cliFindings.length).toBe(pgFindings.length);
    }, 'pl05-standalone-');
  });

  test('[PL-05] T1-3 action.yml parses as valid YAML defining name, description, inputs, and runs', async () => {
    const actionPath = path.resolve(REPO_ROOT, 'action.yml');
    expect(existsSync(actionPath), `Missing action.yml at ${actionPath}`).toBe(true);

    const raw = readFileSync(actionPath, 'utf8');
    const doc = parseAndValidateYamlDocument(raw, 'action.yml');

    expect(doc.topKeys.has('name')).toBe(true);
    expect(doc.topKeys.has('description')).toBe(true);
    expect(doc.topKeys.has('inputs')).toBe(true);
    expect(doc.topKeys.has('runs')).toBe(true);

    const nameEntry = doc.topKeys.get('name');
    const descEntry = doc.topKeys.get('description');
    const inputsEntry = doc.topKeys.get('inputs');
    const runsEntry = doc.topKeys.get('runs');
    if (!nameEntry || !descEntry || !inputsEntry || !runsEntry) {
      throw new Error('action.yml missing required top-level keys');
    }

    const nameText = `${nameEntry.inlineValue} ${nameEntry.body}`
      .replace(/^['"]|['"]$/g, '')
      .trim();
    const descText = `${descEntry.inlineValue} ${descEntry.body}`
      .replace(/^['"]|['"]$/g, '')
      .trim();
    expect(nameText.length).toBeGreaterThanOrEqual(3);
    expect(descText.length).toBeGreaterThanOrEqual(10);

    const inputDescMatches = inputsEntry.body.match(/^\s+description\s*:/gm) ?? [];
    expect(
      inputDescMatches.length,
      'action.yml inputs must define at least 2 documented inputs',
    ).toBeGreaterThanOrEqual(2);

    const runsUncommented = stripYamlComments(runsEntry.body);
    expect(runsUncommented).toMatch(
      /^\s*using:\s*['"]?(?:composite|node2[024])['"]?/im,
    );
    if (/^\s*using:\s*['"]?composite['"]?/im.test(runsUncommented)) {
      expect(runsUncommented).toMatch(/^\s*steps:\s*(?:#.*)?$/m);
      expect(runsUncommented).toMatch(/^\s*-\s+/m);
    } else {
      expect(runsUncommented).toMatch(
        /^\s*main:\s*['"]?[^\s'"]+\.(?:m?js|cjs)['"]?/im,
      );
    }

    const outputsEntry = doc.topKeys.get('outputs');
    if (outputsEntry) {
      expect(outputsEntry.body.trim().length).toBeGreaterThan(0);
    }

    expect(raw).not.toMatch(/lemonsqueezy|lemon\s*squeezy/i);
  });

  test('[PL-05] T1-4 All 4 CI/CD workflows (ci.yml, deploy-pages.yml, deploy-cloudflare.yml, release.yml) parse as valid YAML honoring dual-track deploy rules', async () => {
    const workflowsDir = path.resolve(REPO_ROOT, '.github', 'workflows');
    const requiredWorkflows = [
      'ci.yml',
      'deploy-pages.yml',
      'deploy-cloudflare.yml',
      'release.yml',
    ] as const;

    const workflowContents = new Map<string, string>();
    const workflowDocs = new Map<string, ParsedYamlDoc>();

    for (const wfName of requiredWorkflows) {
      const wfPath = path.join(workflowsDir, wfName);
      expect(existsSync(wfPath), `Missing workflow ${wfPath}`).toBe(true);
      const raw = readFileSync(wfPath, 'utf8');
      expect(raw.trim().length).toBeGreaterThan(0);

      const doc = parseAndValidateYamlDocument(raw, `.github/workflows/${wfName}`);
      expect(doc.topKeys.has('name'), `${wfName}: missing name`).toBe(true);
      expect(doc.topKeys.has('on'), `${wfName}: missing on`).toBe(true);
      expect(doc.topKeys.has('jobs'), `${wfName}: missing jobs`).toBe(true);
      expect(raw, `${wfName}: must not grant permissions: write-all`).not.toMatch(
        /permissions:\s*write-all/i,
      );
      expect(raw, `${wfName}: must not reference Lemon Squeezy`).not.toMatch(
        /lemonsqueezy|lemon\s*squeezy/i,
      );

      // Validate full YAML AST via PipeGuard CLI
      const pgAudit = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(pgAudit.timedOut, `${wfName}: PipeGuard audit timed out`).toBe(false);
      expect(
        pgAudit.exitCode,
        `${wfName}: PipeGuard AST parse failed (stderr=${pgAudit.stderr})`,
      ).toBe(0);
      const findings = parseCliFindingsJson(pgAudit.stdout);
      expect(Array.isArray(findings)).toBe(true);

      workflowContents.set(wfName, raw);
      workflowDocs.set(wfName, doc);
    }

    // 1. ci.yml
    const ciRaw = workflowContents.get('ci.yml');
    const ciDoc = workflowDocs.get('ci.yml');
    if (!ciRaw || !ciDoc) throw new Error('ci.yml missing from parsed map');
    const ciOn = `${ciDoc.topKeys.get('on')?.inlineValue ?? ''}\n${ciDoc.topKeys.get('on')?.body ?? ''}`;
    expect(ciOn).toMatch(/\bpush\b/);
    expect(ciOn).toMatch(/\bpull_request\b/);
    expect(ciRaw).toMatch(/\b(?:typecheck|test|build)\b/i);
    expect(ciRaw).toMatch(/redactrail|pipeguard|cli\.mjs/i);

    // 2. deploy-pages.yml (Track A OSS Demo)
    const pagesRaw = workflowContents.get('deploy-pages.yml');
    if (!pagesRaw) throw new Error('deploy-pages.yml missing');
    expect(pagesRaw).toMatch(/upload-pages-artifact|deploy-pages|pages:\s*write/i);
    expect(pagesRaw).toMatch(
      /oss-demo|\/survival-venture-01\/|pnpm(?:\s+run)?\s+build\b/i,
    );
    const pagesUncommented = stripYamlComments(pagesRaw);
    expect(pagesUncommented).not.toMatch(
      /VITE_DEPLOY_MODE\s*[:=]\s*['"]?commercial|\bbuild:commercial\b/i,
    );

    // 3. deploy-cloudflare.yml (Track B Conditional Commercial)
    const cfRaw = workflowContents.get('deploy-cloudflare.yml');
    if (!cfRaw) throw new Error('deploy-cloudflare.yml missing');
    expect(cfRaw).toMatch(
      /build:commercial|VITE_DEPLOY_MODE\s*[:=]\s*['"]?commercial/i,
    );
    expect(cfRaw).toContain('CLOUDFLARE_API_TOKEN');
    expect(cfRaw).toContain('CLOUDFLARE_ACCOUNT_ID');
    expect(cfRaw).toMatch(
      /^\s*if:\s*|\bif\s+\[\[?\s*-?[nz]\s+["']?\$|\bsecrets\.CLOUDFLARE_API_TOKEN\b/m,
    );

    // 4. release.yml (Track C GitHub Releases)
    const releaseRaw = workflowContents.get('release.yml');
    if (!releaseRaw) throw new Error('release.yml missing');
    expect(releaseRaw).toMatch(/tags:|release:|workflow_dispatch/i);
    expect(releaseRaw).toMatch(/redactrail\.mjs/);
    expect(releaseRaw).toMatch(/pipeguard\.mjs/);
    expect(releaseRaw).toMatch(/SHA256SUMS|sha256sum/i);
  });

  test('[PL-05] T1-5 .github/FUNDING.yml and .github/ISSUE_TEMPLATE/ (including pro-license-request.yml) exist and parse as valid YAML', async () => {
    const fundingPath = path.resolve(REPO_ROOT, '.github', 'FUNDING.yml');
    expect(existsSync(fundingPath), `Missing ${fundingPath}`).toBe(true);
    const fundingRaw = readFileSync(fundingPath, 'utf8');
    const fundingDoc = parseAndValidateYamlDocument(
      fundingRaw,
      '.github/FUNDING.yml',
    );
    expect(fundingDoc.topKeys.has('github')).toBe(true);
    const ghEntry = fundingDoc.topKeys.get('github');
    if (!ghEntry) throw new Error('FUNDING.yml missing github entry');
    expect(`${ghEntry.inlineValue}\n${ghEntry.body}`).toMatch(/nguyenthanhthe/);
    expect(fundingRaw).not.toMatch(/lemonsqueezy|lemon\s*squeezy/i);

    const issueTemplateDir = path.resolve(
      REPO_ROOT,
      '.github',
      'ISSUE_TEMPLATE',
    );
    expect(existsSync(issueTemplateDir), `Missing ${issueTemplateDir}`).toBe(
      true,
    );

    const proTemplatePath = path.join(
      issueTemplateDir,
      'pro-license-request.yml',
    );
    expect(existsSync(proTemplatePath), `Missing ${proTemplatePath}`).toBe(true);
    const proRaw = readFileSync(proTemplatePath, 'utf8');
    const proDoc = parseAndValidateYamlDocument(
      proRaw,
      '.github/ISSUE_TEMPLATE/pro-license-request.yml',
    );
    expect(proDoc.topKeys.has('name')).toBe(true);
    expect(proDoc.topKeys.has('description')).toBe(true);
    expect(proDoc.topKeys.has('body')).toBe(true);

    const bodyEntry = proDoc.topKeys.get('body');
    if (!bodyEntry) throw new Error('pro-license-request.yml missing body');
    const formFields =
      bodyEntry.body.match(
        /^\s*(?:-\s+)?type:\s*['"]?(?:markdown|input|textarea|dropdown|checkboxes)\b/gm,
      ) ?? [];
    expect(formFields.length).toBeGreaterThanOrEqual(2);
    expect(proRaw).toMatch(/\b(?:pro|team|license)\b/i);
    expect(proRaw).not.toMatch(/lemonsqueezy|lemon\s*squeezy/i);

    const allTemplateYamlFiles = readdirSync(issueTemplateDir)
      .filter((name) => /\.ya?ml$/i.test(name))
      .sort();
    expect(allTemplateYamlFiles.length).toBeGreaterThanOrEqual(1);

    for (const fileName of allTemplateYamlFiles) {
      const fullPath = path.join(issueTemplateDir, fileName);
      const content = readFileSync(fullPath, 'utf8');
      const parsed = parseAndValidateYamlDocument(
        content,
        `.github/ISSUE_TEMPLATE/${fileName}`,
      );
      expect(parsed.topKeys.size).toBeGreaterThan(0);
      expect(content).not.toMatch(/lemonsqueezy|lemon\s*squeezy/i);
    }
  });
});
