import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { expect, test } from '../../helpers/zero-egress';
import {
  REPO_ROOT,
  parseCliFindingsJson,
  runPipeguard,
} from '../../helpers/cli';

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

function walkRegularFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkRegularFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort();
}

test.describe('PL-06 Tier 1 — Autonomous Venture Durability & Self-Evolving Operations', () => {
  test('[PL-06] T1-1 STATE.json parses as valid JSON containing runway, active bets, metrics, and next action', async () => {
    const statePath = path.resolve(REPO_ROOT, 'STATE.json');
    expect(existsSync(statePath), `Missing ${statePath}`).toBe(true);

    const parsed = JSON.parse(readFileSync(statePath, 'utf8')) as Record<
      string,
      unknown
    >;

    expect(parsed.venture_id).toBe('survival-venture-01');
    expect(typeof parsed.venture_name).toBe('string');
    expect((parsed.venture_name as string).trim().length).toBeGreaterThan(0);

    const startedMs = Date.parse(String(parsed.started_at ?? ''));
    const updatedMs = Date.parse(String(parsed.updated_at ?? ''));
    const expiresMs = Date.parse(String(parsed.runway_expires_at ?? ''));
    expect(Number.isNaN(startedMs)).toBe(false);
    expect(Number.isNaN(updatedMs)).toBe(false);
    expect(Number.isNaN(expiresMs)).toBe(false);
    expect(expiresMs).toBeGreaterThan(startedMs);

    expect(typeof parsed.next_action).toBe('string');
    expect((parsed.next_action as string).trim().length).toBeGreaterThanOrEqual(
      10,
    );

    expect(parsed.runway_days_total).toBe(30);
    expect(typeof parsed.day_number).toBe('number');
    expect(Number.isInteger(parsed.day_number)).toBe(true);
    expect(parsed.day_number as number).toBeGreaterThanOrEqual(1);
    expect(parsed.day_number as number).toBeLessThanOrEqual(30);

    expect(parsed.hosting_spend_usd).toBe(0);
    expect(typeof parsed.cash_balance_usd).toBe('number');
    expect(parsed.cash_balance_usd as number).toBeGreaterThanOrEqual(0);
    expect(typeof parsed.revenue_usd).toBe('number');
    expect(parsed.revenue_usd as number).toBeGreaterThanOrEqual(0);

    const tracks = parsed.deployment_tracks as Record<
      string,
      Record<string, unknown>
    >;
    expect(tracks).toBeDefined();
    expect(tracks.track_a_github_pages?.mode).toBe('oss-demo');
    expect(tracks.track_a_github_pages?.base_path).toBe('/survival-venture-01/');
    expect(tracks.track_b_cloudflare_pages?.mode).toBe('commercial');
    expect(tracks.track_b_cloudflare_pages?.base_path).toBe('/');
    expect(tracks.track_c_github_releases).toBeDefined();

    const bets = parsed.active_bets as Array<Record<string, unknown>>;
    expect(Array.isArray(bets)).toBe(true);
    expect(bets.length).toBeGreaterThanOrEqual(2);
    const betIds = bets.map((b) => b.id);
    expect(betIds).toContain('redactrail');
    expect(betIds).toContain('pipeguard');

    for (const bet of bets) {
      expect(typeof bet.name).toBe('string');
      expect((bet.name as string).trim().length).toBeGreaterThan(0);
      expect(typeof bet.status).toBe('string');
      expect((bet.status as string).trim().length).toBeGreaterThan(0);
      const metrics = bet.metrics as Record<string, unknown>;
      expect(metrics !== null && typeof metrics === 'object').toBe(true);
      const metricVals = Object.values(metrics);
      expect(metricVals.length).toBeGreaterThan(0);
      for (const v of metricVals) {
        expect(typeof v).toBe('number');
        expect(Number.isFinite(v)).toBe(true);
        expect(v as number).toBeGreaterThanOrEqual(0);
      }
    }

    const checkpoints = parsed.blocked_checkpoints as Array<
      Record<string, unknown>
    >;
    expect(Array.isArray(checkpoints)).toBe(true);
    const cpIds = checkpoints.map((c) => c.id);
    for (const cp of ['CP-1', 'CP-2', 'CP-3', 'CP-4', 'CP-5']) {
      expect(cpIds).toContain(cp);
    }

    const milestones = parsed.milestones as Record<string, unknown>;
    expect(milestones !== null && typeof milestones === 'object').toBe(true);
    for (const m of ['M1', 'M2', 'M3', 'M4', 'M5', 'M6', 'E2E']) {
      expect(typeof milestones[m]).toBe('string');
    }
  });

  test('[PL-06] T1-2 LEDGER.md and HUMAN_CHECKPOINTS.md exist with valid append-only ledger structure and CP-1..CP-5 checkpoints', async () => {
    const ledgerPath = path.resolve(REPO_ROOT, 'LEDGER.md');
    const cpPath = path.resolve(REPO_ROOT, 'HUMAN_CHECKPOINTS.md');

    expect(existsSync(ledgerPath)).toBe(true);
    expect(existsSync(cpPath)).toBe(true);

    const ledger = readFileSync(ledgerPath, 'utf8');
    expect(ledger.length).toBeGreaterThan(500);
    expect(ledger).toMatch(/append-only/i);
    expect(ledger).toContain('Starting Balance');
    expect(ledger).toContain('Cumulative Spend');
    expect(ledger).toContain('Net Cash Balance');
    expect(ledger).toMatch(/RedacTrail/);
    expect(ledger).toMatch(/PipeGuard/);

    const entryRe =
      /^###\s+Entry\s+(\d{3,})\s+[—-]\s+`?(20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)`?/gm;
    const entries: Array<{ num: number; ts: number }> = [];
    let em: RegExpExecArray | null;
    while ((em = entryRe.exec(ledger)) !== null) {
      const num = Number(em[1]);
      const ts = Date.parse(em[2] ?? '');
      expect(Number.isNaN(ts)).toBe(false);
      entries.push({ num, ts });
    }
    expect(entries.length).toBeGreaterThanOrEqual(5);
    for (let i = 1; i < entries.length; i += 1) {
      const prev = entries[i - 1];
      const curr = entries[i];
      if (!prev || !curr) throw new Error('Unexpected missing ledger entry');
      expect(curr.num).toBeGreaterThan(prev.num);
      expect(curr.ts).toBeGreaterThanOrEqual(prev.ts);
    }

    const cpDoc = readFileSync(cpPath, 'utf8');
    expect(cpDoc.length).toBeGreaterThan(500);

    const summaryIdx = cpDoc.indexOf('## Status Summary');
    const firstSectionIdx = cpDoc.indexOf('## CP-1');
    expect(summaryIdx).toBeGreaterThanOrEqual(0);
    expect(firstSectionIdx).toBeGreaterThan(summaryIdx);
    const summaryTable = cpDoc.slice(summaryIdx, firstSectionIdx);

    for (const cp of ['CP-1', 'CP-2', 'CP-3', 'CP-4', 'CP-5']) {
      expect(summaryTable).toContain(cp);
      expect(cpDoc).toMatch(new RegExp(`^##\\s+${cp}\\b`, 'm'));
    }

    expect(cpDoc).toMatch(/GitHub Pages/i);
    expect(cpDoc).toMatch(/Cloudflare Pages/i);
    expect(cpDoc).toMatch(/Polar\.sh|Creem|Gumroad/i);
    expect(cpDoc).toMatch(/GitHub Sponsors/i);
    expect(cpDoc).toMatch(/npm|OIDC/i);
  });

  test('[PL-06] T1-3 .gitignore preserves .agents/environment.json while ignoring .agents/teamwork/', async () => {
    const gitignorePath = path.resolve(REPO_ROOT, '.gitignore');
    expect(existsSync(gitignorePath)).toBe(true);
    const gitignore = readFileSync(gitignorePath, 'utf8');

    expect(gitignore).toMatch(/^\.agents\/teamwork\/$/m);
    expect(gitignore).toMatch(/^!\.agents\/environment\.json$/m);
    expect(gitignore).toMatch(/^node_modules\/$/m);
    expect(gitignore).toMatch(/^dist\/$/m);
    expect(gitignore).toMatch(/^\*\.private\.jwk\.json$/m);

    const envJsonPath = path.resolve(REPO_ROOT, '.agents', 'environment.json');
    expect(existsSync(envJsonPath)).toBe(true);
    const envParsed = JSON.parse(readFileSync(envJsonPath, 'utf8')) as unknown;
    expect(envParsed !== null && typeof envParsed === 'object').toBe(true);
    expect(
      Object.keys(envParsed as Record<string, unknown>).length,
    ).toBeGreaterThan(0);

    const checkEnv = spawnSync(
      'git',
      ['check-ignore', '.agents/environment.json'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 15_000 },
    );
    expect(
      checkEnv.status,
      '.agents/environment.json MUST NOT be gitignored',
    ).toBe(1);

    for (const probePath of [
      '.agents/teamwork/probe.md',
      '.agents/teamwork/nested/handoff.md',
    ]) {
      const checkTw = spawnSync('git', ['check-ignore', probePath], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 15_000,
      });
      expect(checkTw.status, `${probePath} MUST be gitignored`).toBe(0);
    }

    const lsEnv = spawnSync(
      'git',
      ['ls-files', '--', '.agents/environment.json'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 15_000 },
    );
    expect(lsEnv.status).toBe(0);
    expect(lsEnv.stdout.trim()).toBe('.agents/environment.json');
  });

  test('[PL-06] T1-4 scripts/venture-telemetry.mjs passes syntax validation (node --check) and venture-pulse.yml is valid scheduled YAML', async () => {
    const telemetryPath = path.resolve(
      REPO_ROOT,
      'scripts',
      'venture-telemetry.mjs',
    );
    expect(existsSync(telemetryPath), `Missing ${telemetryPath}`).toBe(true);
    expect(statSync(telemetryPath).size).toBeGreaterThan(100);

    const syntaxRes = spawnSync(process.execPath, ['--check', telemetryPath], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 15_000,
    });
    expect(
      syntaxRes.status,
      `node --check failed on venture-telemetry.mjs: ${syntaxRes.stderr}`,
    ).toBe(0);
    expect(syntaxRes.stderr.trim()).toBe('');

    const telemetrySrc = readFileSync(telemetryPath, 'utf8');
    expect(telemetrySrc).toMatch(/STATE\.json|LEDGER\.md/);

    const pulsePath = path.resolve(
      REPO_ROOT,
      '.github',
      'workflows',
      'venture-pulse.yml',
    );
    expect(existsSync(pulsePath), `Missing ${pulsePath}`).toBe(true);
    const pulseRaw = readFileSync(pulsePath, 'utf8');
    const pulseDoc = parseAndValidateYamlDocument(
      pulseRaw,
      '.github/workflows/venture-pulse.yml',
    );

    expect(pulseDoc.topKeys.has('name')).toBe(true);
    expect(pulseDoc.topKeys.has('on')).toBe(true);
    expect(pulseDoc.topKeys.has('jobs')).toBe(true);
    expect(pulseRaw).not.toMatch(/permissions:\s*write-all/i);
    expect(pulseRaw).not.toMatch(/lemonsqueezy|lemon\s*squeezy/i);

    const onBlock = `${pulseDoc.topKeys.get('on')?.inlineValue ?? ''}\n${pulseDoc.topKeys.get('on')?.body ?? ''}`;
    expect(onBlock).toMatch(/\bschedule\s*:/);
    expect(onBlock).toMatch(
      /cron:\s*['"]?[0-9A-Za-z*,/\-]+\s+[0-9A-Za-z*,/\-]+\s+[0-9A-Za-z*,/\-]+\s+[0-9A-Za-z*,/\-]+\s+[0-9A-Za-z*,/\-]+['"]?/,
    );
    expect(pulseRaw).toContain('venture-telemetry.mjs');

    const pgAudit = await runPipeguard([
      'audit',
      pulsePath,
      '--type',
      'github-actions',
      '--format',
      'json',
      '--fail-on',
      'none',
    ]);
    expect(pgAudit.timedOut).toBe(false);
    expect(
      pgAudit.exitCode,
      `PipeGuard AST validation failed on venture-pulse.yml: ${pgAudit.stderr}`,
    ).toBe(0);
    const findings = parseCliFindingsJson(pgAudit.stdout);
    expect(Array.isArray(findings)).toBe(true);
  });

  test('[PL-06] T1-5 README.md and docs/launch-kit/ exist, are non-empty, and document both RedacTrail & PipeGuard', async () => {
    const readmePath = path.resolve(REPO_ROOT, 'README.md');
    expect(existsSync(readmePath), `Missing ${readmePath}`).toBe(true);
    const readme = readFileSync(readmePath, 'utf8');
    expect(readme.trim().length).toBeGreaterThanOrEqual(500);
    expect(readme).toMatch(/redactrail/i);
    expect(readme).toMatch(/pipeguard/i);
    expect(readme).toMatch(/zero[- ]egress|connect-src|client[- ]side/i);
    expect(readme).toMatch(/cli\.mjs|redactrail|pipeguard/i);
    expect(readme).toMatch(/action\.yml|github action/i);

    const launchKitDir = path.resolve(REPO_ROOT, 'docs', 'launch-kit');
    expect(existsSync(launchKitDir), `Missing ${launchKitDir}`).toBe(true);
    expect(statSync(launchKitDir).isDirectory()).toBe(true);

    const files = walkRegularFiles(launchKitDir);
    expect(files.length).toBeGreaterThanOrEqual(1);

    let combinedText = '';
    for (const filePath of files) {
      const size = statSync(filePath).size;
      expect(size, `Launch kit file is too small: ${filePath}`).toBeGreaterThan(
        50,
      );
      if (/\.(?:md|mdx|txt|html|json|ya?ml)$/i.test(filePath)) {
        combinedText += `\n${readFileSync(filePath, 'utf8')}`;
      }
    }

    expect(combinedText.trim().length).toBeGreaterThanOrEqual(500);
    expect(combinedText).toMatch(/redactrail/i);
    expect(combinedText).toMatch(/pipeguard/i);
    expect(combinedText).toMatch(/zero[- ]egress|client[- ]side|local/i);
  });
});
