import { applyTextEdits } from '../engine/textEdits.js';
import type { LocalTextEdit, TextSegment } from '../types.js';

export interface ParsedSqlResult {
  segments: TextSegment[];
  warnings: string[];
}

const INSERT_COLS_RE = /\bINSERT\s+INTO\s+[^\s(;]{1,128}\s*\(([^();]{1,2048})\)\s*VALUES\s*\(/gi;

function applyLocalEdits(text: string, localEdits: ReadonlyArray<LocalTextEdit>): string {
  return applyTextEdits(text, localEdits);
}

function escapeSqlEscapeStringFragment(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
}

function isDollarTagChar(code: number, isFirst: boolean): boolean {
  if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95) {
    return true;
  }
  if (!isFirst && code >= 48 && code <= 57) {
    return true;
  }
  return false;
}

/**
 * Single O(N) pass indexing all PostgreSQL `$tag$` positions in `source` so
 * dollar-quoted closing tag lookup runs in O(log K) even on 25,000 unclosed unique tags.
 */
function buildDollarTagIndex(source: string): Map<string, number[]> {
  const index = new Map<string, number[]>();
  const len = source.length;
  let i = source.indexOf('$');
  while (i >= 0 && i < len) {
    const maxJ = Math.min(len - 1, i + 31);
    let j = i + 1;
    let valid = true;
    while (j <= maxJ) {
      const c = source.charCodeAt(j);
      if (c === 0x24 /* '$' */) {
        const tag = source.slice(i, j + 1);
        let list = index.get(tag);
        if (!list) {
          list = [];
          index.set(tag, list);
        }
        list.push(i);
        break;
      }
      if (!isDollarTagChar(c, j === i + 1)) {
        valid = false;
        break;
      }
      j += 1;
    }
    if (valid && j <= maxJ && source.charCodeAt(j) === 0x24) {
      // Advance to `j` (not `j + 1`) so adjacent tags sharing a `$` boundary like `$a$$b$` are still indexed
      i = source.indexOf('$', j);
    } else {
      i = source.indexOf('$', i + 1);
    }
  }
  return index;
}

function findNextTagPosition(positions: readonly number[], minPos: number): number {
  let lo = 0;
  let hi = positions.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((positions[mid] ?? -1) < minPos) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo < positions.length ? (positions[lo] ?? -1) : -1;
}

function extractPrecedingSqlContextKey(source: string, pos: number): string | undefined {
  const windowStart = Math.max(0, pos - 96);
  const before = source.slice(windowStart, pos).trimEnd();
  // Match `col =` or `IDENTIFIED BY`
  const eqMatch = /[`"[]?([A-Za-z_][A-Za-z0-9_]*)[`"\]]?\s*(?:=|LIKE|ILIKE)\s*$/i.exec(before);
  if (eqMatch?.[1]) return eqMatch[1];
  if (/\bIDENTIFIED\s+BY\s*$/i.test(before)) return 'password';
  if (/\bPASSWORD\s*$/i.test(before)) return 'password';
  return undefined;
}

/**
 * Linear O(N) SQL lexer emitting format-preserving segments for:
 * - Single-quoted strings `'...'` (with `''` escapes)
 * - PostgreSQL C-escape strings `E'...'` / `e'...'`
 * - PostgreSQL dollar-quoted strings `$$...$$` / `$tag$...$tag$`
 * - Line comments `-- ...`
 * - Block comments `/* ... *\/`
 * - Unquoted raw SQL spans (so stray unquoted secrets/PII are also detected for 0 residual risk)
 */
export function parseSqlDocument(source: string): ParsedSqlResult {
  const len = source.length;
  const segments: TextSegment[] = [];
  const warnings: string[] = [];
  let segIndex = 0;
  let pos = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  let rawStart = pos;

  // Lightweight INSERT INTO tbl (col1, col2, ...) VALUES ('v1', 'v2'), ('v3', 'v4') column tracker
  let insertColumns: string[] = [];
  let inInsertValues = false;
  let inValuesTuple = false;
  let valuesParenDepth = 0;
  let valuesColIdx = 0;
  let dollarTagIndex: Map<string, number[]> | null = null;

  const flushRaw = (rawEnd: number) => {
    if (rawEnd <= rawStart) {
      rawStart = rawEnd;
      return;
    }
    const text = source.slice(rawStart, rawEnd);
    let scanFrom = 0;
    // Check for INSERT column list with bounded O(N) regex
    if (text.includes('(') && /insert/i.test(text)) {
      INSERT_COLS_RE.lastIndex = 0;
      let im: RegExpExecArray | null;
      while ((im = INSERT_COLS_RE.exec(text)) !== null) {
        if (im[1]) {
          insertColumns = im[1]
            .split(',')
            .map((c) => c.trim().replace(/^[`"\[]|[`"\]]$/g, ''));
          inInsertValues = true;
          inValuesTuple = true;
          valuesParenDepth = 1;
          valuesColIdx = 0;
          scanFrom = INSERT_COLS_RE.lastIndex;
        }
      }
    }
    if (inInsertValues) {
      for (let i = scanFrom; i < text.length; i += 1) {
        const ch = text.charAt(i);
        if (ch === ';') {
          inInsertValues = false;
          inValuesTuple = false;
          valuesParenDepth = 0;
          valuesColIdx = 0;
          insertColumns = [];
          break;
        }
        if (inValuesTuple) {
          if (ch === '(') {
            valuesParenDepth += 1;
          } else if (ch === ')') {
            valuesParenDepth -= 1;
            if (valuesParenDepth <= 0) {
              inValuesTuple = false;
              valuesParenDepth = 0;
              valuesColIdx = 0;
            }
          } else if (ch === ',' && valuesParenDepth === 1) {
            valuesColIdx += 1;
          }
        } else if (ch === '(') {
          // Next row tuple in multi-row INSERT ... VALUES (...), (...)
          inValuesTuple = true;
          valuesParenDepth = 1;
          valuesColIdx = 0;
        }
      }
    }

    const rStart = rawStart;
    const rEnd = rawEnd;
    if (text.trim().length > 0) {
      segments.push({
        index: segIndex,
        text,
        rawStart: rStart,
        rawEnd: rEnd,
        kind: 'raw',
        applyEdits: (originalSource, localEdits) => {
          if (localEdits.length === 0) {
            return {
              replaceStart: rStart,
              replaceEnd: rEnd,
              text: originalSource.slice(rStart, rEnd),
            };
          }
          return {
            replaceStart: rStart,
            replaceEnd: rEnd,
            text: applyLocalEdits(text, localEdits),
          };
        },
      });
      segIndex += 1;
    }
    rawStart = rawEnd;
  };

  while (pos < len) {
    const ch = source.charAt(pos);
    const next = pos + 1 < len ? source.charAt(pos + 1) : '';

    // 1. Line comment `-- ...`
    if (ch === '-' && next === '-') {
      flushRaw(pos);
      const commentStart = pos;
      let end = pos + 2;
      while (end < len && source.charCodeAt(end) !== 0x0a && source.charCodeAt(end) !== 0x0d) {
        end += 1;
      }
      const bodyStart = commentStart + 2;
      const bodyText = source.slice(bodyStart, end);
      if (bodyText.length > 0) {
        segments.push({
          index: segIndex,
          text: bodyText,
          rawStart: bodyStart,
          rawEnd: end,
          kind: 'sql-comment',
          applyEdits: (originalSource, localEdits) => {
            if (localEdits.length === 0) {
              return {
                replaceStart: bodyStart,
                replaceEnd: end,
                text: originalSource.slice(bodyStart, end),
              };
            }
            const safeEdits = localEdits.map((e) => ({
              ...e,
              replacement: e.replacement.replace(/\r?\n/g, ' '),
            }));
            return {
              replaceStart: bodyStart,
              replaceEnd: end,
              text: applyLocalEdits(bodyText, safeEdits),
            };
          },
          meta: { sqlStyle: 'line-comment' },
        });
        segIndex += 1;
      }
      pos = end;
      rawStart = pos;
      continue;
    }

    // 2. Block comment `/* ... */`
    if (ch === '/' && next === '*') {
      flushRaw(pos);
      const bodyStart = pos + 2;
      const closeIdx = source.indexOf('*/', bodyStart);
      const bodyEnd = closeIdx >= 0 ? closeIdx : len;
      if (closeIdx < 0) {
        warnings.push('Unterminated SQL block comment.');
      }
      const bodyText = source.slice(bodyStart, bodyEnd);
      if (bodyText.length > 0) {
        segments.push({
          index: segIndex,
          text: bodyText,
          rawStart: bodyStart,
          rawEnd: bodyEnd,
          kind: 'sql-comment',
          applyEdits: (originalSource, localEdits) => {
            if (localEdits.length === 0) {
              return {
                replaceStart: bodyStart,
                replaceEnd: bodyEnd,
                text: originalSource.slice(bodyStart, bodyEnd),
              };
            }
            const safeEdits = localEdits.map((e) => ({
              ...e,
              replacement: e.replacement.replace(/\*\//g, '* /'),
            }));
            return {
              replaceStart: bodyStart,
              replaceEnd: bodyEnd,
              text: applyLocalEdits(bodyText, safeEdits),
            };
          },
          meta: { sqlStyle: 'block-comment' },
        });
        segIndex += 1;
      }
      pos = closeIdx >= 0 ? closeIdx + 2 : len;
      rawStart = pos;
      continue;
    }

    // 3. PostgreSQL E'...' C-escape string literal
    if (
      (ch === 'E' || ch === 'e') &&
      next === "'" &&
      (pos === 0 || !/[A-Za-z0-9_]/.test(source.charAt(pos - 1)))
    ) {
      flushRaw(pos);
      const tokenStart = pos;
      const ctxKey =
        (inValuesTuple ? insertColumns[valuesColIdx] : undefined) ??
        extractPrecedingSqlContextKey(source, pos);
      let cursor = pos + 2;
      const chars: string[] = [];
      const rawMap: number[] = [];
      let closed = false;

      while (cursor < len) {
        const c = source.charAt(cursor);
        if (c === '\\' && cursor + 1 < len) {
          const esc = source.charAt(cursor + 1);
          if (esc === 'n' || esc === 'r' || esc === 't' || esc === 'b' || esc === 'f' || esc === "'" || esc === '\\') {
            let dec = esc;
            if (esc === 'n') dec = '\n';
            else if (esc === 'r') dec = '\r';
            else if (esc === 't') dec = '\t';
            else if (esc === 'b') dec = '\b';
            else if (esc === 'f') dec = '\f';
            chars.push(dec);
            rawMap.push(cursor);
          } else {
            // Preserve hex/octal/unicode/unknown escapes verbatim (e.g. \x40, \u0040)
            chars.push('\\', esc);
            rawMap.push(cursor, cursor + 1);
          }
          cursor += 2;
          continue;
        }
        if (c === "'") {
          if (cursor + 1 < len && source.charAt(cursor + 1) === "'") {
            chars.push("'");
            rawMap.push(cursor);
            cursor += 2;
            continue;
          }
          rawMap.push(cursor);
          cursor += 1;
          closed = true;
          break;
        }
        chars.push(c);
        rawMap.push(cursor);
        cursor += 1;
      }

      if (!closed) {
        warnings.push('Unterminated SQL E-escape string literal.');
        rawMap.push(cursor);
      }

      const tokenEnd = cursor;
      const decodedText = chars.join('');
      const decodedToRaw = Int32Array.from(rawMap);

      if (decodedText.length > 0) {
        segments.push({
          index: segIndex,
          text: decodedText,
          rawStart: tokenStart,
          rawEnd: tokenEnd,
          decodedToRaw,
          ...(ctxKey !== undefined ? { contextKey: ctxKey } : {}),
          kind: 'sql-string',
          applyEdits: (originalSource, localEdits) => {
            if (localEdits.length === 0) {
              return {
                replaceStart: tokenStart,
                replaceEnd: tokenEnd,
                text: originalSource.slice(tokenStart, tokenEnd),
              };
            }
            // Patch only the edited raw spans via decodedToRaw so untouched escapes (e.g. \x40) stay verbatim!
            const rawToken = originalSource.slice(tokenStart, tokenEnd);
            const rawEdits: LocalTextEdit[] = [];
            for (let k = 0; k < localEdits.length; k += 1) {
              const edit = localEdits[k];
              if (!edit) continue;
              const dStart = Math.max(0, Math.min(decodedText.length, edit.start));
              const dEnd = Math.max(dStart, Math.min(decodedText.length, edit.end));
              const rStart = (decodedToRaw[dStart] ?? tokenStart + 2) - tokenStart;
              const rEnd = (decodedToRaw[dEnd] ?? Math.max(tokenStart + 2, tokenEnd - 1)) - tokenStart;
              rawEdits.push({
                start: rStart,
                end: rEnd,
                replacement: escapeSqlEscapeStringFragment(edit.replacement),
              });
            }
            return {
              replaceStart: tokenStart,
              replaceEnd: tokenEnd,
              text: applyTextEdits(rawToken, rawEdits),
            };
          },
          meta: { sqlStyle: 'escape' },
        });
        segIndex += 1;
      }

      pos = tokenEnd;
      rawStart = pos;
      continue;
    }

    // 4. Standard SQL single-quoted string `'...'`
    if (ch === "'") {
      flushRaw(pos);
      const tokenStart = pos;
      const ctxKey =
        (inValuesTuple ? insertColumns[valuesColIdx] : undefined) ??
        extractPrecedingSqlContextKey(source, pos);
      let cursor = pos + 1;
      const chars: string[] = [];
      const rawMap: number[] = [];
      let closed = false;

      while (cursor < len) {
        const c = source.charAt(cursor);
        if (c === "'") {
          if (cursor + 1 < len && source.charAt(cursor + 1) === "'") {
            chars.push("'");
            rawMap.push(cursor);
            cursor += 2;
            continue;
          }
          rawMap.push(cursor);
          cursor += 1;
          closed = true;
          break;
        }
        chars.push(c);
        rawMap.push(cursor);
        cursor += 1;
      }

      if (!closed) {
        warnings.push('Unterminated SQL single-quoted string literal.');
        rawMap.push(cursor);
      }

      const tokenEnd = cursor;
      const decodedText = chars.join('');
      const decodedToRaw = Int32Array.from(rawMap);

      if (decodedText.length > 0) {
        segments.push({
          index: segIndex,
          text: decodedText,
          rawStart: tokenStart,
          rawEnd: tokenEnd,
          decodedToRaw,
          ...(ctxKey !== undefined ? { contextKey: ctxKey } : {}),
          kind: 'sql-string',
          applyEdits: (originalSource, localEdits) => {
            if (localEdits.length === 0) {
              return {
                replaceStart: tokenStart,
                replaceEnd: tokenEnd,
                text: originalSource.slice(tokenStart, tokenEnd),
              };
            }
            const updated = applyLocalEdits(decodedText, localEdits);
            return {
              replaceStart: tokenStart,
              replaceEnd: tokenEnd,
              text: `'${updated.replace(/'/g, "''")}'`,
            };
          },
          meta: { sqlStyle: 'standard' },
        });
        segIndex += 1;
      }

      pos = tokenEnd;
      rawStart = pos;
      continue;
    }

    // 5. PostgreSQL dollar-quoted string `$tag$...$tag$` or `$$...$$`
    if (ch === '$') {
      const tagMatch = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(source.slice(pos, pos + 32));
      if (tagMatch) {
        const tag = tagMatch[0];
        const bodyStart = pos + tag.length;
        if (dollarTagIndex === null) {
          dollarTagIndex = buildDollarTagIndex(source);
        }
        const tagPositions = dollarTagIndex.get(tag);
        const closeIdx =
          tagPositions && tagPositions.length >= 2
            ? findNextTagPosition(tagPositions, bodyStart)
            : -1;
        if (closeIdx >= 0) {
          flushRaw(pos);
          const tokenStart = pos;
          const tokenEnd = closeIdx + tag.length;
          const ctxKey =
            (inValuesTuple ? insertColumns[valuesColIdx] : undefined) ??
            extractPrecedingSqlContextKey(source, pos);
          const bodyText = source.slice(bodyStart, closeIdx);
          if (bodyText.length > 0) {
            segments.push({
              index: segIndex,
              text: bodyText,
              rawStart: bodyStart,
              rawEnd: closeIdx,
              ...(ctxKey !== undefined ? { contextKey: ctxKey } : {}),
              kind: 'sql-string',
              applyEdits: (originalSource, localEdits) => {
                if (localEdits.length === 0) {
                  return {
                    replaceStart: tokenStart,
                    replaceEnd: tokenEnd,
                    text: originalSource.slice(tokenStart, tokenEnd),
                  };
                }
                const updated = applyLocalEdits(bodyText, localEdits);
                if (!updated.includes(tag)) {
                  return {
                    replaceStart: tokenStart,
                    replaceEnd: tokenEnd,
                    text: `${tag}${updated}${tag}`,
                  };
                }
                return {
                  replaceStart: tokenStart,
                  replaceEnd: tokenEnd,
                  text: `'${updated.replace(/'/g, "''")}'`,
                };
              },
              meta: { sqlStyle: 'dollar' },
            });
            segIndex += 1;
          }
          pos = tokenEnd;
          rawStart = pos;
          continue;
        }
      }
    }

    pos += 1;
  }

  flushRaw(len);
  return { segments, warnings };
}
