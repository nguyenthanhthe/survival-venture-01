import { applyTextEdits } from '../engine/textEdits.js';
import type { LocalTextEdit, TextSegment } from '../types.js';

type ContainerFrame =
  | { type: 'object'; expectKey: boolean; lastKey?: string }
  | { type: 'array'; index: number };

function escapeJsonStringFragment(value: string): string {
  return JSON.stringify(value).slice(1, -1);
}

class JsonStringSegment implements TextSegment {
  readonly index: number;
  readonly text: string;
  readonly rawStart: number;
  readonly rawEnd: number;
  readonly contextKey?: string;
  readonly kind: 'json-key' | 'json-string';
  readonly meta?: {
    jsonPath?: ReadonlyArray<string | number>;
    jsonPathKey?: string;
  };
  private cachedDecodedToRaw: Int32Array | undefined;
  private readonly hasEscapes: boolean;

  constructor(
    index: number,
    text: string,
    rawStart: number,
    rawEnd: number,
    kind: 'json-key' | 'json-string',
    escapedDecodedToRaw: Int32Array | undefined,
    contextKey: string | undefined,
    meta: { jsonPath?: ReadonlyArray<string | number>; jsonPathKey?: string } | undefined,
  ) {
    this.index = index;
    this.text = text;
    this.rawStart = rawStart;
    this.rawEnd = rawEnd;
    this.kind = kind;
    this.cachedDecodedToRaw = escapedDecodedToRaw;
    this.hasEscapes = escapedDecodedToRaw !== undefined;
    if (contextKey !== undefined) this.contextKey = contextKey;
    if (meta !== undefined) this.meta = meta;
  }

  get decodedToRaw(): Int32Array {
    if (this.cachedDecodedToRaw === undefined) {
      const n = this.text.length;
      const arr = new Int32Array(n + 1);
      const firstRaw = this.rawStart + 1;
      for (let k = 0; k <= n; k += 1) {
        arr[k] = firstRaw + k;
      }
      this.cachedDecodedToRaw = arr;
    }
    return this.cachedDecodedToRaw;
  }

  applyEdits(
    originalSource: string,
    localEdits: ReadonlyArray<LocalTextEdit>,
  ): { replaceStart: number; replaceEnd: number; text: string } {
    if (localEdits.length === 0) {
      return {
        replaceStart: this.rawStart,
        replaceEnd: this.rawEnd,
        text: originalSource.slice(this.rawStart, this.rawEnd),
      };
    }
    const rawToken = originalSource.slice(this.rawStart, this.rawEnd);
    const rawEdits: LocalTextEdit[] = [];
    const map = this.hasEscapes ? this.cachedDecodedToRaw : undefined;
    for (let k = 0; k < localEdits.length; k += 1) {
      const edit = localEdits[k];
      if (!edit) continue;
      const dStart = Math.max(0, Math.min(this.text.length, edit.start));
      const dEnd = Math.max(dStart, Math.min(this.text.length, edit.end));
      const rStart =
        map !== undefined
          ? (map[dStart] ?? this.rawStart + 1) - this.rawStart
          : 1 + dStart;
      const rEnd =
        map !== undefined
          ? (map[dEnd] ?? this.rawEnd - 1) - this.rawStart
          : 1 + dEnd;
      rawEdits.push({
        start: rStart,
        end: rEnd,
        replacement: escapeJsonStringFragment(edit.replacement),
      });
    }
    return {
      replaceStart: this.rawStart,
      replaceEnd: this.rawEnd,
      text: applyTextEdits(rawToken, rawEdits),
    };
  }
}

/**
 * Single-pass O(N) RFC 8259 JSON string-token lexer.
 * Emits a TextSegment for every string key and string value with exact `decodedToRaw`
 * coordinate mapping, bounded `jsonPath`/`jsonPathKey`, and O(1) `contextKey` (nearest object property).
 */
export function scanJsonStringTokens(
  source: string,
  baseOffset = 0,
  startSegmentIndex = 0,
): TextSegment[] {
  const segments: TextSegment[] = [];
  const stack: ContainerFrame[] = [];
  let segIndex = startSegmentIndex;
  let pos = 0;
  const len = source.length;
  const MAX_MATERIALIZED_PATH_DEPTH = 16;

  while (pos < len) {
    const c = source.charCodeAt(pos);

    // Whitespace
    if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
      pos += 1;
      continue;
    }

    if (c === 0x7b /* '{' */) {
      stack.push({ type: 'object', expectKey: true });
      pos += 1;
      continue;
    }

    if (c === 0x7d /* '}' */) {
      if (stack.length > 0) stack.pop();
      pos += 1;
      continue;
    }

    if (c === 0x5b /* '[' */) {
      stack.push({ type: 'array', index: 0 });
      pos += 1;
      continue;
    }

    if (c === 0x5d /* ']' */) {
      if (stack.length > 0) stack.pop();
      pos += 1;
      continue;
    }

    if (c === 0x3a /* ':' */) {
      const top = stack[stack.length - 1];
      if (top && top.type === 'object') {
        top.expectKey = false;
      }
      pos += 1;
      continue;
    }

    if (c === 0x2c /* ',' */) {
      const top = stack[stack.length - 1];
      if (top) {
        if (top.type === 'object') {
          top.expectKey = true;
          delete top.lastKey;
        } else {
          top.index += 1;
        }
      }
      pos += 1;
      continue;
    }

    if (c === 0x22 /* '"' */) {
      const tokenStart = pos;
      pos += 1; // opening quote
      const contentStart = pos;

      // Fast path: scan unescaped JSON string directly without intermediate char/offset arrays
      let hasEscape = false;
      while (pos < len) {
        const ch = source.charCodeAt(pos);
        if (ch === 0x22 /* '"' */) {
          break;
        }
        if (ch === 0x5c /* '\\' */) {
          hasEscape = true;
          break;
        }
        pos += 1;
      }

      let decodedText: string;
      let escapedDecodedToRaw: Int32Array | undefined;

      if (!hasEscape) {
        decodedText = source.slice(contentStart, pos);
        if (pos < len && source.charCodeAt(pos) === 0x22) {
          pos += 1; // closing quote
        }
      } else {
        const decodedChars: string[] = [];
        const rawMap: number[] = [];
        for (let i = contentStart; i < pos; i += 1) {
          decodedChars.push(source.charAt(i));
          rawMap.push(baseOffset + i);
        }

        while (pos < len) {
          const ch = source.charCodeAt(pos);
          if (ch === 0x22 /* '"' */) {
            rawMap.push(baseOffset + pos);
            pos += 1; // closing quote
            break;
          }
          if (ch === 0x5c /* '\\' */ && pos + 1 < len) {
            const escStart = pos;
            const esc = source.charAt(pos + 1);
            if (esc === 'u' && pos + 5 < len && /^[0-9a-fA-F]{4}$/.test(source.slice(pos + 2, pos + 6))) {
              const code = parseInt(source.slice(pos + 2, pos + 6), 16);
              decodedChars.push(String.fromCharCode(code));
              rawMap.push(baseOffset + escStart);
              pos += 6;
            } else {
              let decoded = esc;
              switch (esc) {
                case '"':
                  decoded = '"';
                  break;
                case '\\':
                  decoded = '\\';
                  break;
                case '/':
                  decoded = '/';
                  break;
                case 'b':
                  decoded = '\b';
                  break;
                case 'f':
                  decoded = '\f';
                  break;
                case 'n':
                  decoded = '\n';
                  break;
                case 'r':
                  decoded = '\r';
                  break;
                case 't':
                  decoded = '\t';
                  break;
                default:
                  decoded = esc;
                  break;
              }
              decodedChars.push(decoded);
              rawMap.push(baseOffset + escStart);
              pos += 2;
            }
          } else {
            decodedChars.push(source.charAt(pos));
            rawMap.push(baseOffset + pos);
            pos += 1;
          }
        }

        decodedText = decodedChars.join('');
        if (rawMap.length === decodedText.length) {
          rawMap.push(baseOffset + Math.max(tokenStart + 1, pos - 1));
        }
        escapedDecodedToRaw = Int32Array.from(rawMap);
      }

      const tokenEnd = pos;
      const top = stack[stack.length - 1];
      const isKey = top !== undefined && top.type === 'object' && top.expectKey;
      const contextKey = !isKey && top?.type === 'object' ? top.lastKey : undefined;

      let meta: { jsonPath?: ReadonlyArray<string | number>; jsonPathKey?: string } | undefined;
      if (stack.length <= MAX_MATERIALIZED_PATH_DEPTH) {
        const jsonPath: Array<string | number> = [];
        for (let i = 0; i < stack.length; i += 1) {
          const frame = stack[i];
          if (!frame) continue;
          if (frame.type === 'object') {
            if (i === stack.length - 1 && isKey) {
              jsonPath.push(decodedText);
            } else if (frame.lastKey !== undefined) {
              jsonPath.push(frame.lastKey);
            }
          } else {
            jsonPath.push(frame.index);
          }
        }
        meta = {
          jsonPath,
          jsonPathKey: jsonPath.join('.'),
        };
      } else if (contextKey !== undefined) {
        meta = { jsonPathKey: contextKey };
      }

      if (isKey && top && top.type === 'object') {
        top.lastKey = decodedText;
      }

      segments.push(
        new JsonStringSegment(
          segIndex,
          decodedText,
          baseOffset + tokenStart,
          baseOffset + tokenEnd,
          isKey ? 'json-key' : 'json-string',
          escapedDecodedToRaw,
          contextKey,
          meta,
        ),
      );
      segIndex += 1;
      continue;
    }

    // Numbers, booleans, null
    pos += 1;
  }

  return segments;
}
