import type { LineColumn, SpanLocation } from '../types.js';

const BYTE_CHECKPOINT_SHIFT = 10; // 1024 UTF-16 code units per checkpoint
const BYTE_CHECKPOINT_SIZE = 1 << BYTE_CHECKPOINT_SHIFT;

function codeUnitUtf8Bytes(text: string, i: number): number {
  const c = text.charCodeAt(i);
  if (c < 0x80) return 1;
  if (c < 0x800) return 2;
  if (c >= 0xd800 && c <= 0xdbff) {
    if (i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) return 4;
    }
    return 3; // lone high surrogate -> U+FFFD (3 UTF-8 bytes)
  }
  if (c >= 0xdc00 && c <= 0xdfff) {
    if (i > 0) {
      const prev = text.charCodeAt(i - 1);
      if (prev >= 0xd800 && prev <= 0xdbff) return 0;
    }
    return 3; // lone low surrogate -> U+FFFD
  }
  return 3;
}

/**
 * O(N) build, O(log L) line/column lookup, and O(1) bounded UTF-8 byte offset index.
 * Preserves exact original CRLF/LF/CR offsets without mutating input text.
 */
export class LineIndex {
  readonly text: string;
  readonly length: number;
  readonly lineStarts: readonly number[];
  readonly isPureAscii: boolean;
  readonly lineEnding: '\r\n' | '\n';
  private readonly blockByteStarts: Uint32Array | null;

  constructor(text: string) {
    this.text = text;
    this.length = text.length;

    const starts: number[] = [0];
    let ascii = true;
    let crlfCount = 0;
    let lfCount = 0;

    for (let i = 0; i < text.length; i += 1) {
      const c = text.charCodeAt(i);
      if (c >= 0x80) {
        ascii = false;
      }
      if (c === 0x0a) {
        lfCount += 1;
        starts.push(i + 1);
      } else if (c === 0x0d) {
        if (i + 1 < text.length && text.charCodeAt(i + 1) === 0x0a) {
          crlfCount += 1;
          i += 1;
          starts.push(i + 1);
        } else {
          starts.push(i + 1);
        }
      }
    }

    this.lineStarts = starts;
    this.isPureAscii = ascii;
    this.lineEnding = crlfCount > 0 && crlfCount >= lfCount ? '\r\n' : '\n';

    if (ascii) {
      this.blockByteStarts = null;
    } else {
      const blockCount = (text.length >>> BYTE_CHECKPOINT_SHIFT) + 1;
      const checkpoints = new Uint32Array(blockCount);
      let byteAcc = 0;
      for (let i = 0; i < text.length; i += 1) {
        if ((i & (BYTE_CHECKPOINT_SIZE - 1)) === 0) {
          checkpoints[i >>> BYTE_CHECKPOINT_SHIFT] = byteAcc;
        }
        byteAcc += codeUnitUtf8Bytes(text, i);
      }
      if ((text.length & (BYTE_CHECKPOINT_SIZE - 1)) === 0 && (text.length >>> BYTE_CHECKPOINT_SHIFT) < blockCount) {
        checkpoints[text.length >>> BYTE_CHECKPOINT_SHIFT] = byteAcc;
      }
      this.blockByteStarts = checkpoints;
    }
  }

  get lineCount(): number {
    return this.lineStarts.length;
  }

  positionAt(offset: number): LineColumn {
    const clamped = Number.isFinite(offset)
      ? Math.max(0, Math.min(this.length, Math.floor(offset)))
      : 0;
    let lo = 0;
    let hi = this.lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >>> 1;
      if ((this.lineStarts[mid] ?? 0) <= clamped) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    return {
      line: lo + 1,
      column: clamped - (this.lineStarts[lo] ?? 0) + 1,
    };
  }

  offsetToLineCol(offset: number): LineColumn {
    return this.positionAt(offset);
  }

  byteOffsetAt(offset: number): number {
    const clamped = Number.isFinite(offset)
      ? Math.max(0, Math.min(this.length, Math.floor(offset)))
      : 0;
    if (this.isPureAscii || this.blockByteStarts === null) {
      return clamped;
    }
    const blockIdx = clamped >>> BYTE_CHECKPOINT_SHIFT;
    let bytePos = this.blockByteStarts[blockIdx] ?? 0;
    const startIdx = blockIdx << BYTE_CHECKPOINT_SHIFT;
    for (let i = startIdx; i < clamped; i += 1) {
      bytePos += codeUnitUtf8Bytes(this.text, i);
    }
    return bytePos;
  }

  spanToLocation(start: number, end: number): SpanLocation {
    const safeStart = Math.max(0, Math.min(this.length, Math.floor(start)));
    const safeEnd = Math.max(safeStart, Math.min(this.length, Math.floor(end)));
    const startPos = this.positionAt(safeStart);
    const endPos = this.positionAt(safeEnd);
    return {
      start: safeStart,
      end: safeEnd,
      byteStart: this.byteOffsetAt(safeStart),
      byteEnd: this.byteOffsetAt(safeEnd),
      line: startPos.line,
      column: startPos.column,
      endLine: endPos.line,
      endColumn: endPos.column,
    };
  }

  getLineStartOffset(line: number): number {
    const clamped = Math.max(1, Math.min(this.lineStarts.length, Math.floor(line)));
    return this.lineStarts[clamped - 1] ?? 0;
  }

  getLineEndOffset(line: number): number {
    const clamped = Math.max(1, Math.min(this.lineStarts.length, Math.floor(line)));
    const lineStart = this.lineStarts[clamped - 1] ?? 0;
    const rawEnd =
      clamped < this.lineStarts.length
        ? (this.lineStarts[clamped] ?? this.length)
        : this.length;
    let end = rawEnd;
    if (end > lineStart && this.text.charCodeAt(end - 1) === 0x0a) {
      end -= 1;
    }
    if (end > lineStart && this.text.charCodeAt(end - 1) === 0x0d) {
      end -= 1;
    }
    return end;
  }

  getLineText(line: number): string {
    const start = this.getLineStartOffset(line);
    const end = this.getLineEndOffset(line);
    return this.text.slice(start, end);
  }
}
