import { normalizeRepoPath } from './escape.js';

const CONTEXT_LINES = 3;
const MAX_MYERS_D = 2048;

interface DiffOp {
  type: 'equal' | 'delete' | 'insert';
  text: string;
}

interface NumberedOp extends DiffOp {
  oldLn: number;
  newLn: number;
}

/**
 * Splits text strictly on LF ("\n"), retaining the trailing "\n" (and any preceding "\r")
 * inside each line token so CRLF lines and missing trailing newlines diff byte-for-byte
 * for `git apply` compatibility.
 */
function splitLinesWithEol(text: string): string[] {
  if (text.length === 0) return [];
  const lines: string[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 0x0a) {
      lines.push(text.slice(start, i + 1));
      start = i + 1;
    }
  }
  if (start < text.length) {
    lines.push(text.slice(start));
  }
  return lines;
}

function backtrackMyers(
  a: readonly string[],
  b: readonly string[],
  trace: readonly Int32Array[],
  finalD: number,
): DiffOp[] {
  const reversedOps: DiffOp[] = [];
  let x = a.length;
  let y = b.length;

  for (let step = finalD; step >= 1; step -= 1) {
    const prevSnap = trace[step - 1];
    if (!prevSnap) break;
    const prevOffset = step - 1;
    const k = x - y;

    let prevK: number;
    if (
      k === -step ||
      (k !== step && (prevSnap[k - 1 + prevOffset] ?? -1) < (prevSnap[k + 1 + prevOffset] ?? -1))
    ) {
      prevK = k + 1;
    } else {
      prevK = k - 1;
    }

    const prevX = prevSnap[prevK + prevOffset] ?? 0;
    const prevY = prevX - prevK;

    while (x > prevX && y > prevY) {
      const equalLine = a[x - 1];
      if (equalLine !== undefined) {
        reversedOps.push({ type: 'equal', text: equalLine });
      }
      x -= 1;
      y -= 1;
    }

    if (x === prevX) {
      const insLine = b[prevY];
      if (insLine !== undefined) {
        reversedOps.push({ type: 'insert', text: insLine });
      }
    } else {
      const delLine = a[prevX];
      if (delLine !== undefined) {
        reversedOps.push({ type: 'delete', text: delLine });
      }
    }

    x = prevX;
    y = prevY;
  }

  while (x > 0 && y > 0) {
    const equalLine = a[x - 1];
    if (equalLine !== undefined) {
      reversedOps.push({ type: 'equal', text: equalLine });
    }
    x -= 1;
    y -= 1;
  }

  reversedOps.reverse();
  return reversedOps;
}

/**
 * Myers O(ND) shortest-edit-script on trimmed differing interior slices with integer line IDs,
 * exact O(N + M) optimal fast path when slices share zero lines, compact active-slice trace,
 * and bounded linear-time fallback for giant diffs (d > MAX_MYERS_D).
 */
function computeMyersOps(a: readonly string[], b: readonly string[]): DiffOp[] {
  const n = a.length;
  const m = b.length;

  if (n === 0) {
    return b.map((text) => ({ type: 'insert', text }));
  }
  if (m === 0) {
    return a.map((text) => ({ type: 'delete', text }));
  }

  const buildFallback = (): DiffOp[] => {
    const out: DiffOp[] = [];
    for (const text of a) {
      out.push({ type: 'delete', text });
    }
    for (const text of b) {
      out.push({ type: 'insert', text });
    }
    return out;
  };

  if (Math.abs(n - m) > MAX_MYERS_D) {
    return buildFallback();
  }

  // Map lines to compact integer IDs so inner snake comparisons are O(1) Int32 comparisons,
  // and detect disjoint slices (zero common lines) in O(N + M) where delete-all + insert-all
  // is mathematically exact and optimal.
  const lineToId = new Map<string, number>();
  const aIds = new Int32Array(n);
  let nextId = 1;
  for (let i = 0; i < n; i += 1) {
    const line = a[i] ?? '';
    let id = lineToId.get(line);
    if (id === undefined) {
      id = nextId;
      nextId += 1;
      lineToId.set(line, id);
    }
    aIds[i] = id;
  }

  const bIds = new Int32Array(m);
  let hasCommonLine = false;
  for (let j = 0; j < m; j += 1) {
    const line = b[j] ?? '';
    const existing = lineToId.get(line);
    if (existing !== undefined) {
      hasCommonLine = true;
      bIds[j] = existing;
    } else {
      bIds[j] = 0;
    }
  }

  if (!hasCommonLine) {
    return buildFallback();
  }

  const limit = Math.min(n + m, MAX_MYERS_D);
  const offset = limit + 1;
  const v = new Int32Array(2 * limit + 3).fill(-1);
  v[offset + 1] = 0;

  const trace: Int32Array[] = [];

  for (let d = 0; d <= limit; d += 1) {
    const snap = new Int32Array(2 * d + 1);

    for (let k = -d; k <= d; k += 2) {
      const idx = offset + k;
      const left = v[idx - 1] ?? -1;
      const up = v[idx + 1] ?? -1;
      let x = k === -d || (k !== d && left < up) ? up : left + 1;
      let y = x - k;

      while (x < n && y < m && aIds[x] === bIds[y]) {
        x += 1;
        y += 1;
      }

      v[idx] = x;
      snap[k + d] = x;

      if (x >= n && y >= m) {
        trace.push(snap);
        return backtrackMyers(a, b, trace, d);
      }
    }

    trace.push(snap);
  }

  // Bounded O(N + M) fallback when edit distance exceeds MAX_MYERS_D:
  // still produces a 100% valid git-apply-compatible unified diff.
  return buildFallback();
}

/**
 * Reorders every contiguous run of non-equal edits so deletes appear before inserts,
 * matching canonical `git diff` output.
 */
function normalizeDeleteBeforeInsert(ops: readonly DiffOp[]): DiffOp[] {
  const out: DiffOp[] = [];
  let i = 0;
  while (i < ops.length) {
    const op = ops[i];
    if (!op) break;
    if (op.type === 'equal') {
      out.push(op);
      i += 1;
      continue;
    }
    const deletes: DiffOp[] = [];
    const inserts: DiffOp[] = [];
    while (i < ops.length) {
      const cur = ops[i];
      if (!cur || cur.type === 'equal') break;
      if (cur.type === 'delete') {
        deletes.push(cur);
      } else {
        inserts.push(cur);
      }
      i += 1;
    }
    out.push(...deletes, ...inserts);
  }
  return out;
}

/**
 * Generates an authentic, `git apply`-compatible Myers O(ND) unified diff with 3-line context,
 * adjacent hunk merging, CRLF preservation, and byte-exact `\ No newline at end of file` markers.
 * Returns "" when original === updated.
 */
export function createUnifiedDiff(fileName: string, original: string, updated: string): string {
  if (original === updated) {
    return '';
  }

  const cleanFile = normalizeRepoPath(fileName, 'file');
  const aAll = splitLinesWithEol(original);
  const bAll = splitLinesWithEol(updated);

  let prefix = 0;
  const minLen = Math.min(aAll.length, bAll.length);
  while (prefix < minLen && aAll[prefix] === bAll[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  const maxSuffix = minLen - prefix;
  while (
    suffix < maxSuffix &&
    aAll[aAll.length - 1 - suffix] === bAll[bAll.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const aMid = aAll.slice(prefix, aAll.length - suffix);
  const bMid = bAll.slice(prefix, bAll.length - suffix);

  const rawOps: DiffOp[] = [];
  for (let i = 0; i < prefix; i += 1) {
    const line = aAll[i];
    if (line !== undefined) rawOps.push({ type: 'equal', text: line });
  }
  rawOps.push(...computeMyersOps(aMid, bMid));
  for (let i = aAll.length - suffix; i < aAll.length; i += 1) {
    const line = aAll[i];
    if (line !== undefined) rawOps.push({ type: 'equal', text: line });
  }

  const normalizedOps = normalizeDeleteBeforeInsert(rawOps);

  const numbered: NumberedOp[] = [];
  let oldLn = 1;
  let newLn = 1;
  for (const op of normalizedOps) {
    numbered.push({ ...op, oldLn, newLn });
    if (op.type === 'equal') {
      oldLn += 1;
      newLn += 1;
    } else if (op.type === 'delete') {
      oldLn += 1;
    } else {
      newLn += 1;
    }
  }

  const hunkRanges: Array<{ start: number; end: number }> = [];
  for (let i = 0; i < numbered.length; i += 1) {
    const op = numbered[i];
    if (!op || op.type === 'equal') continue;
    const start = Math.max(0, i - CONTEXT_LINES);
    const end = Math.min(numbered.length, i + CONTEXT_LINES + 1);
    const prev = hunkRanges[hunkRanges.length - 1];
    if (prev && start <= prev.end) {
      prev.end = Math.max(prev.end, end);
    } else {
      hunkRanges.push({ start, end });
    }
  }

  if (hunkRanges.length === 0) {
    return '';
  }

  const chunks: string[] = [`--- a/${cleanFile}\n+++ b/${cleanFile}\n`];

  for (const range of hunkRanges) {
    const slice = numbered.slice(range.start, range.end);
    const first = slice[0];
    if (!first) continue;

    let oldCount = 0;
    let newCount = 0;
    for (const op of slice) {
      if (op.type === 'equal') {
        oldCount += 1;
        newCount += 1;
      } else if (op.type === 'delete') {
        oldCount += 1;
      } else {
        newCount += 1;
      }
    }

    const oldStart = oldCount === 0 ? first.oldLn - 1 : first.oldLn;
    const newStart = newCount === 0 ? first.newLn - 1 : first.newLn;
    chunks.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@\n`);

    for (const op of slice) {
      const marker = op.type === 'equal' ? ' ' : op.type === 'delete' ? '-' : '+';
      if (op.text.endsWith('\n')) {
        chunks.push(`${marker}${op.text}`);
      } else {
        chunks.push(`${marker}${op.text}\n\\ No newline at end of file\n`);
      }
    }
  }

  return chunks.join('');
}
