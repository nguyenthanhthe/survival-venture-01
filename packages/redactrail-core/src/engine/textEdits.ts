import type { LocalTextEdit } from '../types.js';

/**
 * Applies non-overlapping text edits in a single O(N + M log M) forward pass
 * using a chunk array + join('') instead of O(M * N) repeated string slicing.
 */
export function applyTextEdits(
  text: string,
  edits: ReadonlyArray<LocalTextEdit>,
): string {
  if (edits.length === 0) return text;
  if (edits.length === 1) {
    const e = edits[0]!;
    const start = Math.max(0, Math.min(text.length, e.start));
    const end = Math.max(start, Math.min(text.length, e.end));
    return text.slice(0, start) + e.replacement + text.slice(end);
  }
  const sorted = [...edits].sort((a, b) => a.start - b.start || a.end - b.end);
  const chunks: string[] = [];
  let cursor = 0;
  for (let i = 0; i < sorted.length; i += 1) {
    const e = sorted[i];
    if (!e) continue;
    const start = Math.max(cursor, Math.min(text.length, e.start));
    const end = Math.max(start, Math.min(text.length, e.end));
    if (start > cursor) {
      chunks.push(text.slice(cursor, start));
    }
    chunks.push(e.replacement);
    cursor = end;
  }
  if (cursor < text.length) {
    chunks.push(text.slice(cursor));
  }
  return chunks.join('');
}
