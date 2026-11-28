import { applyTextEdits } from '../engine/textEdits.js';
import type { LocalTextEdit, TextSegment } from '../types.js';

export interface ParsedDelimitedResult {
  rows: string[][];
  segments: TextSegment[];
  warnings: string[];
}

/**
 * Linear O(N) RFC-4180 CSV / TSV state-machine parser with exact `decodedToRaw`
 * coordinate mapping, multiline quoted cell support, header `contextKey` propagation,
 * and guaranteed RFC-4180 format-preserving re-quoting on edit.
 */
export function parseDelimitedDocument(
  source: string,
  delimiter: ',' | '\t',
  maxPreviewRows?: number,
): ParsedDelimitedResult {
  const delimCode = delimiter.charCodeAt(0);
  const len = source.length;
  const rows: string[][] = [];
  const segments: TextSegment[] = [];
  const warnings: string[] = [];

  let pos = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  let rowIdx = 0;
  let colIdx = 0;
  let currentRow: string[] = [];
  let segIndex = 0;
  const headers: string[] = [];

  while (pos <= len) {
    if (maxPreviewRows !== undefined && rows.length >= maxPreviewRows) {
      break;
    }

    // Check if we're at EOF with no pending row
    if (pos === len) {
      if (colIdx > 0 || currentRow.length > 0) {
        rows.push(currentRow);
      }
      break;
    }

    const cellStart = pos;
    let decoded = '';
    let wasQuoted = false;
    let decodedToRaw: Int32Array | undefined;
    let cellEnd = pos;

    let trailingStart = pos;
    let trailingEnd = pos;

    if (source.charCodeAt(pos) === 0x22 /* '"' */) {
      wasQuoted = true;
      pos += 1; // opening quote
      const chars: string[] = [];
      const rawMap: number[] = [];
      let closed = false;

      while (pos < len) {
        const c = source.charCodeAt(pos);
        if (c === 0x22 /* '"' */) {
          if (pos + 1 < len && source.charCodeAt(pos + 1) === 0x22) {
            chars.push('"');
            rawMap.push(pos);
            pos += 2;
          } else {
            rawMap.push(pos);
            pos += 1; // closing quote
            closed = true;
            break;
          }
        } else {
          chars.push(source.charAt(pos));
          rawMap.push(pos);
          pos += 1;
        }
      }

      if (!closed) {
        warnings.push(`Unclosed quoted ${delimiter === '\t' ? 'TSV' : 'CSV'} field at row ${rowIdx + 1}, col ${colIdx + 1}.`);
        rawMap.push(pos);
      }

      cellEnd = pos;
      trailingStart = pos;
      // Consume any stray trailing horizontal chars before delimiter/newline without dropping them
      while (pos < len) {
        const c = source.charCodeAt(pos);
        if (c === delimCode || c === 0x0a || c === 0x0d) break;
        pos += 1;
      }
      trailingEnd = pos;

      decoded = chars.join('');
      decodedToRaw = Int32Array.from(rawMap);
    } else {
      const startUnquoted = pos;
      while (pos < len) {
        const c = source.charCodeAt(pos);
        if (c === delimCode || c === 0x0a || c === 0x0d) break;
        pos += 1;
      }
      cellEnd = pos;
      decoded = source.slice(startUnquoted, cellEnd);
    }

    currentRow.push(decoded);
    if (rowIdx === 0) {
      headers.push(decoded.trim());
    }

    const headerName = rowIdx >= 1 ? headers[colIdx] : undefined;
    const capturedRow = rowIdx;
    const capturedCol = colIdx;

    if (maxPreviewRows === undefined && decoded.length > 0) {
      const rawStart = cellStart;
      const rawEnd = cellEnd;
      const cellDecoded = decoded;
      const quotedFlag = wasQuoted;

      segments.push({
        index: segIndex,
        text: cellDecoded,
        rawStart,
        rawEnd,
        ...(decodedToRaw !== undefined ? { decodedToRaw } : {}),
        ...(headerName !== undefined && headerName.length > 0 ? { contextKey: headerName } : {}),
        kind: 'csv-cell',
        applyEdits: (
          originalSource: string,
          localEdits: ReadonlyArray<LocalTextEdit>,
        ) => {
          if (localEdits.length === 0) {
            return {
              replaceStart: rawStart,
              replaceEnd: rawEnd,
              text: originalSource.slice(rawStart, rawEnd),
            };
          }
          const updated = applyTextEdits(cellDecoded, localEdits);
          const needsQuoting =
            quotedFlag ||
            updated.includes(delimiter) ||
            updated.includes('"') ||
            updated.includes('\n') ||
            updated.includes('\r');
          const encoded = needsQuoting ? `"${updated.replace(/"/g, '""')}"` : updated;
          return {
            replaceStart: rawStart,
            replaceEnd: rawEnd,
            text: encoded,
          };
        },
        meta: {
          csvRow: capturedRow,
          csvCol: capturedCol,
          csvWasQuoted: quotedFlag,
        },
      });
      segIndex += 1;
    }

    if (maxPreviewRows === undefined && trailingEnd > trailingStart) {
      const tStart = trailingStart;
      const tEnd = trailingEnd;
      const trailingText = source.slice(tStart, tEnd);
      if (trailingText.trim().length > 0) {
        segments.push({
          index: segIndex,
          text: trailingText,
          rawStart: tStart,
          rawEnd: tEnd,
          ...(headerName !== undefined && headerName.length > 0 ? { contextKey: headerName } : {}),
          kind: 'raw',
          applyEdits: (
            originalSource: string,
            localEdits: ReadonlyArray<LocalTextEdit>,
          ) => {
            if (localEdits.length === 0) {
              return {
                replaceStart: tStart,
                replaceEnd: tEnd,
                text: originalSource.slice(tStart, tEnd),
              };
            }
            return {
              replaceStart: tStart,
              replaceEnd: tEnd,
              text: applyTextEdits(trailingText, localEdits),
            };
          },
          meta: {
            csvRow: capturedRow,
            csvCol: capturedCol,
            csvWasQuoted: false,
          },
        });
        segIndex += 1;
      }
    }

    // Check what terminated the cell
    if (pos < len) {
      const term = source.charCodeAt(pos);
      if (term === delimCode) {
        pos += 1;
        colIdx += 1;
        // If EOF immediately follows a trailing delimiter, record the trailing empty cell
        if (pos === len) {
          currentRow.push('');
          rows.push(currentRow);
          break;
        }
        continue;
      }
      if (term === 0x0d) {
        pos += 1;
        if (pos < len && source.charCodeAt(pos) === 0x0a) {
          pos += 1;
        }
      } else if (term === 0x0a) {
        pos += 1;
      }
      rows.push(currentRow);
      currentRow = [];
      rowIdx += 1;
      colIdx = 0;
      if (pos === len) break;
    } else {
      rows.push(currentRow);
      break;
    }
  }

  return { rows, segments, warnings };
}
