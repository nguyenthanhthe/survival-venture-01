import { LineIndex } from '../engine/lineIndex.js';
import { applyTextEdits } from '../engine/textEdits.js';
import type { FormatOption, InputFormat, LocalTextEdit, ParsedDocument, TextSegment } from '../types.js';
import { parseDelimitedDocument } from './delimitedParser.js';
import { detectFormat } from './detect.js';
import { parseEnvDocument } from './envParser.js';
import { scanJsonStringTokens } from './jsonLexer.js';
import { parseSqlDocument } from './sqlLexer.js';

function createRawSegment(source: string, start = 0, end = source.length, index = 0): TextSegment {
  const text = source.slice(start, end);
  return {
    index,
    text,
    rawStart: start,
    rawEnd: end,
    kind: 'raw',
    applyEdits: (originalSource: string, localEdits: ReadonlyArray<LocalTextEdit>) => {
      if (localEdits.length === 0) {
        return {
          replaceStart: start,
          replaceEnd: end,
          text: originalSource.slice(start, end),
        };
      }
      return {
        replaceStart: start,
        replaceEnd: end,
        text: applyTextEdits(text, localEdits),
      };
    },
  };
}

/**
 * Parses `source` into format-preserving `TextSegment`s using either auto-detection
 * or an explicit `format` override. Never mutates line endings; preserves BOM.
 */
export function parseDocument(
  source: string,
  formatOption: FormatOption = 'auto',
  fileName?: string,
): ParsedDocument {
  const detection = detectFormat(source, fileName);
  const format: InputFormat = formatOption === 'auto' ? detection.format : formatOption;
  const lineIndex = new LineIndex(source);
  const hasBom = source.charCodeAt(0) === 0xfeff;
  const parseWarnings: string[] = [];
  let segments: TextSegment[] = [];
  let parseFailed = false;

  const contentWithoutBom = hasBom ? source.slice(1) : source;
  const bomOffset = hasBom ? 1 : 0;

  switch (format) {
    case 'json': {
      try {
        JSON.parse(contentWithoutBom);
        segments = scanJsonStringTokens(contentWithoutBom, bomOffset, 0);
      } catch (err) {
        parseFailed = true;
        const msg = err instanceof Error ? err.message : 'Invalid JSON';
        parseWarnings.push(
          `Input is not valid JSON (${msg}); falling back to plain-text scan.`,
        );
        segments = source.length > 0 ? [createRawSegment(source, 0, source.length, 0)] : [];
      }
      break;
    }

    case 'har': {
      try {
        const parsed: unknown = JSON.parse(contentWithoutBom);
        const isPlainObj = (v: unknown): v is Record<string, unknown> =>
          typeof v === 'object' && v !== null && !Array.isArray(v);
        const validHar =
          isPlainObj(parsed) &&
          isPlainObj(parsed['log']) &&
          Array.isArray(parsed['log']['entries']);
        if (!validHar) {
          parseFailed = true;
          parseWarnings.push(
            'Input is valid JSON but does not contain a HAR 1.2 envelope ({ log: { entries: [] } }); falling back to JSON scan.',
          );
        }
        segments = scanJsonStringTokens(contentWithoutBom, bomOffset, 0);
      } catch (err) {
        parseFailed = true;
        const msg = err instanceof Error ? err.message : 'Invalid JSON';
        parseWarnings.push(
          `Input is not valid HAR (${msg}); falling back to plain-text scan.`,
        );
        segments = source.length > 0 ? [createRawSegment(source, 0, source.length, 0)] : [];
      }
      break;
    }

    case 'jsonl': {
      let pos = bomOffset;
      let lineNum = 1;
      let segIdx = 0;
      const len = source.length;
      while (pos < len) {
        let lineEnd = pos;
        while (lineEnd < len && source.charCodeAt(lineEnd) !== 0x0a && source.charCodeAt(lineEnd) !== 0x0d) {
          lineEnd += 1;
        }
        const lineText = source.slice(pos, lineEnd);
        if (lineText.trim().length > 0) {
          try {
            JSON.parse(lineText);
            const lineSegments = scanJsonStringTokens(lineText, pos, segIdx);
            segments.push(...lineSegments);
            segIdx += lineSegments.length;
          } catch {
            parseFailed = true;
            parseWarnings.push(`Line ${lineNum} is not valid JSON; scanned as plain text.`);
            segments.push(createRawSegment(source, pos, lineEnd, segIdx));
            segIdx += 1;
          }
        }
        if (lineEnd < len && source.charCodeAt(lineEnd) === 0x0d && source.charCodeAt(lineEnd + 1) === 0x0a) {
          pos = lineEnd + 2;
        } else if (lineEnd < len) {
          pos = lineEnd + 1;
        } else {
          pos = len;
        }
        lineNum += 1;
      }
      break;
    }

    case 'csv': {
      const parsed = parseDelimitedDocument(source, ',');
      segments = parsed.segments;
      parseWarnings.push(...parsed.warnings);
      if (parsed.warnings.length > 0) parseFailed = true;
      break;
    }

    case 'tsv': {
      const parsed = parseDelimitedDocument(source, '\t');
      segments = parsed.segments;
      parseWarnings.push(...parsed.warnings);
      if (parsed.warnings.length > 0) parseFailed = true;
      break;
    }

    case 'env': {
      const parsed = parseEnvDocument(source);
      segments = parsed.segments;
      parseWarnings.push(...parsed.warnings);
      if (parsed.warnings.length > 0) parseFailed = true;
      break;
    }

    case 'sql': {
      const parsed = parseSqlDocument(source);
      segments = parsed.segments;
      parseWarnings.push(...parsed.warnings);
      if (parsed.warnings.length > 0) parseFailed = true;
      break;
    }

    case 'log':
    case 'text':
    default: {
      segments = source.length > 0 ? [createRawSegment(source, 0, source.length, 0)] : [];
      break;
    }
  }

  return {
    format,
    detectedFormat: detection.format,
    detectionConfidence: detection.confidence,
    detectionReason: detection.reason,
    lineEnding: lineIndex.lineEnding,
    hasBom,
    segments,
    parseWarnings,
    parseFailed,
  };
}
