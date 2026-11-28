import { applyTextEdits } from '../engine/textEdits.js';
import type { LocalTextEdit, TextSegment } from '../types.js';

export interface ParsedEnvSummary {
  segments: TextSegment[];
  warnings: string[];
  assignmentCount: number;
  nonCommentEntryCount: number;
  uppercaseKeyCount: number;
  hasExportPrefix: boolean;
  logfmtLineCount: number;
}

const LOGFMT_KEY_PREFIX_RE = /^(?:time|ts|t|timestamp|level|lvl|severity|msg|logger|service)=/i;
const STRICT_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const BARE_CRED_URI_EQ_RE =
  /^(?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|cloudinary):\/\/[^\s/?#@]*=[^\s/?#]*@/i;
const INTERIOR_EQ_PROVIDER_PREFIX_RE =
  /(?:^|[^A-Za-z0-9])(?:ATATT3xFfGF0[A-Za-z0-9_+-]{40,}|sntry[su]_[A-Za-z0-9+_/-]{24,}|ops_eyJ[A-Za-z0-9+_/-]{40,}|glc_eyJ[A-Za-z0-9+_/-]{20,})/;

function isLogfmtLine(trimmedLine: string): boolean {
  if (!LOGFMT_KEY_PREFIX_RE.test(trimmedLine)) return false;
  let pairCount = 0;
  let inSingle = false;
  let inDouble = false;
  let tokenStart = 0;

  const inspectToken = (tok: string) => {
    if (/^[A-Za-z_][A-Za-z0-9_.-]*=.+/.test(tok)) {
      pairCount += 1;
    }
  };

  for (let i = 0; i < trimmedLine.length; i += 1) {
    const ch = trimmedLine.charAt(i);
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === ' ' || ch === '\t') {
      if (i > tokenStart) {
        inspectToken(trimmedLine.slice(tokenStart, i));
      }
      tokenStart = i + 1;
    }
  }
  if (trimmedLine.length > tokenStart) {
    inspectToken(trimmedLine.slice(tokenStart));
  }
  return pairCount >= 2;
}

function escapeEnvDoubleQuoted(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
}

function applyLocalEditsSimple(text: string, localEdits: ReadonlyArray<LocalTextEdit>): string {
  return applyTextEdits(text, localEdits);
}

/**
 * Single-pass O(N) `.env` parser preserving blank lines, `# comments`, `export ` prefix,
 * double/single/backtick/unquoted values, multiline quoted values, and inline `# comments`
 * (strictly preceded by horizontal whitespace so `DB_PASS=abc#123` stays intact!).
 */
export function parseEnvDocument(source: string): ParsedEnvSummary {
  const len = source.length;
  const segments: TextSegment[] = [];
  const warnings: string[] = [];

  let pos = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  let segIndex = 0;
  let assignmentCount = 0;
  let nonCommentEntryCount = 0;
  let uppercaseKeyCount = 0;
  let hasExportPrefix = false;
  let logfmtLineCount = 0;

  const findLineEnd = (start: number): number => {
    let i = start;
    while (i < len) {
      const c = source.charCodeAt(i);
      if (c === 0x0a || c === 0x0d) break;
      i += 1;
    }
    return i;
  };

  const skipLineBreak = (p: number): number => {
    if (p < len && source.charCodeAt(p) === 0x0d) {
      return p + 1 < len && source.charCodeAt(p + 1) === 0x0a ? p + 2 : p + 1;
    }
    if (p < len && source.charCodeAt(p) === 0x0a) return p + 1;
    return p;
  };

  const pushCommentSegment = (commentTextStart: number, commentTextEnd: number) => {
    if (commentTextEnd <= commentTextStart) return;
    const rawText = source.slice(commentTextStart, commentTextEnd);
    segments.push({
      index: segIndex,
      text: rawText,
      rawStart: commentTextStart,
      rawEnd: commentTextEnd,
      kind: 'env-comment',
      applyEdits: (originalSource, localEdits) => {
        if (localEdits.length === 0) {
          return {
            replaceStart: commentTextStart,
            replaceEnd: commentTextEnd,
            text: originalSource.slice(commentTextStart, commentTextEnd),
          };
        }
        const safeEdits = localEdits.map((e) => ({
          ...e,
          replacement: e.replacement.replace(/\r?\n/g, ' '),
        }));
        return {
          replaceStart: commentTextStart,
          replaceEnd: commentTextEnd,
          text: applyLocalEditsSimple(rawText, safeEdits),
        };
      },
    });
    segIndex += 1;
  };

  while (pos < len) {
    const lineStart = pos;
    let p = lineStart;
    while (p < len && (source.charCodeAt(p) === 0x20 || source.charCodeAt(p) === 0x09)) {
      p += 1;
    }

    const lineEnd = findLineEnd(p);
    if (p === lineEnd) {
      pos = skipLineBreak(lineEnd);
      continue;
    }

    // Full-line comment
    if (source.charCodeAt(p) === 0x23 /* '#' */) {
      pushCommentSegment(p + 1, lineEnd);
      pos = skipLineBreak(lineEnd);
      continue;
    }

    nonCommentEntryCount += 1;
    const rawLineTrimmed = source.slice(p, lineEnd);
    if (isLogfmtLine(rawLineTrimmed)) {
      logfmtLineCount += 1;
    }

    // Single redaction-invariant assignment rule shared identically by Pass 1 and Rescan
    // (no length-sensitive caps; detectFormat() counters remain strictly gated on STRICT_ENV_KEY_RE).
    const assignMatch = /^(export[ \t]+)?([^\s"'=#][^"'=\r\n#]*)=/.exec(rawLineTrimmed);
    const prefixLen = assignMatch?.[1]?.length ?? 0;
    let eqIdx = assignMatch ? assignMatch[0].length - 1 : -1;
    let rawKey = (assignMatch?.[2] ?? '').trimEnd();
    let rejectAsRaw = !assignMatch || rawKey.length === 0;

    if (!rejectAsRaw && BARE_CRED_URI_EQ_RE.test(rawLineTrimmed)) {
      // Bare credentialed URI with `=` inside `user:pass@host` authority: if another `=` follows
      // the URI token (e.g. `postgres://u:p=1@h/db secret="..."`), treat that as the assignment `=`;
      // otherwise classify as `kind: 'raw'` (Pass 1 redacts the entire URI incl. `=`, leaving no `=`).
      let uriEnd = 0;
      while (uriEnd < rawLineTrimmed.length) {
        const ch = rawLineTrimmed.charCodeAt(uriEnd);
        if (
          ch === 0x20 || // ' '
          ch === 0x09 || // '\t'
          ch === 0x22 || // '"'
          ch === 0x27 || // "'"
          ch === 0x60 || // '`'
          ch === 0x23 // '#'
        ) {
          break;
        }
        uriEnd += 1;
      }
      let afterUriEq = -1;
      for (let j = uriEnd; j < rawLineTrimmed.length; j += 1) {
        const ch = rawLineTrimmed.charCodeAt(j);
        if (ch === 0x22 || ch === 0x27 || ch === 0x60 || ch === 0x23) break;
        if (ch === 0x3d /* '=' */) {
          afterUriEq = j;
          break;
        }
      }
      if (afterUriEq < 0) {
        rejectAsRaw = true;
      } else {
        eqIdx = afterUriEq;
        rawKey = rawLineTrimmed.slice(prefixLen, eqIdx).trimEnd();
      }
    }

    if (
      !rejectAsRaw &&
      (!STRICT_ENV_KEY_RE.test(rawKey) || INTERIOR_EQ_PROVIDER_PREFIX_RE.test(rawKey))
    ) {
      // Non-strict LHS keys or interior-`=` provider secrets (`ATATT3x...=A1B="hello\n..."`,
      // `sntrys_...===1="hello\n..."`, and their partial rescans): advance `eqIdx` to the LAST
      // non-trailing `=` before the first whitespace/quote/`#` so interior-`=` provider tokens
      // stay intact in `env-key` identically on Pass 1 and Rescan.
      let lastEq = eqIdx;
      for (let j = eqIdx + 1; j < rawLineTrimmed.length; j += 1) {
        const ch = rawLineTrimmed.charCodeAt(j);
        if (
          ch === 0x20 || // ' '
          ch === 0x09 || // '\t'
          ch === 0x22 || // '"'
          ch === 0x27 || // "'"
          ch === 0x60 || // '`'
          ch === 0x23 // '#'
        ) {
          break;
        }
        if (ch === 0x3d /* '=' */ && j + 1 < rawLineTrimmed.length) {
          const nextCh = rawLineTrimmed.charCodeAt(j + 1);
          if (
            nextCh !== 0x3d && // '='
            nextCh !== 0x20 && // ' '
            nextCh !== 0x09 && // '\t'
            nextCh !== 0x23 // '#'
          ) {
            lastEq = j;
          }
        }
      }
      if (lastEq > eqIdx) {
        eqIdx = lastEq;
        rawKey = rawLineTrimmed.slice(prefixLen, eqIdx).trimEnd();
      }
    }

    if (rejectAsRaw || rawKey.length === 0) {
      // Coalesce multiline PEM / OpenSSH / PGP private key blocks into a single raw segment
      let blockEnd = lineEnd;
      if (/^-----BEGIN [A-Z0-9 ]+-----/.test(rawLineTrimmed)) {
        let scanPos = skipLineBreak(lineEnd);
        let linesConsumed = 0;
        while (scanPos < len && linesConsumed < 200) {
          const nextEnd = findLineEnd(scanPos);
          const nextLine = source.slice(scanPos, nextEnd).trim();
          blockEnd = nextEnd;
          linesConsumed += 1;
          scanPos = skipLineBreak(nextEnd);
          if (/^-----END [A-Z0-9 ]+-----/.test(nextLine)) {
            break;
          }
        }
      }
      const rawBlock = source.slice(p, blockEnd);
      // Unrecognized line or PEM block -> scan as raw segment so zero secrets slip through
      segments.push({
        index: segIndex,
        text: rawBlock,
        rawStart: p,
        rawEnd: blockEnd,
        kind: 'raw',
        applyEdits: (originalSource, localEdits) => {
          if (localEdits.length === 0) {
            return { replaceStart: p, replaceEnd: blockEnd, text: originalSource.slice(p, blockEnd) };
          }
          return {
            replaceStart: p,
            replaceEnd: blockEnd,
            text: applyLocalEditsSimple(rawBlock, localEdits),
          };
        },
      });
      segIndex += 1;
      pos = skipLineBreak(blockEnd);
      continue;
    }

    const envKey = rawKey;
    if (STRICT_ENV_KEY_RE.test(envKey)) {
      assignmentCount += 1;
      if (assignMatch?.[1]) hasExportPrefix = true;
      if (envKey === envKey.toUpperCase()) uppercaseKeyCount += 1;
    }

    // Emit 'env-key' segment so explicit secrets/PII/custom rules embedded in env var names
    // are redacted in place (Stage-2 entropy is skipped for 'env-key' in scanCore.ts).
    const keyStart = p + prefixLen;
    const keyEnd = keyStart + envKey.length;
    segments.push({
      index: segIndex,
      text: envKey,
      rawStart: keyStart,
      rawEnd: keyEnd,
      kind: 'env-key',
      applyEdits: (originalSource, localEdits) => {
        if (localEdits.length === 0) {
          return {
            replaceStart: keyStart,
            replaceEnd: keyEnd,
            text: originalSource.slice(keyStart, keyEnd),
          };
        }
        return {
          replaceStart: keyStart,
          replaceEnd: keyEnd,
          text: applyLocalEditsSimple(envKey, localEdits),
        };
      },
      meta: {
        envKey,
      },
    });
    segIndex += 1;

    let valPos = p + eqIdx + 1;
    while (valPos < lineEnd && (source.charCodeAt(valPos) === 0x20 || source.charCodeAt(valPos) === 0x09)) {
      valPos += 1;
    }

    if (valPos >= lineEnd) {
      // Empty value
      pos = skipLineBreak(lineEnd);
      continue;
    }

    const firstChar = source.charAt(valPos);
    if (firstChar === '"' || firstChar === "'" || firstChar === '`') {
      const quoteChar = firstChar;
      const quoteStyle: 'single' | 'double' | 'backtick' =
        quoteChar === '"' ? 'double' : quoteChar === "'" ? 'single' : 'backtick';
      const tokenStart = valPos;
      let cursor = valPos + 1;
      const chars: string[] = [];
      const rawMap: number[] = [];
      let closed = false;

      while (cursor < len) {
        const ch = source.charAt(cursor);
        if (quoteStyle === 'double' && ch === '\\' && cursor + 1 < len) {
          const esc = source.charAt(cursor + 1);
          let dec = esc;
          if (esc === 'n') dec = '\n';
          else if (esc === 'r') dec = '\r';
          else if (esc === 't') dec = '\t';
          else if (esc === '"') dec = '"';
          else if (esc === '\\') dec = '\\';
          else dec = `\\${esc}`;
          if (dec.length === 1) {
            chars.push(dec);
            rawMap.push(cursor);
          } else {
            chars.push('\\', esc);
            rawMap.push(cursor, cursor + 1);
          }
          cursor += 2;
          continue;
        }
        if (ch === quoteChar) {
          rawMap.push(cursor);
          cursor += 1;
          closed = true;
          break;
        }
        chars.push(ch);
        rawMap.push(cursor);
        cursor += 1;
      }

      if (!closed) {
        let startLine = 1;
        for (let i = 0; i < lineStart; i += 1) {
          const code = source.charCodeAt(i);
          if (code === 0x0a) startLine += 1;
          else if (code === 0x0d && source.charCodeAt(i + 1) !== 0x0a) startLine += 1;
        }
        warnings.push(`Unterminated ${quoteStyle}-quoted .env value on line ${startLine}.`);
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
          contextKey: envKey,
          kind: 'env-value',
          applyEdits: (originalSource, localEdits) => {
            if (localEdits.length === 0) {
              return {
                replaceStart: tokenStart,
                replaceEnd: tokenEnd,
                text: originalSource.slice(tokenStart, tokenEnd),
              };
            }
            const updated = applyLocalEditsSimple(decodedText, localEdits);
            if (quoteStyle === 'double') {
              return {
                replaceStart: tokenStart,
                replaceEnd: tokenEnd,
                text: `"${escapeEnvDoubleQuoted(updated)}"`,
              };
            }
            if (quoteStyle === 'single') {
              if (!updated.includes("'")) {
                return {
                  replaceStart: tokenStart,
                  replaceEnd: tokenEnd,
                  text: `'${updated}'`,
                };
              }
              return {
                replaceStart: tokenStart,
                replaceEnd: tokenEnd,
                text: `"${escapeEnvDoubleQuoted(updated)}"`,
              };
            }
            // backtick
            if (!updated.includes('`')) {
              return {
                replaceStart: tokenStart,
                replaceEnd: tokenEnd,
                text: `\`${updated}\``,
              };
            }
            return {
              replaceStart: tokenStart,
              replaceEnd: tokenEnd,
              text: `"${escapeEnvDoubleQuoted(updated)}"`,
            };
          },
          meta: {
            envKey,
            envQuoteStyle: quoteStyle,
          },
        });
        segIndex += 1;
      }

      // Check for trailing text & inline `# comment` after closing quote on same physical line
      const endOfClosingLine = findLineEnd(tokenEnd);
      let commentHashPos = -1;
      for (let i = tokenEnd; i < endOfClosingLine; i += 1) {
        if (source.charCodeAt(i) === 0x23 /* '#' */) {
          if (
            i === tokenEnd ||
            source.charCodeAt(i - 1) === 0x20 ||
            source.charCodeAt(i - 1) === 0x09
          ) {
            commentHashPos = i;
            break;
          }
        }
      }
      const trailingEnd = commentHashPos >= 0 ? commentHashPos : endOfClosingLine;
      if (trailingEnd > tokenEnd) {
        const trailingRaw = source.slice(tokenEnd, trailingEnd);
        if (trailingRaw.trim().length > 0) {
          const tStart = tokenEnd;
          const tEnd = trailingEnd;
          segments.push({
            index: segIndex,
            text: trailingRaw,
            rawStart: tStart,
            rawEnd: tEnd,
            contextKey: envKey,
            kind: 'raw',
            applyEdits: (originalSource, localEdits) => {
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
                text: applyLocalEditsSimple(trailingRaw, localEdits),
              };
            },
            meta: {
              envKey,
              envQuoteStyle: 'none',
            },
          });
          segIndex += 1;
        }
      }
      if (commentHashPos >= 0) {
        pushCommentSegment(commentHashPos + 1, endOfClosingLine);
      }
      pos = skipLineBreak(endOfClosingLine);
    } else {
      // Unquoted value: '#' starts an inline comment ONLY when preceded by space or tab
      let valEnd = lineEnd;
      let commentStart = -1;
      for (let i = valPos; i < lineEnd; i += 1) {
        if (source.charCodeAt(i) === 0x23 /* '#' */ && i > valPos) {
          const prev = source.charCodeAt(i - 1);
          if (prev === 0x20 || prev === 0x09) {
            commentStart = i + 1;
            valEnd = i;
            break;
          }
        }
      }
      while (valEnd > valPos && (source.charCodeAt(valEnd - 1) === 0x20 || source.charCodeAt(valEnd - 1) === 0x09)) {
        valEnd -= 1;
      }

      const rawVal = source.slice(valPos, valEnd);
      if (rawVal.length > 0) {
        segments.push({
          index: segIndex,
          text: rawVal,
          rawStart: valPos,
          rawEnd: valEnd,
          contextKey: envKey,
          kind: 'env-value',
          applyEdits: (originalSource, localEdits) => {
            if (localEdits.length === 0) {
              return {
                replaceStart: valPos,
                replaceEnd: valEnd,
                text: originalSource.slice(valPos, valEnd),
              };
            }
            const updated = applyLocalEditsSimple(rawVal, localEdits);
            const needsQuotes = /[\s#"'\r\n]/.test(updated);
            return {
              replaceStart: valPos,
              replaceEnd: valEnd,
              text: needsQuotes ? `"${escapeEnvDoubleQuoted(updated)}"` : updated,
            };
          },
          meta: {
            envKey,
            envQuoteStyle: 'none',
          },
        });
        segIndex += 1;
      }

      if (commentStart >= 0 && commentStart < lineEnd) {
        pushCommentSegment(commentStart, lineEnd);
      }
      pos = skipLineBreak(lineEnd);
    }
  }

  return {
    segments,
    warnings,
    assignmentCount,
    nonCommentEntryCount,
    uppercaseKeyCount,
    hasExportPrefix,
    logfmtLineCount,
  };
}
