import { DETECTOR_PRIORITY, type RawCandidate } from '../types.js';

const STD_CRYPTO_KEY: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'NIST-800-53-SC-12',
  'NIST-800-53-IA-5',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
  'ISO-27001-A.8.24',
]);

const BEGIN_PREFIX = '-----BEGIN ';
const MAX_BLOCK_BYTES = 32_768;
const MAX_TRUNCATED_LINES = 128;

const PEM_META_LINE_RE = /^(?:Proc-Type:|DEK-Info:|Version:|Comment:|Hash:|MessageID:|Charset:)/;
const BASE64_BODY_LINE_RE = /^[A-Za-z0-9+/=]{8,128}$/;

interface KeyKindSpec {
  ruleId: string;
  type: string;
  provider: string;
  title: string;
}

function classifyKeyLabel(label: string): KeyKindSpec | null {
  if (label === 'OPENSSH PRIVATE KEY') {
    return {
      ruleId: 'RT-SEC-OPENSSH-PRIVATE-KEY',
      type: 'OPENSSH_PRIVATE_KEY',
      provider: 'OpenSSH',
      title: 'OpenSSH Private Key',
    };
  }
  if (label === 'PGP PRIVATE KEY BLOCK') {
    return {
      ruleId: 'RT-SEC-PGP-PRIVATE-KEY',
      type: 'PGP_PRIVATE_KEY',
      provider: 'OpenPGP',
      title: 'OpenPGP Private Key Block',
    };
  }
  if (
    /^(?:(?:RSA|EC|DSA|ENCRYPTED|ED25519|PKCS8) )?PRIVATE KEY$/.test(label)
  ) {
    return {
      ruleId: 'RT-SEC-PEM-PRIVATE-KEY',
      type: 'PRIVATE_KEY',
      provider: 'PEM / X.509',
      title: 'PEM Private Key',
    };
  }
  return null;
}

function advanceNewline(text: string, pos: number, escapedMode: boolean): number {
  if (escapedMode) {
    if (text.startsWith('\\r\\n', pos)) return pos + 4;
    if (text.startsWith('\\n', pos)) return pos + 2;
    return -1;
  }
  if (text.charCodeAt(pos) === 0x0d && text.charCodeAt(pos + 1) === 0x0a) return pos + 2;
  if (text.charCodeAt(pos) === 0x0a) return pos + 1;
  return -1;
}

function findNextLineBreak(
  text: string,
  start: number,
  limit: number,
  escapedMode: boolean,
): number {
  const bound = Math.min(text.length, limit);
  if (escapedMode) {
    const slice = text.slice(start, bound);
    const idxRN = slice.indexOf('\\r\\n');
    const idxN = slice.indexOf('\\n');
    const quoteIdx = slice.indexOf('"');
    let best = bound;
    if (idxRN >= 0 && start + idxRN < best) best = start + idxRN;
    if (idxN >= 0 && start + idxN < best) best = start + idxN;
    if (quoteIdx >= 0 && start + quoteIdx < best) best = start + quoteIdx;
    return best;
  }
  for (let i = start; i < bound; i += 1) {
    const c = text.charCodeAt(i);
    if (c === 0x0a || c === 0x0d) return i;
  }
  return bound;
}

/**
 * Strictly O(N) `indexOf('-----BEGIN ')` scanner for PEM, OpenSSH, and PGP private key blocks.
 * Zero regex backtracking; safely handles both multi-line text and JSON-escaped `\n` blocks,
 * as well as truncated key snippets without swallowing unrelated following log lines.
 */
export function scanPrivateKeyBlocks(text: string): RawCandidate[] {
  const out: RawCandidate[] = [];
  if (text.length < 27 || !text.includes(BEGIN_PREFIX)) return out;

  // Cache next occurrence of each endMarker so repeated unclosed headers never rescan to EOF (O(N) total)
  const nextEndMarkerCache = new Map<string, number>();

  let cursor = 0;
  while (cursor < text.length) {
    const pos = text.indexOf(BEGIN_PREFIX, cursor);
    if (pos < 0) break;

    const labelStart = pos + BEGIN_PREFIX.length;
    const closeIdx = text.indexOf('-----', labelStart);
    if (closeIdx < 0 || closeIdx - labelStart > 48) {
      cursor = labelStart;
      continue;
    }

    const label = text.slice(labelStart, closeIdx);
    if (label.includes('\n') || label.includes('\r')) {
      cursor = labelStart;
      continue;
    }

    const spec = classifyKeyLabel(label);
    if (!spec) {
      cursor = closeIdx + 5;
      continue;
    }

    const headerEnd = closeIdx + 5;
    const endMarker = `-----END ${label}-----`;
    const searchLimit = Math.min(text.length, headerEnd + MAX_BLOCK_BYTES);

    let cachedEnd = nextEndMarkerCache.get(endMarker);
    if (cachedEnd === undefined || (cachedEnd >= 0 && cachedEnd < headerEnd)) {
      cachedEnd = text.indexOf(endMarker, headerEnd);
      nextEndMarkerCache.set(endMarker, cachedEnd);
    }
    const endMarkerIdx =
      cachedEnd >= 0 && cachedEnd + endMarker.length <= searchLimit ? cachedEnd : -1;

    let spanEnd: number;
    if (endMarkerIdx >= 0) {
      spanEnd = endMarkerIdx + endMarker.length;
    } else {
      // Truncated key block: consume ONLY valid PEM/PGP header or base64 body lines
      const escapedMode = text.startsWith('\\n', headerEnd) || text.startsWith('\\r\\n', headerEnd);
      let scanPos = headerEnd;
      let linesConsumed = 0;
      let lastValidEnd = headerEnd;

      while (linesConsumed < MAX_TRUNCATED_LINES && scanPos < searchLimit) {
        const nextLineStart = advanceNewline(text, scanPos, escapedMode);
        if (nextLineStart < 0) break;
        const lineEnd = findNextLineBreak(text, nextLineStart, searchLimit, escapedMode);
        const lineContent = text.slice(nextLineStart, lineEnd).trim();

        if (lineContent.length === 0) {
          // Allow blank separator line inside PGP headers only if followed by base64
          const peekStart = advanceNewline(text, lineEnd, escapedMode);
          if (peekStart >= 0) {
            const peekEnd = findNextLineBreak(text, peekStart, searchLimit, escapedMode);
            const peekLine = text.slice(peekStart, peekEnd).trim();
            if (BASE64_BODY_LINE_RE.test(peekLine) || PEM_META_LINE_RE.test(peekLine)) {
              lastValidEnd = lineEnd;
              scanPos = lineEnd;
              linesConsumed += 1;
              continue;
            }
          }
          break;
        }

        if (PEM_META_LINE_RE.test(lineContent) || BASE64_BODY_LINE_RE.test(lineContent)) {
          lastValidEnd = lineEnd;
          scanPos = lineEnd;
          linesConsumed += 1;
        } else {
          break;
        }
      }
      spanEnd = lastValidEnd;
    }

    out.push({
      ruleId: spec.ruleId,
      type: spec.type,
      provider: spec.provider,
      category: 'secret',
      title: spec.title,
      message: `Detected ${spec.title} material.`,
      severity: 'critical',
      standards: STD_CRYPTO_KEY,
      remediation:
        'Revoke and regenerate the exposed cryptographic private key immediately; never embed private keys in logs, prompts, or config files.',
      start: pos,
      end: spanEnd,
      rawValue: text.slice(pos, spanEnd),
      priorityTier: DETECTOR_PRIORITY.EXPLICIT_SECRET,
      specificity: 15,
      confidence: 0.99,
    });

    cursor = Math.max(spanEnd, headerEnd);
  }

  return out;
}
