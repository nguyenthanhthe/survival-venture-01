import type { RehydrateResult, ReversibleVault } from '../types.js';

const STANDARD_TOKEN_SHAPE_RE = /^\[[A-Z0-9_]{1,40}_\d+\]$/;
const STANDARD_TOKEN_SCAN_RE = /\[[A-Z0-9_]{1,40}_\d+\]/g;
const STANDARD_UNRESOLVED_SCAN_RE = /\[[A-Z0-9_]{1,40}_\d{2,}\]/g;

function escapeRegexLiteral(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Single-pass, non-recursive, prototype-safe, `$`-pattern-safe local rehydration.
 * Replaces vault tokens in `text` with their originals in one linear scan:
 * - Never recursively expands tokens contained inside restored original values.
 * - Never interprets JS replacement patterns (`$&`, `$$`, `$1`, `$'`, `` $` ``).
 * - Never triggers Object.prototype lookups (`__proto__`, `constructor`, `toString`).
 */
export function rehydrateText(text: string, vault: ReversibleVault): RehydrateResult {
  const tokenMap = new Map<string, string>();
  let allStandard = true;

  if (vault && Array.isArray(vault.entries)) {
    for (let i = 0; i < vault.entries.length; i += 1) {
      const entry = vault.entries[i];
      if (!entry || typeof entry.token !== 'string' || entry.token.length === 0) continue;
      if (!tokenMap.has(entry.token)) {
        tokenMap.set(entry.token, entry.original);
        if (!STANDARD_TOKEN_SHAPE_RE.test(entry.token)) {
          allStandard = false;
        }
      }
    }
  }

  if (text.length === 0) {
    return {
      text: '',
      replacedCount: 0,
      restoredTokens: [],
      unresolvedTokens: [],
    };
  }

  if (tokenMap.size === 0) {
    const unresolved = new Set<string>();
    const scan = new RegExp(STANDARD_UNRESOLVED_SCAN_RE.source, STANDARD_UNRESOLVED_SCAN_RE.flags);
    let m: RegExpExecArray | null;
    while ((m = scan.exec(text)) !== null) {
      unresolved.add(m[0]);
    }
    return {
      text,
      replacedCount: 0,
      restoredTokens: [],
      unresolvedTokens: Array.from(unresolved),
    };
  }

  let replacedCount = 0;
  const restoredSet = new Set<string>();
  const unresolvedSet = new Set<string>();

  if (allStandard) {
    const out = text.replace(STANDARD_TOKEN_SCAN_RE, (match) => {
      const original = tokenMap.get(match);
      if (original !== undefined) {
        replacedCount += 1;
        restoredSet.add(match);
        return original;
      }
      if (/_\d{2,}\]$/.test(match)) {
        unresolvedSet.add(match);
      }
      return match;
    });
    return {
      text: out,
      replacedCount,
      restoredTokens: Array.from(restoredSet),
      unresolvedTokens: Array.from(unresolvedSet),
    };
  }

  // Fallback for custom non-standard token shapes: single-pass longest-first alternation
  const sortedTokens = Array.from(tokenMap.keys()).sort(
    (a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0),
  );
  const pattern = sortedTokens.map(escapeRegexLiteral).join('|');
  const combinedRe = new RegExp(pattern, 'g');

  // Identify unresolved standard markers in the original input (before replacement,
  // so tokens embedded inside restored originals are NOT misreported as unresolved).
  const origMarkerScan = new RegExp(STANDARD_UNRESOLVED_SCAN_RE.source, STANDARD_UNRESOLVED_SCAN_RE.flags);
  let um: RegExpExecArray | null;
  while ((um = origMarkerScan.exec(text)) !== null) {
    if (!tokenMap.has(um[0])) {
      unresolvedSet.add(um[0]);
    }
  }

  const out = text.replace(combinedRe, (match) => {
    const original = tokenMap.get(match);
    if (original !== undefined) {
      replacedCount += 1;
      restoredSet.add(match);
      return original;
    }
    return match;
  });

  return {
    text: out,
    replacedCount,
    restoredTokens: Array.from(restoredSet),
    unresolvedTokens: Array.from(unresolvedSet),
  };
}
