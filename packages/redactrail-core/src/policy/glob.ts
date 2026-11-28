import { checkRegexSafety } from './redosGuard.js';

const MAX_SAFE_GLOB_REGEX_LENGTH = 256;
const MAX_SAFE_GLOB_REGEX_STARS = 1;

/**
 * Russ Cox two-pointer iterative glob matcher supporting `*` (any sequence) and `?` (any single char).
 * Guaranteed zero catastrophic backtracking even on adversarial `*a*a*a*...*b` inputs.
 */
export function matchGlob(pattern: string, input: string, caseInsensitive = false): boolean {
  const pat = caseInsensitive ? pattern.toLowerCase() : pattern;
  const str = caseInsensitive ? input.toLowerCase() : input;

  let pIdx = 0;
  let sIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (sIdx < str.length) {
    const pCh = pIdx < pat.length ? pat.charCodeAt(pIdx) : -1;
    if (pCh === 0x3f /* '?' */ || (pCh >= 0 && pCh === str.charCodeAt(sIdx))) {
      pIdx += 1;
      sIdx += 1;
    } else if (pCh === 0x2a /* '*' */) {
      starIdx = pIdx;
      matchIdx = sIdx;
      pIdx += 1;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx += 1;
      sIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < pat.length && pat.charCodeAt(pIdx) === 0x2a /* '*' */) {
    pIdx += 1;
  }

  return pIdx === pat.length;
}

function splitNormalizedPath(raw: string): string[] {
  const normalized = raw
    .replace(/\\/g, '/')
    .trim()
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '')
    .replace(/\/+$/, '');
  if (normalized.length === 0) return [];
  return normalized.split('/').filter((seg) => seg.length > 0 && seg !== '.');
}

/**
 * Iterative non-backtracking path glob matcher supporting `**` (zero or more directory segments)
 * and per-segment `*`/`?` wildcards.
 */
export function matchPathGlob(glob: string, filePath: string): boolean {
  const pSegs = splitNormalizedPath(glob);
  const fSegs = splitNormalizedPath(filePath);
  if (pSegs.length === 0) return fSegs.length === 0;

  let pIdx = 0;
  let fIdx = 0;
  let doubleStarP = -1;
  let doubleStarF = 0;

  while (fIdx < fSegs.length) {
    const pSeg = pIdx < pSegs.length ? pSegs[pIdx] : undefined;
    const fSeg = fSegs[fIdx];
    if (pSeg === '**') {
      doubleStarP = pIdx;
      doubleStarF = fIdx;
      pIdx += 1;
    } else if (pSeg !== undefined && fSeg !== undefined && matchGlob(pSeg, fSeg, false)) {
      pIdx += 1;
      fIdx += 1;
    } else if (doubleStarP !== -1) {
      pIdx = doubleStarP + 1;
      doubleStarF += 1;
      fIdx = doubleStarF;
    } else {
      return false;
    }
  }

  while (pIdx < pSegs.length && pSegs[pIdx] === '**') {
    pIdx += 1;
  }

  return pIdx === pSegs.length;
}

/**
 * Validates and optionally compiles a bounded single-wildcard glob pattern into an
 * anchored linear-time RegExp verified by `checkRegexSafety()`.
 * Rejects patterns longer than 256 chars, containing > 1 non-adjacent `*` wildcard,
 * or failing static ReDoS verification — returning `null` (use `matchGlob()` /
 * `matchPathGlob()` for linear-time O(N) matching of multi-star globs).
 */
export function compileSafeGlobToRegex(glob: string, caseInsensitive = false): RegExp | null {
  if (typeof glob !== 'string' || glob.length === 0 || glob.length > MAX_SAFE_GLOB_REGEX_LENGTH) {
    return null;
  }
  const collapsed = glob.replace(/\*+/g, '*');
  let starCount = 0;
  for (let i = 0; i < collapsed.length; i += 1) {
    if (collapsed.charCodeAt(i) === 0x2a) starCount += 1;
  }
  if (starCount > MAX_SAFE_GLOB_REGEX_STARS) {
    return null;
  }

  let out = '^';
  for (let i = 0; i < collapsed.length; i += 1) {
    const ch = collapsed.charAt(i);
    if (ch === '*') {
      out += '.*';
    } else if (ch === '?') {
      out += '.';
    } else if ('.+^${}()|[]\\'.includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';

  const flags = caseInsensitive ? 'i' : '';
  const safety = checkRegexSafety(out, flags);
  if (!safety.safe) {
    return null;
  }
  return new RegExp(out, flags);
}
