import type { RegexSafetyResult } from '../types.js';

const MAX_PATTERN_LENGTH = 512;
const MAX_NESTING_DEPTH = 6;
const MAX_FINITE_QUANTIFIER = 1000;
const MAX_CAPTURING_GROUPS = 8;
const ALLOWED_FLAGS = new Set(['i', 'm', 'u', 's']);

const NON_ASCII_OTHER = 1; // non-ASCII other than space / line terminators
const NON_ASCII_SPACE = 2; // \u00a0, \u1680, \u2000-\u200a, \u202f, \u205f, \u3000, \ufeff
const NON_ASCII_LINETERM = 4; // \u2028, \u2029
const NON_ASCII_ALL = 7;

const EXACT_UNROLL_MAX = 16;
const MAX_EXACT_UNROLL_SPAN = 64;
const MAX_NFA_STATES = 1536;
const PATH_LIMIT = 33;
const TOTAL_PATH_LIMIT = 64;
const CYCLIC_STATE_PATH_LIMIT = 2;
const CYCLIC_SINGLE_EDGE_PATH_LIMIT = 3;
const CYCLIC_NFA_STATE_PATH_LIMIT = 4;
const CYCLIC_NFA_TOTAL_PATH_LIMIT = 8;
const MAX_AMBIGUOUS_PATH_WORK = 512;
const MAX_LOOKAROUND_AMBIGUOUS_WORK = 256;
const MAX_BFS_STATES = 1024;
const MAX_BFS_WORK = 15_000;
const MAX_EDA_PAIRS = 4_096;
const MAX_EDA_WORK = 12_000;
const MAX_CORE_EDGES = 6_000;
const MAX_TRANS_BUILD_WORK = 8_000;
const MAX_STAGE1_BARRIER_WORK = 10_000;
const MAX_SCOPED_LOOKAROUND_COUNT = 4;
const MAX_SCOPED_LOOKAROUND_SPAN = 16;
const MAX_TOTAL_LOOKAROUND_COUNT = 8;
const MAX_TOTAL_LOOKAROUND_SPAN = 128;

const EMPTY_I32 = new Int32Array(0);

interface CharSet {
  bits: Uint32Array; // 128-bit ASCII bitmap (4 x 32 bits)
  nonAscii: number; // 3-bit mask over {OTHER, SPACE, LINETERM}
}

interface AlphabetPartition {
  uniqueMap: Map<string, number>;
  setToSyms: number[][];
  numSyms: number;
}

interface NfaCharEdge {
  syms: readonly number[];
  to: number;
}

interface ThompsonNfa {
  numStates: number;
  start: number;
  accept: number;
  epsOut: number[][];
  charEdges: Array<NfaCharEdge | null>;
}

interface WeightedEdge {
  to: number;
  weight: number;
}

interface CompactCoreEdge {
  syms: readonly number[];
  to: number;
  weight: number;
}

interface LeadingBarrierInfo {
  delimFirst: CharSet;
  tailChars: CharSet;
}

function emptyCharSet(): CharSet {
  return { bits: new Uint32Array(4), nonAscii: 0 };
}

function resetCharSet(dst: CharSet): void {
  dst.bits[0] = 0;
  dst.bits[1] = 0;
  dst.bits[2] = 0;
  dst.bits[3] = 0;
  dst.nonAscii = 0;
}

function copyCharSetInto(dst: CharSet, src: CharSet): void {
  dst.bits[0] = src.bits[0] ?? 0;
  dst.bits[1] = src.bits[1] ?? 0;
  dst.bits[2] = src.bits[2] ?? 0;
  dst.bits[3] = src.bits[3] ?? 0;
  dst.nonAscii = src.nonAscii;
}

function unionCharSetInto(dst: CharSet, src: CharSet): void {
  dst.bits[0] = ((dst.bits[0] ?? 0) | (src.bits[0] ?? 0)) >>> 0;
  dst.bits[1] = ((dst.bits[1] ?? 0) | (src.bits[1] ?? 0)) >>> 0;
  dst.bits[2] = ((dst.bits[2] ?? 0) | (src.bits[2] ?? 0)) >>> 0;
  dst.bits[3] = ((dst.bits[3] ?? 0) | (src.bits[3] ?? 0)) >>> 0;
  dst.nonAscii |= src.nonAscii;
}

function fullCharSet(): CharSet {
  const cs = emptyCharSet();
  cs.bits[0] = 0xffffffff;
  cs.bits[1] = 0xffffffff;
  cs.bits[2] = 0xffffffff;
  cs.bits[3] = 0xffffffff;
  cs.nonAscii = NON_ASCII_ALL;
  return cs;
}

function charSetKey(cs: CharSet): string {
  return `${cs.bits[0] ?? 0},${cs.bits[1] ?? 0},${cs.bits[2] ?? 0},${cs.bits[3] ?? 0},${cs.nonAscii}`;
}

function isCharSetEmpty(cs: CharSet): boolean {
  return (
    cs.nonAscii === 0 &&
    (cs.bits[0] ?? 0) === 0 &&
    (cs.bits[1] ?? 0) === 0 &&
    (cs.bits[2] ?? 0) === 0 &&
    (cs.bits[3] ?? 0) === 0
  );
}

function setAsciiBit(cs: CharSet, code: number): void {
  cs.bits[code >>> 5] = ((cs.bits[code >>> 5] ?? 0) | (1 << (code & 31))) >>> 0;
}

function nonAsciiMaskForCode(code: number): number {
  if (code === 0x2028 || code === 0x2029) return NON_ASCII_LINETERM;
  if (
    code === 0x00a0 ||
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000 ||
    code === 0xfeff
  ) {
    return NON_ASCII_SPACE;
  }
  return NON_ASCII_OTHER;
}

function addNonAsciiRangeMask(cs: CharSet, lo: number, hi: number): void {
  if (hi - lo <= 16) {
    for (let c = lo; c <= hi; c += 1) {
      cs.nonAscii |= nonAsciiMaskForCode(c);
    }
    return;
  }
  // Any non-ASCII range of width > 16 necessarily contains non-space/non-lineterm code points
  cs.nonAscii |= NON_ASCII_OTHER;
  if (lo <= 0x2029 && hi >= 0x2028) {
    cs.nonAscii |= NON_ASCII_LINETERM;
  }
  if (
    (lo <= 0x00a0 && hi >= 0x00a0) ||
    (lo <= 0x1680 && hi >= 0x1680) ||
    (lo <= 0x200a && hi >= 0x2000) ||
    (lo <= 0x202f && hi >= 0x202f) ||
    (lo <= 0x205f && hi >= 0x205f) ||
    (lo <= 0x3000 && hi >= 0x3000) ||
    (lo <= 0xfeff && hi >= 0xfeff)
  ) {
    cs.nonAscii |= NON_ASCII_SPACE;
  }
}

function addCode(cs: CharSet, code: number, ignoreCase: boolean, unicode: boolean): void {
  if (code < 0) return;
  if (code >= 128) {
    cs.nonAscii |= nonAsciiMaskForCode(code);
    // Under ECMAScript `i` + `u`, ONLY U+212A (Kelvin Sign) folds to 'k'/'K'
    // and U+017F (Long S) folds to 's'/'S' among all 1,114,112 Unicode code points.
    if (ignoreCase && unicode) {
      if (code === 0x212a) {
        setAsciiBit(cs, 0x4b); // 'K'
        setAsciiBit(cs, 0x6b); // 'k'
      } else if (code === 0x017f) {
        setAsciiBit(cs, 0x53); // 'S'
        setAsciiBit(cs, 0x73); // 's'
      }
    }
    return;
  }
  setAsciiBit(cs, code);
  if (ignoreCase) {
    if (code >= 65 && code <= 90) {
      setAsciiBit(cs, code + 32);
    } else if (code >= 97 && code <= 122) {
      setAsciiBit(cs, code - 32);
    }
  }
}

function addRange(
  cs: CharSet,
  from: number,
  to: number,
  ignoreCase: boolean,
  unicode: boolean,
): void {
  const start = Math.min(from, to);
  const end = Math.max(from, to);
  if (end >= 128) {
    addNonAsciiRangeMask(cs, Math.max(128, start), end);
    if (ignoreCase && unicode) {
      if (start <= 0x212a && end >= 0x212a) {
        addCode(cs, 0x212a, ignoreCase, unicode);
      }
      if (start <= 0x017f && end >= 0x017f) {
        addCode(cs, 0x017f, ignoreCase, unicode);
      }
    }
  }
  const asciiEnd = Math.min(127, end);
  for (let c = Math.max(0, start); c <= asciiEnd; c += 1) {
    addCode(cs, c, ignoreCase, unicode);
  }
}

function negateCharSet(cs: CharSet, nonAsciiMask = NON_ASCII_ALL): CharSet {
  const out = emptyCharSet();
  out.bits[0] = ~(cs.bits[0] ?? 0) >>> 0;
  out.bits[1] = ~(cs.bits[1] ?? 0) >>> 0;
  out.bits[2] = ~(cs.bits[2] ?? 0) >>> 0;
  out.bits[3] = ~(cs.bits[3] ?? 0) >>> 0;
  out.nonAscii = nonAsciiMask;
  return out;
}

function unionCharSets(a: CharSet, b: CharSet): CharSet {
  const out = emptyCharSet();
  out.bits[0] = ((a.bits[0] ?? 0) | (b.bits[0] ?? 0)) >>> 0;
  out.bits[1] = ((a.bits[1] ?? 0) | (b.bits[1] ?? 0)) >>> 0;
  out.bits[2] = ((a.bits[2] ?? 0) | (b.bits[2] ?? 0)) >>> 0;
  out.bits[3] = ((a.bits[3] ?? 0) | (b.bits[3] ?? 0)) >>> 0;
  out.nonAscii = a.nonAscii | b.nonAscii;
  return out;
}

function charSetsIntersect(a: CharSet, b: CharSet): boolean {
  if ((a.nonAscii & b.nonAscii) !== 0) return true;
  for (let i = 0; i < 4; i += 1) {
    if (((a.bits[i] ?? 0) & (b.bits[i] ?? 0)) !== 0) return true;
  }
  return false;
}

function escapeClassCharSet(ch: string, ignoreCase: boolean, unicode: boolean): CharSet {
  const cs = emptyCharSet();
  switch (ch) {
    case 'd':
      addRange(cs, 48, 57, false, false);
      return cs;
    case 'D':
      addRange(cs, 48, 57, false, false);
      return negateCharSet(cs, NON_ASCII_ALL);
    case 'w':
      addRange(cs, 48, 57, false, false);
      addRange(cs, 65, 90, false, false);
      addRange(cs, 97, 122, false, false);
      addCode(cs, 95, false, false);
      return cs;
    case 'W':
      addRange(cs, 48, 57, false, false);
      addRange(cs, 65, 90, false, false);
      addRange(cs, 97, 122, false, false);
      addCode(cs, 95, false, false);
      return negateCharSet(cs, NON_ASCII_ALL);
    case 's':
      addCode(cs, 9, false, false);
      addCode(cs, 10, false, false);
      addCode(cs, 11, false, false);
      addCode(cs, 12, false, false);
      addCode(cs, 13, false, false);
      addCode(cs, 32, false, false);
      cs.nonAscii = NON_ASCII_SPACE | NON_ASCII_LINETERM;
      return cs;
    case 'S':
      addCode(cs, 9, false, false);
      addCode(cs, 10, false, false);
      addCode(cs, 11, false, false);
      addCode(cs, 12, false, false);
      addCode(cs, 13, false, false);
      addCode(cs, 32, false, false);
      return negateCharSet(cs, NON_ASCII_OTHER);
    case 't':
      addCode(cs, 9, false, false);
      return cs;
    case 'n':
      addCode(cs, 10, false, false);
      return cs;
    case 'v':
      addCode(cs, 11, false, false);
      return cs;
    case 'f':
      addCode(cs, 12, false, false);
      return cs;
    case 'r':
      addCode(cs, 13, false, false);
      return cs;
    case '0':
      addCode(cs, 0, false, false);
      return cs;
    default:
      addCode(cs, ch.codePointAt(0) ?? ch.charCodeAt(0), ignoreCase, unicode);
      return cs;
  }
}

type GroupKind =
  | 'capturing'
  | 'non-capturing'
  | 'lookahead'
  | 'neg-lookahead'
  | 'lookbehind'
  | 'neg-lookbehind';

type AstNode =
  | { kind: 'alternation'; branches: AstNode[] }
  | { kind: 'sequence'; elements: AstNode[] }
  | { kind: 'group'; groupKind: GroupKind; body: AstNode }
  | { kind: 'quantifier'; body: AstNode; min: number; max: number; lazy: boolean }
  | { kind: 'charClass'; set: CharSet; isDot: boolean }
  | { kind: 'assertion' }
  | { kind: 'backreference' };

type GroupAstNode = Extract<AstNode, { kind: 'group' }>;

interface ParsedClassEscape {
  singleCode: number | null;
  set: CharSet | null;
  escapeKind?: string;
}

class RegexAstParser {
  private pos = 0;
  capturingGroups = 0;
  hasBackreference = false;
  hasUnsupportedModifier = false;
  maxDepth = 0;
  exceededFiniteQuantifier = false;

  constructor(
    private readonly pattern: string,
    private readonly ignoreCase: boolean,
    private readonly dotAll: boolean,
    private readonly unicode: boolean,
  ) {}

  parse(): AstNode {
    return this.parseAlternation(0);
  }

  private parseAlternation(depth: number): AstNode {
    const branches: AstNode[] = [this.parseSequence(depth)];
    while (this.pos < this.pattern.length && this.pattern.charCodeAt(this.pos) === 0x7c /* '|' */) {
      this.pos += 1;
      branches.push(this.parseSequence(depth));
    }
    return branches.length === 1
      ? (branches[0] ?? { kind: 'sequence', elements: [] })
      : { kind: 'alternation', branches };
  }

  private parseSequence(depth: number): AstNode {
    const elements: AstNode[] = [];
    while (this.pos < this.pattern.length) {
      const c = this.pattern.charCodeAt(this.pos);
      if (c === 0x7c /* '|' */ || c === 0x29 /* ')' */) break;
      const atom = this.parseAtom(depth);
      const quantified = this.parseQuantifiers(atom, depth);
      elements.push(quantified);
    }
    return elements.length === 1
      ? (elements[0] ?? { kind: 'sequence', elements: [] })
      : { kind: 'sequence', elements };
  }

  private parseAtom(depth: number): AstNode {
    const ch = this.pattern.charAt(this.pos);
    if (ch === '^' || ch === '$') {
      this.pos += 1;
      return { kind: 'assertion' };
    }
    if (ch === '.') {
      this.pos += 1;
      const cs = fullCharSet();
      if (!this.dotAll) {
        // Clear \n (10), \r (13), and non-ASCII line terminators (\u2028, \u2029)
        cs.bits[0] = ((cs.bits[0] ?? 0) & ~(1 << 10) & ~(1 << 13)) >>> 0;
        cs.nonAscii &= ~NON_ASCII_LINETERM;
      }
      return { kind: 'charClass', set: cs, isDot: true };
    }
    if (ch === '(') {
      return this.parseGroup(depth + 1);
    }
    if (ch === '[') {
      return this.parseBracketClass();
    }
    if (ch === '\\') {
      return this.parseEscape();
    }
    const cp = this.unicode
      ? (this.pattern.codePointAt(this.pos) ?? ch.charCodeAt(0))
      : ch.charCodeAt(0);
    this.pos += this.unicode && cp > 0xffff ? 2 : 1;
    const cs = emptyCharSet();
    addCode(cs, cp, this.ignoreCase, this.unicode);
    return { kind: 'charClass', set: cs, isDot: false };
  }

  private parseGroup(nextDepth: number): AstNode {
    if (nextDepth > this.maxDepth) this.maxDepth = nextDepth;
    this.pos += 1; // '('
    let groupKind: GroupKind = 'capturing';

    if (this.pattern.charAt(this.pos) === '?') {
      this.pos += 1;
      const next = this.pattern.charAt(this.pos);
      if (next === ':') {
        groupKind = 'non-capturing';
        this.pos += 1;
      } else if (next === '=') {
        groupKind = 'lookahead';
        this.pos += 1;
      } else if (next === '!') {
        groupKind = 'neg-lookahead';
        this.pos += 1;
      } else if (next === '<') {
        const after = this.pattern.charAt(this.pos + 1);
        if (after === '=') {
          groupKind = 'lookbehind';
          this.pos += 2;
        } else if (after === '!') {
          groupKind = 'neg-lookbehind';
          this.pos += 2;
        } else {
          // Named capturing group (?<name>...)
          groupKind = 'capturing';
          this.capturingGroups += 1;
          const closeAngle = this.pattern.indexOf('>', this.pos + 1);
          this.pos = closeAngle >= 0 ? closeAngle + 1 : this.pos + 1;
        }
      } else {
        // Inline flag modifiers (?i:...) or unrecognized group extensions
        this.hasUnsupportedModifier = true;
        groupKind = 'non-capturing';
        const colonIdx = this.pattern.indexOf(':', this.pos);
        if (colonIdx >= 0) this.pos = colonIdx + 1;
      }
    } else {
      this.capturingGroups += 1;
    }

    const body = this.parseAlternation(nextDepth);
    if (this.pattern.charAt(this.pos) === ')') {
      this.pos += 1;
    }
    return { kind: 'group', groupKind, body };
  }

  private parseBracketClass(): AstNode {
    this.pos += 1; // '['
    let negated = false;
    if (this.pattern.charAt(this.pos) === '^') {
      negated = true;
      this.pos += 1;
    }
    const cs = emptyCharSet();
    let prevSingleCode: number | null = null;
    let prevWasClassSet = false;
    let pendingRange = false;
    let pendingClassSetRange = false;
    let hasSlashS = false;
    let hasSlashUpperS = false;

    while (this.pos < this.pattern.length) {
      const ch = this.pattern.charAt(this.pos);
      if (ch === ']') {
        this.pos += 1;
        break;
      }
      if (
        ch === '-' &&
        (prevSingleCode !== null || prevWasClassSet) &&
        !pendingRange &&
        !pendingClassSetRange &&
        this.pattern.charAt(this.pos + 1) !== ']'
      ) {
        if (prevSingleCode !== null) {
          pendingRange = true;
        } else {
          pendingClassSetRange = true;
        }
        this.pos += 1;
        continue;
      }

      let currCode: number | null = null;
      let currSet: CharSet | null = null;
      let currEscapeKind: string | undefined;
      if (ch === '\\' && this.pos + 1 < this.pattern.length) {
        const parsed = this.readClassEscape(true);
        currCode = parsed.singleCode;
        currSet = parsed.set;
        currEscapeKind = parsed.escapeKind;
        if (parsed.escapeKind === 's') hasSlashS = true;
        else if (parsed.escapeKind === 'S') hasSlashUpperS = true;
      } else {
        const cp = this.unicode
          ? (this.pattern.codePointAt(this.pos) ?? ch.charCodeAt(0))
          : ch.charCodeAt(0);
        currCode = cp;
        this.pos += this.unicode && cp > 0xffff ? 2 : 1;
      }

      if (pendingRange && prevSingleCode !== null && currCode !== null) {
        addRange(cs, prevSingleCode, currCode, this.ignoreCase, this.unicode);
        pendingRange = false;
        prevSingleCode = null;
        prevWasClassSet = false;
      } else {
        const completedAnnexBRange = pendingRange || pendingClassSetRange;
        if (completedAnnexBRange) {
          addCode(cs, 0x2d /* '-' */, false, false);
          pendingRange = false;
          pendingClassSetRange = false;
        }
        if (currSet !== null) {
          // Inside negated classes [^...], \p{...}/\P{...} cannot be subtracted as fullCharSet()
          // without unsoundly under-approximating the complement to empty; omit it from the
          // subtracted set so [^\p{Nd}] over-approximates as fullCharSet() and [^\p{Lu}a] as [^a].
          if (!(negated && currEscapeKind === 'p')) {
            const merged = unionCharSets(cs, currSet);
            cs.bits.set(merged.bits);
            cs.nonAscii = merged.nonAscii;
          }
          prevSingleCode = null;
          prevWasClassSet = !completedAnnexBRange;
        } else if (currCode !== null) {
          addCode(cs, currCode, this.ignoreCase, this.unicode);
          prevSingleCode = completedAnnexBRange ? null : currCode;
          prevWasClassSet = false;
        }
      }
    }

    if (pendingRange || pendingClassSetRange) {
      addCode(cs, 0x2d /* '-' */, false, false);
    }

    let outSet: CharSet;
    if (negated) {
      let negNonAscii = NON_ASCII_ALL;
      if (hasSlashS) negNonAscii &= ~(NON_ASCII_SPACE | NON_ASCII_LINETERM);
      if (hasSlashUpperS) negNonAscii &= ~NON_ASCII_OTHER;
      outSet = negateCharSet(cs, negNonAscii);
    } else {
      outSet = cs;
    }

    return {
      kind: 'charClass',
      set: outSet,
      isDot: false,
    };
  }

  private readClassEscape(inBracketClass: boolean): ParsedClassEscape {
    this.pos += 1; // '\'
    const next = this.pattern.charAt(this.pos);
    if (next === 'c') {
      const ctrl = this.pattern.charAt(this.pos + 1);
      // Annex B ClassControlLetter inside [...] in non-u mode also allows 0-9 and _
      if (
        /^[A-Za-z]$/.test(ctrl) ||
        (inBracketClass && !this.unicode && /^[0-9_]$/.test(ctrl))
      ) {
        const code = ctrl.charCodeAt(0) % 32;
        this.pos += 2;
        return { singleCode: code, set: null };
      }
      // ECMAScript Annex B (non-u): invalid \c parses as literal '\', leaving 'c' for the next atom/char
      if (!this.unicode) {
        return { singleCode: 0x5c, set: null };
      }
    }
    if (next === 'x' && /^[0-9a-fA-F]{2}/.test(this.pattern.slice(this.pos + 1, this.pos + 3))) {
      const code = parseInt(this.pattern.slice(this.pos + 1, this.pos + 3), 16);
      this.pos += 3;
      return { singleCode: code, set: null };
    }
    if (next === 'u') {
      if (this.unicode && this.pattern.charAt(this.pos + 1) === '{') {
        const close = this.pattern.indexOf('}', this.pos + 2);
        if (close > this.pos + 2) {
          const code = parseInt(this.pattern.slice(this.pos + 2, close), 16);
          this.pos = close + 1;
          return { singleCode: Number.isFinite(code) ? code : 128, set: null };
        }
      } else if (/^[0-9a-fA-F]{4}/.test(this.pattern.slice(this.pos + 1, this.pos + 5))) {
        const code = parseInt(this.pattern.slice(this.pos + 1, this.pos + 5), 16);
        // Under ECMAScript `u` mode, a lead surrogate \uD800..\uDBFF immediately followed by a
        // trail surrogate \uDC00..\uDFFF is a single supplementary code point atom.
        if (this.unicode && code >= 0xd800 && code <= 0xdbff) {
          const trailMatch = /^\\u([0-9a-fA-F]{4})$/.exec(
            this.pattern.slice(this.pos + 5, this.pos + 11),
          );
          if (trailMatch && trailMatch[1] !== undefined) {
            const low = parseInt(trailMatch[1], 16);
            if (low >= 0xdc00 && low <= 0xdfff) {
              this.pos += 11;
              return {
                singleCode: 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00),
                set: null,
              };
            }
          }
        }
        this.pos += 5;
        return { singleCode: code, set: null };
      }
    }
    if (
      this.unicode &&
      (next === 'p' || next === 'P') &&
      this.pattern.charAt(this.pos + 1) === '{'
    ) {
      const close = this.pattern.indexOf('}', this.pos + 2);
      if (close > this.pos + 2) {
        this.pos = close + 1;
        return { singleCode: null, set: fullCharSet(), escapeKind: 'p' };
      }
    }
    // Octal escapes: \0[0-7]{0,2} (and \[1-7][0-7]{0,2} inside bracket character classes)
    if (next >= '0' && next <= '7' && (inBracketClass || next === '0')) {
      const maxLen = next <= '3' ? 3 : 2;
      let octEnd = this.pos + 1;
      while (
        octEnd < this.pattern.length &&
        octEnd - this.pos < maxLen &&
        this.pattern.charAt(octEnd) >= '0' &&
        this.pattern.charAt(octEnd) <= '7'
      ) {
        octEnd += 1;
      }
      const code = parseInt(this.pattern.slice(this.pos, octEnd), 8);
      this.pos = octEnd;
      return { singleCode: code, set: null };
    }
    const cp = this.unicode
      ? (this.pattern.codePointAt(this.pos) ?? next.charCodeAt(0))
      : next.charCodeAt(0);
    const step = this.unicode && cp > 0xffff ? 2 : 1;
    this.pos += step;
    if (step === 1 && 'dDwWsS'.includes(next)) {
      return {
        singleCode: null,
        set: escapeClassCharSet(next, this.ignoreCase, this.unicode),
        escapeKind: next,
      };
    }
    if (step === 1) {
      if (next === 't') return { singleCode: 9, set: null };
      if (next === 'n') return { singleCode: 10, set: null };
      if (next === 'v') return { singleCode: 11, set: null };
      if (next === 'f') return { singleCode: 12, set: null };
      if (next === 'r') return { singleCode: 13, set: null };
      if (next === '0') return { singleCode: 0, set: null };
      if (next === 'b') return { singleCode: 8, set: null };
    }
    return { singleCode: cp, set: null };
  }

  private parseEscape(): AstNode {
    this.pos += 1; // '\'
    if (this.pos >= this.pattern.length) {
      return { kind: 'assertion' };
    }
    const next = this.pattern.charAt(this.pos);
    if (next === 'b' || next === 'B') {
      this.pos += 1;
      return { kind: 'assertion' };
    }
    if (next >= '1' && next <= '9') {
      this.hasBackreference = true;
      while (
        this.pos < this.pattern.length &&
        this.pattern.charAt(this.pos) >= '0' &&
        this.pattern.charAt(this.pos) <= '9'
      ) {
        this.pos += 1;
      }
      return { kind: 'backreference' };
    }
    if (next === 'k' && this.pattern.charAt(this.pos + 1) === '<') {
      this.hasBackreference = true;
      const close = this.pattern.indexOf('>', this.pos + 2);
      this.pos = close >= 0 ? close + 1 : this.pos + 2;
      return { kind: 'backreference' };
    }
    // Rewind 1 so readClassEscape consumes the '\'
    this.pos -= 1;
    const res = this.readClassEscape(false);
    if (res.set) {
      return { kind: 'charClass', set: res.set, isDot: false };
    }
    const cs = emptyCharSet();
    if (res.singleCode !== null) {
      addCode(cs, res.singleCode, this.ignoreCase, this.unicode);
    }
    return { kind: 'charClass', set: cs, isDot: false };
  }

  private parseQuantifiers(node: AstNode, depth: number): AstNode {
    let curr = node;
    while (this.pos < this.pattern.length) {
      const ch = this.pattern.charAt(this.pos);
      let min = 0;
      let max = 0;
      let matched = false;

      if (ch === '*') {
        min = 0;
        max = Infinity;
        this.pos += 1;
        matched = true;
      } else if (ch === '+') {
        min = 1;
        max = Infinity;
        this.pos += 1;
        matched = true;
      } else if (ch === '?') {
        min = 0;
        max = 1;
        this.pos += 1;
        matched = true;
      } else if (ch === '{') {
        const m = /^\{(\d+)(?:,(\d*))?\}/.exec(this.pattern.slice(this.pos));
        if (m && m[1] !== undefined) {
          min = Number(m[1]);
          if (m[2] === undefined) {
            max = min;
          } else if (m[2] === '') {
            max = Infinity;
          } else {
            max = Number(m[2]);
          }
          if (
            (Number.isFinite(max) && max > MAX_FINITE_QUANTIFIER) ||
            min > MAX_FINITE_QUANTIFIER
          ) {
            this.exceededFiniteQuantifier = true;
          }
          this.pos += m[0].length;
          matched = true;
        }
      }

      if (!matched) break;

      let lazy = false;
      if (this.pattern.charAt(this.pos) === '?') {
        lazy = true;
        this.pos += 1;
      }
      if (depth + 1 > this.maxDepth) {
        this.maxDepth = depth + 1;
      }
      curr = { kind: 'quantifier', body: curr, min, max, lazy };
    }
    return curr;
  }
}

function isLookaroundGroup(node: AstNode): boolean {
  return (
    node.kind === 'group' &&
    (node.groupKind === 'lookahead' ||
      node.groupKind === 'neg-lookahead' ||
      node.groupKind === 'lookbehind' ||
      node.groupKind === 'neg-lookbehind')
  );
}

function isLookbehindGroup(node: GroupAstNode): boolean {
  return node.groupKind === 'lookbehind' || node.groupKind === 'neg-lookbehind';
}

function reverseAst(node: AstNode): AstNode {
  switch (node.kind) {
    case 'assertion':
    case 'charClass':
    case 'backreference':
      return node;
    case 'group':
      if (isLookaroundGroup(node)) return node;
      return { kind: 'group', groupKind: node.groupKind, body: reverseAst(node.body) };
    case 'quantifier':
      return { ...node, body: reverseAst(node.body) };
    case 'alternation':
      return { kind: 'alternation', branches: node.branches.map(reverseAst) };
    case 'sequence':
      return { kind: 'sequence', elements: node.elements.slice().reverse().map(reverseAst) };
  }
}

interface CollectedLookaround {
  node: GroupAstNode;
  inRepeating: boolean;
  outerHasSubstantialVarQuant: boolean;
}

function collectLookarounds(
  node: AstNode,
  inRepeating: boolean,
  outerHasSubstantialVarQuant: boolean,
  out: CollectedLookaround[],
): void {
  switch (node.kind) {
    case 'assertion':
    case 'charClass':
    case 'backreference':
      return;
    case 'group':
      if (isLookaroundGroup(node)) {
        out.push({ node, inRepeating, outerHasSubstantialVarQuant });
      }
      collectLookarounds(node.body, inRepeating, outerHasSubstantialVarQuant, out);
      return;
    case 'quantifier': {
      const quantIsSub =
        node.max === Infinity || (node.min < node.max && node.max - node.min >= 2);
      collectLookarounds(
        node.body,
        inRepeating || node.max > 1,
        outerHasSubstantialVarQuant || quantIsSub,
        out,
      );
      return;
    }
    case 'alternation':
      for (const b of node.branches) {
        collectLookarounds(b, inRepeating, outerHasSubstantialVarQuant, out);
      }
      return;
    case 'sequence': {
      const elements = flattenSequenceElements(node);
      let seqHasSubstantial = outerHasSubstantialVarQuant;
      if (!seqHasSubstantial) {
        for (let i = 0; i < elements.length; i += 1) {
          const el = elements[i];
          if (el && containsSubstantialVariableQuantifier(el, false)) {
            seqHasSubstantial = true;
            break;
          }
        }
      }
      for (let i = 0; i < elements.length; i += 1) {
        const el = elements[i];
        if (el) collectLookarounds(el, inRepeating, seqHasSubstantial, out);
      }
      return;
    }
  }
}

function canMatchEmpty(node: AstNode): boolean {
  switch (node.kind) {
    case 'assertion':
      return true;
    case 'charClass':
    case 'backreference':
      return false;
    case 'group':
      if (isLookaroundGroup(node)) return true;
      return canMatchEmpty(node.body);
    case 'quantifier':
      return node.min === 0 || canMatchEmpty(node.body);
    case 'alternation':
      return node.branches.some(canMatchEmpty);
    case 'sequence':
      return node.elements.every(canMatchEmpty);
  }
}

function maxMatchLength(node: AstNode): number {
  switch (node.kind) {
    case 'assertion':
      return 0;
    case 'charClass':
      return isCharSetEmpty(node.set) ? 0 : 1;
    case 'backreference':
      return Infinity;
    case 'group':
      if (isLookaroundGroup(node)) return 0;
      return maxMatchLength(node.body);
    case 'quantifier': {
      if (node.max === 0) return 0;
      const bodyLen = maxMatchLength(node.body);
      if (bodyLen === 0) return 0;
      if (!Number.isFinite(node.max) || !Number.isFinite(bodyLen)) return Infinity;
      return Math.min(100_000, node.max * bodyLen);
    }
    case 'alternation': {
      let best = 0;
      for (const b of node.branches) {
        const len = maxMatchLength(b);
        if (len > best) best = len;
      }
      return best;
    }
    case 'sequence': {
      let sum = 0;
      for (const el of node.elements) {
        const len = maxMatchLength(el);
        if (!Number.isFinite(len)) return Infinity;
        sum = Math.min(100_000, sum + len);
      }
      return sum;
    }
  }
}

function firstCharSet(node: AstNode): CharSet {
  switch (node.kind) {
    case 'assertion':
    case 'backreference':
      return emptyCharSet();
    case 'charClass':
      return node.set;
    case 'group':
      if (isLookaroundGroup(node)) return emptyCharSet();
      return firstCharSet(node.body);
    case 'quantifier':
      return node.max === 0 ? emptyCharSet() : firstCharSet(node.body);
    case 'alternation': {
      let acc = emptyCharSet();
      for (const b of node.branches) {
        acc = unionCharSets(acc, firstCharSet(b));
      }
      return acc;
    }
    case 'sequence': {
      let acc = emptyCharSet();
      for (const el of node.elements) {
        acc = unionCharSets(acc, firstCharSet(el));
        if (!canMatchEmpty(el)) break;
      }
      return acc;
    }
  }
}

function lastCharSet(node: AstNode): CharSet {
  switch (node.kind) {
    case 'assertion':
    case 'backreference':
      return emptyCharSet();
    case 'charClass':
      return node.set;
    case 'group':
      if (isLookaroundGroup(node)) return emptyCharSet();
      return lastCharSet(node.body);
    case 'quantifier':
      return node.max === 0 ? emptyCharSet() : lastCharSet(node.body);
    case 'alternation': {
      let acc = emptyCharSet();
      for (const b of node.branches) {
        acc = unionCharSets(acc, lastCharSet(b));
      }
      return acc;
    }
    case 'sequence': {
      let acc = emptyCharSet();
      for (let i = node.elements.length - 1; i >= 0; i -= 1) {
        const el = node.elements[i];
        if (!el) continue;
        acc = unionCharSets(acc, lastCharSet(el));
        if (!canMatchEmpty(el)) break;
      }
      return acc;
    }
  }
}

function allCharSet(node: AstNode): CharSet {
  switch (node.kind) {
    case 'assertion':
    case 'backreference':
      return emptyCharSet();
    case 'charClass':
      return node.set;
    case 'group':
      if (isLookaroundGroup(node)) return emptyCharSet();
      return allCharSet(node.body);
    case 'quantifier':
      return node.max === 0 ? emptyCharSet() : allCharSet(node.body);
    case 'alternation': {
      let acc = emptyCharSet();
      for (const b of node.branches) {
        acc = unionCharSets(acc, allCharSet(b));
      }
      return acc;
    }
    case 'sequence': {
      let acc = emptyCharSet();
      for (const el of node.elements) {
        acc = unionCharSets(acc, allCharSet(el));
      }
      return acc;
    }
  }
}

function variableQuantifierCharSet(node: AstNode): CharSet {
  switch (node.kind) {
    case 'assertion':
    case 'backreference':
    case 'charClass':
      return emptyCharSet();
    case 'group':
      if (isLookaroundGroup(node)) return emptyCharSet();
      return variableQuantifierCharSet(node.body);
    case 'quantifier':
      if (node.min < node.max) {
        return unionCharSets(allCharSet(node.body), variableQuantifierCharSet(node.body));
      }
      return variableQuantifierCharSet(node.body);
    case 'alternation': {
      let acc = emptyCharSet();
      for (const b of node.branches) {
        acc = unionCharSets(acc, variableQuantifierCharSet(b));
      }
      return acc;
    }
    case 'sequence': {
      let acc = emptyCharSet();
      for (const el of node.elements) {
        acc = unionCharSets(acc, variableQuantifierCharSet(el));
      }
      return acc;
    }
  }
}

function containsUnboundedQuantifier(node: AstNode): boolean {
  switch (node.kind) {
    case 'charClass':
    case 'assertion':
    case 'backreference':
      return false;
    case 'group':
      return containsUnboundedQuantifier(node.body);
    case 'quantifier':
      return node.max === Infinity || containsUnboundedQuantifier(node.body);
    case 'alternation':
      return node.branches.some(containsUnboundedQuantifier);
    case 'sequence':
      return node.elements.some(containsUnboundedQuantifier);
  }
}

function containsVariableQuantifier(node: AstNode, includeLookarounds: boolean): boolean {
  switch (node.kind) {
    case 'charClass':
    case 'assertion':
    case 'backreference':
      return false;
    case 'group':
      if (!includeLookarounds && isLookaroundGroup(node)) return false;
      return containsVariableQuantifier(node.body, includeLookarounds);
    case 'quantifier':
      return node.min < node.max || containsVariableQuantifier(node.body, includeLookarounds);
    case 'alternation':
      return node.branches.some((b) => containsVariableQuantifier(b, includeLookarounds));
    case 'sequence':
      return node.elements.some((el) => containsVariableQuantifier(el, includeLookarounds));
  }
}

function containsSubstantialVariableQuantifier(
  node: AstNode,
  includeLookarounds: boolean,
): boolean {
  switch (node.kind) {
    case 'charClass':
    case 'assertion':
    case 'backreference':
      return false;
    case 'group':
      if (!includeLookarounds && isLookaroundGroup(node)) return false;
      return containsSubstantialVariableQuantifier(node.body, includeLookarounds);
    case 'quantifier':
      return (
        node.max === Infinity ||
        (node.min < node.max && node.max - node.min >= 2) ||
        containsSubstantialVariableQuantifier(node.body, includeLookarounds)
      );
    case 'alternation':
      return node.branches.some((b) =>
        containsSubstantialVariableQuantifier(b, includeLookarounds),
      );
    case 'sequence':
      return node.elements.some((el) =>
        containsSubstantialVariableQuantifier(el, includeLookarounds),
      );
  }
}

function containsLargeOrUnboundedVarQuant(node: AstNode): boolean {
  switch (node.kind) {
    case 'charClass':
    case 'assertion':
    case 'backreference':
      return false;
    case 'group':
      if (isLookaroundGroup(node)) return false;
      return containsLargeOrUnboundedVarQuant(node.body);
    case 'quantifier':
      return (
        node.max === Infinity ||
        (node.min < node.max && node.max - node.min >= 8) ||
        containsLargeOrUnboundedVarQuant(node.body)
      );
    case 'alternation':
      return node.branches.some(containsLargeOrUnboundedVarQuant);
    case 'sequence':
      return node.elements.some(containsLargeOrUnboundedVarQuant);
  }
}

function containsVeryLargeOrUnboundedVarQuant(node: AstNode): boolean {
  switch (node.kind) {
    case 'charClass':
    case 'assertion':
    case 'backreference':
      return false;
    case 'group':
      if (isLookaroundGroup(node)) return false;
      return containsVeryLargeOrUnboundedVarQuant(node.body);
    case 'quantifier':
      return (
        node.max === Infinity ||
        (node.min < node.max && node.max - node.min >= 64) ||
        containsVeryLargeOrUnboundedVarQuant(node.body)
      );
    case 'alternation':
      return node.branches.some(containsVeryLargeOrUnboundedVarQuant);
    case 'sequence':
      return node.elements.some(containsVeryLargeOrUnboundedVarQuant);
  }
}

function containsQuantRepetitionAtLeast(node: AstNode, minMax: number): boolean {
  switch (node.kind) {
    case 'charClass':
    case 'assertion':
    case 'backreference':
      return false;
    case 'group':
      if (isLookaroundGroup(node)) return false;
      return containsQuantRepetitionAtLeast(node.body, minMax);
    case 'quantifier':
      return node.max >= minMax || containsQuantRepetitionAtLeast(node.body, minMax);
    case 'alternation':
      return node.branches.some((b) => containsQuantRepetitionAtLeast(b, minMax));
    case 'sequence':
      return node.elements.some((el) => containsQuantRepetitionAtLeast(el, minMax));
  }
}

function containsDot(node: AstNode): boolean {
  switch (node.kind) {
    case 'charClass':
      return node.isDot;
    case 'assertion':
    case 'backreference':
      return false;
    case 'group':
      return containsDot(node.body);
    case 'quantifier':
      return containsDot(node.body);
    case 'alternation':
      return node.branches.some(containsDot);
    case 'sequence':
      return node.elements.some(containsDot);
  }
}

function maxInnerBoundedQuantifier(node: AstNode): number {
  switch (node.kind) {
    case 'charClass':
    case 'assertion':
    case 'backreference':
      return 0;
    case 'group':
      return maxInnerBoundedQuantifier(node.body);
    case 'quantifier':
      return Math.max(
        node.min < node.max && Number.isFinite(node.max) ? node.max : 0,
        maxInnerBoundedQuantifier(node.body),
      );
    case 'alternation':
      return Math.max(0, ...node.branches.map(maxInnerBoundedQuantifier));
    case 'sequence':
      return Math.max(0, ...node.elements.map(maxInnerBoundedQuantifier));
  }
}

function flattenSequenceElements(node: AstNode): AstNode[] {
  if (node.kind === 'sequence') {
    const out: AstNode[] = [];
    for (const el of node.elements) {
      out.push(...flattenSequenceElements(el));
    }
    return out;
  }
  if (node.kind === 'group' && !isLookaroundGroup(node)) {
    return flattenSequenceElements(node.body);
  }
  if (node.kind === 'quantifier' && node.min === 1 && node.max === 1) {
    return flattenSequenceElements(node.body);
  }
  return [node];
}

/**
 * Unwraps a leading mandatory fixed delimiter on a quantified group such as `(?:\.\d+)?`
 * or `(?:\.[a-z0-9]{1,16}){1,8}` when that delimiter is disjoint from the group's tail.
 */
function getLeadingBarrierInfo(node: AstNode): LeadingBarrierInfo | null {
  if (node.kind !== 'quantifier') return null;
  const flat = flattenSequenceElements(node.body);
  if (flat.length < 2) return null;

  let firstIdx = 0;
  while (firstIdx < flat.length && flat[firstIdx]?.kind === 'assertion') {
    firstIdx += 1;
  }
  const first = flat[firstIdx];
  if (!first || firstIdx + 1 >= flat.length) return null;
  if (canMatchEmpty(first) || containsVariableQuantifier(first, false)) return null;

  const delimFirst = firstCharSet(first);
  if (isCharSetEmpty(delimFirst)) return null;

  let tailChars = emptyCharSet();
  for (let i = firstIdx + 1; i < flat.length; i += 1) {
    const el = flat[i];
    if (el) tailChars = unionCharSets(tailChars, allCharSet(el));
  }
  if (charSetsIntersect(delimFirst, tailChars)) return null;
  return { delimFirst, tailChars };
}

interface Stage1State {
  scopedLookCount: number;
  scopedLookLenSum: number;
  overlappingLookCount: number;
  totalLookCount: number;
  totalLookLenSum: number;
  barrierWork: number;
}

/**
 * Stage 1A: Exact unflattened AST pass validating capturing-group rules before
 * `flattenSequenceElements()` unwraps groups inside `case 'sequence'`.
 */
function checkCapturingGroupSafety(
  node: AstNode,
  inRepeating: boolean,
  inLookaround: boolean,
  outerHasSubstantialVarQuant: boolean,
): string | null {
  switch (node.kind) {
    case 'backreference':
    case 'assertion':
    case 'charClass':
      return null;
    case 'group': {
      if (node.groupKind === 'capturing') {
        if (inRepeating) {
          return 'Capturing groups inside repeating quantifiers risk register-thrashing ReDoS backtracking.';
        }
        if (
          (inLookaround || outerHasSubstantialVarQuant) &&
          maxMatchLength(node.body) === 0
        ) {
          return 'Empty capturing groups inside lookarounds or variable-quantifier contexts are forbidden for ReDoS safety.';
        }
      }
      const isLook = isLookaroundGroup(node);
      const nextOuterHasSub =
        outerHasSubstantialVarQuant ||
        (isLook && containsSubstantialVariableQuantifier(node.body, false));
      return checkCapturingGroupSafety(
        node.body,
        inRepeating,
        inLookaround || isLook,
        nextOuterHasSub,
      );
    }
    case 'quantifier': {
      const quantIsSub =
        node.max === Infinity || (node.min < node.max && node.max - node.min >= 2);
      return checkCapturingGroupSafety(
        node.body,
        inRepeating || node.max > 1,
        inLookaround,
        outerHasSubstantialVarQuant || quantIsSub,
      );
    }
    case 'alternation': {
      for (let i = 0; i < node.branches.length; i += 1) {
        const b = node.branches[i];
        if (!b) continue;
        const err = checkCapturingGroupSafety(
          b,
          inRepeating,
          inLookaround,
          outerHasSubstantialVarQuant,
        );
        if (err) return err;
      }
      return null;
    }
    case 'sequence': {
      let seqHasSub = outerHasSubstantialVarQuant;
      if (!seqHasSub) {
        for (let i = 0; i < node.elements.length; i += 1) {
          const el = node.elements[i];
          if (el && containsSubstantialVariableQuantifier(el, false)) {
            seqHasSub = true;
            break;
          }
        }
      }
      for (let i = 0; i < node.elements.length; i += 1) {
        const el = node.elements[i];
        if (!el) continue;
        const err = checkCapturingGroupSafety(el, inRepeating, inLookaround, seqHasSub);
        if (err) return err;
      }
      return null;
    }
  }
}

/**
 * Stage 1: Minimal structural AST guards covering lookaround complexity & cumulative caps,
 * empty-matchable repetitions, nested unbounded loops, repeating overlapping alternations,
 * and unanchored pairwise weak barriers for large/unbounded variable quantifiers and
 * overlapping subsequent repetitions (precomputed once per sequence element in O(AST)).
 */
function checkStructuralSafety(
  node: AstNode,
  inRepeating: boolean,
  inLookaround: boolean,
  outerHasSubstantialVarQuant: boolean,
  outerActiveQuantChars: CharSet,
  state: Stage1State,
): string | null {
  switch (node.kind) {
    case 'backreference':
      return 'Backreferences are forbidden for linear-time ReDoS safety.';
    case 'assertion':
    case 'charClass':
      return null;

    case 'group': {
      if (node.groupKind === 'capturing') {
        if (inRepeating) {
          return 'Capturing groups inside repeating quantifiers risk register-thrashing ReDoS backtracking.';
        }
        if (
          (inLookaround || outerHasSubstantialVarQuant) &&
          maxMatchLength(node.body) === 0
        ) {
          return 'Empty capturing groups inside lookarounds or variable-quantifier contexts are forbidden for ReDoS safety.';
        }
      }
      const isLook = isLookaroundGroup(node);
      if (isLook) {
        if (inLookaround) {
          return 'Nested lookarounds risk multiplicative backtracking.';
        }
        if (containsUnboundedQuantifier(node.body)) {
          return 'Unbounded quantifiers inside lookarounds are forbidden for ReDoS safety.';
        }
        const lookLen = maxMatchLength(node.body);
        if (lookLen > 64) {
          return 'Lookaround match span exceeds linear-time ReDoS safety cap (64).';
        }
        state.totalLookCount += 1;
        state.totalLookLenSum += lookLen;
        if (
          state.totalLookCount > MAX_TOTAL_LOOKAROUND_COUNT ||
          state.totalLookLenSum > MAX_TOTAL_LOOKAROUND_SPAN
        ) {
          return 'Cumulative lookaround complexity exceeds linear-time ReDoS safety cap.';
        }
        if (inRepeating || outerHasSubstantialVarQuant) {
          if (containsVariableQuantifier(node.body, true) || lookLen > MAX_SCOPED_LOOKAROUND_SPAN) {
            return inRepeating
              ? 'Lookaround inside repeating quantifier risks polynomial ReDoS backtracking.'
              : 'Lookaround with variable quantifier or long span combined with outer variable quantifier risks polynomial ReDoS.';
          }
          state.scopedLookCount += 1;
          state.scopedLookLenSum += lookLen;
          if (
            state.scopedLookCount > MAX_SCOPED_LOOKAROUND_COUNT ||
            state.scopedLookLenSum > MAX_SCOPED_LOOKAROUND_SPAN
          ) {
            return 'Cumulative lookarounds combined with repeating or variable quantifier exceed linear-time ReDoS safety cap.';
          }
          if (!isCharSetEmpty(outerActiveQuantChars)) {
            const entryChars = isLookbehindGroup(node)
              ? lastCharSet(node.body)
              : firstCharSet(node.body);
            if (charSetsIntersect(entryChars, outerActiveQuantChars)) {
              state.overlappingLookCount += 1;
              const isPositiveLook =
                node.groupKind === 'lookahead' || node.groupKind === 'lookbehind';
              if (
                isPositiveLook ||
                lookLen >= 2 ||
                inRepeating ||
                state.overlappingLookCount >= 2
              ) {
                return 'Overlapping lookaround after or inside repeating/variable quantifier risks polynomial ReDoS backtracking.';
              }
            }
          }
        }
      }
      const nextOuterHasSub =
        outerHasSubstantialVarQuant ||
        (isLook && containsSubstantialVariableQuantifier(node.body, false));
      return checkStructuralSafety(
        node.body,
        inRepeating,
        inLookaround || isLook,
        nextOuterHasSub,
        outerActiveQuantChars,
        state,
      );
    }

    case 'quantifier': {
      if (inLookaround && node.max === Infinity) {
        return 'Unbounded quantifiers inside lookarounds are forbidden for ReDoS safety.';
      }
      if (node.max > 1 && canMatchEmpty(node.body)) {
        return 'Repeating quantifier cannot wrap an empty-matchable expression.';
      }
      if (node.max === Infinity) {
        if (containsVariableQuantifier(node.body, false)) {
          return 'Nested variable quantifier inside unbounded quantifier (*, +, {m,}) risks catastrophic backtracking.';
        }
      } else if (node.max > 1) {
        if (containsUnboundedQuantifier(node.body)) {
          return 'Unbounded quantifier inside repeating bounded quantifier risks quadratic/exponential backtracking.';
        }
        if (
          containsVariableQuantifier(node.body, false) &&
          (node.max > 16 || maxInnerBoundedQuantifier(node.body) > 64)
        ) {
          return 'Nested bounded variable quantifier exceeds linear-time safety limits.';
        }
      }
      const quantIsSub =
        node.max === Infinity || (node.min < node.max && node.max - node.min >= 2);
      const nextInRepeating = inRepeating || node.max > 1;
      const nextOuterActiveChars =
        nextInRepeating || quantIsSub
          ? unionCharSets(outerActiveQuantChars, allCharSet(node.body))
          : outerActiveQuantChars;
      return checkStructuralSafety(
        node.body,
        nextInRepeating,
        inLookaround,
        outerHasSubstantialVarQuant || quantIsSub,
        nextOuterActiveChars,
        state,
      );
    }

    case 'alternation': {
      if (inRepeating) {
        for (let i = 0; i < node.branches.length; i += 1) {
          const bi = node.branches[i];
          if (!bi) continue;
          if (canMatchEmpty(bi)) {
            return 'Empty-matchable alternation branch inside a repeating quantifier is forbidden.';
          }
          if (containsDot(bi)) {
            return 'Wildcard "." in an alternation inside a repeating quantifier risks exponential backtracking.';
          }
        }
        for (let i = 0; i < node.branches.length; i += 1) {
          const bi = node.branches[i];
          if (!bi) continue;
          const fi = firstCharSet(bi);
          for (let j = i + 1; j < node.branches.length; j += 1) {
            const bj = node.branches[j];
            if (!bj) continue;
            const fj = firstCharSet(bj);
            if (charSetsIntersect(fi, fj)) {
              return 'Overlapping alternation branches inside a repeating quantifier risk catastrophic backtracking.';
            }
          }
        }
      }
      for (const b of node.branches) {
        const err = checkStructuralSafety(
          b,
          inRepeating,
          inLookaround,
          outerHasSubstantialVarQuant,
          outerActiveQuantChars,
          state,
        );
        if (err) return err;
      }
      return null;
    }

    case 'sequence': {
      const elements = flattenSequenceElements(node);
      const n = elements.length;
      let seqHasSubstantial = outerHasSubstantialVarQuant;
      if (!seqHasSubstantial) {
        for (let i = 0; i < n; i += 1) {
          const el = elements[i];
          if (el && containsSubstantialVariableQuantifier(el, false)) {
            seqHasSubstantial = true;
            break;
          }
        }
      }

      // Precompute per-element CharSets, emptiness, and leading-barrier metadata ONCE in O(AST)
      const elEmpty: boolean[] = new Array<boolean>(n);
      const elFirst: CharSet[] = new Array<CharSet>(n);
      const elLast: CharSet[] = new Array<CharSet>(n);
      const elVarChars: CharSet[] = new Array<CharSet>(n);
      const elIsLarge: boolean[] = new Array<boolean>(n);
      const elIsVeryLarge: boolean[] = new Array<boolean>(n);
      const elIsRep4: boolean[] = new Array<boolean>(n);
      const elLeadingInfo: Array<LeadingBarrierInfo | null> =
        new Array<LeadingBarrierInfo | null>(n).fill(null);

      const largeIndices: number[] = [];
      let hasAnyTargetAfterFirstLarge = false;
      let precedingSeqQuantChars = emptyCharSet();

      for (let i = 0; i < n; i += 1) {
        const el = elements[i];
        if (!el) {
          elEmpty[i] = true;
          elFirst[i] = emptyCharSet();
          elLast[i] = emptyCharSet();
          elVarChars[i] = emptyCharSet();
          elIsLarge[i] = false;
          elIsVeryLarge[i] = false;
          elIsRep4[i] = false;
          continue;
        }
        const activeCharsForEl = isCharSetEmpty(precedingSeqQuantChars)
          ? outerActiveQuantChars
          : unionCharSets(outerActiveQuantChars, precedingSeqQuantChars);
        const err = checkStructuralSafety(
          el,
          inRepeating,
          inLookaround,
          seqHasSubstantial,
          activeCharsForEl,
          state,
        );
        if (err) return err;

        const emp = canMatchEmpty(el);
        const fst = firstCharSet(el);
        const lst = lastCharSet(el);
        const vChars = variableQuantifierCharSet(el);
        elEmpty[i] = emp;
        elFirst[i] = fst;
        elLast[i] = lst;
        elVarChars[i] = vChars;

        if (
          !emp &&
          !isCharSetEmpty(precedingSeqQuantChars) &&
          !charSetsIntersect(precedingSeqQuantChars, fst)
        ) {
          precedingSeqQuantChars = emptyCharSet();
        }
        if (containsSubstantialVariableQuantifier(el, false)) {
          precedingSeqQuantChars = unionCharSets(precedingSeqQuantChars, vChars);
        }

        const isLarge = containsLargeOrUnboundedVarQuant(el);
        const isVeryLarge = isLarge && containsVeryLargeOrUnboundedVarQuant(el);
        const isRep3 = !isLarge && containsQuantRepetitionAtLeast(el, 3);
        elIsLarge[i] = isLarge;
        elIsVeryLarge[i] = isVeryLarge;
        elIsRep4[i] = isRep3;

        if (isLarge) {
          if (largeIndices.length > 0) hasAnyTargetAfterFirstLarge = true;
          largeIndices.push(i);
          elLeadingInfo[i] = getLeadingBarrierInfo(el);
        } else if (isRep3 && largeIndices.length > 0) {
          hasAnyTargetAfterFirstLarge = true;
          elLeadingInfo[i] = getLeadingBarrierInfo(el);
        }
      }

      if (largeIndices.length === 0) return null;

      const elSmallQuantLen: number[] = new Array<number>(n).fill(0);
      const firstLargeIdx = largeIndices[0] ?? 0;
      for (let i = firstLargeIdx + 1; i < n; i += 1) {
        const el = elements[i];
        if (el && !elIsLarge[i] && !elIsRep4[i] && containsQuantRepetitionAtLeast(el, 2)) {
          const mLen = maxMatchLength(el);
          if (mLen > 0) {
            elSmallQuantLen[i] = mLen;
            hasAnyTargetAfterFirstLarge = true;
          }
        }
      }

      if (!hasAnyTargetAfterFirstLarge) return null;

      const q1ByIdx = new Map<number, CharSet>();
      const q2ByIdx = new Map<number, CharSet>();
      for (let i = 0; i < n; i += 1) {
        if (elIsLarge[i]) {
          q1ByIdx.set(i, unionCharSets(elLast[i]!, elVarChars[i]!));
          q2ByIdx.set(i, unionCharSets(elFirst[i]!, elVarChars[i]!));
        } else if (elIsRep4[i] || (elSmallQuantLen[i] ?? 0) > 0) {
          q2ByIdx.set(i, unionCharSets(elFirst[i]!, elVarChars[i]!));
        }
      }

      const prevEndChars = emptyCharSet();
      const emptyLastUnion = emptyCharSet();

      for (let k1 = 0; k1 < largeIndices.length; k1 += 1) {
        const i1 = largeIndices[k1] ?? 0;
        const q1Chars = q1ByIdx.get(i1);
        if (!q1Chars) continue;

        copyCharSetInto(prevEndChars, q1Chars);
        resetCharSet(emptyLastUnion);
        let hasNonEmptyBetween = false;
        let emptyFirstAllDisjointFromQ1 = true;
        const q1GoodNonEmptyLasts: CharSet[] = [];
        let chainedSmallQuantLen = 0;

        for (let j = i1 + 1; j < n; j += 1) {
          const isTargetLarge = elIsLarge[j] === true;
          const isTargetRep4 = elIsRep4[j] === true;
          const smallQuantLen = elSmallQuantLen[j] ?? 0;

          if (isTargetLarge || isTargetRep4 || smallQuantLen > 0) {
            state.barrierWork += 1;
            if (state.barrierWork > MAX_STAGE1_BARRIER_WORK) {
              return 'Regex exceeds Stage 1 barrier verification work budget risking ReDoS.';
            }

            const q2Chars = q2ByIdx.get(j)!;
            const leadingInfo = elLeadingInfo[j] ?? null;

            let barrierOk = false;
            if (
              leadingInfo !== null &&
              !charSetsIntersect(q1Chars, leadingInfo.delimFirst) &&
              !charSetsIntersect(prevEndChars, leadingInfo.delimFirst)
            ) {
              barrierOk = true;
            } else if (hasNonEmptyBetween) {
              for (let b = 0; b < q1GoodNonEmptyLasts.length; b += 1) {
                state.barrierWork += 1;
                if (state.barrierWork > MAX_STAGE1_BARRIER_WORK) {
                  return 'Regex exceeds Stage 1 barrier verification work budget risking ReDoS.';
                }
                if (!charSetsIntersect(q1GoodNonEmptyLasts[b]!, q2Chars)) {
                  barrierOk = true;
                  break;
                }
              }
            } else {
              barrierOk =
                emptyFirstAllDisjointFromQ1 &&
                !charSetsIntersect(emptyLastUnion, q2Chars) &&
                !charSetsIntersect(q1Chars, q2Chars);
            }

            const oneSidedBoundedOk =
              !elIsVeryLarge[i1] &&
              !elIsVeryLarge[j] &&
              hasNonEmptyBetween &&
              q1GoodNonEmptyLasts.length > 0;
            const effectiveBarrierOk = barrierOk || oneSidedBoundedOk;

            if (isTargetLarge) {
              if (!effectiveBarrierOk) {
                return 'Adjacent or unbarriered overlapping variable quantifiers risk polynomial ReDoS backtracking.';
              }
            } else if (isTargetRep4) {
              if (charSetsIntersect(q1Chars, q2Chars) && !effectiveBarrierOk) {
                return 'Unbounded or large variable quantifier followed by unbarriered overlapping repetition risks polynomial ReDoS backtracking.';
              }
            } else if (smallQuantLen > 0) {
              if (charSetsIntersect(q1Chars, q2Chars) && !effectiveBarrierOk) {
                chainedSmallQuantLen += smallQuantLen;
                if (chainedSmallQuantLen >= 4) {
                  return 'Unbounded or large variable quantifier followed by chained overlapping repetitions risks polynomial ReDoS backtracking.';
                }
              }
            }
          }

          // Advance incremental barrier summary past elements[j] in O(1);
          // zero-width emptyable assertion runs like (?:^×277)? are skipped in O(1).
          const emp = elEmpty[j]!;
          const fst = elFirst[j]!;
          const lst = elLast[j]!;
          if (!emp) {
            hasNonEmptyBetween = true;
            if (!charSetsIntersect(q1Chars, fst)) {
              q1GoodNonEmptyLasts.push(lst);
            }
            copyCharSetInto(prevEndChars, lst);
          } else {
            if (!isCharSetEmpty(fst) && charSetsIntersect(q1Chars, fst)) {
              emptyFirstAllDisjointFromQ1 = false;
            }
            if (!isCharSetEmpty(lst)) {
              unionCharSetInto(emptyLastUnion, lst);
              unionCharSetInto(prevEndChars, lst);
            }
          }
        }
      }

      return null;
    }
  }
}

/**
 * Stage 2: Exact 131-element equivalence-class alphabet partitioning over all
 * CharSets appearing in `ast` (excluding lookaround bodies, which are analyzed
 * independently in Stage 5).
 */
function buildAlphabetPartition(ast: AstNode): AlphabetPartition {
  const uniqueMap = new Map<string, number>();
  const uniqueSets: CharSet[] = [];

  const collect = (node: AstNode): void => {
    switch (node.kind) {
      case 'assertion':
      case 'backreference':
        return;
      case 'charClass': {
        const key = charSetKey(node.set);
        if (!uniqueMap.has(key)) {
          uniqueMap.set(key, uniqueSets.length);
          uniqueSets.push(node.set);
        }
        return;
      }
      case 'group':
        if (isLookaroundGroup(node)) return;
        collect(node.body);
        return;
      case 'quantifier':
        collect(node.body);
        return;
      case 'alternation':
        for (const b of node.branches) collect(b);
        return;
      case 'sequence':
        for (const el of node.elements) collect(el);
        return;
    }
  };

  collect(ast);

  const setCount = uniqueSets.length;
  const setToSyms: number[][] = Array.from({ length: setCount }, () => []);
  if (setCount === 0) {
    return { uniqueMap, setToSyms, numSyms: 0 };
  }

  const sigToSym = new Map<string, number>();
  let numSyms = 0;

  for (let u = 0; u < 131; u += 1) {
    const members: number[] = [];
    if (u < 128) {
      const word = u >>> 5;
      const mask = 1 << (u & 31);
      for (let idx = 0; idx < setCount; idx += 1) {
        const cs = uniqueSets[idx];
        if (cs && ((cs.bits[word] ?? 0) & mask) !== 0) {
          members.push(idx);
        }
      }
    } else {
      const naMask =
        u === 128 ? NON_ASCII_OTHER : u === 129 ? NON_ASCII_SPACE : NON_ASCII_LINETERM;
      for (let idx = 0; idx < setCount; idx += 1) {
        const cs = uniqueSets[idx];
        if (cs && (cs.nonAscii & naMask) !== 0) {
          members.push(idx);
        }
      }
    }

    if (members.length === 0) continue;
    const sig = members.join(',');
    if (!sigToSym.has(sig)) {
      const sym = numSyms;
      numSyms += 1;
      sigToSym.set(sig, sym);
      for (let m = 0; m < members.length; m += 1) {
        const idx = members[m];
        if (idx !== undefined) {
          setToSyms[idx]?.push(sym);
        }
      }
    }
  }

  return { uniqueMap, setToSyms, numSyms };
}

/**
 * Stage 3: Monotonic sound Thompson NFA compiler.
 * Guarantees ambiguity(AST) <= ambiguity(NFA) for all quantifiers, anchors, and lookarounds.
 */
function compileAstToNfa(ast: AstNode, alphabet: AlphabetPartition): ThompsonNfa | null {
  const epsOut: number[][] = [];
  const charEdges: Array<NfaCharEdge | null> = [];

  const newState = (): number => {
    if (epsOut.length >= MAX_NFA_STATES) return -1;
    const id = epsOut.length;
    epsOut.push([]);
    charEdges.push(null);
    return id;
  };

  const addEps = (from: number, to: number): void => {
    epsOut[from]?.push(to);
  };

  const getSyms = (set: CharSet): readonly number[] => {
    const idx = alphabet.uniqueMap.get(charSetKey(set));
    if (idx === undefined) return [];
    return alphabet.setToSyms[idx] ?? [];
  };

  const estimateStates = (node: AstNode): number => {
    switch (node.kind) {
      case 'assertion':
      case 'backreference':
      case 'charClass':
        return 2;
      case 'group':
        return isLookaroundGroup(node) ? 2 : estimateStates(node.body);
      case 'alternation': {
        let sum = 2;
        for (const b of node.branches) {
          sum = Math.min(MAX_NFA_STATES + 1, sum + estimateStates(b));
        }
        return sum;
      }
      case 'sequence': {
        if (node.elements.length === 0) return 2;
        let sum = 0;
        for (const el of node.elements) {
          sum = Math.min(MAX_NFA_STATES + 1, sum + estimateStates(el));
        }
        return sum;
      }
      case 'quantifier': {
        if (node.max === 0) return 2;
        const bs = estimateStates(node.body);
        if (!Number.isFinite(node.max) || (node.min < node.max && node.max - node.min >= 2)) {
          return Math.min(MAX_NFA_STATES + 1, bs + 2);
        }
        if (node.min === 0 && node.max === 1) {
          return Math.min(MAX_NFA_STATES + 1, bs + 2);
        }
        if (node.min <= EXACT_UNROLL_MAX) {
          const perCopy = node.body.kind === 'charClass' ? 1 : bs;
          const total =
            bs + (node.min - 1) * perCopy + (node.max > node.min ? bs + 2 : 0);
          return total <= MAX_NFA_STATES ? total : Math.min(MAX_NFA_STATES + 1, bs + 2);
        }
        return Math.min(MAX_NFA_STATES + 1, bs + 2);
      }
    }
  };

  interface NfaFrag {
    start: number;
    accept: number;
  }

  const buildEpsFrag = (): NfaFrag | null => {
    const s = newState();
    const e = newState();
    if (s < 0 || e < 0) return null;
    addEps(s, e);
    return { start: s, accept: e };
  };

  const buildOptional = (body: AstNode): NfaFrag | null => {
    const inner = compileNode(body);
    if (!inner) return null;
    const s = newState();
    const e = newState();
    if (s < 0 || e < 0) return null;
    addEps(s, inner.start);
    addEps(s, e);
    addEps(inner.accept, e);
    return { start: s, accept: e };
  };

  const buildLoop = (body: AstNode, allowZero: boolean): NfaFrag | null => {
    const inner = compileNode(body);
    if (!inner) return null;
    const s = newState();
    const e = newState();
    if (s < 0 || e < 0) return null;
    addEps(s, inner.start);
    if (allowZero) addEps(s, e);
    addEps(inner.accept, inner.start);
    addEps(inner.accept, e);
    return { start: s, accept: e };
  };

  const compileNode = (node: AstNode): NfaFrag | null => {
    switch (node.kind) {
      case 'assertion':
      case 'backreference':
        return buildEpsFrag();

      case 'charClass': {
        const s = newState();
        const e = newState();
        if (s < 0 || e < 0) return null;
        const syms = getSyms(node.set);
        if (syms.length > 0) {
          charEdges[s] = { syms, to: e };
        }
        return { start: s, accept: e };
      }

      case 'group':
        if (isLookaroundGroup(node)) return buildEpsFrag();
        return compileNode(node.body);

      case 'alternation': {
        const s = newState();
        const e = newState();
        if (s < 0 || e < 0) return null;
        for (let i = 0; i < node.branches.length; i += 1) {
          const br = node.branches[i];
          if (!br) continue;
          const bf = compileNode(br);
          if (!bf) return null;
          addEps(s, bf.start);
          addEps(bf.accept, e);
        }
        return { start: s, accept: e };
      }

      case 'sequence': {
        if (node.elements.length === 0) return buildEpsFrag();
        let cur: NfaFrag | null = null;
        for (let i = 0; i < node.elements.length; i += 1) {
          const el = node.elements[i];
          if (!el) continue;
          // Isomorphic elision of single-path zero-width assertions inside a sequence
          // (concatenating weight-1 ε edges is isomorphic to direct connection; alternations
          // and quantifiers like `(?:^|^)` or `(?:^)?` still emit their own ε fragments).
          if (el.kind === 'assertion' || (el.kind === 'group' && isLookaroundGroup(el))) {
            continue;
          }
          if (cur === null) {
            cur = compileNode(el);
            if (!cur) return null;
            continue;
          }
          // Isomorphic direct char-edge chaining onto sink accept state saves half the states
          if (
            el.kind === 'charClass' &&
            (epsOut[cur.accept]?.length ?? 1) === 0 &&
            charEdges[cur.accept] === null
          ) {
            const nxtEnd = newState();
            if (nxtEnd < 0) return null;
            const syms = getSyms(el.set);
            if (syms.length > 0) {
              charEdges[cur.accept] = { syms, to: nxtEnd };
            }
            cur = { start: cur.start, accept: nxtEnd };
          } else {
            const nxt = compileNode(el);
            if (!nxt) return null;
            addEps(cur.accept, nxt.start);
            cur = { start: cur.start, accept: nxt.accept };
          }
        }
        return cur ?? buildEpsFrag();
      }

      case 'quantifier': {
        if (node.max === 0) return buildEpsFrag();
        if (!Number.isFinite(node.max) || (node.min < node.max && node.max - node.min >= 2)) {
          return buildLoop(node.body, node.min === 0);
        }
        if (node.min === 0 && node.max === 1) {
          return buildOptional(node.body);
        }
        // Exact unrolling for {m} or {m,m+1} with 1 <= m <= EXACT_UNROLL_MAX when both total
        // expanded span (<= MAX_EXACT_UNROLL_SPAN) and state budget permit;
        // otherwise monotonic sound over-approximation via body+.
        const estBody = estimateStates(node.body);
        const perCopy = node.body.kind === 'charClass' ? 1 : estBody;
        const estNeeded =
          estBody + (node.min - 1) * perCopy + (node.max > node.min ? estBody + 2 : 0);
        const expandedSpan = node.min * maxMatchLength(node.body);
        if (
          node.min <= EXACT_UNROLL_MAX &&
          expandedSpan <= MAX_EXACT_UNROLL_SPAN &&
          epsOut.length + estNeeded < MAX_NFA_STATES
        ) {
          let cur = compileNode(node.body);
          if (!cur) return null;
          for (let c = 1; c < node.min; c += 1) {
            if (
              node.body.kind === 'charClass' &&
              (epsOut[cur.accept]?.length ?? 1) === 0 &&
              charEdges[cur.accept] === null
            ) {
              const nxtEnd = newState();
              if (nxtEnd < 0) return null;
              const syms = getSyms(node.body.set);
              if (syms.length > 0) {
                charEdges[cur.accept] = { syms, to: nxtEnd };
              }
              cur = { start: cur.start, accept: nxtEnd };
            } else {
              const nxt = compileNode(node.body);
              if (!nxt) return null;
              addEps(cur.accept, nxt.start);
              cur = { start: cur.start, accept: nxt.accept };
            }
          }
          if (node.max > node.min) {
            const opt = buildOptional(node.body);
            if (!opt) return null;
            addEps(cur.accept, opt.start);
            cur = { start: cur.start, accept: opt.accept };
          }
          return cur;
        }
        return buildLoop(node.body, false);
      }
    }
  };

  const frag = compileNode(ast);
  if (!frag) return null;
  return {
    numStates: epsOut.length,
    start: frag.start,
    accept: frag.accept,
    epsOut,
    charEdges,
  };
}

/**
 * Iterative Tarjan SCC algorithm on a directed graph with vertices 0..numNodes-1.
 */
function computeTarjanSccs(
  numNodes: number,
  getNeighbors: (u: number) => readonly number[],
  roots?: readonly number[],
  shouldAbort?: () => boolean,
): number[][] | null {
  const index = new Int32Array(numNodes).fill(-1);
  const lowlink = new Int32Array(numNodes);
  const onStack = new Uint8Array(numNodes);
  const tarjanStack: number[] = [];
  const sccs: number[][] = [];
  let nextIndex = 0;

  const callNode: number[] = [];
  const callEdgeIdx: number[] = [];
  const callNeighbors: Array<readonly number[]> = [];

  const visitRoot = (root: number): boolean => {
    if (shouldAbort && shouldAbort()) return false;
    if (index[root] !== -1) return true;
    index[root] = nextIndex;
    lowlink[root] = nextIndex;
    nextIndex += 1;
    tarjanStack.push(root);
    onStack[root] = 1;
    callNode.push(root);
    callEdgeIdx.push(0);
    callNeighbors.push(getNeighbors(root));
    if (shouldAbort && shouldAbort()) return false;

    while (callNode.length > 0) {
      if (shouldAbort && shouldAbort()) return false;
      const top = callNode.length - 1;
      const u = callNode[top] ?? 0;
      const eIdx = callEdgeIdx[top] ?? 0;
      const neigh = callNeighbors[top] ?? [];

      if (eIdx < neigh.length) {
        callEdgeIdx[top] = eIdx + 1;
        const v = neigh[eIdx] ?? 0;
        const vIndex = index[v] ?? -1;
        if (vIndex === -1) {
          index[v] = nextIndex;
          lowlink[v] = nextIndex;
          nextIndex += 1;
          tarjanStack.push(v);
          onStack[v] = 1;
          callNode.push(v);
          callEdgeIdx.push(0);
          callNeighbors.push(getNeighbors(v));
          if (shouldAbort && shouldAbort()) return false;
        } else if (onStack[v] === 1) {
          if (vIndex < (lowlink[u] ?? 0)) {
            lowlink[u] = vIndex;
          }
        }
      } else {
        callNode.pop();
        callEdgeIdx.pop();
        callNeighbors.pop();

        if (lowlink[u] === index[u]) {
          const comp: number[] = [];
          while (tarjanStack.length > 0) {
            const w = tarjanStack.pop()!;
            onStack[w] = 0;
            comp.push(w);
            if (w === u) break;
          }
          sccs.push(comp);
        }

        if (callNode.length > 0) {
          const parent = callNode[callNode.length - 1] ?? 0;
          const uLow = lowlink[u] ?? 0;
          if (uLow < (lowlink[parent] ?? 0)) {
            lowlink[parent] = uLow;
          }
        }
      }
    }
    return true;
  };

  if (roots !== undefined) {
    for (let i = 0; i < roots.length; i += 1) {
      const r = roots[i];
      if (r !== undefined && !visitRoot(r)) return null;
    }
  } else {
    for (let u = 0; u < numNodes; u += 1) {
      if (!visitRoot(u)) return null;
    }
  }

  return sccs;
}

interface NfaAnalysisResult {
  error: string | null;
  maxPathCount: number;
  maxTotalPaths: number;
  ambiguousPathWork: number;
}

function nfaError(error: string): NfaAnalysisResult {
  return {
    error,
    maxPathCount: PATH_LIMIT,
    maxTotalPaths: TOTAL_PATH_LIMIT,
    ambiguousPathWork: MAX_AMBIGUOUS_PATH_WORK,
  };
}

/**
 * Stage 4: Formal NFA Ambiguity & Bounded-Backtracking Analyzer.
 * - 4.0: Iterative 3-color ε-cycle detection + reverse-topological ordering
 * - 4.1: Exact ε-path multiplicity DP + Weighted Glushkov NFA on V_core + ε-diamond cap
 * - 4.2: Check A — Exact intra-SCC Product-Automaton EDA (Weideman et al. Theorem 1)
 * - 4.3: Check B & C — Exhaustive Clamped Weighted-Subset Automaton BFS
 *        (eliminates IDA + finite exponential DAG backtracking uniformly)
 */
function analyzeNfaAmbiguity(
  nfa: ThompsonNfa,
  numSyms: number,
  maxAmbiguousWork = MAX_AMBIGUOUS_PATH_WORK,
): NfaAnalysisResult {
  const N = nfa.numStates;
  let maxPathCount = 1;
  let maxTotalPaths = 1;
  let ambiguousPathWork = 0;

  // Step 4.0: Iterative 3-color DFS on ε-graph to reject ε-cycles and build reverse topo order
  const color = new Uint8Array(N); // 0=unvisited, 1=visiting, 2=done
  const topoRev: number[] = [];
  const dfsNode: number[] = [];
  const dfsIdx: number[] = [];

  for (let startU = 0; startU < N; startU += 1) {
    if (color[startU] !== 0) continue;
    color[startU] = 1;
    dfsNode.push(startU);
    dfsIdx.push(0);

    while (dfsNode.length > 0) {
      const top = dfsNode.length - 1;
      const u = dfsNode[top] ?? 0;
      const ei = dfsIdx[top] ?? 0;
      const outs = nfa.epsOut[u] ?? [];

      if (ei < outs.length) {
        dfsIdx[top] = ei + 1;
        const v = outs[ei] ?? 0;
        const vc = color[v];
        if (vc === 1) {
          return nfaError('Regex contains an empty-matchable cycle risking catastrophic ReDoS backtracking.');
        }
        if (vc === 0) {
          color[v] = 1;
          dfsNode.push(v);
          dfsIdx.push(0);
        }
      } else {
        color[u] = 2;
        topoRev.push(u);
        dfsNode.pop();
        dfsIdx.pop();
      }
    }
  }

  // Step 4.1: Exact ε-path multiplicity DP to important targets (accept or char-edge sources)
  const epsTargets: Int32Array[] = new Array<Int32Array>(N);
  const epsCounts: Int32Array[] = new Array<Int32Array>(N);
  const scratchCounts = new Int32Array(N);
  const scratchTouched: number[] = [];

  for (let i = 0; i < topoRev.length; i += 1) {
    const u = topoRev[i] ?? 0;
    const outs = nfa.epsOut[u] ?? [];
    const selfImp = u === nfa.accept || nfa.charEdges[u] !== null || outs.length === 0;

    if (outs.length === 0) {
      epsTargets[u] = Int32Array.of(u);
      epsCounts[u] = Int32Array.of(1);
      continue;
    }
    if (!selfImp && outs.length === 1) {
      const onlyOut = outs[0] ?? 0;
      epsTargets[u] = epsTargets[onlyOut] ?? EMPTY_I32;
      epsCounts[u] = epsCounts[onlyOut] ?? EMPTY_I32;
      continue;
    }

    scratchTouched.length = 0;
    if (selfImp) {
      scratchCounts[u] = 1;
      scratchTouched.push(u);
    }
    for (let o = 0; o < outs.length; o += 1) {
      const v = outs[o] ?? 0;
      const vt = epsTargets[v] ?? EMPTY_I32;
      const vc = epsCounts[v] ?? EMPTY_I32;
      for (let k = 0; k < vt.length; k += 1) {
        const t = vt[k] ?? 0;
        const c = vc[k] ?? 0;
        const prev = scratchCounts[t] ?? 0;
        if (prev === 0) scratchTouched.push(t);
        const sum = prev + c;
        scratchCounts[t] = sum >= PATH_LIMIT ? PATH_LIMIT : sum;
      }
    }

    const len = scratchTouched.length;
    const tArr = new Int32Array(len);
    const cArr = new Int32Array(len);
    for (let k = 0; k < len; k += 1) {
      const t = scratchTouched[k] ?? 0;
      tArr[k] = t;
      cArr[k] = scratchCounts[t] ?? 0;
      scratchCounts[t] = 0;
    }
    epsTargets[u] = tArr;
    epsCounts[u] = cArr;
  }

  // Assign dense IDs to Glushkov core states V_core = {start} U {y | exists x --sym--> y}
  const coreIdOf = new Int32Array(N).fill(-1);
  const coreNfaState: number[] = [];
  const registerCore = (q: number): number => {
    const existing = coreIdOf[q];
    if (existing !== undefined && existing >= 0) return existing;
    const cid = coreNfaState.length;
    coreIdOf[q] = cid;
    coreNfaState.push(q);
    return cid;
  };

  const startCore = registerCore(nfa.start);
  for (let q = 0; q < N; q += 1) {
    const ce = nfa.charEdges[q];
    if (ce !== null && ce !== undefined) {
      registerCore(ce.to);
    }
  }

  const C = coreNfaState.length;
  const acceptWeight = new Int32Array(C);
  const deadEndWeight = new Int32Array(C);
  const coreEdgesCompact: CompactCoreEdge[][] = Array.from({ length: C }, () => []);

  // Forward reachability BFS on V_core (do NOT prune non-co-reachable states!)
  const reachable = new Uint8Array(C);
  const reachList: number[] = [startCore];
  reachable[startCore] = 1;

  let totalCoreEdges = 0;
  for (let rIdx = 0; rIdx < reachList.length; rIdx += 1) {
    const cid = reachList[rIdx] ?? 0;
    const u = coreNfaState[cid] ?? 0;
    const tArr = epsTargets[u] ?? EMPTY_I32;
    const cArr = epsCounts[u] ?? EMPTY_I32;
    const edgesOut = coreEdgesCompact[cid]!;

    for (let k = 0; k < tArr.length; k += 1) {
      const x = tArr[k] ?? 0;
      const w = cArr[k] ?? 0;
      if (x === nfa.accept) {
        const acc = Math.min(PATH_LIMIT, (acceptWeight[cid] ?? 0) + w);
        acceptWeight[cid] = acc;
        if (acc > maxPathCount) maxPathCount = acc;
        if (acc > maxTotalPaths) maxTotalPaths = acc;
        if (acc >= PATH_LIMIT) {
          return nfaError('Regex contains excessive zero-width/assertion path ambiguity risking exponential ReDoS.');
        }
      }
      const ce = nfa.charEdges[x];
      if (ce !== null && ce !== undefined) {
        if (w > maxPathCount) maxPathCount = w;
        if (w >= PATH_LIMIT) {
          return nfaError('Regex contains excessive zero-width/assertion path ambiguity risking exponential ReDoS.');
        }
        const toCore = coreIdOf[ce.to] ?? -1;
        if (toCore >= 0) {
          totalCoreEdges += 1;
          if (totalCoreEdges > MAX_CORE_EDGES) {
            return nfaError('Regex NFA transition density exceeds formal linear-time verification budget.');
          }
          edgesOut.push({ syms: ce.syms, to: toCore, weight: w });
          if (reachable[toCore] === 0) {
            reachable[toCore] = 1;
            reachList.push(toCore);
          }
        }
      } else if (x !== nfa.accept && (nfa.epsOut[x]?.length ?? 0) === 0) {
        // Dead-end sink (e.g. empty character class `[]` or `[^\s\S]`): preserve exact
        // epsilon-path multiplicity so dead-end targets never erase zero-width backtracking.
        const dead = Math.min(PATH_LIMIT, (deadEndWeight[cid] ?? 0) + w);
        deadEndWeight[cid] = dead;
        if (dead > maxPathCount) maxPathCount = dead;
        if (dead > maxTotalPaths) maxTotalPaths = dead;
        if (w >= 2) {
          ambiguousPathWork += w;
          if (ambiguousPathWork >= maxAmbiguousWork) {
            return nfaError('Regex exceeds cumulative ambiguous NFA backtracking work budget risking ReDoS.');
          }
        }
        if (dead >= PATH_LIMIT) {
          return nfaError('Regex contains excessive zero-width/assertion path ambiguity risking exponential ReDoS.');
        }
      }
    }
  }

  // Lazy per-symbol transition map builder for core states (budgeted to prevent O(C * edges * syms) CPU DoS)
  const coreTransCache: Array<Map<number, WeightedEdge[]> | null> = new Array<
    Map<number, WeightedEdge[]> | null
  >(C).fill(null);
  let transBuildWork = 0;
  let transBudgetExceeded = false;

  const getCoreTrans = (cid: number): Map<number, WeightedEdge[]> | null => {
    if (transBudgetExceeded) return null;
    const cached = coreTransCache[cid];
    if (cached !== null && cached !== undefined) return cached;
    const map = new Map<number, WeightedEdge[]>();
    const compact = coreEdgesCompact[cid] ?? [];
    for (let i = 0; i < compact.length; i += 1) {
      const edge = compact[i];
      if (!edge) continue;
      for (let s = 0; s < edge.syms.length; s += 1) {
        transBuildWork += 1;
        if (transBuildWork > MAX_TRANS_BUILD_WORK) {
          transBudgetExceeded = true;
          return null;
        }
        const sym = edge.syms[s];
        if (sym === undefined) continue;
        let list = map.get(sym);
        if (!list) {
          list = [];
          map.set(sym, list);
        }
        let merged = false;
        for (let j = 0; j < list.length; j += 1) {
          const ex = list[j];
          if (ex && ex.to === edge.to) {
            ex.weight = Math.min(PATH_LIMIT, ex.weight + edge.weight);
            merged = true;
            break;
          }
        }
        if (!merged) {
          list.push({ to: edge.to, weight: edge.weight });
        }
      }
    }
    coreTransCache[cid] = map;
    return map;
  };

  // Step 4.2: Check A — Exact Intra-SCC Product-Automaton EDA (Weideman et al. Theorem 1)
  const coreAdjCache: Array<number[] | null> = new Array<number[] | null>(C).fill(null);
  const adjSeen = new Int32Array(C);
  let adjStamp = 0;
  const getCoreNeighbors = (cid: number): readonly number[] => {
    const cached = coreAdjCache[cid];
    if (cached !== null && cached !== undefined) return cached;
    const edges = coreEdgesCompact[cid] ?? [];
    adjStamp += 1;
    const out: number[] = [];
    for (let i = 0; i < edges.length; i += 1) {
      const e = edges[i];
      if (e && adjSeen[e.to] !== adjStamp) {
        adjSeen[e.to] = adjStamp;
        out.push(e.to);
      }
    }
    coreAdjCache[cid] = out;
    return out;
  };

  const coreSccs = computeTarjanSccs(C, getCoreNeighbors, reachList);
  if (!coreSccs) {
    return nfaError('Regex SCC verification exceeded work limit.');
  }

  const isCyclicState = new Uint8Array(C);
  let hasCyclicState = false;
  let edaWork = 0;
  for (let sIdx = 0; sIdx < coreSccs.length; sIdx += 1) {
    const comp = coreSccs[sIdx];
    if (!comp || comp.length === 0) continue;

    if (comp.length === 1) {
      const u = comp[0] ?? 0;
      const edges = coreEdgesCompact[u] ?? [];
      let selfLoopCount = 0;
      for (let i = 0; i < edges.length; i += 1) {
        const e = edges[i];
        if (e && e.to === u) {
          selfLoopCount += 1;
          if (e.weight >= 2) {
            return nfaError('Regex contains an ambiguous cyclic self-loop (EDA) risking exponential ReDoS.');
          }
        }
      }
      if (selfLoopCount > 0) {
        isCyclicState[u] = 1;
        hasCyclicState = true;
      }
      if (selfLoopCount >= 2) {
        const trans = getCoreTrans(u);
        if (!trans) {
          return nfaError('Regex NFA transition density exceeds formal linear-time verification budget.');
        }
        for (const list of trans.values()) {
          edaWork += list.length;
          if (edaWork > MAX_EDA_WORK) {
            return nfaError('Regex cyclic state component exceeds formal EDA verification work limit.');
          }
          for (let j = 0; j < list.length; j += 1) {
            const e = list[j];
            if (e && e.to === u && e.weight >= 2) {
              return nfaError('Regex contains an ambiguous cyclic self-loop (EDA) risking exponential ReDoS.');
            }
          }
        }
      }
      continue;
    }

    hasCyclicState = true;
    const m = comp.length;
    for (let i = 0; i < m; i += 1) {
      const nodeId = comp[i];
      if (nodeId !== undefined) isCyclicState[nodeId] = 1;
    }
    if (m * m > MAX_EDA_PAIRS) {
      return nfaError('Regex cyclic state component exceeds formal EDA verification limit.');
    }

    const localIdx = new Map<number, number>();
    for (let i = 0; i < m; i += 1) {
      const nodeId = comp[i];
      if (nodeId !== undefined) localIdx.set(nodeId, i);
    }

    // Build per-symbol intra-SCC transition lists; reject any intra-SCC parallel edge (weight >= 2)
    const intraAdj: Array<Map<number, number[]>> = Array.from(
      { length: m },
      () => new Map<number, number[]>(),
    );
    for (let i = 0; i < m; i += 1) {
      const u = comp[i] ?? 0;
      const trans = getCoreTrans(u);
      if (!trans) {
        return nfaError('Regex NFA transition density exceeds formal linear-time verification budget.');
      }
      const uMap = intraAdj[i]!;
      for (const [sym, list] of trans.entries()) {
        edaWork += Math.max(1, list.length);
        if (edaWork > MAX_EDA_WORK) {
          return nfaError('Regex cyclic state component exceeds formal EDA verification work limit.');
        }
        const targets: number[] = [];
        for (let j = 0; j < list.length; j += 1) {
          const e = list[j];
          if (!e) continue;
          const li = localIdx.get(e.to);
          if (li === undefined) continue;
          if (e.weight >= 2) {
            return nfaError('Regex contains an ambiguous parallel cyclic transition (EDA) risking exponential ReDoS.');
          }
          targets.push(li);
        }
        if (targets.length > 0) {
          uMap.set(sym, targets);
        }
      }
    }

    const numPairs = m * m;
    const pairAdjCache: Array<number[] | null> = new Array<number[] | null>(numPairs).fill(null);
    const pairSeenStamp = new Int32Array(numPairs);
    let pStamp = 0;
    let edaBudgetExceeded = false;

    const getPairNeighbors = (pid: number): readonly number[] => {
      if (edaBudgetExceeded) return [];
      const cached = pairAdjCache[pid];
      if (cached !== null && cached !== undefined) return cached;
      const r = Math.floor(pid / m);
      const c = pid - r * m;
      const rMap = intraAdj[r];
      const cMap = intraAdj[c];
      const out: number[] = [];
      if (rMap && cMap && rMap.size > 0 && cMap.size > 0) {
        pStamp += 1;
        const small = rMap.size <= cMap.size ? rMap : cMap;
        const other = small === rMap ? cMap : rMap;
        const swapped = small === cMap;
        for (const [sym, smallTargets] of small.entries()) {
          edaWork += 1;
          if (edaWork > MAX_EDA_WORK) {
            edaBudgetExceeded = true;
            return [];
          }
          const otherTargets = other.get(sym);
          if (!otherTargets) continue;
          const rTargets = swapped ? otherTargets : smallTargets;
          const cTargets = swapped ? smallTargets : otherTargets;
          for (let ri = 0; ri < rTargets.length; ri += 1) {
            const r2 = rTargets[ri] ?? 0;
            const base = r2 * m;
            for (let ci = 0; ci < cTargets.length; ci += 1) {
              edaWork += 1;
              if (edaWork > MAX_EDA_WORK) {
                edaBudgetExceeded = true;
                return [];
              }
              const c2 = cTargets[ci] ?? 0;
              const nextPid = base + c2;
              if (pairSeenStamp[nextPid] !== pStamp) {
                pairSeenStamp[nextPid] = pStamp;
                out.push(nextPid);
              }
            }
          }
        }
      }
      pairAdjCache[pid] = out;
      return out;
    };

    const diagRoots: number[] = [];
    for (let i = 0; i < m; i += 1) {
      diagRoots.push(i * m + i);
    }

    const prodSccs = computeTarjanSccs(numPairs, getPairNeighbors, diagRoots, () => edaBudgetExceeded);
    if (!prodSccs || edaBudgetExceeded) {
      return nfaError('Regex cyclic state component exceeds formal EDA verification work limit.');
    }
    for (let ps = 0; ps < prodSccs.length; ps += 1) {
      const pComp = prodSccs[ps];
      if (!pComp || pComp.length < 2) continue;
      let hasDiag = false;
      let hasOffDiag = false;
      for (let k = 0; k < pComp.length; k += 1) {
        const pid = pComp[k] ?? 0;
        const r = Math.floor(pid / m);
        const c = pid - r * m;
        if (r === c) hasDiag = true;
        else hasOffDiag = true;
        if (hasDiag && hasOffDiag) {
          return nfaError('Regex exhibits Exponential Degree of Ambiguity (EDA) risking catastrophic ReDoS.');
        }
      }
    }
  }

  // Step 4.3: Check B & C — Exhaustive Clamped Weighted-Subset Automaton BFS
  const startTermWeight = (acceptWeight[startCore] ?? 0) + (deadEndWeight[startCore] ?? 0);
  if (
    startTermWeight >= PATH_LIMIT ||
    (hasCyclicState && startTermWeight >= CYCLIC_NFA_STATE_PATH_LIMIT)
  ) {
    return nfaError('Regex exhibits excessive NFA backtracking path multiplicity in a cyclic automaton risking ReDoS.');
  }
  if (numSyms === 0) return { error: null, maxPathCount, maxTotalPaths, ambiguousPathWork };

  interface WeightedSubsetState {
    states: Int32Array;
    counts: Int32Array;
  }

  const nextCounts = new Int32Array(C);
  const touched: number[] = [];
  const symSeen = new Int32Array(numSyms);
  const activeSyms: number[] = [];
  let symStamp = 0;

  const visited = new Set<string>();
  const visitedSingle = new Set<number>();
  visitedSingle.add((startCore << 6) | 1);
  const visitedTotal = (): number => visited.size + visitedSingle.size;
  const queue: WeightedSubsetState[] = [
    { states: Int32Array.of(startCore), counts: Int32Array.of(1) },
  ];

  let work = 0;
  let qHead = 0;

  while (qHead < queue.length) {
    const cur = queue[qHead];
    qHead += 1;
    if (!cur) continue;

    // Fast path for single-state subset transitions (avoids activeSyms + Map.get + string key allocs)
    if (cur.states.length === 1) {
      const u = cur.states[0] ?? 0;
      const uCnt = cur.counts[0] ?? 0;
      const edges = coreEdgesCompact[u] ?? [];
      if (edges.length === 0) continue;
      if (edges.length === 1) {
        const edge = edges[0];
        if (!edge) continue;
        work += 1;
        if (work > MAX_BFS_WORK) {
          return nfaError('Regex exceeds formal backtracking verification work budget risking ReDoS.');
        }
        const nxtCnt = uCnt * edge.weight;
        if (nxtCnt > maxPathCount) maxPathCount = nxtCnt;
        if (nxtCnt > maxTotalPaths) maxTotalPaths = nxtCnt;
        if (
          nxtCnt >= PATH_LIMIT ||
          nxtCnt >= TOTAL_PATH_LIMIT ||
          (isCyclicState[edge.to] === 1 && nxtCnt >= CYCLIC_SINGLE_EDGE_PATH_LIMIT) ||
          (hasCyclicState && nxtCnt >= CYCLIC_NFA_STATE_PATH_LIMIT)
        ) {
          return nfaError('Regex exhibits excessive NFA backtracking path multiplicity risking ReDoS.');
        }
        const deadCnt = nxtCnt * (deadEndWeight[edge.to] ?? 0);
        const accCnt = nxtCnt * ((acceptWeight[edge.to] ?? 0) + (deadEndWeight[edge.to] ?? 0));
        if (accCnt > maxPathCount) maxPathCount = accCnt;
        if (deadCnt > maxTotalPaths) maxTotalPaths = deadCnt;
        if (
          accCnt >= PATH_LIMIT ||
          (hasCyclicState && accCnt >= CYCLIC_NFA_STATE_PATH_LIMIT)
        ) {
          return nfaError('Regex exhibits excessive accepting path multiplicity risking ReDoS.');
        }
        const sk = (edge.to << 6) | nxtCnt;
        if (!visitedSingle.has(sk)) {
          visitedSingle.add(sk);
          const ambigAdd = nxtCnt >= 2 || deadCnt >= 2 ? Math.max(nxtCnt, deadCnt) : 0;
          if (ambigAdd >= 2) {
            ambiguousPathWork += ambigAdd;
            if (ambiguousPathWork >= maxAmbiguousWork) {
              return nfaError('Regex exceeds cumulative ambiguous NFA backtracking work budget risking ReDoS.');
            }
          }
          if (visitedTotal() >= MAX_BFS_STATES) {
            return nfaError('Regex exhibits excessive NFA ambiguity state-space expansion risking ReDoS.');
          }
          queue.push({
            states: Int32Array.of(edge.to),
            counts: Int32Array.of(nxtCnt),
          });
        }
        continue;
      }

      // Deterministic distinct-single-symbol fast path: avoids Map/WeightedEdge allocations in getCoreTrans()
      symStamp += 1;
      let allDistinctSingleSym = true;
      for (let ei = 0; ei < edges.length; ei += 1) {
        const edge = edges[ei];
        if (!edge || edge.syms.length !== 1) {
          allDistinctSingleSym = false;
          break;
        }
        const sym = edge.syms[0]!;
        if (symSeen[sym] === symStamp) {
          allDistinctSingleSym = false;
          break;
        }
        symSeen[sym] = symStamp;
      }
      if (allDistinctSingleSym) {
        work += edges.length;
        if (work > MAX_BFS_WORK) {
          return nfaError('Regex exceeds formal backtracking verification work budget risking ReDoS.');
        }
        for (let ei = 0; ei < edges.length; ei += 1) {
          const e = edges[ei];
          if (!e) continue;
          const nxtCnt = uCnt * e.weight;
          if (nxtCnt > maxPathCount) maxPathCount = nxtCnt;
          if (nxtCnt > maxTotalPaths) maxTotalPaths = nxtCnt;
          if (
            nxtCnt >= PATH_LIMIT ||
            nxtCnt >= TOTAL_PATH_LIMIT ||
            (isCyclicState[e.to] === 1 && nxtCnt >= CYCLIC_SINGLE_EDGE_PATH_LIMIT) ||
            (hasCyclicState && nxtCnt >= CYCLIC_NFA_STATE_PATH_LIMIT)
          ) {
            return nfaError('Regex exhibits excessive NFA backtracking path multiplicity risking ReDoS.');
          }
          const deadCnt = nxtCnt * (deadEndWeight[e.to] ?? 0);
          const accCnt = nxtCnt * ((acceptWeight[e.to] ?? 0) + (deadEndWeight[e.to] ?? 0));
          if (accCnt > maxPathCount) maxPathCount = accCnt;
          if (deadCnt > maxTotalPaths) maxTotalPaths = deadCnt;
          if (
            accCnt >= PATH_LIMIT ||
            (hasCyclicState && accCnt >= CYCLIC_NFA_STATE_PATH_LIMIT)
          ) {
            return nfaError('Regex exhibits excessive accepting path multiplicity risking ReDoS.');
          }
          const sk = (e.to << 6) | nxtCnt;
          if (!visitedSingle.has(sk)) {
            visitedSingle.add(sk);
            const ambigAdd = nxtCnt >= 2 || deadCnt >= 2 ? Math.max(nxtCnt, deadCnt) : 0;
            if (ambigAdd >= 2) {
              ambiguousPathWork += ambigAdd;
              if (ambiguousPathWork >= maxAmbiguousWork) {
                return nfaError('Regex exceeds cumulative ambiguous NFA backtracking work budget risking ReDoS.');
              }
            }
            if (visitedTotal() >= MAX_BFS_STATES) {
              return nfaError('Regex exhibits excessive NFA ambiguity state-space expansion risking ReDoS.');
            }
            queue.push({
              states: Int32Array.of(e.to),
              counts: Int32Array.of(nxtCnt),
            });
          }
        }
        continue;
      }

      const trans = getCoreTrans(u);
      if (!trans) {
        return nfaError('Regex NFA transition density exceeds formal linear-time verification budget.');
      }
      for (const list of trans.values()) {
        work += list.length;
        if (work > MAX_BFS_WORK) {
          return nfaError('Regex exceeds formal backtracking verification work budget risking ReDoS.');
        }
        if (list.length === 1) {
          const e = list[0];
          if (!e) continue;
          const nxtCnt = uCnt * e.weight;
          if (nxtCnt > maxPathCount) maxPathCount = nxtCnt;
          if (nxtCnt > maxTotalPaths) maxTotalPaths = nxtCnt;
          if (
            nxtCnt >= PATH_LIMIT ||
            nxtCnt >= TOTAL_PATH_LIMIT ||
            (isCyclicState[e.to] === 1 && nxtCnt >= CYCLIC_SINGLE_EDGE_PATH_LIMIT) ||
            (hasCyclicState && nxtCnt >= CYCLIC_NFA_STATE_PATH_LIMIT)
          ) {
            return nfaError('Regex exhibits excessive NFA backtracking path multiplicity risking ReDoS.');
          }
          const deadCnt = nxtCnt * (deadEndWeight[e.to] ?? 0);
          const accCnt = nxtCnt * ((acceptWeight[e.to] ?? 0) + (deadEndWeight[e.to] ?? 0));
          if (accCnt > maxPathCount) maxPathCount = accCnt;
          if (deadCnt > maxTotalPaths) maxTotalPaths = deadCnt;
          if (
            accCnt >= PATH_LIMIT ||
            (hasCyclicState && accCnt >= CYCLIC_NFA_STATE_PATH_LIMIT)
          ) {
            return nfaError('Regex exhibits excessive accepting path multiplicity risking ReDoS.');
          }
          const sk = (e.to << 6) | nxtCnt;
          if (!visitedSingle.has(sk)) {
            visitedSingle.add(sk);
            const ambigAdd = nxtCnt >= 2 || deadCnt >= 2 ? Math.max(nxtCnt, deadCnt) : 0;
            if (ambigAdd >= 2) {
              ambiguousPathWork += ambigAdd;
              if (ambiguousPathWork >= maxAmbiguousWork) {
                return nfaError('Regex exceeds cumulative ambiguous NFA backtracking work budget risking ReDoS.');
              }
            }
            if (visitedTotal() >= MAX_BFS_STATES) {
              return nfaError('Regex exhibits excessive NFA ambiguity state-space expansion risking ReDoS.');
            }
            queue.push({
              states: Int32Array.of(e.to),
              counts: Int32Array.of(nxtCnt),
            });
          }
          continue;
        }

        touched.length = 0;
        let exceeded = false;
        for (let j = 0; j < list.length; j += 1) {
          const e = list[j];
          if (!e) continue;
          const prev = nextCounts[e.to] ?? 0;
          if (prev === 0) touched.push(e.to);
          const sum = prev + uCnt * e.weight;
          if (sum > maxPathCount) maxPathCount = sum;
          if (
            sum >= PATH_LIMIT ||
            (isCyclicState[e.to] === 1 && sum >= CYCLIC_STATE_PATH_LIMIT) ||
            (hasCyclicState && sum >= CYCLIC_NFA_STATE_PATH_LIMIT)
          ) {
            exceeded = true;
            break;
          }
          nextCounts[e.to] = sum;
        }
        if (exceeded) {
          for (let t = 0; t < touched.length; t += 1) {
            const st = touched[t];
            if (st !== undefined) nextCounts[st] = 0;
          }
          return nfaError('Regex exhibits excessive NFA backtracking path multiplicity risking exponential/polynomial ReDoS.');
        }
        if (touched.length === 0) continue;
        if (touched.length > 1) touched.sort((a, b) => a - b);

        let total = 0;
        let accTotal = 0;
        let deadTotal = 0;
        let key = '';
        for (let t = 0; t < touched.length; t += 1) {
          const st = touched[t] ?? 0;
          const cnt = nextCounts[st] ?? 0;
          total += cnt;
          const deadAdd = cnt * (deadEndWeight[st] ?? 0);
          deadTotal += deadAdd;
          accTotal += cnt * (acceptWeight[st] ?? 0) + deadAdd;
          if (t > 0) key += ',';
          key += `${st}:${cnt}`;
        }
        if (total > maxTotalPaths) maxTotalPaths = total;
        if (deadTotal > maxTotalPaths) maxTotalPaths = deadTotal;
        if (accTotal > maxPathCount) maxPathCount = accTotal;
        if (
          total >= TOTAL_PATH_LIMIT ||
          accTotal >= PATH_LIMIT ||
          (hasCyclicState &&
            (total >= CYCLIC_NFA_TOTAL_PATH_LIMIT || accTotal >= CYCLIC_NFA_STATE_PATH_LIMIT))
        ) {
          for (let t = 0; t < touched.length; t += 1) {
            const st = touched[t];
            if (st !== undefined) nextCounts[st] = 0;
          }
          return nfaError('Regex exhibits excessive NFA backtracking path multiplicity risking exponential/polynomial ReDoS.');
        }
        if (!visited.has(key)) {
          visited.add(key);
          const ambigAdd = total >= 2 || deadTotal >= 2 ? Math.max(total, deadTotal) : 0;
          if (ambigAdd >= 2) {
            ambiguousPathWork += ambigAdd;
            if (ambiguousPathWork >= maxAmbiguousWork) {
              for (let t = 0; t < touched.length; t += 1) {
                const st = touched[t];
                if (st !== undefined) nextCounts[st] = 0;
              }
              return nfaError('Regex exceeds cumulative ambiguous NFA backtracking work budget risking ReDoS.');
            }
          }
          if (visitedTotal() >= MAX_BFS_STATES) {
            for (let t = 0; t < touched.length; t += 1) {
              const st = touched[t];
              if (st !== undefined) nextCounts[st] = 0;
            }
            return nfaError('Regex exhibits excessive NFA ambiguity state-space expansion risking ReDoS.');
          }
          const nextStates = new Int32Array(touched.length);
          const nextVals = new Int32Array(touched.length);
          for (let t = 0; t < touched.length; t += 1) {
            const st = touched[t] ?? 0;
            nextStates[t] = st;
            nextVals[t] = nextCounts[st] ?? 0;
            nextCounts[st] = 0;
          }
          queue.push({ states: nextStates, counts: nextVals });
        } else {
          for (let t = 0; t < touched.length; t += 1) {
            const st = touched[t];
            if (st !== undefined) nextCounts[st] = 0;
          }
        }
      }
      continue;
    }

    symStamp += 1;
    activeSyms.length = 0;
    for (let idx = 0; idx < cur.states.length; idx += 1) {
      const u = cur.states[idx] ?? 0;
      const trans = getCoreTrans(u);
      if (!trans) {
        return nfaError('Regex NFA transition density exceeds formal linear-time verification budget.');
      }
      for (const sym of trans.keys()) {
        work += 1;
        if (work > MAX_BFS_WORK) {
          return nfaError('Regex exceeds formal backtracking verification work budget risking ReDoS.');
        }
        if (symSeen[sym] !== symStamp) {
          symSeen[sym] = symStamp;
          activeSyms.push(sym);
          if (activeSyms.length === numSyms) break;
        }
      }
      if (activeSyms.length === numSyms) break;
    }

    for (let si = 0; si < activeSyms.length; si += 1) {
      const sym = activeSyms[si] ?? 0;
      work += cur.states.length;
      if (work > MAX_BFS_WORK) {
        return nfaError('Regex exceeds formal backtracking verification work budget risking ReDoS.');
      }

      touched.length = 0;
      let exceeded = false;
      let workExceeded = false;

      for (let idx = 0; idx < cur.states.length; idx += 1) {
        const u = cur.states[idx] ?? 0;
        const uCnt = cur.counts[idx] ?? 0;
        const trans = getCoreTrans(u);
        if (!trans) {
          workExceeded = true;
          break;
        }
        const list = trans.get(sym);
        if (!list) continue;
        for (let j = 0; j < list.length; j += 1) {
          work += 1;
          if (work > MAX_BFS_WORK) {
            workExceeded = true;
            break;
          }
          const e = list[j];
          if (!e) continue;
          const prev = nextCounts[e.to] ?? 0;
          if (prev === 0) touched.push(e.to);
          const sum = prev + uCnt * e.weight;
          if (sum > maxPathCount) maxPathCount = sum;
          if (
            sum >= PATH_LIMIT ||
            (isCyclicState[e.to] === 1 && sum >= CYCLIC_STATE_PATH_LIMIT) ||
            (hasCyclicState && sum >= CYCLIC_NFA_STATE_PATH_LIMIT)
          ) {
            exceeded = true;
            break;
          }
          nextCounts[e.to] = sum;
        }
        if (exceeded || workExceeded) break;
      }

      if (workExceeded || exceeded) {
        for (let t = 0; t < touched.length; t += 1) {
          const st = touched[t];
          if (st !== undefined) nextCounts[st] = 0;
        }
        return nfaError(
          workExceeded
            ? 'Regex exceeds formal backtracking verification work budget risking ReDoS.'
            : 'Regex exhibits excessive NFA backtracking path multiplicity risking exponential/polynomial ReDoS.',
        );
      }

      if (touched.length === 0) continue;
      if (touched.length === 1) {
        const st = touched[0] ?? 0;
        const cnt = nextCounts[st] ?? 0;
        nextCounts[st] = 0;
        const deadCnt = cnt * (deadEndWeight[st] ?? 0);
        const accTotal = cnt * ((acceptWeight[st] ?? 0) + (deadEndWeight[st] ?? 0));
        if (cnt > maxTotalPaths) maxTotalPaths = cnt;
        if (deadCnt > maxTotalPaths) maxTotalPaths = deadCnt;
        if (accTotal > maxPathCount) maxPathCount = accTotal;
        if (
          cnt >= TOTAL_PATH_LIMIT ||
          accTotal >= PATH_LIMIT ||
          (isCyclicState[st] === 1 && cnt >= CYCLIC_STATE_PATH_LIMIT) ||
          (hasCyclicState &&
            (cnt >= CYCLIC_NFA_STATE_PATH_LIMIT || accTotal >= CYCLIC_NFA_STATE_PATH_LIMIT))
        ) {
          return nfaError('Regex exhibits excessive NFA backtracking path multiplicity risking exponential/polynomial ReDoS.');
        }
        const sk = (st << 6) | cnt;
        if (!visitedSingle.has(sk)) {
          visitedSingle.add(sk);
          const ambigAdd = cnt >= 2 || deadCnt >= 2 ? Math.max(cnt, deadCnt) : 0;
          if (ambigAdd >= 2) {
            ambiguousPathWork += ambigAdd;
            if (ambiguousPathWork >= maxAmbiguousWork) {
              return nfaError('Regex exceeds cumulative ambiguous NFA backtracking work budget risking ReDoS.');
            }
          }
          if (visitedTotal() >= MAX_BFS_STATES) {
            return nfaError('Regex exhibits excessive NFA ambiguity state-space expansion risking ReDoS.');
          }
          queue.push({ states: Int32Array.of(st), counts: Int32Array.of(cnt) });
        }
        continue;
      }

      if (touched.length > 1) touched.sort((a, b) => a - b);

      let total = 0;
      let accTotal = 0;
      let deadTotal = 0;
      let key = '';
      for (let t = 0; t < touched.length; t += 1) {
        const st = touched[t] ?? 0;
        const cnt = nextCounts[st] ?? 0;
        total += cnt;
        const deadAdd = cnt * (deadEndWeight[st] ?? 0);
        deadTotal += deadAdd;
        accTotal += cnt * (acceptWeight[st] ?? 0) + deadAdd;
        if (t > 0) key += ',';
        key += `${st}:${cnt}`;
      }
      if (total > maxTotalPaths) maxTotalPaths = total;
      if (deadTotal > maxTotalPaths) maxTotalPaths = deadTotal;
      if (accTotal > maxPathCount) maxPathCount = accTotal;

      if (
        total >= TOTAL_PATH_LIMIT ||
        accTotal >= PATH_LIMIT ||
        (hasCyclicState &&
          (total >= CYCLIC_NFA_TOTAL_PATH_LIMIT || accTotal >= CYCLIC_NFA_STATE_PATH_LIMIT))
      ) {
        for (let t = 0; t < touched.length; t += 1) {
          const st = touched[t];
          if (st !== undefined) nextCounts[st] = 0;
        }
        return nfaError('Regex exhibits excessive NFA backtracking path multiplicity risking exponential/polynomial ReDoS.');
      }

      if (!visited.has(key)) {
        visited.add(key);
        const ambigAdd = total >= 2 || deadTotal >= 2 ? Math.max(total, deadTotal) : 0;
        if (ambigAdd >= 2) {
          ambiguousPathWork += ambigAdd;
          if (ambiguousPathWork >= maxAmbiguousWork) {
            for (let t = 0; t < touched.length; t += 1) {
              const st = touched[t];
              if (st !== undefined) nextCounts[st] = 0;
            }
            return nfaError('Regex exceeds cumulative ambiguous NFA backtracking work budget risking ReDoS.');
          }
        }
        if (visitedTotal() >= MAX_BFS_STATES) {
          for (let t = 0; t < touched.length; t += 1) {
            const st = touched[t];
            if (st !== undefined) nextCounts[st] = 0;
          }
          return nfaError('Regex exhibits excessive NFA ambiguity state-space expansion risking ReDoS.');
        }
        const nextStates = new Int32Array(touched.length);
        const nextVals = new Int32Array(touched.length);
        for (let t = 0; t < touched.length; t += 1) {
          const st = touched[t] ?? 0;
          nextStates[t] = st;
          nextVals[t] = nextCounts[st] ?? 0;
          nextCounts[st] = 0;
        }
        queue.push({ states: nextStates, counts: nextVals });
      } else {
        for (let t = 0; t < touched.length; t += 1) {
          const st = touched[t];
          if (st !== undefined) nextCounts[st] = 0;
        }
      }
    }
  }

  return { error: null, maxPathCount, maxTotalPaths, ambiguousPathWork };
}

function analyzeAstWithNfa(
  ast: AstNode,
  maxAmbiguousWork = MAX_AMBIGUOUS_PATH_WORK,
): NfaAnalysisResult {
  const alphabet = buildAlphabetPartition(ast);
  const nfa = compileAstToNfa(ast, alphabet);
  if (!nfa) {
    return nfaError('Regex NFA state count exceeds linear-time formal verification cap.');
  }
  return analyzeNfaAmbiguity(nfa, alphabet.numSyms, maxAmbiguousWork);
}

/**
 * Formal static ReDoS safety analyzer combining:
 * 1. Exact ECMAScript AST parser with 131-bit CharSet universe (128 ASCII + 3 non-ASCII buckets)
 * 2. Minimal structural guards (lookarounds, backreferences, empty loops, unanchored weak barriers)
 * 3. Monotonic sound Thompson NFA -> Weighted Glushkov NFA compilation
 * 4. Exact Tarjan SCC intra-SCC Product-Automaton EDA + Exhaustive Clamped Weighted-Subset BFS
 * 5. Independent formal NFA verification of every lookaround (reversed for lookbehinds)
 */
export function checkRegexSafety(pattern: string, flags = ''): RegexSafetyResult {
  if (typeof pattern !== 'string' || pattern.length === 0) {
    return {
      safe: false,
      code: 'INVALID_REGEX',
      reason: 'Regex pattern must be a non-empty string.',
    };
  }
  if (pattern.length > MAX_PATTERN_LENGTH) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: `Regex pattern length (${pattern.length}) exceeds limit of ${MAX_PATTERN_LENGTH} characters.`,
    };
  }
  if (typeof flags !== 'string') {
    return { safe: false, code: 'INVALID_REGEX', reason: 'Regex flags must be a string.' };
  }

  const seenFlags = new Set<string>();
  for (let i = 0; i < flags.length; i += 1) {
    const ch = flags.charAt(i);
    if (!ALLOWED_FLAGS.has(ch) || seenFlags.has(ch)) {
      return {
        safe: false,
        code: 'INVALID_REGEX',
        reason: `Unsupported or duplicate regex flag "${ch}". Allowed flags: i, m, u, s.`,
      };
    }
    seenFlags.add(ch);
  }

  try {
    // Verify genuine JS RegExp compilation syntax first
    new RegExp(pattern, flags);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid regular expression syntax';
    return { safe: false, code: 'INVALID_REGEX', reason: msg };
  }

  const parser = new RegexAstParser(
    pattern,
    seenFlags.has('i'),
    seenFlags.has('s'),
    seenFlags.has('u'),
  );
  const ast = parser.parse();

  if (parser.hasBackreference) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: 'Backreferences (\\1..\\9, \\k<name>) are rejected for ReDoS safety.',
    };
  }
  if (parser.hasUnsupportedModifier) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: 'Inline regex flag modifiers (?i:...) are rejected for ReDoS safety.',
    };
  }
  if (parser.maxDepth > MAX_NESTING_DEPTH) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: `Regex nesting depth (${parser.maxDepth}) exceeds maximum allowed depth of ${MAX_NESTING_DEPTH}.`,
    };
  }
  if (parser.exceededFiniteQuantifier) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: `Bounded quantifier exceeds maximum repetition count of ${MAX_FINITE_QUANTIFIER}.`,
    };
  }
  if (parser.capturingGroups > MAX_CAPTURING_GROUPS) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: `Regex capturing group count (${parser.capturingGroups}) exceeds maximum allowed limit of ${MAX_CAPTURING_GROUPS}.`,
    };
  }

  // Stage 1A: Exact unflattened capturing-group safety check
  const capErr = checkCapturingGroupSafety(ast, false, false, false);
  if (capErr !== null) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: capErr,
    };
  }

  // Stage 1: Minimal structural AST guards
  const stage1State: Stage1State = {
    scopedLookCount: 0,
    scopedLookLenSum: 0,
    overlappingLookCount: 0,
    totalLookCount: 0,
    totalLookLenSum: 0,
    barrierWork: 0,
  };
  const structuralErr = checkStructuralSafety(
    ast,
    false,
    false,
    false,
    emptyCharSet(),
    stage1State,
  );
  if (structuralErr !== null) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: structuralErr,
    };
  }

  // Stages 2-4: Formal NFA ambiguity & bounded-backtracking verification on main AST
  const mainNfaRes = analyzeAstWithNfa(ast);
  if (mainNfaRes.error !== null) {
    return {
      safe: false,
      code: 'REDOS_UNSAFE',
      reason: mainNfaRes.error,
    };
  }

  // Stage 5: Independent formal NFA verification of EVERY lookaround body
  // (using reversed AST for right-to-left lookbehinds so unsatisfiable left prefixes cannot mask traps)
  const outerAmbiguous = mainNfaRes.maxPathCount > 1 || mainNfaRes.maxTotalPaths >= 4;
  let ambigLookCount = 0;
  let ambigLookLenSum = 0;
  let totalLookAmbigWork = 0;
  let totalLookAmbigWeightedSpan = 0;
  const lookarounds: CollectedLookaround[] = [];
  collectLookarounds(ast, false, false, lookarounds);
  for (let i = 0; i < lookarounds.length; i += 1) {
    const item = lookarounds[i];
    if (!item) continue;
    const lg = item.node;
    const lookLen = maxMatchLength(lg.body);
    if (outerAmbiguous) {
      if (containsVariableQuantifier(lg.body, true) || lookLen > MAX_SCOPED_LOOKAROUND_SPAN) {
        return {
          safe: false,
          code: 'REDOS_UNSAFE',
          reason:
            'Lookaround with variable quantifier or long span combined with multi-path outer NFA risks multiplicative ReDoS backtracking.',
        };
      }
      ambigLookCount += 1;
      ambigLookLenSum += lookLen;
      if (
        ambigLookCount > MAX_SCOPED_LOOKAROUND_COUNT ||
        ambigLookLenSum > MAX_SCOPED_LOOKAROUND_SPAN ||
        mainNfaRes.maxPathCount * Math.max(1, ambigLookLenSum) >= PATH_LIMIT ||
        mainNfaRes.maxTotalPaths * Math.max(1, ambigLookLenSum) >= TOTAL_PATH_LIMIT
      ) {
        return {
          safe: false,
          code: 'REDOS_UNSAFE',
          reason:
            'Cumulative lookarounds combined with multi-path outer NFA exceed linear-time ReDoS safety cap.',
        };
      }
    }
    const bodyAst = isLookbehindGroup(lg) ? reverseAst(lg.body) : lg.body;
    const remainingLookWork = Math.max(1, MAX_LOOKAROUND_AMBIGUOUS_WORK - totalLookAmbigWork);
    const lookRes = analyzeAstWithNfa(bodyAst, remainingLookWork);
    if (lookRes.error !== null) {
      return {
        safe: false,
        code: 'REDOS_UNSAFE',
        reason: `Lookaround expression failed ReDoS safety verification: ${lookRes.error}`,
      };
    }
    totalLookAmbigWork += lookRes.ambiguousPathWork;
    if (totalLookAmbigWork >= MAX_LOOKAROUND_AMBIGUOUS_WORK) {
      return {
        safe: false,
        code: 'REDOS_UNSAFE',
        reason:
          'Cumulative ambiguous lookaround backtracking work exceeds linear-time ReDoS safety cap.',
      };
    }
    if (lookRes.maxPathCount > 1 || lookRes.maxTotalPaths >= 4) {
      totalLookAmbigWeightedSpan += lookRes.maxTotalPaths * Math.max(1, lookLen);
      if (totalLookAmbigWeightedSpan >= MAX_LOOKAROUND_AMBIGUOUS_WORK) {
        return {
          safe: false,
          code: 'REDOS_UNSAFE',
          reason:
            'Cumulative multi-path lookaround span exceeds linear-time ReDoS safety cap.',
        };
      }
    }
    if (
      (item.inRepeating || item.outerHasSubstantialVarQuant || outerAmbiguous) &&
      (lookRes.maxPathCount > 1 || lookRes.maxTotalPaths > 1)
    ) {
      return {
        safe: false,
        code: 'REDOS_UNSAFE',
        reason:
          'Ambiguous lookaround combined with outer repeating, variable-quantifier, or multi-path expression risks multiplicative backtracking.',
      };
    }
    if (
      mainNfaRes.maxPathCount * lookRes.maxPathCount >= PATH_LIMIT ||
      mainNfaRes.maxTotalPaths * lookRes.maxTotalPaths >= TOTAL_PATH_LIMIT
    ) {
      return {
        safe: false,
        code: 'REDOS_UNSAFE',
        reason:
          'Multiplicative backtracking between outer expression and lookaround exceeds linear-time ReDoS safety cap.',
      };
    }
  }

  return {
    safe: true,
    capturingGroups: parser.capturingGroups,
  };
}

export const validateRegexSafety = checkRegexSafety;
