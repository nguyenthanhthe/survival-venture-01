import { scrubRawSecrets } from '@suite/reporters';
import { sha256Hex, pseudonymizeValue } from '../crypto/sha256.js';
import { LineIndex } from '../engine/lineIndex.js';
import { applyTextEdits } from '../engine/textEdits.js';
import { scrubMetadataText } from './metadataScrub.js';
import { maskPartialValue } from './partial.js';
import { normalizeTypeLabel } from './placeholders.js';
import { VaultSession } from '../vault/vault.js';
import type {
  CompiledCustomRule,
  FindingMetadata,
  LocalTextEdit,
  RawCandidate,
  RedactionFinding,
  RedactionMode,
  RedactionToggleOptions,
  SuppressedFindingProjection,
} from '../types.js';

/**
 * Deterministic, mode-invariant, toggle-invariant finding instance ID (`f_<12hex>`).
 * Contains zero raw secret material.
 */
export function computeFindingId(params: {
  ruleId: string;
  type: string;
  startOffset: number;
  endOffset: number;
  path?: string;
}): string {
  const key = `${params.ruleId}|${normalizeTypeLabel(params.type)}|${params.startOffset}|${params.endOffset}|${params.path ?? ''}`;
  return `f_${sha256Hex(key).slice(0, 12)}`;
}

export function toStringSet(input?: readonly string[] | ReadonlySet<string>): ReadonlySet<string> {
  if (!input) return new Set<string>();
  if (input instanceof Set) return input;
  return new Set<string>(input);
}

export function normalizeToggles(
  toggles?: RedactionToggleOptions,
): RedactionToggleOptions | undefined {
  if (!toggles) return undefined;
  return {
    disabledFindingIds: toStringSet(toggles.disabledFindingIds),
    disabledCategories: toStringSet(toggles.disabledCategories),
    disabledTypes: toStringSet(toggles.disabledTypes),
  };
}

export function isFindingEnabled(
  findingId: string,
  category: string,
  type: string,
  toggles?: RedactionToggleOptions,
): boolean {
  if (!toggles) return true;
  const disabledIds = toStringSet(toggles.disabledFindingIds);
  if (disabledIds.has(findingId)) return false;
  const disabledCats = toStringSet(toggles.disabledCategories);
  if (disabledCats.has(category)) return false;
  const disabledTypes = toStringSet(toggles.disabledTypes);
  if (disabledTypes.has(type) || disabledTypes.has(normalizeTypeLabel(type))) return false;
  return true;
}

/**
 * Computes the replacement string for a candidate under the requested RedactionMode.
 * Only writes to `vaultSession` when `mode === 'tokenize'` AND `enabled === true`.
 */
export function computeReplacement(
  candidate: RawCandidate,
  mode: RedactionMode,
  enabled: boolean,
  vaultSession?: VaultSession,
): string {
  const normType = normalizeTypeLabel(candidate.type);
  switch (mode) {
    case 'mask':
      return `[REDACTED:${normType}]`;
    case 'tokenize':
      if (enabled && vaultSession) {
        return vaultSession.assign(normType, candidate.category, candidate.rawValue);
      }
      return `[REDACTED:${normType}]`;
    case 'partial':
      // HAR sanitizer already extracts single cookie values from Cookie/Set-Cookie headers & cookies[];
      // mask them as opaque scalar secrets so interior '=' or ';' cannot be double-parsed.
      if (candidate.category === 'har' && normType === 'COOKIE') {
        return maskPartialValue(candidate.rawValue, 'GENERIC_SECRET');
      }
      return maskPartialValue(candidate.rawValue, normType);
    case 'pseudonym':
      return pseudonymizeValue(candidate.rawValue);
  }
}

export interface MaterializedCandidate {
  candidate: RawCandidate;
  findingId: string;
  enabled: boolean;
  replacement: string;
  shadowReplacement: string;
  valueSha256: string;
}

/**
 * Builds a single-line safe excerpt strictly from a fully-redacted shadow source line
 * (where EVERY finding on the line — including disabled findings — is replaced!)
 * and passes through `@suite/reporters`'s `scrubRawSecrets()` as defense-in-depth.
 */
export function buildSafeExcerptFromShadow(
  shadowLine: string,
  centerOffsetInLine: number,
  maxLen = 120,
): string {
  const windowRadius = Math.max(maxLen, 160);
  const clampedCenter = Math.max(0, Math.min(shadowLine.length, centerOffsetInLine));
  const winStart = Math.max(0, clampedCenter - windowRadius);
  const winEnd = Math.min(shadowLine.length, clampedCenter + windowRadius);
  const rawWindow = shadowLine.slice(winStart, winEnd);
  const normalized = rawWindow.replace(/\r?\n/g, ' ');
  const scrubbedRaw = scrubRawSecrets(normalized);

  if (winStart === 0 && winEnd === shadowLine.length) {
    const trimmed = scrubbedRaw.trim();
    if (trimmed.length <= maxLen) {
      return trimmed;
    }
    const leadTrim = scrubbedRaw.length - scrubbedRaw.trimStart().length;
    const localCenter = Math.max(0, Math.min(trimmed.length, clampedCenter - leadTrim));
    const half = Math.floor(maxLen / 2);
    let sliceStart = Math.max(0, localCenter - half);
    let sliceEnd = sliceStart + maxLen;
    if (sliceEnd > trimmed.length) {
      sliceEnd = trimmed.length;
      sliceStart = Math.max(0, sliceEnd - maxLen);
    }
    const prefix = sliceStart > 0 ? '…' : '';
    const suffix = sliceEnd < trimmed.length ? '…' : '';
    const bodyLen = Math.max(1, maxLen - prefix.length - suffix.length);
    return `${prefix}${trimmed.slice(sliceStart, sliceStart + bodyLen)}${suffix}`;
  }

  const leadTrim = winStart === 0 ? scrubbedRaw.length - scrubbedRaw.trimStart().length : 0;
  const scrubbed = winEnd === shadowLine.length
    ? scrubbedRaw.slice(leadTrim).trimEnd()
    : scrubbedRaw.slice(leadTrim);
  const localCenter = Math.max(0, Math.min(scrubbed.length, clampedCenter - winStart - leadTrim));
  const half = Math.floor(maxLen / 2);
  let sliceStart = Math.max(0, localCenter - half);
  let sliceEnd = sliceStart + maxLen;
  if (sliceEnd > scrubbed.length) {
    sliceEnd = scrubbed.length;
    sliceStart = Math.max(0, sliceEnd - maxLen);
  }
  const prefix = winStart > 0 || sliceStart > 0 ? '…' : '';
  const suffix = winEnd < shadowLine.length || sliceEnd < scrubbed.length ? '…' : '';
  const bodyLen = Math.max(1, maxLen - prefix.length - suffix.length);
  return `${prefix}${scrubbed.slice(sliceStart, sliceStart + bodyLen)}${suffix}`;
}

export interface KeySegmentSpanRef {
  segId: number;
  rawKey: string;
  localStart: number;
  localEnd: number;
}

/**
 * Builds a fully-redacted shadow text for raw/span-based documents and computes safe
 * RedactionFinding[] + SuppressedFindingProjection[] with ZERO raw secret leakage.
 */
export function materializeFindingsFromSpans(params: {
  sourceText: string;
  lineIndex: LineIndex;
  fileName: string;
  candidates: readonly RawCandidate[];
  mode: RedactionMode;
  toggles?: RedactionToggleOptions;
  vaultSession: VaultSession;
  customRules?: readonly CompiledCustomRule[];
  keySegmentSpans?: ReadonlyMap<RawCandidate, KeySegmentSpanRef>;
}): {
  materialized: MaterializedCandidate[];
  findings: RedactionFinding[];
  suppressedProjections: SuppressedFindingProjection[];
} {
  const {
    sourceText,
    lineIndex,
    fileName,
    candidates,
    mode,
    toggles,
    vaultSession,
    customRules,
    keySegmentSpans,
  } = params;

  const valueHashCache = new Map<string, string>();
  const hashRawValue = (val: string): string => {
    const cached = valueHashCache.get(val);
    if (cached !== undefined) return cached;
    const h = sha256Hex(val);
    if (valueHashCache.size < 2048) valueHashCache.set(val, h);
    return h;
  };

  const normalizedToggles = normalizeToggles(toggles);
  const materialized: MaterializedCandidate[] = [];
  for (let i = 0; i < candidates.length; i += 1) {
    const c = candidates[i];
    if (!c) continue;
    const normType = normalizeTypeLabel(c.type);
    const findingId = computeFindingId({
      ruleId: c.ruleId,
      type: normType,
      startOffset: c.start,
      endOffset: c.end,
      path: c.path,
    });
    const enabled = isFindingEnabled(findingId, c.category, normType, normalizedToggles);
    const replacement = computeReplacement(c, mode, enabled, vaultSession);
    const shadowReplacement = enabled ? replacement : `[REDACTED:${normType}]`;
    const valueSha256 = hashRawValue(c.rawValue);
    materialized.push({
      candidate: c,
      findingId,
      enabled,
      replacement,
      shadowReplacement,
      valueSha256,
    });
  }

  // Collect every line that needs a shadow excerpt, then attach every finding (including
  // multiline findings spanning [startLine..endLine]) to all overlapping needed lines so
  // multiline secret tails NEVER leak into neighboring findings' maskedExcerpts.
  const startLines = new Map<string, number>();
  const endLines = new Map<string, number>();
  const neededLines = new Set<number>();

  for (let i = 0; i < materialized.length; i += 1) {
    const m = materialized[i];
    if (!m) continue;
    const startLine = lineIndex.positionAt(m.candidate.start).line;
    const endLine = lineIndex.positionAt(Math.max(m.candidate.start, m.candidate.end - 1)).line;
    startLines.set(m.findingId, startLine);
    endLines.set(m.findingId, endLine);
    neededLines.add(startLine);
  }

  const byLine = new Map<number, MaterializedCandidate[]>();
  const attachToLine = (lineNum: number, item: MaterializedCandidate) => {
    let list = byLine.get(lineNum);
    if (!list) {
      list = [];
      byLine.set(lineNum, list);
    }
    list.push(item);
  };

  for (let i = 0; i < materialized.length; i += 1) {
    const m = materialized[i];
    if (!m) continue;
    const sLine = startLines.get(m.findingId) ?? 1;
    const eLine = endLines.get(m.findingId) ?? sLine;
    if (eLine === sLine) {
      attachToLine(sLine, m);
    } else if (eLine - sLine <= neededLines.size) {
      for (let ln = sLine; ln <= eLine; ln += 1) {
        if (neededLines.has(ln)) {
          attachToLine(ln, m);
        }
      }
    } else {
      for (const ln of neededLines) {
        if (ln >= sLine && ln <= eLine) {
          attachToLine(ln, m);
        }
      }
    }
  }

  const shadowLines = new Map<number, string>();
  const shadowCenters = new Map<string, number>();

  for (const [lineNum, items] of byLine.entries()) {
    const lineStart = lineIndex.getLineStartOffset(lineNum);
    const lineEnd = lineIndex.getLineEndOffset(lineNum);
    const sorted = [...items].sort(
      (a, b) => Math.max(lineStart, a.candidate.start) - Math.max(lineStart, b.candidate.start),
    );

    const chunks: string[] = [];
    let shadowLen = 0;
    let cursor = lineStart;
    for (let i = 0; i < sorted.length; i += 1) {
      const m = sorted[i];
      if (!m) continue;
      const segStart = Math.max(lineStart, m.candidate.start);
      const segEnd = Math.min(lineEnd, m.candidate.end);
      if (segStart < cursor) continue;
      if (segStart > cursor) {
        const gap = sourceText.slice(cursor, segStart);
        chunks.push(gap);
        shadowLen += gap.length;
      }
      if (startLines.get(m.findingId) === lineNum) {
        const center = shadowLen + Math.floor(m.shadowReplacement.length / 2);
        shadowCenters.set(m.findingId, center);
      }
      chunks.push(m.shadowReplacement);
      shadowLen += m.shadowReplacement.length;
      cursor = Math.max(cursor, segEnd);
    }
    if (cursor < lineEnd) {
      chunks.push(sourceText.slice(cursor, lineEnd));
    }
    shadowLines.set(lineNum, chunks.join(''));
  }

  // Track cumulative UTF-16 delta from enabled replacements for informational sanitized offsets
  let delta = 0;
  const findings: RedactionFinding[] = [];
  const suppressedProjections: SuppressedFindingProjection[] = [];
  const scrubCache = new Map<string, string>();
  const scrubCached = (s: string): string => {
    const cached = scrubCache.get(s);
    if (cached !== undefined) return cached;
    const cleaned = scrubRawSecrets(s);
    if (scrubCache.size < 2048) scrubCache.set(s, cleaned);
    return cleaned;
  };

  const scrubMetaCache = new Map<string, string>();
  const scrubMetaCached = (s: string): string => {
    const cached = scrubMetaCache.get(s);
    if (cached !== undefined) return cached;
    const cleaned = scrubMetadataText(s, customRules);
    if (scrubMetaCache.size < 2048) scrubMetaCache.set(s, cleaned);
    return cleaned;
  };

  // Per-segment shadow texts for structured key/header segments (json-key, env-key, CSV row-0 header),
  // ensuring prefixed/substring keys AND high-entropy keys never leak verbatim into metadata or paths.
  const shadowByKeyText = new Map<string, string>();
  if (keySegmentSpans && keySegmentSpans.size > 0) {
    const keyEditsBySeg = new Map<number, { rawKey: string; edits: LocalTextEdit[] }>();
    for (let i = 0; i < materialized.length; i += 1) {
      const m = materialized[i];
      if (!m) continue;
      const ref = keySegmentSpans.get(m.candidate);
      if (!ref) continue;
      let entry = keyEditsBySeg.get(ref.segId);
      if (!entry) {
        entry = { rawKey: ref.rawKey, edits: [] };
        keyEditsBySeg.set(ref.segId, entry);
      }
      entry.edits.push({
        start: ref.localStart,
        end: ref.localEnd,
        replacement: m.shadowReplacement,
      });
    }
    for (const entry of keyEditsBySeg.values()) {
      if (entry.edits.length === 0) continue;
      const shadowKey = applyTextEdits(entry.rawKey, entry.edits);
      shadowByKeyText.set(entry.rawKey, shadowKey);
      const trimmedRaw = entry.rawKey.trim();
      if (trimmedRaw.length > 0 && !shadowByKeyText.has(trimmedRaw)) {
        shadowByKeyText.set(trimmedRaw, shadowKey.trim());
      }
    }
  }

  // O(1) lookup of shadow replacements for any finding whose exact rawValue appears as a key/header
  const shadowByRaw = new Map<string, string>();
  for (let i = 0; i < materialized.length; i += 1) {
    const m = materialized[i];
    if (!m) continue;
    const raw = m.candidate.rawValue;
    if (raw.length >= 6 && raw.length <= 256 && !shadowByRaw.has(raw)) {
      shadowByRaw.set(raw, m.shadowReplacement);
    }
  }

  const scrubKeyOrSegment = (rawStr: string): string => {
    const keyShadow = shadowByKeyText.get(rawStr);
    if (keyShadow !== undefined) return scrubMetaCached(keyShadow);
    const exact = shadowByRaw.get(rawStr);
    if (exact !== undefined) return scrubMetaCached(exact);
    return scrubMetaCached(rawStr);
  };

  const scrubCandidatePath = (c: RawCandidate): string | undefined => {
    if (c.pathParts && c.pathParts.length > 0) {
      const safeParts: string[] = [];
      for (let p = 0; p < c.pathParts.length; p += 1) {
        safeParts.push(scrubKeyOrSegment(String(c.pathParts[p])));
      }
      return safeParts.join('.');
    }
    if (c.path !== undefined) {
      return scrubKeyOrSegment(c.path);
    }
    return undefined;
  };

  for (let i = 0; i < materialized.length; i += 1) {
    const m = materialized[i];
    if (!m) continue;
    const c = m.candidate;
    const normType = normalizeTypeLabel(c.type);
    const loc = lineIndex.spanToLocation(c.start, c.end);

    const shadowLine = shadowLines.get(loc.line) ?? m.shadowReplacement;
    const center = shadowCenters.get(m.findingId) ?? 0;
    const maskedExcerpt = c.maskedExcerptHint
      ? scrubCached(c.maskedExcerptHint)
      : buildSafeExcerptFromShadow(shadowLine, center, 120);

    const safeMessage = scrubCached(
      c.message ||
        `Detected ${c.title} (${normType}) at line ${loc.line}, col ${loc.column}.`,
    );

    const metadata: FindingMetadata = {};
    if (c.jwtMetadata) metadata.jwt = c.jwtMetadata;
    if (c.entropy !== undefined) metadata.entropy = c.entropy;
    if (c.provider) metadata.provider = c.provider;
    if (c.harEntryIndex !== undefined) metadata.harEntryIndex = c.harEntryIndex;
    if (c.harLocation) metadata.harLocation = scrubKeyOrSegment(c.harLocation);
    if (c.contextKey) metadata.contextKey = scrubKeyOrSegment(c.contextKey);

    const safePath = scrubCandidatePath(c);

    const finding: RedactionFinding = {
      findingId: m.findingId,
      id: c.ruleId,
      ruleId: c.ruleId,
      tool: 'redactrail',
      type: normType,
      category: c.category,
      title: scrubCached(c.title),
      message: safeMessage,
      severity: c.severity,
      standards: c.standards.map(scrubCached),
      remediation: scrubCached(c.remediation),
      fixable: true,
      file: fileName,
      line: loc.line,
      column: loc.column,
      endLine: loc.endLine,
      endColumn: loc.endColumn,
      start: loc.start,
      end: loc.end,
      byteStart: loc.byteStart,
      byteEnd: loc.byteEnd,
      confidence: c.confidence,
      enabled: m.enabled,
      replacement: m.replacement,
      valueSha256: m.valueSha256,
      maskedExcerpt,
    };

    if (c.provider !== undefined) finding.provider = c.provider;
    if (safePath !== undefined) finding.path = safePath;
    if (c.entropy !== undefined) finding.entropy = c.entropy;
    if (c.jwtMetadata !== undefined) finding.jwtMetadata = c.jwtMetadata;
    if (Object.keys(metadata).length > 0) finding.metadata = metadata;

    findings.push(finding);

    if (m.enabled) {
      delta += m.replacement.length - (c.end - c.start);
    } else {
      suppressedProjections.push({
        originalFindingId: m.findingId,
        ruleId: c.ruleId,
        type: normType,
        category: c.category,
        valueSha256: m.valueSha256,
        sanitizedStart: c.start + delta,
        sanitizedEnd: c.end + delta,
      });
    }
  }

  return { materialized, findings, suppressedProjections };
}
