import { runDetectorsOnText } from './detectors/index.js';
import type { EntropyScanConfig } from './detectors/entropy.js';
import { LineIndex } from './engine/lineIndex.js';
import { resolveOverlaps } from './engine/overlap.js';
import { applyTextEdits } from './engine/textEdits.js';
import { parseDocument } from './formats/parseDocument.js';
import { sanitizeHarDocument } from './har/sanitizer.js';
import { isCompiledPolicy, isFileAllowlisted, validatePolicy } from './policy/engine.js';
import { materializeFindingsFromSpans, type KeySegmentSpanRef } from './redaction/redactor.js';
import { collectReservedTokens, VaultSession } from './vault/vault.js';
import {
  RedacTrailError,
  type CompiledPolicy,
  type FormatOption,
  type HarInspectionResult,
  type HarSanitizeOptions,
  type InputFormat,
  type LocalTextEdit,
  type RawCandidate,
  type RedacTrailPolicy,
  type RedactionFinding,
  type RedactionMode,
  type RedactionToggleOptions,
  type ReversibleVault,
  type SuppressedFindingProjection,
} from './types.js';

export interface CoreScanParams {
  input: string;
  fileName: string;
  format: FormatOption;
  mode: RedactionMode;
  vaultSession: VaultSession;
  toggles?: RedactionToggleOptions;
  policy?: RedacTrailPolicy | CompiledPolicy;
  harOptions?: HarSanitizeOptions;
  entropyConfig?: Partial<EntropyScanConfig>;
}

export interface CoreScanOutput {
  format: InputFormat;
  detectedFormat: InputFormat;
  detectionConfidence: 'high' | 'medium' | 'low';
  sanitized: string;
  findings: RedactionFinding[];
  suppressedProjections: SuppressedFindingProjection[];
  harInspection?: HarInspectionResult;
  parseWarnings: string[];
  allowlistedFile: boolean;
  compiledPolicy?: CompiledPolicy;
}

export function resolveCompiledPolicy(
  policy?: RedacTrailPolicy | CompiledPolicy,
): CompiledPolicy | undefined {
  if (!policy) return undefined;
  if (isCompiledPolicy(policy)) return policy;
  const res = validatePolicy(policy);
  if (!res.valid || !res.compiled) {
    const details = res.errors.map((e) => `${e.path || 'policy'}: ${e.message}`);
    throw new RedacTrailError(
      'INVALID_POLICY',
      `Invalid RedacTrail policy: ${details.join('; ')}`,
      details,
    );
  }
  return res.compiled;
}

/**
 * Pure single-pass format-aware scan & redaction primitive shared by both `scanAndRedact()`
 * and `verifyResidualRisk()` (avoids circular imports and ensures identical parsing/detection).
 */
export function executeCoreScan(params: CoreScanParams): CoreScanOutput {
  const {
    input,
    fileName,
    format: formatOpt,
    mode,
    vaultSession,
    toggles,
    policy,
    harOptions,
    entropyConfig,
  } = params;

  const compiledPolicy = resolveCompiledPolicy(policy);

  // Check file-level path allowlist first
  if (isFileAllowlisted(fileName, compiledPolicy)) {
    const parsedEmpty = parseDocument(input, formatOpt, fileName);
    return {
      format: parsedEmpty.format,
      detectedFormat: parsedEmpty.detectedFormat,
      detectionConfidence: parsedEmpty.detectionConfidence,
      sanitized: input,
      findings: [],
      suppressedProjections: [],
      parseWarnings: [],
      allowlistedFile: true,
      ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
    };
  }

  const parsedDoc = parseDocument(input, formatOpt, fileName);

  // Fail-closed enforcement on malformed structured documents
  if (
    compiledPolicy?.failClosed === true &&
    parsedDoc.parseFailed === true &&
    parsedDoc.format !== 'text' &&
    parsedDoc.format !== 'log'
  ) {
    throw new RedacTrailError(
      'FAIL_CLOSED_PARSE_ERROR',
      `Fail-closed policy rejected malformed ${parsedDoc.format.toUpperCase()} input: ${parsedDoc.parseWarnings.join(' ')}`,
      parsedDoc.parseWarnings,
    );
  }

  // HAR 1.2 dedicated selective inspector & sanitizer (when valid HAR JSON)
  if (parsedDoc.format === 'har' && !parsedDoc.parseFailed) {
    const harRes = sanitizeHarDocument({
      originalSource: input,
      fileName,
      mode,
      vaultSession,
      ...(toggles !== undefined ? { toggles } : {}),
      ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
      ...(entropyConfig !== undefined ? { entropyConfig } : {}),
      ...(harOptions !== undefined ? { harOptions } : {}),
    });
    return {
      format: 'har',
      detectedFormat: parsedDoc.detectedFormat,
      detectionConfidence: parsedDoc.detectionConfidence,
      sanitized: harRes.sanitized,
      findings: harRes.findings,
      suppressedProjections: harRes.suppressedProjections,
      harInspection: harRes.harInspection,
      parseWarnings: [...parsedDoc.parseWarnings, ...harRes.parseWarnings],
      allowlistedFile: false,
      ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
    };
  }

  // All other 8 formats: json, jsonl, csv, tsv, env, sql, log, text
  const lineIndex = new LineIndex(input);

  interface MappedSegmentCandidate {
    segIdx: number;
    localStart: number;
    localEnd: number;
    globalCandidate: RawCandidate;
  }

  const mappedList: MappedSegmentCandidate[] = [];

  for (let s = 0; s < parsedDoc.segments.length; s += 1) {
    const seg = parsedDoc.segments[s];
    if (!seg || seg.text.length === 0) continue;

    const segEntropyConfig =
      seg.kind === 'env-key' ? { ...entropyConfig, enabled: false } : entropyConfig;

    const segCands = runDetectorsOnText({
      text: seg.text,
      ...(seg.contextKey !== undefined ? { fieldName: seg.contextKey } : {}),
      ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
      ...(segEntropyConfig !== undefined ? { entropyConfig: segEntropyConfig } : {}),
    });

    for (let k = 0; k < segCands.length; k += 1) {
      const c = segCands[k];
      if (!c) continue;
      let rawStart: number;
      let rawEnd: number;
      if (seg.decodedToRaw) {
        const dStart = Math.max(0, Math.min(seg.text.length, c.start));
        const dEnd = Math.max(dStart, Math.min(seg.text.length, c.end));
        rawStart = seg.decodedToRaw[dStart] ?? seg.rawStart;
        rawEnd = seg.decodedToRaw[dEnd] ?? seg.rawEnd;
      } else {
        rawStart = seg.rawStart + c.start;
        rawEnd = seg.rawStart + c.end;
      }

      const segPath =
        seg.meta?.jsonPathKey ??
        (seg.meta?.csvRow !== undefined ? `row[${seg.meta.csvRow}].col[${seg.meta.csvCol ?? 0}]` : undefined) ??
        seg.meta?.envKey;

      const globalCand: RawCandidate = {
        ...c,
        start: rawStart,
        end: rawEnd,
        ...(segPath !== undefined ? { path: segPath } : {}),
        ...(seg.meta?.jsonPath !== undefined ? { pathParts: seg.meta.jsonPath } : {}),
        ...(seg.contextKey !== undefined && c.contextKey === undefined ? { contextKey: seg.contextKey } : {}),
      };
      mappedList.push({
        segIdx: s,
        localStart: c.start,
        localEnd: c.end,
        globalCandidate: globalCand,
      });
    }
  }

  if (mappedList.length === 0) {
    return {
      format: parsedDoc.format,
      detectedFormat: parsedDoc.detectedFormat,
      detectionConfidence: parsedDoc.detectionConfidence,
      sanitized: input,
      findings: [],
      suppressedProjections: [],
      parseWarnings: parsedDoc.parseWarnings,
      allowlistedFile: false,
      ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
    };
  }

  // Deduplicate/sort across segments by document reading order
  const uniqueGlobals = resolveOverlaps(mappedList.map((m) => m.globalCandidate));
  const acceptedSet = new Set<RawCandidate>(uniqueGlobals);

  // Map back each winning RawCandidate to its segment-local span
  const byGlobalCand = new Map<RawCandidate, MappedSegmentCandidate>();
  const keySegmentSpans = new Map<RawCandidate, KeySegmentSpanRef>();
  for (let i = 0; i < mappedList.length; i += 1) {
    const item = mappedList[i];
    if (item && acceptedSet.has(item.globalCandidate)) {
      byGlobalCand.set(item.globalCandidate, item);
      const seg = parsedDoc.segments[item.segIdx];
      if (
        seg &&
        (seg.kind === 'json-key' ||
          seg.kind === 'env-key' ||
          (seg.kind === 'csv-cell' && seg.meta?.csvRow === 0))
      ) {
        keySegmentSpans.set(item.globalCandidate, {
          segId: item.segIdx,
          rawKey: seg.text,
          localStart: item.localStart,
          localEnd: item.localEnd,
        });
      }
    }
  }

  const { materialized, findings, suppressedProjections } = materializeFindingsFromSpans({
    sourceText: input,
    lineIndex,
    fileName,
    candidates: uniqueGlobals,
    mode,
    ...(toggles !== undefined ? { toggles } : {}),
    vaultSession,
    ...(compiledPolicy !== undefined && compiledPolicy.customRules.length > 0
      ? { customRules: compiledPolicy.customRules }
      : {}),
    ...(keySegmentSpans.size > 0 ? { keySegmentSpans } : {}),
  });

  // Group enabled edits per TextSegment and invoke each segment's format-preserving `applyEdits`
  const editsPerSeg = new Map<number, LocalTextEdit[]>();
  for (let i = 0; i < materialized.length; i += 1) {
    const m = materialized[i];
    if (!m || !m.enabled) continue;
    const mapped = byGlobalCand.get(m.candidate);
    if (!mapped) continue;
    let list = editsPerSeg.get(mapped.segIdx);
    if (!list) {
      list = [];
      editsPerSeg.set(mapped.segIdx, list);
    }
    list.push({
      start: mapped.localStart,
      end: mapped.localEnd,
      replacement: m.replacement,
    });
  }

  let sanitized = input;
  if (editsPerSeg.size > 0) {
    const patches: LocalTextEdit[] = [];
    for (const [segIdx, localEdits] of editsPerSeg.entries()) {
      const seg = parsedDoc.segments[segIdx];
      if (!seg) continue;
      const p = seg.applyEdits(input, localEdits);
      patches.push({ start: p.replaceStart, end: p.replaceEnd, replacement: p.text });
    }
    sanitized = applyTextEdits(input, patches);
  }

  return {
    format: parsedDoc.format,
    detectedFormat: parsedDoc.detectedFormat,
    detectionConfidence: parsedDoc.detectionConfidence,
    sanitized,
    findings,
    suppressedProjections,
    parseWarnings: parsedDoc.parseWarnings,
    allowlistedFile: false,
    ...(compiledPolicy !== undefined ? { compiledPolicy } : {}),
  };
}

export function createScanVaultSession(
  input: string,
  baseVault?: ReversibleVault,
): VaultSession {
  const reserved = collectReservedTokens(input);
  return new VaultSession(baseVault, reserved);
}
