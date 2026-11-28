import { createUnifiedDiff } from '@suite/reporters';
import { normalizeTypeLabel } from '../redaction/placeholders.js';
import { toStringSet } from '../redaction/redactor.js';
import { executeCoreScan } from '../scanCore.js';
import { VaultSession } from '../vault/vault.js';
import type {
  RedactionFinding,
  ResidualRiskOptions,
  ResidualRiskReport,
} from '../types.js';

/**
 * Generates an authentic Myers unified diff (`---`/`+++`/`@@`) via `@suite/reporters`.
 */
export function buildRedactionDiff(fileName: string, original: string, sanitized: string): string {
  return createUnifiedDiff(fileName, original, sanitized);
}

/**
 * Post-redaction residual-risk verifier (RT-08) with shift-safe, occurrence-budgeted
 * accounting for intentionally disabled findings (`disabledFindingIds`, `disabledCategories`,
 * `disabledTypes`).
 *
 * Proves:
 * - Zero false positives when a disabled finding shifts offsets after earlier length-changing redactions.
 * - Zero false negatives if 1 of 2 identical secrets was disabled while the 2nd leaked unredacted.
 * - Strictly `passed === true` iff `enabledResidualCount === 0`.
 */
export function verifyResidualRisk(
  sanitizedText: string,
  options?: ResidualRiskOptions,
): ResidualRiskReport {
  const formatOpt = options?.format ?? 'auto';
  const fileName = options?.fileName ?? 'sanitized';
  const disabledFindingIds = toStringSet(options?.disabledFindingIds);
  const disabledCategories = toStringSet(options?.disabledCategories);
  const disabledTypes = toStringSet(options?.disabledTypes);

  const entropyConfig =
    options?.entropyEnabled !== undefined ||
    options?.entropyThreshold !== undefined ||
    options?.entropyMinLength !== undefined
      ? {
          ...(options.entropyEnabled !== undefined ? { enabled: options.entropyEnabled } : {}),
          ...(options.entropyThreshold !== undefined ? { threshold: options.entropyThreshold } : {}),
          ...(options.entropyMinLength !== undefined ? { minLength: options.entropyMinLength } : {}),
        }
      : undefined;

  const rescan = executeCoreScan({
    input: sanitizedText,
    fileName,
    format: formatOpt,
    mode: 'mask',
    vaultSession: new VaultSession(),
    ...(options?.policy !== undefined ? { policy: options.policy } : {}),
    ...(options?.harOptions !== undefined ? { harOptions: options.harOptions } : {}),
    ...(entropyConfig !== undefined ? { entropyConfig } : {}),
  });

  let suppressedByToggleCount = 0;

  // Step 1: Suppress findings unconditionally disabled at the category or type level,
  // collecting all remaining findings for single-use projection/ID accounting.
  interface CandidateFinding {
    finding: RedactionFinding;
    normType: string;
    suppressed: boolean;
  }
  const remaining: CandidateFinding[] = [];

  for (let i = 0; i < rescan.findings.length; i += 1) {
    const f = rescan.findings[i];
    if (!f) continue;

    const normType = normalizeTypeLabel(f.type);
    if (
      disabledCategories.has(f.category) ||
      disabledTypes.has(f.type) ||
      disabledTypes.has(normType)
    ) {
      suppressedByToggleCount += 1;
      continue;
    }

    remaining.push({ finding: f, normType, suppressed: false });
  }

  // Step 2: Single-use occurrence accounting.
  // When `suppressedProjections` is supplied (standard scanAndRedact path), each projection
  // can suppress AT MOST ONE rescan finding (matched in priority order: exact originalFindingId,
  // then exact ruleId+type+valueSha256, then type+valueSha256). Only fall back directly to
  // `disabledFindingIds` when `suppressedProjections` was omitted by the caller.
  if (options?.suppressedProjections !== undefined) {
    const projections = options.suppressedProjections;
    const usedProj = new Uint8Array(projections.length);

    interface IndexQueue {
      indices: number[];
      head: number;
    }

    const pushQueue = (map: Map<string, IndexQueue>, key: string, idx: number): void => {
      let q = map.get(key);
      if (!q) {
        q = { indices: [idx], head: 0 };
        map.set(key, q);
      } else {
        q.indices.push(idx);
      }
    };

    const consumeNextUnused = (map: Map<string, IndexQueue>, key: string): boolean => {
      const q = map.get(key);
      if (!q) return false;
      while (q.head < q.indices.length) {
        const p = q.indices[q.head]!;
        q.head += 1;
        if (usedProj[p] === 0) {
          usedProj[p] = 1;
          return true;
        }
      }
      return false;
    };

    const byId = new Map<string, IndexQueue>();
    const byExact = new Map<string, IndexQueue>();
    const byType = new Map<string, IndexQueue>();

    for (let p = 0; p < projections.length; p += 1) {
      const proj = projections[p];
      if (!proj) {
        usedProj[p] = 1;
        continue;
      }
      const pType = normalizeTypeLabel(proj.type);
      // Projections already covered by category/type toggles are excluded from individual budget
      if (
        disabledCategories.has(proj.category) ||
        disabledTypes.has(proj.type) ||
        disabledTypes.has(pType)
      ) {
        usedProj[p] = 1;
        continue;
      }
      pushQueue(byId, proj.originalFindingId, p);
      pushQueue(byExact, `${proj.ruleId}\0${pType}\0${proj.valueSha256}`, p);
      pushQueue(byType, `${pType}\0${proj.valueSha256}`, p);
    }

    // Pass 1: exact unshifted originalFindingId match (O(R) amortized)
    for (let i = 0; i < remaining.length; i += 1) {
      const item = remaining[i];
      if (!item || item.suppressed) continue;
      if (consumeNextUnused(byId, item.finding.findingId)) {
        item.suppressed = true;
        suppressedByToggleCount += 1;
      }
    }

    // Pass 2: shift-safe exact (ruleId + type + valueSha256) match (O(R) amortized)
    for (let i = 0; i < remaining.length; i += 1) {
      const item = remaining[i];
      if (!item || item.suppressed) continue;
      if (
        consumeNextUnused(
          byExact,
          `${item.finding.ruleId}\0${item.normType}\0${item.finding.valueSha256}`,
        )
      ) {
        item.suppressed = true;
        suppressedByToggleCount += 1;
      }
    }

    // Pass 3: shift-safe fallback (type + valueSha256) match (O(R) amortized)
    for (let i = 0; i < remaining.length; i += 1) {
      const item = remaining[i];
      if (!item || item.suppressed) continue;
      if (consumeNextUnused(byType, `${item.normType}\0${item.finding.valueSha256}`)) {
        item.suppressed = true;
        suppressedByToggleCount += 1;
      }
    }
  } else if (disabledFindingIds.size > 0) {
    const consumedIds = new Set<string>();
    for (let i = 0; i < remaining.length; i += 1) {
      const item = remaining[i];
      if (!item || item.suppressed) continue;
      if (disabledFindingIds.has(item.finding.findingId) && !consumedIds.has(item.finding.findingId)) {
        consumedIds.add(item.finding.findingId);
        item.suppressed = true;
        suppressedByToggleCount += 1;
      }
    }
  }

  const residualFindings: RedactionFinding[] = [];
  for (let i = 0; i < remaining.length; i += 1) {
    const item = remaining[i];
    if (item && !item.suppressed) {
      residualFindings.push(item.finding);
    }
  }

  return {
    passed: residualFindings.length === 0,
    enabledResidualCount: residualFindings.length,
    suppressedByToggleCount,
    totalDetectedOnRescan: residualFindings.length + suppressedByToggleCount,
    residualFindings,
    format: rescan.format,
  };
}
