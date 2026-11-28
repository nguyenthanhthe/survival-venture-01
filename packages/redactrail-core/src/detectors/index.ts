import { resolveOverlaps } from '../engine/overlap.js';
import {
  applySeverityOverride,
  isCandidateAllowlisted,
} from '../policy/engine.js';
import {
  BUILTIN_FINDING_TYPES,
  doesSpanContainProtectedRange,
  findProtectedPlaceholderRanges,
  isRedactedPlaceholder,
  isSpanWithinProtectedRange,
  mergeProtectedRanges,
  PURE_TOKEN_HEAD_RE,
  PURE_TOKEN_TAIL_RE,
  type ProtectedRange,
} from '../redaction/placeholders.js';
import {
  DETECTOR_PRIORITY,
  type CompiledCustomRule,
  type CompiledPolicy,
  type RawCandidate,
} from '../types.js';
import { DEFAULT_ENTROPY_CONFIG, scanEntropyHeuristics, type EntropyScanConfig } from './entropy.js';
import { decodeJwtSafeHeaderPayload, scanJwts } from './jwt.js';
import { scanPii } from './pii.js';
import { scanPrivateKeyBlocks } from './privateKeys.js';
import {
  SECRET_DETECTOR_RULES,
  SECRET_PROVIDER_COUNT,
  SECRET_RULE_DEFINITIONS,
  scanProviderSecrets,
} from './secretsCatalog.js';
import { scanCredentialedUris } from './uris.js';
import {
  IBAN_COUNTRY_LENGTHS,
  isValidIban,
  isValidIpv4,
  isValidIpv6,
  isValidLuhn,
  isValidUsSsn,
  luhnCheck,
  shannonEntropy,
} from './validators.js';

const MAX_CUSTOM_MATCHES_PER_RULE = 10_000;

function isPartialKeyCompositeSepCode(c: number): boolean {
  return (
    c === 0x2d || // '-'
    c === 0x5f || // '_'
    c === 0x3a || // ':'
    c === 0x2f || // '/'
    c === 0x2e || // '.'
    c === 0x7c || // '|'
    c === 0x23 || // '#'
    c === 0x40 // '@'
  );
}

function hasPartialRedactedKeyBeforeEquals(rawValue: string): boolean {
  if (!rawValue.includes('****') || !rawValue.includes('=')) return false;
  const parts = rawValue.split(/[\s;,]+/);
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (!part || !part.includes('****')) continue;
    for (let eqIdx = part.indexOf('='); eqIdx >= 0; eqIdx = part.indexOf('=', eqIdx + 1)) {
      if (eqIdx < 8) continue;
      const left = part.slice(0, eqIdx);
      const starIdx = left.lastIndexOf('****');
      if (starIdx < 2) continue;
      const tail = left.slice(starIdx + 4);
      if (tail.length < 2 || tail.length > 4 || !PURE_TOKEN_TAIL_RE.test(tail)) continue;
      for (let d = 4; d >= 2; d -= 1) {
        const headStart = starIdx - d;
        if (headStart < 0) continue;
        if (headStart > 0 && !isPartialKeyCompositeSepCode(left.charCodeAt(headStart - 1))) {
          continue;
        }
        const head = left.slice(headStart, starIdx);
        if (!PURE_TOKEN_HEAD_RE.test(head)) continue;
        const balanced =
          (tail.length >= head.length && tail.length <= Math.min(4, head.length + 1)) ||
          (head.length === 2 && /^[A-Z]{2}$/.test(head) && /^[A-Z0-9]{2,4}$/.test(tail));
        if (!balanced) continue;
        const candidateToken = left.slice(headStart);
        if (isRedactedPlaceholder(candidateToken)) {
          return true;
        }
      }
    }
  }
  return false;
}

export interface RunDetectorsOptions {
  text: string;
  fieldName?: string;
  compiledPolicy?: CompiledPolicy;
  entropyConfig?: Partial<EntropyScanConfig>;
  extraCandidates?: readonly RawCandidate[];
}

export function buildKnownFindingTypes(compiledPolicy?: CompiledPolicy): ReadonlySet<string> {
  if (!compiledPolicy || compiledPolicy.customRules.length === 0) {
    return BUILTIN_FINDING_TYPES;
  }
  const set = new Set<string>(BUILTIN_FINDING_TYPES);
  for (let i = 0; i < compiledPolicy.customRules.length; i += 1) {
    const r = compiledPolicy.customRules[i];
    if (r) set.add(r.type);
  }
  return set;
}

const CUSTOM_RULE_REGEX_CACHE = new WeakMap<CompiledCustomRule, RegExp>();

function getCustomRuleRegex(rule: CompiledCustomRule): RegExp {
  const cached = CUSTOM_RULE_REGEX_CACHE.get(rule);
  if (cached) {
    cached.lastIndex = 0;
    return cached;
  }
  const flags =
    rule.captureGroup > 0 && !rule.flags.includes('d') ? `${rule.flags}d` : rule.flags;
  const compiled = new RegExp(rule.source, flags);
  CUSTOM_RULE_REGEX_CACHE.set(rule, compiled);
  return compiled;
}

function runCustomPolicyRules(
  text: string,
  rules: readonly CompiledCustomRule[],
  disabledCategories?: ReadonlySet<string>,
): RawCandidate[] {
  const out: RawCandidate[] = [];
  if (text.length === 0 || rules.length === 0) return out;

  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    if (!rule) continue;
    if (disabledCategories?.has(rule.category)) continue;

    const re = getCustomRuleRegex(rule);
    let m: RegExpExecArray | null;
    let count = 0;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      count += 1;
      if (count > MAX_CUSTOM_MATCHES_PER_RULE) break;

      const grp = rule.captureGroup;
      const val = grp > 0 ? m[grp] : m[0];
      if (!val || val.length === 0) continue;

      let start = m.index;
      let end = m.index + val.length;
      if (grp > 0) {
        const grpIndices = m.indices?.[grp];
        if (grpIndices) {
          start = grpIndices[0];
          end = grpIndices[1];
        } else {
          const subIdx = m[0].lastIndexOf(val);
          if (subIdx >= 0) {
            start = m.index + subIdx;
            end = start + val.length;
          }
        }
      }

      out.push({
        ruleId: rule.id,
        type: rule.type,
        category: rule.category,
        title: rule.name,
        message: `Matched custom policy rule "${rule.name}" (${rule.id}).`,
        severity: rule.severity,
        standards: rule.standards,
        remediation: rule.remediation,
        start,
        end,
        rawValue: val,
        priorityTier: DETECTOR_PRIORITY.CUSTOM_POLICY,
        specificity: 5,
        confidence: 0.9,
      });
    }
  }
  return out;
}

/**
 * Executes the complete Symmetric Two-Stage RedacTrail detection pipeline on a single text segment:
 * 1. Stage 1: Runs higher-priority non-entropy detectors (EXPLICIT_SECRET, JWT, PII, CUSTOM_POLICY,
 *    extraCandidates), filters matches inside protected placeholders, and resolves overlaps into W
 *    BEFORE policy allowlist evaluation (anti-resurrection invariant!).
 * 2. Computes unified exclusion mask C = mergeProtectedRanges(W U protectedRanges).
 * 3. Stage 2: Runs RT-05 entropy heuristics over the exact uncovered complement outside C,
 *    guaranteeing mathematical Pass-1 <-> Rescan symmetry across all 4 redaction modes.
 * 4. Resolves Stage 1 + Stage 2 overlaps, then applies policy.allowlist and severityOverrides.
 */
export function runDetectorsOnText(options: RunDetectorsOptions): RawCandidate[] {
  const { text, fieldName, compiledPolicy, entropyConfig, extraCandidates } = options;
  if (text.length === 0) return [];

  const disabledCats = compiledPolicy?.disabledCategories;
  const knownTypes = buildKnownFindingTypes(compiledPolicy);
  const protectedRanges = findProtectedPlaceholderRanges(text, knownTypes);

  // STAGE 1: Higher-priority non-entropy detectors (EXPLICIT_SECRET 500, JWT 400,
  //          PII 300, CUSTOM_POLICY 200, extraCandidates)
  const stage1Raw: RawCandidate[] = [];
  const canMatchBuiltins = text.length >= 4 || (text.length === 3 && text.includes(':'));

  if (canMatchBuiltins && !disabledCats?.has('secret') && text.length >= 10) {
    stage1Raw.push(...scanPrivateKeyBlocks(text));
    stage1Raw.push(...scanCredentialedUris(text));
    stage1Raw.push(...scanProviderSecrets(text, fieldName, knownTypes));
    stage1Raw.push(...scanJwts(text, knownTypes));
  }

  if (compiledPolicy && compiledPolicy.customRules.length > 0) {
    stage1Raw.push(...runCustomPolicyRules(text, compiledPolicy.customRules, disabledCats));
  }

  if (extraCandidates && extraCandidates.length > 0) {
    for (let i = 0; i < extraCandidates.length; i += 1) {
      const ec = extraCandidates[i];
      if (ec && !disabledCats?.has(ec.category)) {
        stage1Raw.push(ec);
      }
    }
  }

  const mergedEntropy: Partial<EntropyScanConfig> = {
    enabled:
      entropyConfig?.enabled ??
      compiledPolicy?.entropy.enabled ??
      DEFAULT_ENTROPY_CONFIG.enabled,
    threshold:
      entropyConfig?.threshold ??
      compiledPolicy?.entropy.threshold ??
      DEFAULT_ENTROPY_CONFIG.threshold,
    minLength:
      entropyConfig?.minLength ??
      compiledPolicy?.entropy.minLength ??
      DEFAULT_ENTROPY_CONFIG.minLength,
    contextualBoost:
      entropyConfig?.contextualBoost ?? DEFAULT_ENTROPY_CONFIG.contextualBoost,
  };

  if (canMatchBuiltins && !disabledCats?.has('pii')) {
    let secretSpanStarts: Set<number> | undefined;
    let secretSpanEnds: Set<number> | undefined;
    let protectedSpanStarts: Set<number> | undefined;
    let protectedSpanEnds: Set<number> | undefined;
    if (text.includes('@') || text.includes('.')) {
      secretSpanStarts = new Set<number>();
      secretSpanEnds = new Set<number>();
      for (let i = 0; i < stage1Raw.length; i += 1) {
        const c = stage1Raw[i];
        if (!c) continue;
        if (
          protectedRanges.length > 0 &&
          isSpanWithinProtectedRange(c.start, c.end, protectedRanges)
        ) {
          continue;
        }
        secretSpanStarts.add(c.start);
        secretSpanEnds.add(c.end);
      }
      protectedSpanStarts = new Set<number>();
      protectedSpanEnds = new Set<number>();
      for (let i = 0; i < protectedRanges.length; i += 1) {
        const r = protectedRanges[i];
        if (r) {
          protectedSpanStarts.add(r.start);
          protectedSpanEnds.add(r.end);
        }
      }
    }
    stage1Raw.push(
      ...scanPii({
        text,
        ...(fieldName !== undefined ? { fieldName } : {}),
        knownTypes,
        ...(secretSpanStarts !== undefined ? { secretSpanStarts } : {}),
        ...(secretSpanEnds !== undefined ? { secretSpanEnds } : {}),
        ...(protectedSpanStarts !== undefined ? { protectedSpanStarts } : {}),
        ...(protectedSpanEnds !== undefined ? { protectedSpanEnds } : {}),
        entropyConfig: mergedEntropy,
      }),
    );
  }

  // Filter Stage-1 candidates strictly contained inside protected placeholders, AND suppress
  // CUSTOM_POLICY candidates whose span completely encloses an already-redacted protected
  // placeholder (preserving Pass-1 <-> Rescan symmetry for custom COOKIE rules in partial mode
  // and custom rules enclosing higher-priority Stage-1 secrets across all 4 modes), then resolve
  // Stage-1 overlaps BEFORE allowlist evaluation into winning spans W!
  const checkPartialKeyEq = text.includes('****') && text.includes('=');
  const stage1NonPlaceholder =
    protectedRanges.length === 0 && !checkPartialKeyEq
      ? stage1Raw
      : stage1Raw.filter((c) => {
          if (
            protectedRanges.length > 0 &&
            isSpanWithinProtectedRange(c.start, c.end, protectedRanges)
          ) {
            return false;
          }
          if (c.priorityTier === DETECTOR_PRIORITY.CUSTOM_POLICY) {
            if (
              protectedRanges.length > 0 &&
              doesSpanContainProtectedRange(c.start, c.end, protectedRanges)
            ) {
              return false;
            }
            if (checkPartialKeyEq && hasPartialRedactedKeyBeforeEquals(c.rawValue)) {
              return false;
            }
          }
          return true;
        });
  const stage1Winners = resolveOverlaps(stage1NonPlaceholder);

  // Unified exclusion mask C = merge(W, protectedRanges) BEFORE allowlist filtering!
  // Guarantees:
  // 1. Pass-1 <-> Rescan Symmetry: uncovered complement outside C is identical on Pass 1 & Rescan.
  // 2. Allowlist Anti-Resurrection: allowlisted Stage-1 spans remain in C so Stage 2 never sees them.
  let unifiedExclusions: readonly ProtectedRange[] = protectedRanges;
  if (stage1Winners.length > 0) {
    const combined: ProtectedRange[] = protectedRanges.slice();
    for (let i = 0; i < stage1Winners.length; i += 1) {
      const w = stage1Winners[i];
      if (w) combined.push({ start: w.start, end: w.end });
    }
    unifiedExclusions = mergeProtectedRanges(combined);
  }

  // STAGE 2: Entropy heuristics over the exact uncovered complement outside C
  let stage2Filtered: RawCandidate[] = [];
  if (!disabledCats?.has('entropy')) {
    const minStandardLen = Math.min(
      mergedEntropy.minLength ?? DEFAULT_ENTROPY_CONFIG.minLength,
      12,
    );
    if (text.length >= minStandardLen || (text.length >= 5 && unifiedExclusions.length > 0)) {
      const stage2Raw = scanEntropyHeuristics(
        text,
        fieldName,
        mergedEntropy,
        unifiedExclusions,
        knownTypes,
      );
      stage2Filtered =
        protectedRanges.length === 0
          ? stage2Raw
          : stage2Raw.filter(
              (c) => !isSpanWithinProtectedRange(c.start, c.end, protectedRanges),
            );
    }
  }

  if (stage1Winners.length === 0 && stage2Filtered.length === 0) return [];

  // Final overlap resolution across Stage 1 + Stage 2 (still BEFORE allowlist!)
  const resolved =
    stage2Filtered.length === 0
      ? stage1Winners
      : stage1Winners.length === 0
        ? resolveOverlaps(stage2Filtered)
        : resolveOverlaps([...stage1Winners, ...stage2Filtered]);

  // Apply policy allowlist and severityOverrides AFTER overlap resolution
  const finalList: RawCandidate[] = [];
  for (let i = 0; i < resolved.length; i += 1) {
    const c = resolved[i];
    if (!c) continue;
    if (isCandidateAllowlisted(c, compiledPolicy)) continue;
    finalList.push(applySeverityOverride(c, compiledPolicy));
  }

  return finalList;
}

export {
  IBAN_COUNTRY_LENGTHS,
  isValidLuhn,
  luhnCheck,
  isValidIban,
  isValidUsSsn,
  isValidIpv4,
  isValidIpv6,
  shannonEntropy,
  decodeJwtSafeHeaderPayload,
  SECRET_PROVIDER_COUNT,
  SECRET_DETECTOR_RULES,
  SECRET_RULE_DEFINITIONS,
  DEFAULT_ENTROPY_CONFIG,
};
