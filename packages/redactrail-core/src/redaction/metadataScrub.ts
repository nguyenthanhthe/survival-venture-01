import { scrubRawSecrets } from '@suite/reporters';
import { scanJwts } from '../detectors/jwt.js';
import { scanPii } from '../detectors/pii.js';
import { scanPrivateKeyBlocks } from '../detectors/privateKeys.js';
import { scanProviderSecrets } from '../detectors/secretsCatalog.js';
import { scanCredentialedUris } from '../detectors/uris.js';
import { resolveOverlaps } from '../engine/overlap.js';
import { applyTextEdits } from '../engine/textEdits.js';
import {
  BUILTIN_FINDING_TYPES,
  doesSpanContainProtectedRange,
  findProtectedPlaceholderRanges,
  isSpanWithinProtectedRange,
  normalizeTypeLabel,
} from './placeholders.js';
import {
  DETECTOR_PRIORITY,
  type CompiledCustomRule,
  type LocalTextEdit,
  type RawCandidate,
} from '../types.js';

const META_CUSTOM_RULE_REGEX_CACHE = new WeakMap<CompiledCustomRule, RegExp>();
const MAX_META_CUSTOM_MATCHES = 1_000;

function getMetaCustomRegex(rule: CompiledCustomRule): RegExp {
  const cached = META_CUSTOM_RULE_REGEX_CACHE.get(rule);
  if (cached) {
    cached.lastIndex = 0;
    return cached;
  }
  const flags =
    rule.captureGroup > 0 && !rule.flags.includes('d') ? `${rule.flags}d` : rule.flags;
  const compiled = new RegExp(rule.source, flags);
  META_CUSTOM_RULE_REGEX_CACHE.set(rule, compiled);
  return compiled;
}

function runCustomRulesForMetadata(
  text: string,
  rules: readonly CompiledCustomRule[],
): RawCandidate[] {
  const out: RawCandidate[] = [];
  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    if (!rule) continue;
    const re = getMetaCustomRegex(rule);
    let m: RegExpExecArray | null;
    let count = 0;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      count += 1;
      if (count > MAX_META_CUSTOM_MATCHES) break;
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
        message: '',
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
 * Strictly acyclic defense-in-depth metadata scrubber guaranteeing zero raw secret or PII leakage
 * in `findings[].path`, `findings[].metadata.contextKey`, and `findings[].metadata.harLocation`.
 *
 * Runs RedacTrail's own Stage-1 leaf detectors (all 83 provider secret families, JWTs, PEM/OpenSSH/PGP,
 * credentialed URIs, all 8 PII types) + optional active custom policy rules + `@suite/reporters`'s
 * `scrubRawSecrets()`, replacing every detected span with `[REDACTED:<TYPE>]`.
 */
export function scrubMetadataText(
  text: string,
  customRules?: readonly CompiledCustomRule[],
): string {
  if (text.length === 0) return text;

  const hasCustom = customRules !== undefined && customRules.length > 0;
  const canMatchBuiltins = text.length >= 4 || (text.length === 3 && text.includes(':'));
  if (!canMatchBuiltins && !hasCustom) {
    return scrubRawSecrets(text);
  }

  let knownTypes: ReadonlySet<string> = BUILTIN_FINDING_TYPES;
  if (hasCustom) {
    const extended = new Set<string>(BUILTIN_FINDING_TYPES);
    for (let i = 0; i < customRules.length; i += 1) {
      const r = customRules[i];
      if (r) extended.add(r.type);
    }
    knownTypes = extended;
  }

  const protectedRanges = findProtectedPlaceholderRanges(text, knownTypes);
  const rawCands: RawCandidate[] = [];

  if (canMatchBuiltins) {
    if (text.length >= 10) {
      rawCands.push(...scanPrivateKeyBlocks(text));
      rawCands.push(...scanCredentialedUris(text));
      rawCands.push(...scanProviderSecrets(text));
      rawCands.push(...scanJwts(text));
    }
    rawCands.push(...scanPii({ text }));
  }

  if (hasCustom) {
    rawCands.push(...runCustomRulesForMetadata(text, customRules));
  }

  if (rawCands.length === 0) {
    return scrubRawSecrets(text);
  }

  const filtered =
    protectedRanges.length === 0
      ? rawCands
      : rawCands.filter((c) => {
          if (isSpanWithinProtectedRange(c.start, c.end, protectedRanges)) return false;
          if (
            c.priorityTier === DETECTOR_PRIORITY.CUSTOM_POLICY &&
            doesSpanContainProtectedRange(c.start, c.end, protectedRanges)
          ) {
            return false;
          }
          return true;
        });

  if (filtered.length === 0) {
    return scrubRawSecrets(text);
  }

  const winners = resolveOverlaps(filtered);
  const edits: LocalTextEdit[] = [];
  for (let i = 0; i < winners.length; i += 1) {
    const w = winners[i];
    if (!w) continue;
    edits.push({
      start: w.start,
      end: w.end,
      replacement: `[REDACTED:${normalizeTypeLabel(w.type)}]`,
    });
  }

  const scrubbed = edits.length > 0 ? applyTextEdits(text, edits) : text;
  return scrubRawSecrets(scrubbed);
}
