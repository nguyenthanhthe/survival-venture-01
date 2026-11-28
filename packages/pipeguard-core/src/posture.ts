import { SEVERITY_ORDER, type AuditFinding, type Severity } from '@suite/reporters';
import type {
  FindingsFilter,
  PostureGrade,
  PosturePillar,
  PostureScore,
} from './types.js';

export const SEVERITY_DEDUCTIONS: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
});

const COST_CATEGORIES = new Set([
  'cost',
  'finops',
  'billing',
  'optimization',
  'cache',
  'size',
]);

const RELIABILITY_CATEGORIES = new Set([
  'reliability',
  'availability',
  'stability',
  'healthcheck',
  'resources',
  'resilience',
]);

function clampScore(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

export function scoreToGrade(score: number): PostureGrade {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export function normalizeCategoryPillar(category: string): PosturePillar {
  const lower = category.trim().toLowerCase();
  if (COST_CATEGORIES.has(lower)) return 'cost';
  if (RELIABILITY_CATEGORIES.has(lower)) return 'reliability';
  return 'security';
}

/**
 * Extracts canonical standard prefixes aligned with `@suite/reporters` `COMPLIANCE_FRAMEWORKS`.
 */
export function extractStandardPrefix(tag: string): string {
  const upper = tag.trim().toUpperCase();
  if (upper.length === 0) return 'OTHER';
  if (/^OWASP-?CICD/.test(upper)) return 'OWASP-CICD';
  if (/^CIS-?DOCKER/.test(upper)) return 'CIS-DOCKER';
  if (/^NSA(?:-CISA)?-?K8S/.test(upper)) return 'NSA-K8S';
  if (/^CIS-?K8S/.test(upper)) return 'CIS-K8S';
  if (/^FINOPS/.test(upper)) return 'FINOPS';
  if (/^SOC-?2/.test(upper)) return 'SOC2';
  if (/^ISO(?:\/IEC)?-?27001/.test(upper)) return 'ISO-27001';
  if (/^NIST(?:-SP)?-?800-53/.test(upper)) return 'NIST-800-53';

  const stripped = upper.replace(/-[0-9A-Z.]+$/, '');
  return stripped.length > 0 ? stripped : upper;
}

function initSeverityCounts(): Record<Severity, number> {
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
}

function initPillarCounts(): Record<PosturePillar, number> {
  return {
    security: 0,
    cost: 0,
    reliability: 0,
  };
}

function accumulateMetadata(findings: readonly AuditFinding[]): {
  totalFindings: number;
  fixableCount: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<PosturePillar, number>;
  byStandardPrefix: Record<string, number>;
  deductionByPillar: Record<PosturePillar, number>;
  totalDeduction: number;
} {
  const bySeverity = initSeverityCounts();
  const byCategory = initPillarCounts();
  const deductionByPillar = initPillarCounts();
  const stdMap = new Map<string, number>();

  let fixableCount = 0;
  let totalDeduction = 0;

  for (const f of findings) {
    const sev: Severity = SEVERITY_ORDER.includes(f.severity) ? f.severity : 'info';
    const deduction = SEVERITY_DEDUCTIONS[sev] ?? 0;
    const pillar = normalizeCategoryPillar(f.category);

    bySeverity[sev] += 1;
    byCategory[pillar] += 1;
    deductionByPillar[pillar] += deduction;
    totalDeduction += deduction;
    if (f.fixable === true) fixableCount += 1;

    const seenPrefixesForFinding = new Set<string>();
    for (const rawStd of f.standards) {
      const prefix = extractStandardPrefix(rawStd);
      if (seenPrefixesForFinding.has(prefix)) continue;
      seenPrefixesForFinding.add(prefix);
      stdMap.set(prefix, (stdMap.get(prefix) ?? 0) + 1);
    }
  }

  const byStandardPrefix: Record<string, number> = {};
  const sortedPrefixes = Array.from(stdMap.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const prefix of sortedPrefixes) {
    if (prefix === '__proto__' || prefix === 'constructor' || prefix === 'prototype') continue;
    byStandardPrefix[prefix] = stdMap.get(prefix) ?? 0;
  }

  return {
    totalFindings: findings.length,
    fixableCount,
    bySeverity,
    byCategory,
    byStandardPrefix,
    deductionByPillar,
    totalDeduction,
  };
}

function deductionToScore(totalDeduction: number): number {
  if (totalDeduction <= 0) return 100;
  const raw = 100 * Math.exp(-totalDeduction / 135);
  return clampScore(raw < 1 ? 0 : raw);
}

/**
 * Computes weighted 0-100 posture score (`A`-`F`) and pillar sub-scores for a single file.
 */
export function computePostureScore(findings: readonly AuditFinding[]): PostureScore {
  const meta = accumulateMetadata(findings);
  const rawScore = deductionToScore(meta.totalDeduction);
  const score =
    meta.bySeverity.critical > 0 ? Math.min(rawScore, 69) : rawScore;

  return {
    score,
    grade: scoreToGrade(score),
    totalFindings: meta.totalFindings,
    fixableCount: meta.fixableCount,
    bySeverity: meta.bySeverity,
    byCategory: meta.byCategory,
    byStandardPrefix: meta.byStandardPrefix,
    subScores: {
      security: deductionToScore(meta.deductionByPillar.security),
      cost: deductionToScore(meta.deductionByPillar.cost),
      reliability: deductionToScore(meta.deductionByPillar.reliability),
    },
  };
}

function applySeverityCeiling(avgScore: number, criticalCount: number, highCount: number): number {
  if (criticalCount > 0) return Math.min(avgScore, 69);
  if (highCount > 0) return Math.min(avgScore, 84);
  return avgScore;
}

/**
 * Computes multi-file repo rollup posture score with monotonic severity ceilings so
 * critical/high issues cannot hide behind many clean config files.
 */
export function computeBatchPostureScore(
  perFilePostures: readonly PostureScore[],
  allFindings: readonly AuditFinding[],
): PostureScore {
  if (perFilePostures.length === 0) {
    return computePostureScore([]);
  }

  const meta = accumulateMetadata(allFindings);
  const n = perFilePostures.length;

  let sumScore = 0;
  let sumSec = 0;
  let sumCost = 0;
  let sumRel = 0;

  for (const p of perFilePostures) {
    sumScore += p.score;
    sumSec += p.subScores.security;
    sumCost += p.subScores.cost;
    sumRel += p.subScores.reliability;
  }

  const pillarCrit = initPillarCounts();
  const pillarHigh = initPillarCounts();
  for (const f of allFindings) {
    const pillar = normalizeCategoryPillar(f.category);
    if (f.severity === 'critical') pillarCrit[pillar] += 1;
    else if (f.severity === 'high') pillarHigh[pillar] += 1;
  }

  const score = clampScore(
    applySeverityCeiling(Math.round(sumScore / n), meta.bySeverity.critical, meta.bySeverity.high),
  );

  return {
    score,
    grade: scoreToGrade(score),
    totalFindings: meta.totalFindings,
    fixableCount: meta.fixableCount,
    bySeverity: meta.bySeverity,
    byCategory: meta.byCategory,
    byStandardPrefix: meta.byStandardPrefix,
    subScores: {
      security: clampScore(
        applySeverityCeiling(Math.round(sumSec / n), pillarCrit.security, pillarHigh.security),
      ),
      cost: clampScore(
        applySeverityCeiling(Math.round(sumCost / n), pillarCrit.cost, pillarHigh.cost),
      ),
      reliability: clampScore(
        applySeverityCeiling(Math.round(sumRel / n), pillarCrit.reliability, pillarHigh.reliability),
      ),
    },
  };
}

function standardMatchesQuery(stdTag: string, rawQuery: string): boolean {
  const std = stdTag.trim().toUpperCase();
  const q = rawQuery.trim().toUpperCase();
  if (q.length === 0 || std.length === 0) return false;

  if (std === q) return true;
  if (std.startsWith(`${q}-`) || std.startsWith(`${q}.`) || std.startsWith(`${q}:`)) {
    return true;
  }
  if (extractStandardPrefix(std) === q) return true;

  // Framework ID aliases aligned 1:1 with @suite/reporters COMPLIANCE_FRAMEWORKS
  if (q === 'NSA-CISA-K8S' || q === 'NSA-K8S' || q === 'K8S-HARDENING') {
    return /^NSA|^CISA|^CIS-?K8S|^K8S-?HARDENING/.test(std);
  }
  if (q === 'SOC2-CC6-1' || q === 'SOC2') {
    return /^SOC-?2|^CC6\b/.test(std);
  }
  if (q === 'ISO-27001' || q === 'ISO27001') {
    return /^ISO(?:\/IEC)?-?27001/.test(std);
  }
  if (q === 'OWASP-CICD') {
    return /^OWASP-?CICD|^CICD-?SEC/.test(std);
  }
  if (q === 'CIS-DOCKER') {
    return /^CIS-?DOCKER|^DOCKER-?CIS/.test(std);
  }
  return false;
}

/**
 * Non-mutating multi-axis filter supporting severity, category/pillar, compliance standard,
 * rule ID, fixableOnly, and full-text search.
 */
export function filterFindings(
  findings: readonly AuditFinding[],
  filter?: FindingsFilter,
): AuditFinding[] {
  if (!filter) return [...findings];

  const sevSet =
    filter.severities && filter.severities.length > 0
      ? new Set(filter.severities.map((s) => s.toLowerCase()))
      : null;

  const catSet =
    filter.categories && filter.categories.length > 0
      ? new Set(filter.categories.map((c) => c.trim().toLowerCase()))
      : null;

  const stdQueries =
    filter.standards && filter.standards.length > 0
      ? filter.standards.map((s) => s.trim()).filter((s) => s.length > 0)
      : null;

  const ruleSet =
    filter.ruleIds && filter.ruleIds.length > 0
      ? new Set(filter.ruleIds.map((r) => r.trim().toUpperCase()))
      : null;

  const searchNeedle =
    filter.search !== undefined && filter.search.trim().length > 0
      ? filter.search.trim().toLowerCase()
      : null;

  return findings.filter((f) => {
    if (sevSet && !sevSet.has(f.severity.toLowerCase())) return false;

    if (catSet) {
      const rawCat = f.category.trim().toLowerCase();
      const pillar = normalizeCategoryPillar(f.category);
      if (!catSet.has(rawCat) && !catSet.has(pillar)) return false;
    }

    if (stdQueries && stdQueries.length > 0) {
      const matched = stdQueries.some((q) =>
        f.standards.some((tag) => standardMatchesQuery(tag, q)),
      );
      if (!matched) return false;
    }

    if (ruleSet && !ruleSet.has(f.id.trim().toUpperCase())) return false;

    if (filter.fixableOnly === true && f.fixable !== true) return false;

    if (searchNeedle !== null) {
      const haystack = [
        f.id,
        f.title,
        f.message,
        f.file,
        f.remediation,
        f.category,
        ...f.standards,
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(searchNeedle)) return false;
    }

    return true;
  });
}
