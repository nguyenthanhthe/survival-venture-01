import { scrubRawSecrets } from './escape.js';
import type { AuditFinding, ToolId } from './types.js';

export type FrameworkStatus = 'No Issues Flagged' | 'Review Recommended' | 'Action Required';

export interface FrameworkDefinition {
  id: string;
  name: string;
  defaultTools: readonly ToolId[];
  baselineScope: string;
  patterns: readonly RegExp[];
}

export interface FrameworkCoverageRow {
  id: string;
  name: string;
  baselineScope: string;
  matchedControls: string[];
  findingCount: number;
  status: FrameworkStatus;
}

export const COMPLIANCE_FRAMEWORKS: readonly FrameworkDefinition[] = Object.freeze([
  Object.freeze({
    id: 'nist-800-53',
    name: 'NIST SP 800-53',
    defaultTools: Object.freeze(['redactrail'] as const),
    baselineScope: 'SC-28, SI-12, IA-5, CM-6',
    patterns: Object.freeze([/^nist(?:-sp)?-?800-53/i, /^sp-?800-53/i]),
  }),
  Object.freeze({
    id: 'soc2-cc6-1',
    name: 'SOC 2 CC6.1',
    defaultTools: Object.freeze(['redactrail', 'pipeguard'] as const),
    baselineScope: 'Logical Access & Credential Protection',
    patterns: Object.freeze([/^soc-?2/i, /^cc6\b/i]),
  }),
  Object.freeze({
    id: 'gdpr-art-32',
    name: 'GDPR Art. 32',
    defaultTools: Object.freeze(['redactrail'] as const),
    baselineScope: 'Security of Processing & Pseudonymization',
    patterns: Object.freeze([/^gdpr/i, /^art(?:icle)?[.-]?32/i]),
  }),
  Object.freeze({
    id: 'iso-27001',
    name: 'ISO 27001 (ISO/IEC 27001)',
    defaultTools: Object.freeze(['redactrail', 'pipeguard'] as const),
    baselineScope: 'Annex A.5 / A.8 Information Security Controls',
    patterns: Object.freeze([/^iso(?:\/iec)?-?27001/i, /^iso27001/i]),
  }),
  Object.freeze({
    id: 'owasp-cicd',
    name: 'OWASP CI/CD Top 10',
    defaultTools: Object.freeze(['pipeguard'] as const),
    baselineScope: 'Pipeline Integrity, Secrets & Supply Chain',
    patterns: Object.freeze([/^owasp-?cicd/i, /^cicd-?sec/i]),
  }),
  Object.freeze({
    id: 'cis-docker',
    name: 'CIS Docker Benchmark',
    defaultTools: Object.freeze(['pipeguard'] as const),
    baselineScope: 'Container Image & Runtime Hardening',
    patterns: Object.freeze([/^cis-?docker/i, /^docker-?cis/i]),
  }),
  Object.freeze({
    id: 'nsa-cisa-k8s',
    name: 'NSA/CISA K8s Hardening',
    defaultTools: Object.freeze(['pipeguard'] as const),
    baselineScope: 'Pod SecurityContext, RBAC & Isolation',
    patterns: Object.freeze([/^nsa/i, /^cisa/i, /^cis-?k8s/i, /^k8s-?hardening/i]),
  }),
]);

interface FrameworkAccumulator {
  def: FrameworkDefinition;
  matchedControls: Set<string>;
  findingIndices: Set<number>;
  hasHighOrCritical: boolean;
}

function deriveStatus(count: number, hasHighOrCritical: boolean): FrameworkStatus {
  if (count === 0) return 'No Issues Flagged';
  if (hasHighOrCritical) return 'Action Required';
  return 'Review Recommended';
}

/**
 * Dynamically maps findings to the 7 core compliance/security frameworks (plus any custom tags)
 * without double-counting findings that carry multiple tags for the same framework.
 */
export function buildFrameworkCoverage(
  tool: ToolId,
  findings: readonly AuditFinding[],
): FrameworkCoverageRow[] {
  const safeTool: ToolId | undefined =
    tool === 'redactrail' || tool === 'pipeguard' ? tool : undefined;
  const active = new Map<string, FrameworkAccumulator>();

  for (const def of COMPLIANCE_FRAMEWORKS) {
    if (safeTool !== undefined && def.defaultTools.includes(safeTool)) {
      active.set(def.id, {
        def,
        matchedControls: new Set<string>(),
        findingIndices: new Set<number>(),
        hasHighOrCritical: false,
      });
    }
  }

  const customControls = new Set<string>();
  const customFindingIndices = new Set<number>();
  let customHighOrCritical = false;
  const findingsList = Array.isArray(findings) ? findings : [];

  for (let i = 0; i < findingsList.length; i += 1) {
    const finding = findingsList[i];
    if (!finding || typeof finding !== 'object') continue;
    const isSevere = finding.severity === 'critical' || finding.severity === 'high';

    const standards = Array.isArray(finding.standards) ? finding.standards : [];
    for (const rawTag of standards) {
      const tag = scrubRawSecrets(String(rawTag ?? '').trim());
      if (tag.length === 0) continue;

      let matchedAny = false;
      for (const def of COMPLIANCE_FRAMEWORKS) {
        if (def.patterns.some((re) => re.test(tag))) {
          matchedAny = true;
          let acc = active.get(def.id);
          if (!acc) {
            acc = {
              def,
              matchedControls: new Set<string>(),
              findingIndices: new Set<number>(),
              hasHighOrCritical: false,
            };
            active.set(def.id, acc);
          }
          acc.matchedControls.add(tag);
          acc.findingIndices.add(i);
          if (isSevere) acc.hasHighOrCritical = true;
        }
      }

      if (!matchedAny) {
        customControls.add(tag);
        customFindingIndices.add(i);
        if (isSevere) customHighOrCritical = true;
      }
    }
  }

  const rows: FrameworkCoverageRow[] = [];
  for (const def of COMPLIANCE_FRAMEWORKS) {
    const acc = active.get(def.id);
    if (!acc) continue;
    const count = acc.findingIndices.size;
    rows.push({
      id: def.id,
      name: def.name,
      baselineScope: def.baselineScope,
      matchedControls: Array.from(acc.matchedControls),
      findingCount: count,
      status: deriveStatus(count, acc.hasHighOrCritical),
    });
  }

  if (customControls.size > 0) {
    const count = customFindingIndices.size;
    rows.push({
      id: 'custom-standards',
      name: 'Additional / Custom Standards',
      baselineScope: 'Organization Policy Controls',
      matchedControls: Array.from(customControls),
      findingCount: count,
      status: deriveStatus(count, customHighOrCritical),
    });
  }

  return rows;
}
