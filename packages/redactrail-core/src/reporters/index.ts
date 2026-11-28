import {
  renderComplianceHtml,
  scrubRawSecrets,
  SEVERITY_ORDER,
  toJunitXml,
  toSarif,
  type AuditFinding,
  type ComplianceReceiptInput,
  type Severity,
} from '@suite/reporters';
import { sha256Hex } from '../crypto/sha256.js';
import {
  REDACTRAIL_VERSION,
  type ComplianceReceiptBundle,
  type ComplianceReceiptFileInput,
  type FailOnThreshold,
  type RedactionFinding,
} from '../types.js';

const SEVERITY_RANK: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
});

function emptySeverityCounts(): Record<Severity, number> {
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
}

/**
 * Converts RedactionFinding[] to `@suite/reporters` AuditFinding[] with defense-in-depth
 * secret scrubbing and 1-indexed SARIF-compliant locations.
 * Excludes toggled-off (`enabled: false`) findings by default.
 */
export function toAuditFindings(
  findings: readonly RedactionFinding[],
  fileName: string,
  options?: { includeDisabled?: boolean },
): AuditFinding[] {
  const includeDisabled = options?.includeDisabled === true;
  const scrubCache = new Map<string, string>();
  const scrubCached = (s: string): string => {
    const cached = scrubCache.get(s);
    if (cached !== undefined) return cached;
    const cleaned = scrubRawSecrets(s);
    if (scrubCache.size < 2048) scrubCache.set(s, cleaned);
    return cleaned;
  };
  const safeFile = scrubCached(fileName || 'input');
  const out: AuditFinding[] = [];

  for (let i = 0; i < findings.length; i += 1) {
    const f = findings[i];
    if (!f) continue;
    if (!includeDisabled && !f.enabled) continue;

    const line = Math.max(1, Math.floor(f.line || 1));
    const column = Math.max(1, Math.floor(f.column || 1));
    const endLine = Math.max(line, Math.floor(f.endLine || line));
    const endColumn =
      endLine === line
        ? Math.max(column, Math.floor(f.endColumn || column))
        : Math.max(1, Math.floor(f.endColumn || 1));

    out.push({
      id: f.ruleId,
      tool: 'redactrail',
      severity: f.severity,
      category: f.category,
      title: scrubCached(f.title),
      message: scrubCached(f.message),
      file: f.file ? scrubCached(f.file) : safeFile,
      line,
      column,
      endLine,
      endColumn,
      standards: f.standards.map(scrubCached),
      remediation: scrubCached(f.remediation),
      fixable: true,
      maskedExcerpt: scrubCached(f.maskedExcerpt),
    });
  }

  return out;
}

/**
 * Builds a complete RT-13 Compliance Sanitization Receipt bundle containing:
 * - Structured `ComplianceReceiptInput` with genuine FIPS 180-4 SHA-256 input/output digests
 * - Canonical pretty-printed JSON receipt
 * - Self-contained XSS-escaped HTML / Print-PDF receipt (via `@suite/reporters`)
 * - Summary counts by severity
 * Guarantees ZERO raw secrets appear anywhere in JSON or HTML outputs.
 */
export function buildComplianceReceipt(
  files: readonly ComplianceReceiptFileInput[],
  options?: { generatedAt?: string; includeDisabled?: boolean },
): ComplianceReceiptBundle {
  const generatedAt = options?.generatedAt ?? new Date().toISOString();
  const includeDisabled = options?.includeDisabled === true;

  const receiptFiles: ComplianceReceiptInput['files'] = [];
  const allAuditFindings: AuditFinding[] = [];
  const bySeverity = emptySeverityCounts();

  for (let i = 0; i < files.length; i += 1) {
    const f = files[i];
    if (!f) continue;

    const audits = f.auditFindings
      ? f.auditFindings.map((a) => ({
          ...a,
          tool: 'redactrail' as const,
          title: scrubRawSecrets(a.title),
          message: scrubRawSecrets(a.message),
          file: scrubRawSecrets(a.file || f.name),
          standards: a.standards.map((s) => scrubRawSecrets(s)),
          remediation: scrubRawSecrets(a.remediation),
          ...(a.maskedExcerpt !== undefined
            ? { maskedExcerpt: scrubRawSecrets(a.maskedExcerpt) }
            : {}),
        }))
      : toAuditFindings(f.findings, f.name, { includeDisabled });

    receiptFiles.push({
      name: scrubRawSecrets(f.name),
      inputSha256: f.inputSha256 ?? sha256Hex(f.original ?? ''),
      outputSha256: f.outputSha256 ?? sha256Hex(f.sanitized ?? ''),
      findingCount: audits.length,
    });

    for (let j = 0; j < audits.length; j += 1) {
      const af = audits[j];
      if (!af) continue;
      allAuditFindings.push(af);
      if (SEVERITY_ORDER.includes(af.severity)) {
        bySeverity[af.severity] += 1;
      }
    }
  }

  const receipt: ComplianceReceiptInput = {
    tool: 'redactrail',
    generatedAt,
    files: receiptFiles,
    findings: allAuditFindings,
  };

  const json = `${JSON.stringify(receipt, null, 2)}\n`;
  const html = renderComplianceHtml(receipt);

  return {
    receipt,
    json,
    html,
    summary: {
      fileCount: receiptFiles.length,
      totalFindings: allAuditFindings.length,
      bySeverity,
      generatedAt,
    },
  };
}

/**
 * Exports OASIS SARIF 2.1.0 JSON via `@suite/reporters`.
 */
export function exportSarif(
  findings: readonly AuditFinding[],
  options?: { version?: string },
): string {
  return toSarif({
    tool: 'redactrail',
    version: options?.version ?? REDACTRAIL_VERSION,
    findings: [...findings],
  });
}

/**
 * Exports strict XML 1.0 JUnit test report via `@suite/reporters`.
 */
export function exportJunitXml(findings: readonly AuditFinding[]): string {
  return toJunitXml('redactrail', [...findings]);
}

/**
 * Shared deterministic CLI/Action exit-code evaluator for `--fail-on`.
 */
export function shouldFailThreshold(
  findings: readonly Pick<RedactionFinding | AuditFinding, 'severity'>[],
  failOn: FailOnThreshold,
): boolean {
  if (failOn === 'none') return false;
  const maxRank = SEVERITY_RANK[failOn];
  if (maxRank === undefined) return false;
  for (let i = 0; i < findings.length; i += 1) {
    const f = findings[i];
    if (!f) continue;
    const rank = SEVERITY_RANK[f.severity];
    if (rank !== undefined && rank <= maxRank) {
      return true;
    }
  }
  return false;
}
