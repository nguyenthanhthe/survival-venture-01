import {
  renderComplianceHtml,
  toJunitXml,
  toSarif,
  type AuditFinding,
  type ComplianceReceiptInput,
} from '@suite/reporters';
import { sha256Hex } from './crypto.js';
import type {
  AuditResult,
  BatchAuditResult,
  ExecutiveReportOptions,
} from './types.js';

const DEFAULT_TOOL_VERSION = '1.0.0';

/**
 * Exports PipeGuard findings as valid OASIS SARIF 2.1.0 JSON via `@suite/reporters`.
 */
export function exportSarif(
  findings: readonly AuditFinding[],
  version = DEFAULT_TOOL_VERSION,
): string {
  return toSarif({
    tool: 'pipeguard',
    version,
    findings: [...findings],
  });
}

/**
 * Exports PipeGuard findings as strict XML 1.0 JUnit report via `@suite/reporters`.
 */
export function exportJunitXml(findings: readonly AuditFinding[]): string {
  return toJunitXml('pipeguard', [...findings]);
}

function isBatchAuditResult(input: AuditResult | BatchAuditResult): input is BatchAuditResult {
  return 'files' in input && Array.isArray(input.files);
}

/**
 * Exports a self-contained, XSS-escaped, strict-CSP Executive Security & FinOps
 * HTML/Print-PDF audit report with WebCrypto SHA-256 input/output digests,
 * posture grade, framework coverage, and monthly CI savings summary.
 */
export async function exportExecutiveReportHtml(
  result: AuditResult | BatchAuditResult,
  options?: ExecutiveReportOptions,
): Promise<string> {
  const generatedAt = options?.generatedAt ?? new Date().toISOString();

  let files: ComplianceReceiptInput['files'];
  let monthlyCostSummary: ComplianceReceiptInput['monthlyCostSummary'];

  if (isBatchAuditResult(result)) {
    files = await Promise.all(
      result.files.map(async (entry) => {
        const inputSha256 = await sha256Hex(entry.originalContent);
        const outputContent = entry.autofix ? entry.autofix.fixed : entry.originalContent;
        const outputSha256 =
          outputContent === entry.originalContent
            ? inputSha256
            : await sha256Hex(outputContent);
        return {
          name: entry.file,
          inputSha256,
          outputSha256,
          findingCount: entry.audit.findings.length,
        };
      }),
    );
    monthlyCostSummary = result.monthlyCostSummary;
  } else {
    const origContent = options?.originalContent ?? '';
    const fixedContent = options?.fixedContent ?? origContent;
    const inputSha256 = await sha256Hex(origContent);
    const outputSha256 =
      fixedContent === origContent ? inputSha256 : await sha256Hex(fixedContent);

    files = [
      {
        name: result.file,
        inputSha256,
        outputSha256,
        findingCount: result.findings.length,
      },
    ];
    monthlyCostSummary = result.costSimulation?.summary;
  }

  const receiptInput: ComplianceReceiptInput = {
    tool: 'pipeguard',
    generatedAt,
    files,
    findings: [...result.findings],
    postureScore: {
      score: result.posture.score,
      grade: result.posture.grade,
    },
    ...(monthlyCostSummary !== undefined ? { monthlyCostSummary } : {}),
  };

  return renderComplianceHtml(receiptInput);
}
