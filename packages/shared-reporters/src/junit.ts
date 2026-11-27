import {
  clampPositiveInt,
  escapeXml,
  formatMaskedExcerpt,
  scrubRawSecrets,
} from './escape.js';
import type { AuditFinding, ToolId } from './types.js';

const TOOL_DISPLAY_NAME: Readonly<Record<ToolId, string>> = {
  redactrail: 'RedacTrail',
  pipeguard: 'PipeGuard',
};

const EMPTY_PASS_NAME: Readonly<Record<ToolId, string>> = {
  redactrail: 'No security or privacy findings detected',
  pipeguard: 'No security or FinOps findings detected',
};

/**
 * Serializes AuditFinding[] to well-formed JUnit XML 1.0.
 * Emits a passing testcase when findings is empty; scrubs raw secrets and strictly
 * escapes every attribute and text body via escapeXml().
 */
export function toJunitXml(tool: ToolId, findings: AuditFinding[]): string {
  const displayName = TOOL_DISPLAY_NAME[tool] ?? 'ZeroEgress';

  if (findings.length === 0) {
    const passName = EMPTY_PASS_NAME[tool] ?? 'No findings detected';
    return [
      '<?xml version="1.0" encoding="UTF-8"?>',
      `<testsuites name="${escapeXml(displayName)}" tests="1" failures="0" errors="0">`,
      `  <testsuite name="${escapeXml(tool)}" tests="1" failures="0" errors="0" skipped="0">`,
      `    <testcase classname="${escapeXml(tool)}" name="${escapeXml(passName)}" time="0" />`,
      '  </testsuite>',
      '</testsuites>',
      '',
    ].join('\n');
  }

  const count = findings.length;
  const lines: string[] = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="${escapeXml(displayName)}" tests="${count}" failures="${count}" errors="0">`,
    `  <testsuite name="${escapeXml(tool)}" tests="${count}" failures="${count}" errors="0" skipped="0">`,
  ];

  for (const finding of findings) {
    const file = scrubRawSecrets(finding.file?.trim() || tool);
    const line = clampPositiveInt(finding.line, 1);
    const col = clampPositiveInt(finding.column, 1);
    const ruleId = finding.id?.trim() || 'UNKNOWN-RULE';
    const safeSeverity = String(finding.severity ?? 'info').toUpperCase();
    const title = scrubRawSecrets(finding.title?.trim() || ruleId);
    const safeMsg = scrubRawSecrets(finding.message?.trim() || title);
    const attrMsg = safeMsg.replace(/\r?\n/g, ' ').trim();
    const safeRemediation = scrubRawSecrets(finding.remediation?.trim() || '');
    const safeExcerpt = formatMaskedExcerpt(finding.maskedExcerpt, 160);
    const rawStandards = Array.isArray(finding.standards) ? finding.standards : [];
    const standards = rawStandards
      .map((s) => scrubRawSecrets(String(s ?? '').trim()))
      .filter((s) => s.length > 0);

    const bodyLines: string[] = [
      `Rule: ${ruleId}`,
      `Severity: ${safeSeverity}`,
      `Category: ${finding.category?.trim() || 'general'}`,
      `Location: ${file}:${line}:${col}`,
      `Message: ${safeMsg}`,
    ];
    if (safeRemediation.length > 0) {
      bodyLines.push(`Remediation: ${safeRemediation}`);
    }
    if (standards.length > 0) {
      bodyLines.push(`Standards: ${standards.join(', ')}`);
    }
    if (safeExcerpt) {
      bodyLines.push(`Masked Excerpt: ${safeExcerpt}`);
    }

    const testcaseName = `[${ruleId}] ${title} (${file}:${line}:${col})`;
    const failureType = `${safeSeverity}:${finding.category?.trim() || 'general'}`;

    lines.push(
      `    <testcase classname="${escapeXml(file)}" name="${escapeXml(testcaseName)}" time="0">`,
      `      <failure message="${escapeXml(attrMsg)}" type="${escapeXml(failureType)}">${escapeXml(bodyLines.join('\n'))}</failure>`,
      '    </testcase>',
    );
  }

  lines.push('  </testsuite>', '</testsuites>', '');
  return lines.join('\n');
}
