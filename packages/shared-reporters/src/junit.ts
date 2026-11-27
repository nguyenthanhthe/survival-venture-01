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

function safeTrimmedString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

/**
 * Serializes AuditFinding[] to well-formed JUnit XML 1.0.
 * Emits a passing testcase when findings is empty; scrubs raw secrets and strictly
 * escapes every attribute and text body via escapeXml().
 */
export function toJunitXml(tool: ToolId, findings: AuditFinding[]): string {
  const isKnownTool = tool === 'redactrail' || tool === 'pipeguard';
  const displayName = isKnownTool ? TOOL_DISPLAY_NAME[tool] : 'ZeroEgress';
  const suiteName = isKnownTool ? tool : 'zeroegress';
  const findingsList = Array.isArray(findings)
    ? findings.filter((f): f is AuditFinding => Boolean(f && typeof f === 'object'))
    : [];

  if (findingsList.length === 0) {
    const passName = isKnownTool ? EMPTY_PASS_NAME[tool] : 'No findings detected';
    return [
      '<?xml version="1.0" encoding="UTF-8"?>',
      `<testsuites name="${escapeXml(displayName)}" tests="1" failures="0" errors="0">`,
      `  <testsuite name="${escapeXml(suiteName)}" tests="1" failures="0" errors="0" skipped="0">`,
      `    <testcase classname="${escapeXml(suiteName)}" name="${escapeXml(passName)}" time="0" />`,
      '  </testsuite>',
      '</testsuites>',
      '',
    ].join('\n');
  }

  const count = findingsList.length;
  const lines: string[] = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="${escapeXml(displayName)}" tests="${count}" failures="${count}" errors="0">`,
    `  <testsuite name="${escapeXml(suiteName)}" tests="${count}" failures="${count}" errors="0" skipped="0">`,
  ];

  for (const finding of findingsList) {
    const file = scrubRawSecrets(safeTrimmedString(finding.file) || suiteName);
    const line = clampPositiveInt(finding.line, 1);
    const col = clampPositiveInt(finding.column, 1);
    const ruleId = scrubRawSecrets(safeTrimmedString(finding.id)) || 'UNKNOWN-RULE';
    const category = scrubRawSecrets(safeTrimmedString(finding.category)) || 'general';
    const safeSeverity = scrubRawSecrets(String(finding.severity ?? 'info').trim() || 'info').toUpperCase();
    const title = scrubRawSecrets(safeTrimmedString(finding.title)) || ruleId;
    const safeMsg = scrubRawSecrets(safeTrimmedString(finding.message)) || title;
    const attrMsg = safeMsg.replace(/\r?\n/g, ' ').trim();
    const safeRemediation = scrubRawSecrets(safeTrimmedString(finding.remediation));
    const safeExcerpt = formatMaskedExcerpt(
      typeof finding.maskedExcerpt === 'string' ? finding.maskedExcerpt : undefined,
      160,
    );
    const rawStandards = Array.isArray(finding.standards) ? finding.standards : [];
    const standards = rawStandards
      .map((s) => scrubRawSecrets(String(s ?? '').trim()))
      .filter((s) => s.length > 0);

    const bodyLines: string[] = [
      `Rule: ${ruleId}`,
      `Severity: ${safeSeverity}`,
      `Category: ${category}`,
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
    const failureType = `${safeSeverity}:${category}`;

    lines.push(
      `    <testcase classname="${escapeXml(file)}" name="${escapeXml(testcaseName)}" time="0">`,
      `      <failure message="${escapeXml(attrMsg)}" type="${escapeXml(failureType)}">${escapeXml(bodyLines.join('\n'))}</failure>`,
      '    </testcase>',
    );
  }

  lines.push('  </testsuite>', '</testsuites>', '');
  return lines.join('\n');
}
