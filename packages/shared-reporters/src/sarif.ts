import { clampPositiveInt, scrubRawSecrets, toSarifArtifactUri } from './escape.js';
import type {
  AuditFinding,
  SarifExportOptions,
  SarifLevel,
  SarifLog,
  SarifRegion,
  SarifResult,
  SarifRule,
  Severity,
  ToolId,
} from './types.js';

const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

const TOOL_METADATA: Readonly<Record<ToolId, { name: string; informationUri: string }>> = {
  redactrail: {
    name: 'RedacTrail',
    informationUri: 'https://nguyenthanhthe.github.io/survival-venture-01/redactrail/',
  },
  pipeguard: {
    name: 'PipeGuard',
    informationUri: 'https://nguyenthanhthe.github.io/survival-venture-01/pipeguard/',
  },
};

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function resolveToolId(tool: unknown): ToolId {
  return tool === 'redactrail' || tool === 'pipeguard' ? tool : 'pipeguard';
}

function normalizeSeverity(severity: Severity): Severity {
  return typeof severity === 'string' && Object.prototype.hasOwnProperty.call(SEVERITY_RANK, severity)
    ? severity
    : 'info';
}

function mapSeverityToSarifLevel(severity: Severity): SarifLevel {
  switch (normalizeSeverity(severity)) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
      return 'note';
  }
}

function mapSeverityToSecurityScore(severity: Severity): string {
  switch (normalizeSeverity(severity)) {
    case 'critical':
      return '9.5';
    case 'high':
      return '8.0';
    case 'medium':
      return '5.5';
    case 'low':
      return '2.5';
    case 'info':
      return '0.0';
  }
}

function safeTrimmedString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function dedupeStrings(items: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of items) {
    const trimmed = scrubRawSecrets(String(raw ?? '').trim());
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function buildRuleHelpMarkdown(
  ruleId: string,
  safeTitle: string,
  safeRemediation: string,
  standards: readonly string[],
): string {
  const lines = [`### ${ruleId}: ${safeTitle}`, '', `**Remediation:** ${safeRemediation}`];
  if (standards.length > 0) {
    lines.push('', `**Standards:** ${standards.join(', ')}`);
  }
  return lines.join('\n');
}

/**
 * Serializes AuditFinding[] to GitHub Code Scanning-compatible OASIS SARIF 2.1.0 JSON.
 */
export function toSarif(opts: SarifExportOptions): string {
  const safeTool = resolveToolId(opts?.tool);
  const meta = TOOL_METADATA[safeTool];
  const rawVersion = safeTrimmedString(opts?.version) || '1.0.0';
  const cleanedSemver = rawVersion.replace(/^v/, '');
  const semanticVersion = SEMVER_RE.test(cleanedSemver) ? cleanedSemver : undefined;
  const findingsList = Array.isArray(opts?.findings) ? opts.findings : [];

  const ruleIndexById = new Map<string, number>();
  const rules: SarifRule[] = [];
  const results: SarifResult[] = [];

  for (const finding of findingsList) {
    if (!finding || typeof finding !== 'object') {
      continue;
    }

    const ruleId = scrubRawSecrets(safeTrimmedString(finding.id)) || 'UNKNOWN-RULE';
    const severity = normalizeSeverity(finding.severity);
    const safeCategory = scrubRawSecrets(safeTrimmedString(finding.category)) || 'general';
    const standards = dedupeStrings(Array.isArray(finding.standards) ? finding.standards : []);
    const safeTitle = scrubRawSecrets(safeTrimmedString(finding.title)) || ruleId;
    const rawRemediation = safeTrimmedString(finding.remediation);
    const scrubbedRemediation = scrubRawSecrets(rawRemediation);
    const ruleRemediation = scrubbedRemediation || 'Review and remediate this finding.';
    const safeMessage = scrubRawSecrets(safeTrimmedString(finding.message)) || safeTitle;
    const safeFile = scrubRawSecrets(typeof finding.file === 'string' ? finding.file : '');
    const findingTool =
      finding.tool === 'redactrail' || finding.tool === 'pipeguard' ? finding.tool : safeTool;

    const existingIdx = ruleIndexById.get(ruleId);

    let ruleIndex: number;
    if (existingIdx === undefined) {
      ruleIndex = rules.length;
      ruleIndexById.set(ruleId, ruleIndex);

      const fullDesc = rawRemediation ? `${safeTitle}. ${ruleRemediation}` : safeTitle;

      rules.push({
        id: ruleId,
        name: safeTitle,
        shortDescription: { text: safeTitle },
        fullDescription: { text: fullDesc },
        help: {
          text: ruleRemediation,
          markdown: buildRuleHelpMarkdown(ruleId, safeTitle, ruleRemediation, standards),
        },
        defaultConfiguration: {
          level: mapSeverityToSarifLevel(severity),
        },
        properties: {
          tags: standards,
          category: safeCategory,
          severity,
          'security-severity': mapSeverityToSecurityScore(severity),
        },
      });
    } else {
      ruleIndex = existingIdx;
      const existingRule = rules[existingIdx];
      if (existingRule) {
        if (SEVERITY_RANK[severity] < SEVERITY_RANK[existingRule.properties.severity]) {
          existingRule.defaultConfiguration.level = mapSeverityToSarifLevel(severity);
          existingRule.properties.severity = severity;
          existingRule.properties['security-severity'] = mapSeverityToSecurityScore(severity);
        }
        if (standards.length > 0) {
          existingRule.properties.tags = dedupeStrings([
            ...existingRule.properties.tags,
            ...standards,
          ]);
        }
      }
    }

    const startLine = clampPositiveInt(finding.line, 1);
    const startColumn = clampPositiveInt(finding.column, 1);
    const region: SarifRegion = {
      startLine,
      startColumn,
    };

    if (finding.endLine !== undefined && Number.isFinite(finding.endLine)) {
      region.endLine = Math.max(startLine, Math.floor(finding.endLine));
    }

    if (finding.endColumn !== undefined && Number.isFinite(finding.endColumn)) {
      const rawEndCol = Math.max(1, Math.floor(finding.endColumn));
      const effectiveEndLine = region.endLine ?? startLine;
      region.endColumn =
        effectiveEndLine === startLine ? Math.max(startColumn, rawEndCol) : rawEndCol;
    }

    if (typeof finding.maskedExcerpt === 'string' && finding.maskedExcerpt.trim().length > 0) {
      region.snippet = {
        text: scrubRawSecrets(finding.maskedExcerpt),
      };
    }

    results.push({
      ruleId,
      ruleIndex,
      level: mapSeverityToSarifLevel(severity),
      message: {
        text: safeMessage,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: toSarifArtifactUri(safeFile),
            },
            region,
          },
        },
      ],
      properties: {
        severity,
        category: safeCategory,
        standards,
        remediation: scrubbedRemediation,
        fixable: Boolean(finding.fixable),
        tool: findingTool,
      },
    });
  }

  const driver: SarifLog['runs'][number]['tool']['driver'] = {
    name: meta.name,
    version: rawVersion,
    ...(semanticVersion !== undefined ? { semanticVersion } : {}),
    informationUri: meta.informationUri,
    rules,
  };

  const sarifLog: SarifLog = {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0',
    runs: [
      {
        tool: { driver },
        results,
      },
    ],
  };

  return `${JSON.stringify(sarifLog, null, 2)}\n`;
}
