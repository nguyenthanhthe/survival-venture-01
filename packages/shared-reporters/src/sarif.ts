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

function mapSeverityToSarifLevel(severity: Severity): SarifLevel {
  switch (severity) {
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
  switch (severity) {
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

function dedupeStrings(items: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of items) {
    const trimmed = raw.trim();
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function buildRuleHelpMarkdown(finding: AuditFinding, ruleId: string): string {
  const title = scrubRawSecrets(finding.title?.trim() || ruleId);
  const remediation = scrubRawSecrets(
    finding.remediation?.trim() || 'Review and remediate this finding.',
  );
  const standards = dedupeStrings(finding.standards ?? []);
  const lines = [`### ${ruleId}: ${title}`, '', `**Remediation:** ${remediation}`];
  if (standards.length > 0) {
    lines.push('', `**Standards:** ${standards.join(', ')}`);
  }
  return lines.join('\n');
}

/**
 * Serializes AuditFinding[] to GitHub Code Scanning-compatible OASIS SARIF 2.1.0 JSON.
 */
export function toSarif(opts: SarifExportOptions): string {
  const meta = TOOL_METADATA[opts.tool] ?? TOOL_METADATA.pipeguard;
  const rawVersion = opts.version?.trim() || '1.0.0';
  const cleanedSemver = rawVersion.replace(/^v/, '');
  const semanticVersion = SEMVER_RE.test(cleanedSemver) ? cleanedSemver : undefined;

  const ruleIndexById = new Map<string, number>();
  const rules: SarifRule[] = [];
  const results: SarifResult[] = [];

  for (const finding of opts.findings) {
    const ruleId = finding.id?.trim() || 'UNKNOWN-RULE';
    const standards = dedupeStrings(finding.standards ?? []);
    const existingIdx = ruleIndexById.get(ruleId);

    let ruleIndex: number;
    if (existingIdx === undefined) {
      ruleIndex = rules.length;
      ruleIndexById.set(ruleId, ruleIndex);

      const safeTitle = scrubRawSecrets(finding.title?.trim() || ruleId);
      const safeRemediation = scrubRawSecrets(
        finding.remediation?.trim() || 'Review and remediate this finding.',
      );
      const fullDesc = finding.remediation?.trim()
        ? `${safeTitle}. ${safeRemediation}`
        : safeTitle;

      rules.push({
        id: ruleId,
        name: safeTitle,
        shortDescription: { text: safeTitle },
        fullDescription: { text: fullDesc },
        help: {
          text: safeRemediation,
          markdown: buildRuleHelpMarkdown(finding, ruleId),
        },
        defaultConfiguration: {
          level: mapSeverityToSarifLevel(finding.severity),
        },
        properties: {
          tags: standards,
          category: finding.category?.trim() || 'general',
          severity: finding.severity,
          'security-severity': mapSeverityToSecurityScore(finding.severity),
        },
      });
    } else {
      ruleIndex = existingIdx;
      const existingRule = rules[existingIdx];
      if (existingRule) {
        if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[existingRule.properties.severity]) {
          existingRule.defaultConfiguration.level = mapSeverityToSarifLevel(finding.severity);
          existingRule.properties.severity = finding.severity;
          existingRule.properties['security-severity'] = mapSeverityToSecurityScore(
            finding.severity,
          );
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

    if (finding.maskedExcerpt && finding.maskedExcerpt.trim().length > 0) {
      region.snippet = {
        text: scrubRawSecrets(finding.maskedExcerpt),
      };
    }

    results.push({
      ruleId,
      ruleIndex,
      level: mapSeverityToSarifLevel(finding.severity),
      message: {
        text: scrubRawSecrets(finding.message?.trim() || finding.title?.trim() || ruleId),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: toSarifArtifactUri(finding.file),
            },
            region,
          },
        },
      ],
      properties: {
        severity: finding.severity,
        category: finding.category?.trim() || 'general',
        standards,
        remediation: scrubRawSecrets(finding.remediation?.trim() || ''),
        fixable: Boolean(finding.fixable),
        tool: finding.tool,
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
