import {
  clampPositiveInt,
  escapeHtml,
  formatMaskedExcerpt,
  formatUsd,
  scrubRawSecrets,
} from './escape.js';
import { buildFrameworkCoverage, type FrameworkStatus } from './frameworks.js';
import {
  SEVERITY_ORDER,
  type AuditFinding,
  type ComplianceReceiptInput,
  type Severity,
  type ToolId,
} from './types.js';

const REPORT_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';";

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const VALID_GRADES = new Set(['A', 'B', 'C', 'D', 'F']);

function statusClass(status: FrameworkStatus): string {
  switch (status) {
    case 'Action Required':
      return 'status-action';
    case 'Review Recommended':
      return 'status-review';
    case 'No Issues Flagged':
      return 'status-clean';
  }
}

function isValidSeverity(value: unknown): value is Severity {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(SEVERITY_RANK, value);
}

function sortFindingsNonMutating(findings: readonly AuditFinding[]): AuditFinding[] {
  return [...findings].sort((a, b) => {
    const rankA = isValidSeverity(a.severity) ? SEVERITY_RANK[a.severity] : 99;
    const rankB = isValidSeverity(b.severity) ? SEVERITY_RANK[b.severity] : 99;
    const sevDiff = rankA - rankB;
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = String(a.file ?? '').localeCompare(String(b.file ?? ''));
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = clampPositiveInt(a.line, 1) - clampPositiveInt(b.line, 1);
    if (lineDiff !== 0) return lineDiff;
    return clampPositiveInt(a.column, 1) - clampPositiveInt(b.column, 1);
  });
}

function buildComplianceStyles(): string {
  return `
    :root {
      --bg: #ffffff;
      --surface: #f8fafc;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0f766e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 28px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: var(--text);
      background: var(--bg);
      line-height: 1.5;
      font-size: 14px;
    }
    .container { max-width: 1080px; margin: 0 auto; }
    .header {
      border-bottom: 2px solid var(--text);
      padding-bottom: 16px;
      margin-bottom: 22px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
    }
    .header h1 { margin: 0 0 6px 0; font-size: 22px; letter-spacing: -0.01em; }
    .meta-line { color: var(--muted); font-size: 13px; }
    .trust-pill {
      display: inline-block;
      background: #ecfdf5;
      color: #065f46;
      border: 1px solid #a7f3d0;
      border-radius: 999px;
      padding: 5px 12px;
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
    }
    .metrics-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 14px;
      margin-bottom: 22px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
    }
    .card h2 {
      margin: 0 0 8px 0;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
    }
    .grade-row { display: flex; align-items: baseline; gap: 12px; }
    .score-num { font-size: 28px; font-weight: 700; }
    .grade-badge {
      display: inline-block;
      padding: 2px 10px;
      border-radius: 6px;
      font-weight: 700;
      font-size: 18px;
    }
    .grade-A { background: #dcfce7; color: #166534; }
    .grade-B { background: #dbeafe; color: #1e40af; }
    .grade-C { background: #fef9c3; color: #854d0e; }
    .grade-D { background: #ffedd5; color: #9a3412; }
    .grade-F { background: #fee2e2; color: #991b1b; }
    .cost-row { display: flex; justify-content: space-between; margin: 4px 0; font-size: 13px; }
    .cost-savings { font-weight: 700; color: #065f46; }
    .sev-strip {
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 8px;
      margin-bottom: 22px;
    }
    .sev-box {
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 8px;
      text-align: center;
      background: var(--surface);
    }
    .sev-box .count { font-size: 20px; font-weight: 700; display: block; }
    .sev-box .label { font-size: 11px; text-transform: uppercase; color: var(--muted); }
    section { margin-bottom: 24px; }
    section h2 {
      font-size: 16px;
      margin: 0 0 10px 0;
      padding-bottom: 6px;
      border-bottom: 1px solid var(--border);
    }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td {
      border: 1px solid var(--border);
      padding: 8px 10px;
      text-align: left;
      vertical-align: top;
    }
    th { background: var(--surface); font-weight: 600; color: #334155; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      background: #f1f5f9;
      padding: 1px 4px;
      border-radius: 4px;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .hash { overflow-wrap: anywhere; word-break: break-all; font-size: 11px; }
    .badge {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
    }
    .sev-critical { background: #fee2e2; color: #991b1b; }
    .sev-high { background: #ffedd5; color: #9a3412; }
    .sev-medium { background: #fef9c3; color: #854d0e; }
    .sev-low { background: #e0f2fe; color: #075985; }
    .sev-info { background: #f1f5f9; color: #334155; }
    .status-action { background: #fee2e2; color: #991b1b; }
    .status-review { background: #fef9c3; color: #854d0e; }
    .status-clean { background: #dcfce7; color: #166534; }
    .pill-fix {
      display: inline-block;
      margin-top: 4px;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 11px;
      background: #ecfeff;
      color: #155e75;
      border: 1px solid #a5f3fc;
    }
    .empty-box {
      padding: 14px 16px;
      border-radius: 6px;
      background: #f0fdf4;
      border: 1px solid #bbf7d0;
      color: #166534;
      font-weight: 500;
    }
    .disclaimer {
      margin-top: 28px;
      padding: 14px 16px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 4px solid var(--accent);
      border-radius: 6px;
      font-size: 12px;
      color: var(--muted);
    }
    @media print {
      @page { size: auto; margin: 14mm; }
      body {
        padding: 0;
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }
      thead { display: table-header-group; }
      tr, .card, .disclaimer, .empty-box {
        break-inside: avoid;
        page-break-inside: avoid;
      }
    }
  `;
}

/**
 * Renders a self-contained, strict-CSP, XSS-escaped, Print-PDF-ready HTML Compliance
 * Sanitization Certificate (RedacTrail) or Executive Security & FinOps Audit Report (PipeGuard).
 * Contains ZERO <script> tags, ZERO external URLs, and ZERO raw unredacted secrets.
 */
export function renderComplianceHtml(input: ComplianceReceiptInput): string {
  const isRedacTrail = input?.tool === 'redactrail';
  const safeTool: ToolId = isRedacTrail ? 'redactrail' : 'pipeguard';
  const reportTitle = isRedacTrail
    ? 'RedacTrail — Privacy & Secret Sanitization Compliance Receipt'
    : 'PipeGuard — CI/CD & Container Security & FinOps Audit Report';
  const toolLabel = isRedacTrail ? 'RedacTrail' : 'PipeGuard';

  const inputFiles = Array.isArray(input?.files)
    ? input.files.filter((f) => Boolean(f && typeof f === 'object'))
    : [];
  const inputFindings = Array.isArray(input?.findings)
    ? input.findings.filter((f): f is AuditFinding => Boolean(f && typeof f === 'object'))
    : [];
  const sortedFindings = sortFindingsNonMutating(inputFindings);
  const sevCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of sortedFindings) {
    if (isValidSeverity(f.severity)) {
      sevCounts[f.severity] += 1;
    }
  }

  const metricCards: string[] = [];

  if (input?.postureScore && typeof input.postureScore === 'object') {
    const clampedScore = Number.isFinite(input.postureScore.score)
      ? Math.max(0, Math.min(100, Math.round(input.postureScore.score)))
      : 0;
    const safeGrade = VALID_GRADES.has(input.postureScore.grade) ? input.postureScore.grade : 'F';
    metricCards.push(`
      <div class="card">
        <h2>Security Posture Score</h2>
        <div class="grade-row">
          <span class="score-num">${clampedScore} / 100</span>
          <span class="grade-badge grade-${safeGrade}">Grade ${safeGrade}</span>
        </div>
      </div>`);
  }

  if (input?.monthlyCostSummary && typeof input.monthlyCostSummary === 'object') {
    const currentUsd = Number.isFinite(input.monthlyCostSummary.currentUsd)
      ? Math.max(0, input.monthlyCostSummary.currentUsd)
      : 0;
    const optimizedUsd = Number.isFinite(input.monthlyCostSummary.optimizedUsd)
      ? Math.max(0, input.monthlyCostSummary.optimizedUsd)
      : 0;
    const savingsUsd = Number.isFinite(input.monthlyCostSummary.savingsUsd)
      ? Math.max(0, input.monthlyCostSummary.savingsUsd)
      : 0;
    const pctReduction = currentUsd > 0 ? Math.round((savingsUsd / currentUsd) * 100) : 0;
    const annualizedUsd = savingsUsd * 12;

    metricCards.push(`
      <div class="card">
        <h2>Estimated Monthly CI FinOps Impact</h2>
        <div class="cost-row"><span>Current Monthly Spend</span><strong>${escapeHtml(formatUsd(currentUsd))}</strong></div>
        <div class="cost-row"><span>Optimized Monthly Spend</span><strong>${escapeHtml(formatUsd(optimizedUsd))}</strong></div>
        <div class="cost-row cost-savings"><span>Est. Monthly Savings${currentUsd > 0 ? ` (${pctReduction}%)` : ''}</span><span>${escapeHtml(formatUsd(savingsUsd))}</span></div>
        <div class="cost-row"><span>Annualized Est. Savings</span><strong>${escapeHtml(formatUsd(annualizedUsd))}</strong></div>
      </div>`);
  }

  const metricsHtml =
    metricCards.length > 0 ? `<div class="metrics-grid">${metricCards.join('')}</div>` : '';

  const severityStripHtml = `
    <div class="sev-strip">
      ${SEVERITY_ORDER.map(
        (sev) => `
      <div class="sev-box">
        <span class="count">${sevCounts[sev]}</span>
        <span class="label">${sev}</span>
      </div>`,
      ).join('')}
    </div>`;

  const filesSectionHtml =
    inputFiles.length === 0
      ? '<p class="meta-line">No file cryptographic digest records supplied for this run.</p>'
      : `
      <table>
        <thead>
          <tr>
            <th>File</th>
            <th>Input SHA-256</th>
            <th>Output SHA-256</th>
            <th>Findings</th>
            <th>Transform Status</th>
          </tr>
        </thead>
        <tbody>
          ${inputFiles
            .map((fileRec) => {
              const safeCount =
                Number.isFinite(fileRec.findingCount) && fileRec.findingCount >= 0
                  ? Math.floor(fileRec.findingCount)
                  : 0;
              const safeInputHash = scrubRawSecrets(fileRec.inputSha256);
              const safeOutputHash = scrubRawSecrets(fileRec.outputSha256);
              const status =
                String(fileRec.inputSha256 ?? '') !== String(fileRec.outputSha256 ?? '')
                  ? 'Sanitized / Modified'
                  : 'Unchanged';
              return `
          <tr>
            <td><code>${escapeHtml(scrubRawSecrets(fileRec.name))}</code></td>
            <td><code class="hash">${escapeHtml(safeInputHash)}</code></td>
            <td><code class="hash">${escapeHtml(safeOutputHash)}</code></td>
            <td>${safeCount}</td>
            <td>${status}</td>
          </tr>`;
            })
            .join('')}
        </tbody>
      </table>`;

  const frameworkRows = buildFrameworkCoverage(safeTool, sortedFindings);
  const frameworksHtml = `
    <table>
      <thead>
        <tr>
          <th>Framework</th>
          <th>Mapped Controls</th>
          <th>Findings</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        ${frameworkRows
          .map((row) => {
            const controlsText =
              row.matchedControls.length > 0
                ? row.matchedControls.map((c) => `<code>${escapeHtml(scrubRawSecrets(c))}</code>`).join(' ')
                : `<span class="meta-line">${escapeHtml(row.baselineScope)}</span>`;
            return `
        <tr>
          <td><strong>${escapeHtml(row.name)}</strong></td>
          <td>${controlsText}</td>
          <td>${row.findingCount}</td>
          <td><span class="badge ${statusClass(row.status)}">${escapeHtml(row.status)}</span></td>
        </tr>`;
          })
          .join('')}
      </tbody>
    </table>`;

  const findingsHtml =
    sortedFindings.length === 0
      ? '<div class="empty-box">Zero findings detected across the analyzed artifacts.</div>'
      : `
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Rule / Category</th>
            <th>Location</th>
            <th>Finding Details</th>
            <th>Standards</th>
            <th>Remediation</th>
          </tr>
        </thead>
        <tbody>
          ${sortedFindings
            .map((finding) => {
              const safeSevClass = isValidSeverity(finding.severity) ? finding.severity : 'info';
              const sevClass = `sev-${safeSevClass}`;
              const safeSevLabel = escapeHtml(scrubRawSecrets(String(finding.severity ?? 'info')));
              const safeId = escapeHtml(scrubRawSecrets(finding.id));
              const safeCategory = escapeHtml(scrubRawSecrets(finding.category));
              const safeTitle = escapeHtml(scrubRawSecrets(finding.title));
              const safeMessage = escapeHtml(scrubRawSecrets(finding.message));
              const safeRemediation = escapeHtml(scrubRawSecrets(finding.remediation));
              const safeFile = escapeHtml(scrubRawSecrets(finding.file));
              const line = clampPositiveInt(finding.line, 1);
              const col = clampPositiveInt(finding.column, 1);
              const excerpt = formatMaskedExcerpt(
                typeof finding.maskedExcerpt === 'string' ? finding.maskedExcerpt : undefined,
                120,
              );
              const excerptHtml = excerpt
                ? `<div style="margin-top:4px;"><code>${escapeHtml(excerpt)}</code></div>`
                : '';
              const fixableHtml = finding.fixable
                ? '<div><span class="pill-fix">Auto-fixable</span></div>'
                : '';
              const standards = Array.isArray(finding.standards) ? finding.standards : [];
              const standardsHtml =
                standards.length > 0
                  ? standards
                      .map((std) => `<code>${escapeHtml(scrubRawSecrets(String(std ?? '')))}</code>`)
                      .join(' ')
                  : '<span class="meta-line">—</span>';

              return `
          <tr>
            <td><span class="badge ${sevClass}">${safeSevLabel}</span></td>
            <td><strong><code>${safeId}</code></strong><div class="meta-line">${safeCategory}</div></td>
            <td><code>${safeFile}:${line}:${col}</code></td>
            <td><strong>${safeTitle}</strong><div>${safeMessage}</div>${excerptHtml}${fixableHtml}</td>
            <td>${standardsHtml}</td>
            <td>${safeRemediation}</td>
          </tr>`;
            })
            .join('')}
        </tbody>
      </table>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${REPORT_CSP}">
  <title>${escapeHtml(reportTitle)}</title>
  <style>${buildComplianceStyles()}</style>
</head>
<body>
  <div class="container">
    <header class="header">
      <div>
        <h1>${escapeHtml(reportTitle)}</h1>
        <div class="meta-line">
          <strong>Generated At:</strong> ${escapeHtml(scrubRawSecrets(input?.generatedAt ?? ''))} &nbsp;|&nbsp;
          <strong>Tool:</strong> ${toolLabel} &nbsp;|&nbsp;
          <strong>Files Audited:</strong> ${inputFiles.length} &nbsp;|&nbsp;
          <strong>Total Findings:</strong> ${sortedFindings.length}
        </div>
      </div>
      <span class="trust-pill">100% Local &bull; Zero-Egress &bull; Zero Raw Secrets</span>
    </header>

    ${metricsHtml}
    ${severityStripHtml}

    <section>
      <h2>Cryptographic File Integrity (SHA-256)</h2>
      ${filesSectionHtml}
    </section>

    <section>
      <h2>Compliance &amp; Security Framework Coverage</h2>
      ${frameworksHtml}
    </section>

    <section>
      <h2>Prioritized Findings &amp; Remediation Checklist</h2>
      ${findingsHtml}
    </section>

    <footer class="disclaimer">
      <strong>Zero-Egress &amp; Static Analysis Disclaimer:</strong> This document was generated 100% locally on your device with zero network egress and stores zero raw secrets (only SHA-256 digests, rule counts, and masked excerpts). Automated pattern, checksum, entropy, and static configuration checks substantially reduce accidental credential exposure and infrastructure misconfigurations, but do not constitute legal or regulatory certification and do not replace human security review, secret rotation, or runtime access controls.
    </footer>
  </div>
</body>
</html>
`;
}
