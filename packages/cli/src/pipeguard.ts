import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import {
  applyPolicy,
  auditBatchFiles,
  auditConfig,
  auditZipArchive,
  autofixConfig,
  computePostureScore,
  createBaseline,
  createCombinedPatch,
  createFixedBundleZip,
  diffAgainstBaseline,
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
  parseBaseline,
  parsePolicy,
  serializeBaseline,
  type ArtifactTypeOption,
  type AuditFinding,
  type AuditResult,
  type BatchAuditResult,
  type BatchFileInput,
  type CostSimulationOptions,
  type PipeGuardBaseline,
  type PipeGuardPolicy,
  type Severity,
} from '@suite/pipeguard-core';
import { SUITE_VERSION } from '@suite/config';
import {
  CliUsageError,
  getBooleanFlag,
  getStringFlag,
  parseArgv,
  parseNonNegativeNumberFlag,
  validateEnumFlag,
} from './args.js';
import { resolveCliLicense } from './license.js';

const AUDIT_SCHEMA = {
  booleanFlags: new Set(['stdin', 'autofix', 'help', 'version']),
  valueFlags: new Set([
    'type',
    'format',
    'out',
    'patch-out',
    'report-out',
    'runs-per-month',
    'avg-seconds',
    'max-monthly-cost',
    'policy',
    'baseline',
    'baseline-out',
    'fail-on',
    'license-key',
  ]),
} as const;

const ARTIFACT_TYPES = ['auto', 'github-actions', 'dockerfile', 'kubernetes', 'compose'] as const;
const OUTPUT_FORMATS = ['text', 'json', 'markdown', 'sarif', 'junit', 'html'] as const;
const FAIL_ON_VALUES = ['critical', 'high', 'medium', 'low', 'none'] as const;
const IGNORED_DIRS = new Set(['.git', 'node_modules', '.agents', 'dist']);

export function printPipeguardHelp(): void {
  process.stdout.write(
    [
      `PipeGuard CLI v${SUITE_VERSION} — Client-side CI/CD, Dockerfile, Kubernetes & Compose security + 2026 cost auditor`,
      '',
      'Usage:',
      '  pipeguard audit <path> [options]',
      '  pipeguard audit --stdin [options]',
      '',
      'Audit Options:',
      '  --stdin                                          Read config from standard input',
      '  --type auto|github-actions|dockerfile|kubernetes|compose',
      '  --format text|json|markdown|sarif|junit|html     Report output format (default: text)',
      '  --autofix                                        Generate deterministic auto-fix',
      '  --out <file|zip>                                 Write patched config (or fixed ZIP)',
      '  --patch-out <file>                               (Pro) Write git apply-compatible .patch',
      '  --report-out <file>                              Write formatted report to file',
      '  --runs-per-month <n>                             2026 GHA simulator monthly runs',
      '  --avg-seconds <n>                                2026 GHA simulator average duration (s)',
      '  --max-monthly-cost <usd>                         (Pro) Fail if monthly CI cost exceeds USD',
      '  --policy <file>                                  (Pro) Load .pipeguard.yml policy pack',
      '  --baseline <file>                                (Pro) Diff findings against baseline JSON',
      '  --baseline-out <file>                            Write current findings as baseline JSON',
      '  --fail-on critical|high|medium|low|none          Exit code 1 threshold (default: high)',
      '  --license-key <key>                              Offline license key (or ZEROEGRESS_LICENSE_KEY)',
      '',
      'Exit Codes:',
      '  0  No findings above --fail-on threshold and within budget',
      '  1  Findings above --fail-on threshold or monthly CI budget exceeded',
      '  2  Usage, file, parse, policy, baseline, or license error',
      '',
    ].join('\n'),
  );
}

async function readStdinText(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function writeFileChecked(filePath: string, data: string | Uint8Array, label: string): void {
  try {
    const parent = path.dirname(path.resolve(filePath));
    if (!existsSync(parent)) {
      if (label === '--out' || label === '--report-out' || label === '--baseline-out') {
        mkdirSync(parent, { recursive: true });
      } else {
        throw new CliUsageError(`Parent directory does not exist for ${label}: "${parent}".`);
      }
    }
    writeFileSync(filePath, data);
  } catch (err) {
    if (err instanceof CliUsageError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliUsageError(`Failed to write ${label} "${filePath}": ${msg}`);
  }
}

function collectDirectoryConfigs(rootDir: string): BatchFileInput[] {
  const out: BatchFileInput[] = [];
  const walk = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        walk(path.join(dir, entry.name));
      } else if (entry.isFile()) {
        const full = path.join(dir, entry.name);
        const rel = path.relative(rootDir, full).split(path.sep).join('/');
        try {
          const buf = readFileSync(full);
          if (buf.includes(0)) continue;
          out.push({ path: rel, content: buf.toString('utf8') });
        } catch {
          // Ignore unreadable transient entries
        }
      }
    }
  };
  walk(rootDir);
  return out;
}

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function exceedsFailThreshold(
  findings: readonly AuditFinding[],
  failOn: Severity | 'none',
): boolean {
  if (failOn === 'none') return false;
  const thresholdRank = SEVERITY_RANK[failOn];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= thresholdRank);
}

function formatTextReport(
  label: string,
  findings: readonly AuditFinding[],
  posture: { score: number; grade: string },
  monthlyCost?: { currentUsd: number; optimizedUsd: number; savingsUsd: number },
  budgetLine?: string,
): string {
  const lines: string[] = [
    `PipeGuard audit: ${label}`,
    `Posture: ${posture.score}/100 (Grade ${posture.grade}) | Findings: ${findings.length}`,
  ];
  if (monthlyCost) {
    lines.push(
      `Estimated 2026 CI Monthly Spend: $${monthlyCost.currentUsd.toFixed(2)}/mo (Optimized: $${monthlyCost.optimizedUsd.toFixed(2)}/mo, Savings: $${monthlyCost.savingsUsd.toFixed(2)}/mo)`,
    );
  }
  if (budgetLine) {
    lines.push(budgetLine);
  }
  if (findings.length === 0) {
    lines.push('No findings detected.');
  } else {
    for (const f of findings) {
      lines.push(
        `  [${f.severity.toUpperCase()}] ${f.id} (${f.file}:${f.line}:${f.column}) ${f.title}`,
      );
    }
  }
  return `${lines.join('\n')}\n`;
}

async function runAudit(argv: readonly string[]): Promise<number> {
  const parsed = parseArgv(argv, AUDIT_SCHEMA);
  if (getBooleanFlag(parsed.flags, 'help')) {
    printPipeguardHelp();
    return 0;
  }
  if (getBooleanFlag(parsed.flags, 'version')) {
    process.stdout.write(`${SUITE_VERSION}\n`);
    return 0;
  }

  const useStdin = getBooleanFlag(parsed.flags, 'stdin');
  const autofixFlag = getBooleanFlag(parsed.flags, 'autofix');
  const artifactType = validateEnumFlag(
    getStringFlag(parsed.flags, 'type'),
    ARTIFACT_TYPES,
    'auto',
    'type',
  ) as ArtifactTypeOption;
  const outFormat = validateEnumFlag(
    getStringFlag(parsed.flags, 'format'),
    OUTPUT_FORMATS,
    'text',
    'format',
  );
  const failOn = validateEnumFlag(
    getStringFlag(parsed.flags, 'fail-on'),
    FAIL_ON_VALUES,
    'high',
    'fail-on',
  ) as Severity | 'none';

  const outPath = getStringFlag(parsed.flags, 'out');
  const patchOutPath = getStringFlag(parsed.flags, 'patch-out');
  const reportOutPath = getStringFlag(parsed.flags, 'report-out');
  const policyPath = getStringFlag(parsed.flags, 'policy');
  const baselinePath = getStringFlag(parsed.flags, 'baseline');
  const baselineOutPath = getStringFlag(parsed.flags, 'baseline-out');
  const licenseKeyFlag = getStringFlag(parsed.flags, 'license-key');

  const runsPerMonth = parseNonNegativeNumberFlag(parsed.flags, 'runs-per-month');
  const avgDurationSec = parseNonNegativeNumberFlag(parsed.flags, 'avg-seconds');
  const maxMonthlyCost = parseNonNegativeNumberFlag(parsed.flags, 'max-monthly-cost');

  const targetPath = parsed.positionals[0];
  if (parsed.positionals.length > 1) {
    throw new CliUsageError(`Unexpected extra argument: "${parsed.positionals[1]}".`);
  }
  if (!useStdin && !targetPath) {
    throw new CliUsageError('Missing audit target path (or pass --stdin).');
  }
  if (useStdin && targetPath) {
    throw new CliUsageError('Cannot combine --stdin with a file path.');
  }

  let isDirTarget = false;
  let isZipTarget = false;
  if (targetPath) {
    if (!existsSync(targetPath)) {
      throw new CliUsageError(`File or directory not found: "${targetPath}".`);
    }
    const st = statSync(targetPath);
    isDirTarget = st.isDirectory();
    isZipTarget = st.isFile() && targetPath.toLowerCase().endsWith('.zip');
  }

  const proReasons: string[] = [];
  if (patchOutPath !== undefined) proReasons.push('--patch-out');
  if (maxMonthlyCost !== undefined) proReasons.push('--max-monthly-cost');
  if (policyPath !== undefined) proReasons.push('--policy');
  if (baselinePath !== undefined) proReasons.push('--baseline');
  if (isZipTarget) proReasons.push('ZIP archive batch audit');

  await resolveCliLicense(
    licenseKeyFlag,
    'pipeguard',
    proReasons.length > 0,
    proReasons.join(', '),
  );

  let policy: PipeGuardPolicy | undefined;
  if (policyPath !== undefined) {
    if (!existsSync(policyPath)) {
      throw new CliUsageError(`Policy file not found: "${policyPath}".`);
    }
    const rawPolicy = readFileSync(policyPath, 'utf8');
    const policyRes = parsePolicy(rawPolicy);
    if (!policyRes.valid || !policyRes.policy) {
      const msg = policyRes.errors.map((e) => `${e.path || 'policy'}: ${e.message}`).join('; ');
      throw new CliUsageError(`Invalid PipeGuard policy: ${msg || 'parse error'}`);
    }
    policy = policyRes.policy;
  }

  let baseline: PipeGuardBaseline | undefined;
  if (baselinePath !== undefined) {
    if (!existsSync(baselinePath)) {
      throw new CliUsageError(`Baseline file not found: "${baselinePath}".`);
    }
    const rawBaseline = readFileSync(baselinePath, 'utf8');
    const parsedBaseline = parseBaseline(rawBaseline);
    if (parsedBaseline.valid && parsedBaseline.baseline) {
      baseline = parsedBaseline.baseline;
    } else {
      let jsonVal: unknown;
      try {
        jsonVal = JSON.parse(rawBaseline);
      } catch {
        throw new CliUsageError(
          `Invalid baseline file "${baselinePath}": ${parsedBaseline.error ?? 'malformed JSON'}`,
        );
      }
      const rawList = Array.isArray(jsonVal)
        ? jsonVal
        : jsonVal &&
            typeof jsonVal === 'object' &&
            Array.isArray((jsonVal as { findings?: unknown }).findings)
          ? (jsonVal as { findings: unknown[] }).findings
          : null;
      const validFinding = (item: unknown): item is AuditFinding =>
        Boolean(
          item &&
            typeof item === 'object' &&
            typeof (item as AuditFinding).id === 'string' &&
            typeof (item as AuditFinding).file === 'string' &&
            typeof (item as AuditFinding).severity === 'string' &&
            typeof (item as AuditFinding).category === 'string',
        );
      if (rawList && rawList.every(validFinding)) {
        baseline = createBaseline(rawList);
      } else {
        throw new CliUsageError(
          `Invalid baseline file "${baselinePath}": ${parsedBaseline.error ?? 'expected PipeGuardBaseline or JSON findings array'}`,
        );
      }
    }
  }

  const costOptions: CostSimulationOptions = {};
  if (runsPerMonth !== undefined) costOptions.runsPerMonth = runsPerMonth;
  if (avgDurationSec !== undefined) costOptions.avgDurationSec = avgDurationSec;

  const effectivePolicy: PipeGuardPolicy | undefined =
    policy ??
    (maxMonthlyCost !== undefined
      ? {
          version: 1,
          suppressions: [],
          severityOverrides: {},
          maxMonthlyCiCostUsd: maxMonthlyCost,
          failOn,
        }
      : undefined);

  const shouldAutofix = autofixFlag || patchOutPath !== undefined;

  // Directory or ZIP batch audit
  if (isDirTarget || isZipTarget) {
    let batchResult: BatchAuditResult;
    try {
      if (isZipTarget) {
        const bytes = new Uint8Array(readFileSync(targetPath!));
        batchResult = await auditZipArchive(bytes, {
          costOptions,
          computeAutofix: shouldAutofix,
          policy: effectivePolicy,
          policyOptions: {
            failOnOverride: failOn,
            maxMonthlyCiCostUsdOverride: maxMonthlyCost,
          },
        });
      } else {
        const files = collectDirectoryConfigs(targetPath!);
        batchResult = auditBatchFiles(files, {
          costOptions,
          computeAutofix: shouldAutofix,
          policy: effectivePolicy,
          policyOptions: {
            failOnOverride: failOn,
            maxMonthlyCiCostUsdOverride: maxMonthlyCost,
          },
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CliUsageError(`Batch audit failed: ${msg}`);
    }

    const activeFindings = batchResult.policyEvaluation
      ? batchResult.policyEvaluation.activeFindings
      : batchResult.findings;
    const effectiveFindings = baseline
      ? diffAgainstBaseline(activeFindings, baseline).newFindings
      : activeFindings;
    const effectivePosture = computePostureScore(effectiveFindings);

    if (baselineOutPath) {
      writeFileChecked(
        baselineOutPath,
        serializeBaseline(createBaseline(activeFindings)),
        '--baseline-out',
      );
    }

    if (patchOutPath) {
      const patch = createCombinedPatch(
        batchResult.files
          .filter((f) => f.autofix && f.autofix.changed)
          .map((f) => ({
            file: f.file,
            original: f.originalContent,
            fixed: f.autofix!.fixed,
          })),
      );
      writeFileChecked(patchOutPath, patch, '--patch-out');
    }

    if (outPath && outPath.toLowerCase().endsWith('.zip')) {
      const zipBytes = createFixedBundleZip(batchResult);
      writeFileChecked(outPath, zipBytes, '--out');
    }

    const budgetGate = batchResult.policyEvaluation?.budgetGate;
    const budgetFailed = budgetGate !== undefined && !budgetGate.passed;
    const budgetLine = budgetGate
      ? `Monthly CI Budget: $${budgetGate.actualUsd.toFixed(2)} / $${budgetGate.limitUsd.toFixed(2)} (${budgetGate.passed ? 'PASS' : 'FAIL'})`
      : undefined;

    const reportText = await formatBatchOutput(
      outFormat,
      targetPath!,
      effectiveFindings,
      effectivePosture,
      batchResult,
      budgetLine,
    );
    if (reportOutPath) {
      writeFileChecked(reportOutPath, reportText, '--report-out');
    } else {
      process.stdout.write(reportText);
    }

    if (budgetFailed || exceedsFailThreshold(effectiveFindings, failOn)) {
      return 1;
    }
    return 0;
  }

  // Single file or stdin audit
  const rawContent = useStdin
    ? await readStdinText()
    : readFileSync(targetPath!, 'utf8');
  const fileLabel = useStdin ? 'stdin' : path.basename(targetPath!);

  const auditResult: AuditResult = auditConfig(rawContent, {
    fileName: fileLabel,
    type: artifactType,
    costOptions,
  });

  if (auditResult.parseErrors.length > 0) {
    const errText = auditResult.parseErrors
      .map((e) => `${fileLabel}:${e.line}:${e.column}: ${e.message}`)
      .join('; ');
    throw new CliUsageError(`Parse error: ${errText}`);
  }

  const policyEval = effectivePolicy
    ? applyPolicy(auditResult, effectivePolicy, {
        failOnOverride: failOn,
        maxMonthlyCiCostUsdOverride: maxMonthlyCost,
      })
    : undefined;

  const activeFindings = policyEval ? policyEval.activeFindings : auditResult.findings;
  const baselineDiff = baseline ? diffAgainstBaseline(activeFindings, baseline) : undefined;
  const effectiveFindings = baselineDiff ? baselineDiff.newFindings : activeFindings;
  const effectivePosture = computePostureScore(effectiveFindings);

  if (baselineOutPath) {
    writeFileChecked(
      baselineOutPath,
      serializeBaseline(createBaseline(activeFindings)),
      '--baseline-out',
    );
  }

  let fixedContent: string | undefined;
  let patchDiff = '';
  if (shouldAutofix) {
    const fixRes = autofixConfig(rawContent, {
      fileName: fileLabel,
      type: artifactType,
    });
    fixedContent = fixRes.fixed;
    patchDiff = fixRes.diff;
    if (outPath) {
      writeFileChecked(outPath, fixRes.fixed, '--out');
    }
    if (patchOutPath) {
      writeFileChecked(patchOutPath, fixRes.diff, '--patch-out');
    }
  }

  const budgetGate = policyEval?.budgetGate;
  const budgetFailed = budgetGate !== undefined && !budgetGate.passed;
  const budgetLine = budgetGate
    ? `Monthly CI Budget: $${budgetGate.actualUsd.toFixed(2)} / $${budgetGate.limitUsd.toFixed(2)} (${budgetGate.passed ? 'PASS' : 'FAIL'})`
    : undefined;

  const effectiveAuditForReport: AuditResult = {
    ...auditResult,
    findings: effectiveFindings,
    posture: effectivePosture,
  };

  let reportText: string;
  switch (outFormat) {
    case 'json':
      reportText = `${JSON.stringify(
        {
          tool: 'pipeguard',
          file: auditResult.file,
          artifactType: auditResult.artifactType,
          posture: effectivePosture,
          costSimulation: auditResult.costSimulation,
          budgetGate,
          baselineDiff: baselineDiff
            ? {
                newCount: baselineDiff.newFindings.length,
                unchangedCount: baselineDiff.unchangedFindings.length,
                resolvedCount: baselineDiff.resolvedCount,
              }
            : undefined,
          autofixApplied: shouldAutofix,
          findings: effectiveFindings,
        },
        null,
        2,
      )}\n`;
      break;
    case 'markdown':
      reportText = formatMarkdownReport(
        auditResult.file,
        effectiveFindings,
        effectivePosture,
        auditResult.costSimulation?.summary,
        budgetLine,
      );
      break;
    case 'sarif':
      reportText = `${exportSarif(effectiveFindings)}\n`;
      break;
    case 'junit':
      reportText = `${exportJunitXml(effectiveFindings)}\n`;
      break;
    case 'html':
      reportText = `${await exportExecutiveReportHtml(effectiveAuditForReport, {
        originalContent: rawContent,
        fixedContent,
      })}\n`;
      break;
    case 'text':
    default:
      if (autofixFlag && !outPath && !patchOutPath && !reportOutPath && fixedContent !== undefined) {
        reportText = fixedContent;
      } else {
        reportText = formatTextReport(
          auditResult.file,
          effectiveFindings,
          effectivePosture,
          auditResult.costSimulation?.summary,
          budgetLine,
        );
        if (patchDiff && !patchOutPath && !outPath) {
          reportText += `\n${patchDiff}`;
        }
      }
      break;
  }

  if (reportOutPath) {
    writeFileChecked(reportOutPath, reportText, '--report-out');
  } else {
    process.stdout.write(reportText);
  }

  if (budgetFailed || exceedsFailThreshold(effectiveFindings, failOn)) {
    return 1;
  }
  return 0;
}

function escapeMdCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

function formatMarkdownReport(
  label: string,
  findings: readonly AuditFinding[],
  posture: ReturnType<typeof computePostureScore>,
  costSummary?: { currentUsd: number; optimizedUsd: number; savingsUsd: number },
  budgetLine?: string,
): string {
  const lines: string[] = [
    `## PipeGuard Audit Summary — \`${escapeMdCell(label)}\``,
    '',
    `| Metric | Value |`,
    `|---|---|`,
    `| **Posture Score** | **${posture.score}/100 (Grade ${posture.grade})** |`,
    `| **Findings** | ${findings.length} |`,
  ];
  if (costSummary) {
    lines.push(
      `| **Est. 2026 Monthly CI Spend** | \`$${costSummary.currentUsd.toFixed(2)}/mo\` (Optimized: \`$${costSummary.optimizedUsd.toFixed(2)}/mo\`, Savings: **\`$${costSummary.savingsUsd.toFixed(2)}/mo\`**) |`,
    );
  }
  if (budgetLine) {
    lines.push(`| **CI Budget Gate** | ${escapeMdCell(budgetLine)} |`);
  }
  lines.push('');

  if (findings.length === 0) {
    lines.push('No security, reliability, or CI cost findings detected.');
  } else {
    lines.push('| Severity | Rule | Location | Title | Remediation |');
    lines.push('|---|---|---|---|---|');
    for (const f of findings.slice(0, 50)) {
      lines.push(
        `| **${f.severity.toUpperCase()}** | \`${escapeMdCell(f.id)}\` | \`${escapeMdCell(`${f.file}:${f.line}:${f.column}`)}\` | ${escapeMdCell(f.title)} | ${escapeMdCell(f.remediation)} |`,
      );
    }
    if (findings.length > 50) {
      lines.push('');
      lines.push(`_Showing first 50 of ${findings.length} findings._`);
    }
  }

  lines.push('');
  lines.push(
    `_Audited 100% locally with zero uploads by [PipeGuard v${SUITE_VERSION}](https://github.com/nguyenthanhthe/survival-venture-01) (ZeroEgress DevSec Suite)._`,
  );
  lines.push('');
  return lines.join('\n');
}

async function formatBatchOutput(
  format: (typeof OUTPUT_FORMATS)[number],
  label: string,
  effectiveFindings: readonly AuditFinding[],
  effectivePosture: ReturnType<typeof computePostureScore>,
  batchResult: ReturnType<typeof auditBatchFiles>,
  budgetLine?: string,
): Promise<string> {
  switch (format) {
    case 'json':
      return `${JSON.stringify(
        {
          tool: 'pipeguard',
          batch: true,
          target: label,
          filesScanned: batchResult.files.length,
          posture: effectivePosture,
          monthlyCostSummary: batchResult.monthlyCostSummary,
          budgetGate: batchResult.policyEvaluation?.budgetGate,
          findings: effectiveFindings,
        },
        null,
        2,
      )}\n`;
    case 'markdown':
      return formatMarkdownReport(
        label,
        effectiveFindings,
        effectivePosture,
        batchResult.monthlyCostSummary,
        budgetLine,
      );
    case 'sarif':
      return `${exportSarif(effectiveFindings)}\n`;
    case 'junit':
      return `${exportJunitXml(effectiveFindings)}\n`;
    case 'html':
      return `${await exportExecutiveReportHtml({
        ...batchResult,
        findings: [...effectiveFindings],
        posture: effectivePosture,
      })}\n`;
    case 'text':
    default:
      return formatTextReport(
        label,
        effectiveFindings,
        effectivePosture,
        batchResult.monthlyCostSummary,
        budgetLine,
      );
  }
}

export async function runPipeguardCli(argv: readonly string[]): Promise<number> {
  const first = argv[0];
  if (!first || first === '--help' || first === '-h') {
    printPipeguardHelp();
    return 0;
  }
  if (first === '--version' || first === '-v') {
    process.stdout.write(`${SUITE_VERSION}\n`);
    return 0;
  }

  const normalizedArgv = first === 'pipeguard' ? argv.slice(1) : argv;
  const sub = normalizedArgv[0];
  if (!sub || sub === '--help' || sub === '-h') {
    printPipeguardHelp();
    return 0;
  }
  if (sub === '--version' || sub === '-v') {
    process.stdout.write(`${SUITE_VERSION}\n`);
    return 0;
  }

  if (sub === 'audit') {
    return runAudit(normalizedArgv.slice(1));
  }

  throw new CliUsageError(`Unknown pipeguard subcommand: "${sub}". Expected "audit".`);
}
