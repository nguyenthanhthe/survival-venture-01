import { existsSync, readdirSync, readFileSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import {
  buildComplianceReceipt,
  buildSanitizedCurlFromHar,
  decryptVault,
  exportJunitXml,
  exportSarif,
  isEncryptedVaultEnvelope,
  parsePolicy,
  parseVault,
  processBatchFiles,
  processZipArchive,
  REDACTRAIL_VERSION,
  rehydrateText,
  scanAndRedact,
  serializeVault,
  shouldFailThreshold,
  type BatchFileInput,
  type CompiledPolicy,
  type FailOnThreshold,
  type FormatOption,
  type RedactionMode,
  type ReversibleVault,
} from '@suite/redactrail-core';
import type { AuditFinding } from '@suite/reporters';
import {
  CliUsageError,
  getBooleanFlag,
  getStringFlag,
  parseArgv,
  validateEnumFlag,
} from './args.js';
import { resolveCliLicense } from './license.js';

const SCAN_SCHEMA = {
  booleanFlags: new Set(['stdin', 'batch', 'errors-only', 'help', 'version']),
  valueFlags: new Set([
    'format',
    'input-format',
    'mode',
    'out',
    'report-out',
    'vault-out',
    'policy',
    'fail-on',
    'license-key',
  ]),
} as const;

const REHYDRATE_SCHEMA = {
  booleanFlags: new Set(['help', 'version']),
  valueFlags: new Set(['input', 'vault', 'passphrase', 'out', 'license-key']),
} as const;

const OUTPUT_FORMATS = ['text', 'json', 'markdown', 'sarif', 'junit', 'html', 'curl'] as const;
const REDACTION_MODES = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;
const FAIL_ON_VALUES = ['critical', 'high', 'medium', 'low', 'none'] as const;
const INPUT_FORMAT_VALUES = [
  'auto',
  'har',
  'json',
  'jsonl',
  'csv',
  'tsv',
  'env',
  'sql',
  'log',
  'text',
] as const;

const IGNORED_DIRS = new Set(['.git', 'node_modules', '.agents']);

export function printRedactrailHelp(): void {
  process.stdout.write(
    [
      `RedacTrail CLI v${REDACTRAIL_VERSION} — Zero-egress PII, secret, HAR & AI-prompt sanitizer`,
      '',
      'Usage:',
      '  redactrail scan <path> [options]',
      '  redactrail scan --stdin [options]',
      '  redactrail rehydrate --input <file> --vault <file> [--passphrase <pass>] [--out <file>]',
      '',
      'Scan Options:',
      '  --stdin                                              Read input from standard input',
      '  --format text|json|markdown|sarif|junit|html|curl    Report output format (default: text)',
      '  --input-format auto|har|json|jsonl|csv|tsv|env|sql|log|text',
      '  --mode mask|tokenize|partial|pseudonym               Redaction mode (default: mask)',
      '  --errors-only                                        Filter HAR 1.2 entries to 4xx/5xx errors',
      '  --out <file|dir|zip>                                 Write sanitized output',
      '  --report-out <file>                                  Write formatted report to file',
      '  --vault-out <file>                                   Write reversible vault JSON',
      '  --batch                                              (Pro) Scan directory or .zip archive',
      '  --policy <file>                                      (Pro) Load .redactrail.yml/.json policy',
      '  --fail-on critical|high|medium|low|none              Exit code 1 threshold (default: high)',
      '  --license-key <key>                                  Offline license key (or ZEROEGRESS_LICENSE_KEY)',
      '',
      'Exit Codes:',
      '  0  No findings above --fail-on threshold',
      '  1  Findings detected above --fail-on threshold',
      '  2  Usage, file, parse, policy, decryption, or license error',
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
      throw new CliUsageError(`Parent directory does not exist for ${label}: "${parent}".`);
    }
    writeFileSync(filePath, data);
  } catch (err) {
    if (err instanceof CliUsageError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliUsageError(`Failed to write ${label} "${filePath}": ${msg}`);
  }
}

function collectDirectoryFiles(rootDir: string): BatchFileInput[] {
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
        out.push({ path: rel, content: readFileSync(full) });
      }
    }
  };
  walk(rootDir);
  return out;
}

function formatTextReport(
  label: string,
  findings: readonly AuditFinding[],
  summaryLine: string,
): string {
  const lines: string[] = [
    `RedacTrail scan: ${label}`,
    summaryLine,
  ];
  if (findings.length === 0) {
    lines.push('No findings detected.');
  } else {
    for (const f of findings) {
      lines.push(
        `  [${f.severity.toUpperCase()}] ${f.id} (${f.file}:${f.line}:${f.column}) ${f.title} — ${f.maskedExcerpt ?? '[REDACTED]'}`,
      );
    }
  }
  return `${lines.join('\n')}\n`;
}

async function runScan(argv: readonly string[]): Promise<number> {
  const parsed = parseArgv(argv, SCAN_SCHEMA);
  if (getBooleanFlag(parsed.flags, 'help')) {
    printRedactrailHelp();
    return 0;
  }
  if (getBooleanFlag(parsed.flags, 'version')) {
    process.stdout.write(`${REDACTRAIL_VERSION}\n`);
    return 0;
  }

  const useStdin = getBooleanFlag(parsed.flags, 'stdin');
  const isBatchFlag = getBooleanFlag(parsed.flags, 'batch');
  const errorsOnly = getBooleanFlag(parsed.flags, 'errors-only');
  const outFormat = validateEnumFlag(
    getStringFlag(parsed.flags, 'format'),
    OUTPUT_FORMATS,
    'text',
    'format',
  );
  const inputFormat = validateEnumFlag(
    getStringFlag(parsed.flags, 'input-format'),
    INPUT_FORMAT_VALUES,
    'auto',
    'input-format',
  ) as FormatOption;
  const mode = validateEnumFlag(
    getStringFlag(parsed.flags, 'mode'),
    REDACTION_MODES,
    'mask',
    'mode',
  ) as RedactionMode;
  const failOn = validateEnumFlag(
    getStringFlag(parsed.flags, 'fail-on'),
    FAIL_ON_VALUES,
    'high',
    'fail-on',
  ) as FailOnThreshold;

  const outPath = getStringFlag(parsed.flags, 'out');
  const reportOutPath = getStringFlag(parsed.flags, 'report-out');
  const vaultOutPath = getStringFlag(parsed.flags, 'vault-out');
  const policyPath = getStringFlag(parsed.flags, 'policy');
  const licenseKeyFlag = getStringFlag(parsed.flags, 'license-key');

  const targetPath = parsed.positionals[0];
  if (parsed.positionals.length > 1) {
    throw new CliUsageError(`Unexpected extra argument: "${parsed.positionals[1]}".`);
  }
  if (!useStdin && !targetPath) {
    throw new CliUsageError('Missing scan target path (or pass --stdin).');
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

  const batchMode = isBatchFlag || isDirTarget || isZipTarget;
  const needsPro = batchMode || policyPath !== undefined;
  const proReason = batchMode ? '--batch / archive scanning' : '--policy';
  await resolveCliLicense(licenseKeyFlag, 'redactrail', needsPro, proReason);

  let compiledPolicy: CompiledPolicy | undefined;
  if (policyPath !== undefined) {
    if (!existsSync(policyPath)) {
      throw new CliUsageError(`Policy file not found: "${policyPath}".`);
    }
    const rawPolicy = readFileSync(policyPath, 'utf8');
    const policyResult = parsePolicy(rawPolicy);
    if (!policyResult.ok || !policyResult.compiled) {
      const msg = policyResult.errors.map((e) => `${e.path || 'policy'}: ${e.message}`).join('; ');
      throw new CliUsageError(`Invalid RedacTrail policy: ${msg || 'parse error'}`);
    }
    compiledPolicy = policyResult.compiled;
  }

  if (batchMode) {
    if (outFormat === 'curl') {
      throw new CliUsageError('--format curl is only supported for single-file or --stdin HAR 1.2 scans.');
    }
    if (useStdin || !targetPath) {
      throw new CliUsageError('--batch requires a directory or .zip file path.');
    }

    let batchResult;
    try {
      if (isZipTarget) {
        const zipBytes = readFileSync(targetPath);
        batchResult = await processZipArchive(new Uint8Array(zipBytes), {
          mode,
          policy: compiledPolicy,
          createOutputZip: Boolean(outPath),
        });
      } else if (isDirTarget) {
        const files = collectDirectoryFiles(targetPath);
        batchResult = await processBatchFiles(files, {
          mode,
          policy: compiledPolicy,
          createOutputZip: Boolean(outPath && outPath.toLowerCase().endsWith('.zip')),
        });
      } else {
        const rel = path.basename(targetPath);
        batchResult = await processBatchFiles(
          [{ path: rel, content: readFileSync(targetPath) }],
          {
            mode,
            policy: compiledPolicy,
            createOutputZip: Boolean(outPath && outPath.toLowerCase().endsWith('.zip')),
          },
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CliUsageError(`Batch scan failed: ${msg}`);
    }

    if (outPath) {
      if (outPath.toLowerCase().endsWith('.zip') || isZipTarget) {
        if (!batchResult.outputZip) {
          throw new CliUsageError('Sanitized ZIP output could not be generated.');
        }
        writeFileChecked(outPath, batchResult.outputZip, '--out');
      } else {
        try {
          mkdirSync(outPath, { recursive: true });
          for (const fileRes of batchResult.files) {
            const dest = path.resolve(outPath, fileRes.path);
            const rootResolved = path.resolve(outPath);
            if (!dest.startsWith(`${rootResolved}${path.sep}`) && dest !== rootResolved) {
              throw new CliUsageError(`Unsafe output path skipped: ${fileRes.path}`);
            }
            mkdirSync(path.dirname(dest), { recursive: true });
            if (fileRes.sanitizedText !== undefined) {
              writeFileSync(dest, fileRes.sanitizedText, 'utf8');
            } else if (fileRes.rawBytes !== undefined) {
              writeFileSync(dest, fileRes.rawBytes);
            }
          }
        } catch (err) {
          if (err instanceof CliUsageError) throw err;
          const msg = err instanceof Error ? err.message : String(err);
          throw new CliUsageError(`Failed writing batch output directory "${outPath}": ${msg}`);
        }
      }
    }

    if (vaultOutPath) {
      writeFileChecked(vaultOutPath, serializeVault(batchResult.vault), '--vault-out');
    }

    const reportText = renderReport(
      outFormat,
      targetPath,
      batchResult.allAuditFindings,
      batchResult.files.map((f) => ({
        name: f.path,
        inputSha256: f.inputSha256,
        outputSha256: f.outputSha256,
        findings: f.findings,
        auditFindings: f.auditFindings,
      })),
      {
        tool: 'redactrail',
        mode,
        batch: true,
        totalFiles: batchResult.totalFiles,
        scannedFiles: batchResult.scannedFiles,
        totalFindings: batchResult.totalFindings,
        bySeverity: batchResult.bySeverity,
        findings: batchResult.allAuditFindings,
      },
      `Files scanned: ${batchResult.scannedFiles}/${batchResult.totalFiles} | Findings: ${batchResult.totalFindings}`,
    );

    if (reportOutPath) {
      writeFileChecked(reportOutPath, reportText, '--report-out');
    } else {
      process.stdout.write(reportText);
    }

    return shouldFailThreshold(batchResult.allAuditFindings, failOn) ? 1 : 0;
  }

  // Single-file or stdin mode
  const inputText = useStdin
    ? await readStdinText()
    : readFileSync(targetPath!, 'utf8');
  const fileLabel = useStdin ? 'stdin' : path.basename(targetPath!);

  let scanResult;
  try {
    scanResult = scanAndRedact(inputText, {
      fileName: fileLabel,
      format: inputFormat,
      mode,
      policy: compiledPolicy,
      harOptions: { errorsOnly },
      includeDiff: true,
      verifyResidual: true,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliUsageError(`Scan failed: ${msg}`);
  }

  if (outPath) {
    writeFileChecked(outPath, scanResult.sanitized, '--out');
  }
  if (vaultOutPath) {
    writeFileChecked(vaultOutPath, serializeVault(scanResult.vault), '--vault-out');
  }

  let reportText: string;
  if (outFormat === 'curl') {
    if (scanResult.detectedFormat !== 'har') {
      throw new CliUsageError(
        `--format curl requires HAR 1.2 input (detected format: "${scanResult.detectedFormat}").`,
      );
    }
    const curlBody = buildSanitizedCurlFromHar(scanResult.sanitized, {
      errorsOnly,
      maxEntries: 50,
    });
    reportText = curlBody.length > 0 ? `${curlBody}\n` : '# No matching HAR requests.\n';
  } else {
    reportText = renderReport(
      outFormat,
      fileLabel,
      scanResult.auditFindings,
      [
        {
          name: fileLabel,
          inputSha256: scanResult.summary.inputSha256,
          outputSha256: scanResult.summary.outputSha256,
          findings: scanResult.findings,
          auditFindings: scanResult.auditFindings,
        },
      ],
      {
        tool: 'redactrail',
        file: fileLabel,
        format: scanResult.format,
        mode: scanResult.mode,
        summary: scanResult.summary,
        residualRisk: {
          passed: scanResult.residualRisk.passed,
          enabledResidualCount: scanResult.residualRisk.enabledResidualCount,
        },
        findings: scanResult.auditFindings,
      },
      `Format: ${scanResult.format} | Mode: ${scanResult.mode} | Findings: ${scanResult.auditFindings.length} | Residual: ${scanResult.residualRisk.enabledResidualCount}`,
    );
  }

  if (reportOutPath) {
    writeFileChecked(reportOutPath, reportText, '--report-out');
  } else {
    process.stdout.write(reportText);
  }

  return shouldFailThreshold(scanResult.auditFindings, failOn) ? 1 : 0;
}

function escapeMdCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

function formatMarkdownReport(
  label: string,
  auditFindings: readonly AuditFinding[],
  textSummary: string,
): string {
  const lines: string[] = [
    `## RedacTrail Secret & PII Scan — \`${escapeMdCell(label)}\``,
    '',
    `**Summary:** ${escapeMdCell(textSummary)}`,
    '',
  ];
  if (auditFindings.length === 0) {
    lines.push('No sensitive secrets or PII findings detected.');
  } else {
    lines.push('| Severity | Rule | Location | Title |');
    lines.push('|---|---|---|---|');
    for (const f of auditFindings.slice(0, 50)) {
      lines.push(
        `| **${f.severity.toUpperCase()}** | \`${escapeMdCell(f.id)}\` | \`${escapeMdCell(`${f.file}:${f.line}:${f.column}`)}\` | ${escapeMdCell(f.title)} |`,
      );
    }
    if (auditFindings.length > 50) {
      lines.push('');
      lines.push(`_Showing first 50 of ${auditFindings.length} findings._`);
    }
  }
  lines.push('');
  lines.push(
    `_Scanned 100% locally with zero uploads by [RedacTrail v${REDACTRAIL_VERSION}](https://github.com/nguyenthanhthe/survival-venture-01) (ZeroEgress DevSec Suite)._`,
  );
  lines.push('');
  return lines.join('\n');
}

function renderReport(
  format: (typeof OUTPUT_FORMATS)[number],
  label: string,
  auditFindings: readonly AuditFinding[],
  receiptFiles: Parameters<typeof buildComplianceReceipt>[0],
  jsonPayload: Record<string, unknown>,
  textSummary: string,
): string {
  switch (format) {
    case 'json':
      return `${JSON.stringify(jsonPayload, null, 2)}\n`;
    case 'markdown':
      return formatMarkdownReport(label, auditFindings, textSummary);
    case 'sarif':
      return `${exportSarif(auditFindings)}\n`;
    case 'junit':
      return `${exportJunitXml(auditFindings)}\n`;
    case 'html':
      return `${buildComplianceReceipt(receiptFiles).html}\n`;
    case 'text':
    default:
      return formatTextReport(label, auditFindings, textSummary);
  }
}

async function runRehydrate(argv: readonly string[]): Promise<number> {
  const parsed = parseArgv(argv, REHYDRATE_SCHEMA);
  if (getBooleanFlag(parsed.flags, 'help')) {
    printRedactrailHelp();
    return 0;
  }
  if (getBooleanFlag(parsed.flags, 'version')) {
    process.stdout.write(`${REDACTRAIL_VERSION}\n`);
    return 0;
  }
  if (parsed.positionals.length > 0) {
    throw new CliUsageError(`Unexpected positional argument: "${parsed.positionals[0]}".`);
  }

  const inputPath = getStringFlag(parsed.flags, 'input');
  const vaultPath = getStringFlag(parsed.flags, 'vault');
  const passphrase = getStringFlag(parsed.flags, 'passphrase');
  const outPath = getStringFlag(parsed.flags, 'out');
  const licenseKeyFlag = getStringFlag(parsed.flags, 'license-key');

  if (licenseKeyFlag !== undefined) {
    await resolveCliLicense(licenseKeyFlag, 'redactrail', false, 'rehydrate');
  }

  if (!inputPath) {
    throw new CliUsageError('Missing required flag --input <file>.');
  }
  if (!vaultPath) {
    throw new CliUsageError('Missing required flag --vault <file>.');
  }
  if (!existsSync(inputPath)) {
    throw new CliUsageError(`Input file not found: "${inputPath}".`);
  }
  if (!existsSync(vaultPath)) {
    throw new CliUsageError(`Vault file not found: "${vaultPath}".`);
  }

  const inputText = readFileSync(inputPath, 'utf8');
  const rawVault = readFileSync(vaultPath, 'utf8');

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawVault);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CliUsageError(`Malformed vault JSON: ${msg}`);
  }

  let vault: ReversibleVault;
  if (isEncryptedVaultEnvelope(parsedJson)) {
    if (!passphrase || passphrase.length === 0) {
      throw new CliUsageError('Encrypted vault requires --passphrase <pass>.');
    }
    try {
      vault = await decryptVault(parsedJson, passphrase);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CliUsageError(`Failed to decrypt vault: ${msg}`);
    }
  } else {
    try {
      vault = parseVault(rawVault);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CliUsageError(`Invalid vault structure: ${msg}`);
    }
  }

  const result = rehydrateText(inputText, vault);
  if (outPath) {
    writeFileChecked(outPath, result.text, '--out');
  } else {
    process.stdout.write(result.text);
  }
  return 0;
}

export async function runRedactrailCli(argv: readonly string[]): Promise<number> {
  const first = argv[0];
  if (!first || first === '--help' || first === '-h') {
    printRedactrailHelp();
    return 0;
  }
  if (first === '--version' || first === '-v') {
    process.stdout.write(`${REDACTRAIL_VERSION}\n`);
    return 0;
  }

  const normalizedArgv = first === 'redactrail' ? argv.slice(1) : argv;
  const sub = normalizedArgv[0];
  if (!sub || sub === '--help' || sub === '-h') {
    printRedactrailHelp();
    return 0;
  }
  if (sub === '--version' || sub === '-v') {
    process.stdout.write(`${REDACTRAIL_VERSION}\n`);
    return 0;
  }

  if (sub === 'scan') {
    return runScan(normalizedArgv.slice(1));
  }
  if (sub === 'rehydrate') {
    return runRehydrate(normalizedArgv.slice(1));
  }

  throw new CliUsageError(`Unknown redactrail subcommand: "${sub}". Expected "scan" or "rehydrate".`);
}
