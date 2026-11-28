import type { AuditFinding, Severity } from '@suite/reporters';
import { toConcreteBytes, utf8ToBytes } from '../crypto/bytes.js';
import { sha256Hex } from '../crypto/sha256.js';
import { resolveCompiledPolicy } from '../scanCore.js';
import { scanAndRedact } from '../scan.js';
import { cloneVault, createVault } from '../vault/vault.js';
import type {
  BatchFileInput,
  BatchFileResult,
  BatchProcessOptions,
  BatchResult,
  RedactionFinding,
  ReversibleVault,
  ZipWriteEntry,
} from '../types.js';
import { isBinaryContent } from './binaryDetect.js';
import { readZipArchive, writeZipArchive } from './zipCodec.js';
import { validateZipEntryPath, ZipError } from './zipSecurity.js';

const TEXT_DECODER_FATAL = new TextDecoder('utf-8', { fatal: true });
const OUTPUT_ZIP_NAME = 'sanitized-bundle.zip';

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
 * Exports a BatchResult (or individual BatchFileResult[]) into a clean `sanitized-bundle.zip`.
 */
export async function exportSanitizedZip(
  batchOrFiles: BatchResult | readonly BatchFileResult[],
  options?: { preserveBinaryFiles?: boolean; compression?: 'deflate' | 'store' },
): Promise<Uint8Array<ArrayBuffer>> {
  const files = Array.isArray(batchOrFiles) ? batchOrFiles : (batchOrFiles as BatchResult).files;
  const preserveBinary = options?.preserveBinaryFiles !== false;
  const entries: ZipWriteEntry[] = [];

  for (let i = 0; i < files.length; i += 1) {
    const f = files[i];
    if (!f) continue;
    if (f.status === 'skipped-binary') {
      if (preserveBinary && f.rawBytes) {
        entries.push({ path: f.path, data: f.rawBytes });
      }
      continue;
    }
    if (f.sanitizedText !== undefined) {
      entries.push({ path: f.path, data: f.sanitizedText });
    } else if (f.rawBytes) {
      entries.push({ path: f.path, data: f.rawBytes });
    }
  }

  return writeZipArchive(
    entries,
    options?.compression !== undefined ? { compression: options.compression } : undefined,
  );
}

/**
 * Processes a batch of files 100% locally with monotonic `onProgress` reporting,
 * safe binary file skipping, shared vault continuity, genuine SHA-256 digests,
 * residual-risk verification per file, and optional `sanitized-bundle.zip` output.
 */
export async function processBatch(
  files: readonly BatchFileInput[],
  options?: BatchProcessOptions,
): Promise<BatchResult> {
  const totalFiles = files.length;
  const createOutputZip = options?.createOutputZip !== false;
  const preserveBinary = options?.preserveBinaryFiles !== false;
  const onProgress = options?.onProgress;

  // Pre-validate policy once (throws early on invalid/ReDoS policy)
  const compiledPolicy = resolveCompiledPolicy(options?.policy);

  // Validate paths & reject duplicates up front
  const seenPaths = new Set<string>();
  const normalizedInputs: Array<{ path: string; content: string | Uint8Array }> = [];
  for (let i = 0; i < files.length; i += 1) {
    const f = files[i];
    if (!f) continue;
    const safePath = validateZipEntryPath(f.path, false);
    const dedupKey = safePath.normalize('NFC').toLowerCase();
    if (seenPaths.has(dedupKey)) {
      throw new ZipError('DUPLICATE_PATH', `Duplicate batch file path "${safePath}".`, safePath);
    }
    seenPaths.add(dedupKey);
    normalizedInputs.push({ path: safePath, content: f.content });
  }

  let runningVault: ReversibleVault = options?.vault ? cloneVault(options.vault) : createVault();
  const fileResults: BatchFileResult[] = [];
  const allFindings: RedactionFinding[] = [];
  const allAuditFindings: AuditFinding[] = [];
  const bySeverity = emptySeverityCounts();

  let scannedFiles = 0;
  let skippedBinaryFiles = 0;
  let skippedAllowlistedFiles = 0;
  let allResidualRiskPassed = true;

  const emitProgress = (
    phase: 'reading-zip' | 'scanning' | 'packaging-zip' | 'done',
    completedFiles: number,
    percent: number,
    currentFile?: string,
  ) => {
    if (!onProgress) return;
    onProgress({
      phase,
      completedFiles,
      totalFiles,
      ...(currentFile !== undefined ? { currentFile } : {}),
      percent: Math.max(0, Math.min(100, Math.round(percent))),
    });
  };

  if (totalFiles === 0) {
    emitProgress('scanning', 0, 0);
  }

  for (let i = 0; i < normalizedInputs.length; i += 1) {
    const item = normalizedInputs[i];
    if (!item) continue;

    const scanPctStart = createOutputZip
      ? Math.floor((i / Math.max(1, totalFiles)) * 85)
      : Math.floor((i / Math.max(1, totalFiles)) * 95);
    emitProgress('scanning', i, scanPctStart, item.path);

    let textContent: string | null = null;
    let rawBytes: Uint8Array<ArrayBuffer>;

    if (typeof item.content === 'string') {
      textContent = item.content;
      rawBytes = utf8ToBytes(item.content);
    } else {
      rawBytes = toConcreteBytes(item.content);
      if (!isBinaryContent(rawBytes, item.path)) {
        try {
          textContent = TEXT_DECODER_FATAL.decode(rawBytes);
        } catch {
          textContent = null;
        }
      }
    }

    if (textContent === null) {
      skippedBinaryFiles += 1;
      const digest = sha256Hex(rawBytes);
      fileResults.push({
        path: item.path,
        status: 'skipped-binary',
        findingCount: 0,
        enabledFindingCount: 0,
        residualRiskPassed: true,
        inputSha256: digest,
        outputSha256: digest,
        rawBytes,
        findings: [],
        auditFindings: [],
        parseWarnings: [],
      });
      continue;
    }

    const res = scanAndRedact(textContent, {
      fileName: item.path,
      format: options?.format ?? 'auto',
      mode: options?.mode ?? 'mask',
      vault: runningVault,
      ...(compiledPolicy !== undefined ? { policy: compiledPolicy } : {}),
      ...(options?.harOptions !== undefined ? { harOptions: options.harOptions } : {}),
      ...(options?.disabledFindingIds !== undefined ? { disabledFindingIds: options.disabledFindingIds } : {}),
      ...(options?.disabledCategories !== undefined ? { disabledCategories: options.disabledCategories } : {}),
      ...(options?.disabledTypes !== undefined ? { disabledTypes: options.disabledTypes } : {}),
      ...(options?.entropyEnabled !== undefined ? { entropyEnabled: options.entropyEnabled } : {}),
      ...(options?.entropyThreshold !== undefined ? { entropyThreshold: options.entropyThreshold } : {}),
      ...(options?.entropyMinLength !== undefined ? { entropyMinLength: options.entropyMinLength } : {}),
      includeDiff: options?.includeDiff ?? false,
      verifyResidual: options?.verifyResidual !== false,
    });

    runningVault = res.vault;

    if (res.allowlistedFile) {
      skippedAllowlistedFiles += 1;
    } else {
      scannedFiles += 1;
    }

    if (!res.residualRisk.passed) {
      allResidualRiskPassed = false;
    }

    for (let j = 0; j < res.findings.length; j += 1) {
      const f = res.findings[j];
      if (!f) continue;
      allFindings.push(f);
      if (f.enabled) {
        bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
      }
    }
    for (let j = 0; j < res.auditFindings.length; j += 1) {
      const af = res.auditFindings[j];
      if (af) allAuditFindings.push(af);
    }

    const status: BatchFileResult['status'] = res.allowlistedFile
      ? 'skipped-allowlisted'
      : res.summary.enabledFindings > 0
        ? 'redacted'
        : 'clean';

    fileResults.push({
      path: item.path,
      status,
      format: res.format,
      findingCount: res.summary.totalFindings,
      enabledFindingCount: res.summary.enabledFindings,
      residualRiskPassed: res.residualRisk.passed,
      inputSha256: res.summary.inputSha256,
      outputSha256: res.summary.outputSha256,
      sanitizedText: res.sanitized,
      findings: res.findings,
      auditFindings: res.auditFindings,
      parseWarnings: res.parseWarnings,
    });
  }

  let outputZip: Uint8Array<ArrayBuffer> | undefined;
  if (createOutputZip) {
    emitProgress('packaging-zip', totalFiles, 90);
    outputZip = await exportSanitizedZip(fileResults, { preserveBinaryFiles: preserveBinary });
  }

  emitProgress('done', totalFiles, 100);

  return {
    files: fileResults,
    allFindings,
    allAuditFindings,
    totalFiles,
    scannedFiles,
    skippedBinaryFiles,
    skippedAllowlistedFiles,
    totalFindings: allFindings.length,
    bySeverity,
    allResidualRiskPassed,
    vault: runningVault,
    ...(outputZip !== undefined ? { outputZip } : {}),
    outputZipFileName: OUTPUT_ZIP_NAME,
  };
}

/**
 * Extracts, validates (Zip-Slip / Zip-Bomb / CRC-32), scans, redacts, and re-packages a `.zip`
 * archive 100% locally in memory.
 */
export async function processZipArchive(
  zipBytes: Uint8Array,
  options?: BatchProcessOptions,
): Promise<BatchResult> {
  if (options?.onProgress) {
    options.onProgress({
      phase: 'reading-zip',
      completedFiles: 0,
      totalFiles: 0,
      percent: 0,
    });
  }

  const entries = await readZipArchive(zipBytes, options?.zipLimits);
  const batchInputs: BatchFileInput[] = entries.map((e) => ({
    path: e.path,
    content: e.data,
  }));

  return processBatch(batchInputs, options);
}

export const processBatchFiles = processBatch;
