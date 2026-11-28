import { createUnifiedDiff, type AuditFinding, type Severity } from '@suite/reporters';
import { auditConfigWithPreDetected } from './audit.js';
import { autofixConfig } from './autofix/index.js';
import { detectArtifactTypeWithParsedYaml } from './parsers/detect.js';
import type { ParsedYamlStream } from './parsers/yaml-ast.js';
import { applyPolicy } from './policy.js';
import { computeBatchPostureScore } from './posture.js';
import { sortFindingsDeterministically } from './rules/helpers.js';
import type {
  ArtifactType,
  BatchAuditOptions,
  BatchAuditResult,
  BatchFileAuditEntry,
  BatchFileInput,
  DetectionResult,
  OffenderSummary,
  RuleOffenderSummary,
  ZipReadLimits,
  ZipWriteInput,
} from './types.js';
import { ZipError, validateSafeArchivePathString } from './zip/path.js';
import { readZipArchive } from './zip/reader.js';
import { createZipArchive } from './zip/writer.js';

const MAX_BATCH_CACHED_YAML_BYTES = 4 * 1024 * 1024;

const IGNORED_PATH_SEGMENTS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.venv',
  'venv',
  '__pycache__',
  'vendor',
  '.terraform',
  '.idea',
  '.vscode',
  '.agents',
]);

const SKIPPED_EXTENSIONS = new Set([
  '.md',
  '.markdown',
  '.txt',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.json',
  '.lock',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.svg',
  '.ico',
  '.pdf',
  '.zip',
  '.gz',
  '.tar',
  '.wasm',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.mp4',
  '.mp3',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.pyc',
  '.class',
  '.jar',
  '.css',
  '.scss',
  '.html',
  '.patch',
  '.diff',
]);

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const utf8Decoder = new TextDecoder('utf-8', { fatal: false });

function normalizeRepoPathSafe(rawPath: string): string {
  const normalizedSlashes = rawPath.replace(/\\/g, '/').trim();
  const validated = validateSafeArchivePathString(normalizedSlashes, false);
  return validated.path;
}

function shouldIgnorePath(path: string): boolean {
  const normalized = path.replace(/\\/g, '/').trim();
  const segments = normalized.split('/');
  for (const seg of segments) {
    if (IGNORED_PATH_SEGMENTS.has(seg)) return true;
  }

  const baseName = (segments[segments.length - 1] ?? '').toLowerCase();
  if (
    baseName === 'dockerfile' ||
    baseName.startsWith('dockerfile.') ||
    baseName.endsWith('.dockerfile') ||
    baseName === 'containerfile' ||
    baseName.startsWith('containerfile.') ||
    baseName.endsWith('.containerfile')
  ) {
    return false;
  }

  const dotIdx = baseName.lastIndexOf('.');
  if (dotIdx > 0) {
    const ext = baseName.slice(dotIdx);
    if (SKIPPED_EXTENSIONS.has(ext)) return true;
  }
  return false;
}

function looksBinaryBytes(bytes: Uint8Array): boolean {
  const sampleLen = Math.min(bytes.byteLength, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (bytes[i] === 0x00) return true;
  }
  return false;
}

function looksBinaryString(content: string): boolean {
  const sampleLen = Math.min(content.length, 8192);
  for (let i = 0; i < sampleLen; i += 1) {
    if (content.charCodeAt(i) === 0) return true;
  }
  return false;
}

function compareCodepoint(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const BATCH_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const BATCH_WINDOWS_DRIVE_RE = /^[A-Za-z]:/;

/**
 * Normalizes a batch input path into a canonical safe repo-relative POSIX path:
 * 1. Rejects control/NUL chars, absolute leading `/`, Windows drive prefixes, and `..` traversal.
 * 2. Replaces `\` with `/` and collapses repeated slashes BEFORE removing `.` segments so
 *    `.//Dockerfile`, `././//Dockerfile`, and `sub/./Dockerfile` all canonicalize cleanly.
 * 3. Validates the final path via `validateSafeArchivePathString()` so `createCombinedPatch()`
 *    and `createFixedBundleZip()` can NEVER crash on any `BatchAuditResult`.
 */
function normalizeBatchInputPath(rawPath: string): string | null {
  if (BATCH_CONTROL_CHAR_RE.test(rawPath)) {
    return null;
  }

  let p = rawPath.trim().replace(/\\/g, '/');
  if (p.length === 0) return null;

  // Reject absolute paths, leading `/` (including converted leading `\`), and Windows drives
  if (p.startsWith('/') || BATCH_WINDOWS_DRIVE_RE.test(p)) {
    return null;
  }

  // Collapse repeated slashes BEFORE stripping `.` segments
  p = p.replace(/\/+/g, '/');
  if (p.endsWith('/')) {
    return null;
  }

  const rawSegments = p.split('/');
  const kept: string[] = [];
  for (const seg of rawSegments) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..' || BATCH_WINDOWS_DRIVE_RE.test(seg)) {
      return null;
    }
    kept.push(seg);
  }

  if (kept.length === 0) return null;
  const candidate = kept.join('/');

  try {
    const validated = validateSafeArchivePathString(candidate, false);
    return validated.isDirectory ? null : validated.path;
  } catch {
    return null;
  }
}

/**
 * Discovers and audits DevOps config artifacts across a batch of repository files,
 * computing rolled-up posture score, top offender files/rules, rolled-up monthly CI
 * spend (cent-exact), optional auto-fixes, and optional `.pipeguard.yml` evaluation.
 */
export function auditBatchFiles(
  files: readonly BatchFileInput[],
  options?: BatchAuditOptions,
): BatchAuditResult {
  const sortedInputs = [...files].sort((a, b) => compareCodepoint(a.path, b.path));
  const discovered: Array<{
    path: string;
    content: string;
    type: ArtifactType;
    detection: DetectionResult;
    parsedYaml?: ParsedYamlStream;
  }> = [];
  const seenNormalizedPaths = new Set<string>();
  const skippedFiles: string[] = [];
  let cachedYamlBytes = 0;

  for (const item of sortedInputs) {
    const cleanPath = normalizeBatchInputPath(item.path);
    if (cleanPath === null) {
      skippedFiles.push(`${item.path} (unsafe or invalid path)`);
      continue;
    }
    if (shouldIgnorePath(cleanPath) || looksBinaryString(item.content)) {
      skippedFiles.push(cleanPath);
      continue;
    }

    if (seenNormalizedPaths.has(cleanPath)) {
      skippedFiles.push(`${item.path} (duplicate path: ${cleanPath})`);
      continue;
    }

    const { detection, parsedYaml } = detectArtifactTypeWithParsedYaml(item.content, cleanPath);
    if (detection.type === 'unknown') {
      skippedFiles.push(cleanPath);
      continue;
    }

    seenNormalizedPaths.add(cleanPath);
    let retainedYaml: ParsedYamlStream | undefined;
    if (
      parsedYaml !== undefined &&
      cachedYamlBytes + item.content.length <= MAX_BATCH_CACHED_YAML_BYTES
    ) {
      retainedYaml = parsedYaml;
      cachedYamlBytes += item.content.length;
    }

    discovered.push({
      path: cleanPath,
      content: item.content,
      type: detection.type,
      detection,
      ...(retainedYaml !== undefined ? { parsedYaml: retainedYaml } : {}),
    });
  }

  const auditedEntries: BatchFileAuditEntry[] = [];
  const allFindings: AuditFinding[] = [];
  let hasGhaCost = false;
  let totalCurrentCents = 0;
  let totalOptimizedCents = 0;

  const total = discovered.length;
  for (let idx = 0; idx < discovered.length; idx += 1) {
    const item = discovered[idx];
    if (!item) continue;

    const audit = auditConfigWithPreDetected(item.content, item.detection, item.parsedYaml, {
      fileName: item.path,
      ...(options?.costOptions !== undefined ? { costOptions: options.costOptions } : {}),
    });
    item.parsedYaml = undefined;

    const autofix =
      options?.computeAutofix === true
        ? autofixConfig(item.content, { fileName: item.path, type: item.type })
        : undefined;

    auditedEntries.push({
      file: item.path,
      artifactType: item.type,
      originalContent: item.content,
      audit,
      ...(autofix !== undefined ? { autofix } : {}),
    });

    allFindings.push(...audit.findings);

    if (audit.costSimulation) {
      hasGhaCost = true;
      totalCurrentCents += Math.round(audit.costSimulation.monthlyBilledCostUsd * 100);
      totalOptimizedCents += Math.round(audit.costSimulation.optimizedMonthlyCostUsd * 100);
    }

    options?.onProgress?.({
      completed: idx + 1,
      total,
      currentFile: item.path,
    });
  }

  const sortedFindings = sortFindingsDeterministically(allFindings);
  const posture = computeBatchPostureScore(
    auditedEntries.map((e) => e.audit.posture),
    sortedFindings,
  );

  // Top offender files (lowest score first, then most findings, then path)
  const topOffenderFiles: OffenderSummary[] = auditedEntries
    .map((e) => ({
      file: e.file,
      artifactType: e.artifactType,
      score: e.audit.posture.score,
      grade: e.audit.posture.grade,
      findingCount: e.audit.findings.length,
      criticalCount: e.audit.posture.bySeverity.critical,
      highCount: e.audit.posture.bySeverity.high,
    }))
    .filter((o) => o.findingCount > 0)
    .sort((a, b) => {
      if (a.score !== b.score) return a.score - b.score;
      if (b.findingCount !== a.findingCount) return b.findingCount - a.findingCount;
      return compareCodepoint(a.file, b.file);
    });

  // Top offender rules
  const ruleAcc = new Map<
    string,
    { ruleId: string; title: string; severity: Severity; count: number; files: Set<string> }
  >();
  for (const f of sortedFindings) {
    const existing = ruleAcc.get(f.id);
    if (existing) {
      existing.count += 1;
      existing.files.add(f.file);
      if (SEVERITY_RANK[f.severity] < SEVERITY_RANK[existing.severity]) {
        existing.severity = f.severity;
      }
    } else {
      ruleAcc.set(f.id, {
        ruleId: f.id,
        title: f.title,
        severity: f.severity,
        count: 1,
        files: new Set([f.file]),
      });
    }
  }

  const topOffenderRules: RuleOffenderSummary[] = Array.from(ruleAcc.values())
    .map((r) => ({
      ruleId: r.ruleId,
      title: r.title,
      severity: r.severity,
      count: r.count,
      files: Array.from(r.files).sort(compareCodepoint),
    }))
    .sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      const rankDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
      if (rankDiff !== 0) return rankDiff;
      return compareCodepoint(a.ruleId, b.ruleId);
    });

  const monthlyCostSummary = hasGhaCost
    ? {
        currentUsd: Number((totalCurrentCents / 100).toFixed(2)),
        optimizedUsd: Number((totalOptimizedCents / 100).toFixed(2)),
        savingsUsd: Number((Math.max(0, totalCurrentCents - totalOptimizedCents) / 100).toFixed(2)),
      }
    : undefined;

  const batchResult: BatchAuditResult = {
    files: auditedEntries,
    skippedFiles,
    findings: sortedFindings,
    posture,
    topOffenderFiles,
    topOffenderRules,
    ...(monthlyCostSummary !== undefined ? { monthlyCostSummary } : {}),
  };

  if (options?.policy) {
    batchResult.policyEvaluation = applyPolicy(
      batchResult,
      options.policy,
      options.policyOptions,
    );
  }

  return batchResult;
}

/**
 * Reads a `.zip` repository archive using the hardened pure-TS streaming reader
 * (`readZipArchive`) and audits all discovered DevOps config files.
 */
export async function auditZipArchive(
  zipBytes: Uint8Array | ArrayBuffer,
  options?: BatchAuditOptions & { zipLimits?: ZipReadLimits },
): Promise<BatchAuditResult> {
  const entries = await readZipArchive(zipBytes, options?.zipLimits);
  const textInputs: BatchFileInput[] = [];
  const binarySkipped: string[] = [];

  for (const entry of entries) {
    if (shouldIgnorePath(entry.path) || looksBinaryBytes(entry.data)) {
      binarySkipped.push(entry.path);
      continue;
    }
    const content = utf8Decoder.decode(entry.data);
    textInputs.push({ path: entry.path, content });
  }

  const result = auditBatchFiles(textInputs, options);
  result.skippedFiles = [...binarySkipped, ...result.skippedFiles].sort(compareCodepoint);
  return result;
}

export interface FilePatchInput {
  file: string;
  original: string;
  fixed: string;
}

function normalizePatchInputs(
  input: BatchAuditResult | readonly FilePatchInput[],
): FilePatchInput[] {
  const rawList: FilePatchInput[] = Array.isArray(input)
    ? [...input]
    : (input as BatchAuditResult).files.map((entry) => {
        const fix =
          entry.autofix ??
          autofixConfig(entry.originalContent, {
            fileName: entry.file,
            type: entry.artifactType,
          });
        return {
          file: entry.file,
          original: entry.originalContent,
          fixed: fix.fixed,
        };
      });

  const seen = new Set<string>();
  const normalized: FilePatchInput[] = [];

  for (const item of rawList) {
    const cleanPath = normalizeRepoPathSafe(item.file);
    if (seen.has(cleanPath)) {
      throw new ZipError('INVALID_ARCHIVE', `Duplicate file path "${cleanPath}" in patch/bundle export.`);
    }
    seen.add(cleanPath);
    normalized.push({
      file: cleanPath,
      original: item.original,
      fixed: item.fixed,
    });
  }

  normalized.sort((a, b) => compareCodepoint(a.file, b.file));
  return normalized;
}

/**
 * Generates a single `git apply`-compatible multi-file unified `.patch` string
 * using `@suite/reporters` `createUnifiedDiff()`.
 */
export function createCombinedPatch(
  input: BatchAuditResult | readonly FilePatchInput[],
): string {
  const items = normalizePatchInputs(input);
  const diffs: string[] = [];

  for (const item of items) {
    if (item.original === item.fixed) continue;
    const diff = createUnifiedDiff(item.file, item.original, item.fixed);
    if (diff.length > 0) {
      diffs.push(diff);
    }
  }

  return diffs.join('');
}

export interface FixedBundleZipOptions {
  includePatchFile?: boolean;
  patchFileName?: string;
  onlyChanged?: boolean;
  mtime?: Date;
}

/**
 * Generates a deterministic downloadable `.zip` archive of fixed configs at their
 * exact repo-relative paths, optionally bundled with `pipeguard-fixes.patch`.
 */
export function createFixedBundleZip(
  input: BatchAuditResult | readonly FilePatchInput[],
  options?: FixedBundleZipOptions,
): Uint8Array {
  const items = normalizePatchInputs(input);
  const zipInputs: ZipWriteInput[] = [];
  const usedPaths = new Set<string>();

  for (const item of items) {
    if (options?.onlyChanged === true && item.original === item.fixed) {
      continue;
    }
    zipInputs.push({
      path: item.file,
      data: item.fixed,
    });
    usedPaths.add(item.file);
  }

  if (options?.includePatchFile === true) {
    const patchContent = createCombinedPatch(items);
    if (patchContent.length > 0) {
      const candidateName = normalizeRepoPathSafe(
        options.patchFileName ?? 'pipeguard-fixes.patch',
      );
      if (!usedPaths.has(candidateName)) {
        zipInputs.push({
          path: candidateName,
          data: patchContent,
        });
      }
    }
  }

  return createZipArchive(zipInputs, {
    ...(options?.mtime !== undefined ? { mtime: options.mtime } : {}),
  });
}
