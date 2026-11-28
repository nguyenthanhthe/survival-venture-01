import type { Severity } from '@suite/reporters';
import { sha256Hex } from './crypto/sha256.js';
import type { EntropyScanConfig } from './detectors/entropy.js';
import { toAuditFindings } from './reporters/index.js';
import { executeCoreScan } from './scanCore.js';
import { collectReservedTokens, VaultSession } from './vault/vault.js';
import { buildRedactionDiff, verifyResidualRisk } from './verify/residualRisk.js';
import type {
  FindingCategory,
  RedactionToggleOptions,
  ResidualRiskReport,
  ScanOptions,
  ScanResult,
  ScanSummary,
} from './types.js';

function emptySeverityCounts(): Record<Severity, number> {
  return {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
}

function emptyCategoryCounts(): Record<FindingCategory, number> {
  return {
    secret: 0,
    pii: 0,
    entropy: 0,
    custom: 0,
    har: 0,
  };
}

/**
 * Primary synchronous RedacTrail engine entry point connecting RT-01 through RT-13:
 * - Auto-detects or applies explicit format override (9 formats incl. HAR 1.2)
 * - Runs all checksum PII, 90+ secret/key/URI/JWT, entropy, and custom policy detectors
 * - Resolves overlaps before allowlisting, applies severity overrides & per-finding toggles
 * - Redacts format-preservingly in any of the 4 modes (`mask`, `tokenize`, `partial`, `pseudonym`)
 * - Updates cloned `ReversibleVault` without mutating caller input vault
 * - Generates unified diff (`@suite/reporters`) and runs shift-safe residual-risk verification
 * - Produces zero-raw-secret `RedactionFinding[]` and `AuditFinding[]`
 */
export function scanAndRedact(input: string, options?: ScanOptions): ScanResult {
  const fileName = options?.fileName ?? 'input.txt';
  const formatOpt = options?.format ?? 'auto';
  const mode = options?.mode ?? 'mask';
  const includeDiff = options?.includeDiff !== false;
  const verifyResidual = options?.verifyResidual !== false;

  const toggles: RedactionToggleOptions = {
    ...(options?.disabledFindingIds !== undefined ? { disabledFindingIds: options.disabledFindingIds } : {}),
    ...(options?.disabledCategories !== undefined ? { disabledCategories: options.disabledCategories } : {}),
    ...(options?.disabledTypes !== undefined ? { disabledTypes: options.disabledTypes } : {}),
  };

  const entropyConfig: Partial<EntropyScanConfig> | undefined =
    options?.entropyEnabled !== undefined ||
    options?.entropyThreshold !== undefined ||
    options?.entropyMinLength !== undefined
      ? {
          ...(options.entropyEnabled !== undefined ? { enabled: options.entropyEnabled } : {}),
          ...(options.entropyThreshold !== undefined ? { threshold: options.entropyThreshold } : {}),
          ...(options.entropyMinLength !== undefined ? { minLength: options.entropyMinLength } : {}),
        }
      : undefined;

  const reservedTokens = collectReservedTokens(input);
  const vaultSession = new VaultSession(options?.vault, reservedTokens);

  const core = executeCoreScan({
    input,
    fileName,
    format: formatOpt,
    mode,
    vaultSession,
    toggles,
    ...(options?.policy !== undefined ? { policy: options.policy } : {}),
    ...(options?.harOptions !== undefined ? { harOptions: options.harOptions } : {}),
    ...(entropyConfig !== undefined ? { entropyConfig } : {}),
  });

  const auditFindings = toAuditFindings(core.findings, fileName);

  const bySeverity = emptySeverityCounts();
  const byCategory = emptyCategoryCounts();
  let enabledFindings = 0;
  let disabledFindings = 0;

  for (let i = 0; i < core.findings.length; i += 1) {
    const f = core.findings[i];
    if (!f) continue;
    if (f.enabled) {
      enabledFindings += 1;
      bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
      byCategory[f.category] = (byCategory[f.category] ?? 0) + 1;
    } else {
      disabledFindings += 1;
    }
  }

  const summary: ScanSummary = {
    totalFindings: core.findings.length,
    enabledFindings,
    disabledFindings,
    bySeverity,
    byCategory,
    inputSha256: sha256Hex(input),
    outputSha256: sha256Hex(core.sanitized),
  };

  const diff = includeDiff ? buildRedactionDiff(fileName, input, core.sanitized) : '';

  const residualRisk: ResidualRiskReport =
    verifyResidual && !core.allowlistedFile
      ? verifyResidualRisk(core.sanitized, {
          format: core.format,
          fileName,
          ...(core.compiledPolicy !== undefined ? { policy: core.compiledPolicy } : {}),
          ...(options?.disabledFindingIds !== undefined ? { disabledFindingIds: options.disabledFindingIds } : {}),
          ...(options?.disabledCategories !== undefined ? { disabledCategories: options.disabledCategories } : {}),
          ...(options?.disabledTypes !== undefined ? { disabledTypes: options.disabledTypes } : {}),
          suppressedProjections: core.suppressedProjections,
          ...(options?.harOptions !== undefined ? { harOptions: options.harOptions } : {}),
          ...(options?.entropyEnabled !== undefined ? { entropyEnabled: options.entropyEnabled } : {}),
          ...(options?.entropyThreshold !== undefined ? { entropyThreshold: options.entropyThreshold } : {}),
          ...(options?.entropyMinLength !== undefined ? { entropyMinLength: options.entropyMinLength } : {}),
        })
      : {
          passed: true,
          enabledResidualCount: 0,
          suppressedByToggleCount: disabledFindings,
          totalDetectedOnRescan: disabledFindings,
          residualFindings: [],
          format: core.format,
        };

  return {
    fileName,
    format: core.format,
    detectedFormat: core.detectedFormat,
    detectionConfidence: core.detectionConfidence,
    mode,
    original: input,
    sanitized: core.sanitized,
    findings: core.findings,
    auditFindings,
    summary,
    diff,
    vault: vaultSession.toVault(),
    residualRisk,
    suppressedProjections: core.suppressedProjections,
    ...(core.harInspection !== undefined ? { harInspection: core.harInspection } : {}),
    parseWarnings: core.parseWarnings,
    ...(core.allowlistedFile ? { allowlistedFile: true } : {}),
  };
}
