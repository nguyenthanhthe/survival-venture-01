// Re-exported core reporter types for convenience
export type { AuditFinding, Severity, ToolId } from '@suite/reporters';

// Shared Types (PG-01..PG-13)
export type {
  ArtifactType,
  DetectedArtifactType,
  ArtifactTypeOption,
  PipeGuardCategory,
  SourceLocation,
  ParseError,
  ParseDiagnostic,
  DetectionResult,
  RunnerOs,
  RunnerArch,
  RunnerRateInfo,
  ExpandedMatrixResult,
  CostSimulationOptions,
  SimulatedJobCost,
  PlanAllowanceComparison,
  CostRecommendationId,
  CostOptimizationRecommendation,
  CostSimulationResult,
  PostureGrade,
  PosturePillar,
  PostureScore,
  FindingsFilter,
  AuditOptions,
  AuditResult,
  AppliedFix,
  AutofixOptions,
  AutofixResult,
  PipeGuardSampleId,
  PipeGuardSample,
  PipeGuardPresetState,
  ZipReadLimits,
  ZipArchiveEntry,
  ZipWriteInput,
  ZipErrorCode,
  BatchFileInput,
  BatchProgressEvent,
  BatchAuditOptions,
  BatchFileAuditEntry,
  OffenderSummary,
  RuleOffenderSummary,
  BatchAuditResult,
  PolicySuppression,
  PipeGuardPolicy,
  PolicyValidationError,
  PolicyParseResult,
  ApplyPolicyOptions,
  BudgetGateResult,
  PolicyEvaluationResult,
  BaselineEntry,
  PipeGuardBaseline,
  BaselineDiffResult,
  ExecutiveReportOptions,
} from './types.js';

// PG-01: Multi-Artifact Auto-Detector, YAML AST & Dockerfile Lexer/Parser
export {
  detectArtifactType,
  parseYamlStream,
  parseDockerfile,
  type ParsedYamlStream,
  type ParsedDockerfile,
  type DockerfileDirective,
  type DockerfileHeredoc,
  type DockerfileFlag,
  type DockerfileArgForm,
  type DockerfileInstruction,
  type DockerfileStage,
} from './parsers/index.js';

// PG-02, PG-04, PG-05, PG-06: Single-File Orchestrator & Rule Engines
export { auditConfig, defaultFileNameForType } from './audit.js';
export {
  analyzeGitHubActions,
  analyzeDockerfile,
  analyzeKubernetes,
  analyzeCompose,
  PIPEGUARD_RULE_COUNTS,
} from './rules/index.js';

// PG-03: 2026 GitHub Actions Cost & Whole-Minute Rounding Simulator
export {
  GHA_RUNNER_RATES_2026,
  GHA_PLAN_ALLOWANCES_2026,
  MAX_MATRIX_EXPANSION_PER_JOB,
  resolveRunnerRate,
  expandJobMatrix,
  resolveRunsOnLabels,
  simulateGhaCost,
  estimateGhaMonthlyCost,
  type PlanAllowanceSpec,
} from './cost/index.js';

// PG-07: Deterministic Auto-Fix & Unified Diff
export { autofixConfig } from './autofix/index.js';

// PG-08: Posture Score & Standards Filter
export {
  SEVERITY_DEDUCTIONS,
  scoreToGrade,
  normalizeCategoryPillar,
  extractStandardPrefix,
  computePostureScore,
  computeBatchPostureScore,
  filterFindings,
} from './posture.js';

// PG-09: Built-In Synthetic Vulnerable Fixtures & Safe Preset Hash Codec
export {
  PIPEGUARD_SAMPLES,
  getSampleById,
  serializePresetHash,
  parsePresetHash,
} from './samples.js';

// PG-10 & PG-12: Pure-TS ZIP Engine, Repo Batch Audit, Combined .patch & Fixed Bundle ZIP
export { crc32 } from './zip/crc32.js';
export { ZipError, validateZipEntryPath, validateSafeArchivePathString } from './zip/path.js';
export { readZipArchive } from './zip/reader.js';
export { createZipArchive } from './zip/writer.js';
export {
  auditBatchFiles,
  auditZipArchive,
  createCombinedPatch,
  createFixedBundleZip,
  type FilePatchInput,
  type FixedBundleZipOptions,
} from './batch.js';

// PG-11: Custom Org Policy Pack (.pipeguard.yml) & CI Budget Gate
export {
  isValidIsoDate,
  matchGlob,
  parsePolicy,
  validatePolicy,
  applyPolicy,
} from './policy.js';

// PG-13: Executive Report, SARIF 2.1.0, JUnit XML, SHA-256 & --baseline Diffing
export { sha256Hex, sha256HexSync, toArrayBufferBytes } from './crypto.js';
export {
  exportSarif,
  exportJunitXml,
  exportExecutiveReportHtml,
} from './reporters.js';
export {
  computeFindingFingerprint,
  createBaseline,
  serializeBaseline,
  parseBaseline,
  diffAgainstBaseline,
} from './baseline.js';

// Shared Utilities
export { parseImageRef, type ParsedImageRef } from './shared/imageRef.js';
export {
  CRITICAL_CAPABILITIES,
  HIGH_CAPABILITIES,
  normalizeCapabilityName,
  getCapabilityRisk,
  isDangerousCapability,
} from './shared/capabilities.js';
export {
  SENSITIVE_COMPOSE_PORTS,
  DOCKER_DAEMON_PORTS,
  isLoopbackHostIp,
  isWildcardHostIp,
} from './shared/ports.js';
