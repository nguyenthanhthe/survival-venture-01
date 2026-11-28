import type { AuditFinding, Severity } from '@suite/reporters';

export type ArtifactType = 'github-actions' | 'dockerfile' | 'kubernetes' | 'compose';
export type DetectedArtifactType = ArtifactType | 'unknown';
export type ArtifactTypeOption = 'auto' | ArtifactType;
export type PipeGuardCategory = 'security' | 'cost' | 'reliability';

export interface SourceLocation {
  line: number;      // 1-indexed start line
  column: number;    // 1-indexed start column
  endLine: number;   // 1-indexed end line (>= line)
  endColumn: number; // 1-indexed exclusive end column
}

export interface ParseError {
  message: string;
  line: number;   // 1-indexed
  column: number; // 1-indexed
}

export interface ParseDiagnostic {
  severity: 'error' | 'warning';
  message: string;
  location: SourceLocation;
}

export interface DetectionResult {
  type: DetectedArtifactType;
  confidence: number; // 0..1
  reason: string;
  source: 'override' | 'filename+content' | 'content' | 'filename' | 'none';
}

// ---------------------------------------------------------------------------
// PG-03: 2026 GitHub Actions Cost & Whole-Minute Rounding Simulator
// ---------------------------------------------------------------------------

export type RunnerOs = 'linux' | 'windows' | 'macos' | 'self-hosted' | 'unknown';
export type RunnerArch = 'x64' | 'arm64' | 'unknown';

export interface RunnerRateInfo {
  matchedPattern: string;
  os: RunnerOs;
  arch: RunnerArch;
  vcpu: number;
  ratePerMinuteUsd: number;
  isSelfHosted: boolean;
  isEstimatedFallback: boolean;
}

export interface ExpandedMatrixResult {
  rows: Array<Record<string, unknown>>;
  theoreticalCount: number;
  truncated: boolean;
  isDynamic: boolean;
}

export interface CostSimulationOptions {
  runsPerMonth?: number;
  avgDurationSec?: number;
  jobDurationOverrides?: Record<string, number>;
}

export interface SimulatedJobCost {
  jobId: string;
  displayName: string;
  matrixValues: Record<string, unknown>;
  resolvedRunnerLabel: string;
  runner: RunnerRateInfo;
  isReusableWorkflowCall: boolean;
  durationSec: number;
  exactMinutesPerRun: number;
  billedMinutesPerRun: number;
  roundingWasteSecPerRun: number;
  rawExactCostPerRunUsd: number;
  billedCostPerRunUsd: number;
  roundingWastePerRunUsd: number;
  monthlyBilledMinutes: number;
  monthlyRawExactCostUsd: number;
  monthlyBilledCostUsd: number;
  monthlyRoundingWasteUsd: number;
}

export interface PlanAllowanceComparison {
  plan: 'free' | 'pro-team' | 'enterprise';
  label: string;
  includedAllowanceUsd: number;
  estimatedMonthlySpendUsd: number;
  remainingAllowanceUsd: number;
  overageUsd: number;
  withinAllowance: boolean;
}

export type CostRecommendationId =
  | 'macos-to-linux'
  | 'linux-to-slim'
  | 'x64-to-arm64'
  | 'add-concurrency'
  | 'consolidate-short-jobs'
  | 'add-dependency-cache';

export interface CostOptimizationRecommendation {
  id: CostRecommendationId;
  title: string;
  description: string;
  affectedJobs: string[];
  estimatedMonthlySavingsUsd: number;
  estimatedAnnualSavingsUsd: number;
  savingsPercentOfWorkflow: number;
  effort: 'low' | 'medium';
}

export interface CostSimulationResult {
  runsPerMonth: number;
  avgDurationSec: number;
  totalJobDefinitions: number;
  totalExpandedJobs: number;
  matrixTruncated: boolean;
  hasSelfHostedJobs: boolean;
  jobs: SimulatedJobCost[];
  perRunRawExactCostUsd: number;
  perRunBilledCostUsd: number;
  perRunRoundingWasteUsd: number;
  monthlyBilledMinutes: number;
  monthlyRawExactCostUsd: number;
  monthlyBilledCostUsd: number;
  monthlyRoundingWasteUsd: number;
  roundingWastePercent: number;
  planComparisons: PlanAllowanceComparison[];
  recommendations: CostOptimizationRecommendation[];
  optimizedMonthlyCostUsd: number;
  estimatedMonthlySavingsUsd: number;
  estimatedAnnualSavingsUsd: number;
  summary: {
    currentUsd: number;
    optimizedUsd: number;
    savingsUsd: number;
  };
}

// ---------------------------------------------------------------------------
// PG-08: Posture Score & Standards Filter
// ---------------------------------------------------------------------------

export type PostureGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type PosturePillar = 'security' | 'cost' | 'reliability';

export interface PostureScore {
  score: number;
  grade: PostureGrade;
  totalFindings: number;
  fixableCount: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<PosturePillar, number>;
  byStandardPrefix: Record<string, number>;
  subScores: Record<PosturePillar, number>;
}

export interface FindingsFilter {
  severities?: readonly Severity[];
  categories?: readonly string[];
  standards?: readonly string[];
  ruleIds?: readonly string[];
  fixableOnly?: boolean;
  search?: string;
}

// ---------------------------------------------------------------------------
// Single-File Audit Contract
// ---------------------------------------------------------------------------

export interface AuditOptions {
  fileName?: string;
  type?: ArtifactTypeOption;
  costOptions?: CostSimulationOptions;
}

export interface AuditResult {
  file: string;
  artifactType: DetectedArtifactType;
  detection: DetectionResult;
  findings: AuditFinding[];
  posture: PostureScore;
  costSimulation?: CostSimulationResult;
  parseErrors: ParseError[];
}

// ---------------------------------------------------------------------------
// PG-07: Deterministic Auto-Fix & Unified Diff
// ---------------------------------------------------------------------------

export interface AppliedFix {
  ruleId: string;
  description: string;
  target?: string;
}

export interface AutofixOptions {
  fileName?: string;
  type?: ArtifactTypeOption;
}

export interface AutofixResult {
  artifactType: DetectedArtifactType;
  original: string;
  fixed: string;
  changed: boolean;
  diff: string;
  appliedFixes: AppliedFix[];
  parseErrors: ParseError[];
}

// ---------------------------------------------------------------------------
// PG-09: Built-In Vulnerable Config Fixtures & Safe Preset Codec
// ---------------------------------------------------------------------------

export type PipeGuardSampleId =
  | 'gha-rce-cost'
  | 'dockerfile-root-bloated'
  | 'k8s-privileged-rbac'
  | 'compose-exposed-db';

export interface PipeGuardSample {
  id: PipeGuardSampleId;
  title: string;
  description: string;
  fileName: string;
  artifactType: ArtifactType;
  defaultRunsPerMonth?: number;
  defaultAvgDurationSec?: number;
  content: string;
}

export interface PipeGuardPresetState {
  sample?: PipeGuardSampleId;
  runs?: number;
  duration?: number;
  severity?: Severity | 'all';
  standard?: string;
}

// ---------------------------------------------------------------------------
// PG-10 & PG-12: Pure-TS ZIP Engine, Batch Audit & Patch/Bundle Export
// ---------------------------------------------------------------------------

export interface ZipReadLimits {
  maxFiles?: number;
  maxFileBytes?: number;
  maxTotalBytes?: number;
  maxCompressionRatio?: number;
  minRatioCheckBytes?: number;
}

export interface ZipArchiveEntry {
  path: string;
  data: Uint8Array;
  compressedSize: number;
  uncompressedSize: number;
  crc32: number;
  compressionMethod: number;
}

export interface ZipWriteInput {
  path: string;
  data: string | Uint8Array;
}

export type ZipErrorCode =
  | 'INVALID_ARCHIVE'
  | 'UNSUPPORTED_FEATURE'
  | 'ZIP_SLIP'
  | 'SYMLINK_REJECTED'
  | 'ZIP_BOMB'
  | 'CRC_MISMATCH'
  | 'SIZE_MISMATCH'
  | 'DECOMPRESSION_FAILED';

export interface BatchFileInput {
  path: string;
  content: string;
}

export interface BatchProgressEvent {
  completed: number;
  total: number;
  currentFile: string;
}

export interface BatchAuditOptions {
  costOptions?: CostSimulationOptions;
  computeAutofix?: boolean;
  policy?: PipeGuardPolicy;
  policyOptions?: ApplyPolicyOptions;
  onProgress?: (progress: BatchProgressEvent) => void;
}

export interface BatchFileAuditEntry {
  file: string;
  artifactType: ArtifactType;
  originalContent: string;
  audit: AuditResult;
  autofix?: AutofixResult;
}

export interface OffenderSummary {
  file: string;
  artifactType: ArtifactType;
  score: number;
  grade: PostureGrade;
  findingCount: number;
  criticalCount: number;
  highCount: number;
}

export interface RuleOffenderSummary {
  ruleId: string;
  title: string;
  severity: Severity;
  count: number;
  files: string[];
}

export interface BatchAuditResult {
  files: BatchFileAuditEntry[];
  skippedFiles: string[];
  findings: AuditFinding[];
  posture: PostureScore;
  topOffenderFiles: OffenderSummary[];
  topOffenderRules: RuleOffenderSummary[];
  monthlyCostSummary?: {
    currentUsd: number;
    optimizedUsd: number;
    savingsUsd: number;
  };
  policyEvaluation?: PolicyEvaluationResult;
}

// ---------------------------------------------------------------------------
// PG-11: Custom Org Policy Pack (.pipeguard.yml) & CI Budget Gate
// ---------------------------------------------------------------------------

export interface PolicySuppression {
  ruleId: string;
  file?: string;
  reason: string;
  expires?: string;
}

export interface PipeGuardPolicy {
  version: 1;
  suppressions: PolicySuppression[];
  severityOverrides: Record<string, Severity>;
  requirePinnedActions?: boolean;
  maxMonthlyCiCostUsd?: number;
  failOn?: Severity | 'none';
}

export interface PolicyValidationError {
  path: string;
  message: string;
}

export interface PolicyParseResult {
  valid: boolean;
  policy?: PipeGuardPolicy;
  errors: PolicyValidationError[];
}

export interface ApplyPolicyOptions {
  nowDate?: Date | string;
  failOnOverride?: Severity | 'none';
  maxMonthlyCiCostUsdOverride?: number;
}

export interface BudgetGateResult {
  limitUsd: number;
  actualUsd: number;
  passed: boolean;
  overageUsd: number;
}

export interface PolicyEvaluationResult {
  passed: boolean;
  failOn: Severity | 'none';
  failOnPassed: boolean;
  failingFindings: AuditFinding[];
  activeFindings: AuditFinding[];
  suppressedFindings: Array<{
    finding: AuditFinding;
    suppression: PolicySuppression;
  }>;
  expiredSuppressions: PolicySuppression[];
  budgetGate?: BudgetGateResult;
  posture: PostureScore;
  reasons: string[];
}

// ---------------------------------------------------------------------------
// PG-13: Executive Report & --baseline Diffing
// ---------------------------------------------------------------------------

export interface BaselineEntry {
  fingerprint: string;
  ruleId: string;
  file: string;
  severity: Severity;
  category: string;
  count: number;
}

export interface PipeGuardBaseline {
  schemaVersion: 1;
  tool: 'pipeguard';
  generatedAt: string;
  entries: BaselineEntry[];
}

export interface BaselineDiffResult {
  newFindings: AuditFinding[];
  unchangedFindings: AuditFinding[];
  resolvedCount: number;
  resolvedEntries: BaselineEntry[];
}

export interface ExecutiveReportOptions {
  generatedAt?: string;
  originalContent?: string;
  fixedContent?: string;
}
