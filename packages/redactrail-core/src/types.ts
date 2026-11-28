import type { AuditFinding, ComplianceReceiptInput, Severity } from '@suite/reporters';

export const REDACTRAIL_VERSION = '1.2.0' as const;

export const INPUT_FORMATS = [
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

export type InputFormat = (typeof INPUT_FORMATS)[number];
export type FormatOption = 'auto' | InputFormat;

export const REDACTION_MODES = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;
export type RedactionMode = (typeof REDACTION_MODES)[number];

export const FINDING_CATEGORIES = ['secret', 'pii', 'entropy', 'custom', 'har'] as const;
export type FindingCategory = (typeof FINDING_CATEGORIES)[number];
export type RedacTrailCategory = FindingCategory;

export type FindingType =
  | 'EMAIL'
  | 'PHONE'
  | 'IPV4'
  | 'IPV6'
  | 'CREDIT_CARD'
  | 'IBAN'
  | 'SSN'
  | 'MAC_ADDRESS'
  | 'JWT'
  | 'PRIVATE_KEY'
  | 'OPENSSH_PRIVATE_KEY'
  | 'PGP_PRIVATE_KEY'
  | 'AGE_SECRET_KEY'
  | 'DB_URI'
  | 'HTTP_AUTH_URI'
  | 'AUTH_HEADER'
  | 'BEARER_TOKEN'
  | 'COOKIE'
  | 'QUERY_SECRET'
  | 'FORM_SECRET'
  | 'HIGH_ENTROPY'
  | 'CONTEXTUAL_SECRET'
  | (string & {});

export const DETECTOR_PRIORITY = {
  EXPLICIT_SECRET: 500,
  JWT: 400,
  PII: 300,
  CUSTOM_POLICY: 200,
  HAR_STRUCTURAL: 150,
  ENTROPY: 100,
} as const;

export type DetectorPriorityTier =
  (typeof DETECTOR_PRIORITY)[keyof typeof DETECTOR_PRIORITY];

export type RedacTrailErrorCode =
  | 'FAIL_CLOSED_PARSE_ERROR'
  | 'INVALID_POLICY';

export class RedacTrailError extends Error {
  readonly code: RedacTrailErrorCode;
  readonly details?: readonly string[];

  constructor(code: RedacTrailErrorCode, message: string, details?: readonly string[]) {
    super(message);
    this.name = 'RedacTrailError';
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

export interface LineColumn {
  line: number; // 1-indexed
  column: number; // 1-indexed
}

export interface SpanLocation {
  start: number; // 0-indexed UTF-16 code unit inclusive
  end: number; // 0-indexed UTF-16 code unit exclusive
  byteStart: number; // 0-indexed UTF-8 byte inclusive
  byteEnd: number; // 0-indexed UTF-8 byte exclusive
  line: number; // 1-indexed start line
  column: number; // 1-indexed start column
  endLine: number; // 1-indexed end line
  endColumn: number; // 1-indexed exclusive end column (SARIF 2.1.0 §3.30.8)
}

export interface JwtSafeMetadata {
  alg: string;
  typ?: string;
  kid?: string;
  exp?: number;
  iat?: number;
  nbf?: number;
  expIso?: string;
}

export interface FindingMetadata {
  jwt?: JwtSafeMetadata;
  entropy?: number;
  provider?: string;
  harEntryIndex?: number;
  harLocation?: string;
  contextKey?: string;
}

/**
 * Internal detector match carrying rawValue strictly inside redactrail-core.
 * NEVER exported or serialized into RedactionFinding / reports!
 */
export interface RawCandidate {
  ruleId: string;
  type: string;
  provider?: string;
  category: FindingCategory;
  title: string;
  message: string;
  severity: Severity;
  standards: readonly string[];
  remediation: string;
  start: number; // 0-indexed UTF-16 inclusive (segment-local during segment scan, document-global after mapping)
  end: number; // 0-indexed UTF-16 exclusive
  rawValue: string;
  priorityTier: DetectorPriorityTier;
  specificity: number;
  confidence: number;
  path?: string;
  /** Un-split structured path elements (e.g. JSON keys containing dots) used solely for safe metadata scrubbing. */
  pathParts?: ReadonlyArray<string | number>;
  entropy?: number;
  jwtMetadata?: JwtSafeMetadata;
  harEntryIndex?: number;
  harLocation?: string;
  contextKey?: string;
  /** Optional prefix preserved before the masked value (e.g. "Bearer ") for excerpt/replacement formatting */
  maskedExcerptHint?: string;
}

/**
 * Public finding returned by scanAndRedact().
 * Guaranteed to NEVER carry a rawValue property.
 */
export interface RedactionFinding extends AuditFinding {
  findingId: string;
  ruleId: string;
  tool: 'redactrail';
  type: string;
  category: FindingCategory;
  provider?: string;
  endLine: number;
  endColumn: number;
  start: number;
  end: number;
  byteStart: number;
  byteEnd: number;
  confidence: number;
  enabled: boolean;
  replacement: string;
  valueSha256: string;
  maskedExcerpt: string;
  fixable: true;
  path?: string;
  entropy?: number;
  jwtMetadata?: JwtSafeMetadata;
  metadata?: FindingMetadata;
}

export type RedacTrailFinding = RedactionFinding;

export interface FormatDetectionResult {
  format: InputFormat;
  confidence: 'high' | 'medium' | 'low';
  reason: string;
}

export type SegmentKind =
  | 'raw'
  | 'json-string'
  | 'json-key'
  | 'csv-cell'
  | 'env-key'
  | 'env-value'
  | 'env-comment'
  | 'sql-string'
  | 'sql-comment';

export interface LocalTextEdit {
  start: number;
  end: number;
  replacement: string;
}

export interface TextSegment {
  index: number;
  text: string;
  rawStart: number;
  rawEnd: number;
  decodedToRaw?: Int32Array;
  contextKey?: string;
  kind: SegmentKind;
  applyEdits: (
    originalSource: string,
    localEdits: ReadonlyArray<LocalTextEdit>,
  ) => { replaceStart: number; replaceEnd: number; text: string };
  meta?: {
    jsonPath?: ReadonlyArray<string | number>;
    jsonPathKey?: string;
    csvRow?: number;
    csvCol?: number;
    csvWasQuoted?: boolean;
    envKey?: string;
    envQuoteStyle?: 'none' | 'single' | 'double' | 'backtick';
    sqlStyle?: 'standard' | 'escape' | 'dollar' | 'line-comment' | 'block-comment';
  };
}

export interface ParsedDocument {
  format: InputFormat;
  detectedFormat: InputFormat;
  detectionConfidence: 'high' | 'medium' | 'low';
  detectionReason: string;
  lineEnding: '\r\n' | '\n';
  hasBom: boolean;
  segments: TextSegment[];
  parseWarnings: string[];
  parseFailed?: boolean;
}

export interface HarEntrySummary {
  index: number;
  method: string;
  url: string;
  status: number;
  statusText: string;
  timeMs: number;
  startedDateTime: string;
  mimeType: string;
  findingCount: number;
  isError: boolean;
}

export interface HarInspectionResult {
  version: string;
  creatorName?: string;
  creatorVersion?: string;
  totalEntries: number;
  errorEntries: number;
  filteredOutCount: number;
  errorsOnly: boolean;
  entries: HarEntrySummary[];
  allEntries: HarEntrySummary[];
}

export interface HarSanitizeOptions {
  errorsOnly?: boolean;
  extraSensitiveHeaders?: readonly string[];
  extraSensitiveParams?: readonly string[];
}

export interface VaultEntry {
  token: string;
  type: string;
  category: string;
  original: string;
  count: number;
}

export interface ReversibleVault {
  version: 1;
  createdAt: string;
  counters: Record<string, number>;
  entries: VaultEntry[];
}

export interface RehydrateResult {
  text: string;
  replacedCount: number;
  restoredTokens: string[];
  unresolvedTokens: string[];
}

export interface SuppressedFindingProjection {
  originalFindingId: string;
  ruleId: string;
  type: string;
  category: string;
  valueSha256: string;
  sanitizedStart?: number;
  sanitizedEnd?: number;
}

export interface ResidualRiskOptions {
  format?: FormatOption;
  fileName?: string;
  policy?: RedacTrailPolicy | CompiledPolicy;
  disabledFindingIds?: readonly string[] | ReadonlySet<string>;
  disabledCategories?: readonly string[] | ReadonlySet<string>;
  disabledTypes?: readonly string[] | ReadonlySet<string>;
  suppressedProjections?: readonly SuppressedFindingProjection[];
  harOptions?: HarSanitizeOptions;
  entropyEnabled?: boolean;
  entropyThreshold?: number;
  entropyMinLength?: number;
}

export interface ResidualRiskReport {
  passed: boolean;
  enabledResidualCount: number;
  suppressedByToggleCount: number;
  totalDetectedOnRescan: number;
  residualFindings: RedactionFinding[];
  format: InputFormat;
}

export interface RedactionToggleOptions {
  disabledFindingIds?: readonly string[] | ReadonlySet<string>;
  disabledCategories?: readonly string[] | ReadonlySet<string>;
  disabledTypes?: readonly string[] | ReadonlySet<string>;
}

export interface ScanOptions extends RedactionToggleOptions {
  fileName?: string;
  format?: FormatOption;
  mode?: RedactionMode;
  vault?: ReversibleVault;
  policy?: RedacTrailPolicy | CompiledPolicy;
  harOptions?: HarSanitizeOptions;
  entropyEnabled?: boolean;
  entropyThreshold?: number;
  entropyMinLength?: number;
  includeDiff?: boolean;
  verifyResidual?: boolean;
}

export interface ScanSummary {
  totalFindings: number;
  enabledFindings: number;
  disabledFindings: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<FindingCategory, number>;
  inputSha256: string;
  outputSha256: string;
}

export interface ScanResult {
  fileName: string;
  format: InputFormat;
  detectedFormat: InputFormat;
  detectionConfidence: 'high' | 'medium' | 'low';
  mode: RedactionMode;
  original: string;
  sanitized: string;
  findings: RedactionFinding[];
  auditFindings: AuditFinding[];
  summary: ScanSummary;
  diff: string;
  vault: ReversibleVault;
  residualRisk: ResidualRiskReport;
  suppressedProjections: SuppressedFindingProjection[];
  harInspection?: HarInspectionResult;
  parseWarnings: string[];
  allowlistedFile?: boolean;
}

export type SampleId =
  | 'har-leak'
  | 'incident-log'
  | 'ai-prompt'
  | 'customer-csv'
  | 'prod-env';

export type SampleIdAlias = 'har' | 'log' | 'ai' | 'csv' | 'env';
export type SampleIdInput = SampleId | SampleIdAlias;

export interface SampleDataset {
  id: SampleId;
  alias: SampleIdAlias;
  title: string;
  description: string;
  fileName: string;
  format: InputFormat;
  recommendedMode: RedactionMode;
  content: string;
}

export interface PresetHashState {
  sample?: SampleId;
  mode?: RedactionMode;
  format?: FormatOption;
  errorsOnly?: boolean;
}

export interface ZipLimits {
  maxArchiveBytes: number;
  maxEntries: number;
  maxEntryUncompressedBytes: number;
  maxTotalUncompressedBytes: number;
  maxCompressionRatio: number;
  ratioThresholdBytes: number;
}

export interface ZipEntry {
  path: string;
  data: Uint8Array<ArrayBuffer>;
  compressionMethod: 0 | 8;
  compressedSize: number;
  uncompressedSize: number;
  crc32: number;
}

export interface ZipWriteEntry {
  path: string;
  data: Uint8Array | string;
  mtime?: Date;
}

export interface BatchFileInput {
  path: string;
  content: string | Uint8Array;
}

export type BatchProgressPhase = 'reading-zip' | 'scanning' | 'packaging-zip' | 'done';

export interface BatchProgressEvent {
  phase: BatchProgressPhase;
  completedFiles: number;
  totalFiles: number;
  currentFile?: string;
  percent: number;
}

export interface BatchProcessOptions extends Omit<ScanOptions, 'fileName' | 'format'> {
  format?: FormatOption;
  createOutputZip?: boolean;
  preserveBinaryFiles?: boolean;
  zipLimits?: Partial<ZipLimits>;
  onProgress?: (event: BatchProgressEvent) => void;
}

export interface BatchFileResult {
  path: string;
  status: 'redacted' | 'clean' | 'skipped-binary' | 'skipped-allowlisted';
  format?: InputFormat;
  findingCount: number;
  enabledFindingCount: number;
  residualRiskPassed: boolean;
  inputSha256: string;
  outputSha256: string;
  sanitizedText?: string;
  rawBytes?: Uint8Array<ArrayBuffer>;
  findings: RedactionFinding[];
  auditFindings: AuditFinding[];
  parseWarnings: string[];
}

export interface BatchResult {
  files: BatchFileResult[];
  allFindings: RedactionFinding[];
  allAuditFindings: AuditFinding[];
  totalFiles: number;
  scannedFiles: number;
  skippedBinaryFiles: number;
  skippedAllowlistedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  allResidualRiskPassed: boolean;
  vault: ReversibleVault;
  outputZip?: Uint8Array<ArrayBuffer>;
  outputZipFileName: string;
}

export interface CustomPolicyRule {
  id: string;
  name: string;
  pattern: string;
  flags?: string;
  severity?: Severity;
  category?: FindingCategory;
  tokenType?: string;
  standards?: string[];
  remediation?: string;
  captureGroup?: number;
}

export interface PolicyAllowlist {
  values?: string[];
  patterns?: string[];
  domains?: string[];
  ruleIds?: string[];
  paths?: string[];
}

export interface PolicyEntropyConfig {
  enabled?: boolean;
  threshold?: number;
  minLength?: number;
}

export interface RedacTrailPolicy {
  version?: 1;
  customRules?: CustomPolicyRule[];
  allowlist?: PolicyAllowlist;
  severityOverrides?: Record<string, Severity>;
  entropy?: PolicyEntropyConfig;
  disabledCategories?: FindingCategory[];
  failClosed?: boolean;
}

export interface PolicyValidationError {
  code:
    | 'SYNTAX_ERROR'
    | 'SCHEMA_ERROR'
    | 'INVALID_REGEX'
    | 'REDOS_UNSAFE'
    | 'INVALID_GLOB'
    | 'LIMIT_EXCEEDED'
    | 'PROTOTYPE_KEY';
  path: string;
  message: string;
  line?: number;
  column?: number;
}

export interface RegexSafetyResult {
  safe: boolean;
  code?: 'INVALID_REGEX' | 'REDOS_UNSAFE';
  reason?: string;
  capturingGroups?: number;
}

export interface CompiledCustomRule {
  id: string;
  name: string;
  type: string;
  category: FindingCategory;
  severity: Severity;
  standards: readonly string[];
  remediation: string;
  source: string;
  flags: string;
  captureGroup: number;
}

export interface CompiledPolicy {
  readonly __compiled: true;
  policy: RedacTrailPolicy;
  customRules: readonly CompiledCustomRule[];
  allowlistValues: ReadonlySet<string>;
  allowlistPatterns: readonly string[];
  allowlistDomains: readonly string[];
  allowlistRuleIds: ReadonlySet<string>;
  allowlistPaths: readonly string[];
  severityOverrides: ReadonlyMap<string, Severity>;
  disabledCategories: ReadonlySet<FindingCategory>;
  entropy: {
    enabled?: boolean;
    threshold?: number;
    minLength?: number;
  };
  failClosed: boolean;
}

export interface PolicyValidationResult {
  valid: boolean;
  policy?: RedacTrailPolicy;
  compiled?: CompiledPolicy;
  errors: PolicyValidationError[];
}

export interface PolicyParseResult {
  ok: boolean;
  policy?: RedacTrailPolicy;
  compiled?: CompiledPolicy;
  errors: PolicyValidationError[];
}

export type VaultCryptoErrorCode =
  | 'EMPTY_PASSPHRASE'
  | 'INVALID_ENVELOPE'
  | 'INVALID_PASSPHRASE_OR_TAMPERED'
  | 'UNSUPPORTED_CRYPTO';

export interface EncryptedVaultEnvelope {
  format: 'redactrail-vault';
  version: 1;
  kdf: 'PBKDF2-SHA256';
  iterations: 600000;
  cipher: 'AES-256-GCM';
  salt: string;
  iv: string;
  ciphertext: string;
}

export interface ComplianceReceiptFileInput {
  name: string;
  original?: string;
  sanitized?: string;
  inputSha256?: string;
  outputSha256?: string;
  findings: readonly RedactionFinding[];
  auditFindings?: readonly AuditFinding[];
}

export interface ComplianceReceiptBundle {
  receipt: ComplianceReceiptInput;
  json: string;
  html: string;
  summary: {
    fileCount: number;
    totalFindings: number;
    bySeverity: Record<Severity, number>;
    generatedAt: string;
  };
}

export type FailOnThreshold = 'critical' | 'high' | 'medium' | 'low' | 'none';
