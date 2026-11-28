// Version & Core Constants
export {
  REDACTRAIL_VERSION,
  INPUT_FORMATS,
  REDACTION_MODES,
  FINDING_CATEGORIES,
  DETECTOR_PRIORITY,
  RedacTrailError,
} from './types.js';

// Core Orchestrator (RT-01..RT-08, RT-11, RT-13)
export { scanAndRedact } from './scan.js';

// Line Index & Overlap Engine
export { LineIndex } from './engine/lineIndex.js';
export { resolveOverlaps, compareForSelection } from './engine/overlap.js';

// RT-01 & RT-02: Format Auto-Detection, Parsing & HAR 1.2 Inspector
export {
  detectFormat,
  parseDocument,
  parseDelimitedDocument,
  inspectHar,
  filterHarEntries,
  isHarErrorStatus,
  DEFAULT_HAR_SANITIZE_OPTIONS,
} from './formats/index.js';
export { buildSanitizedCurlFromHar } from './har/curl.js';
export type { HarCurlOptions } from './har/curl.js';

// RT-03, RT-04, RT-05: Validators, Secret Catalog & Entropy Helpers
export {
  IBAN_COUNTRY_LENGTHS,
  isValidLuhn,
  luhnCheck,
  isValidIban,
  isValidUsSsn,
  isValidIpv4,
  isValidIpv6,
  shannonEntropy,
  decodeJwtSafeHeaderPayload,
  SECRET_PROVIDER_COUNT,
  SECRET_DETECTOR_RULES,
  DEFAULT_ENTROPY_CONFIG,
} from './detectors/index.js';

// RT-06: Pure-TS SHA-256, Redaction Modes, Partial Masker & Protected Placeholders
export {
  sha256Bytes,
  sha256Hex,
  pseudonymizeValue,
} from './crypto/sha256.js';
export {
  toConcreteBytes,
  utf8ToBytes,
  encodeBase64,
  decodeBase64,
  encodeBase64Url,
  decodeBase64UrlStrict,
} from './crypto/bytes.js';
export {
  BUILTIN_FINDING_TYPES,
  EXACT_REDACTED_PATTERNS,
  maskPartialValue,
  normalizeTypeLabel,
  computeFindingId,
  isRedactedPlaceholder,
  findProtectedPlaceholderRanges,
} from './redaction/index.js';

// RT-07: Reversible AI-Prompt Vault & Safe Single-Pass Rehydration
export {
  VAULT_SCHEMA_VERSION,
  createVault,
  cloneVault,
  serializeVault,
  parseVault,
  rehydrateText,
} from './vault/index.js';

// RT-08: Unified Diff & Residual-Risk Verifier
export {
  verifyResidualRisk,
  buildRedactionDiff,
} from './verify/residualRisk.js';

// RT-09: Built-In Synthetic Samples & Safe Preset Hash Codec
export {
  BUILTIN_SAMPLES,
  getSampleDataset,
  normalizeSampleId,
  serializePresetHash,
  parsePresetHash,
  encodePresetHash,
  decodePresetHash,
} from './samples/index.js';

// RT-10: Multi-File & ZIP Batch Processing + Hardened Pure-TS ZIP Codec (Pro)
export {
  crc32,
  isBinaryContent,
  ZipError,
  ZIP_SAFETY_LIMITS,
  validateZipEntryPath,
  readZipArchive,
  writeZipArchive,
  readZip,
  createZip,
  processBatch,
  processBatchFiles,
  processZipArchive,
  exportSanitizedZip,
} from './batch/index.js';

// RT-11: Custom Policy YAML/JSON Parser, ReDoS Safety Guard & Allowlist Engine (Pro)
export {
  parsePolicy,
  validatePolicy,
  serializePolicyYaml,
  serializePolicyJson,
  checkRegexSafety,
  validateRegexSafety,
  matchGlob,
  matchPathGlob,
  compileSafeGlobToRegex,
  DEFAULT_POLICY_YAML,
} from './policy/index.js';

// RT-12: WebCrypto PBKDF2(600k, SHA-256) + AES-256-GCM Encrypted Vault (Pro)
export {
  VAULT_ENVELOPE_FORMAT,
  VAULT_ENVELOPE_VERSION,
  VAULT_KDF,
  VAULT_ITERATIONS,
  VAULT_CIPHER,
  VAULT_SALT_BYTES,
  VAULT_IV_BYTES,
  VAULT_TAG_BYTES,
  buildVaultAad,
  encryptVault,
  decryptVault,
  serializeEncryptedVault,
  parseEncryptedVaultEnvelope,
  isEncryptedVaultEnvelope,
  VaultCryptoError,
} from './crypto/vaultCrypto.js';

// RT-13: Compliance Receipt, SARIF 2.1.0, JUnit XML & CLI Fail Threshold
export {
  toAuditFindings,
  buildComplianceReceipt,
  exportSarif,
  exportJunitXml,
  shouldFailThreshold,
} from './reporters/index.js';

// TypeScript Type Exports
export type {
  InputFormat,
  FormatOption,
  FormatDetectionResult,
  RedactionMode,
  FindingCategory,
  RedacTrailCategory,
  FindingType,
  DetectorPriorityTier,
  RedacTrailErrorCode,
  LineColumn,
  SpanLocation,
  JwtSafeMetadata,
  FindingMetadata,
  RedactionFinding,
  RedacTrailFinding,
  RedactionToggleOptions,
  ScanOptions,
  ScanSummary,
  ScanResult,
  HarEntrySummary,
  HarInspectionResult,
  HarSanitizeOptions,
  VaultEntry,
  ReversibleVault,
  RehydrateResult,
  SuppressedFindingProjection,
  ResidualRiskOptions,
  ResidualRiskReport,
  SampleId,
  SampleIdAlias,
  SampleIdInput,
  SampleDataset,
  PresetHashState,
  ZipLimits,
  ZipEntry,
  ZipWriteEntry,
  BatchFileInput,
  BatchProgressPhase,
  BatchProgressEvent,
  BatchProcessOptions,
  BatchFileResult,
  BatchResult,
  CustomPolicyRule,
  PolicyAllowlist,
  PolicyEntropyConfig,
  RedacTrailPolicy,
  PolicyValidationError,
  RegexSafetyResult,
  CompiledCustomRule,
  CompiledPolicy,
  PolicyValidationResult,
  PolicyParseResult,
  VaultCryptoErrorCode,
  EncryptedVaultEnvelope,
  ComplianceReceiptFileInput,
  ComplianceReceiptBundle,
  FailOnThreshold,
} from './types.js';
export type { ZipErrorCode, ZipWriteOptions } from './batch/index.js';
export type { SecretRuleMetadata } from './detectors/secretsCatalog.js';
export type { ProtectedRange } from './redaction/index.js';
