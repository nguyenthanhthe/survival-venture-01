export {
  BUILTIN_FINDING_TYPES,
  EXACT_REDACTED_PATTERNS,
  normalizeTypeLabel,
  isRedactedPlaceholder,
  findProtectedPlaceholderRanges,
  isSpanWithinProtectedRange,
  type ProtectedRange,
} from './placeholders.js';
export { maskPartialValue } from './partial.js';
export {
  computeFindingId,
  isFindingEnabled,
  computeReplacement,
  buildSafeExcerptFromShadow,
} from './redactor.js';
