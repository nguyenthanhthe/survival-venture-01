import {
  INPUT_FORMATS,
  REDACTION_MODES,
  type FormatOption,
  type PresetHashState,
  type RedactionMode,
  type SampleId,
} from '../types.js';
import { normalizeSampleId } from './datasets.js';

const MAX_HASH_LENGTH = 512;

const ALLOWED_MODES: ReadonlySet<string> = new Set<string>(REDACTION_MODES);
const ALLOWED_FORMATS: ReadonlySet<string> = new Set<string>(['auto', ...INPUT_FORMATS]);

/**
 * Strict allowlist URL hash serializer (`#sample=...&mode=...&format=...&errorsOnly=...`).
 * NEVER serializes raw user text, inputs, vault entries, or arbitrary unknown keys!
 */
export function serializePresetHash(state: PresetHashState | Record<string, unknown>): string {
  if (typeof state !== 'object' || state === null) return '';
  const rec = state as Record<string, unknown>;
  const parts: string[] = [];

  if (typeof rec['sample'] === 'string') {
    const canonical: SampleId | undefined = normalizeSampleId(rec['sample']);
    if (canonical) {
      parts.push(`sample=${encodeURIComponent(canonical)}`);
    }
  }

  if (typeof rec['mode'] === 'string' && ALLOWED_MODES.has(rec['mode'])) {
    parts.push(`mode=${encodeURIComponent(rec['mode'])}`);
  }

  if (typeof rec['format'] === 'string' && ALLOWED_FORMATS.has(rec['format'])) {
    parts.push(`format=${encodeURIComponent(rec['format'])}`);
  }

  if (typeof rec['errorsOnly'] === 'boolean') {
    parts.push(`errorsOnly=${rec['errorsOnly'] ? 'true' : 'false'}`);
  }

  return parts.length > 0 ? `#${parts.join('&')}` : '';
}

/**
 * Strict allowlist URL hash parser.
 * Caps input at 512 chars, accepts ONLY `{ sample, mode, format, errorsOnly }` with exact enum
 * validation (normalizing short sample aliases `har|log|ai|csv|env` -> canonical IDs), and drops
 * all unknown parameters or raw user content.
 */
export function parsePresetHash(hash: string): PresetHashState {
  if (typeof hash !== 'string' || hash.length === 0 || hash.length > MAX_HASH_LENGTH) {
    return {};
  }

  const stripped = hash.startsWith('#') ? hash.slice(1) : hash;
  if (stripped.length === 0) return {};

  const params = new URLSearchParams(stripped);
  const out: PresetHashState = {};

  const sampleRaw = params.get('sample');
  if (sampleRaw !== null) {
    const canonical = normalizeSampleId(sampleRaw);
    if (canonical) {
      out.sample = canonical;
    }
  }

  const modeRaw = params.get('mode');
  if (modeRaw !== null && ALLOWED_MODES.has(modeRaw)) {
    out.mode = modeRaw as RedactionMode;
  }

  const formatRaw = params.get('format');
  if (formatRaw !== null && ALLOWED_FORMATS.has(formatRaw)) {
    out.format = formatRaw as FormatOption;
  }

  const errorsOnlyRaw = params.get('errorsOnly');
  if (errorsOnlyRaw === 'true' || errorsOnlyRaw === '1') {
    out.errorsOnly = true;
  } else if (errorsOnlyRaw === 'false' || errorsOnlyRaw === '0') {
    out.errorsOnly = false;
  }

  return out;
}

export const encodePresetHash = serializePresetHash;
export const decodePresetHash = parsePresetHash;
