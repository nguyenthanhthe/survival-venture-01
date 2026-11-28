import { SEVERITY_ORDER, scrubRawSecrets, type AuditFinding, type Severity } from '@suite/reporters';
import { sha256HexSync } from './crypto.js';
import type {
  BaselineDiffResult,
  BaselineEntry,
  PipeGuardBaseline,
} from './types.js';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const FINGERPRINT_HEX_RE = /^[0-9a-f]{32}$/;

function normalizeBaselineFilePath(rawFile: string): string {
  let s = rawFile.replace(/\\/g, '/').trim();
  while (s.startsWith('./')) s = s.slice(2);
  while (s.startsWith('/')) s = s.slice(1);
  return s.replace(/\/+/g, '/');
}

function normalizeForLineShiftResilience(text: string): string {
  return scrubRawSecrets(text)
    .replace(/\bline\s+\d+\b/gi, 'line <N>')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Computes a deterministic, line-shift-resilient, zero-secret 32-char hex fingerprint
 * (first 128 bits of SHA-256 over canonical scrubbed fields, excluding raw line/col).
 */
export function computeFindingFingerprint(finding: AuditFinding): string {
  const canonicalKey = [
    finding.id.trim().toUpperCase(),
    normalizeBaselineFilePath(finding.file),
    finding.category.trim().toLowerCase(),
    normalizeForLineShiftResilience(finding.title),
    normalizeForLineShiftResilience(finding.message),
  ].join('|');

  return sha256HexSync(canonicalKey).slice(0, 32);
}

/**
 * Creates a multiset-aware, zero-secret PipeGuard baseline object suitable for `--baseline`.
 * Stores ONLY `{ fingerprint, ruleId, file, severity, category, count }` — NEVER raw
 * excerpts or finding messages.
 */
export function createBaseline(
  findings: readonly AuditFinding[],
  options?: { generatedAt?: string },
): PipeGuardBaseline {
  const map = new Map<string, BaselineEntry>();

  for (const f of findings) {
    const fp = computeFindingFingerprint(f);
    const existing = map.get(fp);
    if (existing) {
      existing.count += 1;
    } else {
      map.set(fp, {
        fingerprint: fp,
        ruleId: f.id,
        file: normalizeBaselineFilePath(f.file),
        severity: f.severity,
        category: f.category,
        count: 1,
      });
    }
  }

  const entries = Array.from(map.values()).sort((a, b) => {
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1;
    return a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0;
  });

  return {
    schemaVersion: 1,
    tool: 'pipeguard',
    generatedAt: options?.generatedAt ?? new Date().toISOString(),
    entries,
  };
}

export function serializeBaseline(baseline: PipeGuardBaseline): string {
  return `${JSON.stringify(baseline, null, 2)}\n`;
}

function hasForbiddenKeys(obj: unknown, depth = 0): boolean {
  if (depth > 8 || obj === null || typeof obj !== 'object') return false;
  if (Array.isArray(obj)) {
    return obj.some((item) => hasForbiddenKeys(item, depth + 1));
  }
  const rec = obj as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(rec)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
    if (hasForbiddenKeys(rec[key], depth + 1)) return true;
  }
  return false;
}

/**
 * Strictly parses and validates a JSON `--baseline` file.
 */
export function parseBaseline(jsonText: string): {
  valid: boolean;
  baseline?: PipeGuardBaseline;
  error?: string;
} {
  if (typeof jsonText !== 'string' || jsonText.trim().length === 0) {
    return { valid: false, error: 'Baseline JSON is empty.' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { valid: false, error: `Invalid baseline JSON: ${msg}` };
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { valid: false, error: 'Baseline root must be a JSON object.' };
  }

  if (hasForbiddenKeys(parsed)) {
    return { valid: false, error: 'Baseline JSON contains forbidden prototype keys.' };
  }

  const root = parsed as Record<string, unknown>;
  if (root['schemaVersion'] !== 1) {
    return { valid: false, error: 'Unsupported baseline schemaVersion (expected 1).' };
  }
  if (root['tool'] !== 'pipeguard') {
    return { valid: false, error: 'Baseline tool must be "pipeguard".' };
  }
  if (typeof root['generatedAt'] !== 'string' || root['generatedAt'].trim().length === 0) {
    return { valid: false, error: 'Baseline generatedAt must be a non-empty string.' };
  }
  if (!Array.isArray(root['entries'])) {
    return { valid: false, error: 'Baseline entries must be an array.' };
  }

  const entries: BaselineEntry[] = [];
  const seenFingerprints = new Set<string>();

  for (let i = 0; i < root['entries'].length; i += 1) {
    const raw = root['entries'][i];
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
      return { valid: false, error: `Baseline entry[${i}] must be an object.` };
    }
    const item = raw as Record<string, unknown>;
    const fp = item['fingerprint'];
    const ruleId = item['ruleId'];
    const file = item['file'];
    const severity = item['severity'];
    const category = item['category'];
    const count = item['count'];

    if (typeof fp !== 'string' || !FINGERPRINT_HEX_RE.test(fp)) {
      return { valid: false, error: `Baseline entry[${i}] has invalid fingerprint.` };
    }
    if (seenFingerprints.has(fp)) {
      return { valid: false, error: `Duplicate baseline fingerprint "${fp}".` };
    }
    seenFingerprints.add(fp);

    if (typeof ruleId !== 'string' || ruleId.trim().length === 0) {
      return { valid: false, error: `Baseline entry[${i}] has invalid ruleId.` };
    }
    if (typeof file !== 'string' || file.trim().length === 0) {
      return { valid: false, error: `Baseline entry[${i}] has invalid file.` };
    }
    if (typeof severity !== 'string' || !(SEVERITY_ORDER as readonly string[]).includes(severity)) {
      return { valid: false, error: `Baseline entry[${i}] has invalid severity.` };
    }
    if (typeof category !== 'string' || category.trim().length === 0) {
      return { valid: false, error: `Baseline entry[${i}] has invalid category.` };
    }
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 1) {
      return { valid: false, error: `Baseline entry[${i}] count must be a positive integer.` };
    }

    entries.push({
      fingerprint: fp,
      ruleId: ruleId.trim(),
      file: normalizeBaselineFilePath(file),
      severity: severity as Severity,
      category: category.trim(),
      count,
    });
  }

  return {
    valid: true,
    baseline: {
      schemaVersion: 1,
      tool: 'pipeguard',
      generatedAt: root['generatedAt'].trim(),
      entries,
    },
  };
}

/**
 * Diffs current findings against a baseline using multiset occurrence counting:
 * - Line-shift resilient (adding comments/blank lines -> 0 new findings)
 * - Adding an extra occurrence beyond baseline `count` -> reported in `newFindings`
 * - Fixing occurrences below baseline `count` -> counted in `resolvedCount` & `resolvedEntries`
 */
export function diffAgainstBaseline(
  currentFindings: readonly AuditFinding[],
  baseline: PipeGuardBaseline,
): BaselineDiffResult {
  const remainingQuota = new Map<string, number>();
  const entryByFp = new Map<string, BaselineEntry>();

  for (const entry of baseline.entries) {
    remainingQuota.set(entry.fingerprint, entry.count);
    entryByFp.set(entry.fingerprint, entry);
  }

  const newFindings: AuditFinding[] = [];
  const unchangedFindings: AuditFinding[] = [];

  for (const f of currentFindings) {
    const fp = computeFindingFingerprint(f);
    const quota = remainingQuota.get(fp) ?? 0;
    if (quota > 0) {
      remainingQuota.set(fp, quota - 1);
      unchangedFindings.push(f);
    } else {
      newFindings.push(f);
    }
  }

  let resolvedCount = 0;
  const resolvedEntries: BaselineEntry[] = [];
  for (const [fp, leftover] of remainingQuota.entries()) {
    if (leftover > 0) {
      resolvedCount += leftover;
      const orig = entryByFp.get(fp);
      if (orig) {
        resolvedEntries.push({ ...orig, count: leftover });
      }
    }
  }

  return {
    newFindings,
    unchangedFindings,
    resolvedCount,
    resolvedEntries,
  };
}
